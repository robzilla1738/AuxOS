//! Compute pool coordinator state machine: trust, data-release grants, scoped dispatch,
//! bounded leases with heartbeats, cancellation/revocation, result verification and energy
//! accounting.

use crate::auth::{AuthKey, constant_time_eq};
use crate::error::PoolError;
use crate::model::{
    AttemptEnergy, CancelReason, DataClass, EnergyBreakdown, EnergyTotals, GrantId, JobId, LeaseId,
    LeaseStatus, LocalReason, PoolConfig, Purpose, ScopedInput, WorkerDescriptor, WorkerId,
    WorkerProfile, Workload, add_u64, compute_output_digest, compute_workload_digest, local_energy,
    scope_inputs, sha256_digest, validate_auth_key, validate_workload,
};
use crate::protocol::{
    CancelNotice, DelegationRequest, PROTOCOL_VERSION, SignedCancelNotice, SignedReceipt,
    SignedRequest, SignedResult, SimulatedWorker, cancel_mac, receipt_mac, request_mac, result_mac,
};

/// User-supplied data-release grant for a single scoped input package and worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataReleaseGrant {
    pub grant_id: GrantId,
    pub job_id: JobId,
    pub worker_id: WorkerId,
    pub purpose: Purpose,
    pub data_class: DataClass,
    pub scope_digest: [u8; 32],
    pub max_input_bytes: u32,
    pub expires_at_tick: u64,
    pub uses: u16,
}

#[derive(Debug, Clone)]
struct GrantRecord {
    grant: DataReleaseGrant,
    remaining_uses: u16,
    revoked: bool,
}

/// Public view of a registered data-release grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSnapshot {
    pub grant_id: GrantId,
    pub job_id: JobId,
    pub worker_id: WorkerId,
    pub purpose: Purpose,
    pub data_class: DataClass,
    pub scope_digest: [u8; 32],
    pub max_input_bytes: u32,
    pub expires_at_tick: u64,
    pub uses: u16,
    pub remaining_uses: u16,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
struct TrustedWorker {
    descriptor: WorkerDescriptor,
    auth_key: AuthKey,
    revoked: bool,
}

#[derive(Debug, Clone)]
struct LeaseRecord {
    lease_id: LeaseId,
    request_id: u64,
    job_id: JobId,
    worker_id: WorkerId,
    grant_id: GrantId,
    input_scope_digest: [u8; 32],
    work_units: u32,
    quality_floor_bps: u16,
    input_bytes: u32,
    output_bytes: u32,
    expected_output_digest: [u8; 32],
    required_ticks: u64,
    granted_at_tick: u64,
    expires_at_tick: u64,
    hard_expires_at_tick: u64,
    deadline_tick: u64,
    grant_expires_at_tick: u64,
    last_heartbeat_tick: u64,
    renew_count: u16,
    status: LeaseStatus,
    ended_at_tick: Option<u64>,
    energy: Option<EnergyBreakdown>,
}

/// Public immutable snapshot of a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseSnapshot {
    pub lease_id: LeaseId,
    pub request_id: u64,
    pub job_id: JobId,
    pub worker_id: WorkerId,
    pub grant_id: GrantId,
    pub input_scope_digest: [u8; 32],
    pub work_units: u32,
    pub quality_floor_bps: u16,
    pub input_bytes: u32,
    pub output_bytes: u32,
    pub required_ticks: u64,
    pub granted_at_tick: u64,
    pub expires_at_tick: u64,
    pub hard_expires_at_tick: u64,
    pub deadline_tick: u64,
    pub last_heartbeat_tick: u64,
    pub renew_count: u16,
    pub status: LeaseStatus,
    pub ended_at_tick: Option<u64>,
    pub energy: Option<EnergyBreakdown>,
}

fn lease_snapshot(lease: &LeaseRecord) -> LeaseSnapshot {
    LeaseSnapshot {
        lease_id: lease.lease_id,
        request_id: lease.request_id,
        job_id: lease.job_id,
        worker_id: lease.worker_id,
        grant_id: lease.grant_id,
        input_scope_digest: lease.input_scope_digest,
        work_units: lease.work_units,
        quality_floor_bps: lease.quality_floor_bps,
        input_bytes: lease.input_bytes,
        output_bytes: lease.output_bytes,
        required_ticks: lease.required_ticks,
        granted_at_tick: lease.granted_at_tick,
        expires_at_tick: lease.expires_at_tick,
        hard_expires_at_tick: lease.hard_expires_at_tick,
        deadline_tick: lease.deadline_tick,
        last_heartbeat_tick: lease.last_heartbeat_tick,
        renew_count: lease.renew_count,
        status: lease.status,
        ended_at_tick: lease.ended_at_tick,
        energy: lease.energy,
    }
}

/// Result of a verified dispatch handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchReceipt {
    pub lease: LeaseSnapshot,
    pub worker_receipt: SignedReceipt,
}

/// Accepted result receipt with verified energy accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionReceipt {
    pub lease_id: LeaseId,
    pub job_id: JobId,
    pub worker_id: WorkerId,
    pub output_digest: [u8; 32],
    pub quality_bps: u16,
    pub energy: EnergyBreakdown,
    pub accepted_at_tick: u64,
}

/// Terminal transition with its failure energy and optional signed cancellation notice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseTransition {
    pub lease: LeaseSnapshot,
    pub energy: EnergyBreakdown,
    pub cancel_notice: Option<SignedCancelNotice>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepReport {
    pub now_tick: u64,
    pub expired: Vec<LeaseTransition>,
    pub failed_energy_uj: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationReport {
    pub worker_id: WorkerId,
    pub already_revoked: bool,
    pub transitions: Vec<LeaseTransition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRevocationReport {
    pub grant_id: GrantId,
    pub already_revoked: bool,
    pub transitions: Vec<LeaseTransition>,
}

/// Local-only execution result and energy estimate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalExecution {
    pub job_id: JobId,
    pub energy: EnergyBreakdown,
    pub quality_bps: u16,
    pub required_ticks: u64,
}

/// Deterministic planning outcome comparing local execution to authenticated permitted workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegationDecision {
    Delegate {
        worker_id: WorkerId,
        grant_id: GrantId,
        lease_ttl_ticks: u64,
        estimated_energy: EnergyBreakdown,
    },
    LocalOnly {
        local_energy: EnergyBreakdown,
        reason: LocalReason,
    },
}

/// Energy and attempt ledger reconciled by [`ComputePool::verify_invariants`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolLedger {
    pub dispatches: u64,
    pub accepted_results: u64,
    pub failed_attempts: u64,
    pub cancelled_leases: u64,
    pub expired_leases: u64,
    pub revoked_leases: u64,
    pub rejected_results: u64,
    pub accepted_energy: EnergyTotals,
    pub failed_energy: EnergyTotals,
    pub total_energy: EnergyTotals,
}

/// Coordinator state for authenticated delegation, bounded leases and deterministic accounting.
#[derive(Debug, Clone)]
pub struct ComputePool {
    config: PoolConfig,
    workers: Vec<TrustedWorker>,
    grants: Vec<GrantRecord>,
    leases: Vec<LeaseRecord>,
    next_request_id: u64,
    next_lease_id: u64,
    ledger: PoolLedger,
}

fn validated_scope(workload: &Workload, scope: &ScopedInput) -> Result<ScopedInput, PoolError> {
    if scope.job_id() != workload.job_id {
        return Err(PoolError::InvalidScope);
    }
    let rebuilt = scope_inputs(workload, scope.item_ids())?;
    if rebuilt.digest() != scope.digest()
        || rebuilt.total_bytes() != scope.total_bytes()
        || rebuilt.items() != scope.items()
    {
        return Err(PoolError::InvalidScope);
    }
    Ok(rebuilt)
}

fn inactive_error(status: LeaseStatus) -> PoolError {
    match status {
        LeaseStatus::Active => PoolError::LeaseNotActive,
        LeaseStatus::Completed => PoolError::LeaseNotActive,
        LeaseStatus::Cancelled => PoolError::LeaseCancelled,
        LeaseStatus::Expired => PoolError::LeaseExpired,
        LeaseStatus::Revoked => PoolError::LeaseRevoked,
        LeaseStatus::Rejected => PoolError::LeaseRejected,
    }
}

fn sign_cancel_notice(
    key: &AuthKey,
    lease_id: LeaseId,
    request_id: u64,
    job_id: JobId,
    worker_id: WorkerId,
    issued_at_tick: u64,
    reason: CancelReason,
) -> SignedCancelNotice {
    let notice = CancelNotice {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        lease_id,
        job_id,
        worker_id,
        issued_at_tick,
        reason,
    };
    let mac = cancel_mac(key, &notice);
    SignedCancelNotice { notice, mac }
}

impl ComputePool {
    pub fn new(config: PoolConfig) -> Result<Self, PoolError> {
        config.validate()?;
        Ok(Self {
            config,
            workers: Vec::new(),
            grants: Vec::new(),
            leases: Vec::new(),
            next_request_id: 1,
            next_lease_id: 1,
            ledger: PoolLedger::default(),
        })
    }

    pub fn config(&self) -> &PoolConfig {
        &self.config
    }

    pub fn ledger(&self) -> PoolLedger {
        self.ledger
    }

    pub fn active_lease_count(&self) -> usize {
        self.leases
            .iter()
            .filter(|lease| lease.status == LeaseStatus::Active)
            .count()
    }

    pub fn lease(&self, lease_id: LeaseId) -> Option<LeaseSnapshot> {
        self.leases
            .iter()
            .find(|lease| lease.lease_id == lease_id)
            .map(lease_snapshot)
    }

    pub fn leases(&self) -> Vec<LeaseSnapshot> {
        self.leases.iter().map(lease_snapshot).collect()
    }

    pub fn grant(&self, grant_id: GrantId) -> Option<GrantSnapshot> {
        self.grants
            .iter()
            .find(|record| record.grant.grant_id == grant_id)
            .map(|record| GrantSnapshot {
                grant_id: record.grant.grant_id,
                job_id: record.grant.job_id,
                worker_id: record.grant.worker_id,
                purpose: record.grant.purpose,
                data_class: record.grant.data_class,
                scope_digest: record.grant.scope_digest,
                max_input_bytes: record.grant.max_input_bytes,
                expires_at_tick: record.grant.expires_at_tick,
                uses: record.grant.uses,
                remaining_uses: record.remaining_uses,
                revoked: record.revoked,
            })
    }

    pub fn worker_descriptor(&self, worker_id: WorkerId) -> Option<WorkerDescriptor> {
        self.workers
            .iter()
            .find(|worker| worker.descriptor.worker_id == worker_id)
            .map(|worker| worker.descriptor.clone())
    }

    pub fn is_worker_revoked(&self, worker_id: WorkerId) -> Option<bool> {
        self.workers
            .iter()
            .find(|worker| worker.descriptor.worker_id == worker_id)
            .map(|worker| worker.revoked)
    }

    pub fn trusted_worker_count(&self) -> usize {
        self.workers.len()
    }

    pub fn grant_count(&self) -> usize {
        self.grants.len()
    }

    /// Enroll an authenticated, permitted machine. Trust is explicit; there is no auto-discovery.
    pub fn trust_worker(
        &mut self,
        descriptor: WorkerDescriptor,
        auth_key: AuthKey,
    ) -> Result<(), PoolError> {
        descriptor.validate()?;
        validate_auth_key(&auth_key)?;
        if self
            .workers
            .iter()
            .any(|worker| worker.descriptor.worker_id == descriptor.worker_id)
        {
            return Err(PoolError::WorkerAlreadyTrusted);
        }
        if self.workers.len() >= self.config.max_workers {
            return Err(PoolError::WorkerCapacity);
        }
        self.workers.push(TrustedWorker {
            descriptor,
            auth_key,
            revoked: false,
        });
        Ok(())
    }

    /// Register an explicit, bounded, scoped data-release grant. Without a matching grant,
    /// dispatch is denied; there is no implicit fallback release.
    pub fn register_data_release(
        &mut self,
        grant: DataReleaseGrant,
        now_tick: u64,
    ) -> Result<(), PoolError> {
        if grant.grant_id == 0
            || grant.job_id == 0
            || grant.worker_id == 0
            || grant.uses == 0
            || grant.max_input_bytes == 0
            || grant.max_input_bytes > crate::model::MAX_CONFIG_INPUT_BYTES
            || grant.expires_at_tick <= now_tick
        {
            return Err(PoolError::InvalidGrant);
        }
        if self
            .grants
            .iter()
            .any(|record| record.grant.grant_id == grant.grant_id)
        {
            return Err(PoolError::DataReleaseAlreadyExists);
        }
        if self.grants.len() >= self.config.max_grants {
            return Err(PoolError::GrantCapacity);
        }
        let remaining_uses = grant.uses;
        self.grants.push(GrantRecord {
            grant,
            remaining_uses,
            revoked: false,
        });
        Ok(())
    }

    fn trust_index(&self, worker_id: WorkerId) -> Option<usize> {
        self.workers
            .iter()
            .position(|worker| worker.descriptor.worker_id == worker_id)
    }

    fn profile_for(&self, worker_id: WorkerId) -> Result<WorkerProfile, PoolError> {
        let index = self
            .trust_index(worker_id)
            .ok_or(PoolError::UnknownWorker)?;
        let Some(worker) = self.workers.get(index) else {
            return Err(PoolError::UnknownWorker);
        };
        Ok(worker.descriptor.profile)
    }

    fn valid_grant_id(
        &self,
        workload: &Workload,
        scope: &ScopedInput,
        worker_id: WorkerId,
        now_tick: u64,
    ) -> Option<GrantId> {
        let mut best: Option<GrantId> = None;
        for record in &self.grants {
            let grant = &record.grant;
            let valid = !record.revoked
                && record.remaining_uses > 0
                && now_tick < grant.expires_at_tick
                && grant.job_id == workload.job_id
                && grant.worker_id == worker_id
                && grant.purpose == workload.spec.purpose
                && grant.data_class == workload.spec.data_class
                && grant.scope_digest == *scope.digest()
                && scope.total_bytes() <= grant.max_input_bytes;
            if valid && best.is_none_or(|current| grant.grant_id < current) {
                best = Some(grant.grant_id);
            }
        }
        best
    }

    /// Deterministically plan whether a workload should be delegated. Selects the eligible
    /// authenticated permitted worker/grant with the lowest estimated delegated energy when it
    /// is strictly lower than local-only energy; otherwise keeps the job local with a reason.
    pub fn plan_delegation(
        &self,
        workload: &Workload,
        scope: &ScopedInput,
        now_tick: u64,
    ) -> Result<DelegationDecision, PoolError> {
        validate_workload(workload)?;
        let scope = validated_scope(workload, scope)?;
        let local = local_energy(&self.config.local, workload.spec.work_units)?;
        if scope.total_bytes() > self.config.max_input_bytes
            || workload.spec.output_bytes > self.config.max_output_bytes
        {
            return Ok(DelegationDecision::LocalOnly {
                local_energy: local,
                reason: LocalReason::WorkTooLarge,
            });
        }
        let mut best: Option<(u64, WorkerId, GrantId, u64, EnergyBreakdown)> = None;
        let mut saw_trusted = false;
        let mut saw_permitted = false;
        let mut saw_deadline_fail = false;
        let mut saw_not_beneficial = false;
        let mut saw_work_too_large = false;

        let mut worker_ids: Vec<WorkerId> = self
            .workers
            .iter()
            .filter(|worker| !worker.revoked)
            .map(|worker| worker.descriptor.worker_id)
            .collect();
        worker_ids.sort_unstable();

        for worker_id in worker_ids {
            let Some(index) = self.trust_index(worker_id) else {
                continue;
            };
            let Some(trusted) = self.workers.get(index) else {
                continue;
            };
            saw_trusted = true;
            let descriptor = &trusted.descriptor;
            if descriptor
                .permissions
                .permits(workload, scope.total_bytes())
                .is_err()
                || workload.spec.quality_floor_bps > descriptor.profile.quality_bps
            {
                continue;
            }
            saw_permitted = true;
            let Some(grant_id) = self.valid_grant_id(workload, &scope, worker_id, now_tick) else {
                continue;
            };
            let Some(grant_record) = self
                .grants
                .iter()
                .find(|record| record.grant.grant_id == grant_id)
            else {
                continue;
            };
            let required_ticks = match descriptor.profile.required_ticks(workload.spec.work_units) {
                Ok(ticks) => ticks,
                Err(_) => {
                    saw_work_too_large = true;
                    continue;
                }
            };
            let Some(lease_ttl_ticks) = required_ticks.checked_add(1) else {
                saw_work_too_large = true;
                continue;
            };
            if lease_ttl_ticks > self.config.max_lease_ticks {
                saw_work_too_large = true;
                continue;
            }
            let Some(granted_plus_max) = now_tick.checked_add(self.config.max_lease_ticks) else {
                return Err(PoolError::ArithmeticOverflow);
            };
            let hard_expires = granted_plus_max
                .min(workload.spec.deadline_tick)
                .min(grant_record.grant.expires_at_tick);
            let Some(requested_expires) = now_tick.checked_add(lease_ttl_ticks) else {
                return Err(PoolError::ArithmeticOverflow);
            };
            let expires = requested_expires.min(hard_expires);
            let Some(completion) = now_tick.checked_add(required_ticks) else {
                return Err(PoolError::ArithmeticOverflow);
            };
            if expires <= now_tick || completion >= expires {
                saw_deadline_fail = true;
                continue;
            }
            let estimate = AttemptEnergy {
                local: self.config.local,
                worker: descriptor.profile,
                wan_nj_per_byte: self.config.wan_nj_per_byte,
                work_units: workload.spec.work_units,
                required_ticks,
                input_bytes: u64::from(scope.total_bytes()),
                output_bytes: u64::from(workload.spec.output_bytes),
            };
            let estimated = estimate.success(required_ticks)?;
            if estimated.total_uj >= local.total_uj {
                saw_not_beneficial = true;
                continue;
            }
            let candidate = (
                estimated.total_uj,
                worker_id,
                grant_id,
                lease_ttl_ticks,
                estimated,
            );
            if best.as_ref().is_none_or(|current| {
                (candidate.0, candidate.1, candidate.2) < (current.0, current.1, current.2)
            }) {
                best = Some(candidate);
            }
        }

        if let Some((_, worker_id, grant_id, lease_ttl_ticks, estimated_energy)) = best {
            return Ok(DelegationDecision::Delegate {
                worker_id,
                grant_id,
                lease_ttl_ticks,
                estimated_energy,
            });
        }
        let reason = if !saw_trusted || !saw_permitted {
            LocalReason::NoPermittedWorker
        } else if saw_not_beneficial {
            LocalReason::NotEnergyBeneficial
        } else if saw_deadline_fail {
            LocalReason::DeadlineUnreachable
        } else if saw_work_too_large {
            LocalReason::WorkTooLarge
        } else {
            LocalReason::NoMatchingGrant
        };
        Ok(DelegationDecision::LocalOnly {
            local_energy: local,
            reason,
        })
    }

    /// Execute locally, validating the workload quality floor and deadline.
    pub fn execute_local(
        &self,
        workload: &Workload,
        now_tick: u64,
    ) -> Result<LocalExecution, PoolError> {
        validate_workload(workload)?;
        if workload.spec.quality_floor_bps > self.config.local.quality_bps {
            return Err(PoolError::QualityBelowFloor);
        }
        if workload.spec.output_bytes > self.config.max_output_bytes {
            return Err(PoolError::WorkerOutputLimit);
        }
        let required_ticks = self.config.local.required_ticks(workload.spec.work_units)?;
        let completion = now_tick
            .checked_add(required_ticks)
            .ok_or(PoolError::ArithmeticOverflow)?;
        if completion > workload.spec.deadline_tick {
            return Err(PoolError::DeadlineMissed);
        }
        let energy = local_energy(&self.config.local, workload.spec.work_units)?;
        Ok(LocalExecution {
            job_id: workload.job_id,
            energy,
            quality_bps: self.config.local.quality_bps,
            required_ticks,
        })
    }

    fn validate_dispatch_grant(
        &self,
        grant_id: GrantId,
        workload: &Workload,
        scope: &ScopedInput,
        worker_id: WorkerId,
        now_tick: u64,
    ) -> Result<usize, PoolError> {
        let Some(index) = self
            .grants
            .iter()
            .position(|record| record.grant.grant_id == grant_id)
        else {
            return Err(PoolError::DataReleaseMissing);
        };
        let Some(record) = self.grants.get(index) else {
            return Err(PoolError::DataReleaseMissing);
        };
        let grant = &record.grant;
        if grant.job_id != workload.job_id {
            return Err(PoolError::DataReleaseJobMismatch);
        }
        if grant.worker_id != worker_id {
            return Err(PoolError::DataReleaseWorkerMismatch);
        }
        if grant.purpose != workload.spec.purpose {
            return Err(PoolError::DataReleasePurposeMismatch);
        }
        if grant.data_class != workload.spec.data_class {
            return Err(PoolError::DataReleaseClassMismatch);
        }
        if grant.scope_digest != *scope.digest() {
            return Err(PoolError::DataReleaseScopeMismatch);
        }
        if scope.total_bytes() > grant.max_input_bytes {
            return Err(PoolError::DataReleaseSizeExceeded);
        }
        if record.revoked {
            return Err(PoolError::DataReleaseRevoked);
        }
        if now_tick >= grant.expires_at_tick {
            return Err(PoolError::DataReleaseExpired);
        }
        if record.remaining_uses == 0 {
            return Err(PoolError::DataReleaseExhausted);
        }
        Ok(index)
    }

    /// Perform the authenticated request/receipt handshake and create one bounded active lease.
    ///
    /// All permission, grant, scope, capacity and lease-bound checks run before any grant use is
    /// consumed. A rejected handshake leaves the grant untouched and allocates no lease.
    pub fn dispatch(
        &mut self,
        workload: &Workload,
        scope: &ScopedInput,
        grant_id: GrantId,
        worker: &mut SimulatedWorker,
        lease_ttl_ticks: u64,
        now_tick: u64,
    ) -> Result<DispatchReceipt, PoolError> {
        validate_workload(workload)?;
        let scope = validated_scope(workload, scope)?;
        if scope.total_bytes() > self.config.max_input_bytes {
            return Err(PoolError::InputScopeTooLarge);
        }
        if workload.spec.output_bytes > self.config.max_output_bytes {
            return Err(PoolError::WorkerOutputLimit);
        }
        let worker_id = worker.worker_id();
        let Some(trust_index) = self.trust_index(worker_id) else {
            return Err(PoolError::UnknownWorker);
        };
        let Some(trusted) = self.workers.get(trust_index) else {
            return Err(PoolError::UnknownWorker);
        };
        if trusted.revoked {
            return Err(PoolError::WorkerRevoked);
        }
        if trusted.descriptor != *worker.descriptor() {
            return Err(PoolError::WorkerDescriptorMismatch);
        }
        let descriptor = trusted.descriptor.clone();
        let auth_key = trusted.auth_key;
        descriptor
            .permissions
            .permits(workload, scope.total_bytes())?;
        if workload.spec.quality_floor_bps > descriptor.profile.quality_bps {
            return Err(PoolError::WorkerQualityUnsupported);
        }
        let grant_index =
            self.validate_dispatch_grant(grant_id, workload, &scope, worker_id, now_tick)?;
        if now_tick >= workload.spec.deadline_tick {
            return Err(PoolError::DeadlineMissed);
        }
        if lease_ttl_ticks == 0 || lease_ttl_ticks > self.config.max_lease_ticks {
            return Err(PoolError::LeaseBoundExceeded);
        }
        let required_ticks = descriptor
            .profile
            .required_ticks(workload.spec.work_units)?;
        let Some(max_lease_expires) = now_tick.checked_add(self.config.max_lease_ticks) else {
            return Err(PoolError::ArithmeticOverflow);
        };
        let Some(grant_record) = self.grants.get(grant_index) else {
            return Err(PoolError::DataReleaseMissing);
        };
        let grant_expires_at_tick = grant_record.grant.expires_at_tick;
        let hard_expires_at_tick = max_lease_expires
            .min(workload.spec.deadline_tick)
            .min(grant_expires_at_tick);
        let requested_expires = now_tick
            .checked_add(lease_ttl_ticks)
            .ok_or(PoolError::ArithmeticOverflow)?;
        let expires_at_tick = requested_expires.min(hard_expires_at_tick);
        let completion_tick = now_tick
            .checked_add(required_ticks)
            .ok_or(PoolError::ArithmeticOverflow)?;
        if expires_at_tick <= now_tick {
            return Err(PoolError::LeaseUnavailable);
        }
        if completion_tick >= expires_at_tick {
            return Err(PoolError::LeaseTooShort);
        }
        if self.active_lease_count() >= self.config.max_active_leases
            || self.leases.len() >= self.config.max_leases
        {
            return Err(PoolError::LeaseCapacity);
        }

        let request_id = self.next_request_id;
        let lease_id = self.next_lease_id;
        self.next_request_id = add_u64(request_id, 1)?;
        self.next_lease_id = add_u64(lease_id, 1)?;

        let workload_digest = compute_workload_digest(workload.job_id, &workload.spec);
        let expected_output_digest =
            compute_output_digest(&workload_digest, scope.digest(), workload.spec.output_bytes);
        let mut nonce_input = Vec::with_capacity(16 + 32);
        nonce_input.extend_from_slice(b"auxos.pool.nonce.v1");
        nonce_input.extend_from_slice(&request_id.to_be_bytes());
        nonce_input.extend_from_slice(&lease_id.to_be_bytes());
        let nonce_digest = sha256_digest(&nonce_input);
        let mut coordinator_nonce = [0u8; 16];
        coordinator_nonce.copy_from_slice(&nonce_digest[..16]);

        let request = DelegationRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            lease_id,
            job_id: workload.job_id,
            worker_id,
            issued_at_tick: now_tick,
            expires_at_tick,
            deadline_tick: workload.spec.deadline_tick,
            workload_digest,
            kind: workload.spec.kind,
            model_version: workload.spec.model_version,
            work_units: workload.spec.work_units,
            output_bytes: workload.spec.output_bytes,
            quality_floor_bps: workload.spec.quality_floor_bps,
            data_class: workload.spec.data_class,
            purpose: workload.spec.purpose,
            input_scope_digest: *scope.digest(),
            scoped_items: scope.items().to_vec(),
            coordinator_nonce,
        };
        let request_tag = request_mac(&auth_key, &request);
        let signed_request = SignedRequest {
            request,
            mac: request_tag,
        };
        let signed_receipt = worker.receive(&signed_request, now_tick)?;
        let receipt_valid = constant_time_eq(
            &receipt_mac(&auth_key, &signed_receipt.receipt),
            &signed_receipt.mac,
        ) && signed_receipt.receipt.protocol_version == PROTOCOL_VERSION
            && signed_receipt.receipt.request_id == request_id
            && signed_receipt.receipt.lease_id == lease_id
            && signed_receipt.receipt.worker_id == worker_id
            && signed_receipt.receipt.accepted_at_tick == now_tick
            && signed_receipt.receipt.bound_request_mac == request_tag;
        if !receipt_valid {
            let notice = sign_cancel_notice(
                &auth_key,
                lease_id,
                request_id,
                workload.job_id,
                worker_id,
                now_tick,
                CancelReason::ResultRejected,
            );
            match worker.receive_cancel(&notice) {
                Ok(()) | Err(_) => {}
            }
            return Err(PoolError::AuthenticationFailed);
        }

        let Some(grant_record) = self.grants.get_mut(grant_index) else {
            return Err(PoolError::DataReleaseMissing);
        };
        if grant_record.remaining_uses == 0 {
            return Err(PoolError::DataReleaseExhausted);
        }
        grant_record.remaining_uses -= 1;
        self.ledger.dispatches = add_u64(self.ledger.dispatches, 1)?;
        let lease = LeaseRecord {
            lease_id,
            request_id,
            job_id: workload.job_id,
            worker_id,
            grant_id,
            input_scope_digest: *scope.digest(),
            work_units: workload.spec.work_units,
            quality_floor_bps: workload.spec.quality_floor_bps,
            input_bytes: scope.total_bytes(),
            output_bytes: workload.spec.output_bytes,
            expected_output_digest,
            required_ticks,
            granted_at_tick: now_tick,
            expires_at_tick,
            hard_expires_at_tick,
            deadline_tick: workload.spec.deadline_tick,
            grant_expires_at_tick,
            last_heartbeat_tick: now_tick,
            renew_count: 0,
            status: LeaseStatus::Active,
            ended_at_tick: None,
            energy: None,
        };
        let snapshot = lease_snapshot(&lease);
        self.leases.push(lease);
        Ok(DispatchReceipt {
            lease: snapshot,
            worker_receipt: signed_receipt,
        })
    }

    fn failure_energy_for(
        &self,
        lease: &LeaseRecord,
        elapsed_ticks: u64,
        result_delivered: bool,
    ) -> Result<EnergyBreakdown, PoolError> {
        let profile = self.profile_for(lease.worker_id)?;
        let attempt = AttemptEnergy {
            local: self.config.local,
            worker: profile,
            wan_nj_per_byte: self.config.wan_nj_per_byte,
            work_units: lease.work_units,
            required_ticks: lease.required_ticks,
            input_bytes: u64::from(lease.input_bytes),
            output_bytes: u64::from(lease.output_bytes),
        };
        attempt.failure(elapsed_ticks, result_delivered)
    }

    fn account_failed(
        &mut self,
        lease_index: usize,
        status: LeaseStatus,
        ended_at_tick: u64,
        energy: EnergyBreakdown,
    ) -> Result<LeaseSnapshot, PoolError> {
        if !matches!(
            status,
            LeaseStatus::Cancelled
                | LeaseStatus::Expired
                | LeaseStatus::Revoked
                | LeaseStatus::Rejected
        ) {
            return Err(PoolError::InvariantViolation);
        }
        let Some(lease) = self.leases.get_mut(lease_index) else {
            return Err(PoolError::LeaseNotFound);
        };
        if lease.status != LeaseStatus::Active {
            return Err(inactive_error(lease.status));
        }
        lease.status = status;
        lease.ended_at_tick = Some(ended_at_tick);
        lease.energy = Some(energy);
        let snapshot = lease_snapshot(lease);
        self.ledger.failed_attempts = add_u64(self.ledger.failed_attempts, 1)?;
        match status {
            LeaseStatus::Cancelled => {
                self.ledger.cancelled_leases = add_u64(self.ledger.cancelled_leases, 1)?;
            }
            LeaseStatus::Expired => {
                self.ledger.expired_leases = add_u64(self.ledger.expired_leases, 1)?;
            }
            LeaseStatus::Revoked => {
                self.ledger.revoked_leases = add_u64(self.ledger.revoked_leases, 1)?;
            }
            LeaseStatus::Rejected => {
                self.ledger.rejected_results = add_u64(self.ledger.rejected_results, 1)?;
            }
            LeaseStatus::Active | LeaseStatus::Completed => {
                return Err(PoolError::InvariantViolation);
            }
        }
        let mut delta = EnergyTotals::default();
        delta.add(&energy)?;
        self.ledger.failed_energy.add_totals(&delta)?;
        self.ledger.total_energy.add_totals(&delta)?;
        Ok(snapshot)
    }

    fn account_completed(
        &mut self,
        lease_index: usize,
        ended_at_tick: u64,
        energy: EnergyBreakdown,
    ) -> Result<LeaseSnapshot, PoolError> {
        let Some(lease) = self.leases.get_mut(lease_index) else {
            return Err(PoolError::LeaseNotFound);
        };
        if lease.status != LeaseStatus::Active {
            return Err(inactive_error(lease.status));
        }
        lease.status = LeaseStatus::Completed;
        lease.ended_at_tick = Some(ended_at_tick);
        lease.energy = Some(energy);
        let snapshot = lease_snapshot(lease);
        self.ledger.accepted_results = add_u64(self.ledger.accepted_results, 1)?;
        let mut delta = EnergyTotals::default();
        delta.add(&energy)?;
        self.ledger.accepted_energy.add_totals(&delta)?;
        self.ledger.total_energy.add_totals(&delta)?;
        Ok(snapshot)
    }

    fn cancel_notice_for(
        &self,
        lease: &LeaseRecord,
        issued_at_tick: u64,
        reason: CancelReason,
    ) -> Result<SignedCancelNotice, PoolError> {
        let Some(index) = self.trust_index(lease.worker_id) else {
            return Err(PoolError::UnknownWorker);
        };
        let Some(worker) = self.workers.get(index) else {
            return Err(PoolError::UnknownWorker);
        };
        Ok(sign_cancel_notice(
            &worker.auth_key,
            lease.lease_id,
            lease.request_id,
            lease.job_id,
            lease.worker_id,
            issued_at_tick,
            reason,
        ))
    }

    fn transition_expire(&mut self, lease_index: usize) -> Result<LeaseTransition, PoolError> {
        let Some(lease) = self.leases.get(lease_index).cloned() else {
            return Err(PoolError::LeaseNotFound);
        };
        if lease.status != LeaseStatus::Active {
            return Err(inactive_error(lease.status));
        }
        let elapsed = lease.expires_at_tick.saturating_sub(lease.granted_at_tick);
        let energy = self.failure_energy_for(&lease, elapsed, false)?;
        let notice =
            self.cancel_notice_for(&lease, lease.expires_at_tick, CancelReason::LeaseExpired)?;
        let snapshot = self.account_failed(
            lease_index,
            LeaseStatus::Expired,
            lease.expires_at_tick,
            energy,
        )?;
        Ok(LeaseTransition {
            lease: snapshot,
            energy,
            cancel_notice: Some(notice),
        })
    }

    /// Renew an active bounded lease. Heartbeats may extend expiry only up to the hard cap
    /// (granted + max_lease_ticks, job deadline, grant expiry) and the renewal limit.
    pub fn heartbeat(
        &mut self,
        lease_id: LeaseId,
        now_tick: u64,
        extend_ticks: u64,
    ) -> Result<LeaseSnapshot, PoolError> {
        let Some(index) = self
            .leases
            .iter()
            .position(|lease| lease.lease_id == lease_id)
        else {
            return Err(PoolError::LeaseNotFound);
        };
        let Some(lease) = self.leases.get(index).cloned() else {
            return Err(PoolError::LeaseNotFound);
        };
        if lease.status != LeaseStatus::Active {
            return Err(inactive_error(lease.status));
        }
        if now_tick < lease.granted_at_tick || now_tick < lease.last_heartbeat_tick {
            return Err(PoolError::TimeRegression);
        }
        if now_tick >= lease.expires_at_tick {
            let _transition = self.transition_expire(index)?;
            return Err(PoolError::LeaseExpired);
        }
        if extend_ticks == 0 {
            return Err(PoolError::InvalidRenewal);
        }
        if extend_ticks > self.config.max_lease_ticks {
            return Err(PoolError::LeaseBoundExceeded);
        }
        if lease.renew_count >= self.config.max_renewals {
            return Err(PoolError::RenewalLimitExceeded);
        }
        let requested = lease
            .expires_at_tick
            .checked_add(extend_ticks)
            .ok_or(PoolError::ArithmeticOverflow)?;
        let new_expiry = requested.min(lease.hard_expires_at_tick);
        if new_expiry <= lease.expires_at_tick {
            return Err(PoolError::LeaseBoundExceeded);
        }
        let Some(record) = self.leases.get_mut(index) else {
            return Err(PoolError::LeaseNotFound);
        };
        record.expires_at_tick = new_expiry;
        record.last_heartbeat_tick = now_tick;
        record.renew_count += 1;
        Ok(lease_snapshot(record))
    }

    /// Sweep every active lease whose half-open validity interval `[granted, expires)` has ended.
    pub fn sweep_expired(&mut self, now_tick: u64) -> Result<SweepReport, PoolError> {
        let mut indices: Vec<usize> = self
            .leases
            .iter()
            .enumerate()
            .filter(|(_, lease)| {
                lease.status == LeaseStatus::Active && now_tick >= lease.expires_at_tick
            })
            .map(|(index, _)| index)
            .collect();
        indices.sort_by_key(|index| self.leases.get(*index).map_or(0, |lease| lease.lease_id));
        let mut expired = Vec::with_capacity(indices.len());
        let mut totals = EnergyTotals::default();
        for index in indices {
            let transition = self.transition_expire(index)?;
            totals.add(&transition.energy)?;
            expired.push(transition);
        }
        Ok(SweepReport {
            now_tick,
            expired,
            failed_energy_uj: totals.total_uj,
        })
    }

    /// Cancel an active lease before expiry, recording failed-attempt energy through `now_tick`
    /// (upload bytes and partial remote progress, no download) and signing a cancel notice.
    pub fn cancel_lease(
        &mut self,
        lease_id: LeaseId,
        now_tick: u64,
        reason: CancelReason,
    ) -> Result<LeaseTransition, PoolError> {
        let Some(index) = self
            .leases
            .iter()
            .position(|lease| lease.lease_id == lease_id)
        else {
            return Err(PoolError::LeaseNotFound);
        };
        let Some(lease) = self.leases.get(index).cloned() else {
            return Err(PoolError::LeaseNotFound);
        };
        if lease.status != LeaseStatus::Active {
            return Err(inactive_error(lease.status));
        }
        if now_tick < lease.granted_at_tick {
            return Err(PoolError::TimeRegression);
        }
        if now_tick >= lease.expires_at_tick {
            let _transition = self.transition_expire(index)?;
            return Err(PoolError::LeaseExpired);
        }
        let elapsed = now_tick.saturating_sub(lease.granted_at_tick);
        let energy = self.failure_energy_for(&lease, elapsed, false)?;
        let notice = self.cancel_notice_for(&lease, now_tick, reason)?;
        let snapshot = self.account_failed(index, LeaseStatus::Cancelled, now_tick, energy)?;
        Ok(LeaseTransition {
            lease: snapshot,
            energy,
            cancel_notice: Some(notice),
        })
    }

    /// Revoke trust in a worker. All active leases assigned to that worker are revoked (or
    /// expired if their expiry already passed), other workers are unaffected, and future dispatch
    /// and results fail closed. Idempotent if already revoked.
    pub fn revoke_worker(
        &mut self,
        worker_id: WorkerId,
        now_tick: u64,
    ) -> Result<RevocationReport, PoolError> {
        let Some(trust_index) = self.trust_index(worker_id) else {
            return Err(PoolError::UnknownWorker);
        };
        let Some(worker) = self.workers.get(trust_index) else {
            return Err(PoolError::UnknownWorker);
        };
        if worker.revoked {
            return Ok(RevocationReport {
                worker_id,
                already_revoked: true,
                transitions: Vec::new(),
            });
        }
        let mut indices: Vec<usize> = self
            .leases
            .iter()
            .enumerate()
            .filter(|(_, lease)| {
                lease.status == LeaseStatus::Active && lease.worker_id == worker_id
            })
            .map(|(index, _)| index)
            .collect();
        indices.sort_by_key(|index| self.leases.get(*index).map_or(0, |lease| lease.lease_id));
        for index in &indices {
            if let Some(lease) = self.leases.get(*index)
                && now_tick < lease.granted_at_tick
            {
                return Err(PoolError::TimeRegression);
            }
        }
        if let Some(worker) = self.workers.get_mut(trust_index) {
            worker.revoked = true;
        }
        let mut transitions = Vec::with_capacity(indices.len());
        for index in indices {
            let Some(lease) = self.leases.get(index).cloned() else {
                continue;
            };
            if now_tick >= lease.expires_at_tick {
                transitions.push(self.transition_expire(index)?);
            } else {
                let elapsed = now_tick.saturating_sub(lease.granted_at_tick);
                let energy = self.failure_energy_for(&lease, elapsed, false)?;
                let notice =
                    self.cancel_notice_for(&lease, now_tick, CancelReason::WorkerRevoked)?;
                let snapshot =
                    self.account_failed(index, LeaseStatus::Revoked, now_tick, energy)?;
                transitions.push(LeaseTransition {
                    lease: snapshot,
                    energy,
                    cancel_notice: Some(notice),
                });
            }
        }
        Ok(RevocationReport {
            worker_id,
            already_revoked: false,
            transitions,
        })
    }

    /// Revoke a data-release grant. Active leases bound to the grant are revoked/expired and new
    /// dispatch using the grant is denied. Idempotent if already revoked.
    pub fn revoke_data_release(
        &mut self,
        grant_id: GrantId,
        now_tick: u64,
    ) -> Result<GrantRevocationReport, PoolError> {
        let Some(grant_index) = self
            .grants
            .iter()
            .position(|record| record.grant.grant_id == grant_id)
        else {
            return Err(PoolError::DataReleaseMissing);
        };
        let Some(record) = self.grants.get(grant_index) else {
            return Err(PoolError::DataReleaseMissing);
        };
        if record.revoked {
            return Ok(GrantRevocationReport {
                grant_id,
                already_revoked: true,
                transitions: Vec::new(),
            });
        }
        let mut indices: Vec<usize> = self
            .leases
            .iter()
            .enumerate()
            .filter(|(_, lease)| lease.status == LeaseStatus::Active && lease.grant_id == grant_id)
            .map(|(index, _)| index)
            .collect();
        indices.sort_by_key(|index| self.leases.get(*index).map_or(0, |lease| lease.lease_id));
        for index in &indices {
            if let Some(lease) = self.leases.get(*index)
                && now_tick < lease.granted_at_tick
            {
                return Err(PoolError::TimeRegression);
            }
        }
        if let Some(record) = self.grants.get_mut(grant_index) {
            record.revoked = true;
        }
        let mut transitions = Vec::with_capacity(indices.len());
        for index in indices {
            let Some(lease) = self.leases.get(index).cloned() else {
                continue;
            };
            if now_tick >= lease.expires_at_tick {
                transitions.push(self.transition_expire(index)?);
            } else {
                let elapsed = now_tick.saturating_sub(lease.granted_at_tick);
                let energy = self.failure_energy_for(&lease, elapsed, false)?;
                let notice =
                    self.cancel_notice_for(&lease, now_tick, CancelReason::DataReleaseRevoked)?;
                let snapshot =
                    self.account_failed(index, LeaseStatus::Revoked, now_tick, energy)?;
                transitions.push(LeaseTransition {
                    lease: snapshot,
                    energy,
                    cancel_notice: Some(notice),
                });
            }
        }
        Ok(GrantRevocationReport {
            grant_id,
            already_revoked: false,
            transitions,
        })
    }

    fn reject_result(
        &mut self,
        lease_index: usize,
        now_tick: u64,
        finished_at_tick: u64,
    ) -> Result<(), PoolError> {
        let Some(lease) = self.leases.get(lease_index).cloned() else {
            return Err(PoolError::LeaseNotFound);
        };
        let elapsed = finished_at_tick
            .saturating_sub(lease.granted_at_tick)
            .min(lease.expires_at_tick.saturating_sub(lease.granted_at_tick));
        let energy = self.failure_energy_for(&lease, elapsed, true)?;
        let _snapshot =
            self.account_failed(lease_index, LeaseStatus::Rejected, now_tick, energy)?;
        Ok(())
    }

    /// Verify a signed result against authentication, lease binding, timing, output digest and
    /// quality floor, then accept it or terminally reject with failed-attempt accounting.
    ///
    /// Authentication failure and result/lease mismatches do not terminate an active lease.
    pub fn complete_job(
        &mut self,
        signed: &SignedResult,
        now_tick: u64,
    ) -> Result<CompletionReceipt, PoolError> {
        let result = &signed.result;
        let Some(trust_index) = self.trust_index(result.worker_id) else {
            return Err(PoolError::UnknownWorker);
        };
        let Some(trusted) = self.workers.get(trust_index) else {
            return Err(PoolError::UnknownWorker);
        };
        let auth_key = trusted.auth_key;
        let profile = trusted.descriptor.profile;
        if !constant_time_eq(&result_mac(&auth_key, result), &signed.mac) {
            return Err(PoolError::AuthenticationFailed);
        }
        if result.protocol_version != PROTOCOL_VERSION {
            return Err(PoolError::ResultMismatch);
        }
        let Some(lease_index) = self
            .leases
            .iter()
            .position(|lease| lease.lease_id == result.lease_id)
        else {
            return Err(PoolError::LeaseNotFound);
        };
        let Some(lease) = self.leases.get(lease_index).cloned() else {
            return Err(PoolError::LeaseNotFound);
        };
        let bound = lease.request_id == result.request_id
            && lease.job_id == result.job_id
            && lease.worker_id == result.worker_id
            && lease.input_scope_digest == result.input_scope_digest
            && lease.work_units == result.work_units_completed
            && lease.output_bytes == result.output_bytes;
        if !bound {
            return Err(PoolError::ResultMismatch);
        }
        if lease.status != LeaseStatus::Active {
            return Err(inactive_error(lease.status));
        }
        if now_tick < lease.granted_at_tick {
            return Err(PoolError::TimeRegression);
        }
        if now_tick >= lease.expires_at_tick {
            let _transition = self.transition_expire(lease_index)?;
            return Err(PoolError::LeaseExpired);
        }
        if result.finished_at_tick < lease.granted_at_tick || result.finished_at_tick > now_tick {
            return Err(PoolError::TimeRegression);
        }
        let earliest = lease
            .granted_at_tick
            .checked_add(lease.required_ticks)
            .ok_or(PoolError::ArithmeticOverflow)?;
        if result.finished_at_tick < earliest {
            self.reject_result(lease_index, now_tick, result.finished_at_tick)?;
            return Err(PoolError::ResultTooEarly);
        }
        if !constant_time_eq(&lease.expected_output_digest, &result.output_digest) {
            self.reject_result(lease_index, now_tick, result.finished_at_tick)?;
            return Err(PoolError::ResultVerificationFailed);
        }
        if result.quality_bps < lease.quality_floor_bps {
            self.reject_result(lease_index, now_tick, result.finished_at_tick)?;
            return Err(PoolError::QualityBelowFloor);
        }
        if result.quality_bps > profile.quality_bps || result.quality_bps > 10_000 {
            self.reject_result(lease_index, now_tick, result.finished_at_tick)?;
            return Err(PoolError::ResultVerificationFailed);
        }
        let elapsed = result
            .finished_at_tick
            .saturating_sub(lease.granted_at_tick);
        let attempt = AttemptEnergy {
            local: self.config.local,
            worker: profile,
            wan_nj_per_byte: self.config.wan_nj_per_byte,
            work_units: lease.work_units,
            required_ticks: lease.required_ticks,
            input_bytes: u64::from(lease.input_bytes),
            output_bytes: u64::from(lease.output_bytes),
        };
        let energy = attempt.success(elapsed)?;
        let _snapshot = self.account_completed(lease_index, now_tick, energy)?;
        Ok(CompletionReceipt {
            lease_id: lease.lease_id,
            job_id: lease.job_id,
            worker_id: lease.worker_id,
            output_digest: result.output_digest,
            quality_bps: result.quality_bps,
            energy,
            accepted_at_tick: now_tick,
        })
    }

    /// Verify structural, lease-bound, grant-usage and ledger invariants. Intended to be called
    /// on settled state (between protocol operations).
    pub fn verify_invariants(&self) -> Result<(), PoolError> {
        if self.workers.len() > self.config.max_workers
            || self.grants.len() > self.config.max_grants
            || self.leases.len() > self.config.max_leases
            || self.active_lease_count() > self.config.max_active_leases
        {
            return Err(PoolError::InvariantViolation);
        }
        for (index, worker) in self.workers.iter().enumerate() {
            if self.workers[..index]
                .iter()
                .any(|earlier| earlier.descriptor.worker_id == worker.descriptor.worker_id)
            {
                return Err(PoolError::InvariantViolation);
            }
        }
        for (index, grant) in self.grants.iter().enumerate() {
            if self.grants[..index]
                .iter()
                .any(|earlier| earlier.grant.grant_id == grant.grant.grant_id)
            {
                return Err(PoolError::InvariantViolation);
            }
            if grant.remaining_uses > grant.grant.uses {
                return Err(PoolError::InvariantViolation);
            }
            let lease_count = self
                .leases
                .iter()
                .filter(|lease| lease.grant_id == grant.grant.grant_id)
                .count();
            let consumed = u64::from(grant.grant.uses - grant.remaining_uses);
            if u64::try_from(lease_count).map_err(|_| PoolError::InvariantViolation)? != consumed {
                return Err(PoolError::InvariantViolation);
            }
        }
        let mut accepted_energy = EnergyTotals::default();
        let mut failed_energy = EnergyTotals::default();
        let mut completed_count: u64 = 0;
        let mut cancelled_count: u64 = 0;
        let mut expired_count: u64 = 0;
        let mut revoked_count: u64 = 0;
        let mut rejected_count: u64 = 0;
        let mut active_count: u64 = 0;
        for (index, lease) in self.leases.iter().enumerate() {
            if self.leases[..index]
                .iter()
                .any(|earlier| earlier.lease_id == lease.lease_id)
            {
                return Err(PoolError::InvariantViolation);
            }
            if lease.lease_id >= self.next_lease_id || lease.request_id >= self.next_request_id {
                return Err(PoolError::InvariantViolation);
            }
            if self.trust_index(lease.worker_id).is_none()
                || !self
                    .grants
                    .iter()
                    .any(|grant| grant.grant.grant_id == lease.grant_id)
            {
                return Err(PoolError::InvariantViolation);
            }
            if lease.expires_at_tick <= lease.granted_at_tick
                || lease.expires_at_tick > lease.hard_expires_at_tick
                || lease.hard_expires_at_tick > lease.deadline_tick
                || lease.hard_expires_at_tick > lease.grant_expires_at_tick
            {
                return Err(PoolError::InvariantViolation);
            }
            let max_expiry = lease
                .granted_at_tick
                .checked_add(self.config.max_lease_ticks)
                .ok_or(PoolError::InvariantViolation)?;
            if lease.hard_expires_at_tick > max_expiry
                || lease.last_heartbeat_tick < lease.granted_at_tick
                || lease.last_heartbeat_tick > lease.expires_at_tick
                || lease.renew_count > self.config.max_renewals
            {
                return Err(PoolError::InvariantViolation);
            }
            match lease.status {
                LeaseStatus::Active => {
                    active_count =
                        add_u64(active_count, 1).map_err(|_| PoolError::InvariantViolation)?;
                    if lease.energy.is_some() || lease.ended_at_tick.is_some() {
                        return Err(PoolError::InvariantViolation);
                    }
                    if let Some(worker_index) = self.trust_index(lease.worker_id) {
                        let Some(worker) = self.workers.get(worker_index) else {
                            return Err(PoolError::InvariantViolation);
                        };
                        if worker.revoked {
                            return Err(PoolError::InvariantViolation);
                        }
                    }
                    let grant_revoked = self
                        .grants
                        .iter()
                        .find(|grant| grant.grant.grant_id == lease.grant_id)
                        .is_none_or(|grant| grant.revoked);
                    if grant_revoked {
                        return Err(PoolError::InvariantViolation);
                    }
                }
                LeaseStatus::Completed => {
                    completed_count =
                        add_u64(completed_count, 1).map_err(|_| PoolError::InvariantViolation)?;
                }
                LeaseStatus::Cancelled => {
                    cancelled_count =
                        add_u64(cancelled_count, 1).map_err(|_| PoolError::InvariantViolation)?;
                }
                LeaseStatus::Expired => {
                    expired_count =
                        add_u64(expired_count, 1).map_err(|_| PoolError::InvariantViolation)?;
                }
                LeaseStatus::Revoked => {
                    revoked_count =
                        add_u64(revoked_count, 1).map_err(|_| PoolError::InvariantViolation)?;
                }
                LeaseStatus::Rejected => {
                    rejected_count =
                        add_u64(rejected_count, 1).map_err(|_| PoolError::InvariantViolation)?;
                }
            }
            if lease.status == LeaseStatus::Active {
                continue;
            }
            let Some(energy) = lease.energy else {
                return Err(PoolError::InvariantViolation);
            };
            if lease.ended_at_tick.is_none() || energy.component_sum() != Some(energy.total_uj) {
                return Err(PoolError::InvariantViolation);
            }
            if lease.status == LeaseStatus::Completed {
                accepted_energy
                    .add(&energy)
                    .map_err(|_| PoolError::InvariantViolation)?;
            } else {
                failed_energy
                    .add(&energy)
                    .map_err(|_| PoolError::InvariantViolation)?;
            }
        }
        if completed_count != self.ledger.accepted_results
            || cancelled_count != self.ledger.cancelled_leases
            || expired_count != self.ledger.expired_leases
            || revoked_count != self.ledger.revoked_leases
            || rejected_count != self.ledger.rejected_results
        {
            return Err(PoolError::InvariantViolation);
        }
        let failed_sum = cancelled_count
            .checked_add(expired_count)
            .and_then(|value| value.checked_add(revoked_count))
            .and_then(|value| value.checked_add(rejected_count))
            .ok_or(PoolError::InvariantViolation)?;
        let dispatch_count =
            u64::try_from(self.leases.len()).map_err(|_| PoolError::InvariantViolation)?;
        let active_count_actual =
            u64::try_from(self.active_lease_count()).map_err(|_| PoolError::InvariantViolation)?;
        if failed_sum != self.ledger.failed_attempts
            || dispatch_count != self.ledger.dispatches
            || active_count != active_count_actual
        {
            return Err(PoolError::InvariantViolation);
        }
        if accepted_energy != self.ledger.accepted_energy
            || failed_energy != self.ledger.failed_energy
            || accepted_energy.component_sum() != Some(accepted_energy.total_uj)
            || failed_energy.component_sum() != Some(failed_energy.total_uj)
        {
            return Err(PoolError::InvariantViolation);
        }
        let mut expected_total = accepted_energy;
        expected_total
            .add_totals(&failed_energy)
            .map_err(|_| PoolError::InvariantViolation)?;
        if expected_total != self.ledger.total_energy
            || expected_total.component_sum() != Some(expected_total.total_uj)
        {
            return Err(PoolError::InvariantViolation);
        }
        Ok(())
    }
}
