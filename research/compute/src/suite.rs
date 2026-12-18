//! Frozen declared suite, simulated delegation runner and energy comparison report.
//!
//! The report compares local-only execution with delegation policy using deterministic modeled
//! estimates only. Physical multi-machine/energy measurement is **blocked**; no field in this
//! module can report a physical energy pass.

use crate::auth::AuthKey;
use crate::error::PoolError;
use crate::model::{
    DataClass, EnergyTotals, InputItem, JobId, LocalReason, PoolConfig, Purpose,
    REQUIRED_ENERGY_REDUCTION_BPS, WorkerDescriptor, WorkerId, WorkerPermissions, WorkerProfile,
    Workload, WorkloadKind, WorkloadSpec, add_u64, compute_scope_digest, fixture_auth_key,
    scope_inputs, sha256_digest,
};
use crate::pool::{ComputePool, DataReleaseGrant, DelegationDecision};
use crate::protocol::SimulatedWorker;
use crate::sha256::{Sha256, hex_encode};

pub const SUITE_NAME: &str = "auxos-pool-frozen-suite-v1";
pub const SUITE_VERSION: u16 = 1;
pub const PRIMARY_WORKER_ID: WorkerId = 1;
pub const ACCELERATED_WORKER_ID: WorkerId = 2;

const GRANT_BASE: u64 = 1_000_000;
const GRANT_LIFETIME_TICKS: u64 = 10_000;

/// Physical energy measurement status. Only `Blocked` is representable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalMeasurement {
    Blocked,
}

impl PhysicalMeasurement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
        }
    }
}

/// Qualification status of this software model. Only `Simulated` is representable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qualification {
    Simulated,
}

impl Qualification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Simulated => "simulated",
        }
    }
}

/// One declared frozen-suite workload and its policy inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteCase {
    pub job_id: JobId,
    pub name: &'static str,
    pub workload: Workload,
    pub selected_input_ids: Vec<u16>,
    pub arrival_tick: u64,
    pub release_to_workers: bool,
    pub simulate_expiry_retry: bool,
}

/// Frozen suite definition plus its canonical SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteDefinition {
    pub name: &'static str,
    pub version: u16,
    pub cases: Vec<SuiteCase>,
    pub digest: [u8; 32],
}

impl SuiteDefinition {
    pub fn digest_hex(&self) -> String {
        hex_encode(&self.digest)
    }
}

/// How one frozen-suite case was executed in the delegated arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaseMode {
    Local { reason: LocalReason },
    Delegated { worker_id: WorkerId },
    DelegatedExpiredThenLocal { worker_id: WorkerId },
}

/// Per-case comparison row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteCaseReport {
    pub job_id: JobId,
    pub name: &'static str,
    pub mode: CaseMode,
    pub local_energy_uj: u64,
    pub local_quality_bps: u16,
    pub delegated_energy_uj: u64,
    pub delegated_quality_bps: u16,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub failed_attempts: u32,
    pub failed_energy_uj: u64,
    pub accepted: bool,
}

/// Aggregate report for one arm (local-only or delegated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteArmReport {
    pub accepted_tasks: u32,
    pub failed_attempts: u32,
    pub median_energy_uj: u64,
    pub total_energy_uj: u64,
    pub min_quality_bps: u16,
    pub median_quality_bps: u16,
    pub energy: EnergyTotals,
}

/// Frozen suite comparison report with explicit simulation/blocker labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteReport {
    pub suite_name: &'static str,
    pub suite_version: u16,
    pub suite_digest: [u8; 32],
    pub qualification: Qualification,
    pub physical_measurement: PhysicalMeasurement,
    /// Always `None`: physical energy cannot be measured in this environment.
    pub physical_energy_target_met: Option<bool>,
    pub required_energy_reduction_bps: u32,
    pub estimated_energy_reduction_bps: u32,
    pub estimated_energy_target_met: bool,
    pub quality_maintained: bool,
    pub estimated_pass: bool,
    pub local_only: SuiteArmReport,
    pub delegated: SuiteArmReport,
    pub cases: Vec<SuiteCaseReport>,
}

impl SuiteReport {
    pub fn suite_digest_hex(&self) -> String {
        hex_encode(&self.suite_digest)
    }

    /// Deterministic one-line drill summary for tests and README evidence.
    pub fn drill_line(&self) -> String {
        let delegated_tasks = self
            .cases
            .iter()
            .filter(|case| {
                matches!(
                    case.mode,
                    CaseMode::Delegated { .. } | CaseMode::DelegatedExpiredThenLocal { .. }
                )
            })
            .count();
        let local_tasks = self.cases.len().saturating_sub(delegated_tasks);
        let status = if self.estimated_pass {
            "pass_simulated"
        } else {
            "fail_simulated"
        };
        format!(
            "POOL_DRILL status={} estimated_energy_reduction_bps={} required_reduction_bps={} median_local_energy_uj={} median_delegated_energy_uj={} quality_maintained={} delegated_tasks={} local_tasks={} failed_attempts={} transfer_bytes={} physical_energy={} physical_measurement={} qualification={} suite_sha256={}",
            status,
            self.estimated_energy_reduction_bps,
            self.required_energy_reduction_bps,
            self.local_only.median_energy_uj,
            self.delegated.median_energy_uj,
            self.quality_maintained,
            delegated_tasks,
            local_tasks,
            self.delegated.failed_attempts,
            self.delegated.energy.transfer_bytes(),
            self.physical_measurement.as_str(),
            self.physical_measurement.as_str(),
            self.qualification.as_str(),
            self.suite_digest_hex(),
        )
    }
}

fn deterministic_bytes(job_id: JobId, tag: &str, len: u32) -> Vec<u8> {
    let capacity = usize::try_from(len).unwrap_or_default();
    let mut out = Vec::with_capacity(capacity);
    let mut counter: u64 = 0;
    while out.len() < capacity {
        let mut input = Vec::with_capacity(64);
        input.extend_from_slice(b"auxos.pool.suite.input.v1");
        input.extend_from_slice(&job_id.to_be_bytes());
        input.extend_from_slice(tag.as_bytes());
        input.extend_from_slice(&counter.to_be_bytes());
        let block = sha256_digest(&input);
        let remaining = capacity - out.len();
        let take = remaining.min(block.len());
        out.extend_from_slice(&block[..take]);
        counter = counter.saturating_add(1);
    }
    out
}

fn secret_bytes(job_id: JobId) -> Vec<u8> {
    let mut bytes = b"LOCAL-ONLY-SECRET-DO-NOT-RELEASE:".to_vec();
    let filler = deterministic_bytes(job_id, "unselected-secret", 128);
    bytes.extend_from_slice(&filler);
    bytes
}

#[derive(Debug, Clone, Copy)]
struct CaseSeed {
    job_id: JobId,
    name: &'static str,
    kind: WorkloadKind,
    model_version: u32,
    work_units: u32,
    input_bytes: u32,
    output_bytes: u32,
    quality_floor_bps: u16,
    deadline_ticks: u64,
    data_class: DataClass,
    purpose: Purpose,
    release_to_workers: bool,
    simulate_expiry_retry: bool,
}

const CASE_SEEDS: [CaseSeed; 12] = [
    CaseSeed {
        job_id: 101,
        name: "batch_medium",
        kind: WorkloadKind::BatchCompute,
        model_version: 3,
        work_units: 32,
        input_bytes: 4_096,
        output_bytes: 2_048,
        quality_floor_bps: 9_850,
        deadline_ticks: 300,
        data_class: DataClass::Internal,
        purpose: Purpose::BatchCompute,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 102,
        name: "batch_large",
        kind: WorkloadKind::BatchCompute,
        model_version: 3,
        work_units: 64,
        input_bytes: 8_192,
        output_bytes: 4_096,
        quality_floor_bps: 9_850,
        deadline_ticks: 400,
        data_class: DataClass::Internal,
        purpose: Purpose::BatchCompute,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 103,
        name: "inference_small",
        kind: WorkloadKind::Inference,
        model_version: 4,
        work_units: 12,
        input_bytes: 2_048,
        output_bytes: 1_024,
        quality_floor_bps: 9_900,
        deadline_ticks: 150,
        data_class: DataClass::Public,
        purpose: Purpose::Inference,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 104,
        name: "inference_large",
        kind: WorkloadKind::Inference,
        model_version: 4,
        work_units: 80,
        input_bytes: 8_192,
        output_bytes: 4_096,
        quality_floor_bps: 9_900,
        deadline_ticks: 300,
        data_class: DataClass::Internal,
        purpose: Purpose::Inference,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 105,
        name: "render_medium",
        kind: WorkloadKind::Render,
        model_version: 2,
        work_units: 48,
        input_bytes: 4_096,
        output_bytes: 4_096,
        quality_floor_bps: 9_850,
        deadline_ticks: 250,
        data_class: DataClass::Public,
        purpose: Purpose::Render,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 106,
        name: "render_large",
        kind: WorkloadKind::Render,
        model_version: 2,
        work_units: 72,
        input_bytes: 6_144,
        output_bytes: 4_096,
        quality_floor_bps: 9_850,
        deadline_ticks: 350,
        data_class: DataClass::Internal,
        purpose: Purpose::Render,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 107,
        name: "inference_expiry_retry",
        kind: WorkloadKind::Inference,
        model_version: 4,
        work_units: 24,
        input_bytes: 3_072,
        output_bytes: 1_536,
        quality_floor_bps: 9_900,
        deadline_ticks: 400,
        data_class: DataClass::Public,
        purpose: Purpose::Inference,
        release_to_workers: true,
        simulate_expiry_retry: true,
    },
    CaseSeed {
        job_id: 108,
        name: "batch_small",
        kind: WorkloadKind::BatchCompute,
        model_version: 3,
        work_units: 18,
        input_bytes: 2_048,
        output_bytes: 1_024,
        quality_floor_bps: 9_850,
        deadline_ticks: 180,
        data_class: DataClass::Public,
        purpose: Purpose::BatchCompute,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 109,
        name: "no_release_grant",
        kind: WorkloadKind::Inference,
        model_version: 4,
        work_units: 30,
        input_bytes: 4_096,
        output_bytes: 2_048,
        quality_floor_bps: 9_850,
        deadline_ticks: 250,
        data_class: DataClass::Internal,
        purpose: Purpose::Inference,
        release_to_workers: false,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 110,
        name: "tight_deadline",
        kind: WorkloadKind::BatchCompute,
        model_version: 3,
        work_units: 20,
        input_bytes: 2_048,
        output_bytes: 1_024,
        quality_floor_bps: 9_850,
        deadline_ticks: 22,
        data_class: DataClass::Public,
        purpose: Purpose::BatchCompute,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 111,
        name: "transfer_heavy",
        kind: WorkloadKind::BatchCompute,
        model_version: 3,
        work_units: 6,
        input_bytes: 204_800,
        output_bytes: 32_768,
        quality_floor_bps: 9_850,
        deadline_ticks: 300,
        data_class: DataClass::Public,
        purpose: Purpose::BatchCompute,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
    CaseSeed {
        job_id: 112,
        name: "local_only_kind",
        kind: WorkloadKind::LocalOnly,
        model_version: 1,
        work_units: 24,
        input_bytes: 1_024,
        output_bytes: 512,
        quality_floor_bps: 9_850,
        deadline_ticks: 200,
        data_class: DataClass::Public,
        purpose: Purpose::Analysis,
        release_to_workers: true,
        simulate_expiry_retry: false,
    },
];

fn make_case(index: u64, seed: CaseSeed) -> SuiteCase {
    let arrival_tick = 1_000 + index * 1_000;
    let payload = deterministic_bytes(seed.job_id, "selected-payload", seed.input_bytes);
    let workload = Workload {
        job_id: seed.job_id,
        spec: WorkloadSpec {
            kind: seed.kind,
            model_version: seed.model_version,
            work_units: seed.work_units,
            output_bytes: seed.output_bytes,
            quality_floor_bps: seed.quality_floor_bps,
            deadline_tick: arrival_tick.saturating_add(seed.deadline_ticks),
            data_class: seed.data_class,
            purpose: seed.purpose,
        },
        inputs: vec![
            InputItem {
                id: 1,
                releasable: true,
                bytes: payload,
            },
            InputItem {
                id: 2,
                releasable: false,
                bytes: secret_bytes(seed.job_id),
            },
        ],
    };
    SuiteCase {
        job_id: seed.job_id,
        name: seed.name,
        workload,
        selected_input_ids: vec![1],
        arrival_tick,
        release_to_workers: seed.release_to_workers,
        simulate_expiry_retry: seed.simulate_expiry_retry,
    }
}

fn suite_cases() -> Vec<SuiteCase> {
    CASE_SEEDS
        .iter()
        .enumerate()
        .map(|(index, seed)| make_case(u64::try_from(index).unwrap_or(0), *seed))
        .collect()
}

fn compute_suite_digest(cases: &[SuiteCase]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.pool.frozen_suite.v1");
    hasher.update(&SUITE_VERSION.to_be_bytes());
    hasher.update(&(SUITE_NAME.len() as u64).to_be_bytes());
    hasher.update(SUITE_NAME.as_bytes());
    hasher.update(&(cases.len() as u64).to_be_bytes());
    for case in cases {
        hasher.update(&case.job_id.to_be_bytes());
        hasher.update(&(case.name.len() as u64).to_be_bytes());
        hasher.update(case.name.as_bytes());
        hasher.update(&case.arrival_tick.to_be_bytes());
        hasher.update(&[u8::from(case.release_to_workers)]);
        hasher.update(&[u8::from(case.simulate_expiry_retry)]);
        hasher.update(&(case.selected_input_ids.len() as u64).to_be_bytes());
        for id in &case.selected_input_ids {
            hasher.update(&id.to_be_bytes());
        }
        hasher.update(&[case.workload.spec.kind.code()]);
        hasher.update(&case.workload.spec.model_version.to_be_bytes());
        hasher.update(&case.workload.spec.work_units.to_be_bytes());
        hasher.update(&case.workload.spec.output_bytes.to_be_bytes());
        hasher.update(&case.workload.spec.quality_floor_bps.to_be_bytes());
        hasher.update(&case.workload.spec.deadline_tick.to_be_bytes());
        hasher.update(&[case.workload.spec.data_class.code()]);
        hasher.update(&[case.workload.spec.purpose.code()]);
        hasher.update(&(case.workload.inputs.len() as u64).to_be_bytes());
        for input in &case.workload.inputs {
            hasher.update(&input.id.to_be_bytes());
            hasher.update(&[u8::from(input.releasable)]);
            hasher.update(&(input.bytes.len() as u64).to_be_bytes());
            hasher.update(&input.bytes);
        }
    }
    hasher.finalize()
}

/// The frozen declared suite. Deterministic bytes and fields; digest pinned in tests and README.
pub fn frozen_suite() -> SuiteDefinition {
    let cases = suite_cases();
    let digest = compute_suite_digest(&cases);
    SuiteDefinition {
        name: SUITE_NAME,
        version: SUITE_VERSION,
        cases,
        digest,
    }
}

pub fn frozen_suite_sha256() -> [u8; 32] {
    frozen_suite().digest
}

/// Declared fixture worker descriptors and deterministic fixture keys.
pub fn frozen_suite_workers() -> Vec<(WorkerDescriptor, AuthKey)> {
    let primary = WorkerDescriptor {
        worker_id: PRIMARY_WORKER_ID,
        profile: WorkerProfile {
            compute_uj_per_unit: 240,
            ticks_per_unit: 1,
            setup_ticks: 8,
            standby_mw: 60,
            transfer_nj_per_byte: 14,
            quality_bps: 9_960,
        },
        permissions: WorkerPermissions {
            allowed_kinds: vec![
                WorkloadKind::BatchCompute,
                WorkloadKind::Inference,
                WorkloadKind::Render,
            ],
            max_data_class: DataClass::Internal,
            max_input_bytes: 262_144,
            max_output_bytes: 65_536,
            max_work_units: 500,
        },
    };
    let accelerated = WorkerDescriptor {
        worker_id: ACCELERATED_WORKER_ID,
        profile: WorkerProfile {
            compute_uj_per_unit: 120,
            ticks_per_unit: 1,
            setup_ticks: 12,
            standby_mw: 120,
            transfer_nj_per_byte: 16,
            quality_bps: 9_970,
        },
        permissions: WorkerPermissions {
            allowed_kinds: vec![WorkloadKind::Inference, WorkloadKind::Render],
            max_data_class: DataClass::Internal,
            max_input_bytes: 262_144,
            max_output_bytes: 65_536,
            max_work_units: 500,
        },
    };
    vec![
        (primary, fixture_auth_key("auxos-pool-worker-1")),
        (accelerated, fixture_auth_key("auxos-pool-worker-2")),
    ]
}

fn median_u64(values: &[u64]) -> Result<u64, PoolError> {
    if values.is_empty() {
        return Err(PoolError::InvariantViolation);
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted
            .get(middle)
            .copied()
            .ok_or(PoolError::InvariantViolation)
    } else {
        let lower = sorted
            .get(middle - 1)
            .copied()
            .ok_or(PoolError::InvariantViolation)?;
        let upper = sorted
            .get(middle)
            .copied()
            .ok_or(PoolError::InvariantViolation)?;
        let sum = u128::from(lower) + u128::from(upper);
        let average = sum / 2;
        u64::try_from(average).map_err(|_| PoolError::ArithmeticOverflow)
    }
}

fn median_u16(values: &[u16]) -> Result<u16, PoolError> {
    let widened: Vec<u64> = values.iter().map(|value| u64::from(*value)).collect();
    let median = median_u64(&widened)?;
    u16::try_from(median).map_err(|_| PoolError::ArithmeticOverflow)
}

fn min_u16(values: &[u16]) -> Result<u16, PoolError> {
    values
        .iter()
        .copied()
        .min()
        .ok_or(PoolError::InvariantViolation)
}

fn reduction_bps(local_median: u64, delegated_median: u64) -> Result<u32, PoolError> {
    if local_median == 0 {
        return Ok(0);
    }
    let saved = local_median.saturating_sub(delegated_median);
    let numerator = u128::from(saved)
        .checked_mul(10_000)
        .ok_or(PoolError::ArithmeticOverflow)?;
    let ratio = numerator / u128::from(local_median);
    u32::try_from(ratio).map_err(|_| PoolError::ArithmeticOverflow)
}

/// Run the frozen suite with simulated workers using only modeled estimates.
pub fn run_frozen_suite() -> Result<SuiteReport, PoolError> {
    let config = PoolConfig::fixture_default();
    let suite = frozen_suite();
    let mut pool = ComputePool::new(config)?;
    let mut workers_spec = frozen_suite_workers();
    if workers_spec.len() != 2 {
        return Err(PoolError::InvariantViolation);
    }
    let (primary_descriptor, primary_key) = workers_spec.remove(0);
    let (accelerated_descriptor, accelerated_key) = workers_spec.remove(0);
    pool.trust_worker(primary_descriptor.clone(), primary_key)?;
    pool.trust_worker(accelerated_descriptor.clone(), accelerated_key)?;
    let mut primary_worker = SimulatedWorker::new(primary_descriptor.clone(), primary_key)?;
    let mut accelerated_worker =
        SimulatedWorker::new(accelerated_descriptor.clone(), accelerated_key)?;

    for case in &suite.cases {
        if !case.release_to_workers {
            continue;
        }
        let scope = scope_inputs(&case.workload, &case.selected_input_ids)?;
        for (descriptor, _) in [
            (&primary_descriptor, &primary_key),
            (&accelerated_descriptor, &accelerated_key),
        ] {
            let grant_id = GRANT_BASE
                + u64::from(case.job_id)
                    .checked_mul(10)
                    .ok_or(PoolError::ArithmeticOverflow)?
                + u64::from(descriptor.worker_id);
            let grant = DataReleaseGrant {
                grant_id,
                job_id: case.job_id,
                worker_id: descriptor.worker_id,
                purpose: case.workload.spec.purpose,
                data_class: case.workload.spec.data_class,
                scope_digest: *scope.digest(),
                max_input_bytes: scope.total_bytes(),
                expires_at_tick: case
                    .arrival_tick
                    .checked_add(GRANT_LIFETIME_TICKS)
                    .ok_or(PoolError::ArithmeticOverflow)?,
                uses: 1,
            };
            pool.register_data_release(grant, case.arrival_tick)?;
        }
    }

    let mut local_totals = EnergyTotals::default();
    let mut delegated_totals = EnergyTotals::default();
    let mut local_energies = Vec::with_capacity(suite.cases.len());
    let mut delegated_energies = Vec::with_capacity(suite.cases.len());
    let mut local_qualities = Vec::with_capacity(suite.cases.len());
    let mut delegated_qualities = Vec::with_capacity(suite.cases.len());
    let mut delegated_failed_attempts: u32 = 0;
    let mut case_reports = Vec::with_capacity(suite.cases.len());
    let mut accepted_flags = Vec::with_capacity(suite.cases.len());

    for case in &suite.cases {
        let local_execution = pool.execute_local(&case.workload, case.arrival_tick)?;
        local_totals.add(&local_execution.energy)?;
        local_energies.push(local_execution.energy.total_uj);
        local_qualities.push(local_execution.quality_bps);

        let scope = scope_inputs(&case.workload, &case.selected_input_ids)?;
        let decision = pool.plan_delegation(&case.workload, &scope, case.arrival_tick)?;
        let report = match decision {
            DelegationDecision::Delegate {
                worker_id,
                grant_id,
                lease_ttl_ticks,
                ..
            } => {
                let worker = match worker_id {
                    PRIMARY_WORKER_ID => &mut primary_worker,
                    ACCELERATED_WORKER_ID => &mut accelerated_worker,
                    _ => return Err(PoolError::UnknownWorker),
                };
                let dispatch = pool.dispatch(
                    &case.workload,
                    &scope,
                    grant_id,
                    worker,
                    lease_ttl_ticks,
                    case.arrival_tick,
                )?;
                let lease_id = dispatch.lease.lease_id;
                let Some(received_items) = worker.received_items(lease_id) else {
                    return Err(PoolError::InvariantViolation);
                };
                if received_items != scope.items() {
                    return Err(PoolError::InvariantViolation);
                }
                if case.simulate_expiry_retry {
                    let expiry_tick = dispatch.lease.expires_at_tick;
                    let sweep = pool.sweep_expired(expiry_tick)?;
                    let Some(transition) = sweep
                        .expired
                        .iter()
                        .find(|transition| transition.lease.lease_id == lease_id)
                    else {
                        return Err(PoolError::InvariantViolation);
                    };
                    if let Some(notice) = &transition.cancel_notice {
                        worker.receive_cancel(notice)?;
                    }
                    let fallback = pool.execute_local(&case.workload, expiry_tick)?;
                    let mut case_totals = EnergyTotals::default();
                    case_totals.add(&transition.energy)?;
                    case_totals.add(&fallback.energy)?;
                    delegated_totals.add_totals(&case_totals)?;
                    let case_energy =
                        add_u64(transition.energy.total_uj, fallback.energy.total_uj)?;
                    delegated_energies.push(case_energy);
                    delegated_qualities.push(fallback.quality_bps);
                    delegated_failed_attempts = delegated_failed_attempts
                        .checked_add(1)
                        .ok_or(PoolError::ArithmeticOverflow)?;
                    SuiteCaseReport {
                        job_id: case.job_id,
                        name: case.name,
                        mode: CaseMode::DelegatedExpiredThenLocal { worker_id },
                        local_energy_uj: local_execution.energy.total_uj,
                        local_quality_bps: local_execution.quality_bps,
                        delegated_energy_uj: case_energy,
                        delegated_quality_bps: fallback.quality_bps,
                        upload_bytes: transition.energy.upload_bytes,
                        download_bytes: transition.energy.download_bytes,
                        failed_attempts: 1,
                        failed_energy_uj: transition.energy.total_uj,
                        accepted: true,
                    }
                } else {
                    let selected_descriptor = match worker_id {
                        PRIMARY_WORKER_ID => &primary_descriptor,
                        ACCELERATED_WORKER_ID => &accelerated_descriptor,
                        _ => return Err(PoolError::UnknownWorker),
                    };
                    let required_ticks = selected_descriptor
                        .profile
                        .required_ticks(case.workload.spec.work_units)?;
                    let finish_tick = case
                        .arrival_tick
                        .checked_add(required_ticks)
                        .ok_or(PoolError::ArithmeticOverflow)?;
                    let signed_result = worker.finish(lease_id, finish_tick)?;
                    let completion = pool.complete_job(&signed_result, finish_tick)?;
                    delegated_totals.add(&completion.energy)?;
                    delegated_energies.push(completion.energy.total_uj);
                    delegated_qualities.push(completion.quality_bps);
                    SuiteCaseReport {
                        job_id: case.job_id,
                        name: case.name,
                        mode: CaseMode::Delegated { worker_id },
                        local_energy_uj: local_execution.energy.total_uj,
                        local_quality_bps: local_execution.quality_bps,
                        delegated_energy_uj: completion.energy.total_uj,
                        delegated_quality_bps: completion.quality_bps,
                        upload_bytes: completion.energy.upload_bytes,
                        download_bytes: completion.energy.download_bytes,
                        failed_attempts: 0,
                        failed_energy_uj: 0,
                        accepted: true,
                    }
                }
            }
            DelegationDecision::LocalOnly { reason, .. } => {
                let executed = pool.execute_local(&case.workload, case.arrival_tick)?;
                delegated_totals.add(&executed.energy)?;
                delegated_energies.push(executed.energy.total_uj);
                delegated_qualities.push(executed.quality_bps);
                SuiteCaseReport {
                    job_id: case.job_id,
                    name: case.name,
                    mode: CaseMode::Local { reason },
                    local_energy_uj: local_execution.energy.total_uj,
                    local_quality_bps: local_execution.quality_bps,
                    delegated_energy_uj: executed.energy.total_uj,
                    delegated_quality_bps: executed.quality_bps,
                    upload_bytes: 0,
                    download_bytes: 0,
                    failed_attempts: 0,
                    failed_energy_uj: 0,
                    accepted: true,
                }
            }
        };
        accepted_flags.push(report.accepted);
        case_reports.push(report);
    }

    let local_median = median_u64(&local_energies)?;
    let delegated_median = median_u64(&delegated_energies)?;
    let reduction = reduction_bps(local_median, delegated_median)?;
    let local_arm = SuiteArmReport {
        accepted_tasks: u32::try_from(local_energies.len())
            .map_err(|_| PoolError::ArithmeticOverflow)?,
        failed_attempts: 0,
        median_energy_uj: local_median,
        total_energy_uj: local_totals.total_uj,
        min_quality_bps: min_u16(&local_qualities)?,
        median_quality_bps: median_u16(&local_qualities)?,
        energy: local_totals,
    };
    let delegated_arm = SuiteArmReport {
        accepted_tasks: u32::try_from(delegated_energies.len())
            .map_err(|_| PoolError::ArithmeticOverflow)?,
        failed_attempts: delegated_failed_attempts,
        median_energy_uj: delegated_median,
        total_energy_uj: delegated_totals.total_uj,
        min_quality_bps: min_u16(&delegated_qualities)?,
        median_quality_bps: median_u16(&delegated_qualities)?,
        energy: delegated_totals,
    };
    let all_accepted = accepted_flags.iter().all(|accepted| *accepted)
        && local_arm.accepted_tasks as usize == suite.cases.len()
        && delegated_arm.accepted_tasks as usize == suite.cases.len();
    let quality_maintained = all_accepted
        && case_reports
            .iter()
            .zip(suite.cases.iter())
            .all(|(case, source)| {
                case.delegated_quality_bps >= case.local_quality_bps
                    && case.delegated_quality_bps >= source.workload.spec.quality_floor_bps
            });
    let estimated_energy_target_met = reduction >= REQUIRED_ENERGY_REDUCTION_BPS;
    let estimated_pass = estimated_energy_target_met && quality_maintained && all_accepted;
    pool.verify_invariants()?;

    Ok(SuiteReport {
        suite_name: suite.name,
        suite_version: suite.version,
        suite_digest: suite.digest,
        qualification: Qualification::Simulated,
        physical_measurement: PhysicalMeasurement::Blocked,
        physical_energy_target_met: None,
        required_energy_reduction_bps: REQUIRED_ENERGY_REDUCTION_BPS,
        estimated_energy_reduction_bps: reduction,
        estimated_energy_target_met,
        quality_maintained,
        estimated_pass,
        local_only: local_arm,
        delegated: delegated_arm,
        cases: case_reports,
    })
}

// Keep canonical digest helpers linked for tests that verify grant scope digests directly.
pub fn frozen_scope_digest(case: &SuiteCase) -> Result<[u8; 32], PoolError> {
    let scope = scope_inputs(&case.workload, &case.selected_input_ids)?;
    Ok(*scope.digest())
}

/// Verify a scope digest independently of the pool helper.
pub fn verify_scope_digest(case: &SuiteCase, digest: &[u8; 32]) -> Result<bool, PoolError> {
    let scope = scope_inputs(&case.workload, &case.selected_input_ids)?;
    let recomputed = compute_scope_digest(case.job_id, scope.items());
    Ok(recomputed == *digest && scope.digest() == digest)
}
