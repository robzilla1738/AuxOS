//! Deterministic authenticated delegation protocol and simulated remote worker endpoint.
//!
//! Requests are signed by the coordinator with the worker's pairwise fixture key, the worker
//! returns a signed receipt, and results/cancellations carry domain-separated HMAC-SHA256 tags.
//! The simulated worker enforces replay protection, permission limits, scoped input digest
//! agreement, lease timing, cancellation and result timing locally.

use crate::auth::{AuthKey, constant_time_eq, hmac_sha256};
use crate::error::PoolError;
use crate::model::{
    CancelReason, DataClass, JobId, LeaseId, MAX_INPUT_ITEMS, MAX_PROTOCOL_LEASE_TICKS, Purpose,
    ScopedInputItem, WorkerDescriptor, WorkerId, WorkloadKind, WorkloadSpec, compute_output_digest,
    compute_scope_digest, compute_workload_digest, validate_auth_key,
};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_ACTIVE_WORKER_JOBS: usize = 8;
const MAX_WORKER_JOB_RECORDS: usize = 32;
const MAX_SEEN_REQUESTS: usize = 64;

struct Transcript {
    bytes: Vec<u8>,
}

impl Transcript {
    fn new(domain: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(domain);
        Self { bytes }
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn u16(&mut self, value: u16) {
        self.raw(&value.to_be_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.raw(&value.to_be_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.raw(&value.to_be_bytes());
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.u64(bytes.len() as u64);
        self.raw(bytes);
    }
}

/// Signed request sent from the coordinator to a specific worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRequest {
    pub protocol_version: u16,
    pub request_id: u64,
    pub lease_id: LeaseId,
    pub job_id: JobId,
    pub worker_id: WorkerId,
    pub issued_at_tick: u64,
    pub expires_at_tick: u64,
    pub deadline_tick: u64,
    pub workload_digest: [u8; 32],
    pub kind: WorkloadKind,
    pub model_version: u32,
    pub work_units: u32,
    pub output_bytes: u32,
    pub quality_floor_bps: u16,
    pub data_class: DataClass,
    pub purpose: Purpose,
    pub input_scope_digest: [u8; 32],
    pub scoped_items: Vec<ScopedInputItem>,
    pub coordinator_nonce: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub request: DelegationRequest,
    pub mac: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerReceipt {
    pub protocol_version: u16,
    pub request_id: u64,
    pub lease_id: LeaseId,
    pub worker_id: WorkerId,
    pub accepted_at_tick: u64,
    pub bound_request_mac: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedReceipt {
    pub receipt: WorkerReceipt,
    pub mac: [u8; 32],
}

/// Result returned by a worker for one lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationResult {
    pub protocol_version: u16,
    pub request_id: u64,
    pub lease_id: LeaseId,
    pub job_id: JobId,
    pub worker_id: WorkerId,
    pub input_scope_digest: [u8; 32],
    pub work_units_completed: u32,
    pub output_bytes: u32,
    pub output_digest: [u8; 32],
    pub quality_bps: u16,
    pub finished_at_tick: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedResult {
    pub result: DelegationResult,
    pub mac: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelNotice {
    pub protocol_version: u16,
    pub request_id: u64,
    pub lease_id: LeaseId,
    pub job_id: JobId,
    pub worker_id: WorkerId,
    pub issued_at_tick: u64,
    pub reason: CancelReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCancelNotice {
    pub notice: CancelNotice,
    pub mac: [u8; 32],
}

/// Canonical request MAC over every request field, including scoped input bytes.
pub fn request_mac(key: &AuthKey, request: &DelegationRequest) -> [u8; 32] {
    let mut transcript = Transcript::new(b"auxos.pool.request.v1");
    transcript.u16(request.protocol_version);
    transcript.u64(request.request_id);
    transcript.u64(request.lease_id);
    transcript.u32(request.job_id);
    transcript.u32(request.worker_id);
    transcript.u64(request.issued_at_tick);
    transcript.u64(request.expires_at_tick);
    transcript.u64(request.deadline_tick);
    transcript.raw(&request.workload_digest);
    transcript.u8(request.kind.code());
    transcript.u32(request.model_version);
    transcript.u32(request.work_units);
    transcript.u32(request.output_bytes);
    transcript.u16(request.quality_floor_bps);
    transcript.u8(request.data_class.code());
    transcript.u8(request.purpose.code());
    transcript.raw(&request.input_scope_digest);
    transcript.u64(request.scoped_items.len() as u64);
    for item in &request.scoped_items {
        transcript.u16(item.id);
        transcript.bytes(&item.bytes);
    }
    transcript.raw(&request.coordinator_nonce);
    hmac_sha256(key.bytes(), &transcript.bytes)
}

/// Canonical receipt MAC binding acceptance time and the request MAC.
pub fn receipt_mac(key: &AuthKey, receipt: &WorkerReceipt) -> [u8; 32] {
    let mut transcript = Transcript::new(b"auxos.pool.receipt.v1");
    transcript.u16(receipt.protocol_version);
    transcript.u64(receipt.request_id);
    transcript.u64(receipt.lease_id);
    transcript.u32(receipt.worker_id);
    transcript.u64(receipt.accepted_at_tick);
    transcript.raw(&receipt.bound_request_mac);
    hmac_sha256(key.bytes(), &transcript.bytes)
}

/// Canonical result MAC binding output digest, quality, timing and scope.
pub fn result_mac(key: &AuthKey, result: &DelegationResult) -> [u8; 32] {
    let mut transcript = Transcript::new(b"auxos.pool.result.v1");
    transcript.u16(result.protocol_version);
    transcript.u64(result.request_id);
    transcript.u64(result.lease_id);
    transcript.u32(result.job_id);
    transcript.u32(result.worker_id);
    transcript.raw(&result.input_scope_digest);
    transcript.u32(result.work_units_completed);
    transcript.u32(result.output_bytes);
    transcript.raw(&result.output_digest);
    transcript.u16(result.quality_bps);
    transcript.u64(result.finished_at_tick);
    hmac_sha256(key.bytes(), &transcript.bytes)
}

/// Canonical cancellation notice MAC.
pub fn cancel_mac(key: &AuthKey, notice: &CancelNotice) -> [u8; 32] {
    let mut transcript = Transcript::new(b"auxos.pool.cancel.v1");
    transcript.u16(notice.protocol_version);
    transcript.u64(notice.request_id);
    transcript.u64(notice.lease_id);
    transcript.u32(notice.job_id);
    transcript.u32(notice.worker_id);
    transcript.u64(notice.issued_at_tick);
    transcript.u8(notice.reason.code());
    hmac_sha256(key.bytes(), &transcript.bytes)
}

/// Sign a result with a worker key. Exposed so tests can model a compromised authenticated
/// worker and prove the coordinator still enforces output verification and quality floors.
pub fn sign_result(key: &AuthKey, result: &DelegationResult) -> SignedResult {
    let mac = result_mac(key, result);
    SignedResult {
        result: result.clone(),
        mac,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerJobStatus {
    Active,
    Finished,
    Cancelled,
    Expired,
}

#[derive(Debug, Clone)]
struct WorkerJob {
    request_id: u64,
    lease_id: LeaseId,
    job_id: JobId,
    accepted_at_tick: u64,
    expires_at_tick: u64,
    required_ticks: u64,
    input_scope_digest: [u8; 32],
    scoped_items: Vec<ScopedInputItem>,
    workload_digest: [u8; 32],
    work_units: u32,
    output_bytes: u32,
    status: WorkerJobStatus,
}

/// Simulated authenticated remote machine endpoint.
#[derive(Debug)]
pub struct SimulatedWorker {
    descriptor: WorkerDescriptor,
    auth_key: AuthKey,
    jobs: Vec<WorkerJob>,
    seen_request_ids: Vec<u64>,
}

impl SimulatedWorker {
    pub fn new(descriptor: WorkerDescriptor, auth_key: AuthKey) -> Result<Self, PoolError> {
        descriptor.validate()?;
        validate_auth_key(&auth_key)?;
        Ok(Self {
            descriptor,
            auth_key,
            jobs: Vec::new(),
            seen_request_ids: Vec::new(),
        })
    }

    pub fn descriptor(&self) -> &WorkerDescriptor {
        &self.descriptor
    }

    pub fn worker_id(&self) -> WorkerId {
        self.descriptor.worker_id
    }

    pub fn active_job_count(&self) -> usize {
        self.jobs
            .iter()
            .filter(|job| job.status == WorkerJobStatus::Active)
            .count()
    }

    /// Scoped items received for a lease, if that lease record is retained by this worker.
    pub fn received_items(&self, lease_id: LeaseId) -> Option<&[ScopedInputItem]> {
        self.jobs
            .iter()
            .find(|job| job.lease_id == lease_id)
            .map(|job| job.scoped_items.as_slice())
    }

    /// Verify a signed request, enforce permissions and lease bounds, and return a signed receipt.
    pub fn receive(
        &mut self,
        signed: &SignedRequest,
        now_tick: u64,
    ) -> Result<SignedReceipt, PoolError> {
        let request = &signed.request;
        let expected_mac = request_mac(&self.auth_key, request);
        if !constant_time_eq(&expected_mac, &signed.mac) {
            return Err(PoolError::AuthenticationFailed);
        }
        if request.protocol_version != PROTOCOL_VERSION
            || request.worker_id != self.descriptor.worker_id
            || request.request_id == 0
            || request.lease_id == 0
            || request.job_id == 0
            || request.model_version == 0
            || request.work_units == 0
            || request.output_bytes == 0
        {
            return Err(PoolError::RequestMismatch);
        }
        if self.seen_request_ids.contains(&request.request_id) {
            return Err(PoolError::ReplayDetected);
        }
        if now_tick < request.issued_at_tick {
            return Err(PoolError::TimeRegression);
        }
        if request.expires_at_tick <= request.issued_at_tick
            || request.expires_at_tick - request.issued_at_tick > MAX_PROTOCOL_LEASE_TICKS
        {
            return Err(PoolError::LeaseBoundExceeded);
        }
        if now_tick >= request.expires_at_tick {
            return Err(PoolError::LeaseExpired);
        }
        if now_tick >= request.deadline_tick {
            return Err(PoolError::DeadlineMissed);
        }
        if request.expires_at_tick > request.deadline_tick {
            return Err(PoolError::RequestMismatch);
        }
        if request.scoped_items.is_empty() {
            return Err(PoolError::InvalidScope);
        }
        if request.scoped_items.len() > MAX_INPUT_ITEMS {
            return Err(PoolError::InvalidScope);
        }
        for (index, item) in request.scoped_items.iter().enumerate() {
            if request.scoped_items[..index]
                .iter()
                .any(|earlier| earlier.id == item.id)
            {
                return Err(PoolError::RequestMismatch);
            }
        }
        let recomputed_digest = compute_scope_digest(request.job_id, &request.scoped_items);
        if !constant_time_eq(&recomputed_digest, &request.input_scope_digest) {
            return Err(PoolError::RequestMismatch);
        }
        let declared_spec = WorkloadSpec {
            kind: request.kind,
            model_version: request.model_version,
            work_units: request.work_units,
            output_bytes: request.output_bytes,
            quality_floor_bps: request.quality_floor_bps,
            deadline_tick: request.deadline_tick,
            data_class: request.data_class,
            purpose: request.purpose,
        };
        let expected_workload_digest = compute_workload_digest(request.job_id, &declared_spec);
        if !constant_time_eq(&expected_workload_digest, &request.workload_digest) {
            return Err(PoolError::RequestMismatch);
        }
        let mut input_bytes: u64 = 0;
        for item in &request.scoped_items {
            let Ok(len) = u64::try_from(item.bytes.len()) else {
                return Err(PoolError::WorkerInputLimit);
            };
            input_bytes = input_bytes
                .checked_add(len)
                .ok_or(PoolError::ArithmeticOverflow)?;
        }
        if input_bytes > u64::from(self.descriptor.permissions.max_input_bytes) {
            return Err(PoolError::WorkerInputLimit);
        }
        if !self
            .descriptor
            .permissions
            .allowed_kinds
            .contains(&request.kind)
            || request.data_class > self.descriptor.permissions.max_data_class
        {
            return Err(PoolError::WorkerNotPermitted);
        }
        if request.output_bytes > self.descriptor.permissions.max_output_bytes {
            return Err(PoolError::WorkerOutputLimit);
        }
        if request.work_units > self.descriptor.permissions.max_work_units {
            return Err(PoolError::WorkerWorkLimit);
        }
        if request.quality_floor_bps > self.descriptor.profile.quality_bps {
            return Err(PoolError::WorkerQualityUnsupported);
        }
        let required_ticks = self.descriptor.profile.required_ticks(request.work_units)?;
        let completion_tick = request
            .issued_at_tick
            .checked_add(required_ticks)
            .ok_or(PoolError::ArithmeticOverflow)?;
        if completion_tick >= request.expires_at_tick {
            return Err(PoolError::LeaseTooShort);
        }
        if self.active_job_count() >= MAX_ACTIVE_WORKER_JOBS {
            return Err(PoolError::WorkerBusy);
        }
        while self.jobs.len() >= MAX_WORKER_JOB_RECORDS {
            let Some(position) = self
                .jobs
                .iter()
                .position(|job| job.status != WorkerJobStatus::Active)
            else {
                return Err(PoolError::WorkerBusy);
            };
            let _removed = self.jobs.remove(position);
        }
        self.seen_request_ids.push(request.request_id);
        if self.seen_request_ids.len() > MAX_SEEN_REQUESTS {
            let _removed = self.seen_request_ids.remove(0);
        }
        self.jobs.push(WorkerJob {
            request_id: request.request_id,
            lease_id: request.lease_id,
            job_id: request.job_id,
            accepted_at_tick: now_tick,
            expires_at_tick: request.expires_at_tick,
            required_ticks,
            input_scope_digest: request.input_scope_digest,
            scoped_items: request.scoped_items.clone(),
            workload_digest: request.workload_digest,
            work_units: request.work_units,
            output_bytes: request.output_bytes,
            status: WorkerJobStatus::Active,
        });

        let receipt = WorkerReceipt {
            protocol_version: PROTOCOL_VERSION,
            request_id: request.request_id,
            lease_id: request.lease_id,
            worker_id: self.descriptor.worker_id,
            accepted_at_tick: now_tick,
            bound_request_mac: signed.mac,
        };
        let mac = receipt_mac(&self.auth_key, &receipt);
        Ok(SignedReceipt { receipt, mac })
    }

    /// Produce a signed deterministic result once the minimum worker compute time has elapsed.
    pub fn finish(&mut self, lease_id: LeaseId, now_tick: u64) -> Result<SignedResult, PoolError> {
        let key = self.auth_key;
        let quality_bps = self.descriptor.profile.quality_bps;
        let worker_id = self.descriptor.worker_id;
        let Some(index) = self.jobs.iter().position(|job| job.lease_id == lease_id) else {
            return Err(PoolError::WorkerJobNotFound);
        };
        let state = self.jobs[index].status;
        match state {
            WorkerJobStatus::Active => {}
            WorkerJobStatus::Finished => return Err(PoolError::WorkerResultAlreadyProduced),
            WorkerJobStatus::Cancelled => return Err(PoolError::WorkerJobCancelled),
            WorkerJobStatus::Expired => return Err(PoolError::LeaseExpired),
        }
        let job = &self.jobs[index];
        if now_tick < job.accepted_at_tick {
            return Err(PoolError::TimeRegression);
        }
        if now_tick >= job.expires_at_tick {
            self.jobs[index].status = WorkerJobStatus::Expired;
            return Err(PoolError::LeaseExpired);
        }
        let earliest = job
            .accepted_at_tick
            .checked_add(job.required_ticks)
            .ok_or(PoolError::ArithmeticOverflow)?;
        if now_tick < earliest {
            return Err(PoolError::ResultTooEarly);
        }
        let job = &self.jobs[index];
        let output_digest = compute_output_digest(
            &job.workload_digest,
            &job.input_scope_digest,
            job.output_bytes,
        );
        let result = DelegationResult {
            protocol_version: PROTOCOL_VERSION,
            request_id: job.request_id,
            lease_id: job.lease_id,
            job_id: job.job_id,
            worker_id,
            input_scope_digest: job.input_scope_digest,
            work_units_completed: job.work_units,
            output_bytes: job.output_bytes,
            output_digest,
            quality_bps,
            finished_at_tick: now_tick,
        };
        let mac = result_mac(&key, &result);
        self.jobs[index].status = WorkerJobStatus::Finished;
        Ok(SignedResult { result, mac })
    }

    /// Verify and apply a signed cancellation notice. Repeated cancellation is idempotent.
    pub fn receive_cancel(&mut self, signed: &SignedCancelNotice) -> Result<(), PoolError> {
        let notice = &signed.notice;
        let expected_mac = cancel_mac(&self.auth_key, notice);
        if !constant_time_eq(&expected_mac, &signed.mac) {
            return Err(PoolError::AuthenticationFailed);
        }
        if notice.protocol_version != PROTOCOL_VERSION
            || notice.worker_id != self.descriptor.worker_id
        {
            return Err(PoolError::RequestMismatch);
        }
        let Some(index) = self
            .jobs
            .iter()
            .position(|job| job.lease_id == notice.lease_id)
        else {
            return Err(PoolError::WorkerJobNotFound);
        };
        let job = &self.jobs[index];
        if job.request_id != notice.request_id || job.job_id != notice.job_id {
            return Err(PoolError::RequestMismatch);
        }
        if notice.issued_at_tick < job.accepted_at_tick {
            return Err(PoolError::TimeRegression);
        }
        if self.jobs[index].status == WorkerJobStatus::Active {
            self.jobs[index].status = WorkerJobStatus::Cancelled;
        }
        Ok(())
    }
}
