//! Workloads, scoped inputs, machine profiles, energy accounting and pool configuration.
//!
//! All energy values are deterministic **simulated estimates** in microjoules (µJ). One tick is
//! declared to be 1 ms so standby power in mW multiplied by elapsed ticks yields µJ exactly.

use crate::auth::AuthKey;
use crate::error::PoolError;
use crate::sha256::{Sha256, sha256};

pub type JobId = u32;
pub type WorkerId = u32;
pub type GrantId = u64;
pub type LeaseId = u64;

/// One tick is declared to be one millisecond; 1 mW × 1 ms = 1 µJ.
pub const TICK_MS: u64 = 1;
pub const MAX_INPUT_ITEMS: usize = 32;
pub const MAX_WORK_UNITS: u32 = 1_000_000;
pub const MAX_PROTOCOL_LEASE_TICKS: u64 = 1_000_000;
pub const MAX_CONFIG_INPUT_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_CONFIG_OUTPUT_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_ENERGY_COEFFICIENT: u64 = 1_000_000_000;
pub const REQUIRED_ENERGY_REDUCTION_BPS: u32 = 2_500;

pub const PHYSICAL_MEASUREMENT_LABEL: &str = "blocked";
pub const QUALIFICATION_LABEL: &str = "simulated";

/// Data classification used by data-release grants and worker permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DataClass {
    Public = 0,
    Internal = 1,
    Private = 2,
}

impl DataClass {
    pub const fn code(self) -> u8 {
        match self {
            Self::Public => 0,
            Self::Internal => 1,
            Self::Private => 2,
        }
    }
}

/// Declared purpose bound into a data-release grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Purpose {
    BatchCompute = 0,
    Inference = 1,
    Render = 2,
    Analysis = 3,
}

impl Purpose {
    pub const fn code(self) -> u8 {
        match self {
            Self::BatchCompute => 0,
            Self::Inference => 1,
            Self::Render => 2,
            Self::Analysis => 3,
        }
    }
}

/// Workload class used for worker permission checks and planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkloadKind {
    BatchCompute = 0,
    Inference = 1,
    Render = 2,
    LocalOnly = 3,
}

impl WorkloadKind {
    pub const fn code(self) -> u8 {
        match self {
            Self::BatchCompute => 0,
            Self::Inference => 1,
            Self::Render => 2,
            Self::LocalOnly => 3,
        }
    }
}

/// One input item in a workload. Only items explicitly selected and marked releasable are ever
/// placed in a [`ScopedInput`] or sent to a remote worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputItem {
    pub id: u16,
    pub releasable: bool,
    pub bytes: Vec<u8>,
}

/// Declared workload parameters. `deadline_tick` is an absolute tick on the pool's deterministic
/// clock and is bound into the signed workload digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadSpec {
    pub kind: WorkloadKind,
    pub model_version: u32,
    pub work_units: u32,
    pub output_bytes: u32,
    pub quality_floor_bps: u16,
    pub deadline_tick: u64,
    pub data_class: DataClass,
    pub purpose: Purpose,
}

/// A full local workload, including input items that are never selected for release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workload {
    pub job_id: JobId,
    pub spec: WorkloadSpec,
    pub inputs: Vec<InputItem>,
}

/// Validate workload bounds and input item uniqueness.
pub fn validate_workload(workload: &Workload) -> Result<(), PoolError> {
    if workload.job_id == 0 {
        return Err(PoolError::InvalidWorkload);
    }
    if workload.spec.model_version == 0
        || workload.spec.work_units == 0
        || workload.spec.work_units > MAX_WORK_UNITS
        || workload.spec.output_bytes == 0
        || workload.spec.quality_floor_bps > 10_000
        || workload.spec.deadline_tick == 0
        || workload.inputs.len() > MAX_INPUT_ITEMS
    {
        return Err(PoolError::InvalidWorkload);
    }
    for (index, item) in workload.inputs.iter().enumerate() {
        if item.id == 0 {
            return Err(PoolError::InvalidWorkload);
        }
        for earlier in &workload.inputs[..index] {
            if earlier.id == item.id {
                return Err(PoolError::InvalidWorkload);
            }
        }
    }
    Ok(())
}

/// One selected item copied into a scoped release package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedInputItem {
    pub id: u16,
    pub bytes: Vec<u8>,
}

/// Canonical digest over `job_id` and selected items sorted by item id. This exact digest is
/// what a data-release grant must match.
pub fn compute_scope_digest(job_id: JobId, items: &[ScopedInputItem]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.pool.input_scope.v1");
    hasher.update(&job_id.to_be_bytes());
    hasher.update(&(items.len() as u64).to_be_bytes());
    for item in items {
        hasher.update(&item.id.to_be_bytes());
        hasher.update(&(item.bytes.len() as u64).to_be_bytes());
        hasher.update(&item.bytes);
    }
    hasher.finalize()
}

/// A scoped release package containing only selected, releasable input bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedInput {
    job_id: JobId,
    item_ids: Vec<u16>,
    items: Vec<ScopedInputItem>,
    digest: [u8; 32],
    total_bytes: u32,
}

impl ScopedInput {
    pub fn job_id(&self) -> JobId {
        self.job_id
    }

    pub fn item_ids(&self) -> &[u16] {
        &self.item_ids
    }

    pub fn items(&self) -> &[ScopedInputItem] {
        &self.items
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn total_bytes(&self) -> u32 {
        self.total_bytes
    }
}

/// Build a scoped input package from explicit item IDs.
///
/// Rejects empty selections, unknown items, duplicate selections, and non-releasable items.
/// Selected items are sorted by id so selection order never changes the digest.
pub fn scope_inputs(workload: &Workload, selected_ids: &[u16]) -> Result<ScopedInput, PoolError> {
    validate_workload(workload)?;
    if selected_ids.is_empty() {
        return Err(PoolError::EmptyInputScope);
    }
    if selected_ids.len() > MAX_INPUT_ITEMS {
        return Err(PoolError::InputScopeTooLarge);
    }
    let mut chosen: Vec<&InputItem> = Vec::with_capacity(selected_ids.len());
    for (index, id) in selected_ids.iter().copied().enumerate() {
        if selected_ids[..index].contains(&id) {
            return Err(PoolError::DuplicateInputItem);
        }
        let Some(item) = workload.inputs.iter().find(|candidate| candidate.id == id) else {
            return Err(PoolError::UnknownInputItem);
        };
        if !item.releasable {
            return Err(PoolError::InputNotReleasable);
        }
        chosen.push(item);
    }
    chosen.sort_by_key(|item| item.id);
    let mut total: u64 = 0;
    let mut items = Vec::with_capacity(chosen.len());
    for item in chosen {
        let bytes_len = item.bytes.len();
        let Ok(bytes_len_u64) = u64::try_from(bytes_len) else {
            return Err(PoolError::InputScopeTooLarge);
        };
        total = total
            .checked_add(bytes_len_u64)
            .ok_or(PoolError::InputScopeTooLarge)?;
        if total > u64::from(MAX_CONFIG_INPUT_BYTES) {
            return Err(PoolError::InputScopeTooLarge);
        }
        items.push(ScopedInputItem {
            id: item.id,
            bytes: item.bytes.clone(),
        });
    }
    let Ok(total_bytes) = u32::try_from(total) else {
        return Err(PoolError::InputScopeTooLarge);
    };
    let digest = compute_scope_digest(workload.job_id, &items);
    let item_ids = items.iter().map(|item| item.id).collect();
    Ok(ScopedInput {
        job_id: workload.job_id,
        item_ids,
        items,
        digest,
        total_bytes,
    })
}

/// Canonical digest of a workload contract, bound into requests and result verification.
pub fn compute_workload_digest(job_id: JobId, spec: &WorkloadSpec) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.pool.workload.v1");
    hasher.update(&job_id.to_be_bytes());
    hasher.update(&[spec.kind.code()]);
    hasher.update(&spec.model_version.to_be_bytes());
    hasher.update(&spec.work_units.to_be_bytes());
    hasher.update(&spec.output_bytes.to_be_bytes());
    hasher.update(&spec.quality_floor_bps.to_be_bytes());
    hasher.update(&spec.deadline_tick.to_be_bytes());
    hasher.update(&[spec.data_class.code()]);
    hasher.update(&[spec.purpose.code()]);
    hasher.finalize()
}

/// Deterministic simulated output digest for a workload/input pair.
///
/// The fixture model checks this digest to verify result integrity without executing the full
/// synthetic compute workload; a real system replaces this with output hashing/verification.
pub fn compute_output_digest(
    workload_digest: &[u8; 32],
    input_scope_digest: &[u8; 32],
    output_bytes: u32,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.pool.output.v1");
    hasher.update(workload_digest);
    hasher.update(input_scope_digest);
    hasher.update(&output_bytes.to_be_bytes());
    hasher.finalize()
}

/// Local machine model: compute energy, overheads, transfer energy, time and output quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalProfile {
    pub compute_uj_per_unit: u64,
    pub execution_overhead_uj: u64,
    pub delegation_overhead_uj: u64,
    pub verify_uj: u64,
    pub transfer_nj_per_byte: u64,
    pub setup_ticks: u64,
    pub ticks_per_unit: u64,
    pub quality_bps: u16,
}

impl LocalProfile {
    fn validate(&self) -> Result<(), PoolError> {
        let coefficients = [
            self.compute_uj_per_unit,
            self.execution_overhead_uj,
            self.delegation_overhead_uj,
            self.verify_uj,
            self.transfer_nj_per_byte,
            self.setup_ticks,
            self.ticks_per_unit,
        ];
        if coefficients
            .iter()
            .any(|value| *value > MAX_ENERGY_COEFFICIENT)
        {
            return Err(PoolError::InvalidConfig);
        }
        if self.compute_uj_per_unit == 0 || self.ticks_per_unit == 0 || self.quality_bps > 10_000 {
            return Err(PoolError::InvalidConfig);
        }
        Ok(())
    }

    pub(crate) fn required_ticks(&self, work_units: u32) -> Result<u64, PoolError> {
        let work = u128::from(work_units)
            .checked_mul(u128::from(self.ticks_per_unit))
            .ok_or(PoolError::ArithmeticOverflow)?;
        let total = work
            .checked_add(u128::from(self.setup_ticks))
            .ok_or(PoolError::ArithmeticOverflow)?;
        u64::try_from(total).map_err(|_| PoolError::ArithmeticOverflow)
    }
}

/// Remote worker model used for planning, lease bounds, and both-ends energy accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerProfile {
    pub compute_uj_per_unit: u64,
    pub ticks_per_unit: u64,
    pub setup_ticks: u64,
    /// Declared standby draw in mW; with 1 tick = 1 ms this equals µJ per active tick.
    pub standby_mw: u64,
    pub transfer_nj_per_byte: u64,
    pub quality_bps: u16,
}

impl WorkerProfile {
    fn validate(&self) -> Result<(), PoolError> {
        let coefficients = [
            self.compute_uj_per_unit,
            self.ticks_per_unit,
            self.setup_ticks,
            self.standby_mw,
            self.transfer_nj_per_byte,
        ];
        if coefficients
            .iter()
            .any(|value| *value > MAX_ENERGY_COEFFICIENT)
        {
            return Err(PoolError::InvalidConfig);
        }
        if self.compute_uj_per_unit == 0 || self.ticks_per_unit == 0 || self.quality_bps > 10_000 {
            return Err(PoolError::InvalidConfig);
        }
        Ok(())
    }

    /// Ticks required from lease grant until a result can be produced.
    pub fn required_ticks(&self, work_units: u32) -> Result<u64, PoolError> {
        let work = u128::from(work_units)
            .checked_mul(u128::from(self.ticks_per_unit))
            .ok_or(PoolError::ArithmeticOverflow)?;
        let total = work
            .checked_add(u128::from(self.setup_ticks))
            .ok_or(PoolError::ArithmeticOverflow)?;
        if total == 0 {
            return Err(PoolError::ArithmeticOverflow);
        }
        let ticks = u64::try_from(total).map_err(|_| PoolError::ArithmeticOverflow)?;
        if ticks > MAX_PROTOCOL_LEASE_TICKS {
            return Err(PoolError::LeaseBoundExceeded);
        }
        Ok(ticks)
    }
}

/// Permission manifest attached to a permitted remote machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerPermissions {
    pub allowed_kinds: Vec<WorkloadKind>,
    pub max_data_class: DataClass,
    pub max_input_bytes: u32,
    pub max_output_bytes: u32,
    pub max_work_units: u32,
}

impl WorkerPermissions {
    fn validate(&self) -> Result<(), PoolError> {
        if self.allowed_kinds.is_empty()
            || self.max_input_bytes == 0
            || self.max_output_bytes == 0
            || self.max_work_units == 0
            || self.max_input_bytes > MAX_CONFIG_INPUT_BYTES
            || self.max_output_bytes > MAX_CONFIG_OUTPUT_BYTES
            || self.max_work_units > MAX_WORK_UNITS
        {
            return Err(PoolError::InvalidWorkerDescriptor);
        }
        for (index, kind) in self.allowed_kinds.iter().enumerate() {
            if self.allowed_kinds[..index].contains(kind) {
                return Err(PoolError::InvalidWorkerDescriptor);
            }
        }
        Ok(())
    }

    pub fn permits_kind(&self, kind: WorkloadKind) -> bool {
        self.allowed_kinds.contains(&kind)
    }

    pub fn permits(&self, workload: &Workload, input_bytes: u32) -> Result<(), PoolError> {
        if !self.permits_kind(workload.spec.kind) || workload.spec.data_class > self.max_data_class
        {
            return Err(PoolError::WorkerNotPermitted);
        }
        if input_bytes > self.max_input_bytes {
            return Err(PoolError::WorkerInputLimit);
        }
        if workload.spec.output_bytes > self.max_output_bytes {
            return Err(PoolError::WorkerOutputLimit);
        }
        if workload.spec.work_units > self.max_work_units {
            return Err(PoolError::WorkerWorkLimit);
        }
        Ok(())
    }
}

/// Descriptor of an enrolled, permitted remote machine. The coordinator trusts its own copy of
/// this descriptor and pairwise key; the simulated worker is configured with the same values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerDescriptor {
    pub worker_id: WorkerId,
    pub profile: WorkerProfile,
    pub permissions: WorkerPermissions,
}

impl WorkerDescriptor {
    pub fn validate(&self) -> Result<(), PoolError> {
        if self.worker_id == 0 {
            return Err(PoolError::InvalidWorkerDescriptor);
        }
        self.profile
            .validate()
            .map_err(|_| PoolError::InvalidWorkerDescriptor)?;
        self.permissions
            .validate()
            .map_err(|_| PoolError::InvalidWorkerDescriptor)?;
        Ok(())
    }
}

/// Full energy breakdown of one attempt. Every field is an integer µJ estimate except byte
/// counters. `total_uj` must equal the sum of the seven energy components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EnergyBreakdown {
    pub local_compute_uj: u64,
    pub local_overhead_uj: u64,
    pub local_transfer_uj: u64,
    pub remote_compute_uj: u64,
    pub remote_standby_uj: u64,
    pub remote_transfer_uj: u64,
    pub wan_transfer_uj: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_uj: u64,
}

impl EnergyBreakdown {
    /// Sum of all seven energy components, or `None` on overflow.
    pub fn component_sum(&self) -> Option<u64> {
        [
            self.local_compute_uj,
            self.local_overhead_uj,
            self.local_transfer_uj,
            self.remote_compute_uj,
            self.remote_standby_uj,
            self.remote_transfer_uj,
            self.wan_transfer_uj,
        ]
        .into_iter()
        .try_fold(0u64, |sum, value| sum.checked_add(value))
    }

    pub fn transfer_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }

    pub fn transfer_energy_uj(&self) -> Option<u64> {
        self.local_transfer_uj
            .checked_add(self.remote_transfer_uj)?
            .checked_add(self.wan_transfer_uj)
    }
}

/// Checked accumulator for energy breakdowns across an arm or ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EnergyTotals {
    pub local_compute_uj: u64,
    pub local_overhead_uj: u64,
    pub local_transfer_uj: u64,
    pub remote_compute_uj: u64,
    pub remote_standby_uj: u64,
    pub remote_transfer_uj: u64,
    pub wan_transfer_uj: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_uj: u64,
}

impl EnergyTotals {
    pub fn add(&mut self, breakdown: &EnergyBreakdown) -> Result<(), PoolError> {
        self.local_compute_uj = add_u64(self.local_compute_uj, breakdown.local_compute_uj)?;
        self.local_overhead_uj = add_u64(self.local_overhead_uj, breakdown.local_overhead_uj)?;
        self.local_transfer_uj = add_u64(self.local_transfer_uj, breakdown.local_transfer_uj)?;
        self.remote_compute_uj = add_u64(self.remote_compute_uj, breakdown.remote_compute_uj)?;
        self.remote_standby_uj = add_u64(self.remote_standby_uj, breakdown.remote_standby_uj)?;
        self.remote_transfer_uj = add_u64(self.remote_transfer_uj, breakdown.remote_transfer_uj)?;
        self.wan_transfer_uj = add_u64(self.wan_transfer_uj, breakdown.wan_transfer_uj)?;
        self.upload_bytes = add_u64(self.upload_bytes, breakdown.upload_bytes)?;
        self.download_bytes = add_u64(self.download_bytes, breakdown.download_bytes)?;
        self.total_uj = add_u64(self.total_uj, breakdown.total_uj)?;
        Ok(())
    }

    pub fn add_totals(&mut self, other: &Self) -> Result<(), PoolError> {
        self.local_compute_uj = add_u64(self.local_compute_uj, other.local_compute_uj)?;
        self.local_overhead_uj = add_u64(self.local_overhead_uj, other.local_overhead_uj)?;
        self.local_transfer_uj = add_u64(self.local_transfer_uj, other.local_transfer_uj)?;
        self.remote_compute_uj = add_u64(self.remote_compute_uj, other.remote_compute_uj)?;
        self.remote_standby_uj = add_u64(self.remote_standby_uj, other.remote_standby_uj)?;
        self.remote_transfer_uj = add_u64(self.remote_transfer_uj, other.remote_transfer_uj)?;
        self.wan_transfer_uj = add_u64(self.wan_transfer_uj, other.wan_transfer_uj)?;
        self.upload_bytes = add_u64(self.upload_bytes, other.upload_bytes)?;
        self.download_bytes = add_u64(self.download_bytes, other.download_bytes)?;
        self.total_uj = add_u64(self.total_uj, other.total_uj)?;
        Ok(())
    }

    /// Sum of the seven energy components, or `None` on overflow.
    pub fn component_sum(&self) -> Option<u64> {
        [
            self.local_compute_uj,
            self.local_overhead_uj,
            self.local_transfer_uj,
            self.remote_compute_uj,
            self.remote_standby_uj,
            self.remote_transfer_uj,
            self.wan_transfer_uj,
        ]
        .into_iter()
        .try_fold(0u64, |sum, value| sum.checked_add(value))
    }

    pub fn transfer_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }
}

pub(crate) fn add_u64(left: u64, right: u64) -> Result<u64, PoolError> {
    left.checked_add(right).ok_or(PoolError::ArithmeticOverflow)
}

pub(crate) fn mul_u64(left: u64, right: u64) -> Result<u64, PoolError> {
    let product = u128::from(left) * u128::from(right);
    u64::try_from(product).map_err(|_| PoolError::ArithmeticOverflow)
}

/// Convert byte transfer work at nJ/byte into integer µJ, rounding up.
fn nj_to_uj_ceil(bytes: u64, nj_per_byte: u64) -> Result<u64, PoolError> {
    let total_nj = u128::from(bytes)
        .checked_mul(u128::from(nj_per_byte))
        .ok_or(PoolError::ArithmeticOverflow)?;
    let rounded = total_nj.div_ceil(1_000);
    u64::try_from(rounded).map_err(|_| PoolError::ArithmeticOverflow)
}

fn finish_breakdown(mut breakdown: EnergyBreakdown) -> Result<EnergyBreakdown, PoolError> {
    let total_uj = breakdown
        .component_sum()
        .ok_or(PoolError::ArithmeticOverflow)?;
    breakdown.total_uj = total_uj;
    Ok(breakdown)
}

/// Local-only attempt energy: local compute plus execution overhead, zero transfers.
pub(crate) fn local_energy(
    local: &LocalProfile,
    work_units: u32,
) -> Result<EnergyBreakdown, PoolError> {
    let compute = mul_u64(u64::from(work_units), local.compute_uj_per_unit)?;
    finish_breakdown(EnergyBreakdown {
        local_compute_uj: compute,
        local_overhead_uj: local.execution_overhead_uj,
        ..EnergyBreakdown::default()
    })
}

/// Inputs to delegated attempt energy accounting. Both endpoint transfer energies, WAN transit,
/// remote compute, remote standby and coordinator verification overhead are included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttemptEnergy {
    pub(crate) local: LocalProfile,
    pub(crate) worker: WorkerProfile,
    pub(crate) wan_nj_per_byte: u64,
    pub(crate) work_units: u32,
    pub(crate) required_ticks: u64,
    pub(crate) input_bytes: u64,
    pub(crate) output_bytes: u64,
}

impl AttemptEnergy {
    /// Successful delegated result energy across `elapsed_ticks`.
    pub(crate) fn success(&self, elapsed_ticks: u64) -> Result<EnergyBreakdown, PoolError> {
        let remote_compute = mul_u64(u64::from(self.work_units), self.worker.compute_uj_per_unit)?;
        let remote_standby = mul_u64(elapsed_ticks, self.worker.standby_mw)?;
        let local_overhead = add_u64(self.local.delegation_overhead_uj, self.local.verify_uj)?;
        let total_bytes = add_u64(self.input_bytes, self.output_bytes)?;
        let local_transfer = nj_to_uj_ceil(total_bytes, self.local.transfer_nj_per_byte)?;
        let remote_transfer = nj_to_uj_ceil(total_bytes, self.worker.transfer_nj_per_byte)?;
        let wan_transfer = nj_to_uj_ceil(total_bytes, self.wan_nj_per_byte)?;
        finish_breakdown(EnergyBreakdown {
            local_overhead_uj: local_overhead,
            local_transfer_uj: local_transfer,
            remote_compute_uj: remote_compute,
            remote_standby_uj: remote_standby,
            remote_transfer_uj: remote_transfer,
            wan_transfer_uj: wan_transfer,
            upload_bytes: self.input_bytes,
            download_bytes: self.output_bytes,
            ..EnergyBreakdown::default()
        })
    }

    /// Failed attempt energy for cancellation, expiry, revocation, or a delivered but rejected
    /// result. Remote compute scales with linear progress toward the required ticks; download
    /// bytes count only when a result was delivered.
    pub(crate) fn failure(
        &self,
        elapsed_ticks: u64,
        result_delivered: bool,
    ) -> Result<EnergyBreakdown, PoolError> {
        let progress_units = if self.required_ticks == 0 || elapsed_ticks >= self.required_ticks {
            self.work_units
        } else {
            let scaled = u128::from(elapsed_ticks) * u128::from(self.work_units);
            let units = scaled / u128::from(self.required_ticks);
            u32::try_from(units)
                .map_err(|_| PoolError::ArithmeticOverflow)?
                .min(self.work_units)
        };
        let remote_compute = mul_u64(u64::from(progress_units), self.worker.compute_uj_per_unit)?;
        let remote_standby = mul_u64(elapsed_ticks, self.worker.standby_mw)?;
        let mut local_overhead = self.local.delegation_overhead_uj;
        if result_delivered {
            local_overhead = add_u64(local_overhead, self.local.verify_uj)?;
        }
        let download_bytes = if result_delivered {
            self.output_bytes
        } else {
            0
        };
        let total_bytes = add_u64(self.input_bytes, download_bytes)?;
        let local_transfer = nj_to_uj_ceil(total_bytes, self.local.transfer_nj_per_byte)?;
        let remote_transfer = nj_to_uj_ceil(total_bytes, self.worker.transfer_nj_per_byte)?;
        let wan_transfer = nj_to_uj_ceil(total_bytes, self.wan_nj_per_byte)?;
        finish_breakdown(EnergyBreakdown {
            local_overhead_uj: local_overhead,
            local_transfer_uj: local_transfer,
            remote_compute_uj: remote_compute,
            remote_standby_uj: remote_standby,
            remote_transfer_uj: remote_transfer,
            wan_transfer_uj: wan_transfer,
            upload_bytes: self.input_bytes,
            download_bytes,
            ..EnergyBreakdown::default()
        })
    }
}

/// Pool-wide limits and fixture energy model parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    pub local: LocalProfile,
    pub wan_nj_per_byte: u64,
    pub max_workers: usize,
    pub max_grants: usize,
    pub max_active_leases: usize,
    pub max_leases: usize,
    pub max_lease_ticks: u64,
    pub max_renewals: u16,
    pub heartbeat_interval_ticks: u64,
    pub max_input_bytes: u32,
    pub max_output_bytes: u32,
}

impl PoolConfig {
    /// Declared deterministic fixture configuration used by the frozen suite.
    pub fn fixture_default() -> Self {
        Self {
            local: LocalProfile {
                compute_uj_per_unit: 1_200,
                execution_overhead_uj: 300,
                delegation_overhead_uj: 200,
                verify_uj: 120,
                transfer_nj_per_byte: 18,
                setup_ticks: 1,
                ticks_per_unit: 1,
                quality_bps: 9_920,
            },
            wan_nj_per_byte: 95,
            max_workers: 8,
            max_grants: 32,
            max_active_leases: 16,
            max_leases: 64,
            max_lease_ticks: 500,
            max_renewals: 4,
            heartbeat_interval_ticks: 50,
            max_input_bytes: 1_048_576,
            max_output_bytes: 262_144,
        }
    }

    pub fn validate(&self) -> Result<(), PoolError> {
        self.local.validate()?;
        if self.wan_nj_per_byte > MAX_ENERGY_COEFFICIENT
            || self.max_workers == 0
            || self.max_workers > 64
            || self.max_grants == 0
            || self.max_grants > 256
            || self.max_active_leases == 0
            || self.max_active_leases > 64
            || self.max_leases < self.max_active_leases
            || self.max_leases > 1_024
            || self.max_lease_ticks == 0
            || self.max_lease_ticks > MAX_PROTOCOL_LEASE_TICKS
            || self.max_renewals > 64
            || self.heartbeat_interval_ticks == 0
            || self.heartbeat_interval_ticks > self.max_lease_ticks
            || self.max_input_bytes == 0
            || self.max_input_bytes > MAX_CONFIG_INPUT_BYTES
            || self.max_output_bytes == 0
            || self.max_output_bytes > MAX_CONFIG_OUTPUT_BYTES
        {
            return Err(PoolError::InvalidConfig);
        }
        Ok(())
    }
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self::fixture_default()
    }
}

/// Terminal and active lease states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseStatus {
    Active,
    Completed,
    Cancelled,
    Expired,
    Revoked,
    Rejected,
}

impl LeaseStatus {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Rejected => "rejected",
        }
    }

    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Active)
    }
}

/// Authenticated reason carried in a cancellation notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
    OwnerCancelled = 0,
    LeaseExpired = 1,
    WorkerRevoked = 2,
    DataReleaseRevoked = 3,
    ResultRejected = 4,
}

impl CancelReason {
    pub const fn code(self) -> u8 {
        match self {
            Self::OwnerCancelled => 0,
            Self::LeaseExpired => 1,
            Self::WorkerRevoked => 2,
            Self::DataReleaseRevoked => 3,
            Self::ResultRejected => 4,
        }
    }
}

/// Why planning kept a workload local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalReason {
    NoMatchingGrant,
    NoPermittedWorker,
    DeadlineUnreachable,
    NotEnergyBeneficial,
    WorkTooLarge,
}

impl LocalReason {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoMatchingGrant => "no_matching_grant",
            Self::NoPermittedWorker => "no_permitted_worker",
            Self::DeadlineUnreachable => "deadline_unreachable",
            Self::NotEnergyBeneficial => "not_energy_beneficial",
            Self::WorkTooLarge => "work_too_large",
        }
    }
}

/// Validate a pairwise auth key is non-zero.
pub(crate) fn validate_auth_key(key: &AuthKey) -> Result<(), PoolError> {
    if key.is_zero() {
        Err(PoolError::InvalidKey)
    } else {
        Ok(())
    }
}

/// Deterministic derived key helper used by tests and the frozen suite.
pub fn fixture_auth_key(label: &str) -> AuthKey {
    AuthKey::fixture(label)
}

/// Stable hex digest helper for suite and request digests.
pub fn digest_hex(digest: &[u8; 32]) -> String {
    crate::sha256::hex_encode(digest)
}

/// SHA-256 helper for canonical hashing in tests and protocol helpers.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    sha256(data)
}
