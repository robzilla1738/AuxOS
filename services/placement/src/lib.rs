//! AuxOS Release 3 deterministic placement service (`PLACE`).
//!
//! Selects engine, precision, batch size, and cache residency under per-job deadlines,
//! privacy constraints, memory pressure, power limits, and thermal change. The implementation is
//! a fixed-capacity `no_std`, `forbid(unsafe_code)` software state model over deterministic
//! local CPU/GPU-fixture/NPU-fixture engine models plus a remote-cloud candidate that is denied
//! unless an explicit, separately registered data-release grant matches the job.
//!
//! Physical GPU/NPU qualification and real energy measurement are hardware-blocked. Every
//! built-in engine is a software fixture (`simulated = true`, `hardware_qualified = false`),
//! and all latency/energy numbers are modeled estimates, not measurements. Cold load and
//! failed-attempt energy are always included in the ledger and frozen-suite report.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

mod sha256;

pub const ENGINE_COUNT: usize = 4;
pub const MAX_RESIDENT_CACHES: usize = 8;
pub const MAX_GRANTS: usize = 4;
pub const MAX_ITEMS: u32 = 64;
pub const MAX_STEPS: u32 = 64;
pub const FROZEN_SUITE_CASE_COUNT: usize = 14;
pub const INTERACTION_TARGET_US: u64 = 25_000;
pub const COMPUTE_TARGET_BPS: u32 = 2_000;
pub const QUALITY_TOLERANCE_BPS: i32 = 100;
pub const HARDWARE_QUALIFICATION: &str = "blocked";
pub const SIMULATED_METRIC_PROVENANCE: &str = "simulated_fixture_model";

const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1024;
const PPM: u64 = 1_000_000;
const BATCH_ENERGY_STEP_PPM: u64 = 250_000;
const BATCH_CANDIDATES: [u32; 3] = [1, 2, 4];

/// Engine identifier matching the fixed fixture engine table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EngineId(pub u8);

pub const ENGINE_LOCAL_CPU: EngineId = EngineId(0);
pub const ENGINE_LOCAL_GPU: EngineId = EngineId(1);
pub const ENGINE_LOCAL_NPU: EngineId = EngineId(2);
pub const ENGINE_REMOTE_CLOUD: EngineId = EngineId(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EngineClass {
    LocalCpu,
    LocalGpu,
    LocalNpu,
    RemoteCloud,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Precision {
    Fp16,
    Int8,
    Int4,
}

impl Precision {
    pub const ALL: [Precision; 3] = [Precision::Fp16, Precision::Int8, Precision::Int4];

    const fn index(self) -> usize {
        match self {
            Self::Fp16 => 0,
            Self::Int8 => 1,
            Self::Int4 => 2,
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::Fp16 => 0,
            Self::Int8 => 1,
            Self::Int4 => 2,
        }
    }

    pub const fn quality_bps(self) -> u16 {
        match self {
            Self::Fp16 => 9_950,
            Self::Int8 => 9_890,
            Self::Int4 => 9_730,
        }
    }

    const fn speed_ppm(self) -> u64 {
        match self {
            Self::Fp16 => 1_200_000,
            Self::Int8 => 1_000_000,
            Self::Int4 => 820_000,
        }
    }

    const fn energy_ppm(self) -> u64 {
        match self {
            Self::Fp16 => 1_400_000,
            Self::Int8 => 1_000_000,
            Self::Int4 => 780_000,
        }
    }

    const fn weight_ppm(self) -> u64 {
        match self {
            Self::Fp16 => 1_000_000,
            Self::Int8 => 625_000,
            Self::Int4 => 375_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CacheResidency {
    Pinned,
    Warm,
    Cold,
}

impl CacheResidency {
    pub const ALL: [CacheResidency; 3] = [
        CacheResidency::Pinned,
        CacheResidency::Warm,
        CacheResidency::Cold,
    ];

    const fn code(self) -> u8 {
        match self {
            Self::Pinned => 0,
            Self::Warm => 1,
            Self::Cold => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrivacyClass {
    Public,
    Private,
    Sensitive,
}

impl PrivacyClass {
    const fn code(self) -> u8 {
        match self {
            Self::Public => 0,
            Self::Private => 1,
            Self::Sensitive => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheRule {
    DomainScoped,
    Ephemeral,
}

impl CacheRule {
    const fn code(self) -> u8 {
        match self {
            Self::DomainScoped => 0,
            Self::Ephemeral => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadClass {
    Interactive,
    BatchCompute,
}

impl WorkloadClass {
    const fn code(self) -> u8 {
        match self {
            Self::Interactive => 0,
            Self::BatchCompute => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PressureLevel {
    Normal,
    Elevated,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ThermalBand {
    Nominal,
    Warm,
    Hot,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeTrigger {
    Thermal,
    Power,
    Memory,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    BeforeLoad,
    AfterLoad,
    AfterBatch { completed: u32, total: u32 },
    BeforeCommit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Continue,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStatus {
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteCaseStatus {
    Completed,
    Cancelled,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteStatus {
    PassSimulated,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub stage: Stage,
    pub elapsed_us: u64,
    pub energy_uj: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementError {
    InvalidConfig,
    InvalidJob,
    InvalidThermal,
    InvalidPower,
    UnknownEngine,
    InvalidGrant,
    GrantTableFull,
    GrantNotFound,
    MemoryLimitExceeded,
    InvariantViolation(&'static str),
}

impl fmt::Display for PlacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvariantViolation(message) => write!(f, "invariant_violation:{message}"),
            other => f.write_str(match other {
                Self::InvalidConfig => "invalid_config",
                Self::InvalidJob => "invalid_job",
                Self::InvalidThermal => "invalid_thermal",
                Self::InvalidPower => "invalid_power",
                Self::UnknownEngine => "unknown_engine",
                Self::InvalidGrant => "invalid_grant",
                Self::GrantTableFull => "grant_table_full",
                Self::GrantNotFound => "grant_not_found",
                Self::MemoryLimitExceeded => "memory_limit_exceeded",
                Self::InvariantViolation(_) => "invariant_violation",
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    PrecisionUnsupported,
    QuantizationUnevaluated,
    QualityBelowFloor,
    BatchUnsupported,
    BatchLimited,
    PressureLimited,
    PrivacyDenied,
    ResidencyUnsupported,
    CloudGrantRequired,
    ThermalLimit,
    PowerLimit,
    MemoryCapacity,
    DeadlineMissed,
}

impl Rejection {
    const ALL: [Rejection; 13] = [
        Rejection::PrecisionUnsupported,
        Rejection::QuantizationUnevaluated,
        Rejection::QualityBelowFloor,
        Rejection::BatchUnsupported,
        Rejection::BatchLimited,
        Rejection::PressureLimited,
        Rejection::PrivacyDenied,
        Rejection::ResidencyUnsupported,
        Rejection::CloudGrantRequired,
        Rejection::ThermalLimit,
        Rejection::PowerLimit,
        Rejection::MemoryCapacity,
        Rejection::DeadlineMissed,
    ];

    const fn bit(self) -> u16 {
        match self {
            Self::PrecisionUnsupported => 1 << 0,
            Self::QuantizationUnevaluated => 1 << 1,
            Self::QualityBelowFloor => 1 << 2,
            Self::BatchUnsupported => 1 << 3,
            Self::BatchLimited => 1 << 4,
            Self::PressureLimited => 1 << 5,
            Self::PrivacyDenied => 1 << 6,
            Self::ResidencyUnsupported => 1 << 7,
            Self::CloudGrantRequired => 1 << 8,
            Self::ThermalLimit => 1 << 9,
            Self::PowerLimit => 1 << 10,
            Self::MemoryCapacity => 1 << 11,
            Self::DeadlineMissed => 1 << 12,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rejections(u16);

impl Rejections {
    pub const fn empty() -> Self {
        Self(0)
    }

    fn insert(&mut self, rejection: Rejection) {
        self.0 |= rejection.bit();
    }

    pub const fn contains(self, rejection: Rejection) -> bool {
        self.0 & rejection.bit() != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn bits(self) -> u16 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RejectionCounts {
    pub candidates_evaluated: u16,
    pub precision_unsupported: u16,
    pub quantization_unevaluated: u16,
    pub quality_below_floor: u16,
    pub batch_unsupported: u16,
    pub batch_limited: u16,
    pub pressure_limited: u16,
    pub privacy_denied: u16,
    pub residency_unsupported: u16,
    pub cloud_grant_required: u16,
    pub thermal_limit: u16,
    pub power_limit: u16,
    pub memory_capacity: u16,
    pub deadline_missed: u16,
}

impl RejectionCounts {
    fn record_flags(&mut self, rejections: Rejections) {
        for rejection in Rejection::ALL {
            if !rejections.contains(rejection) {
                continue;
            }
            let counter = match rejection {
                Rejection::PrecisionUnsupported => &mut self.precision_unsupported,
                Rejection::QuantizationUnevaluated => &mut self.quantization_unevaluated,
                Rejection::QualityBelowFloor => &mut self.quality_below_floor,
                Rejection::BatchUnsupported => &mut self.batch_unsupported,
                Rejection::BatchLimited => &mut self.batch_limited,
                Rejection::PressureLimited => &mut self.pressure_limited,
                Rejection::PrivacyDenied => &mut self.privacy_denied,
                Rejection::ResidencyUnsupported => &mut self.residency_unsupported,
                Rejection::CloudGrantRequired => &mut self.cloud_grant_required,
                Rejection::ThermalLimit => &mut self.thermal_limit,
                Rejection::PowerLimit => &mut self.power_limit,
                Rejection::MemoryCapacity => &mut self.memory_capacity,
                Rejection::DeadlineMissed => &mut self.deadline_missed,
            };
            *counter = counter.saturating_add(1);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionDenial {
    pub job_id: u32,
    pub counts: RejectionCounts,
    pub cloud_withheld: bool,
    pub simulated: bool,
    pub hardware_qualified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    pub engine: EngineId,
    pub precision: Precision,
    pub batch: u32,
    pub residency: CacheResidency,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheKey {
    pub engine: EngineId,
    pub precision: Precision,
    pub privacy_domain: u16,
    pub privacy: PrivacyClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Job {
    pub id: u32,
    pub workload: WorkloadClass,
    pub items: u32,
    pub steps: u32,
    pub deadline_us: u64,
    pub quality_floor_bps: u16,
    pub privacy_domain: u16,
    pub privacy: PrivacyClass,
    pub cache_rule: CacheRule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerState {
    pub source: PowerSource,
    pub battery_percent: u8,
    pub power_saver: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerSource {
    Ac,
    Battery,
}

impl PowerState {
    pub const fn ac() -> Self {
        Self {
            source: PowerSource::Ac,
            battery_percent: 100,
            power_saver: false,
        }
    }

    pub const fn battery(battery_percent: u8, power_saver: bool) -> Self {
        Self {
            source: PowerSource::Battery,
            battery_percent,
            power_saver,
        }
    }

    pub const fn base_budget_mw(&self) -> u32 {
        match self.source {
            PowerSource::Ac => {
                if self.power_saver {
                    20_000
                } else {
                    65_000
                }
            }
            PowerSource::Battery => {
                let base = if self.battery_percent < 20 {
                    18_000
                } else {
                    35_000
                };
                if self.power_saver && base > 12_000 {
                    12_000
                } else {
                    base
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThermalState {
    pub celsius_mc: i32,
}

impl ThermalState {
    pub const fn new(celsius_mc: i32) -> Self {
        Self { celsius_mc }
    }

    pub fn band(&self) -> ThermalBand {
        if self.celsius_mc < 65_000 {
            ThermalBand::Nominal
        } else if self.celsius_mc < 80_000 {
            ThermalBand::Warm
        } else if self.celsius_mc < 90_000 {
            ThermalBand::Hot
        } else {
            ThermalBand::Critical
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataReleaseGrant {
    pub grant_id: u16,
    pub job_id: u32,
    pub privacy_domain: u16,
    pub privacy: PrivacyClass,
    pub max_uses: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementConfig {
    pub memory_total_bytes: u64,
    pub memory_reserve_bytes: u64,
}

pub const DEFAULT_CONFIG: PlacementConfig = PlacementConfig {
    memory_total_bytes: 64 * MIB,
    memory_reserve_bytes: 4 * MIB,
};

impl PlacementConfig {
    pub const fn new(memory_total_bytes: u64, memory_reserve_bytes: u64) -> Self {
        Self {
            memory_total_bytes,
            memory_reserve_bytes,
        }
    }
}

impl Default for PlacementConfig {
    fn default() -> Self {
        DEFAULT_CONFIG
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryUsage {
    pub total_bytes: u64,
    pub reserve_bytes: u64,
    pub external_used_bytes: u64,
    pub cache_used_bytes: u64,
    pub transient_used_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LedgerSummary {
    pub admitted_executions: u64,
    pub completed_executions: u64,
    pub cancelled_executions: u64,
    pub denied_admissions: u64,
    pub accepted_items: u64,
    pub cold_loads: u64,
    pub cold_load_us: u64,
    pub cold_load_energy_uj: u64,
    pub success_energy_uj: u64,
    pub failed_attempts: u64,
    pub failed_attempt_energy_uj: u64,
    pub failed_cold_load_energy_uj: u64,
    pub failed_compute_energy_uj: u64,
    pub failed_transfer_energy_uj: u64,
    pub total_energy_uj: u64,
    pub peak_latency_us: u64,
    pub cloud_executions: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvariantSummary {
    pub memory: MemoryUsage,
    pub cache_entries: u8,
    pub ledger: LedgerSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub placement: Placement,
    pub latency_us: u64,
    pub energy_uj: u64,
    pub quality_bps: u16,
    pub power_mw: u32,
    pub peak_transient_bytes: u64,
    pub cache_hit: bool,
    pub cold_load: bool,
    pub cloud_grant_id: Option<u16>,
    pub evictions: [Option<CacheKey>; MAX_RESIDENT_CACHES],
    pub eviction_count: u8,
    pub feasible_candidates: u16,
    pub simulated: bool,
    pub hardware_qualified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidateEvaluation {
    pub placement: Placement,
    pub rejections: Rejections,
    pub feasible: bool,
    pub latency_us: u64,
    pub energy_uj: u64,
    pub quality_bps: u16,
    pub power_mw: u32,
    pub peak_transient_bytes: u64,
    pub cache_hit: bool,
    pub cold_load: bool,
    pub cloud_grant_id: Option<u16>,
    pub evictions: [Option<CacheKey>; MAX_RESIDENT_CACHES],
    pub eviction_count: u8,
    pub simulated: bool,
    pub hardware_qualified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanOutcome {
    Selected(Selection),
    Wait(AdmissionDenial),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reevaluation {
    pub trigger: ChangeTrigger,
    pub previous: Placement,
    pub outcome: PlanOutcome,
    pub changed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionReport {
    pub job_id: u32,
    pub status: RunStatus,
    pub selection: Selection,
    pub latency_us: u64,
    pub energy_uj: u64,
    pub accepted_items: u32,
    pub cold_load_performed: bool,
    pub cold_load_us: u64,
    pub cold_load_energy_uj: u64,
    pub transfer_energy_uj: u64,
    pub compute_energy_uj: u64,
    pub evictions_applied: u16,
    pub cached_resident: bool,
    pub cloud_grant_id: Option<u16>,
    pub simulated: bool,
    pub hardware_qualified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionOutcome {
    Completed(ExecutionReport),
    Cancelled(ExecutionReport),
    Denied(AdmissionDenial),
}

#[derive(Debug, Clone, Copy)]
struct PrecisionSpec {
    supported: bool,
    quantization_evaluated: bool,
}

#[derive(Debug, Clone, Copy)]
struct EngineSpec {
    class: EngineClass,
    precision_specs: [PrecisionSpec; 3],
    max_batch: u32,
    base_weights_bytes: u64,
    workspace_base_bytes: u64,
    fixed_latency_us: u64,
    step_latency_us: u64,
    batch_latency_us: u64,
    cold_load_us: u64,
    transfer_latency_us: u64,
    fixed_energy_uj: u64,
    step_energy_uj: u64,
    cold_load_energy_uj: u64,
    transfer_energy_uj: u64,
    base_power_mw: u32,
    batch_power_mw: u32,
    resident_cache_supported: bool,
    simulated: bool,
    hardware_qualified: bool,
}

const fn precision_spec(supported: bool, quantization_evaluated: bool) -> PrecisionSpec {
    PrecisionSpec {
        supported,
        quantization_evaluated,
    }
}

fn fixture_engines() -> [EngineSpec; ENGINE_COUNT] {
    [
        EngineSpec {
            class: EngineClass::LocalCpu,
            precision_specs: [
                precision_spec(false, false),
                precision_spec(true, true),
                precision_spec(true, true),
            ],
            max_batch: 2,
            base_weights_bytes: 6 * MIB,
            workspace_base_bytes: 128 * KIB,
            fixed_latency_us: 500,
            step_latency_us: 1_200,
            batch_latency_us: 400,
            cold_load_us: 4_000,
            transfer_latency_us: 0,
            fixed_energy_uj: 500,
            step_energy_uj: 1_500,
            cold_load_energy_uj: 4_000,
            transfer_energy_uj: 0,
            base_power_mw: 7_000,
            batch_power_mw: 500,
            resident_cache_supported: true,
            simulated: true,
            hardware_qualified: false,
        },
        EngineSpec {
            class: EngineClass::LocalGpu,
            precision_specs: [
                precision_spec(true, true),
                precision_spec(true, true),
                precision_spec(true, false),
            ],
            max_batch: 4,
            base_weights_bytes: 12 * MIB,
            workspace_base_bytes: 256 * KIB,
            fixed_latency_us: 900,
            step_latency_us: 700,
            batch_latency_us: 250,
            cold_load_us: 6_000,
            transfer_latency_us: 0,
            fixed_energy_uj: 1_500,
            step_energy_uj: 1_800,
            cold_load_energy_uj: 12_000,
            transfer_energy_uj: 0,
            base_power_mw: 16_000,
            batch_power_mw: 1_000,
            resident_cache_supported: true,
            simulated: true,
            hardware_qualified: false,
        },
        EngineSpec {
            class: EngineClass::LocalNpu,
            precision_specs: [
                precision_spec(false, false),
                precision_spec(true, true),
                precision_spec(true, false),
            ],
            max_batch: 4,
            base_weights_bytes: 5 * MIB,
            workspace_base_bytes: 192 * KIB,
            fixed_latency_us: 1_500,
            step_latency_us: 900,
            batch_latency_us: 150,
            cold_load_us: 2_500,
            transfer_latency_us: 0,
            fixed_energy_uj: 400,
            step_energy_uj: 900,
            cold_load_energy_uj: 5_000,
            transfer_energy_uj: 0,
            base_power_mw: 4_500,
            batch_power_mw: 300,
            resident_cache_supported: true,
            simulated: true,
            hardware_qualified: false,
        },
        EngineSpec {
            class: EngineClass::RemoteCloud,
            precision_specs: [
                precision_spec(true, true),
                precision_spec(false, false),
                precision_spec(false, false),
            ],
            max_batch: 4,
            base_weights_bytes: 0,
            workspace_base_bytes: 8 * KIB,
            fixed_latency_us: 600,
            step_latency_us: 400,
            batch_latency_us: 100,
            cold_load_us: 0,
            transfer_latency_us: 35_000,
            fixed_energy_uj: 200,
            step_energy_uj: 300,
            cold_load_energy_uj: 0,
            transfer_energy_uj: 6_000,
            base_power_mw: 1_500,
            batch_power_mw: 100,
            resident_cache_supported: false,
            simulated: true,
            hardware_qualified: false,
        },
    ]
}

#[derive(Debug, Clone, Copy)]
struct CacheEntry {
    key: CacheKey,
    bytes: u64,
    pinned: bool,
    last_used_tick: u64,
}

#[derive(Debug, Clone, Copy)]
struct GrantEntry {
    grant: DataReleaseGrant,
    uses_used: u16,
    revoked: bool,
}

#[derive(Debug, Clone, Copy)]
struct ResolvedCandidate {
    placement: Placement,
    engine_class: EngineClass,
    resident_cache_supported: bool,
    rejections: Rejections,
    latency_us: u64,
    energy_uj: u64,
    quality_bps: u16,
    power_mw: u32,
    peak_transient_bytes: u64,
    weights_bytes: u64,
    cache_hit: bool,
    cold_load: bool,
    cold_load_us: u64,
    cold_load_energy_uj: u64,
    transfer_latency_us: u64,
    transfer_energy_uj: u64,
    per_batch_latency_us: u64,
    per_batch_energy_uj: u64,
    batches: u32,
    cloud_grant_id: Option<u16>,
    evictions: [Option<CacheKey>; MAX_RESIDENT_CACHES],
    eviction_count: u8,
    simulated: bool,
    hardware_qualified: bool,
}

impl ResolvedCandidate {
    fn to_selection(self, feasible_candidates: u16) -> Selection {
        Selection {
            placement: self.placement,
            latency_us: self.latency_us,
            energy_uj: self.energy_uj,
            quality_bps: self.quality_bps,
            power_mw: self.power_mw,
            peak_transient_bytes: self.peak_transient_bytes,
            cache_hit: self.cache_hit,
            cold_load: self.cold_load,
            cloud_grant_id: self.cloud_grant_id,
            evictions: self.evictions,
            eviction_count: self.eviction_count,
            feasible_candidates,
            simulated: self.simulated,
            hardware_qualified: self.hardware_qualified,
        }
    }

    fn to_evaluation(self) -> CandidateEvaluation {
        CandidateEvaluation {
            placement: self.placement,
            rejections: self.rejections,
            feasible: self.rejections.is_empty(),
            latency_us: self.latency_us,
            energy_uj: self.energy_uj,
            quality_bps: self.quality_bps,
            power_mw: self.power_mw,
            peak_transient_bytes: self.peak_transient_bytes,
            cache_hit: self.cache_hit,
            cold_load: self.cold_load,
            cloud_grant_id: self.cloud_grant_id,
            evictions: self.evictions,
            eviction_count: self.eviction_count,
            simulated: self.simulated,
            hardware_qualified: self.hardware_qualified,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AttemptSpend {
    elapsed_us: u64,
    cold_performed: bool,
    cold_us: u64,
    cold_energy_uj: u64,
    transfer_energy_uj: u64,
    compute_energy_uj: u64,
    evictions_applied: u16,
}

impl AttemptSpend {
    fn failed_energy_uj(self) -> u64 {
        self.cold_energy_uj
            .saturating_add(self.transfer_energy_uj)
            .saturating_add(self.compute_energy_uj)
    }
}

fn scale_ppm(value: u64, ppm: u64) -> u64 {
    ((value as u128 * ppm as u128) / PPM as u128) as u64
}

const fn thermal_latency_ppm(band: ThermalBand) -> u64 {
    match band {
        ThermalBand::Nominal => 1_000_000,
        ThermalBand::Warm => 1_100_000,
        ThermalBand::Hot => 1_500_000,
        ThermalBand::Critical => 2_500_000,
    }
}

const fn thermal_energy_ppm(band: ThermalBand) -> u64 {
    match band {
        ThermalBand::Nominal => 1_000_000,
        ThermalBand::Warm => 1_020_000,
        ThermalBand::Hot => 1_150_000,
        ThermalBand::Critical => 1_300_000,
    }
}

const fn thermal_power_cap_mw(band: ThermalBand) -> u32 {
    match band {
        ThermalBand::Nominal => 65_000,
        ThermalBand::Warm => 45_000,
        ThermalBand::Hot => 24_000,
        ThermalBand::Critical => 9_000,
    }
}

const fn thermal_batch_cap(band: ThermalBand) -> u32 {
    match band {
        ThermalBand::Nominal | ThermalBand::Warm => 4,
        ThermalBand::Hot => 2,
        ThermalBand::Critical => 1,
    }
}

const fn pressure_batch_cap(pressure: PressureLevel) -> u32 {
    match pressure {
        PressureLevel::Normal => 4,
        PressureLevel::Elevated | PressureLevel::High => 2,
        PressureLevel::Critical => 1,
    }
}

fn pressure_level(committed: u64, usable: u64) -> PressureLevel {
    if usable == 0 {
        return PressureLevel::Critical;
    }
    let scaled = committed as u128 * 1_000;
    let capacity = usable as u128;
    if scaled <= capacity * 600 {
        PressureLevel::Normal
    } else if scaled <= capacity * 800 {
        PressureLevel::Elevated
    } else if scaled <= capacity * 920 {
        PressureLevel::High
    } else {
        PressureLevel::Critical
    }
}

fn validate_job(job: &Job) -> Result<(), PlacementError> {
    if job.items == 0
        || job.items > MAX_ITEMS
        || job.steps == 0
        || job.steps > MAX_STEPS
        || job.deadline_us == 0
        || job.quality_floor_bps > 10_000
        || job.privacy_domain == 0
    {
        return Err(PlacementError::InvalidJob);
    }
    Ok(())
}

fn validate_thermal(thermal: ThermalState) -> Result<(), PlacementError> {
    if !(-40_000..=150_000).contains(&thermal.celsius_mc) {
        return Err(PlacementError::InvalidThermal);
    }
    Ok(())
}

fn validate_power(power: PowerState) -> Result<(), PlacementError> {
    if power.battery_percent > 100 {
        return Err(PlacementError::InvalidPower);
    }
    Ok(())
}

fn validate_grant(grant: &DataReleaseGrant) -> Result<(), PlacementError> {
    if grant.grant_id == 0 || grant.max_uses == 0 || grant.privacy_domain == 0 {
        return Err(PlacementError::InvalidGrant);
    }
    Ok(())
}

fn engine_index(engine: EngineId) -> Option<usize> {
    let index = engine.0 as usize;
    if index < ENGINE_COUNT {
        Some(index)
    } else {
        None
    }
}

fn cache_key_for(job: &Job, placement: Placement) -> CacheKey {
    CacheKey {
        engine: placement.engine,
        precision: placement.precision,
        privacy_domain: job.privacy_domain,
        privacy: job.privacy,
    }
}

fn cache_entry_less(left: &CacheEntry, right: &CacheEntry) -> bool {
    (
        left.pinned,
        left.last_used_tick,
        left.key.engine.0,
        left.key.precision.code(),
        left.key.privacy_domain,
        left.key.privacy.code(),
    ) < (
        right.pinned,
        right.last_used_tick,
        right.key.engine.0,
        right.key.precision.code(),
        right.key.privacy_domain,
        right.key.privacy.code(),
    )
}

fn placement_key(placement: &Placement) -> (u8, u8, u32, u8) {
    (
        placement.engine.0,
        placement.precision.code(),
        placement.batch,
        placement.residency.code(),
    )
}

fn candidate_better(
    workload: WorkloadClass,
    candidate: &ResolvedCandidate,
    best: &ResolvedCandidate,
) -> bool {
    let candidate_key = placement_key(&candidate.placement);
    let best_key = placement_key(&best.placement);
    match workload {
        WorkloadClass::Interactive => {
            (candidate.latency_us, candidate.energy_uj, candidate_key)
                < (best.latency_us, best.energy_uj, best_key)
        }
        WorkloadClass::BatchCompute => {
            (candidate.energy_uj, candidate.latency_us, candidate_key)
                < (best.energy_uj, best.latency_us, best_key)
        }
    }
}

fn median_of(values: &mut [u64], len: usize) -> u64 {
    if len == 0 {
        return 0;
    }
    values[..len].sort_unstable();
    let middle = len / 2;
    if len % 2 == 1 {
        values.get(middle).copied().unwrap_or(0)
    } else {
        let left = values.get(middle - 1).copied().unwrap_or(0);
        let right = values.get(middle).copied().unwrap_or(0);
        ((left as u128 + right as u128) / 2) as u64
    }
}

fn p95_of(values: &mut [u64], len: usize) -> u64 {
    if len == 0 {
        return 0;
    }
    values[..len].sort_unstable();
    let rank = (95 * len).div_ceil(100);
    let index = rank.saturating_sub(1).min(len - 1);
    values.get(index).copied().unwrap_or(0)
}

/// Deterministic placement service state model.
#[derive(Debug)]
pub struct PlacementService {
    config: PlacementConfig,
    engines: [EngineSpec; ENGINE_COUNT],
    external_used: u64,
    transient_used: u64,
    caches: [Option<CacheEntry>; MAX_RESIDENT_CACHES],
    power: PowerState,
    thermal: ThermalState,
    grants: [Option<GrantEntry>; MAX_GRANTS],
    ledger: LedgerSummary,
    tick: u64,
}

impl PlacementService {
    pub fn new(config: PlacementConfig) -> Result<Self, PlacementError> {
        if config.memory_total_bytes == 0
            || config.memory_reserve_bytes >= config.memory_total_bytes
        {
            return Err(PlacementError::InvalidConfig);
        }
        Ok(Self {
            config,
            engines: fixture_engines(),
            external_used: 0,
            transient_used: 0,
            caches: [None; MAX_RESIDENT_CACHES],
            power: PowerState::ac(),
            thermal: ThermalState::new(45_000),
            grants: [None; MAX_GRANTS],
            ledger: LedgerSummary::default(),
            tick: 0,
        })
    }

    pub const fn config(&self) -> PlacementConfig {
        self.config
    }

    pub const fn power(&self) -> PowerState {
        self.power
    }

    pub const fn thermal(&self) -> ThermalState {
        self.thermal
    }

    pub const fn ledger(&self) -> LedgerSummary {
        self.ledger
    }

    pub fn thermal_band(&self) -> ThermalBand {
        self.thermal.band()
    }

    pub fn power_budget_mw(&self) -> u32 {
        let base = self.power.base_budget_mw();
        let thermal_cap = thermal_power_cap_mw(self.thermal.band());
        if base < thermal_cap {
            base
        } else {
            thermal_cap
        }
    }

    pub fn set_external_memory_used(&mut self, bytes: u64) -> Result<(), PlacementError> {
        let committed_limit = self
            .config
            .memory_total_bytes
            .saturating_sub(self.config.memory_reserve_bytes);
        if bytes > committed_limit {
            return Err(PlacementError::MemoryLimitExceeded);
        }
        self.external_used = bytes;
        Ok(())
    }

    pub fn set_power(&mut self, power: PowerState) -> Result<(), PlacementError> {
        validate_power(power)?;
        self.power = power;
        Ok(())
    }

    pub fn set_thermal(&mut self, thermal: ThermalState) -> Result<(), PlacementError> {
        validate_thermal(thermal)?;
        self.thermal = thermal;
        Ok(())
    }

    pub fn cache_used_bytes(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.caches.iter().flatten() {
            total = total.saturating_add(entry.bytes);
        }
        total
    }

    pub fn cache_count(&self) -> u8 {
        let mut count = 0u8;
        for slot in &self.caches {
            if slot.is_some() {
                count = count.saturating_add(1);
            }
        }
        count
    }

    pub fn is_cached(&self, key: &CacheKey) -> bool {
        self.caches
            .iter()
            .any(|slot| matches!(slot, Some(entry) if entry.key == *key))
    }

    pub fn memory_usage(&self) -> MemoryUsage {
        MemoryUsage {
            total_bytes: self.config.memory_total_bytes,
            reserve_bytes: self.config.memory_reserve_bytes,
            external_used_bytes: self.external_used,
            cache_used_bytes: self.cache_used_bytes(),
            transient_used_bytes: self.transient_used,
        }
    }

    pub fn pressure(&self) -> PressureLevel {
        let usable = self
            .config
            .memory_total_bytes
            .saturating_sub(self.config.memory_reserve_bytes);
        if usable == 0 {
            return PressureLevel::Critical;
        }
        let committed = self.external_used.saturating_add(self.cache_used_bytes());
        pressure_level(committed, usable)
    }

    pub fn register_grant(&mut self, grant: DataReleaseGrant) -> Result<(), PlacementError> {
        validate_grant(&grant)?;
        for entry in self.grants.iter().flatten() {
            if entry.grant.grant_id == grant.grant_id {
                return Err(PlacementError::InvalidGrant);
            }
        }
        for slot in &mut self.grants {
            if slot.is_none() {
                *slot = Some(GrantEntry {
                    grant,
                    uses_used: 0,
                    revoked: false,
                });
                return Ok(());
            }
        }
        Err(PlacementError::GrantTableFull)
    }

    pub fn revoke_grant(&mut self, grant_id: u16) -> Result<(), PlacementError> {
        for entry in self.grants.iter_mut().flatten() {
            if entry.grant.grant_id == grant_id {
                entry.revoked = true;
                return Ok(());
            }
        }
        Err(PlacementError::GrantNotFound)
    }

    pub fn grant_remaining(&self, grant_id: u16) -> Option<u16> {
        for entry in self.grants.iter().flatten() {
            if entry.grant.grant_id != grant_id {
                continue;
            }
            if entry.revoked || entry.uses_used >= entry.grant.max_uses {
                return None;
            }
            return Some(entry.grant.max_uses - entry.uses_used);
        }
        None
    }

    fn find_cache_index(&self, key: &CacheKey) -> Option<usize> {
        for (index, slot) in self.caches.iter().enumerate() {
            if let Some(entry) = slot
                && entry.key == *key
            {
                return Some(index);
            }
        }
        None
    }

    fn find_cloud_grant(&self, job: &Job) -> Option<u16> {
        let mut selected: Option<u16> = None;
        for entry in self.grants.iter().flatten() {
            let grant = entry.grant;
            let active = !entry.revoked && entry.uses_used < grant.max_uses;
            let matches = grant.job_id == job.id
                && grant.privacy_domain == job.privacy_domain
                && grant.privacy == job.privacy;
            if active && matches {
                let better = match selected {
                    None => true,
                    Some(current) => grant.grant_id < current,
                };
                if better {
                    selected = Some(grant.grant_id);
                }
            }
        }
        selected
    }

    fn plan_evictions(
        &self,
        exclude: Option<CacheKey>,
        needed_bytes: u64,
        need_slot: bool,
    ) -> Option<([Option<CacheKey>; MAX_RESIDENT_CACHES], u8)> {
        let cache_used = self.cache_used_bytes();
        let mut free = self.config.memory_total_bytes as i128
            - self.config.memory_reserve_bytes as i128
            - self.external_used as i128
            - cache_used as i128;
        let need = needed_bytes as i128;
        let mut evictions = [None; MAX_RESIDENT_CACHES];
        if free >= need && !need_slot {
            return Some((evictions, 0));
        }

        let mut evictable = [None; MAX_RESIDENT_CACHES];
        let mut count = 0usize;
        for entry in self.caches.iter().flatten() {
            if Some(entry.key) == exclude {
                continue;
            }
            if let Some(target) = evictable.get_mut(count) {
                *target = Some(*entry);
            }
            count += 1;
        }

        let mut index = 1usize;
        while index < count {
            let mut cursor = index;
            while cursor > 0 {
                let Some(left) = evictable.get(cursor - 1).copied().flatten() else {
                    break;
                };
                let Some(right) = evictable.get(cursor).copied().flatten() else {
                    break;
                };
                if cache_entry_less(&right, &left) {
                    evictable.swap(cursor - 1, cursor);
                    cursor -= 1;
                } else {
                    break;
                }
            }
            index += 1;
        }

        let mut evicted_count = 0u8;
        let mut cursor = 0usize;
        while cursor < count && (free < need || (need_slot && evicted_count == 0)) {
            let Some(entry) = evictable.get(cursor).copied().flatten() else {
                break;
            };
            let slot = evicted_count as usize;
            if let Some(target) = evictions.get_mut(slot) {
                *target = Some(entry.key);
            }
            evicted_count = evicted_count.saturating_add(1);
            free += entry.bytes as i128;
            cursor += 1;
        }

        if free >= need && (!need_slot || evicted_count > 0) {
            Some((evictions, evicted_count))
        } else {
            None
        }
    }

    fn evaluate_resolved(
        &self,
        job: &Job,
        placement: Placement,
    ) -> Result<ResolvedCandidate, PlacementError> {
        let Some(index) = engine_index(placement.engine) else {
            return Err(PlacementError::UnknownEngine);
        };
        let engine = self.engines[index];
        let precision_spec = engine.precision_specs[placement.precision.index()];
        let pressure = self.pressure();
        let thermal_band = self.thermal.band();
        let mut rejections = Rejections::empty();

        if !precision_spec.supported {
            rejections.insert(Rejection::PrecisionUnsupported);
        } else if !precision_spec.quantization_evaluated {
            rejections.insert(Rejection::QuantizationUnevaluated);
        }
        let quality_bps = placement.precision.quality_bps();
        if quality_bps < job.quality_floor_bps {
            rejections.insert(Rejection::QualityBelowFloor);
        }

        let batch_candidate = BATCH_CANDIDATES.contains(&placement.batch);
        if placement.batch == 0
            || !batch_candidate
            || placement.batch > engine.max_batch
            || placement.batch > job.items
        {
            rejections.insert(Rejection::BatchUnsupported);
        }
        let effective_cap = if engine.class == EngineClass::RemoteCloud {
            pressure_batch_cap(pressure)
        } else {
            let pressure_cap = pressure_batch_cap(pressure);
            let thermal_cap = thermal_batch_cap(thermal_band);
            if pressure_cap < thermal_cap {
                pressure_cap
            } else {
                thermal_cap
            }
        };
        if placement.batch > effective_cap {
            rejections.insert(Rejection::BatchLimited);
        }

        if placement.residency != CacheResidency::Cold && !engine.resident_cache_supported {
            rejections.insert(Rejection::ResidencyUnsupported);
        }
        if placement.residency != CacheResidency::Cold && job.cache_rule == CacheRule::Ephemeral {
            rejections.insert(Rejection::PrivacyDenied);
        }
        match (placement.residency, pressure) {
            (CacheResidency::Pinned, PressureLevel::High | PressureLevel::Critical)
            | (CacheResidency::Warm, PressureLevel::Critical) => {
                rejections.insert(Rejection::PressureLimited);
            }
            _ => {}
        }
        if thermal_band == ThermalBand::Critical
            && matches!(engine.class, EngineClass::LocalGpu | EngineClass::LocalNpu)
        {
            rejections.insert(Rejection::ThermalLimit);
        }

        let power_mw = engine
            .base_power_mw
            .saturating_add(engine.batch_power_mw.saturating_mul(placement.batch));
        if power_mw > self.power_budget_mw() {
            rejections.insert(Rejection::PowerLimit);
        }

        let cloud_grant_id = if engine.class == EngineClass::RemoteCloud {
            match self.find_cloud_grant(job) {
                Some(grant_id) => Some(grant_id),
                None => {
                    rejections.insert(Rejection::CloudGrantRequired);
                    None
                }
            }
        } else {
            None
        };

        let safe_batch = if placement.batch == 0 {
            1
        } else {
            placement.batch
        };
        let key = cache_key_for(job, placement);
        let cache_hit = engine.resident_cache_supported
            && placement.residency != CacheResidency::Cold
            && self.is_cached(&key);
        let weights_bytes = scale_ppm(engine.base_weights_bytes, placement.precision.weight_ppm());
        let workspace_bytes = engine
            .workspace_base_bytes
            .saturating_mul(safe_batch as u64);
        let cold_load = weights_bytes > 0 && !cache_hit;
        let cold_load_us = if cold_load { engine.cold_load_us } else { 0 };
        let cold_load_energy_uj = if cold_load {
            engine.cold_load_energy_uj
        } else {
            0
        };

        let batches = job.items.div_ceil(safe_batch);
        let step_latency_raw = scale_ppm(
            engine.step_latency_us.saturating_mul(job.steps as u64),
            placement.precision.speed_ppm(),
        );
        let batch_latency_raw = engine
            .fixed_latency_us
            .saturating_add(step_latency_raw)
            .saturating_add(
                engine
                    .batch_latency_us
                    .saturating_mul(safe_batch.saturating_sub(1) as u64),
            );
        let latency_factor = if engine.class == EngineClass::RemoteCloud {
            PPM
        } else {
            thermal_latency_ppm(thermal_band)
        };
        let per_batch_latency_us = scale_ppm(batch_latency_raw, latency_factor);
        let latency_us = per_batch_latency_us
            .saturating_mul(batches as u64)
            .saturating_add(cold_load_us)
            .saturating_add(engine.transfer_latency_us);

        let step_energy_raw = scale_ppm(
            engine.step_energy_uj.saturating_mul(job.steps as u64),
            placement.precision.energy_ppm(),
        );
        let batch_energy_ppm = PPM.saturating_add(
            BATCH_ENERGY_STEP_PPM.saturating_mul(safe_batch.saturating_sub(1) as u64),
        );
        let per_batch_energy_raw = engine
            .fixed_energy_uj
            .saturating_add(scale_ppm(step_energy_raw, batch_energy_ppm));
        let energy_factor = if engine.class == EngineClass::RemoteCloud {
            PPM
        } else {
            thermal_energy_ppm(thermal_band)
        };
        let per_batch_energy_uj = scale_ppm(per_batch_energy_raw, energy_factor);
        let energy_uj = per_batch_energy_uj
            .saturating_mul(batches as u64)
            .saturating_add(cold_load_energy_uj)
            .saturating_add(engine.transfer_energy_uj);

        if latency_us > job.deadline_us {
            rejections.insert(Rejection::DeadlineMissed);
        }

        let peak_transient_bytes = if cache_hit {
            workspace_bytes
        } else {
            workspace_bytes.saturating_add(weights_bytes)
        };
        let retention_insert = engine.resident_cache_supported
            && placement.residency != CacheResidency::Cold
            && !cache_hit;
        let need_slot = retention_insert && self.cache_count() >= MAX_RESIDENT_CACHES as u8;
        let exclude = if cache_hit { Some(key) } else { None };
        let (evictions, eviction_count) =
            match self.plan_evictions(exclude, peak_transient_bytes, need_slot) {
                Some((evictions, count)) => (evictions, count),
                None => {
                    rejections.insert(Rejection::MemoryCapacity);
                    ([None; MAX_RESIDENT_CACHES], 0)
                }
            };

        Ok(ResolvedCandidate {
            placement,
            engine_class: engine.class,
            resident_cache_supported: engine.resident_cache_supported,
            rejections,
            latency_us,
            energy_uj,
            quality_bps,
            power_mw,
            peak_transient_bytes,
            weights_bytes,
            cache_hit,
            cold_load,
            cold_load_us,
            cold_load_energy_uj,
            transfer_latency_us: engine.transfer_latency_us,
            transfer_energy_uj: engine.transfer_energy_uj,
            per_batch_latency_us,
            per_batch_energy_uj,
            batches,
            cloud_grant_id,
            evictions,
            eviction_count,
            simulated: engine.simulated,
            hardware_qualified: engine.hardware_qualified,
        })
    }

    pub fn evaluate(
        &self,
        job: &Job,
        placement: Placement,
    ) -> Result<CandidateEvaluation, PlacementError> {
        validate_job(job)?;
        Ok(self.evaluate_resolved(job, placement)?.to_evaluation())
    }

    pub fn plan(&self, job: &Job) -> Result<PlanOutcome, PlacementError> {
        validate_job(job)?;
        let mut counts = RejectionCounts::default();
        let mut evaluated = 0u16;
        let mut feasible = 0u16;
        let mut best: Option<ResolvedCandidate> = None;
        for engine_ordinal in 0..ENGINE_COUNT {
            let engine = EngineId(engine_ordinal as u8);
            for precision in Precision::ALL {
                for batch in BATCH_CANDIDATES {
                    for residency in CacheResidency::ALL {
                        let placement = Placement {
                            engine,
                            precision,
                            batch,
                            residency,
                        };
                        let resolved = self.evaluate_resolved(job, placement)?;
                        evaluated = evaluated.saturating_add(1);
                        if resolved.rejections.is_empty() {
                            feasible = feasible.saturating_add(1);
                            let improve = match best {
                                None => true,
                                Some(current) => {
                                    candidate_better(job.workload, &resolved, &current)
                                }
                            };
                            if improve {
                                best = Some(resolved);
                            }
                        } else {
                            counts.record_flags(resolved.rejections);
                        }
                    }
                }
            }
        }
        counts.candidates_evaluated = evaluated;
        match best {
            Some(candidate) => Ok(PlanOutcome::Selected(candidate.to_selection(feasible))),
            None => Ok(PlanOutcome::Wait(AdmissionDenial {
                job_id: job.id,
                counts,
                cloud_withheld: counts.cloud_grant_required > 0,
                simulated: true,
                hardware_qualified: false,
            })),
        }
    }

    pub fn reevaluate(
        &self,
        job: &Job,
        previous: Placement,
        trigger: ChangeTrigger,
    ) -> Result<Reevaluation, PlacementError> {
        let outcome = self.plan(job)?;
        let new_placement = match outcome {
            PlanOutcome::Selected(selection) => Some(selection.placement),
            PlanOutcome::Wait(_) => None,
        };
        Ok(Reevaluation {
            trigger,
            previous,
            outcome,
            changed: new_placement != Some(previous),
        })
    }

    pub fn execute(&mut self, job: &Job) -> Result<ExecutionOutcome, PlacementError> {
        let mut always = |_checkpoint: Checkpoint| Control::Continue;
        self.execute_with_checkpoints(job, &mut always)
    }

    pub fn execute_with_checkpoints(
        &mut self,
        job: &Job,
        checkpoints: &mut dyn FnMut(Checkpoint) -> Control,
    ) -> Result<ExecutionOutcome, PlacementError> {
        validate_job(job)?;
        match self.plan(job)? {
            PlanOutcome::Wait(denial) => {
                self.ledger.denied_admissions = self.ledger.denied_admissions.saturating_add(1);
                Ok(ExecutionOutcome::Denied(denial))
            }
            PlanOutcome::Selected(selection) => {
                let resolved = self.evaluate_resolved(job, selection.placement)?;
                if !resolved.rejections.is_empty() {
                    return Err(PlacementError::InvariantViolation(
                        "selected placement became infeasible",
                    ));
                }
                self.run_resolved(job, resolved, selection, checkpoints)
            }
        }
    }

    pub fn execute_placement(
        &mut self,
        job: &Job,
        placement: Placement,
    ) -> Result<ExecutionOutcome, PlacementError> {
        let mut always = |_checkpoint: Checkpoint| Control::Continue;
        self.execute_placement_with_checkpoints(job, placement, &mut always)
    }

    fn execute_placement_with_checkpoints(
        &mut self,
        job: &Job,
        placement: Placement,
        checkpoints: &mut dyn FnMut(Checkpoint) -> Control,
    ) -> Result<ExecutionOutcome, PlacementError> {
        validate_job(job)?;
        let resolved = self.evaluate_resolved(job, placement)?;
        if !resolved.rejections.is_empty() {
            let mut counts = RejectionCounts {
                candidates_evaluated: 1,
                ..RejectionCounts::default()
            };
            counts.record_flags(resolved.rejections);
            self.ledger.denied_admissions = self.ledger.denied_admissions.saturating_add(1);
            return Ok(ExecutionOutcome::Denied(AdmissionDenial {
                job_id: job.id,
                counts,
                cloud_withheld: resolved.rejections.contains(Rejection::CloudGrantRequired),
                simulated: true,
                hardware_qualified: false,
            }));
        }
        let selection = resolved.to_selection(1);
        self.run_resolved(job, resolved, selection, checkpoints)
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    fn run_resolved(
        &mut self,
        job: &Job,
        candidate: ResolvedCandidate,
        selection: Selection,
        checkpoints: &mut dyn FnMut(Checkpoint) -> Control,
    ) -> Result<ExecutionOutcome, PlacementError> {
        if self.transient_used != 0 {
            return Err(PlacementError::InvariantViolation(
                "transient memory already reserved",
            ));
        }
        let eviction_count = candidate.eviction_count as usize;
        if eviction_count > MAX_RESIDENT_CACHES {
            return Err(PlacementError::InvariantViolation(
                "eviction plan out of bounds",
            ));
        }
        let mut eviction_slots = [None; MAX_RESIDENT_CACHES];
        let mut evicted_bytes = 0u64;
        for eviction_index in 0..eviction_count {
            let Some(key) = candidate.evictions.get(eviction_index).copied().flatten() else {
                return Err(PlacementError::InvariantViolation(
                    "eviction plan truncated",
                ));
            };
            for earlier in 0..eviction_index {
                if candidate.evictions.get(earlier).copied().flatten() == Some(key) {
                    return Err(PlacementError::InvariantViolation("duplicate eviction key"));
                }
            }
            let Some(slot) = self.find_cache_index(&key) else {
                return Err(PlacementError::InvariantViolation(
                    "eviction cache entry missing",
                ));
            };
            let Some(entry) = self.caches[slot] else {
                return Err(PlacementError::InvariantViolation(
                    "eviction cache entry missing",
                ));
            };
            let Some(next_bytes) = evicted_bytes.checked_add(entry.bytes) else {
                return Err(PlacementError::InvariantViolation(
                    "eviction bytes overflow",
                ));
            };
            evicted_bytes = next_bytes;
            if let Some(target) = eviction_slots.get_mut(eviction_index) {
                *target = Some(slot);
            }
        }
        let Some(cache_after_evictions) = self.cache_used_bytes().checked_sub(evicted_bytes) else {
            return Err(PlacementError::InvariantViolation(
                "eviction accounting underflow",
            ));
        };
        let committed = self
            .external_used
            .checked_add(self.config.memory_reserve_bytes)
            .and_then(|value| value.checked_add(cache_after_evictions))
            .and_then(|value| value.checked_add(candidate.peak_transient_bytes))
            .ok_or(PlacementError::InvariantViolation(
                "memory reservation overflow",
            ))?;
        if committed > self.config.memory_total_bytes {
            return Err(PlacementError::InvariantViolation(
                "memory reservation exceeds capacity",
            ));
        }
        let grant_slot =
            if candidate.engine_class == EngineClass::RemoteCloud {
                let Some(grant_id) = candidate.cloud_grant_id else {
                    return Err(PlacementError::InvariantViolation("cloud grant missing"));
                };
                let Some(slot) = self.grants.iter().position(
                    |entry| matches!(entry, Some(entry) if entry.grant.grant_id == grant_id),
                ) else {
                    return Err(PlacementError::InvariantViolation("cloud grant missing"));
                };
                let Some(entry) = self.grants[slot] else {
                    return Err(PlacementError::InvariantViolation("cloud grant missing"));
                };
                if entry.revoked || entry.uses_used >= entry.grant.max_uses {
                    return Err(PlacementError::InvariantViolation("cloud grant exhausted"));
                }
                Some(slot)
            } else {
                None
            };

        let mut evictions_applied = 0u16;
        for eviction_index in 0..eviction_count {
            let Some(slot) = eviction_slots.get(eviction_index).copied().flatten() else {
                return Err(PlacementError::InvariantViolation(
                    "eviction plan truncated",
                ));
            };
            if self.caches[slot].take().is_none() {
                return Err(PlacementError::InvariantViolation(
                    "eviction cache entry missing",
                ));
            }
            evictions_applied = evictions_applied.saturating_add(1);
        }

        if let Some(slot) = grant_slot {
            let Some(entry) = self.grants[slot].as_mut() else {
                return Err(PlacementError::InvariantViolation("cloud grant missing"));
            };
            entry.uses_used = entry.uses_used.saturating_add(1);
        }

        self.transient_used = candidate.peak_transient_bytes;
        let cloud = candidate.engine_class == EngineClass::RemoteCloud;

        if checkpoints(Checkpoint {
            stage: Stage::BeforeLoad,
            elapsed_us: 0,
            energy_uj: 0,
        }) == Control::Cancel
        {
            let spend = AttemptSpend {
                evictions_applied,
                ..AttemptSpend::default()
            };
            return self.finish_cancel(job, candidate, selection, spend, cloud);
        }

        let mut spend = AttemptSpend {
            evictions_applied,
            ..AttemptSpend::default()
        };
        if candidate.cold_load {
            spend.cold_performed = true;
            spend.cold_us = candidate.cold_load_us;
            spend.cold_energy_uj = candidate.cold_load_energy_uj;
            spend.elapsed_us = spend.elapsed_us.saturating_add(candidate.cold_load_us);
        }
        spend.transfer_energy_uj = candidate.transfer_energy_uj;
        spend.elapsed_us = spend
            .elapsed_us
            .saturating_add(candidate.transfer_latency_us);
        let spent_after_load = spend
            .cold_energy_uj
            .saturating_add(spend.transfer_energy_uj);
        if checkpoints(Checkpoint {
            stage: Stage::AfterLoad,
            elapsed_us: spend.elapsed_us,
            energy_uj: spent_after_load,
        }) == Control::Cancel
        {
            return self.finish_cancel(job, candidate, selection, spend, cloud);
        }

        for batch_index in 1..=candidate.batches {
            spend.elapsed_us = spend
                .elapsed_us
                .saturating_add(candidate.per_batch_latency_us);
            spend.compute_energy_uj = spend
                .compute_energy_uj
                .saturating_add(candidate.per_batch_energy_uj);
            let energy_uj = spend
                .cold_energy_uj
                .saturating_add(spend.transfer_energy_uj)
                .saturating_add(spend.compute_energy_uj);
            if checkpoints(Checkpoint {
                stage: Stage::AfterBatch {
                    completed: batch_index,
                    total: candidate.batches,
                },
                elapsed_us: spend.elapsed_us,
                energy_uj,
            }) == Control::Cancel
            {
                return self.finish_cancel(job, candidate, selection, spend, cloud);
            }
        }

        let total_energy_uj = spend
            .cold_energy_uj
            .saturating_add(spend.transfer_energy_uj)
            .saturating_add(spend.compute_energy_uj);
        if checkpoints(Checkpoint {
            stage: Stage::BeforeCommit,
            elapsed_us: spend.elapsed_us,
            energy_uj: total_energy_uj,
        }) == Control::Cancel
        {
            return self.finish_cancel(job, candidate, selection, spend, cloud);
        }

        let retained = candidate.resident_cache_supported
            && candidate.placement.residency != CacheResidency::Cold;
        if retained {
            let key = cache_key_for(job, candidate.placement);
            if candidate.cache_hit {
                let Some(slot) = self.find_cache_index(&key) else {
                    self.transient_used = self
                        .transient_used
                        .saturating_sub(candidate.peak_transient_bytes);
                    return Err(PlacementError::InvariantViolation(
                        "cache hit entry missing at commit",
                    ));
                };
                let tick = self.next_tick();
                if let Some(entry) = self.caches[slot].as_mut() {
                    entry.last_used_tick = tick;
                    if candidate.placement.residency == CacheResidency::Pinned {
                        entry.pinned = true;
                    }
                } else {
                    self.transient_used = self
                        .transient_used
                        .saturating_sub(candidate.peak_transient_bytes);
                    return Err(PlacementError::InvariantViolation(
                        "cache hit entry missing at commit",
                    ));
                }
            } else {
                let tick = self.next_tick();
                let mut free_slot: Option<usize> = None;
                for (index, slot) in self.caches.iter().enumerate() {
                    if slot.is_none() {
                        free_slot = Some(index);
                        break;
                    }
                }
                let Some(slot) = free_slot else {
                    self.transient_used = self
                        .transient_used
                        .saturating_sub(candidate.peak_transient_bytes);
                    return Err(PlacementError::InvariantViolation(
                        "cache slot unavailable at commit",
                    ));
                };
                self.caches[slot] = Some(CacheEntry {
                    key,
                    bytes: candidate.weights_bytes,
                    pinned: candidate.placement.residency == CacheResidency::Pinned,
                    last_used_tick: tick,
                });
            }
        }
        let Some(remaining) = self
            .transient_used
            .checked_sub(candidate.peak_transient_bytes)
        else {
            return Err(PlacementError::InvariantViolation(
                "transient memory underflow",
            ));
        };
        self.transient_used = remaining;

        let report = ExecutionReport {
            job_id: job.id,
            status: RunStatus::Completed,
            selection,
            latency_us: candidate.latency_us,
            energy_uj: candidate.energy_uj,
            accepted_items: job.items,
            cold_load_performed: candidate.cold_load,
            cold_load_us: candidate.cold_load_us,
            cold_load_energy_uj: candidate.cold_load_energy_uj,
            transfer_energy_uj: candidate.transfer_energy_uj,
            compute_energy_uj: candidate
                .per_batch_energy_uj
                .saturating_mul(candidate.batches as u64),
            evictions_applied,
            cached_resident: retained,
            cloud_grant_id: candidate.cloud_grant_id,
            simulated: candidate.simulated,
            hardware_qualified: candidate.hardware_qualified,
        };
        self.record_completed(&report);
        Ok(ExecutionOutcome::Completed(report))
    }

    fn finish_cancel(
        &mut self,
        job: &Job,
        candidate: ResolvedCandidate,
        selection: Selection,
        spend: AttemptSpend,
        cloud: bool,
    ) -> Result<ExecutionOutcome, PlacementError> {
        let Some(remaining) = self
            .transient_used
            .checked_sub(candidate.peak_transient_bytes)
        else {
            return Err(PlacementError::InvariantViolation(
                "transient memory underflow",
            ));
        };
        self.transient_used = remaining;
        let energy_uj = spend.failed_energy_uj();
        let report = ExecutionReport {
            job_id: job.id,
            status: RunStatus::Cancelled,
            selection,
            latency_us: spend.elapsed_us,
            energy_uj,
            accepted_items: 0,
            cold_load_performed: spend.cold_performed,
            cold_load_us: spend.cold_us,
            cold_load_energy_uj: spend.cold_energy_uj,
            transfer_energy_uj: spend.transfer_energy_uj,
            compute_energy_uj: spend.compute_energy_uj,
            evictions_applied: spend.evictions_applied,
            cached_resident: false,
            cloud_grant_id: candidate.cloud_grant_id,
            simulated: candidate.simulated,
            hardware_qualified: candidate.hardware_qualified,
        };
        self.record_cancelled(&report, cloud);
        Ok(ExecutionOutcome::Cancelled(report))
    }

    fn record_completed(&mut self, report: &ExecutionReport) {
        let ledger = &mut self.ledger;
        ledger.admitted_executions = ledger.admitted_executions.saturating_add(1);
        ledger.completed_executions = ledger.completed_executions.saturating_add(1);
        ledger.accepted_items = ledger
            .accepted_items
            .saturating_add(report.accepted_items as u64);
        ledger.success_energy_uj = ledger.success_energy_uj.saturating_add(report.energy_uj);
        ledger.total_energy_uj = ledger.total_energy_uj.saturating_add(report.energy_uj);
        if report.cold_load_performed {
            ledger.cold_loads = ledger.cold_loads.saturating_add(1);
            ledger.cold_load_us = ledger.cold_load_us.saturating_add(report.cold_load_us);
            ledger.cold_load_energy_uj = ledger
                .cold_load_energy_uj
                .saturating_add(report.cold_load_energy_uj);
        }
        ledger.peak_latency_us = ledger.peak_latency_us.max(report.latency_us);
        if report.selection.placement.engine == ENGINE_REMOTE_CLOUD {
            ledger.cloud_executions = ledger.cloud_executions.saturating_add(1);
        }
    }

    fn record_cancelled(&mut self, report: &ExecutionReport, cloud: bool) {
        let ledger = &mut self.ledger;
        ledger.admitted_executions = ledger.admitted_executions.saturating_add(1);
        ledger.cancelled_executions = ledger.cancelled_executions.saturating_add(1);
        ledger.failed_attempts = ledger.failed_attempts.saturating_add(1);
        ledger.failed_attempt_energy_uj = ledger
            .failed_attempt_energy_uj
            .saturating_add(report.energy_uj);
        ledger.failed_cold_load_energy_uj = ledger
            .failed_cold_load_energy_uj
            .saturating_add(report.cold_load_energy_uj);
        ledger.failed_compute_energy_uj = ledger
            .failed_compute_energy_uj
            .saturating_add(report.compute_energy_uj);
        ledger.failed_transfer_energy_uj = ledger
            .failed_transfer_energy_uj
            .saturating_add(report.transfer_energy_uj);
        ledger.total_energy_uj = ledger.total_energy_uj.saturating_add(report.energy_uj);
        if report.cold_load_performed {
            ledger.cold_loads = ledger.cold_loads.saturating_add(1);
            ledger.cold_load_us = ledger.cold_load_us.saturating_add(report.cold_load_us);
            ledger.cold_load_energy_uj = ledger
                .cold_load_energy_uj
                .saturating_add(report.cold_load_energy_uj);
        }
        if cloud {
            ledger.cloud_executions = ledger.cloud_executions.saturating_add(1);
        }
    }

    pub fn verify_invariants(&self) -> Result<InvariantSummary, PlacementError> {
        if self.transient_used != 0 {
            return Err(PlacementError::InvariantViolation(
                "transient memory not released",
            ));
        }
        if self
            .external_used
            .saturating_add(self.config.memory_reserve_bytes)
            > self.config.memory_total_bytes
        {
            return Err(PlacementError::InvariantViolation(
                "external memory exceeds capacity",
            ));
        }
        let cache_used = self.cache_used_bytes();
        if self
            .external_used
            .saturating_add(self.config.memory_reserve_bytes)
            .saturating_add(cache_used)
            > self.config.memory_total_bytes
        {
            return Err(PlacementError::InvariantViolation(
                "resident caches exceed memory capacity",
            ));
        }
        for (index, slot) in self.caches.iter().enumerate() {
            let Some(entry) = slot else {
                continue;
            };
            if entry.bytes == 0 {
                return Err(PlacementError::InvariantViolation(
                    "resident cache entry has zero bytes",
                ));
            }
            for duplicate in self.caches.iter().skip(index + 1).flatten() {
                if duplicate.key == entry.key {
                    return Err(PlacementError::InvariantViolation(
                        "duplicate resident cache key",
                    ));
                }
            }
        }
        let ledger = self.ledger;
        if ledger.admitted_executions
            != ledger
                .completed_executions
                .saturating_add(ledger.cancelled_executions)
        {
            return Err(PlacementError::InvariantViolation(
                "ledger execution counts inconsistent",
            ));
        }
        if ledger.failed_attempts != ledger.cancelled_executions {
            return Err(PlacementError::InvariantViolation(
                "ledger failed attempts inconsistent",
            ));
        }
        let failed_sum = ledger
            .failed_cold_load_energy_uj
            .saturating_add(ledger.failed_compute_energy_uj)
            .saturating_add(ledger.failed_transfer_energy_uj);
        if ledger.failed_attempt_energy_uj != failed_sum {
            return Err(PlacementError::InvariantViolation(
                "ledger failed energy breakdown inconsistent",
            ));
        }
        if ledger.total_energy_uj
            != ledger
                .success_energy_uj
                .saturating_add(ledger.failed_attempt_energy_uj)
        {
            return Err(PlacementError::InvariantViolation(
                "ledger total energy inconsistent",
            ));
        }
        if ledger.failed_cold_load_energy_uj > ledger.cold_load_energy_uj {
            return Err(PlacementError::InvariantViolation(
                "ledger failed cold load energy exceeds cold load total",
            ));
        }
        Ok(InvariantSummary {
            memory: self.memory_usage(),
            cache_entries: self.cache_count(),
            ledger,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiteCase {
    pub id: u32,
    pub name: &'static str,
    pub job: Job,
    pub external_memory_bytes: u64,
    pub power: PowerState,
    pub thermal: ThermalState,
    pub cancel_first_after_load: bool,
    pub expect_denied: bool,
}

const fn interactive_suite_job(
    id: u32,
    privacy_domain: u16,
    privacy: PrivacyClass,
    cache_rule: CacheRule,
) -> Job {
    Job {
        id,
        workload: WorkloadClass::Interactive,
        items: 1,
        steps: 8,
        deadline_us: INTERACTION_TARGET_US,
        quality_floor_bps: 9_850,
        privacy_domain,
        privacy,
        cache_rule,
    }
}

const fn compute_suite_job(
    id: u32,
    privacy_domain: u16,
    privacy: PrivacyClass,
    cache_rule: CacheRule,
) -> Job {
    Job {
        id,
        workload: WorkloadClass::BatchCompute,
        items: 8,
        steps: 8,
        deadline_us: 150_000,
        quality_floor_bps: 9_700,
        privacy_domain,
        privacy,
        cache_rule,
    }
}

static FROZEN_SUITE: [SuiteCase; FROZEN_SUITE_CASE_COUNT] = [
    SuiteCase {
        id: 1,
        name: "interactive_cold_public",
        job: interactive_suite_job(101, 1, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 2,
        name: "interactive_warm_hit_public",
        job: interactive_suite_job(102, 1, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 3,
        name: "interactive_private_domain",
        job: interactive_suite_job(103, 2, PrivacyClass::Private, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 4,
        name: "interactive_elevated_pressure",
        job: interactive_suite_job(104, 1, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 40 * MIB,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 5,
        name: "interactive_thermal_hot",
        job: interactive_suite_job(105, 1, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(86_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 6,
        name: "interactive_critical_thermal_queued",
        job: interactive_suite_job(106, 4, PrivacyClass::Private, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(97_000),
        cancel_first_after_load: false,
        expect_denied: true,
    },
    SuiteCase {
        id: 7,
        name: "compute_cold_public",
        job: compute_suite_job(201, 5, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 8,
        name: "compute_warm_hit_public",
        job: compute_suite_job(202, 5, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 9,
        name: "compute_warm_hit_public_repeat",
        job: compute_suite_job(203, 5, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 10,
        name: "compute_thermal_hot",
        job: compute_suite_job(204, 5, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(86_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 11,
        name: "compute_low_battery_saver",
        job: compute_suite_job(205, 6, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 0,
        power: PowerState::battery(15, true),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 12,
        name: "compute_high_memory_pressure",
        job: compute_suite_job(206, 5, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 37 * MIB,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 13,
        name: "compute_memory_critical",
        job: compute_suite_job(207, 5, PrivacyClass::Public, CacheRule::DomainScoped),
        external_memory_bytes: 56 * MIB,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: false,
        expect_denied: false,
    },
    SuiteCase {
        id: 14,
        name: "compute_ephemeral_cancel_retry",
        job: compute_suite_job(208, 7, PrivacyClass::Private, CacheRule::Ephemeral),
        external_memory_bytes: 0,
        power: PowerState::ac(),
        thermal: ThermalState::new(45_000),
        cancel_first_after_load: true,
        expect_denied: false,
    },
];

pub fn frozen_suite() -> &'static [SuiteCase; FROZEN_SUITE_CASE_COUNT] {
    &FROZEN_SUITE
}

pub fn frozen_suite_sha256() -> [u8; 32] {
    let mut hasher = sha256::Sha256::new();
    hasher.update(b"PLACE-FROZEN-SUITE-v1\0");
    for case in &FROZEN_SUITE {
        hasher.update(&case.id.to_le_bytes());
        hasher.update(&(case.name.len() as u16).to_le_bytes());
        hasher.update(case.name.as_bytes());
        hasher.update(&case.job.id.to_le_bytes());
        hasher.update(&[case.job.workload.code()]);
        hasher.update(&case.job.items.to_le_bytes());
        hasher.update(&case.job.steps.to_le_bytes());
        hasher.update(&case.job.deadline_us.to_le_bytes());
        hasher.update(&case.job.quality_floor_bps.to_le_bytes());
        hasher.update(&case.job.privacy_domain.to_le_bytes());
        hasher.update(&[case.job.privacy.code()]);
        hasher.update(&[case.job.cache_rule.code()]);
        hasher.update(&case.external_memory_bytes.to_le_bytes());
        let source_code = match case.power.source {
            PowerSource::Ac => 0u8,
            PowerSource::Battery => 1u8,
        };
        hasher.update(&[source_code]);
        hasher.update(&[case.power.battery_percent]);
        hasher.update(&[u8::from(case.power.power_saver)]);
        hasher.update(&case.thermal.celsius_mc.to_le_bytes());
        hasher.update(&[u8::from(case.cancel_first_after_load)]);
        hasher.update(&[u8::from(case.expect_denied)]);
    }
    hasher.finalize()
}

pub fn frozen_suite_digest_hex() -> [u8; 64] {
    let digest = frozen_suite_sha256();
    sha256::hex_encode(&digest)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiteCaseReport {
    pub case_id: u32,
    pub name: &'static str,
    pub workload: WorkloadClass,
    pub expected_denied: bool,
    pub status: SuiteCaseStatus,
    pub placement: Option<Placement>,
    pub latency_us: u64,
    pub energy_uj: u64,
    pub energy_per_result_uj: u64,
    pub quality_bps: u16,
    pub accepted_items: u32,
    pub cold_loads: u16,
    pub cold_load_energy_uj: u64,
    pub failed_attempts: u16,
    pub failed_attempt_energy_uj: u64,
    pub cache_hit: bool,
    pub evictions: u16,
    pub cloud_grant_id: Option<u16>,
    pub cloud_withheld: bool,
    pub simulated: bool,
    pub hardware_qualified: bool,
}

impl SuiteCaseReport {
    const fn empty() -> Self {
        Self {
            case_id: 0,
            name: "",
            workload: WorkloadClass::Interactive,
            expected_denied: false,
            status: SuiteCaseStatus::Denied,
            placement: None,
            latency_us: 0,
            energy_uj: 0,
            energy_per_result_uj: 0,
            quality_bps: 0,
            accepted_items: 0,
            cold_loads: 0,
            cold_load_energy_uj: 0,
            failed_attempts: 0,
            failed_attempt_energy_uj: 0,
            cache_hit: false,
            evictions: 0,
            cloud_grant_id: None,
            cloud_withheld: false,
            simulated: true,
            hardware_qualified: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedBaseline {
    pub placement: Placement,
    pub median_energy_per_result_uj: u64,
    pub mean_quality_bps: u16,
    pub completed_cases: u16,
    pub total_energy_uj: u64,
    pub cold_loads: u64,
    pub cold_load_energy_uj: u64,
    pub failed_attempt_energy_uj: u64,
    pub simulated: bool,
    pub hardware_qualified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteReport {
    pub suite_name: &'static str,
    pub suite_sha256: [u8; 32],
    pub suite_digest_hex: [u8; 64],
    pub status: SuiteStatus,
    pub all_targets_met: bool,
    pub simulated: bool,
    pub hardware_qualified: bool,
    pub hardware_qualification: &'static str,
    pub metric_provenance: &'static str,
    pub cases: [SuiteCaseReport; FROZEN_SUITE_CASE_COUNT],
    pub case_count: usize,
    pub denied_cases: u16,
    pub admission_target_met: bool,
    pub interactive_completed: u16,
    pub interactive_denied: u16,
    pub interactive_p95_latency_us: u64,
    pub interaction_target_us: u64,
    pub interaction_target_met: bool,
    pub compute_completed: u16,
    pub adaptive_median_energy_per_result_uj: u64,
    pub adaptive_mean_quality_bps: u16,
    pub adaptive_accepted_items: u64,
    pub adaptive_total_energy_uj: u64,
    pub adaptive_cold_loads: u64,
    pub adaptive_cold_load_energy_uj: u64,
    pub adaptive_failed_attempts: u64,
    pub adaptive_failed_attempt_energy_uj: u64,
    pub adaptive_failed_cold_load_energy_uj: u64,
    pub cloud_fallbacks: u64,
    pub cloud_withheld_denials: u16,
    pub baseline: Option<FixedBaseline>,
    pub compute_target_bps: u32,
    pub compute_improvement_bps: u32,
    pub compute_target_met: bool,
    pub quality_delta_bps: i32,
    pub quality_target_met: bool,
}

fn load_case_ambient(
    service: &mut PlacementService,
    case: &SuiteCase,
) -> Result<(), PlacementError> {
    service.set_external_memory_used(case.external_memory_bytes)?;
    service.set_power(case.power)?;
    service.set_thermal(case.thermal)
}

fn completed_case_report(
    case: &SuiteCase,
    report: &ExecutionReport,
    failed_energy_uj: u64,
    failed_cold_load_energy_uj: u64,
    failed_attempts: u16,
    cold_loads: u16,
    evictions: u16,
) -> SuiteCaseReport {
    let energy_uj = report.energy_uj.saturating_add(failed_energy_uj);
    let accepted_items = report.accepted_items;
    let energy_per_result_uj = if accepted_items > 0 {
        energy_uj / accepted_items as u64
    } else {
        0
    };
    SuiteCaseReport {
        case_id: case.id,
        name: case.name,
        workload: case.job.workload,
        expected_denied: case.expect_denied,
        status: SuiteCaseStatus::Completed,
        placement: Some(report.selection.placement),
        latency_us: report.latency_us,
        energy_uj,
        energy_per_result_uj,
        quality_bps: report.selection.quality_bps,
        accepted_items,
        cold_loads: cold_loads.saturating_add(u16::from(report.cold_load_performed)),
        cold_load_energy_uj: failed_cold_load_energy_uj.saturating_add(report.cold_load_energy_uj),
        failed_attempts,
        failed_attempt_energy_uj: failed_energy_uj,
        cache_hit: report.selection.cache_hit,
        evictions: evictions.saturating_add(report.evictions_applied),
        cloud_grant_id: report.cloud_grant_id,
        cloud_withheld: false,
        simulated: report.simulated,
        hardware_qualified: report.hardware_qualified,
    }
}

fn cancelled_case_report(
    case: &SuiteCase,
    report: &ExecutionReport,
    failed_energy_uj: u64,
    failed_cold_load_energy_uj: u64,
    failed_attempts: u16,
    cold_loads: u16,
    evictions: u16,
) -> SuiteCaseReport {
    SuiteCaseReport {
        case_id: case.id,
        name: case.name,
        workload: case.job.workload,
        expected_denied: case.expect_denied,
        status: SuiteCaseStatus::Cancelled,
        placement: Some(report.selection.placement),
        latency_us: report.latency_us,
        energy_uj: report.energy_uj.saturating_add(failed_energy_uj),
        energy_per_result_uj: 0,
        quality_bps: report.selection.quality_bps,
        accepted_items: 0,
        cold_loads: cold_loads.saturating_add(u16::from(report.cold_load_performed)),
        cold_load_energy_uj: failed_cold_load_energy_uj.saturating_add(report.cold_load_energy_uj),
        failed_attempts: failed_attempts.saturating_add(1),
        failed_attempt_energy_uj: report.energy_uj.saturating_add(failed_energy_uj),
        cache_hit: report.selection.cache_hit,
        evictions: evictions.saturating_add(report.evictions_applied),
        cloud_grant_id: report.cloud_grant_id,
        cloud_withheld: false,
        simulated: report.simulated,
        hardware_qualified: report.hardware_qualified,
    }
}

fn denied_case_report(
    case: &SuiteCase,
    denial: &AdmissionDenial,
    failed_energy_uj: u64,
    failed_cold_load_energy_uj: u64,
    failed_attempts: u16,
    cold_loads: u16,
    evictions: u16,
) -> SuiteCaseReport {
    SuiteCaseReport {
        case_id: case.id,
        name: case.name,
        workload: case.job.workload,
        expected_denied: case.expect_denied,
        status: SuiteCaseStatus::Denied,
        placement: None,
        latency_us: 0,
        energy_uj: failed_energy_uj,
        energy_per_result_uj: 0,
        quality_bps: 0,
        accepted_items: 0,
        cold_loads,
        cold_load_energy_uj: failed_cold_load_energy_uj,
        failed_attempts,
        failed_attempt_energy_uj: failed_energy_uj,
        cache_hit: false,
        evictions,
        cloud_grant_id: None,
        cloud_withheld: denial.cloud_withheld,
        simulated: denial.simulated,
        hardware_qualified: denial.hardware_qualified,
    }
}

fn run_adaptive_case(
    service: &mut PlacementService,
    case: &SuiteCase,
) -> Result<SuiteCaseReport, PlacementError> {
    let mut failed_energy_uj = 0u64;
    let mut failed_cold_load_energy_uj = 0u64;
    let mut failed_attempts = 0u16;
    let mut cold_loads = 0u16;
    let mut evictions = 0u16;
    if case.cancel_first_after_load {
        let mut cancel_after_load = |checkpoint: Checkpoint| match checkpoint.stage {
            Stage::AfterLoad => Control::Cancel,
            _ => Control::Continue,
        };
        match service.execute_with_checkpoints(&case.job, &mut cancel_after_load)? {
            ExecutionOutcome::Completed(report) => {
                return Ok(completed_case_report(
                    case,
                    &report,
                    failed_energy_uj,
                    failed_cold_load_energy_uj,
                    failed_attempts,
                    cold_loads,
                    evictions,
                ));
            }
            ExecutionOutcome::Cancelled(report) => {
                failed_energy_uj = report.energy_uj;
                failed_cold_load_energy_uj = report.cold_load_energy_uj;
                failed_attempts = 1;
                cold_loads = cold_loads.saturating_add(u16::from(report.cold_load_performed));
                evictions = evictions.saturating_add(report.evictions_applied);
            }
            ExecutionOutcome::Denied(denial) => {
                return Ok(denied_case_report(
                    case,
                    &denial,
                    failed_energy_uj,
                    failed_cold_load_energy_uj,
                    failed_attempts,
                    cold_loads,
                    evictions,
                ));
            }
        }
    }
    match service.execute(&case.job)? {
        ExecutionOutcome::Completed(report) => Ok(completed_case_report(
            case,
            &report,
            failed_energy_uj,
            failed_cold_load_energy_uj,
            failed_attempts,
            cold_loads,
            evictions,
        )),
        ExecutionOutcome::Cancelled(report) => Ok(cancelled_case_report(
            case,
            &report,
            failed_energy_uj,
            failed_cold_load_energy_uj,
            failed_attempts,
            cold_loads,
            evictions,
        )),
        ExecutionOutcome::Denied(denial) => Ok(denied_case_report(
            case,
            &denial,
            failed_energy_uj,
            failed_cold_load_energy_uj,
            failed_attempts,
            cold_loads,
            evictions,
        )),
    }
}

fn run_fixed_case(
    service: &mut PlacementService,
    case: &SuiteCase,
    placement: Placement,
) -> Result<SuiteCaseReport, PlacementError> {
    let mut failed_energy_uj = 0u64;
    let mut failed_cold_load_energy_uj = 0u64;
    let mut failed_attempts = 0u16;
    let mut cold_loads = 0u16;
    let mut evictions = 0u16;
    if case.cancel_first_after_load {
        let mut cancel_after_load = |checkpoint: Checkpoint| match checkpoint.stage {
            Stage::AfterLoad => Control::Cancel,
            _ => Control::Continue,
        };
        match service.execute_placement_with_checkpoints(
            &case.job,
            placement,
            &mut cancel_after_load,
        )? {
            ExecutionOutcome::Completed(report) => {
                return Ok(completed_case_report(
                    case,
                    &report,
                    failed_energy_uj,
                    failed_cold_load_energy_uj,
                    failed_attempts,
                    cold_loads,
                    evictions,
                ));
            }
            ExecutionOutcome::Cancelled(report) => {
                failed_energy_uj = report.energy_uj;
                failed_cold_load_energy_uj = report.cold_load_energy_uj;
                failed_attempts = 1;
                cold_loads = cold_loads.saturating_add(u16::from(report.cold_load_performed));
                evictions = evictions.saturating_add(report.evictions_applied);
            }
            ExecutionOutcome::Denied(denial) => {
                return Ok(denied_case_report(
                    case,
                    &denial,
                    failed_energy_uj,
                    failed_cold_load_energy_uj,
                    failed_attempts,
                    cold_loads,
                    evictions,
                ));
            }
        }
    }
    match service.execute_placement(&case.job, placement)? {
        ExecutionOutcome::Completed(report) => Ok(completed_case_report(
            case,
            &report,
            failed_energy_uj,
            failed_cold_load_energy_uj,
            failed_attempts,
            cold_loads,
            evictions,
        )),
        ExecutionOutcome::Cancelled(report) => Ok(cancelled_case_report(
            case,
            &report,
            failed_energy_uj,
            failed_cold_load_energy_uj,
            failed_attempts,
            cold_loads,
            evictions,
        )),
        ExecutionOutcome::Denied(denial) => Ok(denied_case_report(
            case,
            &denial,
            failed_energy_uj,
            failed_cold_load_energy_uj,
            failed_attempts,
            cold_loads,
            evictions,
        )),
    }
}

fn evaluate_fixed_candidate(
    config: &PlacementConfig,
    placement: Placement,
    adaptive_cases: &[SuiteCaseReport; FROZEN_SUITE_CASE_COUNT],
) -> Result<Option<FixedBaseline>, PlacementError> {
    let mut service = PlacementService::new(*config)?;
    let mut reports = [SuiteCaseReport::empty(); FROZEN_SUITE_CASE_COUNT];
    for (index, case) in FROZEN_SUITE.iter().enumerate() {
        load_case_ambient(&mut service, case)?;
        let report = run_fixed_case(&mut service, case, placement)?;
        let adaptive_completed = adaptive_cases[index].status == SuiteCaseStatus::Completed;
        let fixed_completed = report.status == SuiteCaseStatus::Completed;
        if adaptive_completed != fixed_completed {
            return Ok(None);
        }
        reports[index] = report;
    }
    let _invariants = service.verify_invariants()?;
    let ledger = service.ledger();
    let mut energies = [0u64; FROZEN_SUITE_CASE_COUNT];
    let mut energy_count = 0usize;
    let mut quality_sum = 0u64;
    let mut item_sum = 0u64;
    for report in &reports {
        if report.status == SuiteCaseStatus::Completed {
            energies[energy_count] = report.energy_per_result_uj;
            energy_count += 1;
            quality_sum = quality_sum
                .saturating_add(report.quality_bps as u64 * report.accepted_items as u64);
            item_sum = item_sum.saturating_add(report.accepted_items as u64);
        }
    }
    let median = median_of(&mut energies, energy_count);
    let mean_quality_bps = quality_sum
        .checked_div(item_sum)
        .map(|value| value as u16)
        .unwrap_or(0);
    Ok(Some(FixedBaseline {
        placement,
        median_energy_per_result_uj: median,
        mean_quality_bps,
        completed_cases: energy_count as u16,
        total_energy_uj: ledger.total_energy_uj,
        cold_loads: ledger.cold_loads,
        cold_load_energy_uj: ledger.cold_load_energy_uj,
        failed_attempt_energy_uj: ledger.failed_attempt_energy_uj,
        simulated: true,
        hardware_qualified: false,
    }))
}

fn find_best_fixed_baseline(
    config: &PlacementConfig,
    adaptive_cases: &[SuiteCaseReport; FROZEN_SUITE_CASE_COUNT],
) -> Result<Option<FixedBaseline>, PlacementError> {
    let local_engines = [ENGINE_LOCAL_CPU, ENGINE_LOCAL_GPU, ENGINE_LOCAL_NPU];
    let mut best: Option<FixedBaseline> = None;
    for engine in local_engines {
        for precision in Precision::ALL {
            for batch in BATCH_CANDIDATES {
                for residency in CacheResidency::ALL {
                    let placement = Placement {
                        engine,
                        precision,
                        batch,
                        residency,
                    };
                    let Some(baseline) =
                        evaluate_fixed_candidate(config, placement, adaptive_cases)?
                    else {
                        continue;
                    };
                    let better = match best {
                        None => true,
                        Some(current) => {
                            (
                                baseline.median_energy_per_result_uj,
                                baseline.total_energy_uj,
                            ) < (current.median_energy_per_result_uj, current.total_energy_uj)
                        }
                    };
                    if better {
                        best = Some(baseline);
                    }
                }
            }
        }
    }
    Ok(best)
}

pub fn run_frozen_suite(config: &PlacementConfig) -> Result<SuiteReport, PlacementError> {
    let mut service = PlacementService::new(*config)?;
    let mut reports = [SuiteCaseReport::empty(); FROZEN_SUITE_CASE_COUNT];
    for (index, case) in FROZEN_SUITE.iter().enumerate() {
        load_case_ambient(&mut service, case)?;
        reports[index] = run_adaptive_case(&mut service, case)?;
    }
    let _invariants = service.verify_invariants()?;
    let ledger = service.ledger();

    let mut latencies = [0u64; FROZEN_SUITE_CASE_COUNT];
    let mut latency_count = 0usize;
    let mut energies = [0u64; FROZEN_SUITE_CASE_COUNT];
    let mut energy_count = 0usize;
    let mut quality_sum = 0u64;
    let mut item_sum = 0u64;
    let mut denied_cases = 0u16;
    let mut admission_target_met = true;
    let mut interactive_completed = 0u16;
    let mut interactive_denied = 0u16;
    let mut compute_completed = 0u16;
    for (index, case) in FROZEN_SUITE.iter().enumerate() {
        let report = reports[index];
        match report.status {
            SuiteCaseStatus::Completed => {
                if case.job.workload == WorkloadClass::Interactive {
                    interactive_completed = interactive_completed.saturating_add(1);
                    latencies[latency_count] = report.latency_us;
                    latency_count += 1;
                } else {
                    compute_completed = compute_completed.saturating_add(1);
                }
                energies[energy_count] = report.energy_per_result_uj;
                energy_count += 1;
                quality_sum = quality_sum
                    .saturating_add(report.quality_bps as u64 * report.accepted_items as u64);
                item_sum = item_sum.saturating_add(report.accepted_items as u64);
            }
            SuiteCaseStatus::Denied | SuiteCaseStatus::Cancelled => {
                denied_cases = denied_cases.saturating_add(1);
                if case.job.workload == WorkloadClass::Interactive {
                    interactive_denied = interactive_denied.saturating_add(1);
                }
            }
        }
        if case.expect_denied {
            admission_target_met = admission_target_met
                && report.status == SuiteCaseStatus::Denied
                && report.cloud_withheld;
        } else {
            admission_target_met =
                admission_target_met && report.status == SuiteCaseStatus::Completed;
        }
    }

    let interactive_p95_latency_us = p95_of(&mut latencies, latency_count);
    let interaction_target_met =
        interactive_completed > 0 && interactive_p95_latency_us <= INTERACTION_TARGET_US;
    let adaptive_median = median_of(&mut energies, energy_count);
    let adaptive_mean_quality = quality_sum
        .checked_div(item_sum)
        .map(|value| value as u16)
        .unwrap_or(0);
    let baseline = find_best_fixed_baseline(config, &reports)?;
    let mut compute_improvement_bps = 0u32;
    let mut compute_target_met = false;
    let mut quality_delta_bps = 0i32;
    let mut quality_target_met = false;
    if let Some(fixed) = baseline {
        if fixed.median_energy_per_result_uj > adaptive_median
            && fixed.median_energy_per_result_uj > 0
        {
            let delta = fixed.median_energy_per_result_uj - adaptive_median;
            compute_improvement_bps =
                ((delta as u128 * 10_000) / fixed.median_energy_per_result_uj as u128) as u32;
        }
        compute_target_met = compute_improvement_bps >= COMPUTE_TARGET_BPS;
        quality_delta_bps = fixed.mean_quality_bps as i32 - adaptive_mean_quality as i32;
        quality_target_met = quality_delta_bps <= QUALITY_TOLERANCE_BPS;
    }
    let cloud_fallbacks = ledger.cloud_executions;
    let cloud_withheld_denials = reports
        .iter()
        .filter(|report| report.status == SuiteCaseStatus::Denied && report.cloud_withheld)
        .count() as u16;
    let all_targets_met = interaction_target_met
        && compute_target_met
        && quality_target_met
        && admission_target_met
        && cloud_fallbacks == 0;
    let suite_sha256 = frozen_suite_sha256();
    Ok(SuiteReport {
        suite_name: "PLACE frozen mixed suite v1",
        suite_sha256,
        suite_digest_hex: sha256::hex_encode(&suite_sha256),
        status: if all_targets_met {
            SuiteStatus::PassSimulated
        } else {
            SuiteStatus::Failed
        },
        all_targets_met,
        simulated: true,
        hardware_qualified: false,
        hardware_qualification: HARDWARE_QUALIFICATION,
        metric_provenance: SIMULATED_METRIC_PROVENANCE,
        cases: reports,
        case_count: FROZEN_SUITE_CASE_COUNT,
        denied_cases,
        admission_target_met,
        interactive_completed,
        interactive_denied,
        interactive_p95_latency_us,
        interaction_target_us: INTERACTION_TARGET_US,
        interaction_target_met,
        compute_completed,
        adaptive_median_energy_per_result_uj: adaptive_median,
        adaptive_mean_quality_bps: adaptive_mean_quality,
        adaptive_accepted_items: item_sum,
        adaptive_total_energy_uj: ledger.total_energy_uj,
        adaptive_cold_loads: ledger.cold_loads,
        adaptive_cold_load_energy_uj: ledger.cold_load_energy_uj,
        adaptive_failed_attempts: ledger.failed_attempts,
        adaptive_failed_attempt_energy_uj: ledger.failed_attempt_energy_uj,
        adaptive_failed_cold_load_energy_uj: ledger.failed_cold_load_energy_uj,
        cloud_fallbacks,
        cloud_withheld_denials,
        baseline,
        compute_target_bps: COMPUTE_TARGET_BPS,
        compute_improvement_bps,
        compute_target_met,
        quality_delta_bps,
        quality_target_met,
    })
}

#[cfg(test)]
mod tests {
    use super::sha256::{Sha256, hex_encode};

    #[test]
    fn sha256_matches_known_vectors() {
        let empty = Sha256::new().finalize();
        let empty_hex = hex_encode(&empty);
        assert_eq!(
            &empty_hex[..],
            &b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"[..]
        );

        let mut hasher = Sha256::new();
        hasher.update(b"a");
        hasher.update(b"bc");
        let abc_hex = hex_encode(&hasher.finalize());
        assert_eq!(
            &abc_hex[..],
            &b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"[..]
        );
    }
}
