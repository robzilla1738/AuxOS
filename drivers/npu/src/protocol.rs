//! Deterministic NPU probe protocol and clearly labeled software simulation fixture.
//!
//! The fixture models firmware negotiation, bounded model loading, supported operation
//! execution, simulated device-memory isolation accounting, labeled telemetry, teardown, and
//! quiescent reset. Every result carries [`Qualification::SimulationOnly`] and
//! [`PhysicalQualification::Blocked`]. It never performs real inference or touches hardware.

use core::fmt;

use crate::{
    Blocker, Capability, CapabilityEntry, CapabilityStatus, Diagnostic, DiagnosticSeverity,
    PROTOCOL_ID, PhysicalQualification, Qualification, SIMULATION_LABEL,
};

pub const FIRMWARE_VERSION: &str = "auxos-npu-sim-fw-v1";
pub const FIRMWARE_PROTOCOL_MAJOR: u16 = 1;
pub const FIRMWARE_PROTOCOL_MINOR: u16 = 0;
pub const HOST_PROTOCOL_MAJOR: u16 = 1;
pub const HOST_PROTOCOL_MINOR: u16 = 0;

pub const SIM_MODEL_MAGIC: &[u8; 8] = b"AUXNPU01";
pub const SIM_MODEL_VERSION: u8 = 1;
/// Valid nine-byte fixture model header: eight magic bytes and one version byte.
pub const SIM_MODEL_HEADER: [u8; 9] = *b"AUXNPU01\x01";
pub const MIN_MODEL_BYTES: usize = 9;
pub const MAX_MODEL_BYTES: usize = 64 * 1024;
pub const MAX_OPERAND_BYTES: usize = 4096;
pub const MAX_MAPPED_BUFFERS: usize = 4;
pub const MAX_MAPPED_BYTES: u64 = 64 * 1024;
pub const MAX_DEVICE_MEMORY_BYTES: u64 = 96 * 1024;
pub const MAX_OPS_PER_LOAD: u32 = 1024;

pub const OP_QUANTIZED_MATMUL: u8 = 0x01;
pub const OP_VECTOR_ADD: u8 = 0x02;
pub const OP_RELU: u8 = 0x03;
pub const OP_SOFTMAX: u8 = 0x04;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// One protocol model operation supported by the software fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportedOp {
    pub code: u8,
    pub name: &'static str,
}

/// Supported model operations reported by the fixture protocol surface.
pub const SUPPORTED_OPS: &[SupportedOp] = &[
    SupportedOp {
        code: OP_QUANTIZED_MATMUL,
        name: "quantized_matmul",
    },
    SupportedOp {
        code: OP_VECTOR_ADD,
        name: "vector_add",
    },
    SupportedOp {
        code: OP_RELU,
        name: "relu",
    },
    SupportedOp {
        code: OP_SOFTMAX,
        name: "softmax",
    },
];

/// Hard protocol limits enforced by the simulation fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolLimits {
    pub max_model_bytes: u64,
    pub max_operand_bytes: u64,
    pub max_mapped_buffers: usize,
    pub max_mapped_bytes: u64,
    pub max_device_memory_bytes: u64,
    pub max_ops_per_load: u32,
}

impl ProtocolLimits {
    pub const CURRENT: Self = Self {
        max_model_bytes: MAX_MODEL_BYTES as u64,
        max_operand_bytes: MAX_OPERAND_BYTES as u64,
        max_mapped_buffers: MAX_MAPPED_BUFFERS,
        max_mapped_bytes: MAX_MAPPED_BYTES,
        max_device_memory_bytes: MAX_DEVICE_MEMORY_BYTES,
        max_ops_per_load: MAX_OPS_PER_LOAD,
    };
}

/// Integrity evidence for firmware. No verified-hardware variant exists in this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareIntegrity {
    SimulatedFixtureOnly,
}

impl FirmwareIntegrity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SimulatedFixtureOnly => "simulated_fixture_only",
        }
    }
}

/// Discovered firmware identity and negotiated protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareInfo {
    pub version: &'static str,
    pub protocol_major: u16,
    pub protocol_minor: u16,
    pub integrity: FirmwareIntegrity,
}

/// Fixture firmware identity reported before a host handshake.
pub const fn simulated_firmware_info() -> FirmwareInfo {
    FirmwareInfo {
        version: FIRMWARE_VERSION,
        protocol_major: FIRMWARE_PROTOCOL_MAJOR,
        protocol_minor: FIRMWARE_PROTOCOL_MINOR,
        integrity: FirmwareIntegrity::SimulatedFixtureOnly,
    }
}

const SIMULATED_CAPABILITIES: &[CapabilityEntry] = &[
    CapabilityEntry {
        capability: Capability::DiscoveryIdentity,
        status: CapabilityStatus::SimulatedSupported,
        detail: "software fixture identity only; no PCI vendor/device/subsystem identity was probed",
    },
    CapabilityEntry {
        capability: Capability::FirmwareHandshake,
        status: CapabilityStatus::SimulatedSupported,
        detail: "simulated firmware ABI 1.0 handshake; no vendor signature or binary verification",
    },
    CapabilityEntry {
        capability: Capability::ModelLoading,
        status: CapabilityStatus::SimulatedSupported,
        detail: "bounded AUXNPU01 fixture image protocol; no real weights or inference engine",
    },
    CapabilityEntry {
        capability: Capability::SupportedOps,
        status: CapabilityStatus::SimulatedSupported,
        detail: "four protocol opcodes with deterministic transcript receipts only",
    },
    CapabilityEntry {
        capability: Capability::MemoryIsolation,
        status: CapabilityStatus::SimulatedSupported,
        detail: "bounded simulated arena accounting only; no IOMMU or hardware isolation proof",
    },
    CapabilityEntry {
        capability: Capability::Teardown,
        status: CapabilityStatus::SimulatedSupported,
        detail: "releases model and mapped-buffer accounting with explicit zero-leak report",
    },
    CapabilityEntry {
        capability: Capability::Telemetry,
        status: CapabilityStatus::SimulatedSupported,
        detail: "protocol counters labeled simulated; hardware cycle/energy counters unavailable",
    },
    CapabilityEntry {
        capability: Capability::Reset,
        status: CapabilityStatus::SimulatedSupported,
        detail: "quiescent simulated reset only; no PCIe FLR or hardware fault-recovery proof",
    },
];

const SIMULATED_DIAGNOSTICS: &[Diagnostic] = &[
    Diagnostic::new(
        "simulation_only",
        DiagnosticSeverity::Warning,
        "software fixture result proves protocol coverage only; no physical NPU was probed",
    ),
    Diagnostic::new(
        "physical_qualification_blocked",
        DiagnosticSeverity::Error,
        "physical NPU qualification is blocked: no NPU hardware is attached and Release 3 NPU real inference has not run",
    ),
];

const SIMULATED_BLOCKERS: &[Blocker] = &[
    Blocker {
        code: "no_physical_npu_attached",
        detail: "no physical NPU is attached; the fixture exercises protocol coverage only",
    },
    Blocker {
        code: "physical_qualification_requires_npu_task",
        detail: "only Release 3 NPU real inference on named hardware can establish qualification; a simulator is insufficient",
    },
];

/// Probe result for the software fixture, always labeled simulation-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimulatedProbe {
    pub device_name: &'static str,
    pub label: &'static str,
    pub protocol: &'static str,
    pub qualification: Qualification,
    pub physical_qualification: PhysicalQualification,
    pub firmware: FirmwareInfo,
    pub capabilities: &'static [CapabilityEntry],
    pub supported_ops: &'static [SupportedOp],
    pub limits: ProtocolLimits,
    pub diagnostics: &'static [Diagnostic],
    pub blockers: &'static [Blocker],
}

/// Counter reading labels required by the roadmap: measured, estimated, unavailable.
///
/// The fixture never reports hardware measurements, so hardware telemetry is `Unavailable` and
/// protocol counters are explicitly `Simulated`. An unavailable counter is unknown, never zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterReading {
    Measured(u64),
    Estimated(u64),
    Simulated(u64),
    Unavailable,
}

impl CounterReading {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Measured(_) => "measured",
            Self::Estimated(_) => "estimated",
            Self::Simulated(_) => "simulated",
            Self::Unavailable => "unavailable",
        }
    }

    pub const fn value(self) -> Option<u64> {
        match self {
            Self::Measured(value) | Self::Estimated(value) | Self::Simulated(value) => Some(value),
            Self::Unavailable => None,
        }
    }
}

impl fmt::Display for CounterReading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Measured(value) => write!(f, "measured:{value}"),
            Self::Estimated(value) => write!(f, "estimated:{value}"),
            Self::Simulated(value) => write!(f, "simulated:{value}"),
            Self::Unavailable => f.write_str("unavailable"),
        }
    }
}

/// Observable simulation device phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicePhase {
    Discovered,
    FirmwareReady,
    ModelLoaded,
}

impl DevicePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovered => "discovered",
            Self::FirmwareReady => "firmware_ready",
            Self::ModelLoaded => "model_loaded",
        }
    }
}

/// Labeled telemetry snapshot. Hardware counters are always unavailable in simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub phase: DevicePhase,
    pub qualification: Qualification,
    pub ops_executed: CounterReading,
    pub model_loads: CounterReading,
    pub resets: CounterReading,
    pub bytes_released: CounterReading,
    pub resident_bytes: CounterReading,
    pub engine_cycles: CounterReading,
    pub energy_joules: CounterReading,
    pub queue_wait_ns: CounterReading,
    pub transfer_bytes: CounterReading,
}

/// Current simulated device-memory accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceMemoryUsage {
    pub model_bytes: u64,
    pub mapped_bytes: u64,
    pub active_buffers: usize,
    pub total_bytes: u64,
    pub limit_bytes: u64,
}

/// Handle to a simulated mapped device buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferHandle {
    id: u64,
}

impl BufferHandle {
    pub const fn id(self) -> u64 {
        self.id
    }
}

/// Result of loading a bounded fixture model image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelInfo {
    pub digest: u64,
    pub bytes: u64,
    pub qualification: Qualification,
}

/// Result of unloading the loaded model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnloadReport {
    pub released_bytes: u64,
    pub phase: DevicePhase,
    pub qualification: Qualification,
}

/// Deterministic protocol receipt for one simulated operation submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpReceipt {
    pub opcode: u8,
    pub op_name: &'static str,
    pub input_bytes: u64,
    pub input_digest: u64,
    pub trace_digest: u64,
    pub qualification: Qualification,
}

/// Result of full device teardown, including zero-leak accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TeardownReport {
    pub model_bytes_released: u64,
    pub mapped_bytes_released: u64,
    pub buffers_released: usize,
    pub bytes_released: u64,
    pub leaked_bytes: u64,
    pub phase: DevicePhase,
    pub qualification: Qualification,
    pub physical_qualification: PhysicalQualification,
}

/// Result of a quiescent simulated reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetReport {
    pub phase: DevicePhase,
    pub qualification: Qualification,
    pub physical_qualification: PhysicalQualification,
}

/// Structured protocol errors with explicit diagnostic codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpuError {
    FirmwareAlreadyInitialized,
    FirmwareProtocolMismatch {
        host_major: u16,
        device_major: u16,
    },
    FirmwareMinorUnsupported {
        host_minor: u16,
        device_minor: u16,
    },
    FirmwareNotReady,
    ModelAlreadyLoaded,
    ModelNotLoaded,
    ModelImageTooShort,
    InvalidModelMagic,
    UnsupportedModelVersion(u8),
    ModelTooLarge,
    DeviceMemoryLimitExceeded,
    BufferEmpty,
    BufferTooLarge,
    BufferLimitExceeded,
    InvalidBufferHandle,
    UnsupportedOp(u8),
    OperandEmpty,
    OperandTooLarge,
    OpQuotaExceeded,
    ResetBlockedActiveResources {
        model_loaded: bool,
        active_buffers: usize,
        mapped_bytes: u64,
    },
}

impl NpuError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::FirmwareAlreadyInitialized => "firmware_already_initialized",
            Self::FirmwareProtocolMismatch { .. } => "firmware_protocol_mismatch",
            Self::FirmwareMinorUnsupported { .. } => "firmware_minor_unsupported",
            Self::FirmwareNotReady => "firmware_not_ready",
            Self::ModelAlreadyLoaded => "model_already_loaded",
            Self::ModelNotLoaded => "model_not_loaded",
            Self::ModelImageTooShort => "model_image_too_short",
            Self::InvalidModelMagic => "invalid_model_magic",
            Self::UnsupportedModelVersion(_) => "unsupported_model_version",
            Self::ModelTooLarge => "model_too_large",
            Self::DeviceMemoryLimitExceeded => "device_memory_limit_exceeded",
            Self::BufferEmpty => "buffer_empty",
            Self::BufferTooLarge => "buffer_too_large",
            Self::BufferLimitExceeded => "buffer_limit_exceeded",
            Self::InvalidBufferHandle => "invalid_buffer_handle",
            Self::UnsupportedOp(_) => "unsupported_opcode",
            Self::OperandEmpty => "operand_empty",
            Self::OperandTooLarge => "operand_too_large",
            Self::OpQuotaExceeded => "op_quota_exceeded",
            Self::ResetBlockedActiveResources { .. } => "reset_blocked_active_resources",
        }
    }

    pub const fn summary(self) -> &'static str {
        match self {
            Self::FirmwareAlreadyInitialized => "firmware handshake was already completed",
            Self::FirmwareProtocolMismatch { .. } => {
                "host firmware protocol major version does not match the device"
            }
            Self::FirmwareMinorUnsupported { .. } => {
                "host firmware protocol minor version is newer than the device supports"
            }
            Self::FirmwareNotReady => "firmware handshake is required before device resources",
            Self::ModelAlreadyLoaded => "a model is already loaded and must be unloaded first",
            Self::ModelNotLoaded => "no model is loaded",
            Self::ModelImageTooShort => "model image is shorter than the nine-byte fixture header",
            Self::InvalidModelMagic => "model image magic is not AUXNPU01",
            Self::UnsupportedModelVersion(_) => "model image version is not supported",
            Self::ModelTooLarge => "model image exceeds the fixture model size limit",
            Self::DeviceMemoryLimitExceeded => {
                "model and mapped buffers exceed the bounded device memory limit"
            }
            Self::BufferEmpty => "mapped buffer length must be non-zero",
            Self::BufferTooLarge => "mapped buffer length exceeds the per-buffer limit",
            Self::BufferLimitExceeded => "no free mapped-buffer slot remains",
            Self::InvalidBufferHandle => "mapped-buffer handle is unknown or already released",
            Self::UnsupportedOp(_) => "model opcode is not in the supported operation set",
            Self::OperandEmpty => "operation operand must be non-empty",
            Self::OperandTooLarge => "operation operand exceeds the fixture operand size limit",
            Self::OpQuotaExceeded => "per-load operation quota is exhausted",
            Self::ResetBlockedActiveResources { .. } => {
                "reset requires a quiescent device with no model or mapped buffers"
            }
        }
    }

    pub const fn diagnostic(self) -> Diagnostic {
        Diagnostic::new(self.code(), DiagnosticSeverity::Error, self.summary())
    }
}

impl fmt::Display for NpuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FirmwareProtocolMismatch {
                host_major,
                device_major,
            } => write!(
                f,
                "firmware_protocol_mismatch:host={host_major}:device={device_major}"
            ),
            Self::FirmwareMinorUnsupported {
                host_minor,
                device_minor,
            } => write!(
                f,
                "firmware_minor_unsupported:host={host_minor}:device={device_minor}"
            ),
            Self::UnsupportedModelVersion(version) => {
                write!(f, "unsupported_model_version:{version}")
            }
            Self::UnsupportedOp(opcode) => write!(f, "unsupported_opcode:0x{opcode:02x}"),
            Self::ResetBlockedActiveResources {
                model_loaded,
                active_buffers,
                mapped_bytes,
            } => write!(
                f,
                "reset_blocked_active_resources:model_loaded={model_loaded}:active_buffers={active_buffers}:mapped_bytes={mapped_bytes}"
            ),
            other => f.write_str(other.code()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct MappedBuffer {
    id: u64,
    len: u64,
}

/// Deterministic simulation-only NPU fixture implementing the probe protocol state machine.
#[derive(Debug, Clone)]
pub struct SimulatedNpu {
    phase: DevicePhase,
    firmware: Option<FirmwareInfo>,
    model_digest: Option<u64>,
    model_bytes: u64,
    mapped: [Option<MappedBuffer>; MAX_MAPPED_BUFFERS],
    next_buffer_id: u64,
    ops_in_model: u32,
    ops_executed: u64,
    model_loads: u64,
    resets: u64,
    bytes_released_total: u64,
}

impl SimulatedNpu {
    pub const fn new() -> Self {
        Self {
            phase: DevicePhase::Discovered,
            firmware: None,
            model_digest: None,
            model_bytes: 0,
            mapped: [None; MAX_MAPPED_BUFFERS],
            next_buffer_id: 1,
            ops_in_model: 0,
            ops_executed: 0,
            model_loads: 0,
            resets: 0,
            bytes_released_total: 0,
        }
    }

    /// Discovery probe for the software fixture. Always labeled simulation-only.
    pub fn probe(&self) -> SimulatedProbe {
        SimulatedProbe {
            device_name: "auxos-npu-software-fixture-v1",
            label: SIMULATION_LABEL,
            protocol: PROTOCOL_ID,
            qualification: Qualification::SimulationOnly,
            physical_qualification: PhysicalQualification::Blocked,
            firmware: simulated_firmware_info(),
            capabilities: SIMULATED_CAPABILITIES,
            supported_ops: SUPPORTED_OPS,
            limits: ProtocolLimits::CURRENT,
            diagnostics: SIMULATED_DIAGNOSTICS,
            blockers: SIMULATED_BLOCKERS,
        }
    }

    pub const fn phase(&self) -> DevicePhase {
        self.phase
    }

    pub const fn firmware_info(&self) -> Option<FirmwareInfo> {
        self.firmware
    }

    pub fn device_memory_usage(&self) -> DeviceMemoryUsage {
        DeviceMemoryUsage {
            model_bytes: self.model_bytes,
            mapped_bytes: self.mapped_bytes(),
            active_buffers: self.active_buffers(),
            total_bytes: self.usage_total(),
            limit_bytes: MAX_DEVICE_MEMORY_BYTES,
        }
    }

    /// Negotiate the simulated firmware protocol ABI. Fails closed on phase or version mismatch.
    pub fn initialize_firmware(
        &mut self,
        host_major: u16,
        host_minor: u16,
    ) -> Result<FirmwareInfo, NpuError> {
        if self.phase != DevicePhase::Discovered {
            return Err(NpuError::FirmwareAlreadyInitialized);
        }
        if host_major != FIRMWARE_PROTOCOL_MAJOR {
            return Err(NpuError::FirmwareProtocolMismatch {
                host_major,
                device_major: FIRMWARE_PROTOCOL_MAJOR,
            });
        }
        if host_minor > FIRMWARE_PROTOCOL_MINOR {
            return Err(NpuError::FirmwareMinorUnsupported {
                host_minor,
                device_minor: FIRMWARE_PROTOCOL_MINOR,
            });
        }
        let info = FirmwareInfo {
            version: FIRMWARE_VERSION,
            protocol_major: FIRMWARE_PROTOCOL_MAJOR,
            protocol_minor: host_minor,
            integrity: FirmwareIntegrity::SimulatedFixtureOnly,
        };
        self.firmware = Some(info);
        self.phase = DevicePhase::FirmwareReady;
        Ok(info)
    }

    /// Load a bounded fixture model image with explicit magic and version validation.
    pub fn load_model(&mut self, image: &[u8]) -> Result<ModelInfo, NpuError> {
        match self.phase {
            DevicePhase::Discovered => return Err(NpuError::FirmwareNotReady),
            DevicePhase::ModelLoaded => return Err(NpuError::ModelAlreadyLoaded),
            DevicePhase::FirmwareReady => {}
        }
        if image.len() < MIN_MODEL_BYTES {
            return Err(NpuError::ModelImageTooShort);
        }
        if image.get(..8) != Some(SIM_MODEL_MAGIC.as_slice()) {
            return Err(NpuError::InvalidModelMagic);
        }
        let Some(version) = image.get(8).copied() else {
            return Err(NpuError::ModelImageTooShort);
        };
        if version != SIM_MODEL_VERSION {
            return Err(NpuError::UnsupportedModelVersion(version));
        }
        if image.len() > MAX_MODEL_BYTES {
            return Err(NpuError::ModelTooLarge);
        }
        let bytes = image.len() as u64;
        let Some(total) = self.usage_total().checked_add(bytes) else {
            return Err(NpuError::DeviceMemoryLimitExceeded);
        };
        if total > MAX_DEVICE_MEMORY_BYTES {
            return Err(NpuError::DeviceMemoryLimitExceeded);
        }
        let digest = fnv1a64(image);
        self.model_digest = Some(digest);
        self.model_bytes = bytes;
        self.ops_in_model = 0;
        self.model_loads = self.model_loads.wrapping_add(1);
        self.phase = DevicePhase::ModelLoaded;
        Ok(ModelInfo {
            digest,
            bytes,
            qualification: Qualification::SimulationOnly,
        })
    }

    /// Unload the loaded model and release its accounted device memory.
    pub fn unload_model(&mut self) -> Result<UnloadReport, NpuError> {
        if self.phase != DevicePhase::ModelLoaded {
            return Err(NpuError::ModelNotLoaded);
        }
        let released_bytes = self.model_bytes;
        self.model_digest = None;
        self.model_bytes = 0;
        self.ops_in_model = 0;
        self.bytes_released_total = self.bytes_released_total.saturating_add(released_bytes);
        self.phase = DevicePhase::FirmwareReady;
        Ok(UnloadReport {
            released_bytes,
            phase: self.phase,
            qualification: Qualification::SimulationOnly,
        })
    }

    /// Map a bounded simulated device buffer; enforces slot, per-buffer, and total limits.
    pub fn map_buffer(&mut self, len: u64) -> Result<BufferHandle, NpuError> {
        if self.phase == DevicePhase::Discovered {
            return Err(NpuError::FirmwareNotReady);
        }
        if len == 0 {
            return Err(NpuError::BufferEmpty);
        }
        if len > MAX_MAPPED_BYTES {
            return Err(NpuError::BufferTooLarge);
        }
        let Some(slot_index) = self.mapped.iter().position(Option::is_none) else {
            return Err(NpuError::BufferLimitExceeded);
        };
        let Some(new_mapped) = self.mapped_bytes().checked_add(len) else {
            return Err(NpuError::DeviceMemoryLimitExceeded);
        };
        if new_mapped > MAX_MAPPED_BYTES {
            return Err(NpuError::DeviceMemoryLimitExceeded);
        }
        let Some(new_total) = self.usage_total().checked_add(len) else {
            return Err(NpuError::DeviceMemoryLimitExceeded);
        };
        if new_total > MAX_DEVICE_MEMORY_BYTES {
            return Err(NpuError::DeviceMemoryLimitExceeded);
        }
        let id = self.next_buffer_id;
        self.next_buffer_id = if id == u64::MAX { 1 } else { id + 1 };
        let Some(slot) = self.mapped.get_mut(slot_index) else {
            return Err(NpuError::BufferLimitExceeded);
        };
        *slot = Some(MappedBuffer { id, len });
        Ok(BufferHandle { id })
    }

    /// Release one simulated mapped buffer and return its accounted length.
    pub fn unmap_buffer(&mut self, handle: BufferHandle) -> Result<u64, NpuError> {
        let Some(existing) = self
            .mapped
            .iter_mut()
            .find(|slot| matches!(slot, Some(buffer) if buffer.id == handle.id))
        else {
            return Err(NpuError::InvalidBufferHandle);
        };
        let released = existing.as_ref().map_or(0, |buffer| buffer.len);
        *existing = None;
        self.bytes_released_total = self.bytes_released_total.saturating_add(released);
        Ok(released)
    }

    /// Execute one supported model operation, producing a deterministic protocol receipt.
    pub fn execute_op(&mut self, opcode: u8, input: &[u8]) -> Result<OpReceipt, NpuError> {
        if self.phase != DevicePhase::ModelLoaded {
            return Err(NpuError::ModelNotLoaded);
        }
        let Some(op) = SUPPORTED_OPS.iter().find(|op| op.code == opcode) else {
            return Err(NpuError::UnsupportedOp(opcode));
        };
        if input.is_empty() {
            return Err(NpuError::OperandEmpty);
        }
        if input.len() > MAX_OPERAND_BYTES {
            return Err(NpuError::OperandTooLarge);
        }
        if self.ops_in_model >= MAX_OPS_PER_LOAD {
            return Err(NpuError::OpQuotaExceeded);
        }
        let Some(model_digest) = self.model_digest else {
            return Err(NpuError::ModelNotLoaded);
        };
        let input_digest = fnv1a64(input);
        let trace_digest = fnv1a64_seeded(model_digest ^ u64::from(opcode), input);
        self.ops_in_model += 1;
        self.ops_executed = self.ops_executed.wrapping_add(1);
        Ok(OpReceipt {
            opcode: op.code,
            op_name: op.name,
            input_bytes: input.len() as u64,
            input_digest,
            trace_digest,
            qualification: Qualification::SimulationOnly,
        })
    }

    /// Labeled telemetry snapshot; hardware cycle/energy/queue/transfer counters are unavailable.
    pub fn telemetry(&self) -> TelemetrySnapshot {
        TelemetrySnapshot {
            phase: self.phase,
            qualification: Qualification::SimulationOnly,
            ops_executed: CounterReading::Simulated(self.ops_executed),
            model_loads: CounterReading::Simulated(self.model_loads),
            resets: CounterReading::Simulated(self.resets),
            bytes_released: CounterReading::Simulated(self.bytes_released_total),
            resident_bytes: CounterReading::Simulated(self.usage_total()),
            engine_cycles: CounterReading::Unavailable,
            energy_joules: CounterReading::Unavailable,
            queue_wait_ns: CounterReading::Unavailable,
            transfer_bytes: CounterReading::Unavailable,
        }
    }

    /// Full teardown releasing model and mapped-buffer accounting; reports zero leaked bytes.
    pub fn teardown(&mut self) -> TeardownReport {
        let model_bytes_released = self.model_bytes;
        let mut mapped_bytes_released = 0u64;
        let mut buffers_released = 0usize;
        for slot in &mut self.mapped {
            if let Some(buffer) = slot.take() {
                mapped_bytes_released = mapped_bytes_released.saturating_add(buffer.len);
                buffers_released += 1;
            }
        }
        let bytes_released = model_bytes_released.saturating_add(mapped_bytes_released);
        self.model_digest = None;
        self.model_bytes = 0;
        self.ops_in_model = 0;
        self.firmware = None;
        self.phase = DevicePhase::Discovered;
        self.bytes_released_total = self.bytes_released_total.saturating_add(bytes_released);
        TeardownReport {
            model_bytes_released,
            mapped_bytes_released,
            buffers_released,
            bytes_released,
            leaked_bytes: self.usage_total(),
            phase: self.phase,
            qualification: Qualification::SimulationOnly,
            physical_qualification: PhysicalQualification::Blocked,
        }
    }

    /// Reset the fixture only when quiescent; active model or buffers block reset explicitly.
    pub fn reset(&mut self) -> Result<ResetReport, NpuError> {
        let model_loaded = self.phase == DevicePhase::ModelLoaded;
        if model_loaded || self.active_buffers() > 0 {
            return Err(NpuError::ResetBlockedActiveResources {
                model_loaded,
                active_buffers: self.active_buffers(),
                mapped_bytes: self.mapped_bytes(),
            });
        }
        self.model_digest = None;
        self.model_bytes = 0;
        self.ops_in_model = 0;
        self.firmware = None;
        self.phase = DevicePhase::Discovered;
        self.resets = self.resets.wrapping_add(1);
        Ok(ResetReport {
            phase: self.phase,
            qualification: Qualification::SimulationOnly,
            physical_qualification: PhysicalQualification::Blocked,
        })
    }

    fn active_buffers(&self) -> usize {
        self.mapped.iter().filter(|slot| slot.is_some()).count()
    }

    fn mapped_bytes(&self) -> u64 {
        self.mapped
            .iter()
            .flatten()
            .fold(0u64, |total, buffer| total.saturating_add(buffer.len))
    }

    fn usage_total(&self) -> u64 {
        self.model_bytes.saturating_add(self.mapped_bytes())
    }
}

impl Default for SimulatedNpu {
    fn default() -> Self {
        Self::new()
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    fnv1a64_seeded(FNV_OFFSET_BASIS, bytes)
}

fn fnv1a64_seeded(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}
