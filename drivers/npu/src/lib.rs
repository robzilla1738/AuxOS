//! AuxOS Release 2 `NPROBE` and Release 3 `NPU` software surface (`auxos-npu-probe`).
//!
//! This crate owns the deterministic capability-matrix, probe, and reporting protocol for
//! candidate NPU devices. Physical qualification is blocked in this environment: no NPU hardware
//! is attached, the candidate PCI identities and firmware handshakes are
//! `pending_physical_probe`, and Release 3 `NPU` requires real inference on named hardware.
//!
//! The software fixture in [`protocol`] is explicitly labeled simulation-only and proves protocol
//! coverage only. It cannot claim hardware qualification because [`Qualification`] deliberately
//! has no physically qualified variant and [`PhysicalQualification`] has only [`Blocked`].
//!
//! [`Blocked`]: PhysicalQualification::Blocked

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

pub mod matrix;
pub mod protocol;

pub const SCHEMA_VERSION: u16 = 1;
pub const TASK_ID: &str = "NPROBE";
pub const QUALIFICATION_TASK: &str = "NPU";
pub const PROTOCOL_ID: &str = "auxos-npu-probe-protocol-v1";
pub const SIMULATION_LABEL: &str = "software_simulation_only";

/// Honest qualification state representable by this crate.
///
/// A physically qualified variant is intentionally absent: only the Release 3 `NPU` task can
/// establish qualification through real inference on named hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qualification {
    Unsupported,
    SimulationOnly,
    PendingPhysicalProbe,
}

impl Qualification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::SimulationOnly => "simulation_only",
            Self::PendingPhysicalProbe => "pending_physical_probe",
        }
    }
}

impl fmt::Display for Qualification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Physical qualification state exposed by every report in this crate.
///
/// This type has no positive variant by construction, so no simulated or software-probed result
/// can claim that a physical NPU is qualified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalQualification {
    Blocked,
}

impl PhysicalQualification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
        }
    }
}

impl fmt::Display for PhysicalQualification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Capability dimensions inspected by the NPROBE protocol and tracked in the matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    DiscoveryIdentity,
    FirmwareHandshake,
    ModelLoading,
    SupportedOps,
    MemoryIsolation,
    Teardown,
    Telemetry,
    Reset,
}

impl Capability {
    pub const ALL: [Self; 8] = [
        Self::DiscoveryIdentity,
        Self::FirmwareHandshake,
        Self::ModelLoading,
        Self::SupportedOps,
        Self::MemoryIsolation,
        Self::Teardown,
        Self::Telemetry,
        Self::Reset,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DiscoveryIdentity => "discovery_identity",
            Self::FirmwareHandshake => "firmware_handshake",
            Self::ModelLoading => "model_loading",
            Self::SupportedOps => "supported_ops",
            Self::MemoryIsolation => "memory_isolation",
            Self::Teardown => "teardown",
            Self::Telemetry => "telemetry",
            Self::Reset => "reset",
        }
    }
}

/// Evidence status for one capability dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityStatus {
    PendingPhysicalProbe,
    Unsupported,
    SimulatedSupported,
}

impl CapabilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingPhysicalProbe => "pending_physical_probe",
            Self::Unsupported => "unsupported",
            Self::SimulatedSupported => "simulated_supported",
        }
    }
}

/// One capability-matrix entry: dimension, evidence status, and bounded detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityEntry {
    pub capability: Capability,
    pub status: CapabilityStatus,
    pub detail: &'static str,
}

/// Machine-readable physical blocker with a stable diagnostic code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocker {
    pub code: &'static str,
    pub detail: &'static str,
}

/// Severity attached to diagnostic evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl DiagnosticSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// Diagnostic evidence attached to an explicit unsupported, pending, or simulated result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub severity: DiagnosticSeverity,
    pub detail: &'static str,
}

impl Diagnostic {
    pub const fn new(
        code: &'static str,
        severity: DiagnosticSeverity,
        detail: &'static str,
    ) -> Self {
        Self {
            code,
            severity,
            detail,
        }
    }
}
