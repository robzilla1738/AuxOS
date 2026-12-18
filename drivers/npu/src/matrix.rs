//! Machine-readable capability matrix for candidate NPUs from `platform/boards`.
//!
//! The matrix records the primary and alternate physical workstation candidates as
//! `pending_physical_probe`, keeps the emulated QEMU Q35 reference explicitly unsupported, and
//! reports the physical blockers preventing hardware qualification. [`CAPABILITY_MATRIX_JSON`]
//! is the checked-in canonical document and is byte-identical to
//! [`write_capability_matrix_json`] output.

use core::fmt;

use crate::protocol::{ProtocolLimits, SUPPORTED_OPS};
use crate::{
    Blocker, Capability, CapabilityEntry, CapabilityStatus, Diagnostic, DiagnosticSeverity,
    PROTOCOL_ID, PhysicalQualification, QUALIFICATION_TASK, Qualification, SCHEMA_VERSION,
    SIMULATION_LABEL, TASK_ID,
};

/// Global physical blockers for the entire capability matrix.
pub const PHYSICAL_BLOCKERS: &[Blocker] = &[
    Blocker {
        code: "no_physical_npu_attached",
        detail: "no physical NPU is attached to the offline build/test environment; only software simulation and QEMU Q35 emulation are available",
    },
    Blocker {
        code: "physical_qualification_requires_npu_task",
        detail: "only Release 3 NPU can establish physical qualification through real inference on named hardware; a simulator is insufficient",
    },
];

const PRIMARY_CAPABILITIES: &[CapabilityEntry] = &[
    CapabilityEntry {
        capability: Capability::DiscoveryIdentity,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "vendor 0x8086 documented; PCI device_id, subsystem_id, and silicon revision are pending_physical_probe",
    },
    CapabilityEntry {
        capability: Capability::FirmwareHandshake,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "signed proprietary Intel NPU firmware (intel-fw-npu / linux-firmware/intel/vpu) and versioned IPC ABI are unverified",
    },
    CapabilityEntry {
        capability: Capability::ModelLoading,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "no physical model blob loading was attempted; requires probed hardware and firmware handshake",
    },
    CapabilityEntry {
        capability: Capability::SupportedOps,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "supported model operation set has not been measured on candidate silicon",
    },
    CapabilityEntry {
        capability: Capability::MemoryIsolation,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "IOMMU-backed context isolation documented exclusive until preemption is verified; group separation and memory clearing are unverified",
    },
    CapabilityEntry {
        capability: Capability::Teardown,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "model and buffer teardown and memory clearing on release are unverified until NPROBE",
    },
    CapabilityEntry {
        capability: Capability::Telemetry,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "hardware cycle and energy counters and fault telemetry are unverified; absent counters must not be recorded as zero",
    },
    CapabilityEntry {
        capability: Capability::Reset,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "PCIe FLR plus ivpu cold-boot reset documented, unverified under stalled graphs",
    },
];

const ALTERNATE_CAPABILITIES: &[CapabilityEntry] = &[
    CapabilityEntry {
        capability: Capability::DiscoveryIdentity,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "vendor 0x1022 documented; PCI device_id, subsystem_id, and AIE2P silicon revision are pending_physical_probe",
    },
    CapabilityEntry {
        capability: Capability::FirmwareHandshake,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "signed AMD NPU firmware (amdnpu/npu.sbin) with strict protocol major-version coupling (aie2_check_protocol) is unverified",
    },
    CapabilityEntry {
        capability: Capability::ModelLoading,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "no physical model graph loading was attempted; requires probed hardware and firmware handshake",
    },
    CapabilityEntry {
        capability: Capability::SupportedOps,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "supported model operation set has not been measured on candidate silicon",
    },
    CapabilityEntry {
        capability: Capability::MemoryIsolation,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "IOMMU-backed hardware context documented exclusive until verified; ATS/PRI isolation and memory clearing are unverified",
    },
    CapabilityEntry {
        capability: Capability::Teardown,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "model graph and buffer teardown and memory zeroing on release are unverified until NPROBE",
    },
    CapabilityEntry {
        capability: Capability::Telemetry,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "hardware cycle and energy counters and fault telemetry are unverified; absent counters must not be recorded as zero",
    },
    CapabilityEntry {
        capability: Capability::Reset,
        status: CapabilityStatus::PendingPhysicalProbe,
        detail: "NPU mailbox and PCIe reset are documented, unverified under hostile graphs on physical silicon",
    },
];

const QEMU_CAPABILITIES: &[CapabilityEntry] = &[
    CapabilityEntry {
        capability: Capability::DiscoveryIdentity,
        status: CapabilityStatus::Unsupported,
        detail: "unsupported: QEMU Q35 exposes no physical NPU and identity is not applicable",
    },
    CapabilityEntry {
        capability: Capability::FirmwareHandshake,
        status: CapabilityStatus::Unsupported,
        detail: "unsupported: emulated Q35 has no NPU firmware or handshake path",
    },
    CapabilityEntry {
        capability: Capability::ModelLoading,
        status: CapabilityStatus::Unsupported,
        detail: "unsupported: no physical NPU exists to load a model",
    },
    CapabilityEntry {
        capability: Capability::SupportedOps,
        status: CapabilityStatus::Unsupported,
        detail: "unsupported: no physical NPU operation set is available",
    },
    CapabilityEntry {
        capability: Capability::MemoryIsolation,
        status: CapabilityStatus::Unsupported,
        detail: "unsupported: emulated Q35 is not eligible for physical NPU isolation qualification",
    },
    CapabilityEntry {
        capability: Capability::Teardown,
        status: CapabilityStatus::Unsupported,
        detail: "unsupported: no physical NPU resources to tear down",
    },
    CapabilityEntry {
        capability: Capability::Telemetry,
        status: CapabilityStatus::Unsupported,
        detail: "unsupported: no physical NPU telemetry counters exist",
    },
    CapabilityEntry {
        capability: Capability::Reset,
        status: CapabilityStatus::Unsupported,
        detail: "unsupported: no physical NPU reset path exists",
    },
];

const PRIMARY_BLOCKERS: &[Blocker] = &[
    Blocker {
        code: "physical_hardware_unavailable",
        detail: "Lenovo ThinkStation P3 Tiny Gen 2 candidate board is not attached to this offline build/test environment; no physical PCI probe backend is available",
    },
    Blocker {
        code: "pci_identity_pending_physical_probe",
        detail: "primary NPU PCI device_id, subsystem_id, and silicon revision are pending_physical_probe",
    },
    Blocker {
        code: "firmware_unverified",
        detail: "signed proprietary Intel NPU firmware (intel-fw-npu / linux-firmware/intel/vpu) and versioned IPC ABI are unverified offline",
    },
    Blocker {
        code: "isolation_unverified",
        detail: "IOMMU-backed context isolation, I/O group separation, and memory clearing on teardown are unverified",
    },
    Blocker {
        code: "telemetry_and_reset_unverified",
        detail: "hardware cycle/energy counters and PCIe FLR or ivpu recovery from stalled graphs are unverified",
    },
    Blocker {
        code: "physical_qualification_requires_npu_task",
        detail: "Release 3 NPU real inference on named hardware is required; software simulation is not sufficient",
    },
];

const ALTERNATE_BLOCKERS: &[Blocker] = &[
    Blocker {
        code: "physical_hardware_unavailable",
        detail: "Framework Desktop Mainboard (Mini-ITX) candidate board is not attached to this offline build/test environment; no physical PCI probe backend is available",
    },
    Blocker {
        code: "pci_identity_pending_physical_probe",
        detail: "Strix Halo XDNA 2 PCI device_id, subsystem_id, and AIE2P silicon revision are pending_physical_probe",
    },
    Blocker {
        code: "firmware_unverified",
        detail: "signed AMD NPU firmware (amdnpu/npu.sbin) with strict protocol major-version coupling (aie2_check_protocol) is unverified offline",
    },
    Blocker {
        code: "isolation_unverified",
        detail: "IOMMU-backed hardware context isolation, ATS/PRI isolation, and memory clearing on teardown are unverified",
    },
    Blocker {
        code: "telemetry_and_reset_unverified",
        detail: "hardware cycle/energy counters and NPU mailbox or PCIe reset recovery under hostile graphs are unverified",
    },
    Blocker {
        code: "physical_qualification_requires_npu_task",
        detail: "Release 3 NPU real inference on named hardware is required; software simulation is not sufficient",
    },
];

const QEMU_BLOCKERS: &[Blocker] = &[
    Blocker {
        code: "no_physical_npu_in_qemu_q35",
        detail: "QEMU Q35 exposes no physical NPU device",
    },
    Blocker {
        code: "emulated_vm_not_qualification_eligible",
        detail: "emulated Q35 reference board cannot establish NPROBE or NPU qualification; simulation proves protocol coverage only",
    },
    Blocker {
        code: "physical_qualification_requires_npu_task",
        detail: "a missing qualified NPU keeps the G3 device requirement open and must remain visible in the device matrix",
    },
];

const PRIMARY_DOCUMENTATION_GAPS: &[&str] = &[
    "Exact Arrow Lake-S NPU PCI device_id, subsystem_id, and silicon revision are pending_physical_probe.",
    "Intel NPU firmware binary (intel-fw-npu / linux-firmware/intel/vpu) is a signed proprietary blob with versioned IPC ABI.",
    "Hardware cycle/energy counters, fault containment, memory clearing on teardown, and FLR recovery from stalled graphs are unverified until NPROBE.",
    "13 TOPS peak throughput may be insufficient for Release 3 PLACE targets; if NPROBE/NPU fails qualification, keep G3 NPU open or migrate to alternate-x86_64 (50 TOPS XDNA 2).",
];

const ALTERNATE_DOCUMENTATION_GAPS: &[&str] = &[
    "Exact Strix Halo XDNA 2 PCI device_id, subsystem_id, and AIE2P silicon revision are pending_physical_probe.",
    "Signed AMD NPU firmware binary (amdnpu/npu.sbin) enforces strict protocol major-version coupling (aie2_check_protocol) with the kernel driver.",
    "Hardware cycle/energy counters, memory zeroing on teardown, and fault reset under hostile graphs are unverified until NPROBE.",
];

const QEMU_DOCUMENTATION_GAPS: &[&str] = &[
    "QEMU Q35 provides no physical NPU. Per AuxOS-Roadmap.md section 13, a simulated NPU proves protocol coverage only and cannot establish NPROBE or NPU qualification.",
];

/// One candidate NPU derived from `platform/boards`, with honest capability evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidateDevice {
    pub matrix_id: &'static str,
    pub board_id: &'static str,
    pub platform_kind: &'static str,
    pub board_source: &'static str,
    pub name: &'static str,
    pub pci_vendor_id: Option<&'static str>,
    pub pci_device_id: Option<&'static str>,
    pub pci_subsystem_id: Option<&'static str>,
    pub pci_revision: Option<&'static str>,
    pub identity_status: &'static str,
    pub firmware_requirement: &'static str,
    pub isolation_model: &'static str,
    pub reset_capability: &'static str,
    pub qualification: Qualification,
    pub capabilities: &'static [CapabilityEntry],
    pub blockers: &'static [Blocker],
    pub documentation_gaps: &'static [&'static str],
}

/// Candidate NPUs from the primary, alternate, and emulated reference boards.
pub const CANDIDATES: &[CandidateDevice] = &[
    CandidateDevice {
        matrix_id: "primary-x86_64:npu",
        board_id: "primary-x86_64",
        platform_kind: "physical_workstation",
        board_source: "platform/boards/boards/primary-x86_64.json",
        name: "Intel AI Boost NPU (Arrow Lake-S Integrated NPU, ivpu)",
        pci_vendor_id: Some("0x8086"),
        pci_device_id: Some("pending_physical_probe"),
        pci_subsystem_id: Some("pending_physical_probe"),
        pci_revision: Some("pending_physical_probe"),
        identity_status: "pending_physical_probe",
        firmware_requirement: "signed_proprietary_blob:intel-fw-npu/linux-firmware/intel/vpu,versioned_ipc_abi,unverified",
        isolation_model: "iommu_backed_context_exclusive_until_preemption_verified",
        reset_capability: "pcie_flr_and_ivpu_cold_boot_reset_unverified",
        qualification: Qualification::PendingPhysicalProbe,
        capabilities: PRIMARY_CAPABILITIES,
        blockers: PRIMARY_BLOCKERS,
        documentation_gaps: PRIMARY_DOCUMENTATION_GAPS,
    },
    CandidateDevice {
        matrix_id: "alternate-x86_64:npu",
        board_id: "alternate-x86_64",
        platform_kind: "physical_workstation",
        board_source: "platform/boards/boards/alternate-x86_64.json",
        name: "AMD Ryzen AI XDNA 2 NPU (50 TOPS, amdxdna)",
        pci_vendor_id: Some("0x1022"),
        pci_device_id: Some("pending_physical_probe"),
        pci_subsystem_id: Some("pending_physical_probe"),
        pci_revision: Some("pending_physical_probe"),
        identity_status: "pending_physical_probe",
        firmware_requirement: "signed_proprietary_blob:amdnpu/npu.sbin,strict_protocol_major_coupling,unverified",
        isolation_model: "iommu_backed_hw_context_exclusive_until_verified",
        reset_capability: "npu_mailbox_and_pcie_reset_unverified",
        qualification: Qualification::PendingPhysicalProbe,
        capabilities: ALTERNATE_CAPABILITIES,
        blockers: ALTERNATE_BLOCKERS,
        documentation_gaps: ALTERNATE_DOCUMENTATION_GAPS,
    },
    CandidateDevice {
        matrix_id: "qemu-q35-reference:npu",
        board_id: "qemu-q35-reference",
        platform_kind: "emulated_vm",
        board_source: "platform/boards/boards/qemu-q35-reference.json",
        name: "None (No Physical NPU in QEMU Q35)",
        pci_vendor_id: None,
        pci_device_id: None,
        pci_subsystem_id: None,
        pci_revision: None,
        identity_status: "documented_spec",
        firmware_requirement: "none:no_physical_npu",
        isolation_model: "not_applicable_emulated_vm",
        reset_capability: "none",
        qualification: Qualification::Unsupported,
        capabilities: QEMU_CAPABILITIES,
        blockers: QEMU_BLOCKERS,
        documentation_gaps: QEMU_DOCUMENTATION_GAPS,
    },
];

const PRIMARY_PROBE_DIAGNOSTICS: &[Diagnostic] = &[
    Diagnostic::new(
        "no_physical_npu_attached",
        DiagnosticSeverity::Error,
        "no physical Intel AI Boost NPU is attached to this offline build/test host; PCI discovery did not run",
    ),
    Diagnostic::new(
        "pci_identity_pending_physical_probe",
        DiagnosticSeverity::Error,
        "device_id, subsystem_id, and silicon revision remain pending_physical_probe in platform/boards/boards/primary-x86_64.json",
    ),
    Diagnostic::new(
        "firmware_unverified",
        DiagnosticSeverity::Warning,
        "signed proprietary Intel NPU firmware blob and IPC ABI handshake remain unverified",
    ),
    Diagnostic::new(
        "simulation_is_not_qualification",
        DiagnosticSeverity::Warning,
        "a simulated NPU proves protocol coverage only and cannot establish NPROBE or NPU qualification",
    ),
];

const ALTERNATE_PROBE_DIAGNOSTICS: &[Diagnostic] = &[
    Diagnostic::new(
        "no_physical_npu_attached",
        DiagnosticSeverity::Error,
        "no physical AMD Ryzen AI XDNA 2 NPU is attached to this offline build/test host; PCI discovery did not run",
    ),
    Diagnostic::new(
        "pci_identity_pending_physical_probe",
        DiagnosticSeverity::Error,
        "device_id, subsystem_id, and AIE2P silicon revision remain pending_physical_probe in platform/boards/boards/alternate-x86_64.json",
    ),
    Diagnostic::new(
        "firmware_unverified",
        DiagnosticSeverity::Warning,
        "signed AMD NPU firmware blob and strict protocol version handshake remain unverified",
    ),
    Diagnostic::new(
        "simulation_is_not_qualification",
        DiagnosticSeverity::Warning,
        "a simulated NPU proves protocol coverage only and cannot establish NPROBE or NPU qualification",
    ),
];

const QEMU_PROBE_DIAGNOSTICS: &[Diagnostic] = &[
    Diagnostic::new(
        "no_physical_npu_in_qemu_q35",
        DiagnosticSeverity::Error,
        "QEMU Q35 exposes no physical NPU; probe returned unsupported",
    ),
    Diagnostic::new(
        "emulated_vm_not_qualification_eligible",
        DiagnosticSeverity::Error,
        "emulated reference board cannot establish NPROBE or NPU qualification",
    ),
    Diagnostic::new(
        "simulation_is_not_qualification",
        DiagnosticSeverity::Warning,
        "software fixture proves protocol coverage only; physical qualification remains blocked",
    ),
];

/// Why a board probe returned an explicit unsupported result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedReason {
    NoPhysicalNpuPresent,
    PhysicalHardwareUnavailable,
}

impl UnsupportedReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoPhysicalNpuPresent => "no_physical_npu_present",
            Self::PhysicalHardwareUnavailable => "physical_hardware_unavailable",
        }
    }
}

/// Explicit unsupported probe result carrying diagnostic evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedProbe {
    pub board_id: &'static str,
    pub matrix_id: &'static str,
    pub name: &'static str,
    pub reason: UnsupportedReason,
    pub summary: &'static str,
    pub qualification: Qualification,
    pub physical_qualification: PhysicalQualification,
    pub diagnostics: &'static [Diagnostic],
}

impl UnsupportedProbe {
    pub fn has_diagnostic(&self, code: &str) -> bool {
        self.diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == code)
    }
}

/// Board-probe error for identifiers outside the capability matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    UnknownBoard,
}

impl ProbeError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownBoard => "unknown_board",
        }
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Look up one candidate by board identifier.
pub fn candidate(board_id: &str) -> Option<&'static CandidateDevice> {
    CANDIDATES
        .iter()
        .find(|candidate| candidate.board_id == board_id)
}

/// Probe a board from the capability matrix.
///
/// This software-only environment has no physical NPU probe backend; known boards therefore
/// return an explicit [`UnsupportedProbe`] with diagnostic evidence rather than a fabricated
/// measured capability matrix. Use [`crate::protocol::SimulatedNpu`] for simulation-only protocol
/// coverage.
pub fn probe_board(board_id: &str) -> Result<UnsupportedProbe, ProbeError> {
    let Some(device) = candidate(board_id) else {
        return Err(ProbeError::UnknownBoard);
    };
    let (reason, summary, diagnostics) = match device.board_id {
        "primary-x86_64" => (
            UnsupportedReason::PhysicalHardwareUnavailable,
            "no physical NPU attached; primary candidate remains pending_physical_probe and physical qualification is blocked",
            PRIMARY_PROBE_DIAGNOSTICS,
        ),
        "alternate-x86_64" => (
            UnsupportedReason::PhysicalHardwareUnavailable,
            "no physical NPU attached; alternate candidate remains pending_physical_probe and physical qualification is blocked",
            ALTERNATE_PROBE_DIAGNOSTICS,
        ),
        "qemu-q35-reference" => (
            UnsupportedReason::NoPhysicalNpuPresent,
            "QEMU Q35 exposes no physical NPU; device is unsupported and physical qualification is blocked",
            QEMU_PROBE_DIAGNOSTICS,
        ),
        _ => return Err(ProbeError::UnknownBoard),
    };
    Ok(UnsupportedProbe {
        board_id: device.board_id,
        matrix_id: device.matrix_id,
        name: device.name,
        reason,
        summary,
        qualification: Qualification::Unsupported,
        physical_qualification: PhysicalQualification::Blocked,
        diagnostics,
    })
}

/// Canonical checked-in capability matrix JSON; byte-identical to [`write_capability_matrix_json`].
pub const CAPABILITY_MATRIX_JSON: &str = include_str!("../capability-matrix.json");

/// Deterministically render the machine-readable capability matrix JSON.
pub fn write_capability_matrix_json<W: fmt::Write>(out: &mut W) -> fmt::Result {
    let limits = ProtocolLimits::CURRENT;
    writeln!(out, "{{")?;
    writeln!(out, "  \"schema_version\": {},", SCHEMA_VERSION)?;
    writeln!(out, "  \"task_id\": \"{}\",", TASK_ID)?;
    writeln!(out, "  \"qualification_task\": \"{}\",", QUALIFICATION_TASK)?;
    writeln!(
        out,
        "  \"physical_qualification\": \"{}\",",
        PhysicalQualification::Blocked.as_str()
    )?;
    writeln!(out, "  \"physical_blockers\": [")?;
    write_blockers(out, PHYSICAL_BLOCKERS, "    ")?;
    writeln!(out, "  ],")?;
    writeln!(out, "  \"simulation_fixture\": {{")?;
    writeln!(out, "    \"label\": \"{}\",", SIMULATION_LABEL)?;
    writeln!(
        out,
        "    \"qualification\": \"{}\",",
        Qualification::SimulationOnly.as_str()
    )?;
    writeln!(
        out,
        "    \"physical_qualification\": \"{}\",",
        PhysicalQualification::Blocked.as_str()
    )?;
    writeln!(out, "    \"qualifies_hardware\": false,")?;
    writeln!(out, "    \"protocol\": \"{}\",", PROTOCOL_ID)?;
    writeln!(out, "    \"supported_ops\": [")?;
    for (index, op) in SUPPORTED_OPS.iter().enumerate() {
        let comma = comma_after(index, SUPPORTED_OPS.len());
        writeln!(out, "      {{")?;
        writeln!(out, "        \"code\": \"0x{:02x}\",", op.code)?;
        writeln!(out, "        \"name\": \"{}\"", op.name)?;
        writeln!(out, "      }}{comma}")?;
    }
    writeln!(out, "    ],")?;
    writeln!(out, "    \"limits\": {{")?;
    writeln!(
        out,
        "      \"max_model_bytes\": {},",
        limits.max_model_bytes
    )?;
    writeln!(
        out,
        "      \"max_operand_bytes\": {},",
        limits.max_operand_bytes
    )?;
    writeln!(
        out,
        "      \"max_mapped_buffers\": {},",
        limits.max_mapped_buffers
    )?;
    writeln!(
        out,
        "      \"max_mapped_bytes\": {},",
        limits.max_mapped_bytes
    )?;
    writeln!(
        out,
        "      \"max_device_memory_bytes\": {},",
        limits.max_device_memory_bytes
    )?;
    writeln!(
        out,
        "      \"max_ops_per_load\": {}",
        limits.max_ops_per_load
    )?;
    writeln!(out, "    }}")?;
    writeln!(out, "  }},")?;
    writeln!(out, "  \"candidates\": [")?;
    for (candidate_index, device) in CANDIDATES.iter().enumerate() {
        writeln!(out, "    {{")?;
        writeln!(out, "      \"matrix_id\": \"{}\",", device.matrix_id)?;
        writeln!(out, "      \"board_id\": \"{}\",", device.board_id)?;
        writeln!(
            out,
            "      \"platform_kind\": \"{}\",",
            device.platform_kind
        )?;
        writeln!(out, "      \"board_source\": \"{}\",", device.board_source)?;
        writeln!(out, "      \"name\": \"{}\",", device.name)?;
        write_optional_string_field(out, "pci_vendor_id", device.pci_vendor_id)?;
        write_optional_string_field(out, "pci_device_id", device.pci_device_id)?;
        write_optional_string_field(out, "pci_subsystem_id", device.pci_subsystem_id)?;
        write_optional_string_field(out, "pci_revision", device.pci_revision)?;
        writeln!(
            out,
            "      \"identity_status\": \"{}\",",
            device.identity_status
        )?;
        writeln!(
            out,
            "      \"firmware_requirement\": \"{}\",",
            device.firmware_requirement
        )?;
        writeln!(
            out,
            "      \"isolation_model\": \"{}\",",
            device.isolation_model
        )?;
        writeln!(
            out,
            "      \"reset_capability\": \"{}\",",
            device.reset_capability
        )?;
        writeln!(
            out,
            "      \"qualification\": \"{}\",",
            device.qualification.as_str()
        )?;
        writeln!(out, "      \"capabilities\": [")?;
        for (index, entry) in device.capabilities.iter().enumerate() {
            let comma = comma_after(index, device.capabilities.len());
            writeln!(out, "        {{")?;
            writeln!(
                out,
                "          \"capability\": \"{}\",",
                entry.capability.as_str()
            )?;
            writeln!(out, "          \"status\": \"{}\",", entry.status.as_str())?;
            writeln!(out, "          \"detail\": \"{}\"", entry.detail)?;
            writeln!(out, "        }}{comma}")?;
        }
        writeln!(out, "      ],")?;
        writeln!(out, "      \"blockers\": [")?;
        write_blockers(out, device.blockers, "        ")?;
        writeln!(out, "      ],")?;
        writeln!(out, "      \"documentation_gaps\": [")?;
        for (index, gap) in device.documentation_gaps.iter().enumerate() {
            let comma = comma_after(index, device.documentation_gaps.len());
            writeln!(out, "        \"{}\"{}", gap, comma)?;
        }
        writeln!(out, "      ]")?;
        let comma = comma_after(candidate_index, CANDIDATES.len());
        writeln!(out, "    }}{comma}")?;
    }
    writeln!(out, "  ]")?;
    writeln!(out, "}}")?;
    Ok(())
}

fn comma_after(index: usize, len: usize) -> &'static str {
    if index + 1 == len { "" } else { "," }
}

fn write_optional_string_field<W: fmt::Write>(
    out: &mut W,
    field: &str,
    value: Option<&str>,
) -> fmt::Result {
    write!(out, "      \"{field}\": ")?;
    match value {
        Some(text) => write!(out, "\"{text}\"")?,
        None => out.write_str("null")?,
    }
    writeln!(out, ",")
}

fn write_blockers<W: fmt::Write>(out: &mut W, blockers: &[Blocker], indent: &str) -> fmt::Result {
    for (index, blocker) in blockers.iter().enumerate() {
        let comma = comma_after(index, blockers.len());
        writeln!(out, "{indent}{{")?;
        writeln!(out, "{indent}  \"code\": \"{}\",", blocker.code)?;
        writeln!(out, "{indent}  \"detail\": \"{}\"", blocker.detail)?;
        writeln!(out, "{indent}}}{comma}")?;
    }
    Ok(())
}
