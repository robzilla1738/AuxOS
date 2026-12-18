//! Shared public types for the kernel device isolation and DMA model.
//!
//! All physical addresses, PCI identities, and interrupt vectors in this crate belong to the
//! explicitly labeled deterministic software fixture. Nothing here is a hardware probe.

use crate::pci::{DiscoveredFunction, PciBdf};

/// Size of a simulated DMA/IOMMU page in bytes.
pub const PAGE_SIZE: u64 = 4096;

/// Base physical address of the simulated frame arena.
///
/// The value is a model constant, not a discovered physical memory map.
pub const SIMULATED_PHYS_BASE: u64 = 0x4000_0000;

/// Exclusive upper bound of the simulated 48-bit IOVA address space.
pub const IOMMU_IOVA_LIMIT: u64 = 1 << 48;

/// Maximum number of PCI endpoints bound to one [`crate::DeviceManager`].
pub const MAX_DEVICES: usize = 16;
/// Maximum number of distinct IOMMU groups accepted during binding.
pub const MAX_GROUPS: usize = 8;
/// Maximum number of registered clients.
pub const MAX_CLIENTS: usize = 16;
/// Maximum number of concurrently active assignment domains.
pub const MAX_DOMAINS: usize = 4;
/// Maximum number of tracked DMA buffers.
pub const MAX_BUFFERS: usize = 64;
/// Maximum number of concurrently active IOVA mappings.
pub const MAX_MAPPINGS: usize = 16;
/// Maximum number of concurrently active interrupt routes.
pub const MAX_ROUTES: usize = 16;
/// Maximum number of queued but unacknowledged interrupt deliveries.
pub const MAX_PENDING_INTERRUPTS: usize = 8;
/// Maximum pages in one simulated DMA buffer.
pub const MAX_BUFFER_PAGES: u16 = 16;
/// Maximum simulated physical frames in the buffer arena.
pub const MAX_PHYS_FRAMES: usize = 128;
/// Maximum interrupt sources per bound device.
pub const MAX_IRQ_SOURCES_PER_DEVICE: u8 = 8;

/// Opaque client identifier chosen by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub u16);

/// Device identifier: index of a bound PCI endpoint in the manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub u16);

/// IOMMU group identifier supplied by the simulated firmware table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupId(pub u16);

/// IOMMU domain slot identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainId(pub u16);

/// Interrupt vector identifier delivered to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VectorId(pub u16);

/// Monotonic assignment identifier. Never reused within one manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssignmentId(pub u32);

/// Trust classification fixed when a client is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientTrust {
    /// Privileged kernel/bring-up client. May receive a degraded trusted-only device.
    Trusted,
    /// Isolated least-privilege client. Only fully isolated groups may be assigned.
    Untrusted,
}

/// Read-only client registration view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientInfo {
    pub id: ClientId,
    pub trust: ClientTrust,
}

/// Lifecycle state of one bound PCI endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    /// Unassigned and usable after an explicit assignment.
    Available,
    /// Exclusively assigned to one client.
    Assigned,
    /// Group reset in progress; no assignment, mappings, or interrupts survive.
    Resetting,
    /// A reset failed, was unconfirmed, or was unsupported. Terminal quarantine.
    Quarantined,
}

/// Per-device and group-wide isolation view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsolationReport {
    pub device: DeviceId,
    pub group: GroupId,
    pub group_size: u8,
    pub dma_remapping: bool,
    pub interrupt_remapping: bool,
    pub peer_isolated: bool,
    /// True only when every member of the IOMMU group is fully remappable and peer isolated.
    pub untrusted_assignable: bool,
    /// True when the group has more than one member and must be assigned as a unit.
    pub group_assignment_required: bool,
    pub reset_supported: bool,
    pub interrupt_sources: u8,
}

/// Snapshot of one bound device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: DeviceId,
    pub function: DiscoveredFunction,
    pub group: GroupId,
    pub status: DeviceStatus,
    /// Diagnostic state-change counter. Not a security token.
    pub generation: u64,
    pub isolation: IsolationReport,
}

/// Simulated firmware description of one PCI endpoint and its IOMMU group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceFirmwareProfile {
    pub bdf: PciBdf,
    pub iommu_group: GroupId,
    pub dma_remapping: bool,
    pub interrupt_remapping: bool,
    pub peer_isolated: bool,
    pub reset_supported: bool,
    pub interrupt_sources: u8,
}

/// Access permission flags enforced by simulated IOMMU translations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaPerms {
    pub read: bool,
    pub write: bool,
}

impl DmaPerms {
    /// Read-only device access.
    pub const READ_ONLY: Self = Self {
        read: true,
        write: false,
    };
    /// Write-only device access.
    pub const WRITE_ONLY: Self = Self {
        read: false,
        write: true,
    };
    /// Read/write device access.
    pub const READ_WRITE: Self = Self {
        read: true,
        write: true,
    };

    /// Construct explicit permission flags.
    #[must_use]
    pub const fn new(read: bool, write: bool) -> Self {
        Self { read, write }
    }

    /// Whether these flags allow the requested DMA access.
    #[must_use]
    pub const fn allows(self, access: DmaAccess) -> bool {
        match access {
            DmaAccess::Read => self.read,
            DmaAccess::Write => self.write,
        }
    }
}

/// Requested simulated DMA access direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaAccess {
    Read,
    Write,
}

/// Successful simulated IOMMU translation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Translation {
    pub iova: u64,
    /// Physical address in the simulated frame arena.
    pub phys: u64,
    pub len: u64,
    pub perms: DmaPerms,
    pub domain: DomainId,
}

/// Exclusive assignment capability token scoped to one IOMMU group in one manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assignment {
    pub(crate) id: AssignmentId,
    pub(crate) client: ClientId,
    pub(crate) domain: DomainId,
    pub(crate) group: GroupId,
    pub(crate) enforcement: bool,
}

impl Assignment {
    /// Unique assignment identifier within the issuing manager.
    #[must_use]
    pub const fn id(self) -> AssignmentId {
        self.id
    }

    /// Client that owns this assignment.
    #[must_use]
    pub const fn client(self) -> ClientId {
        self.client
    }

    /// IOMMU domain created for this assignment.
    #[must_use]
    pub const fn domain(self) -> DomainId {
        self.domain
    }

    /// IOMMU group assigned atomically by this token.
    #[must_use]
    pub const fn group(self) -> GroupId {
        self.group
    }

    /// False only for a trusted-only degraded assignment of an insufficiently isolated group.
    #[must_use]
    pub const fn isolation_enforced(self) -> bool {
        self.enforcement
    }
}

/// Opaque DMA buffer handle carrying a slot generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BufferHandle {
    pub(crate) slot: u16,
    pub(crate) generation: u32,
}

/// Opaque IOVA mapping handle carrying a slot generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MappingHandle {
    pub(crate) slot: u16,
    pub(crate) generation: u32,
}

/// Opaque interrupt route handle carrying a slot generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InterruptRoute {
    pub(crate) slot: u16,
    pub(crate) generation: u32,
}

/// Opaque pending interrupt delivery token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptDelivery {
    pub(crate) slot: u16,
    pub(crate) generation: u32,
    pub(crate) device: DeviceId,
    pub(crate) source: u8,
    pub(crate) vector: VectorId,
}

impl InterruptDelivery {
    /// Device whose requester ID raised this delivery.
    #[must_use]
    pub const fn device(self) -> DeviceId {
        self.device
    }

    /// Remapped interrupt source that triggered this delivery.
    #[must_use]
    pub const fn source(self) -> u8 {
        self.source
    }

    /// Vector selected by the owning client's active route.
    #[must_use]
    pub const fn vector(self) -> VectorId {
        self.vector
    }
}

/// Receipt returned when a client acknowledges its own pending interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptAck {
    pub device: DeviceId,
    pub source: u8,
    pub vector: VectorId,
}

/// Cleanup counts for releasing an assignment or client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CleanupReport {
    pub assignments_released: u32,
    pub devices_released: u32,
    pub buffers_freed: u32,
    pub pages_freed: u32,
    pub mappings_removed: u32,
    pub routes_disabled: u32,
    pub interrupts_invalidated: u32,
    pub domains_released: u32,
}

impl CleanupReport {
    pub(crate) fn merge(&mut self, other: Self) {
        self.assignments_released += other.assignments_released;
        self.devices_released += other.devices_released;
        self.buffers_freed += other.buffers_freed;
        self.pages_freed += other.pages_freed;
        self.mappings_removed += other.mappings_removed;
        self.routes_disabled += other.routes_disabled;
        self.interrupts_invalidated += other.interrupts_invalidated;
        self.domains_released += other.domains_released;
    }
}

/// Why a device group reset was requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetCause {
    /// A device fault triggered containment.
    Fault,
    /// A driver requested a reset.
    DriverReset,
    /// A trusted administrator requested a reset.
    AdminReset,
}

/// Outcome reported to the simulator when a reset finishes.
///
/// In a physical backend this outcome comes from hardware reset-completion observation, never
/// from a caller. The simulated fixture lets tests exercise clean and failing paths directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetOutcome {
    /// Hardware confirmed the endpoint returned to a clean state.
    ConfirmedClean,
    /// Reset completion could not be confirmed (for example, timeout).
    Unconfirmed,
    /// Reset failed.
    Failed,
}

/// Ticket for an in-progress group reset. Also reports what teardown occurred when it began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetTicket {
    pub(crate) group: GroupId,
    pub(crate) reset_id: u32,
    pub(crate) cause: ResetCause,
    pub(crate) cleanup: CleanupReport,
}

impl ResetTicket {
    /// Group placed into reset.
    #[must_use]
    pub const fn group(self) -> GroupId {
        self.group
    }

    /// Cause supplied when reset began.
    #[must_use]
    pub const fn cause(self) -> ResetCause {
        self.cause
    }

    /// Resource cleanup performed when the reset began.
    #[must_use]
    pub const fn cleanup(self) -> CleanupReport {
        self.cleanup
    }
}

/// Result of completing an in-progress reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetCompletion {
    pub group: GroupId,
    pub outcome: ResetOutcome,
    pub status: DeviceStatus,
    pub devices: u32,
    pub quarantined: bool,
}

/// Monotonic manager operation counters. They describe model transitions only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ManagerStats {
    pub bridges_skipped: u64,
    pub clients_registered: u64,
    pub insufficient_isolation_denials: u64,
    pub assignments_created: u64,
    pub assignments_released: u64,
    pub domains_created: u64,
    pub domains_released: u64,
    pub buffers_allocated: u64,
    pub buffers_freed: u64,
    pub pages_allocated: u64,
    pub pages_freed: u64,
    pub mappings_created: u64,
    pub mappings_removed: u64,
    pub routes_enabled: u64,
    pub routes_disabled: u64,
    pub interrupts_delivered: u64,
    pub interrupts_acknowledged: u64,
    pub interrupts_invalidated: u64,
    pub interrupts_dropped: u64,
    pub resets_started: u64,
    pub resets_completed_clean: u64,
    pub resets_quarantined: u64,
    pub devices_quarantined: u64,
}

/// Validated audit snapshot. `Ok` from [`crate::DeviceManager::audit`] proves the internal
/// bookkeeping tables are consistent; it says nothing about physical hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditReport {
    pub devices_bound: usize,
    pub devices_assigned: usize,
    pub devices_resetting: usize,
    pub devices_quarantined: usize,
    pub groups: usize,
    pub clients_registered: usize,
    pub active_domains: usize,
    pub active_buffers: usize,
    pub active_mappings: usize,
    pub active_routes: usize,
    pub pending_interrupts: usize,
    pub allocated_frames: usize,
}

impl AuditReport {
    /// True when no assignment, domain, buffer, mapping, route, pending delivery, or frame
    /// remains active. Quarantined devices are inert states and do not count as leaks.
    #[must_use]
    pub const fn is_leak_free(&self) -> bool {
        self.devices_assigned == 0
            && self.devices_resetting == 0
            && self.active_domains == 0
            && self.active_buffers == 0
            && self.active_mappings == 0
            && self.active_routes == 0
            && self.pending_interrupts == 0
            && self.allocated_frames == 0
    }
}

/// Internal consistency violation reported by the audit pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditViolation {
    GroupWithoutDevices,
    DeviceGroupInconsistent,
    DeviceSlotMismatch,
    DuplicateActiveGroupDomain,
    DomainAssignmentMismatch,
    OrphanBuffer,
    BufferMappingMismatch,
    FrameRangeInvalid,
    FrameAccountingMismatch,
    OrphanMapping,
    MappingBufferMismatch,
    DuplicateIovaMapping,
    RouteAssignmentMismatch,
    DuplicateRouteSource,
    DuplicateRouteVector,
    OrphanInterrupt,
    InterruptRouteMismatch,
}

/// Fail-closed device manager error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceError {
    // Binding and lookup.
    UnknownDevice,
    UnknownGroup,
    UnknownClient,
    ClientAlreadyRegistered,
    ClientTableFull,
    DeviceTableFull,
    GroupTableFull,
    InvalidFirmwareProfile,
    DuplicateFirmwareProfile,
    MissingFirmwareProfile,
    UnknownFirmwareProfile,
    // Assignment and isolation.
    AlreadyAssigned,
    GroupAssignmentRequired,
    InsufficientIsolation,
    StaleAssignment,
    DomainTableFull,
    IdSpaceExhausted,
    ResetInProgress,
    DeviceQuarantined,
    // Buffers, mappings, and translation.
    InvalidBufferPages,
    OutOfFrames,
    BufferTableFull,
    StaleBuffer,
    BufferOwnerMismatch,
    BufferAlreadyMapped,
    BufferStillMapped,
    StaleMapping,
    MappingOwnerMismatch,
    MappingTableFull,
    UnalignedIova,
    IovaOutOfRange,
    IovaOverlap,
    InvalidPermissions,
    InvalidLength,
    TranslationFault,
    PermissionDenied,
    // Interrupts.
    InterruptIsolationUnavailable,
    IrqSourceOutOfRange,
    InterruptSourceInUse,
    VectorInUse,
    RouteTableFull,
    StaleInterruptRoute,
    InterruptRouteOwnerMismatch,
    UnknownRequester,
    InterruptUnrouted,
    InterruptQueueFull,
    StaleInterrupt,
    InterruptOwnerMismatch,
    // Reset and quarantine.
    StaleResetTicket,
    ResetUnsupported,
    // Audit.
    AuditFailed(AuditViolation),
}
