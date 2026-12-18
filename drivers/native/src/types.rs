use core::fmt;

use crate::error::IoError;
use crate::{MAX_DRIVERS, MAX_RESTART_BUDGET};

/// Bounded set of native drivers supervised by [`crate::NativeSupervisor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DriverKind {
    /// Native NVMe block request driver.
    Nvme,
    /// Native USB input driver.
    UsbInput,
    /// Native wired network driver.
    WiredNet,
    /// Native display scanout and fence driver.
    Display,
    /// Native power-off controller driver.
    Power,
}

impl DriverKind {
    /// All supervised driver domains in stable order.
    pub const ALL: [Self; MAX_DRIVERS] = [
        Self::Nvme,
        Self::UsbInput,
        Self::WiredNet,
        Self::Display,
        Self::Power,
    ];

    /// Stable dense slot index in `0..MAX_DRIVERS`.
    pub const fn index(self) -> usize {
        match self {
            Self::Nvme => 0,
            Self::UsbInput => 1,
            Self::WiredNet => 2,
            Self::Display => 3,
            Self::Power => 4,
        }
    }

    /// Stable lowercase report name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nvme => "nvme",
            Self::UsbInput => "usb_input",
            Self::WiredNet => "wired_net",
            Self::Display => "display",
            Self::Power => "power",
        }
    }
}

impl fmt::Display for DriverKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Generation-tagged handle issued by the supervisor for a ready driver.
///
/// Handles are invalidated by every restart and by power-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DriverHandle {
    kind: DriverKind,
    generation: u32,
}

impl DriverHandle {
    pub(crate) const fn new(kind: DriverKind, generation: u32) -> Self {
        Self { kind, generation }
    }

    /// Driver domain this handle addresses.
    pub const fn kind(&self) -> DriverKind {
        self.kind
    }

    /// Driver generation this handle was issued for.
    pub const fn generation(&self) -> u32 {
        self.generation
    }
}

/// Bounded supervised lifecycle state of one driver domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverState {
    /// Driver has not been brought up yet.
    Offline,
    /// Driver is ready and accepts operations through its current handle.
    Ready,
    /// Driver faulted, resources are reclaimed, and restart awaits its backoff tick.
    PendingRestart,
    /// Driver exhausted its bounded restart budget and is permanently unavailable.
    Quarantined,
    /// Driver was stopped by an orderly power-off.
    Stopped,
}

impl DriverState {
    /// Stable lowercase report name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Ready => "ready",
            Self::PendingRestart => "pending_restart",
            Self::Quarantined => "quarantined",
            Self::Stopped => "stopped",
        }
    }
}

/// Why a driver was permanently quarantined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineReason {
    /// The restart policy rejected another automatic restart inside its budget window.
    RestartBudgetExhausted,
    /// The driver generation counter could not be advanced without reuse.
    GenerationExhausted,
}

impl QuarantineReason {
    /// Stable lowercase report name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RestartBudgetExhausted => "restart_budget_exhausted",
            Self::GenerationExhausted => "generation_exhausted",
        }
    }
}

/// Bounded restart policy for supervised driver faults.
///
/// At most `max_restarts` automatic restarts are permitted within `window_ticks`.
/// A fault schedules an automatic restart no earlier than `backoff_ticks` later;
/// exceeding the budget transitions the driver to [`DriverState::Quarantined`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartPolicy {
    /// Maximum automatic restarts inside the rolling window (`0..=MAX_RESTART_BUDGET`).
    pub max_restarts: u8,
    /// Rolling window length in ticks; must be non-zero.
    pub window_ticks: u64,
    /// Minimum delay before a faulted driver automatically restarts.
    pub backoff_ticks: u64,
}

impl RestartPolicy {
    /// Validate policy bounds without mutating state.
    pub fn validate(&self) -> Result<(), IoError> {
        if self.window_ticks == 0 || self.max_restarts > MAX_RESTART_BUDGET {
            return Err(IoError::InvalidConfiguration);
        }
        Ok(())
    }
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            max_restarts: 3,
            window_ticks: 100,
            backoff_ticks: 2,
        }
    }
}

/// Bounded resource usage of one supervised driver domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceUsage {
    /// Async submissions still owned by a simulated device (NVMe queue entries,
    /// pending network transmits, pending display scanouts/fences).
    pub pending_operations: u32,
    /// Queued items waiting for the driver/host (USB input events, network RX frames).
    pub queued_items: u32,
    /// Buffers allocated by the display driver.
    pub owned_buffers: u32,
    /// Transfer/buffer/frame accounting bytes held by the driver.
    pub reserved_bytes: u64,
}

impl ResourceUsage {
    /// Zero usage.
    pub const ZERO: Self = Self {
        pending_operations: 0,
        queued_items: 0,
        owned_buffers: 0,
        reserved_bytes: 0,
    };

    /// True when no accounted resource is held.
    pub const fn is_zero(&self) -> bool {
        self.pending_operations == 0
            && self.queued_items == 0
            && self.owned_buffers == 0
            && self.reserved_bytes == 0
    }

    pub(crate) fn add(&mut self, other: Self) {
        self.pending_operations = self
            .pending_operations
            .saturating_add(other.pending_operations);
        self.queued_items = self.queued_items.saturating_add(other.queued_items);
        self.owned_buffers = self.owned_buffers.saturating_add(other.owned_buffers);
        self.reserved_bytes = self.reserved_bytes.saturating_add(other.reserved_bytes);
    }
}

/// Resources reclaimed by a fault, restart, unplug, link loss or power-off transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReclaimReport {
    /// Pending operations cancelled/reaped.
    pub pending_operations: u32,
    /// Queued input or receive items discarded.
    pub queued_items: u32,
    /// Owned display buffers released.
    pub owned_buffers: u32,
    /// Reserved bytes released.
    pub reserved_bytes: u64,
    /// Pending display fences cancelled without being signalled.
    pub fences_cancelled: u32,
}

impl ReclaimReport {
    /// Zero reclaimed resources.
    pub const ZERO: Self = Self {
        pending_operations: 0,
        queued_items: 0,
        owned_buffers: 0,
        reserved_bytes: 0,
        fences_cancelled: 0,
    };

    /// True when nothing was reclaimed.
    pub const fn is_empty(&self) -> bool {
        self.pending_operations == 0
            && self.queued_items == 0
            && self.owned_buffers == 0
            && self.reserved_bytes == 0
            && self.fences_cancelled == 0
    }

    pub(crate) fn add(&mut self, other: Self) {
        self.pending_operations = self
            .pending_operations
            .saturating_add(other.pending_operations);
        self.queued_items = self.queued_items.saturating_add(other.queued_items);
        self.owned_buffers = self.owned_buffers.saturating_add(other.owned_buffers);
        self.reserved_bytes = self.reserved_bytes.saturating_add(other.reserved_bytes);
        self.fences_cancelled = self.fences_cancelled.saturating_add(other.fences_cancelled);
    }
}

/// Public snapshot of one driver domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverStatus {
    /// Driver domain.
    pub kind: DriverKind,
    /// Current bounded lifecycle state.
    pub state: DriverState,
    /// Current generation; increments on every successful bring-up or restart.
    pub generation: u32,
    /// Fatal fault events recorded for this driver.
    pub failures: u32,
    /// Total restarts (automatic and operator-requested).
    pub restarts: u32,
    /// Fatal timeouts detected for this driver.
    pub timeouts: u32,
    /// Scheduled automatic restart tick while `PendingRestart`.
    pub pending_restart_at: Option<u64>,
    /// Quarantine reason when permanently unavailable.
    pub quarantine_reason: Option<QuarantineReason>,
    /// Live accounted resources; always zero while not ready after fault reclamation.
    pub resources: ResourceUsage,
}

/// Outcome of a device fault delivered to the supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultOutcome {
    /// True when the bounded restart budget rejected another restart.
    pub quarantined: bool,
    /// Tick at which an automatic restart is scheduled, if not quarantined.
    pub pending_restart_at: Option<u64>,
    /// Resources reclaimed immediately when the fault was handled.
    pub reclaimed: ReclaimReport,
}

/// Result of an explicit operator restart of a ready or pending driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverRestartReport {
    /// Driver that was restarted.
    pub kind: DriverKind,
    /// Fresh generation issued after the restart.
    pub generation: u32,
    /// Resources reclaimed during the restart.
    pub reclaimed: ReclaimReport,
}

/// Result of advancing the deterministic supervisor clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TickReport {
    /// New supervisor tick after the call.
    pub now_ticks: u64,
    /// Async device operations that completed during this tick.
    pub completed_operations: u32,
    /// Operations whose deadline expired and caused a driver fault.
    pub timed_out_operations: u32,
    /// Driver kinds automatically restarted during this tick.
    pub restarted: [Option<DriverKind>; MAX_DRIVERS],
    /// Number of valid entries in `restarted`.
    pub restart_count: u8,
    /// Resources reclaimed by faults handled during this tick.
    pub reclaimed: ReclaimReport,
}

impl TickReport {
    pub(crate) const fn new(now_ticks: u64) -> Self {
        Self {
            now_ticks,
            completed_operations: 0,
            timed_out_operations: 0,
            restarted: [None; MAX_DRIVERS],
            restart_count: 0,
            reclaimed: ReclaimReport::ZERO,
        }
    }

    pub(crate) fn push_restart(&mut self, kind: DriverKind) {
        let index = usize::from(self.restart_count);
        if let Some(slot) = self.restarted.get_mut(index) {
            *slot = Some(kind);
            self.restart_count = self.restart_count.saturating_add(1);
        }
    }
}

/// Machine power state controlled by the supervised power-off driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerState {
    /// Machine is on and drivers may be brought up and used.
    On,
    /// Orderly power-off completed; all drivers are stopped.
    Off,
}

impl PowerState {
    /// Stable lowercase report name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// Public view of the simulated power controller fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerStatus {
    /// Current simulated power state.
    pub state: PowerState,
    /// Number of completed orderly power-off transitions.
    pub power_off_count: u64,
    /// Tick of the most recent completed power-off.
    pub last_power_off_tick: Option<u64>,
}

/// Result of an orderly supervised power-off transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerOffReport {
    /// Supervisor tick at which power-off completed.
    pub tick: u64,
    /// Previously active driver domains quiesced and stopped.
    pub drivers_quiesced: u8,
    /// Aggregate resources reclaimed from all driver domains.
    pub reclaimed: ReclaimReport,
}

/// Cumulative supervisor counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SupervisorStats {
    /// Fatal driver faults handled (timeouts and injected device faults).
    pub faults: u32,
    /// Fatal operation timeouts detected across all drivers.
    pub timeouts: u32,
    /// Automatic fault-driven restarts executed.
    pub automatic_restarts: u32,
    /// Operator-requested restarts executed.
    pub operator_restarts: u32,
    /// Drivers quarantined after exhausting bounded resources.
    pub quarantines: u32,
}

/// Device-level progress returned to the supervisor by one fixture tick.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DeviceTick {
    pub(crate) completed: u32,
    pub(crate) timed_out: u32,
}
