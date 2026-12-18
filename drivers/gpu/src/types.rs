use core::fmt;

use crate::{MAX_IDENTITY_BYTES, MAX_JOB_BYTES, MAX_QUEUE_DEPTH, MAX_ROUNDS};

/// Structured driver failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverError {
    InvalidIdentity,
    UnsupportedDeviceProfile,
    DeviceResetting,
    DeviceQuarantined,
    DeviceUnclaimed,
    DeviceExclusive,
    DeviceNotExclusive,
    QueueFull,
    QueueNotEmpty,
    InvalidJobPayload,
    InvalidJobRounds,
    CounterUnavailable,
    CounterOverflow,
    UnknownPrincipal,
    PrincipalAlreadyRegistered,
    PrincipalTableFull,
    BudgetExceeded,
    BufferTooSmall,
    MemoryExhausted,
    MemoryInUse,
    MemoryLengthMismatch,
    ResetNotInProgress,
    AlreadyResetting,
    AccountingInconsistent,
    ReportMismatch,
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidIdentity => "invalid_identity",
            Self::UnsupportedDeviceProfile => "unsupported_device_profile",
            Self::DeviceResetting => "device_resetting",
            Self::DeviceQuarantined => "device_quarantined",
            Self::DeviceUnclaimed => "device_unclaimed",
            Self::DeviceExclusive => "device_exclusive",
            Self::DeviceNotExclusive => "device_not_exclusive",
            Self::QueueFull => "queue_full",
            Self::QueueNotEmpty => "queue_not_empty",
            Self::InvalidJobPayload => "invalid_job_payload",
            Self::InvalidJobRounds => "invalid_job_rounds",
            Self::CounterUnavailable => "counter_unavailable",
            Self::CounterOverflow => "counter_overflow",
            Self::UnknownPrincipal => "unknown_principal",
            Self::PrincipalAlreadyRegistered => "principal_already_registered",
            Self::PrincipalTableFull => "principal_table_full",
            Self::BudgetExceeded => "budget_exceeded",
            Self::BufferTooSmall => "buffer_too_small",
            Self::MemoryExhausted => "memory_exhausted",
            Self::MemoryInUse => "memory_in_use",
            Self::MemoryLengthMismatch => "memory_length_mismatch",
            Self::ResetNotInProgress => "reset_not_in_progress",
            Self::AlreadyResetting => "already_resetting",
            Self::AccountingInconsistent => "accounting_inconsistent",
            Self::ReportMismatch => "report_mismatch",
        })
    }
}

/// Bounded printable-ASCII identity for a device or principal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    bytes: [u8; MAX_IDENTITY_BYTES],
    len: u8,
}

impl Identity {
    pub(crate) const EMPTY: Self = Self {
        bytes: [0; MAX_IDENTITY_BYTES],
        len: 0,
    };

    /// Builds an identity from 1..=MAX_IDENTITY_BYTES printable ASCII bytes (`0x21..=0x7e`).
    pub fn new(bytes: &[u8]) -> Result<Self, DriverError> {
        if bytes.is_empty() || bytes.len() > MAX_IDENTITY_BYTES {
            return Err(DriverError::InvalidIdentity);
        }
        for byte in bytes {
            if !(0x21..=0x7e).contains(byte) {
                return Err(DriverError::InvalidIdentity);
            }
        }
        let mut out = [0u8; MAX_IDENTITY_BYTES];
        let dst = out
            .get_mut(..bytes.len())
            .ok_or(DriverError::InvalidIdentity)?;
        dst.copy_from_slice(bytes);
        let len = u8::try_from(bytes.len()).map_err(|_| DriverError::InvalidIdentity)?;
        Ok(Self { bytes: out, len })
    }

    pub(crate) const fn from_ascii_const(bytes: &[u8]) -> Self {
        let mut out = [0u8; MAX_IDENTITY_BYTES];
        let mut index = 0;
        while index < bytes.len() && index < MAX_IDENTITY_BYTES {
            out[index] = bytes[index];
            index += 1;
        }
        Self {
            bytes: out,
            len: index as u8,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Identity").field(&self.as_str()).finish()
    }
}

/// How a counter value is obtained. An unavailable counter is an unknown cost, never zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterSource {
    /// Software simulation fixture counter (deterministic in-crate model, not hardware).
    Simulated,
    /// Read from a physical device counter (reserved for future hardware backends).
    Measured,
    /// Derived from a driver estimate; must be labelled as estimated.
    Estimated,
    /// Absent; admission must reject rather than charging zero.
    Unavailable,
}

impl CounterSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Simulated => "simulated",
            Self::Measured => "measured",
            Self::Estimated => "estimated",
            Self::Unavailable => "unavailable",
        }
    }

    pub const fn is_unavailable(self) -> bool {
        matches!(self, Self::Unavailable)
    }
}

/// Per-counter source labels for a device or completed job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterSources {
    pub engine: CounterSource,
    pub queue_wait: CounterSource,
    pub residency: CounterSource,
    pub transfer: CounterSource,
}

impl CounterSources {
    pub const fn uniform(source: CounterSource) -> Self {
        Self {
            engine: source,
            queue_wait: source,
            residency: source,
            transfer: source,
        }
    }

    pub fn any_unavailable(&self) -> bool {
        self.engine.is_unavailable()
            || self.queue_wait.is_unavailable()
            || self.residency.is_unavailable()
            || self.transfer.is_unavailable()
    }
}

/// Whether a device may be shared or must be kept exclusive to one principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyClass {
    Shared,
    Exclusive,
}

impl SafetyClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Exclusive => "exclusive",
        }
    }
}

/// Capabilities reported for a device profile.
///
/// Weak reset, memory-clear, DMA isolation or preemption support, or an explicit
/// unsafe-to-share flag, forces [`SafetyClass::Exclusive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceProfile {
    pub device_id: Identity,
    pub unsafe_to_share: bool,
    pub dma_isolation: bool,
    pub preemption_supported: bool,
    pub reset_supported: bool,
    pub memory_clear_supported: bool,
    pub counters: CounterSources,
}

impl DeviceProfile {
    /// Software simulation fixture marked unsafe-to-share (development only).
    pub const fn simulated_exclusive_fixture() -> Self {
        Self {
            device_id: Identity::from_ascii_const(b"sim-gpu-exclusive-v1"),
            unsafe_to_share: true,
            dma_isolation: true,
            preemption_supported: true,
            reset_supported: true,
            memory_clear_supported: true,
            counters: CounterSources::uniform(CounterSource::Simulated),
        }
    }

    /// Software simulation fixture with strong isolation/preemption and no unsafe flag.
    pub const fn simulated_shared_fixture() -> Self {
        Self {
            device_id: Identity::from_ascii_const(b"sim-gpu-shared-v1"),
            unsafe_to_share: false,
            dma_isolation: true,
            preemption_supported: true,
            reset_supported: true,
            memory_clear_supported: true,
            counters: CounterSources::uniform(CounterSource::Simulated),
        }
    }

    /// Device safety classification derived from isolation, reset, clear and preemption.
    pub const fn safety_class(&self) -> SafetyClass {
        if self.unsafe_to_share
            || !self.dma_isolation
            || !self.preemption_supported
            || !self.reset_supported
            || !self.memory_clear_supported
        {
            SafetyClass::Exclusive
        } else {
            SafetyClass::Shared
        }
    }
}

/// Device state machine. Quarantine is terminal for a driver instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    Ready,
    Resetting,
    Quarantined,
}

impl DeviceState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Resetting => "resetting",
            Self::Quarantined => "quarantined",
        }
    }
}

/// Result of a reset attempt reported back by the device integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetOutcome {
    /// Device confirmed completion and its memory was cleared.
    ConfirmedClean,
    /// Device did not confirm completion before timeout.
    UnconfirmedCompletion,
    /// Device reset completed but memory clearing could not be confirmed.
    ClearFailed,
}

/// Cumulative counter usage for one job or principal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub engine_cycles: u64,
    pub queue_wait_cycles: u64,
    pub residency_cycles: u64,
    pub transfer_bytes: u64,
}

impl Usage {
    pub const ZERO: Self = Self {
        engine_cycles: 0,
        queue_wait_cycles: 0,
        residency_cycles: 0,
        transfer_bytes: 0,
    };

    pub fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            engine_cycles: self.engine_cycles.checked_add(other.engine_cycles)?,
            queue_wait_cycles: self
                .queue_wait_cycles
                .checked_add(other.queue_wait_cycles)?,
            residency_cycles: self.residency_cycles.checked_add(other.residency_cycles)?,
            transfer_bytes: self.transfer_bytes.checked_add(other.transfer_bytes)?,
        })
    }

    pub fn checked_sub(self, other: Self) -> Option<Self> {
        Some(Self {
            engine_cycles: self.engine_cycles.checked_sub(other.engine_cycles)?,
            queue_wait_cycles: self
                .queue_wait_cycles
                .checked_sub(other.queue_wait_cycles)?,
            residency_cycles: self.residency_cycles.checked_sub(other.residency_cycles)?,
            transfer_bytes: self.transfer_bytes.checked_sub(other.transfer_bytes)?,
        })
    }

    pub fn fits_within(self, limits: BudgetLimits) -> bool {
        self.engine_cycles <= limits.engine_cycles
            && self.queue_wait_cycles <= limits.queue_wait_cycles
            && self.residency_cycles <= limits.residency_cycles
            && self.transfer_bytes <= limits.transfer_bytes
    }

    pub fn is_zero(self) -> bool {
        self == Self::ZERO
    }
}

/// Cumulative per-principal limits for the same counters tracked in [`Usage`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetLimits {
    pub engine_cycles: u64,
    pub queue_wait_cycles: u64,
    pub residency_cycles: u64,
    pub transfer_bytes: u64,
}

impl BudgetLimits {
    pub const ZERO: Self = Self {
        engine_cycles: 0,
        queue_wait_cycles: 0,
        residency_cycles: 0,
        transfer_bytes: 0,
    };

    pub const fn new(
        engine_cycles: u64,
        queue_wait_cycles: u64,
        residency_cycles: u64,
        transfer_bytes: u64,
    ) -> Self {
        Self {
            engine_cycles,
            queue_wait_cycles,
            residency_cycles,
            transfer_bytes,
        }
    }
}

/// Read-only view of one principal's reserved and charged budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountSnapshot {
    pub principal: Identity,
    pub limits: BudgetLimits,
    pub reserved: Usage,
    pub charged: Usage,
}

/// Receipt for one completed simulated device job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobReceipt {
    pub job_id: u64,
    pub principal: Identity,
    pub device_generation: u64,
    pub input_len: usize,
    pub output_len: usize,
    pub rounds: u16,
    pub output_digest: u64,
    pub engine_cycles: u64,
    pub queue_wait_cycles: u64,
    pub residency_cycles: u64,
    pub transfer_bytes_in: u64,
    pub transfer_bytes_out: u64,
    pub memory_cleared_bytes: u64,
    pub counters: CounterSources,
}

/// Compile-time validation of public protocol bounds.
const _: () = {
    assert!(MAX_QUEUE_DEPTH > 0);
    assert!(MAX_JOB_BYTES > 0 && MAX_JOB_BYTES <= crate::DEVICE_MEMORY_BYTES);
    assert!(MAX_JOB_BYTES <= u8::MAX as usize);
    assert!(MAX_ROUNDS > 0 && MAX_ROUNDS <= u8::MAX as u16);
};
