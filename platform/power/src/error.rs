use core::fmt;

use crate::platform::PlatformError;
use crate::{DeviceId, MountId};

/// Structured power service failures.
///
/// Failed transitions either leave the previous state intact or enter a documented
/// fail-closed state (all sessions locked, grants revoked, devices suspended).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerError {
    InvalidConfiguration,
    InvalidTelemetry,
    CapacityReached,
    IdentifierExhausted,
    DuplicateDevice,
    UnknownDevice,
    NotInputDevice,
    InputUnavailable,
    DuplicateMount,
    UnknownMount,
    EditCapacityReached,
    UnknownSession,
    UnknownGrant,
    SessionLocked,
    SessionRevoked,
    SessionNotLocked,
    UntrustedInput,
    InvalidCredential,
    GrantRevoked,
    GrantStale,
    MonotonicRegression,
    AlreadySuspended,
    NotSuspended,
    Suspended,
    UntrustedWake,
    MappingMismatch(DeviceId),
    MountCorrupt(MountId),
    GenerationOverflow,
    EpochOverflow,
    SequenceOverflow,
    DeviceStateInconsistent,
    MountStateInconsistent,
    RevivedGrant,
    SessionStateInconsistent,
    Platform(PlatformError),
}

impl fmt::Display for PowerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MappingMismatch(id) => write!(f, "mapping_mismatch({id})"),
            Self::MountCorrupt(id) => write!(f, "mount_corrupt({id})"),
            Self::Platform(error) => write!(f, "platform:{error}"),
            other => f.write_str(match other {
                Self::InvalidConfiguration => "invalid_configuration",
                Self::InvalidTelemetry => "invalid_telemetry",
                Self::CapacityReached => "capacity_reached",
                Self::IdentifierExhausted => "identifier_exhausted",
                Self::DuplicateDevice => "duplicate_device",
                Self::UnknownDevice => "unknown_device",
                Self::NotInputDevice => "not_input_device",
                Self::InputUnavailable => "input_unavailable",
                Self::DuplicateMount => "duplicate_mount",
                Self::UnknownMount => "unknown_mount",
                Self::EditCapacityReached => "edit_capacity_reached",
                Self::UnknownSession => "unknown_session",
                Self::UnknownGrant => "unknown_grant",
                Self::SessionLocked => "session_locked",
                Self::SessionRevoked => "session_revoked",
                Self::SessionNotLocked => "session_not_locked",
                Self::UntrustedInput => "untrusted_input",
                Self::InvalidCredential => "invalid_credential",
                Self::GrantRevoked => "grant_revoked",
                Self::GrantStale => "grant_stale",
                Self::MonotonicRegression => "monotonic_regression",
                Self::AlreadySuspended => "already_suspended",
                Self::NotSuspended => "not_suspended",
                Self::Suspended => "suspended",
                Self::UntrustedWake => "untrusted_wake",
                Self::GenerationOverflow => "generation_overflow",
                Self::EpochOverflow => "epoch_overflow",
                Self::SequenceOverflow => "sequence_overflow",
                Self::DeviceStateInconsistent => "device_state_inconsistent",
                Self::MountStateInconsistent => "mount_state_inconsistent",
                Self::RevivedGrant => "revived_grant",
                Self::SessionStateInconsistent => "session_state_inconsistent",
                Self::MappingMismatch(_) | Self::MountCorrupt(_) | Self::Platform(_) => {
                    "unexpected_error"
                }
            }),
        }
    }
}

impl From<PlatformError> for PowerError {
    fn from(error: PlatformError) -> Self {
        Self::Platform(error)
    }
}
