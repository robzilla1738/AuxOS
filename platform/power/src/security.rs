use crate::platform::DeviceClass;
use crate::{GrantId, PrincipalId, SessionId};

/// Provenance of input or wake events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputProvenance {
    HardwareTrusted,
    SyntheticScripted,
}

/// Valid wake sources for a suspended machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeSource {
    PowerButton,
    Keyboard,
    Pointer,
    LidOpen,
    RtcAlarm,
}

/// Wake request with explicit provenance; synthetic wake is always rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeRequest {
    pub source: WakeSource,
    pub provenance: InputProvenance,
}

impl WakeRequest {
    /// Hardware/firmware-originated wake request.
    pub const fn trusted(source: WakeSource) -> Self {
        Self {
            source,
            provenance: InputProvenance::HardwareTrusted,
        }
    }

    /// Scripted/synthetic wake request (used only for negative tests).
    pub const fn synthetic(source: WakeSource) -> Self {
        Self {
            source,
            provenance: InputProvenance::SyntheticScripted,
        }
    }
}

/// Observable session lock/revocation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionView {
    pub id: SessionId,
    pub principal: PrincipalId,
    pub credential_generation: u32,
    pub locked: bool,
    pub revoked: bool,
}

/// Credential proof and hardware-trusted input required to unlock a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockRequest {
    pub session: SessionId,
    pub principal: PrincipalId,
    pub credential_generation: u32,
    pub provenance: InputProvenance,
}

/// Scoped authority classes issued to an unlocked session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    Device(DeviceClass),
    DataRelease,
}

/// Observable grant state. Grants are bound to the power epoch that issued them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantView {
    pub id: GrantId,
    pub session: SessionId,
    pub kind: GrantKind,
    pub epoch: u64,
    pub revoked: bool,
    pub active: bool,
}
