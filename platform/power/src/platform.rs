use core::fmt;

use crate::error::PowerError;
use crate::{DeviceId, DomainId, MountId};

/// Device classes relevant to suspend/wake and input liveness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    Input,
    Storage,
    Display,
    Network,
}

/// Stable device identity and expected mapping placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceSpec {
    pub id: DeviceId,
    pub class: DeviceClass,
    pub domain: DomainId,
    pub bus_address: u16,
}

impl DeviceSpec {
    /// Construct a device spec, rejecting reserved zero IDs and domains.
    pub fn new(
        id: DeviceId,
        class: DeviceClass,
        domain: DomainId,
        bus_address: u16,
    ) -> Result<Self, PowerError> {
        let spec = Self {
            id,
            class,
            domain,
            bus_address,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Validate the device identity and domain.
    pub fn validate(&self) -> Result<(), PowerError> {
        if self.id == 0 || self.domain == 0 {
            Err(PowerError::InvalidConfiguration)
        } else {
            Ok(())
        }
    }

    /// True for input devices that must remain reachable after wake.
    pub const fn is_input(&self) -> bool {
        matches!(self.class, DeviceClass::Input)
    }
}

/// Active device mapping granted by the platform on registration or resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceMapping {
    pub domain: DomainId,
    pub bus_address: u16,
    pub generation: u32,
}

/// Observable device state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceView {
    pub spec: DeviceSpec,
    pub mapped: bool,
    pub suspended: bool,
    pub generation: u32,
}

/// Durable mount checkpoint (latest acknowledged edit sequence and content digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountCheckpoint {
    pub seq: u64,
    pub digest: u64,
}

/// Observable mount state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountView {
    pub id: MountId,
    pub suspended: bool,
    pub generation: u64,
    pub current: MountCheckpoint,
    pub checkpoint: MountCheckpoint,
    pub durable: bool,
}

/// Platform operation failure classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformError {
    Unavailable,
    Busy,
    Timeout,
    Corrupt,
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "unavailable",
            Self::Busy => "busy",
            Self::Timeout => "timeout",
            Self::Corrupt => "corrupt",
        })
    }
}

/// Hardware/kernel boundary implemented by the native IO, mount, and IOMMU layers.
///
/// The power service commits no device or mount state until every call succeeds, so an
/// implementation must make `quiesce_device`, `restore_device`, `flush_mount`, and
/// `verify_mount` safe to retry after a reported failure.
pub trait PowerPlatform {
    /// Tear down DMA mappings and stop the device before suspend.
    fn quiesce_device(&mut self, spec: &DeviceSpec) -> Result<(), PlatformError>;

    /// Restore a device mapping with the requested fresh generation.
    fn restore_device(
        &mut self,
        spec: &DeviceSpec,
        generation: u32,
    ) -> Result<DeviceMapping, PlatformError>;

    /// Persist all acknowledged edits up to `checkpoint`.
    fn flush_mount(
        &mut self,
        mount: MountId,
        checkpoint: MountCheckpoint,
    ) -> Result<(), PlatformError>;

    /// Verify that a mount's durable contents match `checkpoint`.
    fn verify_mount(
        &mut self,
        mount: MountId,
        checkpoint: MountCheckpoint,
    ) -> Result<(), PlatformError>;
}
