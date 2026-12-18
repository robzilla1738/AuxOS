//! AuxOS power management service (`POWER`, Release 3).
//!
//! Deterministic fixed-capacity model for idle states, battery and thermal telemetry,
//! transactional suspend/wake, lock-on-resume, grant invalidation, and restoration and
//! verification of device mappings, input devices, and storage mounts.
//!
//! Physical suspend-to-RAM/disk, firmware wake routing, EC battery/thermal sensors, IOMMU
//! remapping, and real device power gating are not implemented here; they are blocked on
//! hardware and the `IO` platform. Callers supply a [`PowerPlatform`] implementation that
//! performs the platform-specific quiesce/restore/flush/verify operations.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod error;
mod platform;
mod security;
mod service;
mod telemetry;

pub use error::PowerError;
pub use platform::{
    DeviceClass, DeviceMapping, DeviceSpec, DeviceView, MountCheckpoint, MountView, PlatformError,
    PowerPlatform,
};
pub use security::{
    GrantKind, GrantView, InputProvenance, SessionView, UnlockRequest, WakeRequest, WakeSource,
};
pub use service::{
    MAX_DEVICES, MAX_EDITS, MAX_GRANTS, MAX_MOUNTS, MAX_SESSIONS, PowerService, PowerStats,
    Reconciliation, SuspendReport, WakeReport,
};
pub use telemetry::{
    BatteryTelemetry, IdleState, PowerConfig, PowerMode, PowerState, SuspendReason,
    THERMAL_CRITICAL_C, THERMAL_HOT_C, THERMAL_WARM_C, ThermalLevel, ThermalTelemetry,
};

/// Device identifier. Zero is reserved as invalid.
pub type DeviceId = u16;
/// Mount identifier. Zero is reserved as invalid.
pub type MountId = u16;
/// IOMMU/device mapping domain identifier. Zero is reserved as invalid.
pub type DomainId = u16;
/// Monotonic session identifier.
pub type SessionId = u32;
/// Principal (user) identifier.
pub type PrincipalId = u32;
/// Monotonic grant identifier. Identifiers are never reused.
pub type GrantId = u32;
