//! AuxOS compatibility guest runtime (`COMPAT`).
//!
//! Provides deterministic, software-only browser and legacy-tool guest environments separated
//! from host state. Guests reach display, clipboard, storage, device, and network fixtures only
//! through explicit per-resource bridge grants mediated by [`CompatRuntime`]. Every bridge
//! attempt is audited; missing or revoked grants fail closed, and restarting a guest clears
//! guest-local state and grants without touching host-owned native workspaces.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use core::fmt;

mod bridge;
mod runtime;

pub use bridge::{
    AuditDecision, BridgeAuditEvent, BridgeGrant, BridgeOperation, BridgeResource, BridgeState,
    ClipboardGrant, DeviceClass, DeviceEvent, DeviceGrant, DeviceMask, DisplayFrame, DisplayGrant,
    DisplayReceipt, HttpMethod, NetworkGrant, NetworkRequest, NetworkResponse, PresentedFrame,
    StorageGrant,
};
pub use runtime::{
    BrowserOutcome, BrowserRequest, CompatRuntime, GuestInfo, GuestKind, LegacyToolOutcome,
    LegacyToolRequest, NativeFile, NativeWorkspaceSnapshot,
};

/// Maximum guests that can be registered in one runtime.
pub const MAX_GUESTS: usize = 8;
/// Maximum bridge audit records retained by a runtime.
pub const MAX_AUDIT_EVENTS: usize = 512;
/// Maximum display frame columns accepted by a display grant.
pub const MAX_DISPLAY_COLUMNS: usize = 80;
/// Maximum display frame rows accepted by a display grant.
pub const MAX_DISPLAY_ROWS: usize = 16;
/// Maximum clipboard bytes accepted by a clipboard grant.
pub const MAX_CLIPBOARD_BYTES: usize = 1024;
/// Maximum guest storage entries accepted by a storage grant.
pub const MAX_STORAGE_ENTRIES: usize = 32;
/// Maximum guest storage key length in bytes.
pub const MAX_STORAGE_KEY_BYTES: usize = 48;
/// Maximum value length in bytes accepted by a storage grant.
pub const MAX_STORAGE_VALUE_BYTES: usize = 1024;
/// Maximum queued device events per guest.
pub const MAX_DEVICE_EVENTS: usize = 32;
/// Maximum allowlisted hosts in a network grant.
pub const MAX_NETWORK_HOSTS: usize = 8;
/// Maximum network host length in bytes.
pub const MAX_NETWORK_HOST_BYTES: usize = 64;
/// Maximum network request path length in bytes.
pub const MAX_NETWORK_PATH_BYTES: usize = 96;
/// Maximum network request body length in bytes.
pub const MAX_NETWORK_REQUEST_BYTES: usize = 512;
/// Maximum network response body accepted by a network grant.
pub const MAX_NETWORK_RESPONSE_BYTES: usize = 2048;
/// Maximum text size accepted by the legacy-tool workflow input.
pub const MAX_WORKFLOW_TEXT_BYTES: usize = 512;
/// Maximum native workspaces owned by the host.
pub const MAX_NATIVE_WORKSPACES: usize = 8;
/// Maximum files in one native workspace.
pub const MAX_NATIVE_FILES: usize = 32;
/// Maximum native workspace file path length in bytes.
pub const MAX_NATIVE_PATH_BYTES: usize = 96;
/// Maximum native workspace file size in bytes.
pub const MAX_NATIVE_FILE_BYTES: usize = 4096;
/// Maximum native workspace name length in bytes.
pub const MAX_WORKSPACE_NAME_BYTES: usize = 64;
/// Deterministic fixture network host served by the network bridge.
pub const FIXTURE_NETWORK_HOST: &str = "docs.auxos.test";
/// Deterministic fixture page requested by the browser workflow.
pub const FIXTURE_NETWORK_PAGE_PATH: &str = "/index.html";

/// Stable identifier for a guest instance registered with [`CompatRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GuestId(u32);

impl GuestId {
    /// Creates a guest identifier from its raw numeric value.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw numeric identifier.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Stable identifier for a host-owned native workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WorkspaceId(u32);

impl WorkspaceId {
    /// Creates a workspace identifier from its raw numeric value.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw numeric identifier.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Fail-closed compatibility runtime error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompatError {
    /// The guest identifier is not registered.
    UnknownGuest,
    /// The runtime already has [`MAX_GUESTS`] registered guests.
    GuestCapacityReached,
    /// The guest already has an active grant for this bridge resource.
    BridgeAlreadyGranted,
    /// A bridge grant contains zero, oversized, or malformed policy fields.
    InvalidGrant,
    /// A frame, key, path, document, or request failed bounded validation.
    InvalidRequest,
    /// No grant exists for the requested bridge resource.
    BridgeNotGranted,
    /// The requested bridge resource was explicitly revoked.
    BridgeRevoked,
    /// The grant does not permit the requested action, device, or host.
    PermissionDenied,
    /// A metered use, byte bound, or entry bound was exhausted.
    QuotaExceeded,
    /// A storage key, fixture route, or native file does not exist.
    NotFound,
    /// The bounded audit log is full; bridge access is denied until it is drained.
    AuditFull,
    /// A monotonic identifier or generation counter cannot advance.
    CapacityExhausted,
    /// The runtime already has [`MAX_NATIVE_WORKSPACES`] native workspaces.
    WorkspaceCapacityReached,
    /// The workspace identifier does not name a host-owned native workspace.
    UnknownWorkspace,
}

impl CompatError {
    /// Returns the stable diagnostic name for this error.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownGuest => "unknown_guest",
            Self::GuestCapacityReached => "guest_capacity_reached",
            Self::BridgeAlreadyGranted => "bridge_already_granted",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidRequest => "invalid_request",
            Self::BridgeNotGranted => "bridge_not_granted",
            Self::BridgeRevoked => "bridge_revoked",
            Self::PermissionDenied => "permission_denied",
            Self::QuotaExceeded => "quota_exceeded",
            Self::NotFound => "not_found",
            Self::AuditFull => "audit_full",
            Self::CapacityExhausted => "capacity_exhausted",
            Self::WorkspaceCapacityReached => "workspace_capacity_reached",
            Self::UnknownWorkspace => "unknown_workspace",
        }
    }
}

impl fmt::Display for CompatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::error::Error for CompatError {}
