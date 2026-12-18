//! Explicit bridge resources, grants, audit records, and deterministic fixture payloads.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{
    CompatError, GuestId, MAX_CLIPBOARD_BYTES, MAX_DISPLAY_COLUMNS, MAX_DISPLAY_ROWS,
    MAX_NETWORK_HOST_BYTES, MAX_NETWORK_HOSTS, MAX_NETWORK_PATH_BYTES, MAX_NETWORK_RESPONSE_BYTES,
    MAX_STORAGE_ENTRIES, MAX_STORAGE_VALUE_BYTES,
};

/// Host resources that guests may reach only through explicit bridge grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BridgeResource {
    /// Guest-rendered frames presented to the host display fixture.
    Display,
    /// Host clipboard read/write fixture.
    Clipboard,
    /// Isolated guest-local storage volume.
    Storage,
    /// Host-injected virtual keyboard and pointer devices.
    Device,
    /// Allowlisted fixture network endpoints.
    Network,
}

impl BridgeResource {
    /// Every bridge resource in deterministic order.
    pub const ALL: [Self; 5] = [
        Self::Display,
        Self::Clipboard,
        Self::Storage,
        Self::Device,
        Self::Network,
    ];

    /// Returns the stable diagnostic name for this resource.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Display => "display",
            Self::Clipboard => "clipboard",
            Self::Storage => "storage",
            Self::Device => "device",
            Self::Network => "network",
        }
    }
}

/// Display bridge grant constraining frame geometry and total presented frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayGrant {
    /// Maximum columns a presented frame may use.
    pub max_columns: usize,
    /// Maximum rows a presented frame may use.
    pub max_rows: usize,
    /// Maximum frames that may be presented under this grant.
    pub max_frames: u32,
}

impl DisplayGrant {
    /// Creates a validated display grant.
    pub fn new(max_columns: usize, max_rows: usize, max_frames: u32) -> Result<Self, CompatError> {
        let grant = Self {
            max_columns,
            max_rows,
            max_frames,
        };
        grant.validate()?;
        Ok(grant)
    }

    fn validate(&self) -> Result<(), CompatError> {
        if self.max_columns == 0
            || self.max_columns > MAX_DISPLAY_COLUMNS
            || self.max_rows == 0
            || self.max_rows > MAX_DISPLAY_ROWS
            || self.max_frames == 0
        {
            return Err(CompatError::InvalidGrant);
        }
        Ok(())
    }
}

/// Clipboard bridge grant constraining direction and text byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardGrant {
    /// Whether the guest may read the host clipboard.
    pub allow_read: bool,
    /// Whether the guest may replace the host clipboard.
    pub allow_write: bool,
    /// Maximum text bytes per clipboard operation.
    pub max_bytes: usize,
}

impl ClipboardGrant {
    /// Creates a validated clipboard grant.
    pub fn new(allow_read: bool, allow_write: bool, max_bytes: usize) -> Result<Self, CompatError> {
        let grant = Self {
            allow_read,
            allow_write,
            max_bytes,
        };
        grant.validate()?;
        Ok(grant)
    }

    fn validate(&self) -> Result<(), CompatError> {
        if (!self.allow_read && !self.allow_write)
            || self.max_bytes == 0
            || self.max_bytes > MAX_CLIPBOARD_BYTES
        {
            return Err(CompatError::InvalidGrant);
        }
        Ok(())
    }
}

/// Storage bridge grant for the guest-scoped storage volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageGrant {
    /// Whether the guest may write entries; reads are always allowed.
    pub allow_write: bool,
    /// Maximum number of entries in the guest volume.
    pub max_entries: usize,
    /// Maximum value bytes per entry.
    pub max_value_bytes: usize,
}

impl StorageGrant {
    /// Creates a validated storage grant.
    pub fn new(
        allow_write: bool,
        max_entries: usize,
        max_value_bytes: usize,
    ) -> Result<Self, CompatError> {
        let grant = Self {
            allow_write,
            max_entries,
            max_value_bytes,
        };
        grant.validate()?;
        Ok(grant)
    }

    fn validate(&self) -> Result<(), CompatError> {
        if self.max_entries == 0
            || self.max_entries > MAX_STORAGE_ENTRIES
            || self.max_value_bytes == 0
            || self.max_value_bytes > MAX_STORAGE_VALUE_BYTES
        {
            return Err(CompatError::InvalidGrant);
        }
        Ok(())
    }
}

/// Device class exposed by the virtual device fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceClass {
    /// Keyboard key events.
    Keyboard,
    /// Pointer button events.
    Pointer,
}

impl DeviceClass {
    /// Returns the stable diagnostic name for this device class.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keyboard => "keyboard",
            Self::Pointer => "pointer",
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Keyboard => 0b01,
            Self::Pointer => 0b10,
        }
    }
}

/// Set of device classes allowed by a device bridge grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceMask(u8);

impl DeviceMask {
    /// Empty mask; rejected by [`DeviceGrant::new`].
    pub const EMPTY: Self = Self(0);
    /// Keyboard device class.
    pub const KEYBOARD: Self = Self(0b01);
    /// Pointer device class.
    pub const POINTER: Self = Self(0b10);

    /// Returns the union of two device masks.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns whether `class` is present in this mask.
    pub const fn contains(self, class: DeviceClass) -> bool {
        (self.0 & class.bit()) != 0
    }

    /// Returns whether no device class is present.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl core::ops::BitOr for DeviceMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

/// Device bridge grant enumerating allowed virtual device classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceGrant {
    /// Virtual device classes the guest may poll.
    pub allowed: DeviceMask,
}

impl DeviceGrant {
    /// Creates a validated device grant.
    pub fn new(allowed: DeviceMask) -> Result<Self, CompatError> {
        let grant = Self { allowed };
        grant.validate()?;
        Ok(grant)
    }

    fn validate(&self) -> Result<(), CompatError> {
        if self.allowed.is_empty() {
            return Err(CompatError::InvalidGrant);
        }
        Ok(())
    }
}

/// Host-injected deterministic device event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceEvent {
    /// Keyboard event; `code` is the ASCII code for printable keys.
    Key {
        /// Key code.
        code: u16,
        /// Whether the key transition is a press.
        pressed: bool,
    },
    /// Pointer event at bounded fixture coordinates.
    Pointer {
        /// Horizontal fixture coordinate.
        x: u16,
        /// Vertical fixture coordinate.
        y: u16,
        /// Whether the pointer button is pressed.
        pressed: bool,
    },
}

impl DeviceEvent {
    /// Returns the virtual device class that delivers this event.
    pub const fn class(self) -> DeviceClass {
        match self {
            Self::Key { .. } => DeviceClass::Keyboard,
            Self::Pointer { .. } => DeviceClass::Pointer,
        }
    }
}

/// Network bridge grant with an explicit host allowlist and request/response bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkGrant {
    /// Hosts the guest may address.
    pub allowed_hosts: Vec<String>,
    /// Maximum number of requests issued under this grant.
    pub max_requests: u32,
    /// Maximum response body bytes accepted per request.
    pub max_response_bytes: usize,
}

impl NetworkGrant {
    /// Creates a validated network grant.
    pub fn new(
        allowed_hosts: &[&str],
        max_requests: u32,
        max_response_bytes: usize,
    ) -> Result<Self, CompatError> {
        let grant = Self {
            allowed_hosts: allowed_hosts
                .iter()
                .map(|host| String::from(*host))
                .collect(),
            max_requests,
            max_response_bytes,
        };
        grant.validate()?;
        Ok(grant)
    }

    fn validate(&self) -> Result<(), CompatError> {
        if self.allowed_hosts.is_empty()
            || self.allowed_hosts.len() > MAX_NETWORK_HOSTS
            || self.max_requests == 0
            || self.max_response_bytes == 0
            || self.max_response_bytes > MAX_NETWORK_RESPONSE_BYTES
            || self.allowed_hosts.iter().any(|host| !valid_host(host))
        {
            return Err(CompatError::InvalidGrant);
        }
        Ok(())
    }
}

/// Typed bridge grant. A guest may hold at most one active grant per resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeGrant {
    /// Display bridge grant.
    Display(DisplayGrant),
    /// Clipboard bridge grant.
    Clipboard(ClipboardGrant),
    /// Storage bridge grant.
    Storage(StorageGrant),
    /// Device bridge grant.
    Device(DeviceGrant),
    /// Network bridge grant.
    Network(NetworkGrant),
}

impl BridgeGrant {
    /// Returns the resource mediated by this grant.
    pub const fn resource(&self) -> BridgeResource {
        match self {
            Self::Display(_) => BridgeResource::Display,
            Self::Clipboard(_) => BridgeResource::Clipboard,
            Self::Storage(_) => BridgeResource::Storage,
            Self::Device(_) => BridgeResource::Device,
            Self::Network(_) => BridgeResource::Network,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), CompatError> {
        match self {
            Self::Display(grant) => grant.validate(),
            Self::Clipboard(grant) => grant.validate(),
            Self::Storage(grant) => grant.validate(),
            Self::Device(grant) => grant.validate(),
            Self::Network(grant) => grant.validate(),
        }
    }
}

/// Current bridge authorization state for a guest resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeState {
    /// No grant and no revocation tombstone exist.
    NotGranted,
    /// An active explicit grant exists.
    Granted,
    /// The bridge was revoked and has not been explicitly regranted.
    Revoked,
}

/// Guest bridge operation recorded in the audit trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeOperation {
    /// Present a display frame.
    DisplayPresent,
    /// Read host clipboard text.
    ClipboardRead,
    /// Write host clipboard text.
    ClipboardWrite,
    /// Read a guest storage entry.
    StorageRead,
    /// Write a guest storage entry.
    StorageWrite,
    /// List guest storage keys.
    StorageList,
    /// Poll a virtual device class.
    DevicePoll,
    /// Issue a fixture network request.
    NetworkRequest,
}

impl BridgeOperation {
    /// Returns the bridge resource that mediates this operation.
    pub const fn resource(self) -> BridgeResource {
        match self {
            Self::DisplayPresent => BridgeResource::Display,
            Self::ClipboardRead | Self::ClipboardWrite => BridgeResource::Clipboard,
            Self::StorageRead | Self::StorageWrite | Self::StorageList => BridgeResource::Storage,
            Self::DevicePoll => BridgeResource::Device,
            Self::NetworkRequest => BridgeResource::Network,
        }
    }

    /// Returns the stable diagnostic name for this operation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisplayPresent => "display_present",
            Self::ClipboardRead => "clipboard_read",
            Self::ClipboardWrite => "clipboard_write",
            Self::StorageRead => "storage_read",
            Self::StorageWrite => "storage_write",
            Self::StorageList => "storage_list",
            Self::DevicePoll => "device_poll",
            Self::NetworkRequest => "network_request",
        }
    }
}

/// Outcome recorded for a bridge attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditDecision {
    /// The operation completed and any host-visible effect occurred.
    Allowed,
    /// The guest held no grant for the resource.
    DeniedNotGranted,
    /// The resource was revoked and failed closed.
    DeniedRevoked,
    /// The grant did not allow the action, frame geometry, device, or host.
    DeniedPermission,
    /// A frame/request quota, byte bound, or entry bound was exhausted.
    DeniedQuota,
    /// The referenced key or fixture route does not exist.
    DeniedNotFound,
    /// The request payload failed bounded validation.
    DeniedInvalidRequest,
}

impl AuditDecision {
    /// Returns the stable diagnostic name for this decision.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::DeniedNotGranted => "denied_not_granted",
            Self::DeniedRevoked => "denied_revoked",
            Self::DeniedPermission => "denied_permission",
            Self::DeniedQuota => "denied_quota",
            Self::DeniedNotFound => "denied_not_found",
            Self::DeniedInvalidRequest => "denied_invalid_request",
        }
    }

    /// Returns whether the attempt was allowed.
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// One immutable audit record for a guest bridge attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeAuditEvent {
    /// Monotonic one-based sequence number.
    pub sequence: u64,
    /// Guest that attempted the operation.
    pub guest: GuestId,
    /// Guest generation at the time of the attempt.
    pub generation: u32,
    /// Resource that mediated the operation.
    pub resource: BridgeResource,
    /// Operation that was attempted.
    pub operation: BridgeOperation,
    /// Allow/deny outcome.
    pub decision: AuditDecision,
    /// Allowed-operation payload units: payload bytes for display/clipboard/storage/network
    /// (sum of key bytes for storage list), `1` when a device poll delivers an event and
    /// `0` when the queue is empty; always `0` for denials.
    pub bytes: usize,
}

/// Bounded printable-ASCII display frame rendered by a guest through the display bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayFrame {
    lines: Vec<String>,
}

impl DisplayFrame {
    /// Validates and copies frame lines.
    pub fn new(lines: &[&str]) -> Result<Self, CompatError> {
        if lines.is_empty() || lines.len() > MAX_DISPLAY_ROWS {
            return Err(CompatError::InvalidRequest);
        }
        let mut owned = Vec::with_capacity(lines.len());
        for line in lines {
            if line.len() > MAX_DISPLAY_COLUMNS
                || !line.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            {
                return Err(CompatError::InvalidRequest);
            }
            owned.push(String::from(*line));
        }
        Ok(Self { lines: owned })
    }

    /// Returns the frame lines in display order.
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Returns the number of rows in the frame.
    pub fn rows(&self) -> usize {
        self.lines.len()
    }

    /// Returns the widest row length in bytes (columns for printable ASCII).
    pub fn columns(&self) -> usize {
        let mut columns = 0usize;
        for line in &self.lines {
            columns = columns.max(line.len());
        }
        columns
    }

    /// Returns the total line payload length in bytes.
    pub fn byte_len(&self) -> usize {
        let mut total = 0usize;
        for line in &self.lines {
            total += line.len();
        }
        total
    }
}

/// Host display snapshot of the most recently presented guest frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedFrame {
    /// Guest that presented the frame.
    pub guest: GuestId,
    /// Guest generation that presented the frame.
    pub generation: u32,
    /// Monotonic host display revision assigned to the frame.
    pub revision: u64,
    /// Presented frame contents.
    pub frame: DisplayFrame,
}

/// Receipt returned to a guest after the display bridge accepts a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayReceipt {
    /// Monotonic host display revision assigned to the frame.
    pub revision: u64,
    /// Number of frame rows.
    pub rows: usize,
    /// Widest frame row length.
    pub columns: usize,
}

/// HTTP method understood by the deterministic network fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HttpMethod {
    /// Fixture GET request.
    Get,
    /// Fixture POST request.
    Post,
}

impl HttpMethod {
    /// Returns the stable diagnostic name for this method.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Bounded request sent through the network bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRequest {
    /// Request method.
    pub method: HttpMethod,
    /// Allowlisted fixture host.
    pub host: String,
    /// Absolute fixture path beginning with `/`.
    pub path: String,
    /// Request body bytes as UTF-8 text.
    pub body: String,
}

impl NetworkRequest {
    /// Builds a GET request value; validation occurs when the bridge is invoked.
    pub fn get(host: &str, path: &str) -> Self {
        Self {
            method: HttpMethod::Get,
            host: String::from(host),
            path: String::from(path),
            body: String::new(),
        }
    }

    /// Builds a POST request value; validation occurs when the bridge is invoked.
    pub fn post(host: &str, path: &str, body: &str) -> Self {
        Self {
            method: HttpMethod::Post,
            host: String::from(host),
            path: String::from(path),
            body: String::from(body),
        }
    }
}

/// Deterministic response returned by the network fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkResponse {
    /// Fixture HTTP status code.
    pub status: u16,
    /// Response body text.
    pub body: String,
}

pub(crate) fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_NETWORK_HOST_BYTES {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        let Some(first) = bytes.first() else {
            return false;
        };
        let Some(last) = bytes.last() else {
            return false;
        };
        *first != b'-'
            && *last != b'-'
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
    })
}

pub(crate) fn valid_network_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_NETWORK_PATH_BYTES
        && path.starts_with('/')
        && path.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

pub(crate) fn valid_path(value: &str, max_len: usize) -> bool {
    if value.is_empty() || value.len() > max_len {
        return false;
    }
    value.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'\\')
    })
}
