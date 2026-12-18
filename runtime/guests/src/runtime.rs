//! Compatibility runtime state machine, bridge mediation, workflows, and native workspaces.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::bridge::{
    AuditDecision, BridgeAuditEvent, BridgeGrant, BridgeOperation, BridgeResource, BridgeState,
    DeviceClass, DeviceEvent, DisplayFrame, DisplayReceipt, HttpMethod, NetworkRequest,
    NetworkResponse, PresentedFrame, valid_host, valid_network_path, valid_path,
};
use crate::{
    CompatError, FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH, GuestId, MAX_AUDIT_EVENTS,
    MAX_DEVICE_EVENTS, MAX_DISPLAY_COLUMNS, MAX_GUESTS, MAX_NATIVE_FILE_BYTES, MAX_NATIVE_FILES,
    MAX_NATIVE_PATH_BYTES, MAX_NATIVE_WORKSPACES, MAX_NETWORK_REQUEST_BYTES, MAX_STORAGE_KEY_BYTES,
    MAX_WORKFLOW_TEXT_BYTES, MAX_WORKSPACE_NAME_BYTES, WorkspaceId,
};

const BROWSER_STORAGE_KEY: &str = "cache/last_page";
const LEGACY_STORAGE_KEY: &str = "draft.txt";

/// Guest environment image kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestKind {
    /// Isolated browser-like guest using all five bridge fixtures.
    Browser,
    /// Isolated legacy text-tool guest using display, clipboard, storage, and keyboard bridges.
    LegacyTool,
}

impl GuestKind {
    /// Returns the stable diagnostic name for this guest kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::LegacyTool => "legacy_tool",
        }
    }
}

/// Public view of a registered guest instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestInfo {
    /// Guest identifier.
    pub id: GuestId,
    /// Guest image kind.
    pub kind: GuestKind,
    /// Generation incremented by every guest restart.
    pub generation: u32,
    /// Number of entries in the guest's isolated storage volume.
    pub storage_entries: usize,
    /// Number of events queued in the guest's isolated virtual devices.
    pub device_events: usize,
}

/// Browser workflow request targeting a deterministic fixture route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserRequest {
    /// Fixture host to request.
    pub host: String,
    /// Fixture path to request.
    pub path: String,
}

impl BrowserRequest {
    /// Builds a browser request; the network bridge validates host and path bounds.
    pub fn new(host: &str, path: &str) -> Self {
        Self {
            host: String::from(host),
            path: String::from(path),
        }
    }
}

/// Result of a completed browser workload across all five bridge fixtures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserOutcome {
    /// Guest that ran the workflow.
    pub guest: GuestId,
    /// Guest generation that ran the workflow.
    pub generation: u32,
    /// Fixture HTTP status code.
    pub status: u16,
    /// Canonical URL rendered by the guest.
    pub url: String,
    /// Response body cached through the storage bridge.
    pub page_body: String,
    /// Guest storage key holding the cached page.
    pub storage_key: String,
    /// Page text copied through the clipboard bridge.
    pub clipboard_text: String,
    /// Optional pointer event consumed through the device bridge.
    pub pointer_event: Option<DeviceEvent>,
    /// Display revision assigned by the display bridge.
    pub display_revision: u64,
}

/// Legacy-tool workflow request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyToolRequest {
    /// Initial printable-ASCII document text.
    pub document: String,
}

impl LegacyToolRequest {
    /// Builds a legacy-tool request; the workflow validates document bounds.
    pub fn new(document: &str) -> Self {
        Self {
            document: String::from(document),
        }
    }
}

/// Result of a completed legacy-tool workload across its granted bridge fixtures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyToolOutcome {
    /// Guest that ran the workflow.
    pub guest: GuestId,
    /// Guest generation that ran the workflow.
    pub generation: u32,
    /// Final document written to guest storage (including an optional typed key).
    pub document: String,
    /// Clipboard text read through the clipboard bridge.
    pub clipboard: String,
    /// Optional keyboard event consumed through the device bridge.
    pub key_event: Option<DeviceEvent>,
    /// Guest storage key holding the draft.
    pub storage_key: String,
    /// Display revision assigned by the display bridge.
    pub display_revision: u64,
}

/// One host-owned native workspace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeFile {
    /// Relative file path.
    pub path: String,
    /// File bytes.
    pub bytes: Vec<u8>,
}

/// Immutable snapshot of a host-owned native workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeWorkspaceSnapshot {
    /// Workspace identifier.
    pub id: WorkspaceId,
    /// Workspace display name.
    pub name: String,
    /// Files sorted by path.
    pub files: Vec<NativeFile>,
}

#[derive(Debug)]
struct BridgeLease {
    grant: BridgeGrant,
    consumed: u32,
}

#[derive(Debug)]
struct GuestRecord {
    kind: GuestKind,
    generation: u32,
    grants: BTreeMap<BridgeResource, BridgeLease>,
    revoked: BTreeSet<BridgeResource>,
    storage: BTreeMap<String, Vec<u8>>,
    device_queues: BTreeMap<DeviceClass, VecDeque<DeviceEvent>>,
}

impl GuestRecord {
    fn new(kind: GuestKind, generation: u32) -> Self {
        Self {
            kind,
            generation,
            grants: BTreeMap::new(),
            revoked: BTreeSet::new(),
            storage: BTreeMap::new(),
            device_queues: BTreeMap::new(),
        }
    }

    fn device_event_count(&self) -> usize {
        let mut count = 0usize;
        for queue in self.device_queues.values() {
            count += queue.len();
        }
        count
    }
}

#[derive(Debug)]
enum GrantLookup {
    Granted(BridgeGrant),
    NotGranted,
    Revoked,
}

#[derive(Debug)]
struct NativeWorkspaceRecord {
    name: String,
    files: BTreeMap<String, Vec<u8>>,
}

/// Deterministic compatibility runtime with isolated guests and explicit bridge mediation.
#[derive(Debug)]
pub struct CompatRuntime {
    guests: BTreeMap<GuestId, GuestRecord>,
    next_guest_id: u32,
    clipboard: String,
    display_revision: u64,
    last_frame: Option<PresentedFrame>,
    audit: Vec<BridgeAuditEvent>,
    next_audit_sequence: u64,
    network_routes: BTreeMap<(String, String, HttpMethod), NetworkResponse>,
    native_workspaces: BTreeMap<WorkspaceId, NativeWorkspaceRecord>,
    next_workspace_id: u32,
}

impl Default for CompatRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl CompatRuntime {
    /// Creates a runtime with empty host fixtures and deterministic seeded network routes.
    pub fn new() -> Self {
        let mut network_routes = BTreeMap::new();
        let _ = network_routes.insert(
            (
                String::from(FIXTURE_NETWORK_HOST),
                String::from(FIXTURE_NETWORK_PAGE_PATH),
                HttpMethod::Get,
            ),
            NetworkResponse {
                status: 200,
                body: String::from("AuxOS guest network fixture: isolated bridge page."),
            },
        );
        let _ = network_routes.insert(
            (
                String::from(FIXTURE_NETWORK_HOST),
                String::from("/release"),
                HttpMethod::Get,
            ),
            NetworkResponse {
                status: 200,
                body: String::from("AuxOS Release 3 compatibility uses explicit resource bridges."),
            },
        );
        let _ = network_routes.insert(
            (
                String::from("api.auxos.test"),
                String::from("/notes"),
                HttpMethod::Post,
            ),
            NetworkResponse {
                status: 201,
                body: String::from("note accepted"),
            },
        );
        Self {
            guests: BTreeMap::new(),
            next_guest_id: 1,
            clipboard: String::new(),
            display_revision: 0,
            last_frame: None,
            audit: Vec::new(),
            next_audit_sequence: 1,
            network_routes,
            native_workspaces: BTreeMap::new(),
            next_workspace_id: 1,
        }
    }

    /// Spawns a fresh guest with generation 1 and no bridge grants.
    pub fn spawn_guest(&mut self, kind: GuestKind) -> Result<GuestId, CompatError> {
        if self.guests.len() >= MAX_GUESTS {
            return Err(CompatError::GuestCapacityReached);
        }
        let id = GuestId::new(self.next_guest_id);
        self.next_guest_id = self
            .next_guest_id
            .checked_add(1)
            .ok_or(CompatError::CapacityExhausted)?;
        let _ = self.guests.insert(id, GuestRecord::new(kind, 1));
        Ok(id)
    }

    /// Returns the current public view of a guest.
    pub fn guest_info(&self, guest: GuestId) -> Result<GuestInfo, CompatError> {
        let record = self.guests.get(&guest).ok_or(CompatError::UnknownGuest)?;
        Ok(GuestInfo {
            id: guest,
            kind: record.kind,
            generation: record.generation,
            storage_entries: record.storage.len(),
            device_events: record.device_event_count(),
        })
    }

    /// Returns whether a guest bridge resource is missing, granted, or revoked.
    pub fn bridge_state(
        &self,
        guest: GuestId,
        resource: BridgeResource,
    ) -> Result<BridgeState, CompatError> {
        let record = self.guests.get(&guest).ok_or(CompatError::UnknownGuest)?;
        if record.grants.contains_key(&resource) {
            Ok(BridgeState::Granted)
        } else if record.revoked.contains(&resource) {
            Ok(BridgeState::Revoked)
        } else {
            Ok(BridgeState::NotGranted)
        }
    }

    /// Installs one explicit bridge grant on a guest.
    ///
    /// A resource may have only one active grant. Regranting is permitted only after
    /// [`Self::revoke_bridge`] or a guest restart.
    pub fn grant_bridge(&mut self, guest: GuestId, grant: BridgeGrant) -> Result<(), CompatError> {
        grant.validate()?;
        let resource = grant.resource();
        let record = self
            .guests
            .get_mut(&guest)
            .ok_or(CompatError::UnknownGuest)?;
        if record.grants.contains_key(&resource) {
            return Err(CompatError::BridgeAlreadyGranted);
        }
        let _ = record
            .grants
            .insert(resource, BridgeLease { grant, consumed: 0 });
        let _ = record.revoked.remove(&resource);
        Ok(())
    }

    /// Revokes a bridge resource and removes any active lease immediately.
    ///
    /// Revocation is idempotent. A later regrant is the only way to restore access.
    pub fn revoke_bridge(
        &mut self,
        guest: GuestId,
        resource: BridgeResource,
    ) -> Result<(), CompatError> {
        let record = self
            .guests
            .get_mut(&guest)
            .ok_or(CompatError::UnknownGuest)?;
        let _ = record.grants.remove(&resource);
        let _ = record.revoked.insert(resource);
        Ok(())
    }

    /// Restarts a guest from its original image with a new generation.
    ///
    /// Guest storage, device queues, grants, and revocation tombstones are cleared. Native
    /// workspaces, clipboard contents, display state, seeded network routes, and the audit log
    /// are host-owned and remain untouched. Returns the new guest generation.
    pub fn restart_guest(&mut self, guest: GuestId) -> Result<u32, CompatError> {
        let record = self.guests.get(&guest).ok_or(CompatError::UnknownGuest)?;
        let kind = record.kind;
        let generation = record
            .generation
            .checked_add(1)
            .ok_or(CompatError::CapacityExhausted)?;
        let _ = self
            .guests
            .insert(guest, GuestRecord::new(kind, generation));
        Ok(generation)
    }

    /// Queues a host-injected device event for one guest's isolated virtual device fixture.
    pub fn queue_device_event(
        &mut self,
        guest: GuestId,
        event: DeviceEvent,
    ) -> Result<(), CompatError> {
        let class = event.class();
        let record = self
            .guests
            .get_mut(&guest)
            .ok_or(CompatError::UnknownGuest)?;
        if record.device_event_count() >= MAX_DEVICE_EVENTS {
            return Err(CompatError::QuotaExceeded);
        }
        record
            .device_queues
            .entry(class)
            .or_default()
            .push_back(event);
        Ok(())
    }

    /// Creates an empty host-owned native workspace.
    pub fn create_native_workspace(&mut self, name: &str) -> Result<WorkspaceId, CompatError> {
        if !valid_workspace_name(name) {
            return Err(CompatError::InvalidRequest);
        }
        if self.native_workspaces.len() >= MAX_NATIVE_WORKSPACES {
            return Err(CompatError::WorkspaceCapacityReached);
        }
        let id = WorkspaceId::new(self.next_workspace_id);
        self.next_workspace_id = self
            .next_workspace_id
            .checked_add(1)
            .ok_or(CompatError::CapacityExhausted)?;
        let _ = self.native_workspaces.insert(
            id,
            NativeWorkspaceRecord {
                name: String::from(name),
                files: BTreeMap::new(),
            },
        );
        Ok(id)
    }

    /// Writes or replaces a file in a host-owned native workspace.
    pub fn write_native_file(
        &mut self,
        workspace: WorkspaceId,
        path: &str,
        bytes: &[u8],
    ) -> Result<(), CompatError> {
        if !valid_path(path, MAX_NATIVE_PATH_BYTES) {
            return Err(CompatError::InvalidRequest);
        }
        if bytes.len() > MAX_NATIVE_FILE_BYTES {
            return Err(CompatError::QuotaExceeded);
        }
        let record = self
            .native_workspaces
            .get_mut(&workspace)
            .ok_or(CompatError::UnknownWorkspace)?;
        if !record.files.contains_key(path) && record.files.len() >= MAX_NATIVE_FILES {
            return Err(CompatError::QuotaExceeded);
        }
        let _ = record.files.insert(String::from(path), bytes.to_vec());
        Ok(())
    }

    /// Reads a file from a host-owned native workspace.
    pub fn read_native_file(
        &self,
        workspace: WorkspaceId,
        path: &str,
    ) -> Result<Vec<u8>, CompatError> {
        if !valid_path(path, MAX_NATIVE_PATH_BYTES) {
            return Err(CompatError::InvalidRequest);
        }
        let record = self
            .native_workspaces
            .get(&workspace)
            .ok_or(CompatError::UnknownWorkspace)?;
        record.files.get(path).cloned().ok_or(CompatError::NotFound)
    }

    /// Captures an immutable snapshot of a host-owned native workspace.
    pub fn native_workspace_snapshot(
        &self,
        workspace: WorkspaceId,
    ) -> Result<NativeWorkspaceSnapshot, CompatError> {
        let record = self
            .native_workspaces
            .get(&workspace)
            .ok_or(CompatError::UnknownWorkspace)?;
        let mut files = Vec::with_capacity(record.files.len());
        for (path, bytes) in &record.files {
            files.push(NativeFile {
                path: path.clone(),
                bytes: bytes.clone(),
            });
        }
        Ok(NativeWorkspaceSnapshot {
            id: workspace,
            name: record.name.clone(),
            files,
        })
    }

    /// Returns the host display revision; zero means no guest has presented a frame.
    pub fn display_revision(&self) -> u64 {
        self.display_revision
    }

    /// Returns the most recently accepted display frame, if any.
    pub fn last_presented_frame(&self) -> Option<&PresentedFrame> {
        self.last_frame.as_ref()
    }

    /// Returns the current host clipboard fixture text.
    pub fn clipboard_snapshot(&self) -> &str {
        &self.clipboard
    }

    /// Returns the ordered bridge audit trace.
    pub fn audit_log(&self) -> &[BridgeAuditEvent] {
        &self.audit
    }

    /// Reads host clipboard text through the clipboard bridge.
    pub fn clipboard_read(&mut self, guest: GuestId) -> Result<String, CompatError> {
        let operation = BridgeOperation::ClipboardRead;
        let (generation, grant) = self.begin_bridge(guest, operation)?;
        let BridgeGrant::Clipboard(grant) = grant else {
            return Err(CompatError::InvalidGrant);
        };
        if !grant.allow_read {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedPermission,
                CompatError::PermissionDenied,
            );
        }
        if self.clipboard.len() > grant.max_bytes {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedQuota,
                CompatError::QuotaExceeded,
            );
        }
        let text = self.clipboard.clone();
        self.allow_bridge(guest, generation, operation, text.len());
        Ok(text)
    }

    /// Replaces host clipboard text through the clipboard bridge.
    pub fn clipboard_write(&mut self, guest: GuestId, text: &str) -> Result<(), CompatError> {
        let operation = BridgeOperation::ClipboardWrite;
        let (generation, grant) = self.begin_bridge(guest, operation)?;
        let BridgeGrant::Clipboard(grant) = grant else {
            return Err(CompatError::InvalidGrant);
        };
        if !grant.allow_write {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedPermission,
                CompatError::PermissionDenied,
            );
        }
        if text.len() > grant.max_bytes {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedQuota,
                CompatError::QuotaExceeded,
            );
        }
        self.clipboard = String::from(text);
        self.allow_bridge(guest, generation, operation, text.len());
        Ok(())
    }

    /// Writes an entry to the guest's isolated storage volume through the storage bridge.
    pub fn storage_write(
        &mut self,
        guest: GuestId,
        key: &str,
        value: &[u8],
    ) -> Result<(), CompatError> {
        let operation = BridgeOperation::StorageWrite;
        let (generation, grant) = self.begin_bridge(guest, operation)?;
        let BridgeGrant::Storage(grant) = grant else {
            return Err(CompatError::InvalidGrant);
        };
        if !grant.allow_write {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedPermission,
                CompatError::PermissionDenied,
            );
        }
        if !valid_path(key, MAX_STORAGE_KEY_BYTES) {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedInvalidRequest,
                CompatError::InvalidRequest,
            );
        }
        if value.len() > grant.max_value_bytes {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedQuota,
                CompatError::QuotaExceeded,
            );
        }
        let exceeds_entries = match self.guests.get(&guest) {
            Some(record) => {
                !record.storage.contains_key(key) && record.storage.len() >= grant.max_entries
            }
            None => return Err(CompatError::UnknownGuest),
        };
        if exceeds_entries {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedQuota,
                CompatError::QuotaExceeded,
            );
        }
        let Some(record) = self.guests.get_mut(&guest) else {
            return Err(CompatError::UnknownGuest);
        };
        let _ = record.storage.insert(String::from(key), value.to_vec());
        self.allow_bridge(guest, generation, operation, value.len());
        Ok(())
    }

    /// Reads an entry from the guest's isolated storage volume through the storage bridge.
    pub fn storage_read(&mut self, guest: GuestId, key: &str) -> Result<Vec<u8>, CompatError> {
        let operation = BridgeOperation::StorageRead;
        let (generation, grant) = self.begin_bridge(guest, operation)?;
        let BridgeGrant::Storage(_) = grant else {
            return Err(CompatError::InvalidGrant);
        };
        if !valid_path(key, MAX_STORAGE_KEY_BYTES) {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedInvalidRequest,
                CompatError::InvalidRequest,
            );
        }
        let value = match self.guests.get(&guest) {
            Some(record) => record.storage.get(key).cloned(),
            None => return Err(CompatError::UnknownGuest),
        };
        let Some(value) = value else {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedNotFound,
                CompatError::NotFound,
            );
        };
        self.allow_bridge(guest, generation, operation, value.len());
        Ok(value)
    }

    /// Lists sorted keys in the guest's isolated storage volume through the storage bridge.
    pub fn storage_list(&mut self, guest: GuestId) -> Result<Vec<String>, CompatError> {
        let operation = BridgeOperation::StorageList;
        let (generation, grant) = self.begin_bridge(guest, operation)?;
        let BridgeGrant::Storage(_) = grant else {
            return Err(CompatError::InvalidGrant);
        };
        let keys = match self.guests.get(&guest) {
            Some(record) => record.storage.keys().cloned().collect::<Vec<String>>(),
            None => return Err(CompatError::UnknownGuest),
        };
        let mut bytes = 0usize;
        for key in &keys {
            bytes += key.len();
        }
        self.allow_bridge(guest, generation, operation, bytes);
        Ok(keys)
    }

    /// Polls one virtual device class for the next host-injected event.
    pub fn device_poll(
        &mut self,
        guest: GuestId,
        class: DeviceClass,
    ) -> Result<Option<DeviceEvent>, CompatError> {
        let operation = BridgeOperation::DevicePoll;
        let (generation, grant) = self.begin_bridge(guest, operation)?;
        let BridgeGrant::Device(grant) = grant else {
            return Err(CompatError::InvalidGrant);
        };
        if !grant.allowed.contains(class) {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedPermission,
                CompatError::PermissionDenied,
            );
        }
        let event = match self.guests.get_mut(&guest) {
            Some(record) => match record.device_queues.get_mut(&class) {
                Some(queue) => queue.pop_front(),
                None => None,
            },
            None => return Err(CompatError::UnknownGuest),
        };
        let bytes = if event.is_some() { 1 } else { 0 };
        self.allow_bridge(guest, generation, operation, bytes);
        Ok(event)
    }

    /// Presents a validated frame to the host display fixture through the display bridge.
    pub fn display_present(
        &mut self,
        guest: GuestId,
        frame: DisplayFrame,
    ) -> Result<DisplayReceipt, CompatError> {
        let operation = BridgeOperation::DisplayPresent;
        let (generation, grant) = self.begin_bridge(guest, operation)?;
        let BridgeGrant::Display(grant) = grant else {
            return Err(CompatError::InvalidGrant);
        };
        if frame.columns() > grant.max_columns || frame.rows() > grant.max_rows {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedPermission,
                CompatError::PermissionDenied,
            );
        }
        let next_revision = match self.display_revision.checked_add(1) {
            Some(revision) => revision,
            None => {
                return self.deny_bridge(
                    guest,
                    generation,
                    operation,
                    AuditDecision::DeniedQuota,
                    CompatError::CapacityExhausted,
                );
            }
        };
        if let Err(error) = self.charge_lease(guest, BridgeResource::Display, grant.max_frames) {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                charge_denial_decision(error),
                error,
            );
        }
        let rows = frame.rows();
        let columns = frame.columns();
        let bytes = frame.byte_len();
        self.display_revision = next_revision;
        self.last_frame = Some(PresentedFrame {
            guest,
            generation,
            revision: next_revision,
            frame,
        });
        self.allow_bridge(guest, generation, operation, bytes);
        Ok(DisplayReceipt {
            revision: next_revision,
            rows,
            columns,
        })
    }

    /// Issues one request against the deterministic fixture network through the network bridge.
    pub fn network_request(
        &mut self,
        guest: GuestId,
        request: &NetworkRequest,
    ) -> Result<NetworkResponse, CompatError> {
        let operation = BridgeOperation::NetworkRequest;
        let (generation, grant) = self.begin_bridge(guest, operation)?;
        let BridgeGrant::Network(grant) = grant else {
            return Err(CompatError::InvalidGrant);
        };
        if !valid_host(&request.host)
            || !valid_network_path(&request.path)
            || request.body.len() > MAX_NETWORK_REQUEST_BYTES
        {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedInvalidRequest,
                CompatError::InvalidRequest,
            );
        }
        if !grant.allowed_hosts.iter().any(|host| host == &request.host) {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedPermission,
                CompatError::PermissionDenied,
            );
        }
        let key = (request.host.clone(), request.path.clone(), request.method);
        let response = match self.network_routes.get(&key) {
            Some(response) => response.clone(),
            None => {
                return self.deny_bridge(
                    guest,
                    generation,
                    operation,
                    AuditDecision::DeniedNotFound,
                    CompatError::NotFound,
                );
            }
        };
        if response.body.len() > grant.max_response_bytes {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                AuditDecision::DeniedQuota,
                CompatError::QuotaExceeded,
            );
        }
        if let Err(error) = self.charge_lease(guest, BridgeResource::Network, grant.max_requests) {
            return self.deny_bridge(
                guest,
                generation,
                operation,
                charge_denial_decision(error),
                error,
            );
        }
        self.allow_bridge(guest, generation, operation, response.body.len());
        Ok(response)
    }

    /// Runs the deterministic browser workload through network, device, storage, clipboard,
    /// and display bridges in that order.
    pub fn run_browser_workflow(
        &mut self,
        guest: GuestId,
        request: &BrowserRequest,
    ) -> Result<BrowserOutcome, CompatError> {
        let info = self.guest_info(guest)?;
        let response =
            self.network_request(guest, &NetworkRequest::get(&request.host, &request.path))?;
        let status = response.status;
        let body = response.body;
        let pointer_event = self.device_poll(guest, DeviceClass::Pointer)?;
        self.storage_write(guest, BROWSER_STORAGE_KEY, body.as_bytes())?;
        let clipboard_text = body.clone();
        self.clipboard_write(guest, &clipboard_text)?;
        let url = format!("https://{}{}", request.host, request.path);
        let pointer_text = match pointer_event {
            None => String::from("none"),
            Some(DeviceEvent::Pointer { x, y, pressed }) => {
                format!("x={x} y={y} pressed={pressed}")
            }
            Some(DeviceEvent::Key { code, pressed }) => {
                format!("key={code} pressed={pressed}")
            }
        };
        let lines = vec![
            String::from("AuxBrowser"),
            bounded_display_line("GET ", &format!("{url} -> {status}")),
            bounded_display_line("body: ", &body),
            bounded_display_line("clipboard: ", &body),
            bounded_display_line("pointer: ", &pointer_text),
        ];
        let frame = frame_from_lines(&lines)?;
        let receipt = self.display_present(guest, frame)?;
        Ok(BrowserOutcome {
            guest,
            generation: info.generation,
            status,
            url,
            page_body: body,
            storage_key: String::from(BROWSER_STORAGE_KEY),
            clipboard_text,
            pointer_event,
            display_revision: receipt.revision,
        })
    }

    /// Runs the deterministic legacy-tool workload through device, clipboard, storage, and
    /// display bridges in that order.
    pub fn run_legacy_tool(
        &mut self,
        guest: GuestId,
        request: &LegacyToolRequest,
    ) -> Result<LegacyToolOutcome, CompatError> {
        let info = self.guest_info(guest)?;
        if request.document.len() > MAX_WORKFLOW_TEXT_BYTES
            || !request
                .document
                .bytes()
                .all(|byte| (0x20..=0x7e).contains(&byte))
        {
            return Err(CompatError::InvalidRequest);
        }
        let key_event = self.device_poll(guest, DeviceClass::Keyboard)?;
        let clipboard = self.clipboard_read(guest)?;
        let mut document = request.document.clone();
        let typed = match key_event {
            Some(DeviceEvent::Key {
                code,
                pressed: true,
            }) => u8::try_from(code)
                .ok()
                .filter(|byte| (0x20..=0x7e).contains(byte))
                .map(char::from),
            _ => None,
        };
        if let Some(character) = typed
            && document.len() < MAX_WORKFLOW_TEXT_BYTES
        {
            document.push(character);
        }
        self.storage_write(guest, LEGACY_STORAGE_KEY, document.as_bytes())?;
        let lines = vec![
            String::from("AuxLegacy"),
            bounded_display_line("document: ", &document),
            bounded_display_line("clipboard: ", &clipboard),
        ];
        let frame = frame_from_lines(&lines)?;
        let receipt = self.display_present(guest, frame)?;
        Ok(LegacyToolOutcome {
            guest,
            generation: info.generation,
            document,
            clipboard,
            key_event,
            storage_key: String::from(LEGACY_STORAGE_KEY),
            display_revision: receipt.revision,
        })
    }

    fn lookup_grant(
        &self,
        guest: GuestId,
        resource: BridgeResource,
    ) -> Result<(u32, GrantLookup), CompatError> {
        let record = self.guests.get(&guest).ok_or(CompatError::UnknownGuest)?;
        let lookup = if record.revoked.contains(&resource) {
            GrantLookup::Revoked
        } else {
            match record.grants.get(&resource) {
                Some(lease) => GrantLookup::Granted(lease.grant.clone()),
                None => GrantLookup::NotGranted,
            }
        };
        Ok((record.generation, lookup))
    }

    fn begin_bridge(
        &mut self,
        guest: GuestId,
        operation: BridgeOperation,
    ) -> Result<(u32, BridgeGrant), CompatError> {
        let (generation, lookup) = self.lookup_grant(guest, operation.resource())?;
        if self.audit.len() >= MAX_AUDIT_EVENTS {
            return Err(CompatError::AuditFull);
        }
        match lookup {
            GrantLookup::Granted(grant) => Ok((generation, grant)),
            GrantLookup::NotGranted => {
                self.push_audit(
                    guest,
                    generation,
                    operation,
                    AuditDecision::DeniedNotGranted,
                    0,
                );
                Err(CompatError::BridgeNotGranted)
            }
            GrantLookup::Revoked => {
                self.push_audit(
                    guest,
                    generation,
                    operation,
                    AuditDecision::DeniedRevoked,
                    0,
                );
                Err(CompatError::BridgeRevoked)
            }
        }
    }

    fn charge_lease(
        &mut self,
        guest: GuestId,
        resource: BridgeResource,
        limit: u32,
    ) -> Result<(), CompatError> {
        let record = self
            .guests
            .get_mut(&guest)
            .ok_or(CompatError::UnknownGuest)?;
        let lease = record
            .grants
            .get_mut(&resource)
            .ok_or(CompatError::BridgeNotGranted)?;
        if lease.consumed >= limit {
            return Err(CompatError::QuotaExceeded);
        }
        lease.consumed = lease.consumed.saturating_add(1);
        Ok(())
    }

    fn allow_bridge(
        &mut self,
        guest: GuestId,
        generation: u32,
        operation: BridgeOperation,
        bytes: usize,
    ) {
        self.push_audit(guest, generation, operation, AuditDecision::Allowed, bytes);
    }

    fn deny_bridge<T>(
        &mut self,
        guest: GuestId,
        generation: u32,
        operation: BridgeOperation,
        decision: AuditDecision,
        error: CompatError,
    ) -> Result<T, CompatError> {
        self.push_audit(guest, generation, operation, decision, 0);
        Err(error)
    }

    fn push_audit(
        &mut self,
        guest: GuestId,
        generation: u32,
        operation: BridgeOperation,
        decision: AuditDecision,
        bytes: usize,
    ) {
        let sequence = self.next_audit_sequence;
        self.next_audit_sequence = sequence.saturating_add(1);
        self.audit.push(BridgeAuditEvent {
            sequence,
            guest,
            generation,
            resource: operation.resource(),
            operation,
            decision,
            bytes,
        });
    }
}

fn charge_denial_decision(error: CompatError) -> AuditDecision {
    match error {
        CompatError::QuotaExceeded => AuditDecision::DeniedQuota,
        _ => AuditDecision::DeniedPermission,
    }
}

fn valid_workspace_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_WORKSPACE_NAME_BYTES
        && name.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn bounded_display_line(prefix: &str, text: &str) -> String {
    let mut line = String::new();
    for (column, character) in prefix.chars().chain(text.chars()).enumerate() {
        if column >= MAX_DISPLAY_COLUMNS {
            break;
        }
        let readable = if (' '..='~').contains(&character) {
            character
        } else {
            '?'
        };
        line.push(readable);
    }
    line
}

fn frame_from_lines(lines: &[String]) -> Result<DisplayFrame, CompatError> {
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    DisplayFrame::new(&refs)
}
