//! Deterministic, bounded approval-to-effect engine for the VM preview desktop.
//!
//! Effects proposed by a worker or assistant are queued as `Proposed`, must be explicitly
//! approved or denied while still inside their TTL, and are only applied once from the
//! `Approved` state. Approval and denial are one-way; unknown or duplicate ids, stale
//! approvals, and replays are rejected. Every state change is mirrored into a bounded audit
//! ring.
//!
//! The module is `no_std` + `alloc` (the crate root supplies `extern crate alloc`), contains
//! no unsafe code, and never panics, unwraps or expects on user input.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum number of retained effect requests (pending and decided share the slots).
pub(crate) const MAX_QUEUE: usize = 16;
/// Maximum number of retained audit entries.
pub(crate) const MAX_AUDIT: usize = 64;
/// Time-to-live for a request from proposal until approval/application, in milliseconds.
pub(crate) const REQUEST_TTL_MS: u64 = 60_000;
/// Maximum stored summary length in bytes.
pub(crate) const MAX_SUMMARY_BYTES: usize = 160;
/// Maximum stored origin app name length in bytes.
pub(crate) const MAX_ORIGIN_BYTES: usize = 48;
/// Maximum stored path length in bytes.
pub(crate) const MAX_PATH_BYTES: usize = 128;
/// Maximum stored digest label length in bytes.
pub(crate) const MAX_DIGEST_BYTES: usize = 72;
/// Maximum stored grant/network scope length in bytes.
pub(crate) const MAX_SCOPE_BYTES: usize = 64;
/// Maximum stored setting key length in bytes.
pub(crate) const MAX_KEY_BYTES: usize = 64;
/// Maximum stored setting value length in bytes.
pub(crate) const MAX_VALUE_BYTES: usize = 128;
/// Maximum rendered audit detail length in bytes.
const MAX_AUDIT_DETAIL_BYTES: usize = 120;

/// One user-visible action awaiting approval before it can be applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EffectKind {
    /// Write `bytes_len` bytes of content to `path`, identified by `digest`.
    WriteFile {
        path: String,
        bytes_len: usize,
        digest: String,
    },
    /// Apply the current assistant draft to `path` (content length `bytes_len`).
    DraftApply { path: String, bytes_len: usize },
    /// Change a capability grant for `scope` to `granted`.
    GrantChange { scope: String, granted: bool },
    /// Request network access within `scope`.
    NetworkRequest { scope: String },
    /// Set a desktop preference `key` to `value`.
    SetSetting { key: String, value: String },
    /// Restore workspace files from the named encrypted snapshot.
    SnapshotRestore { name: String },
}

impl EffectKind {
    /// Stable machine-readable label for the effect class.
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::WriteFile { .. } => "write_file",
            Self::DraftApply { .. } => "draft_apply",
            Self::GrantChange { .. } => "grant_change",
            Self::NetworkRequest { .. } => "network_request",
            Self::SetSetting { .. } => "set_setting",
            Self::SnapshotRestore { .. } => "snapshot_restore",
        }
    }

    /// Short human-readable description used in audit details and UI rows.
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::WriteFile {
                path,
                bytes_len,
                digest,
            } => format!("write {path} bytes={bytes_len} digest={digest}"),
            Self::DraftApply { path, bytes_len } => format!("draft -> {path} bytes={bytes_len}"),
            Self::GrantChange { scope, granted } => {
                let state = if *granted { "grant" } else { "revoke" };
                format!("{state} {scope}")
            }
            Self::NetworkRequest { scope } => format!("network {scope}"),
            Self::SetSetting { key, value } => format!("setting {key}={value}"),
            Self::SnapshotRestore { name } => format!("restore snapshot {name}"),
        }
    }

    fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::WriteFile { path, digest, .. } => {
                if !valid_text(path, MAX_PATH_BYTES) {
                    return Err("invalid effect path");
                }
                if !valid_digest(digest) {
                    return Err("invalid effect digest");
                }
                Ok(())
            }
            Self::DraftApply { path, .. } => {
                if !valid_text(path, MAX_PATH_BYTES) {
                    return Err("invalid effect path");
                }
                Ok(())
            }
            Self::GrantChange { scope, .. } | Self::NetworkRequest { scope } => {
                if !valid_text(scope, MAX_SCOPE_BYTES) {
                    return Err("invalid effect scope");
                }
                Ok(())
            }
            Self::SetSetting { key, value } => {
                if !valid_text(key, MAX_KEY_BYTES) {
                    return Err("invalid effect key");
                }
                if !text_within(value, MAX_VALUE_BYTES) {
                    return Err("invalid effect value");
                }
                Ok(())
            }
            Self::SnapshotRestore { name } => {
                if !valid_text(name, MAX_PATH_BYTES) {
                    return Err("invalid effect snapshot name");
                }
                Ok(())
            }
        }
    }
}

/// Lifecycle state of an effect request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EffectState {
    Proposed,
    Approved,
    Denied,
    Applied,
    Expired,
}

impl EffectState {
    /// Stable lowercase label for rendering and logs.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Applied => "applied",
            Self::Expired => "expired",
        }
    }

    fn is_open(self) -> bool {
        matches!(self, Self::Proposed | Self::Approved)
    }
}

/// One queued effect with its approval state and timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EffectRequest {
    pub id: u32,
    pub kind: EffectKind,
    pub origin_app: String,
    pub summary: String,
    pub created_ms: u64,
    /// Absolute expiry time (`created_ms + REQUEST_TTL_MS`, saturating).
    pub expires_ms: u64,
    pub state: EffectState,
    /// When the request was approved, denied, or expired.
    pub decided_ms: Option<u64>,
    /// When the applier succeeded; only set for `Applied`.
    pub applied_ms: Option<u64>,
}

impl EffectRequest {
    /// `true` if the request is pending approval and its TTL has elapsed at `now_ms`.
    pub(crate) fn is_expired(&self, now_ms: u64) -> bool {
        self.state == EffectState::Expired || (self.state.is_open() && now_ms >= self.expires_ms)
    }

    /// Latest meaningful timestamp for ordering recent decisions.
    fn recent_stamp(&self) -> u64 {
        self.applied_ms
            .or(self.decided_ms)
            .unwrap_or(self.created_ms)
    }
}

/// One audit event recorded for an effect transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditAction {
    Proposed,
    Approved,
    Denied,
    Applied,
    ApplyFailed,
    Expired,
}

impl AuditAction {
    /// Stable lowercase label for rendering and logs.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Applied => "applied",
            Self::ApplyFailed => "apply_failed",
            Self::Expired => "expired",
        }
    }
}

/// One entry in the bounded effect audit ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditEntry {
    pub seq: u64,
    pub id: u32,
    pub timestamp_ms: u64,
    pub action: AuditAction,
    pub detail: String,
}

/// Current request counts by lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct EffectCounts {
    pub proposed: usize,
    pub approved: usize,
    pub denied: usize,
    pub applied: usize,
    pub expired: usize,
}

impl EffectCounts {
    pub(crate) fn total(&self) -> usize {
        self.proposed
            .saturating_add(self.approved)
            .saturating_add(self.denied)
            .saturating_add(self.applied)
            .saturating_add(self.expired)
    }
}

/// Bounded approval queue plus audit ring.
#[derive(Debug, Clone, Default)]
pub(crate) struct EffectQueue {
    requests: Vec<EffectRequest>,
    audit: Vec<AuditEntry>,
    next_audit_seq: u64,
}

impl EffectQueue {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Queue a new effect request in the `Proposed` state.
    ///
    /// Fails with `"effect queue full"` when all [`MAX_QUEUE`] slots are occupied, or with
    /// `"duplicate effect id"` if `id` is already retained. Kind fields are validated before
    /// allocation; display fields (`origin_app`, `summary`) are sanitized and truncated to
    /// their bounds.
    pub(crate) fn propose(
        &mut self,
        id: u32,
        kind: EffectKind,
        origin_app: &str,
        summary: &str,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if self.requests.len() >= MAX_QUEUE {
            return Err("effect queue full");
        }
        if self.get(id).is_some() {
            return Err("duplicate effect id");
        }
        kind.validate()?;
        let origin = sanitize_line(origin_app, MAX_ORIGIN_BYTES);
        if origin.trim().is_empty() {
            return Err("invalid effect origin");
        }
        let summary = sanitize_line(summary, MAX_SUMMARY_BYTES);
        let expires_ms = now_ms.saturating_add(REQUEST_TTL_MS);
        let detail = format!("{} {} origin={}", kind.label(), kind.describe(), origin);
        self.requests.push(EffectRequest {
            id,
            kind,
            origin_app: origin,
            summary,
            created_ms: now_ms,
            expires_ms,
            state: EffectState::Proposed,
            decided_ms: None,
            applied_ms: None,
        });
        self.record(id, AuditAction::Proposed, &detail, now_ms);
        Ok(())
    }

    /// Approve a pending request before its TTL elapses.
    ///
    /// Returns `"effect expired"` and transitions the request to `Expired` if called at or
    /// after its deadline. Approving an already-decided or expired request is rejected.
    pub(crate) fn approve(&mut self, id: u32, now_ms: u64) -> Result<(), &'static str> {
        let index = self.find_index(id).ok_or("unknown effect id")?;
        let (state, expired) = match self.requests.get(index) {
            Some(request) => (request.state, now_ms >= request.expires_ms),
            None => return Err("unknown effect id"),
        };
        match state {
            EffectState::Proposed => {
                if expired {
                    self.mark_expired(
                        index,
                        id,
                        now_ms,
                        "proposed request expired before approval",
                    );
                    return Err("effect expired");
                }
                if let Some(request) = self.requests.get_mut(index) {
                    request.state = EffectState::Approved;
                    request.decided_ms = Some(now_ms);
                }
                self.record(id, AuditAction::Approved, "approved by user", now_ms);
                Ok(())
            }
            EffectState::Approved => Err("effect already approved"),
            EffectState::Denied => Err("effect already denied"),
            EffectState::Applied => Err("effect already applied"),
            EffectState::Expired => Err("effect expired"),
        }
    }

    /// Deny a pending request before its TTL elapses. Approve and deny are one-way.
    pub(crate) fn deny(&mut self, id: u32, now_ms: u64) -> Result<(), &'static str> {
        let index = self.find_index(id).ok_or("unknown effect id")?;
        let (state, expired) = match self.requests.get(index) {
            Some(request) => (request.state, now_ms >= request.expires_ms),
            None => return Err("unknown effect id"),
        };
        match state {
            EffectState::Proposed => {
                if expired {
                    self.mark_expired(index, id, now_ms, "proposed request expired before denial");
                    return Err("effect expired");
                }
                if let Some(request) = self.requests.get_mut(index) {
                    request.state = EffectState::Denied;
                    request.decided_ms = Some(now_ms);
                }
                self.record(id, AuditAction::Denied, "denied by user", now_ms);
                Ok(())
            }
            EffectState::Approved => Err("effect already approved"),
            EffectState::Denied => Err("effect already denied"),
            EffectState::Applied => Err("effect already applied"),
            EffectState::Expired => Err("effect expired"),
        }
    }

    /// Apply an approved request by running `applier` exactly once.
    ///
    /// The applier is only invoked when the request is in `Approved` and still inside its TTL.
    /// On success the request becomes `Applied` and later calls fail with
    /// `"effect already applied"`. If the applier returns an error, the request stays
    /// `Approved` (and audited as `ApplyFailed`) so a bounded retry remains possible until the
    /// deadline; the deadline is rechecked on every attempt.
    pub(crate) fn apply<F>(&mut self, id: u32, now_ms: u64, applier: F) -> Result<(), &'static str>
    where
        F: FnOnce() -> Result<(), &'static str>,
    {
        let index = self.find_index(id).ok_or("unknown effect id")?;
        let (state, expired) = match self.requests.get(index) {
            Some(request) => (request.state, now_ms >= request.expires_ms),
            None => return Err("unknown effect id"),
        };
        match state {
            EffectState::Proposed => {
                if expired {
                    self.mark_expired(index, id, now_ms, "proposed request expired before apply");
                    return Err("effect expired");
                }
                return Err("effect not approved");
            }
            EffectState::Approved => {}
            EffectState::Denied => return Err("effect denied"),
            EffectState::Applied => return Err("effect already applied"),
            EffectState::Expired => return Err("effect expired"),
        }
        if expired {
            self.mark_expired(index, id, now_ms, "approved request expired before apply");
            return Err("effect expired");
        }
        match applier() {
            Ok(()) => {
                if let Some(request) = self.requests.get_mut(index) {
                    request.state = EffectState::Applied;
                    request.applied_ms = Some(now_ms);
                }
                self.record(id, AuditAction::Applied, "effect applied", now_ms);
                Ok(())
            }
            Err(reason) => {
                let detail = format!("apply failed: {reason}");
                self.record(id, AuditAction::ApplyFailed, &detail, now_ms);
                Err(reason)
            }
        }
    }

    /// Expire every open (`Proposed` or `Approved`) request whose TTL elapsed at `now_ms`.
    /// Returns the number of requests newly expired.
    pub(crate) fn expire_stale(&mut self, now_ms: u64) -> usize {
        let mut expired_count = 0usize;
        let len = self.requests.len();
        for index in 0..len {
            let (id, state, expired) = match self.requests.get(index) {
                Some(request) => (request.id, request.state, now_ms >= request.expires_ms),
                None => continue,
            };
            if !state.is_open() || !expired {
                continue;
            }
            let detail = if state == EffectState::Approved {
                "approved request expired before apply"
            } else {
                "proposed request expired before decision"
            };
            self.mark_expired(index, id, now_ms, detail);
            expired_count = expired_count.saturating_add(1);
        }
        expired_count
    }

    /// Requests still awaiting explicit approval (`Proposed`), in proposal order.
    ///
    /// Call [`Self::expire_stale`] first to move timed-out requests to `Expired`.
    pub(crate) fn pending(&self) -> Vec<&EffectRequest> {
        self.requests
            .iter()
            .filter(|request| request.state == EffectState::Proposed)
            .collect()
    }

    /// Decided/terminal requests (`Approved`, `Denied`, `Applied`, `Expired`), most recent
    /// first by decision/application timestamp, breaking ties by newest proposal slot.
    pub(crate) fn recent(&self) -> Vec<&EffectRequest> {
        let mut recent: Vec<(u64, usize, &EffectRequest)> = self
            .requests
            .iter()
            .enumerate()
            .filter(|(_, request)| request.state != EffectState::Proposed)
            .map(|(index, request)| (request.recent_stamp(), index, request))
            .collect();
        recent.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1)));
        recent.into_iter().map(|(_, _, request)| request).collect()
    }

    /// Count requests by current state.
    pub(crate) fn counts(&self) -> EffectCounts {
        let mut counts = EffectCounts::default();
        for request in &self.requests {
            match request.state {
                EffectState::Proposed => counts.proposed = counts.proposed.saturating_add(1),
                EffectState::Approved => counts.approved = counts.approved.saturating_add(1),
                EffectState::Denied => counts.denied = counts.denied.saturating_add(1),
                EffectState::Applied => counts.applied = counts.applied.saturating_add(1),
                EffectState::Expired => counts.expired = counts.expired.saturating_add(1),
            }
        }
        counts
    }

    /// Look up a retained request by id.
    pub(crate) fn get(&self, id: u32) -> Option<&EffectRequest> {
        self.requests.iter().find(|request| request.id == id)
    }

    /// Bounded audit ring, oldest entry first.
    pub(crate) fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    fn find_index(&self, id: u32) -> Option<usize> {
        self.requests.iter().position(|request| request.id == id)
    }

    fn mark_expired(&mut self, index: usize, id: u32, now_ms: u64, detail: &'static str) {
        if let Some(request) = self.requests.get_mut(index) {
            request.state = EffectState::Expired;
            request.decided_ms = Some(now_ms);
        }
        self.record(id, AuditAction::Expired, detail, now_ms);
    }

    fn record(&mut self, id: u32, action: AuditAction, detail: &str, timestamp_ms: u64) {
        if self.audit.len() >= MAX_AUDIT {
            let _ = self.audit.remove(0);
        }
        let seq = self.next_audit_seq;
        self.next_audit_seq = seq.saturating_add(1);
        self.audit.push(AuditEntry {
            seq,
            id,
            timestamp_ms,
            action,
            detail: sanitize_line(detail, MAX_AUDIT_DETAIL_BYTES),
        });
    }
}

/// Lowercase hexadecimal encoding of `bytes`.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        if let (Some(&high), Some(&low)) = (HEX.get(high), HEX.get(low)) {
            out.push(char::from(high));
            out.push(char::from(low));
        }
    }
    out
}

/// Pure deterministic label for an effect payload/digest (FNV-1a 64-bit, not cryptographic).
pub(crate) fn digest_label(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut out = String::from("fnv1a64:");
    out.push_str(&hex_encode(&hash.to_be_bytes()));
    out
}

fn valid_text(text: &str, max_bytes: usize) -> bool {
    !text.is_empty() && text_within(text, max_bytes)
}

fn text_within(text: &str, max_bytes: usize) -> bool {
    text.len() <= max_bytes && text.chars().all(|ch| !ch.is_control())
}

fn valid_digest(digest: &str) -> bool {
    !digest.is_empty()
        && digest.len() <= MAX_DIGEST_BYTES
        && digest.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Replace control characters with spaces and truncate to `max_bytes` on a char boundary.
fn sanitize_line(input: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        let ch = if ch.is_control() { ' ' } else { ch };
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_kind(path: &str, body: &[u8]) -> EffectKind {
        EffectKind::WriteFile {
            path: String::from(path),
            bytes_len: body.len(),
            digest: digest_label(body),
        }
    }

    fn draft_kind(path: &str) -> EffectKind {
        EffectKind::DraftApply {
            path: String::from(path),
            bytes_len: 42,
        }
    }

    fn propose_one(queue: &mut EffectQueue, id: u32, now_ms: u64) -> Result<(), &'static str> {
        queue.propose(
            id,
            write_kind("Notes/plan.md", b"hello"),
            "Notes",
            "Save plan",
            now_ms,
        )
    }

    #[test]
    fn propose_records_pending_request_and_audit() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        assert_eq!(
            queue.propose(
                7,
                EffectKind::GrantChange {
                    scope: String::from("documents:read"),
                    granted: true,
                },
                "Files",
                "Allow document reads",
                1_000,
            ),
            Ok(())
        );
        let request = queue.get(7).ok_or("request missing")?;
        assert_eq!(request.id, 7);
        assert_eq!(request.state, EffectState::Proposed);
        assert_eq!(request.origin_app, "Files");
        assert_eq!(request.summary, "Allow document reads");
        assert_eq!(request.created_ms, 1_000);
        assert_eq!(request.expires_ms, 1_000 + REQUEST_TTL_MS);
        assert!(!request.is_expired(1_000));
        assert!(!request.is_expired(1_000 + REQUEST_TTL_MS - 1));
        assert!(request.is_expired(1_000 + REQUEST_TTL_MS));

        let pending = queue.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending.first().map(|r| r.id), Some(7));
        assert!(queue.recent().is_empty());
        let counts = queue.counts();
        assert_eq!(counts.proposed, 1);
        assert_eq!(counts.total(), 1);

        let audit = queue.audit();
        assert_eq!(audit.len(), 1);
        let entry = audit.first().ok_or("audit missing")?;
        assert_eq!(entry.seq, 0);
        assert_eq!(entry.id, 7);
        assert_eq!(entry.timestamp_ms, 1_000);
        assert_eq!(entry.action, AuditAction::Proposed);
        assert!(entry.detail.contains("grant_change"));
        assert!(entry.detail.contains("documents:read"));
        Ok(())
    }

    #[test]
    fn propose_rejects_duplicate_ids_and_full_queue() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        propose_one(&mut queue, 1, 0)?;
        assert_eq!(propose_one(&mut queue, 1, 1), Err("duplicate effect id"));
        assert_eq!(queue.counts().total(), 1);

        for id in 2..=(MAX_QUEUE as u32) {
            propose_one(&mut queue, id, 0)?;
        }
        assert_eq!(queue.counts().proposed, MAX_QUEUE);
        assert_eq!(propose_one(&mut queue, 99, 0), Err("effect queue full"));
        Ok(())
    }

    #[test]
    fn propose_validates_kind_fields_and_origin() {
        let mut queue = EffectQueue::new();
        let long_path = "a".repeat(MAX_PATH_BYTES + 1);
        let long_scope = "s".repeat(MAX_SCOPE_BYTES + 1);
        let long_key = "k".repeat(MAX_KEY_BYTES + 1);
        let long_value = "v".repeat(MAX_VALUE_BYTES + 1);
        let long_digest = "d".repeat(MAX_DIGEST_BYTES + 1);

        let cases = [
            (
                EffectKind::WriteFile {
                    path: String::new(),
                    bytes_len: 0,
                    digest: digest_label(b""),
                },
                "Notes",
                "invalid effect path",
            ),
            (write_kind(&long_path, b"x"), "Notes", "invalid effect path"),
            (
                EffectKind::WriteFile {
                    path: String::from("Notes/a.txt"),
                    bytes_len: 1,
                    digest: String::new(),
                },
                "Notes",
                "invalid effect digest",
            ),
            (
                EffectKind::WriteFile {
                    path: String::from("Notes/a.txt"),
                    bytes_len: 1,
                    digest: long_digest,
                },
                "Notes",
                "invalid effect digest",
            ),
            (
                EffectKind::DraftApply {
                    path: String::from("bad\npath"),
                    bytes_len: 1,
                },
                "Notes",
                "invalid effect path",
            ),
            (
                EffectKind::GrantChange {
                    scope: String::from("bad\t scope"),
                    granted: false,
                },
                "System",
                "invalid effect scope",
            ),
            (
                EffectKind::NetworkRequest { scope: long_scope },
                "Browser",
                "invalid effect scope",
            ),
            (
                EffectKind::SetSetting {
                    key: String::new(),
                    value: String::from("x"),
                },
                "Settings",
                "invalid effect key",
            ),
            (
                EffectKind::SetSetting {
                    key: long_key,
                    value: String::from("x"),
                },
                "Settings",
                "invalid effect key",
            ),
            (
                EffectKind::SetSetting {
                    key: String::from("theme"),
                    value: long_value,
                },
                "Settings",
                "invalid effect value",
            ),
            (
                EffectKind::SnapshotRestore {
                    name: String::new(),
                },
                "System",
                "invalid effect snapshot name",
            ),
            (
                EffectKind::SnapshotRestore {
                    name: String::from("bad\nname"),
                },
                "System",
                "invalid effect snapshot name",
            ),
            (draft_kind("Notes/draft.md"), "   ", "invalid effect origin"),
        ];

        for (kind, origin, expected) in cases {
            assert_eq!(queue.propose(1, kind, origin, "summary", 0), Err(expected));
        }
        assert_eq!(queue.counts().total(), 0);
        assert!(queue.audit().is_empty());

        // Valid empty setting value is allowed.
        assert_eq!(
            queue.propose(
                2,
                EffectKind::SetSetting {
                    key: String::from("notes.filter"),
                    value: String::new(),
                },
                "Settings",
                "Clear filter",
                0,
            ),
            Ok(())
        );
        assert_eq!(
            queue.propose(
                3,
                EffectKind::SnapshotRestore {
                    name: String::from("s1"),
                },
                "Terminal",
                "Restore snapshot s1",
                0,
            ),
            Ok(())
        );
    }

    #[test]
    fn propose_truncates_and_sanitizes_display_fields() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        let long_summary = "é".repeat(MAX_SUMMARY_BYTES);
        let long_origin = "o".repeat(MAX_ORIGIN_BYTES + 10);
        assert_eq!(
            queue.propose(
                3,
                draft_kind("Notes/draft.md"),
                &long_origin,
                &long_summary,
                10,
            ),
            Ok(())
        );
        let request = queue.get(3).ok_or("request missing")?;
        assert!(request.summary.len() <= MAX_SUMMARY_BYTES);
        assert!(request.summary.is_char_boundary(request.summary.len()));
        assert_eq!(request.summary.len(), MAX_SUMMARY_BYTES);
        assert_eq!(request.origin_app.len(), MAX_ORIGIN_BYTES);
        assert_eq!(request.origin_app, "o".repeat(MAX_ORIGIN_BYTES));

        assert_eq!(
            queue.propose(
                4,
                draft_kind("Notes/draft.md"),
                "Notes\nApp",
                "line1\nline2\tend",
                11,
            ),
            Ok(())
        );
        let request = queue.get(4).ok_or("request missing")?;
        assert_eq!(request.origin_app, "Notes App");
        assert_eq!(request.summary, "line1 line2 end");
        Ok(())
    }

    #[test]
    fn approve_and_deny_are_one_way_and_reject_unknown_ids() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        assert_eq!(queue.approve(1, 0), Err("unknown effect id"));
        assert_eq!(queue.deny(1, 0), Err("unknown effect id"));
        assert_eq!(queue.apply(1, 0, || Ok(())), Err("unknown effect id"));

        propose_one(&mut queue, 1, 100)?;
        propose_one(&mut queue, 2, 100)?;
        assert_eq!(queue.approve(1, 110), Ok(()));
        assert_eq!(queue.approve(1, 111), Err("effect already approved"));
        assert_eq!(queue.deny(1, 112), Err("effect already approved"));
        assert_eq!(queue.approve(1, 113), Err("effect already approved"));

        let approved = queue.get(1).ok_or("request missing")?;
        assert_eq!(approved.state, EffectState::Approved);
        assert_eq!(approved.decided_ms, Some(110));
        assert_eq!(approved.applied_ms, None);

        assert_eq!(queue.deny(2, 120), Ok(()));
        assert_eq!(queue.deny(2, 121), Err("effect already denied"));
        assert_eq!(queue.approve(2, 122), Err("effect already denied"));
        let denied = queue.get(2).ok_or("request missing")?;
        assert_eq!(denied.state, EffectState::Denied);
        assert_eq!(denied.decided_ms, Some(120));

        let counts = queue.counts();
        assert_eq!(counts.proposed, 0);
        assert_eq!(counts.approved, 1);
        assert_eq!(counts.denied, 1);
        assert!(queue.pending().is_empty());

        let actions: Vec<AuditAction> = queue.audit().iter().map(|e| e.action).collect();
        assert_eq!(
            actions,
            [
                AuditAction::Proposed,
                AuditAction::Proposed,
                AuditAction::Approved,
                AuditAction::Denied,
            ]
        );
        Ok(())
    }

    #[test]
    fn apply_requires_approval_and_runs_exactly_once() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        propose_one(&mut queue, 5, 0)?;

        let mut called_without_approval = false;
        assert_eq!(
            queue.apply(5, 10, || {
                called_without_approval = true;
                Ok(())
            }),
            Err("effect not approved")
        );
        assert!(!called_without_approval);
        assert_eq!(queue.get(5).map(|r| r.state), Some(EffectState::Proposed));

        assert_eq!(queue.approve(5, 20), Ok(()));
        let mut calls = 0usize;
        assert_eq!(
            queue.apply(5, 30, || {
                calls += 1;
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(calls, 1);
        let applied = queue.get(5).ok_or("request missing")?;
        assert_eq!(applied.state, EffectState::Applied);
        assert_eq!(applied.decided_ms, Some(20));
        assert_eq!(applied.applied_ms, Some(30));

        let mut replay_called = false;
        assert_eq!(
            queue.apply(5, 31, || {
                replay_called = true;
                Ok(())
            }),
            Err("effect already applied")
        );
        assert!(!replay_called);
        assert_eq!(queue.approve(5, 32), Err("effect already applied"));
        assert_eq!(queue.deny(5, 33), Err("effect already applied"));

        let counts = queue.counts();
        assert_eq!(counts.applied, 1);
        assert_eq!(counts.total(), 1);
        let recent = queue.recent();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent.first().map(|r| r.id), Some(5));
        let last = queue.audit().last().ok_or("audit missing")?;
        assert_eq!(last.action, AuditAction::Applied);
        assert_eq!(last.timestamp_ms, 30);
        Ok(())
    }

    #[test]
    fn apply_on_denied_request_is_rejected() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        propose_one(&mut queue, 6, 0)?;
        assert_eq!(queue.deny(6, 5), Ok(()));
        let mut called = false;
        assert_eq!(
            queue.apply(6, 6, || {
                called = true;
                Ok(())
            }),
            Err("effect denied")
        );
        assert!(!called);
        Ok(())
    }

    #[test]
    fn failed_apply_stays_approved_and_can_retry_before_deadline() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        propose_one(&mut queue, 8, 0)?;
        assert_eq!(queue.approve(8, 10), Ok(()));

        assert_eq!(queue.apply(8, 20, || Err("disk busy")), Err("disk busy"));
        let after_failure = queue.get(8).ok_or("request missing")?;
        assert_eq!(after_failure.state, EffectState::Approved);
        assert_eq!(after_failure.applied_ms, None);
        assert_eq!(
            queue.audit().last().map(|e| e.action),
            Some(AuditAction::ApplyFailed)
        );

        assert_eq!(queue.apply(8, 30, || Ok(())), Ok(()));
        assert_eq!(queue.get(8).map(|r| r.state), Some(EffectState::Applied));
        assert_eq!(queue.get(8).and_then(|r| r.applied_ms), Some(30));
        Ok(())
    }

    #[test]
    fn expiry_blocks_late_approval_denial_and_apply() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        propose_one(&mut queue, 1, 1_000)?;
        propose_one(&mut queue, 2, 1_000)?;
        let deadline = 1_000 + REQUEST_TTL_MS;

        assert_eq!(queue.approve(1, deadline), Err("effect expired"));
        let one = queue.get(1).ok_or("request missing")?;
        assert_eq!(one.state, EffectState::Expired);
        assert_eq!(one.decided_ms, Some(deadline));
        assert!(one.is_expired(deadline));

        assert_eq!(queue.deny(2, deadline + 1), Err("effect expired"));
        assert_eq!(queue.get(2).map(|r| r.state), Some(EffectState::Expired));
        assert_eq!(queue.counts().expired, 2);
        assert!(queue.pending().is_empty());

        // Expired requests cannot be transitioned or applied later.
        assert_eq!(queue.approve(1, deadline + 2), Err("effect expired"));
        assert_eq!(queue.deny(1, deadline + 3), Err("effect expired"));
        let mut called = false;
        assert_eq!(
            queue.apply(1, deadline + 4, || {
                called = true;
                Ok(())
            }),
            Err("effect expired")
        );
        assert!(!called);
        Ok(())
    }

    #[test]
    fn approved_request_expires_at_dispatch_if_deadline_passed() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        propose_one(&mut queue, 9, 0)?;
        let deadline = REQUEST_TTL_MS;
        assert_eq!(queue.approve(9, deadline - 1), Ok(()));
        let mut called = false;
        assert_eq!(
            queue.apply(9, deadline, || {
                called = true;
                Ok(())
            }),
            Err("effect expired")
        );
        assert!(!called);
        let request = queue.get(9).ok_or("request missing")?;
        assert_eq!(request.state, EffectState::Expired);
        assert_eq!(request.decided_ms, Some(deadline));
        assert_eq!(
            queue.audit().last().map(|e| e.action),
            Some(AuditAction::Expired)
        );
        Ok(())
    }

    #[test]
    fn expire_stale_only_expires_open_requests_past_deadline() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        propose_one(&mut queue, 1, 100)?;
        propose_one(&mut queue, 2, 100)?;
        propose_one(&mut queue, 3, 100)?;
        assert_eq!(queue.deny(3, 150), Ok(()));
        assert_eq!(queue.approve(2, 160), Ok(()));
        assert_eq!(queue.expire_stale(100 + REQUEST_TTL_MS - 1), 0);
        assert_eq!(queue.counts().expired, 0);

        assert_eq!(queue.expire_stale(100 + REQUEST_TTL_MS), 2);
        let counts = queue.counts();
        assert_eq!(counts.expired, 2);
        assert_eq!(counts.denied, 1);
        assert_eq!(counts.approved, 0);
        assert_eq!(queue.get(2).map(|r| r.state), Some(EffectState::Expired));
        assert_eq!(queue.get(3).map(|r| r.state), Some(EffectState::Denied));
        assert_eq!(queue.expire_stale(100 + REQUEST_TTL_MS + 5), 0);

        // Expiring an approved request blocks a later application.
        let mut called = false;
        assert_eq!(
            queue.apply(2, 100 + REQUEST_TTL_MS + 6, || {
                called = true;
                Ok(())
            }),
            Err("effect expired")
        );
        assert!(!called);
        Ok(())
    }

    #[test]
    fn recent_orders_by_decision_time_and_counts_cover_all_states() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        for id in 1..=5 {
            propose_one(&mut queue, id, 0)?;
        }
        assert_eq!(queue.approve(1, 50), Ok(()));
        assert_eq!(queue.deny(2, 40), Ok(()));
        assert_eq!(queue.deny(3, 60), Ok(()));
        assert_eq!(queue.approve(4, 20), Ok(()));
        assert_eq!(queue.apply(4, 70, || Ok(())), Ok(()));

        let recent_ids: Vec<u32> = queue.recent().iter().map(|r| r.id).collect();
        assert_eq!(recent_ids, [4, 3, 1, 2]);
        let pending_ids: Vec<u32> = queue.pending().iter().map(|r| r.id).collect();
        assert_eq!(pending_ids, [5]);

        let counts = queue.counts();
        assert_eq!(
            counts,
            EffectCounts {
                proposed: 1,
                approved: 1,
                denied: 2,
                applied: 1,
                expired: 0,
            }
        );
        assert_eq!(counts.total(), 5);
        Ok(())
    }

    #[test]
    fn audit_ring_is_bounded_and_keeps_monotonic_sequence() -> Result<(), &'static str> {
        let mut queue = EffectQueue::new();
        propose_one(&mut queue, 1, 0)?;
        assert_eq!(queue.approve(1, 1), Ok(()));
        for step in 0..(MAX_AUDIT as u64 + 8) {
            assert_eq!(
                queue.apply(1, 2 + step, || Err("retry later")),
                Err("retry later")
            );
        }
        let audit = queue.audit();
        assert_eq!(audit.len(), MAX_AUDIT);
        let first = audit.first().ok_or("audit missing")?;
        let last = audit.last().ok_or("audit missing")?;
        assert!(first.seq > 0);
        assert_eq!(last.seq, first.seq + (MAX_AUDIT as u64) - 1);
        assert_eq!(last.action, AuditAction::ApplyFailed);
        assert!(last.detail.len() <= MAX_AUDIT_DETAIL_BYTES);
        for pair in audit.windows(2) {
            if let [left, right] = pair {
                assert!(left.seq < right.seq);
            }
        }
        Ok(())
    }

    #[test]
    fn digest_label_and_hex_encode_are_deterministic() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(digest_label(b""), "fnv1a64:cbf29ce484222325");
        assert_eq!(digest_label(b"hello"), "fnv1a64:a430d84680aabd0b");
        assert_eq!(digest_label(b"hello"), digest_label(b"hello"));
        assert_ne!(digest_label(b"hello"), digest_label(b"hello!"));
        assert_eq!(digest_label(b"hello").len(), 24);
    }

    #[test]
    fn labels_cover_every_kind_state_and_action() {
        assert_eq!(write_kind("a", b"x").label(), "write_file");
        assert_eq!(draft_kind("a").label(), "draft_apply");
        assert_eq!(
            EffectKind::GrantChange {
                scope: String::from("s"),
                granted: false,
            }
            .label(),
            "grant_change"
        );
        assert_eq!(
            EffectKind::NetworkRequest {
                scope: String::from("s"),
            }
            .label(),
            "network_request"
        );
        assert_eq!(
            EffectKind::SetSetting {
                key: String::from("k"),
                value: String::from("v"),
            }
            .label(),
            "set_setting"
        );
        assert_eq!(
            EffectKind::SnapshotRestore {
                name: String::from("s1"),
            }
            .label(),
            "snapshot_restore"
        );
        assert_eq!(
            EffectKind::SnapshotRestore {
                name: String::from("s1"),
            }
            .describe(),
            "restore snapshot s1"
        );
        assert_eq!(EffectState::Proposed.label(), "proposed");
        assert_eq!(EffectState::Approved.label(), "approved");
        assert_eq!(EffectState::Denied.label(), "denied");
        assert_eq!(EffectState::Applied.label(), "applied");
        assert_eq!(EffectState::Expired.label(), "expired");
        assert_eq!(AuditAction::Proposed.label(), "proposed");
        assert_eq!(AuditAction::Approved.label(), "approved");
        assert_eq!(AuditAction::Denied.label(), "denied");
        assert_eq!(AuditAction::Applied.label(), "applied");
        assert_eq!(AuditAction::ApplyFailed.label(), "apply_failed");
        assert_eq!(AuditAction::Expired.label(), "expired");
    }
}
