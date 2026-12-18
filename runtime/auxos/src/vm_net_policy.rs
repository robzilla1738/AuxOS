//! Deterministic, bounded per-app network capability/policy for the AuxOS VM preview (V3).
//!
//! The module is `no_std` + `alloc`, contains no `unsafe` code, and never panics on caller
//! input. The global default is [`NetMode::Offline`] with deny-by-default authorization:
//! a request is allowed only while the policy is online and an unexpired, unrevoked per-app
//! grant explicitly permits the normalized host, the port, and the requested bytes/message
//! within its budget. Every grant mutation, revocation, mode change, decision, and usage
//! record is appended to a bounded in-memory audit ring.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum length in ASCII bytes of a normalized app name.
pub const MAX_APP_NAME_LEN: usize = 31;
/// Maximum length in ASCII bytes of a normalized host or wildcard host pattern.
pub const MAX_HOST_LEN: usize = 253;
/// Maximum length in ASCII bytes of one DNS-style host label.
pub const MAX_HOST_LABEL_LEN: usize = 63;
/// Maximum number of host patterns stored in one grant.
pub const MAX_HOSTS_PER_GRANT: usize = 16;
/// Maximum number of ports stored in one grant.
pub const MAX_PORTS_PER_GRANT: usize = 16;
/// Maximum number of concurrent per-app grants.
pub const MAX_GRANTS: usize = 32;
/// Maximum number of retained audit events (oldest events are dropped first).
pub const MAX_AUDIT_EVENTS: usize = 64;

/// Global network policy mode. `new()` starts in [`NetMode::Offline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    Offline,
    Online,
}

/// Result of [`NetPolicy::authorize_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    DeniedUnknownApp,
    DeniedOffline,
    DeniedNoGrant,
    DeniedHost,
    DeniedPort,
    DeniedExpired,
    DeniedBudget,
}

impl Decision {
    /// True only for [`Decision::Allowed`].
    pub fn is_allowed(self) -> bool {
        self == Decision::Allowed
    }
}

/// Errors returned by validation, grant, and usage-accounting calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    InvalidApp,
    TooManyGrants,
    InvalidHost,
    TooManyHosts,
    InvalidPort,
    TooManyPorts,
    InvalidTarget,
    UnknownApp,
    NoGrant,
    BudgetExceeded,
}

/// Per-grant byte and message budget. Both limits are inclusive caps; zero denies all use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub max_bytes: u64,
    pub max_messages: u64,
}

impl Budget {
    pub const fn new(max_bytes: u64, max_messages: u64) -> Self {
        Self {
            max_bytes,
            max_messages,
        }
    }
}

/// Scope supplied to [`NetPolicy::grant`].
///
/// `allow == false` records an explicit deny entry (authorization returns
/// [`Decision::DeniedNoGrant`]). Host patterns are exact lowercase hosts or `*.`-prefixed
/// suffix wildcards such as `*.example.com`; ports must be nonzero. The policy validates,
/// normalizes (ASCII lowercase), deduplicates, and sorts hosts and ports when granting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantScope {
    pub allow: bool,
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
}

impl GrantScope {
    /// Build a scope from borrowed host patterns and ports.
    pub fn new(allow: bool, hosts: &[&str], ports: &[u16]) -> Self {
        let mut host_list = Vec::with_capacity(hosts.len());
        for host in hosts {
            host_list.push(String::from(*host));
        }
        Self {
            allow,
            hosts: host_list,
            ports: ports.to_vec(),
        }
    }

    /// Explicit deny scope with no hosts or ports.
    pub fn deny() -> Self {
        Self {
            allow: false,
            hosts: Vec::new(),
            ports: Vec::new(),
        }
    }
}

/// Read-only grant snapshot returned by [`NetPolicy::list_grants`] for UI display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantView {
    pub app: String,
    pub allow: bool,
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
    pub expires_at_ms: Option<u64>,
    pub budget: Budget,
    pub used_bytes: u64,
    pub used_messages: u64,
}

/// Change or decision kind retained in the audit ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditKind {
    ModeChanged {
        mode: NetMode,
    },
    GrantChanged {
        app: String,
        allow: bool,
        expires_at_ms: Option<u64>,
    },
    GrantRevoked {
        app: String,
    },
    AllGrantsRevoked,
    Decision {
        app: String,
        host: String,
        port: u16,
        decision: Decision,
        bytes: u64,
    },
    UsageRecorded {
        app: String,
        bytes: u64,
    },
    UsageRejected {
        app: String,
        bytes: u64,
    },
}

/// One audit ring entry. Strings stored in events are bounded to the app/host limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub seq: u64,
    pub at_ms: Option<u64>,
    pub kind: AuditKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Grant {
    app: String,
    allow: bool,
    hosts: Vec<String>,
    ports: Vec<u16>,
    expires_at_ms: Option<u64>,
    budget: Budget,
    used_bytes: u64,
    used_messages: u64,
}

/// Bounded per-app network policy with a global mode and audit ring.
#[derive(Debug, Clone)]
pub struct NetPolicy {
    mode: NetMode,
    grants: Vec<Grant>,
    audit: VecDeque<AuditEvent>,
    audit_seq: u64,
}

impl Default for NetPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl NetPolicy {
    /// Create a policy in [`NetMode::Offline`] with no grants and an empty audit ring.
    pub fn new() -> Self {
        Self {
            mode: NetMode::Offline,
            grants: Vec::new(),
            audit: VecDeque::with_capacity(MAX_AUDIT_EVENTS),
            audit_seq: 0,
        }
    }

    /// Current global mode.
    pub fn mode(&self) -> NetMode {
        self.mode
    }

    /// Change the global mode. Leaving offline denies all requests immediately without
    /// discarding stored grants; returning online resumes unexpired grants. Audited on change.
    pub fn set_mode(&mut self, mode: NetMode) {
        if self.mode != mode {
            self.mode = mode;
            self.push_audit(None, AuditKind::ModeChanged { mode });
        }
    }

    /// Create or replace the grant for an app, validating every field before mutating state.
    ///
    /// `ttl_ms == 0` means no expiry; otherwise the grant expires at
    /// `now_ms.saturating_add(ttl_ms)` and is denied from that tick onward. Re-granting an
    /// existing app replaces its scope/budget and resets usage counters.
    pub fn grant(
        &mut self,
        app: &str,
        scope: GrantScope,
        now_ms: u64,
        ttl_ms: u64,
        budget: Budget,
    ) -> Result<(), PolicyError> {
        let app = normalize_app(app)?;
        if scope.hosts.len() > MAX_HOSTS_PER_GRANT {
            return Err(PolicyError::TooManyHosts);
        }
        if scope.ports.len() > MAX_PORTS_PER_GRANT {
            return Err(PolicyError::TooManyPorts);
        }
        let mut hosts = Vec::with_capacity(scope.hosts.len());
        for host in &scope.hosts {
            hosts.push(normalize_host(host, true)?);
        }
        hosts.sort();
        hosts.dedup();
        let mut ports = Vec::with_capacity(scope.ports.len());
        for &port in &scope.ports {
            if port == 0 {
                return Err(PolicyError::InvalidPort);
            }
            ports.push(port);
        }
        ports.sort_unstable();
        ports.dedup();
        let expires_at_ms = if ttl_ms == 0 {
            None
        } else {
            Some(now_ms.saturating_add(ttl_ms))
        };

        if let Some(existing) = self
            .grants
            .iter_mut()
            .find(|grant| grant.app.as_str() == app.as_str())
        {
            existing.allow = scope.allow;
            existing.hosts = hosts;
            existing.ports = ports;
            existing.expires_at_ms = expires_at_ms;
            existing.budget = budget;
            existing.used_bytes = 0;
            existing.used_messages = 0;
        } else {
            if self.grants.len() >= MAX_GRANTS {
                return Err(PolicyError::TooManyGrants);
            }
            self.grants.push(Grant {
                app: app.clone(),
                allow: scope.allow,
                hosts,
                ports,
                expires_at_ms,
                budget,
                used_bytes: 0,
                used_messages: 0,
            });
        }
        self.push_audit(
            Some(now_ms),
            AuditKind::GrantChanged {
                app,
                allow: scope.allow,
                expires_at_ms,
            },
        );
        Ok(())
    }

    /// Revoke an app's grant immediately. Returns `true` when a grant was removed.
    pub fn revoke(&mut self, app: &str) -> bool {
        let Ok(app) = normalize_app(app) else {
            return false;
        };
        let Some(index) = self
            .grants
            .iter()
            .position(|grant| grant.app.as_str() == app.as_str())
        else {
            return false;
        };
        self.grants.remove(index);
        self.push_audit(None, AuditKind::GrantRevoked { app });
        true
    }

    /// Revoke every grant immediately (the global mode is unchanged).
    pub fn revoke_all(&mut self) {
        self.grants.clear();
        self.push_audit(None, AuditKind::AllGrantsRevoked);
    }

    /// Authorize one request without consuming budget. Precedence:
    /// offline, unknown app, disallowed entry, expired, host, port, budget.
    ///
    /// Every call appends a bounded [`AuditKind::Decision`] event. On [`Decision::Allowed`],
    /// callers should account for the consumed request with [`NetPolicy::record_usage`].
    pub fn authorize_request(
        &mut self,
        app: &str,
        host: &str,
        port: u16,
        now_ms: u64,
        bytes: u64,
    ) -> Decision {
        let decision = self.evaluate_request(app, host, port, now_ms, bytes);
        let audit_app = match normalize_app(app) {
            Ok(value) => value,
            Err(_) => bounded_ascii(app, MAX_APP_NAME_LEN),
        };
        let audit_host = match normalize_host(host, false) {
            Ok(value) => value,
            Err(_) => bounded_ascii(host, MAX_HOST_LEN),
        };
        self.push_audit(
            Some(now_ms),
            AuditKind::Decision {
                app: audit_app,
                host: audit_host,
                port,
                decision,
                bytes,
            },
        );
        decision
    }

    /// Record one completed message and its byte count against an app's grant.
    ///
    /// Increments `used_messages` by one and `used_bytes` by `bytes`. Rejects unknown apps,
    /// disallowed grants, and any record that would exceed the byte/message budget; on error
    /// the counters are unchanged, so budgets never overrun.
    pub fn record_usage(&mut self, app: &str, bytes: u64) -> Result<(), PolicyError> {
        let Ok(app_key) = normalize_app(app) else {
            self.push_audit(
                None,
                AuditKind::UsageRejected {
                    app: bounded_ascii(app, MAX_APP_NAME_LEN),
                    bytes,
                },
            );
            return Err(PolicyError::UnknownApp);
        };
        match self.apply_usage(&app_key, bytes) {
            Ok(()) => {
                self.push_audit(
                    None,
                    AuditKind::UsageRecorded {
                        app: app_key,
                        bytes,
                    },
                );
                Ok(())
            }
            Err(error) => {
                self.push_audit(
                    None,
                    AuditKind::UsageRejected {
                        app: app_key,
                        bytes,
                    },
                );
                Err(error)
            }
        }
    }

    /// Snapshot all grants in creation order for UI display.
    pub fn list_grants(&self) -> Vec<GrantView> {
        let mut out = Vec::with_capacity(self.grants.len());
        for grant in &self.grants {
            out.push(GrantView {
                app: grant.app.clone(),
                allow: grant.allow,
                hosts: grant.hosts.clone(),
                ports: grant.ports.clone(),
                expires_at_ms: grant.expires_at_ms,
                budget: grant.budget,
                used_bytes: grant.used_bytes,
                used_messages: grant.used_messages,
            });
        }
        out
    }

    /// Snapshot the bounded audit ring, oldest event first.
    pub fn audit_events(&self) -> Vec<AuditEvent> {
        let mut out = Vec::with_capacity(self.audit.len());
        for event in &self.audit {
            out.push(event.clone());
        }
        out
    }

    fn evaluate_request(
        &self,
        app: &str,
        host: &str,
        port: u16,
        now_ms: u64,
        bytes: u64,
    ) -> Decision {
        if self.mode == NetMode::Offline {
            return Decision::DeniedOffline;
        }
        let Ok(app) = normalize_app(app) else {
            return Decision::DeniedUnknownApp;
        };
        let Some(grant) = self
            .grants
            .iter()
            .find(|grant| grant.app.as_str() == app.as_str())
        else {
            return Decision::DeniedUnknownApp;
        };
        if !grant.allow {
            return Decision::DeniedNoGrant;
        }
        if let Some(expires_at_ms) = grant.expires_at_ms {
            if now_ms >= expires_at_ms {
                return Decision::DeniedExpired;
            }
        }
        let Ok(host) = normalize_host(host, false) else {
            return Decision::DeniedHost;
        };
        if !grant
            .hosts
            .iter()
            .any(|pattern| host_matches(pattern.as_str(), host.as_str()))
        {
            return Decision::DeniedHost;
        }
        if port == 0 || !grant.ports.iter().any(|&allowed| allowed == port) {
            return Decision::DeniedPort;
        }
        if !budget_allows(grant, bytes) {
            return Decision::DeniedBudget;
        }
        Decision::Allowed
    }

    fn apply_usage(&mut self, app: &str, bytes: u64) -> Result<(), PolicyError> {
        let Some(grant) = self
            .grants
            .iter_mut()
            .find(|grant| grant.app.as_str() == app)
        else {
            return Err(PolicyError::UnknownApp);
        };
        if !grant.allow {
            return Err(PolicyError::NoGrant);
        }
        let Some(next_bytes) = grant.used_bytes.checked_add(bytes) else {
            return Err(PolicyError::BudgetExceeded);
        };
        let Some(next_messages) = grant.used_messages.checked_add(1) else {
            return Err(PolicyError::BudgetExceeded);
        };
        if next_bytes > grant.budget.max_bytes || next_messages > grant.budget.max_messages {
            return Err(PolicyError::BudgetExceeded);
        }
        grant.used_bytes = next_bytes;
        grant.used_messages = next_messages;
        Ok(())
    }

    fn push_audit(&mut self, at_ms: Option<u64>, kind: AuditKind) {
        if self.audit.len() >= MAX_AUDIT_EVENTS {
            let _ = self.audit.pop_front();
        }
        self.audit_seq = self.audit_seq.wrapping_add(1);
        self.audit.push_back(AuditEvent {
            seq: self.audit_seq,
            at_ms,
            kind,
        });
    }
}

/// Strictly parse `host:port` with optional ASCII lowercase normalization.
///
/// Rejects missing or extra colons, empty hosts, wildcard hosts, invalid host labels,
/// non-digit ports, leading-zero ports, port 0, and ports above 65535.
pub fn parse_host_port(input: &str) -> Result<(String, u16), PolicyError> {
    if input.is_empty() || input.len() > MAX_HOST_LEN + 6 || !input.is_ascii() {
        return Err(PolicyError::InvalidTarget);
    }
    let Some((host, port_text)) = input.rsplit_once(':') else {
        return Err(PolicyError::InvalidTarget);
    };
    if host.is_empty() || host.contains(':') {
        return Err(PolicyError::InvalidTarget);
    }
    if port_text.is_empty()
        || port_text.len() > 5
        || (port_text.len() > 1 && port_text.starts_with('0'))
        || !port_text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(PolicyError::InvalidPort);
    }
    let mut value: u32 = 0;
    for byte in port_text.bytes() {
        value = value * 10 + u32::from(byte - b'0');
    }
    if value == 0 || value > u32::from(u16::MAX) {
        return Err(PolicyError::InvalidPort);
    }
    let host = normalize_host(host, false)?;
    Ok((host, value as u16))
}

fn normalize_app(input: &str) -> Result<String, PolicyError> {
    if input.is_empty() || input.len() > MAX_APP_NAME_LEN || !input.is_ascii() {
        return Err(PolicyError::InvalidApp);
    }
    let mut out = String::with_capacity(input.len());
    for (index, byte) in input.bytes().enumerate() {
        let lower = byte.to_ascii_lowercase();
        let valid = if index == 0 {
            lower.is_ascii_lowercase() || lower.is_ascii_digit()
        } else {
            lower.is_ascii_lowercase()
                || lower.is_ascii_digit()
                || matches!(lower, b'.' | b'-' | b'_')
        };
        if !valid {
            return Err(PolicyError::InvalidApp);
        }
        out.push(lower as char);
    }
    Ok(out)
}

fn normalize_host(input: &str, allow_wildcard: bool) -> Result<String, PolicyError> {
    if input.is_empty() || input.len() > MAX_HOST_LEN || !input.is_ascii() {
        return Err(PolicyError::InvalidHost);
    }
    let lowered = input.to_ascii_lowercase();
    if let Some(base) = lowered.strip_prefix("*.") {
        if !allow_wildcard || !is_valid_lower_host(base) {
            return Err(PolicyError::InvalidHost);
        }
        return Ok(lowered);
    }
    if !is_valid_lower_host(lowered.as_str()) {
        return Err(PolicyError::InvalidHost);
    }
    Ok(lowered)
}

fn is_valid_lower_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return false;
    }
    let mut labels = 0usize;
    for label in host.split('.') {
        if label.is_empty() || label.len() > MAX_HOST_LABEL_LEN {
            return false;
        }
        let bytes = label.as_bytes();
        let Some(first) = bytes.first() else {
            return false;
        };
        let Some(last) = bytes.last() else {
            return false;
        };
        if *first == b'-' || *last == b'-' {
            return false;
        }
        for &byte in bytes {
            if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-') {
                return false;
            }
        }
        labels += 1;
    }
    labels > 0
}

fn host_matches(pattern: &str, host: &str) -> bool {
    if let Some(base) = pattern.strip_prefix("*.") {
        let Some(prefix) = host.strip_suffix(base) else {
            return false;
        };
        let Some(label) = prefix.strip_suffix('.') else {
            return false;
        };
        !label.is_empty()
    } else {
        pattern == host
    }
}

fn budget_allows(grant: &Grant, bytes: u64) -> bool {
    let Some(next_bytes) = grant.used_bytes.checked_add(bytes) else {
        return false;
    };
    let Some(next_messages) = grant.used_messages.checked_add(1) else {
        return false;
    };
    next_bytes <= grant.budget.max_bytes && next_messages <= grant.budget.max_messages
}

fn bounded_ascii(input: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(max_len.min(input.len()));
    for byte in input.bytes().take(max_len) {
        let ch = if byte.is_ascii_graphic() {
            byte as char
        } else {
            '?'
        };
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;

    fn allow_scope(hosts: &[&str], ports: &[u16]) -> GrantScope {
        GrantScope::new(true, hosts, ports)
    }

    #[test]
    fn default_is_offline_and_denies_everything() {
        let mut policy = NetPolicy::new();
        assert_eq!(policy.mode(), NetMode::Offline);
        assert_eq!(
            policy.authorize_request("browser", "example.com", 443, 0, 10),
            Decision::DeniedOffline
        );
        assert_eq!(
            policy.authorize_request("", "", 0, 0, 0),
            Decision::DeniedOffline
        );
        assert_eq!(
            policy.grant(
                "browser",
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                Budget::new(100, 4)
            ),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("browser", "example.com", 443, 0, 10),
            Decision::DeniedOffline
        );
        policy.set_mode(NetMode::Online);
        assert_eq!(policy.mode(), NetMode::Online);
        assert_eq!(
            policy.authorize_request("browser", "example.com", 443, 0, 10),
            Decision::Allowed
        );
        assert_eq!(
            policy.authorize_request("other", "example.com", 443, 0, 10),
            Decision::DeniedUnknownApp
        );
        policy.set_mode(NetMode::Offline);
        assert_eq!(
            policy.authorize_request("browser", "example.com", 443, 0, 10),
            Decision::DeniedOffline
        );
    }

    #[test]
    fn host_and_port_matching_normalizes_and_dedupes() {
        let mut policy = NetPolicy::new();
        policy.set_mode(NetMode::Online);
        assert_eq!(
            policy.grant(
                "Browser",
                GrantScope::new(true, &["Example.COM", "*.Wild.Example"], &[443, 80, 443]),
                10,
                0,
                Budget::new(1_000, 100)
            ),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("BROWSER", "example.com", 443, 20, 1),
            Decision::Allowed
        );
        assert_eq!(
            policy.authorize_request("browser", "EXAMPLE.com", 80, 20, 1),
            Decision::Allowed
        );
        assert_eq!(
            policy.authorize_request("browser", "wild.example", 443, 20, 1),
            Decision::DeniedHost
        );
        assert_eq!(
            policy.authorize_request("browser", "a.wild.example", 443, 20, 1),
            Decision::Allowed
        );
        assert_eq!(
            policy.authorize_request("browser", "a.b.wild.example", 443, 20, 1),
            Decision::Allowed
        );
        assert_eq!(
            policy.authorize_request("browser", "notexample.com", 443, 20, 1),
            Decision::DeniedHost
        );
        assert_eq!(
            policy.authorize_request("browser", "example.com", 22, 20, 1),
            Decision::DeniedPort
        );
        assert_eq!(
            policy.authorize_request("browser", "example.com", 0, 20, 1),
            Decision::DeniedPort
        );
        assert_eq!(
            policy.authorize_request("browser", "*.example.com", 443, 20, 1),
            Decision::DeniedHost
        );
        assert_eq!(
            policy.authorize_request("browser", "bad host", 443, 20, 1),
            Decision::DeniedHost
        );
        assert_eq!(
            policy.authorize_request("browser", "", 443, 20, 1),
            Decision::DeniedHost
        );
        assert_eq!(
            policy.authorize_request("", "example.com", 443, 20, 1),
            Decision::DeniedUnknownApp
        );
        let grants = policy.list_grants();
        assert_eq!(grants.len(), 1);
        let Some(grant) = grants.first() else {
            return;
        };
        assert_eq!(grant.app, "browser");
        assert_eq!(
            grant.hosts,
            vec![String::from("*.wild.example"), String::from("example.com")]
        );
        assert_eq!(grant.ports, vec![80, 443]);
        assert_eq!(grant.budget, Budget::new(1_000, 100));
    }

    #[test]
    fn allow_flag_false_is_denied_no_grant() {
        let mut policy = NetPolicy::new();
        policy.set_mode(NetMode::Online);
        assert_eq!(
            policy.grant("app", GrantScope::deny(), 0, 0, Budget::new(10, 10)),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 0, 1),
            Decision::DeniedNoGrant
        );
        assert_eq!(policy.record_usage("app", 1), Err(PolicyError::NoGrant));
    }

    #[test]
    fn grant_validation_is_bounded_and_atomic() {
        let mut policy = NetPolicy::new();
        let budget = Budget::new(10, 10);
        let max_app = "a".repeat(MAX_APP_NAME_LEN);
        let over_app = "a".repeat(MAX_APP_NAME_LEN + 1);
        assert_eq!(
            policy.grant(
                &max_app,
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                budget
            ),
            Ok(())
        );
        assert_eq!(
            policy.grant(
                &over_app,
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                budget
            ),
            Err(PolicyError::InvalidApp)
        );
        for bad_app in ["", " space", "bad/app", ".dot", "-dash", "_under", "é"] {
            assert_eq!(
                policy.grant(bad_app, allow_scope(&["example.com"], &[443]), 0, 0, budget),
                Err(PolicyError::InvalidApp)
            );
        }
        let invalid_hosts = [
            "",
            "*.",
            "*.*.example.com",
            "-bad.example",
            "bad-.example",
            "bad..example",
            ".example.com",
            "example.com.",
            "bad host",
            "example.com:443",
            "é.example",
            "under_score.example",
        ];
        for host in invalid_hosts {
            let scope = GrantScope {
                allow: true,
                hosts: vec![String::from(host)],
                ports: vec![443],
            };
            assert_eq!(
                policy.grant("hosttest", scope, 0, 0, budget),
                Err(PolicyError::InvalidHost)
            );
        }
        let over_host = "a".repeat(254);
        let scope = GrantScope {
            allow: true,
            hosts: vec![over_host],
            ports: vec![443],
        };
        assert_eq!(
            policy.grant("hosttest", scope, 0, 0, budget),
            Err(PolicyError::InvalidHost)
        );
        let scope = GrantScope {
            allow: true,
            hosts: vec![String::from("example.com")],
            ports: vec![443, 0],
        };
        assert_eq!(
            policy.grant("hosttest", scope, 0, 0, budget),
            Err(PolicyError::InvalidPort)
        );

        let mut max_host = String::new();
        max_host.push_str(&"a".repeat(MAX_HOST_LABEL_LEN));
        max_host.push('.');
        max_host.push_str(&"b".repeat(MAX_HOST_LABEL_LEN));
        max_host.push('.');
        max_host.push_str(&"c".repeat(MAX_HOST_LABEL_LEN));
        max_host.push('.');
        max_host.push_str(&"d".repeat(61));
        assert_eq!(max_host.len(), MAX_HOST_LEN);
        assert_eq!(
            policy.grant(
                "hosttest",
                GrantScope {
                    allow: true,
                    hosts: vec![max_host],
                    ports: vec![443],
                },
                0,
                0,
                budget
            ),
            Ok(())
        );
        let grants = policy.list_grants();
        assert_eq!(grants.len(), 2);
        assert_eq!(policy.audit_events().len(), 2);
    }

    #[test]
    fn expiry_boundaries_and_renewal() {
        let mut policy = NetPolicy::new();
        policy.set_mode(NetMode::Online);
        assert_eq!(
            policy.grant(
                "app",
                allow_scope(&["example.com"], &[443]),
                1_000,
                100,
                Budget::new(100, 10)
            ),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 1_000, 1),
            Decision::Allowed
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 1_099, 1),
            Decision::Allowed
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 1_100, 1),
            Decision::DeniedExpired
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 2_000, 1),
            Decision::DeniedExpired
        );
        assert_eq!(
            policy.grant(
                "app",
                allow_scope(&["example.com"], &[443]),
                2_000,
                50,
                Budget::new(100, 10)
            ),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 2_049, 1),
            Decision::Allowed
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 2_050, 1),
            Decision::DeniedExpired
        );
        assert_eq!(
            policy.grant(
                "app",
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                Budget::new(100, 10)
            ),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, u64::MAX, 1),
            Decision::Allowed
        );
        assert_eq!(
            policy.grant(
                "app",
                allow_scope(&["example.com"], &[443]),
                u64::MAX - 5,
                100,
                Budget::new(100, 10)
            ),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, u64::MAX - 1, 1),
            Decision::Allowed
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, u64::MAX, 1),
            Decision::DeniedExpired
        );
    }

    #[test]
    fn budget_is_never_overrun() {
        let mut policy = NetPolicy::new();
        policy.set_mode(NetMode::Online);
        assert_eq!(
            policy.grant(
                "app",
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                Budget::new(10, 2)
            ),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 0, 6),
            Decision::Allowed
        );
        assert_eq!(policy.record_usage("app", 6), Ok(()));
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 0, 5),
            Decision::DeniedBudget
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 0, 4),
            Decision::Allowed
        );
        assert_eq!(policy.record_usage("app", 4), Ok(()));
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 0, 0),
            Decision::DeniedBudget
        );
        assert_eq!(
            policy.authorize_request("app", "example.com", 443, 0, 1),
            Decision::DeniedBudget
        );
        assert_eq!(
            policy.record_usage("app", 0),
            Err(PolicyError::BudgetExceeded)
        );
        let grants = policy.list_grants();
        assert_eq!(grants.len(), 1);
        let Some(grant) = grants.first() else {
            return;
        };
        assert_eq!(grant.used_bytes, 10);
        assert_eq!(grant.used_messages, 2);

        assert_eq!(
            policy.grant(
                "big",
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                Budget::new(u64::MAX, 10)
            ),
            Ok(())
        );
        assert_eq!(policy.record_usage("big", u64::MAX), Ok(()));
        assert_eq!(
            policy.authorize_request("big", "example.com", 443, 0, 1),
            Decision::DeniedBudget
        );
        assert_eq!(
            policy.record_usage("big", 1),
            Err(PolicyError::BudgetExceeded)
        );
        assert_eq!(
            policy.grant(
                "zero",
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                Budget::new(0, 0)
            ),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("zero", "example.com", 443, 0, 0),
            Decision::DeniedBudget
        );
        assert_eq!(
            policy.record_usage("zero", 0),
            Err(PolicyError::BudgetExceeded)
        );
    }

    #[test]
    fn revocation_is_immediate_and_audited() {
        let mut policy = NetPolicy::new();
        policy.set_mode(NetMode::Online);
        assert_eq!(
            policy.grant(
                "Browser",
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                Budget::new(100, 10)
            ),
            Ok(())
        );
        assert_eq!(
            policy.grant(
                "notes",
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                Budget::new(100, 10)
            ),
            Ok(())
        );
        assert_eq!(
            policy.authorize_request("browser", "example.com", 443, 0, 1),
            Decision::Allowed
        );
        assert!(policy.revoke("BROWSER"));
        assert_eq!(
            policy.authorize_request("browser", "example.com", 443, 0, 1),
            Decision::DeniedUnknownApp
        );
        assert!(!policy.revoke("browser"));
        assert!(!policy.revoke("bad/app"));
        assert_eq!(policy.list_grants().len(), 1);
        policy.revoke_all();
        assert!(policy.list_grants().is_empty());
        assert_eq!(
            policy.authorize_request("notes", "example.com", 443, 0, 1),
            Decision::DeniedUnknownApp
        );
        let events = policy.audit_events();
        let mut saw_grant_revoked = false;
        let mut saw_all_revoked = false;
        let mut saw_allowed = false;
        for event in &events {
            if let AuditKind::GrantRevoked { app } = &event.kind {
                if app.as_str() == "browser" {
                    saw_grant_revoked = true;
                }
            }
            if matches!(event.kind, AuditKind::AllGrantsRevoked) {
                saw_all_revoked = true;
            }
            if matches!(
                event.kind,
                AuditKind::Decision {
                    decision: Decision::Allowed,
                    ..
                }
            ) {
                saw_allowed = true;
            }
        }
        assert!(saw_grant_revoked && saw_all_revoked && saw_allowed);
    }

    #[test]
    fn strict_host_port_parsing() {
        assert_eq!(
            parse_host_port("Example.COM:443"),
            Ok((String::from("example.com"), 443))
        );
        assert_eq!(
            parse_host_port("a.b.example:65535"),
            Ok((String::from("a.b.example"), 65535))
        );
        assert_eq!(
            parse_host_port("example.com"),
            Err(PolicyError::InvalidTarget)
        );
        assert_eq!(parse_host_port(""), Err(PolicyError::InvalidTarget));
        assert_eq!(parse_host_port(":443"), Err(PolicyError::InvalidTarget));
        assert_eq!(parse_host_port("a:b:443"), Err(PolicyError::InvalidTarget));
        assert_eq!(
            parse_host_port("example.com:"),
            Err(PolicyError::InvalidPort)
        );
        assert_eq!(
            parse_host_port("example.com:0"),
            Err(PolicyError::InvalidPort)
        );
        assert_eq!(
            parse_host_port("example.com:080"),
            Err(PolicyError::InvalidPort)
        );
        assert_eq!(
            parse_host_port("example.com:65536"),
            Err(PolicyError::InvalidPort)
        );
        assert_eq!(
            parse_host_port("example.com:+80"),
            Err(PolicyError::InvalidPort)
        );
        assert_eq!(
            parse_host_port("example.com:http"),
            Err(PolicyError::InvalidPort)
        );
        assert_eq!(
            parse_host_port("*.example.com:443"),
            Err(PolicyError::InvalidHost)
        );
        assert_eq!(
            parse_host_port("bad host:443"),
            Err(PolicyError::InvalidHost)
        );
    }

    #[test]
    fn audit_ring_is_bounded_and_ordered() {
        let mut policy = NetPolicy::new();
        policy.set_mode(NetMode::Online);
        assert_eq!(
            policy.grant(
                "app",
                allow_scope(&["example.com"], &[443]),
                1,
                0,
                Budget::new(1_000, 10_000)
            ),
            Ok(())
        );
        let iterations = MAX_AUDIT_EVENTS * 2;
        for i in 0..iterations {
            let _ = policy.authorize_request("app", "example.com", 443, i as u64, 1);
        }
        let events = policy.audit_events();
        assert_eq!(events.len(), MAX_AUDIT_EVENTS);
        let mut previous_seq = 0u64;
        let mut monotonic = true;
        for event in &events {
            if event.seq <= previous_seq {
                monotonic = false;
            }
            previous_seq = event.seq;
        }
        assert!(monotonic);
        let Some(last) = events.last() else {
            return;
        };
        assert_eq!(last.at_ms, Some((iterations - 1) as u64));
        assert!(matches!(
            last.kind,
            AuditKind::Decision {
                decision: Decision::Allowed,
                ..
            }
        ));
        let Some(first) = events.first() else {
            return;
        };
        assert_eq!(first.seq, last.seq - (MAX_AUDIT_EVENTS as u64 - 1));

        let oversized = "A".repeat(10_000);
        assert_eq!(
            policy.authorize_request("app", &oversized, 443, 1, 1),
            Decision::DeniedHost
        );
        let events = policy.audit_events();
        let Some(event) = events.last() else {
            return;
        };
        if let AuditKind::Decision { host, .. } = &event.kind {
            assert!(host.len() <= MAX_HOST_LEN);
        } else {
            assert!(false);
        }
    }

    #[test]
    fn regrant_replaces_and_resets_usage() {
        let mut policy = NetPolicy::new();
        policy.set_mode(NetMode::Online);
        assert_eq!(
            policy.grant(
                "app",
                allow_scope(&["a.example.com"], &[443]),
                0,
                0,
                Budget::new(10, 2)
            ),
            Ok(())
        );
        assert_eq!(policy.record_usage("app", 8), Ok(()));
        assert_eq!(
            policy.authorize_request("app", "a.example.com", 443, 0, 8),
            Decision::DeniedBudget
        );
        assert_eq!(
            policy.grant(
                "APP",
                allow_scope(&["b.example.com"], &[80]),
                5,
                0,
                Budget::new(10, 2)
            ),
            Ok(())
        );
        let grants = policy.list_grants();
        assert_eq!(grants.len(), 1);
        let Some(grant) = grants.first() else {
            return;
        };
        assert_eq!(grant.app, "app");
        assert_eq!(grant.hosts, vec![String::from("b.example.com")]);
        assert_eq!(grant.ports, vec![80]);
        assert_eq!(grant.used_bytes, 0);
        assert_eq!(grant.used_messages, 0);
        assert_eq!(
            policy.authorize_request("app", "a.example.com", 443, 5, 8),
            Decision::DeniedHost
        );
        assert_eq!(
            policy.authorize_request("app", "b.example.com", 80, 5, 8),
            Decision::Allowed
        );
    }

    #[test]
    fn capacity_and_scope_bounds() {
        let mut policy = NetPolicy::new();
        for i in 0..MAX_GRANTS {
            let app = format!("app{i}");
            assert_eq!(
                policy.grant(
                    &app,
                    allow_scope(&["example.com"], &[443]),
                    0,
                    0,
                    Budget::new(1, 1)
                ),
                Ok(())
            );
        }
        assert_eq!(
            policy.grant(
                "overflow",
                allow_scope(&["example.com"], &[443]),
                0,
                0,
                Budget::new(1, 1)
            ),
            Err(PolicyError::TooManyGrants)
        );
        assert_eq!(
            policy.grant(
                "app0",
                allow_scope(&["other.example"], &[80]),
                0,
                0,
                Budget::new(1, 1)
            ),
            Ok(())
        );
        assert_eq!(policy.list_grants().len(), MAX_GRANTS);

        let mut many_hosts = Vec::new();
        for i in 0..=MAX_HOSTS_PER_GRANT {
            many_hosts.push(format!("h{i}.example"));
        }
        let scope = GrantScope {
            allow: true,
            hosts: many_hosts,
            ports: vec![443],
        };
        assert_eq!(
            policy.grant("newapp", scope, 0, 0, Budget::new(1, 1)),
            Err(PolicyError::TooManyHosts)
        );
        let scope = GrantScope {
            allow: true,
            hosts: vec![String::from("example.com")],
            ports: vec![443; MAX_PORTS_PER_GRANT + 1],
        };
        assert_eq!(
            policy.grant("newapp", scope, 0, 0, Budget::new(1, 1)),
            Err(PolicyError::TooManyPorts)
        );
        assert_eq!(policy.list_grants().len(), MAX_GRANTS);
    }

    #[test]
    fn decision_helper_and_default_impl() {
        assert!(Decision::Allowed.is_allowed());
        assert!(!Decision::DeniedBudget.is_allowed());
        let policy = NetPolicy::default();
        assert_eq!(policy.mode(), NetMode::Offline);
        assert!(policy.list_grants().is_empty());
        assert!(policy.audit_events().is_empty());
    }
}
