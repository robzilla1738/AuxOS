//! Bounded, deterministic service supervisor model for the VM preview.
//!
//! Parses on-disk service/app manifests (a strict line-based `key=value`
//! format) and tracks a fixed number of services through start, exit, restart
//! backoff, stop, and failure transitions. Every transition is recorded in a
//! bounded audit ring with caller-supplied monotonic timestamps.
//!
//! The module is `no_std` + `alloc`, contains no unsafe code, never panics on
//! untrusted manifest text, and uses fixed bounds for all collections and
//! loops. It performs no I/O and launches no processes: callers report process
//! starts with [`Supervisor::on_started`] and exits with
//! [`Supervisor::on_exit`].

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Maximum number of services the supervisor can register.
pub(crate) const MAX_SERVICES: usize = 8;
/// Maximum number of audit events retained in the ring.
pub(crate) const MAX_EVENTS: usize = 32;
/// Maximum service name length in ASCII bytes.
pub(crate) const MAX_NAME_LEN: usize = 32;
/// Maximum ELF path length in ASCII bytes.
pub(crate) const MAX_ELF_LEN: usize = 128;
/// Maximum capability tokens per manifest.
pub(crate) const MAX_CAPS: usize = 8;
/// Maximum grant tokens per manifest.
pub(crate) const MAX_GRANTS: usize = 8;
/// Maximum length of one capability token in ASCII bytes.
pub(crate) const MAX_CAP_LEN: usize = 32;
/// Maximum length of one grant token in ASCII bytes.
pub(crate) const MAX_GRANT_LEN: usize = 64;
/// Maximum manifest size in bytes.
pub(crate) const MAX_MANIFEST_BYTES: usize = 2048;
/// Maximum number of lines (including blank/comment lines) in a manifest.
pub(crate) const MAX_MANIFEST_LINES: usize = 64;
/// Maximum length of one manifest line in bytes.
pub(crate) const MAX_LINE_LEN: usize = 192;
/// Largest allowed `max_restarts` value.
pub(crate) const MAX_RESTARTS: u32 = 32;
/// First automatic restart delay in milliseconds.
pub(crate) const BACKOFF_BASE_MS: u64 = 500;
/// Upper bound on automatic restart delay in milliseconds.
pub(crate) const BACKOFF_MAX_MS: u64 = 30_000;

/// Restart behavior after a process exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartPolicy {
    Never,
    OnFailure,
    Always,
}

/// Why a manifest was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManifestError {
    TooLarge,
    TooManyLines,
    LineTooLong,
    MalformedLine,
    UnknownKey,
    DuplicateKey,
    MissingField(&'static str),
    InvalidName,
    InvalidElf,
    InvalidCaps,
    InvalidGrants,
    InvalidRestart,
    InvalidMaxRestarts,
}

impl ManifestError {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "manifest exceeds size limit",
            Self::TooManyLines => "manifest exceeds line limit",
            Self::LineTooLong => "manifest line exceeds length limit",
            Self::MalformedLine => "manifest line is not key=value",
            Self::UnknownKey => "manifest has an unknown key",
            Self::DuplicateKey => "manifest repeats a key",
            Self::MissingField(field) => match field {
                "name" => "manifest is missing name",
                "elf" => "manifest is missing elf",
                _ => "manifest is missing a required field",
            },
            Self::InvalidName => "invalid service name",
            Self::InvalidElf => "invalid ELF path",
            Self::InvalidCaps => "invalid capability list",
            Self::InvalidGrants => "invalid grant list",
            Self::InvalidRestart => "invalid restart policy",
            Self::InvalidMaxRestarts => "invalid max_restarts value",
        }
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated, immutable service definition parsed from manifest text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceManifest {
    name: String,
    elf: String,
    caps: Vec<String>,
    grants: Vec<String>,
    restart: RestartPolicy,
    max_restarts: u32,
}

impl ServiceManifest {
    /// Parse a manifest from line-based `key=value` text.
    ///
    /// Blank lines and `#` comment lines are ignored. Required keys are
    /// `name` and `elf`; optional keys are `caps`, `grants`, `restart`
    /// (default [`RestartPolicy::Never`]), and `max_restarts` (default `3`).
    pub(crate) fn parse(input: &str) -> Result<Self, ManifestError> {
        if input.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge);
        }
        let mut name: Option<String> = None;
        let mut elf: Option<String> = None;
        let mut caps: Option<Vec<String>> = None;
        let mut grants: Option<Vec<String>> = None;
        let mut restart: Option<RestartPolicy> = None;
        let mut max_restarts: Option<u32> = None;

        let mut line_count = 0usize;
        for raw in input.split('\n') {
            line_count += 1;
            if line_count > MAX_MANIFEST_LINES {
                return Err(ManifestError::TooManyLines);
            }
            if raw.len() > MAX_LINE_LEN {
                return Err(ManifestError::LineTooLong);
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key_raw, value_raw)) = line.split_once('=') else {
                return Err(ManifestError::MalformedLine);
            };
            let key = key_raw.trim();
            let value = value_raw.trim();
            if key.is_empty() || value.is_empty() {
                return Err(ManifestError::MalformedLine);
            }
            match key {
                "name" => {
                    if name.is_some() {
                        return Err(ManifestError::DuplicateKey);
                    }
                    name = Some(parse_name(value)?);
                }
                "elf" => {
                    if elf.is_some() {
                        return Err(ManifestError::DuplicateKey);
                    }
                    elf = Some(parse_elf(value)?);
                }
                "caps" => {
                    if caps.is_some() {
                        return Err(ManifestError::DuplicateKey);
                    }
                    caps = Some(parse_caps(value)?);
                }
                "grants" => {
                    if grants.is_some() {
                        return Err(ManifestError::DuplicateKey);
                    }
                    grants = Some(parse_grants(value)?);
                }
                "restart" => {
                    if restart.is_some() {
                        return Err(ManifestError::DuplicateKey);
                    }
                    restart = Some(match value {
                        "never" => RestartPolicy::Never,
                        "on_failure" => RestartPolicy::OnFailure,
                        "always" => RestartPolicy::Always,
                        _ => return Err(ManifestError::InvalidRestart),
                    });
                }
                "max_restarts" => {
                    if max_restarts.is_some() {
                        return Err(ManifestError::DuplicateKey);
                    }
                    max_restarts = Some(parse_max_restarts(value)?);
                }
                _ => return Err(ManifestError::UnknownKey),
            }
        }

        let Some(name) = name else {
            return Err(ManifestError::MissingField("name"));
        };
        let Some(elf) = elf else {
            return Err(ManifestError::MissingField("elf"));
        };
        Ok(Self {
            name,
            elf,
            caps: caps.unwrap_or_default(),
            grants: grants.unwrap_or_default(),
            restart: restart.unwrap_or(RestartPolicy::Never),
            max_restarts: max_restarts.unwrap_or(3),
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn elf(&self) -> &str {
        &self.elf
    }

    pub(crate) fn caps(&self) -> &[String] {
        &self.caps
    }

    pub(crate) fn grants(&self) -> &[String] {
        &self.grants
    }

    pub(crate) fn restart(&self) -> RestartPolicy {
        self.restart
    }

    pub(crate) fn max_restarts(&self) -> u32 {
        self.max_restarts
    }
}

fn parse_name(value: &str) -> Result<String, ManifestError> {
    if value.is_empty() || value.len() > MAX_NAME_LEN {
        return Err(ManifestError::InvalidName);
    }
    for (index, &byte) in value.as_bytes().iter().enumerate() {
        let valid =
            byte.is_ascii_alphanumeric() || (index > 0 && matches!(byte, b'-' | b'_' | b'.'));
        if !valid {
            return Err(ManifestError::InvalidName);
        }
    }
    Ok(String::from(value))
}

fn parse_elf(value: &str) -> Result<String, ManifestError> {
    if value.is_empty() || value.len() > MAX_ELF_LEN {
        return Err(ManifestError::InvalidElf);
    }
    if value.starts_with('/') || value.ends_with('/') {
        return Err(ManifestError::InvalidElf);
    }
    for &byte in value.as_bytes() {
        let valid = byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-');
        if !valid {
            return Err(ManifestError::InvalidElf);
        }
    }
    for segment in value.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ManifestError::InvalidElf);
        }
    }
    let Some(file_name) = value.rsplit('/').next() else {
        return Err(ManifestError::InvalidElf);
    };
    if file_name.len() <= 4 || !file_name.ends_with(".elf") {
        return Err(ManifestError::InvalidElf);
    }
    Ok(String::from(value))
}

fn parse_caps(value: &str) -> Result<Vec<String>, ManifestError> {
    parse_token_list(
        value,
        MAX_CAPS,
        MAX_CAP_LEN,
        false,
        ManifestError::InvalidCaps,
    )
}

fn parse_grants(value: &str) -> Result<Vec<String>, ManifestError> {
    parse_token_list(
        value,
        MAX_GRANTS,
        MAX_GRANT_LEN,
        true,
        ManifestError::InvalidGrants,
    )
}

fn parse_token_list(
    value: &str,
    max_items: usize,
    max_len: usize,
    allow_grant_punct: bool,
    error: ManifestError,
) -> Result<Vec<String>, ManifestError> {
    let mut tokens: Vec<String> = Vec::new();
    for token in value.split(',') {
        if token.is_empty() || token.len() > max_len || tokens.len() >= max_items {
            return Err(error);
        }
        for &byte in token.as_bytes() {
            let valid = byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'-')
                || (allow_grant_punct && matches!(byte, b':' | b'/' | b'@'));
            if !valid {
                return Err(error);
            }
        }
        if tokens.iter().any(|existing| existing == token) {
            return Err(error);
        }
        tokens.push(String::from(token));
    }
    Ok(tokens)
}

fn parse_max_restarts(value: &str) -> Result<u32, ManifestError> {
    if value.is_empty() || value.len() > 10 {
        return Err(ManifestError::InvalidMaxRestarts);
    }
    let mut total: u32 = 0;
    for &byte in value.as_bytes() {
        if !byte.is_ascii_digit() {
            return Err(ManifestError::InvalidMaxRestarts);
        }
        let digit = u32::from(byte - b'0');
        let next = total
            .checked_mul(10)
            .and_then(|value| value.checked_add(digit))
            .ok_or(ManifestError::InvalidMaxRestarts)?;
        if next > MAX_RESTARTS {
            return Err(ManifestError::InvalidMaxRestarts);
        }
        total = next;
    }
    Ok(total)
}

/// Lifecycle state of a supervised service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceState {
    Stopped,
    Starting,
    Running { pid: Option<u32>, since_ms: u64 },
    Backoff { until_ms: u64, attempts: u32 },
    Failed,
    Stopping,
}

/// Result of [`Supervisor::register`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterError {
    Capacity,
    DuplicateName,
}

/// Result of [`Supervisor::start`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartDecision {
    Started,
    AlreadyActive,
    BackingOff { until_ms: u64 },
    Stopping,
    NotFound,
}

/// Result of [`Supervisor::stop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopDecision {
    /// An active service moved to [`ServiceState::Stopping`].
    Requested,
    /// A backing-off or failed service was reset to [`ServiceState::Stopped`].
    Stopped,
    AlreadyStopped,
    AlreadyStopping,
    NotFound,
}

/// Result of [`Supervisor::on_exit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitDecision {
    /// The service settled in [`ServiceState::Stopped`] with no restart.
    Stopped,
    /// The service entered [`ServiceState::Backoff`] and should be spawned
    /// again when `until_ms` is reached.
    Restart {
        delay_ms: u64,
        attempt: u32,
    },
    /// The restart budget was exhausted; the service is [`ServiceState::Failed`].
    Failed,
    /// The service was not in a running/starting/stopping state.
    InvalidState,
    NotFound,
}

/// Kind of lifecycle transition recorded in the audit ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventKind {
    Started,
    Stopped,
    Exited { status: i32 },
    Restarted { attempt: u32 },
    Failed,
}

/// One timestamped audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceEvent {
    pub at_ms: u64,
    pub service: String,
    pub kind: EventKind,
}

/// Read-only view of a registered service for UI rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceSnapshot {
    pub name: String,
    pub elf: String,
    pub state: ServiceState,
    pub restart_count: u32,
    pub max_restarts: u32,
    pub restart: RestartPolicy,
    pub caps: Vec<String>,
    pub grants: Vec<String>,
}

#[derive(Debug)]
struct ServiceEntry {
    manifest: ServiceManifest,
    state: ServiceState,
    restart_count: u32,
}

/// Fixed-capacity deterministic service supervisor.
#[derive(Debug)]
pub(crate) struct Supervisor {
    entries: Vec<ServiceEntry>,
    events: VecDeque<ServiceEvent>,
}

impl Supervisor {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::with_capacity(MAX_SERVICES),
            events: VecDeque::with_capacity(MAX_EVENTS),
        }
    }

    /// Register a parsed manifest. Rejects duplicates and overflow of the
    /// fixed capacity; the manifest itself is already validated.
    pub(crate) fn register(&mut self, manifest: ServiceManifest) -> Result<(), RegisterError> {
        if self.entries.len() >= MAX_SERVICES {
            return Err(RegisterError::Capacity);
        }
        if self
            .entries
            .iter()
            .any(|entry| entry.manifest.name == manifest.name)
        {
            return Err(RegisterError::DuplicateName);
        }
        self.entries.push(ServiceEntry {
            manifest,
            state: ServiceState::Stopped,
            restart_count: 0,
        });
        Ok(())
    }

    /// Request a start. Allowed from `Stopped` or `Failed`; a manual start
    /// resets the restart counter for the new run window.
    pub(crate) fn start(&mut self, name: &str, now_ms: u64) -> StartDecision {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.manifest.name == name)
        else {
            return StartDecision::NotFound;
        };
        match entry.state {
            ServiceState::Stopped | ServiceState::Failed => {
                entry.restart_count = 0;
                entry.state = ServiceState::Starting;
                push_event(
                    &mut self.events,
                    now_ms,
                    &entry.manifest.name,
                    EventKind::Started,
                );
                StartDecision::Started
            }
            ServiceState::Starting | ServiceState::Running { .. } => StartDecision::AlreadyActive,
            ServiceState::Backoff { until_ms, .. } => StartDecision::BackingOff { until_ms },
            ServiceState::Stopping => StartDecision::Stopping,
        }
    }

    /// Confirm that the process for a `Starting` service was spawned.
    pub(crate) fn on_started(&mut self, name: &str, pid: Option<u32>, now_ms: u64) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.manifest.name == name)
        else {
            return false;
        };
        if entry.state != ServiceState::Starting {
            return false;
        }
        entry.state = ServiceState::Running {
            pid,
            since_ms: now_ms,
        };
        true
    }

    /// Report that a process exited with `status` (`0` is success).
    ///
    /// Applies the manifest restart policy and exponential backoff. On
    /// `Restart`, the service enters `Backoff`; [`Supervisor::tick`] moves it
    /// back to `Starting` once the delay elapses.
    pub(crate) fn on_exit(&mut self, name: &str, status: i32, now_ms: u64) -> ExitDecision {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.manifest.name == name)
        else {
            return ExitDecision::NotFound;
        };
        match entry.state {
            ServiceState::Starting | ServiceState::Running { .. } => {}
            ServiceState::Stopping => {
                entry.state = ServiceState::Stopped;
                push_event(
                    &mut self.events,
                    now_ms,
                    &entry.manifest.name,
                    EventKind::Exited { status },
                );
                push_event(
                    &mut self.events,
                    now_ms,
                    &entry.manifest.name,
                    EventKind::Stopped,
                );
                return ExitDecision::Stopped;
            }
            ServiceState::Stopped | ServiceState::Backoff { .. } | ServiceState::Failed => {
                return ExitDecision::InvalidState;
            }
        }
        push_event(
            &mut self.events,
            now_ms,
            &entry.manifest.name,
            EventKind::Exited { status },
        );

        let should_restart = match entry.manifest.restart {
            RestartPolicy::Never => false,
            RestartPolicy::OnFailure => status != 0,
            RestartPolicy::Always => true,
        };
        if !should_restart {
            entry.state = ServiceState::Stopped;
            push_event(
                &mut self.events,
                now_ms,
                &entry.manifest.name,
                EventKind::Stopped,
            );
            return ExitDecision::Stopped;
        }
        if entry.restart_count >= entry.manifest.max_restarts {
            entry.state = ServiceState::Failed;
            push_event(
                &mut self.events,
                now_ms,
                &entry.manifest.name,
                EventKind::Failed,
            );
            return ExitDecision::Failed;
        }
        entry.restart_count += 1;
        let attempt = entry.restart_count;
        let delay_ms = backoff_delay(attempt);
        entry.state = ServiceState::Backoff {
            until_ms: now_ms.saturating_add(delay_ms),
            attempts: attempt,
        };
        ExitDecision::Restart { delay_ms, attempt }
    }

    /// Request stop. Active services move to `Stopping` and settle in `Stopped`
    /// when their exit is reported; backing-off or failed services stop
    /// immediately.
    pub(crate) fn stop(&mut self, name: &str, now_ms: u64) -> StopDecision {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.manifest.name == name)
        else {
            return StopDecision::NotFound;
        };
        match entry.state {
            ServiceState::Stopped => StopDecision::AlreadyStopped,
            ServiceState::Stopping => StopDecision::AlreadyStopping,
            ServiceState::Starting | ServiceState::Running { .. } => {
                entry.state = ServiceState::Stopping;
                StopDecision::Requested
            }
            ServiceState::Backoff { .. } | ServiceState::Failed => {
                entry.state = ServiceState::Stopped;
                push_event(
                    &mut self.events,
                    now_ms,
                    &entry.manifest.name,
                    EventKind::Stopped,
                );
                StopDecision::Stopped
            }
        }
    }

    /// Advance backoff timers to `now_ms`. Returns the names of services whose
    /// backoff expired and that are now `Starting` (ready to be spawned again),
    /// in registration order. A timestamp earlier than `until_ms` does nothing.
    pub(crate) fn tick(&mut self, now_ms: u64) -> Vec<String> {
        let mut started = Vec::new();
        for entry in self.entries.iter_mut() {
            if let ServiceState::Backoff { until_ms, attempts } = entry.state {
                if now_ms >= until_ms {
                    entry.state = ServiceState::Starting;
                    push_event(
                        &mut self.events,
                        now_ms,
                        &entry.manifest.name,
                        EventKind::Restarted { attempt: attempts },
                    );
                    started.push(entry.manifest.name.clone());
                }
            }
        }
        started
    }

    /// Snapshot all registered services in registration order.
    pub(crate) fn snapshot(&self) -> Vec<ServiceSnapshot> {
        self.entries
            .iter()
            .map(|entry| ServiceSnapshot {
                name: entry.manifest.name.clone(),
                elf: entry.manifest.elf.clone(),
                state: entry.state,
                restart_count: entry.restart_count,
                max_restarts: entry.manifest.max_restarts,
                restart: entry.manifest.restart,
                caps: entry.manifest.caps.clone(),
                grants: entry.manifest.grants.clone(),
            })
            .collect()
    }

    /// Bounded audit ring, oldest event first.
    pub(crate) fn events(&self) -> &VecDeque<ServiceEvent> {
        &self.events
    }

    /// Look up one registered service without cloning its lists.
    pub(crate) fn get(&self, name: &str) -> Option<ServiceSnapshot> {
        self.entries
            .iter()
            .find(|entry| entry.manifest.name == name)
            .map(|entry| ServiceSnapshot {
                name: entry.manifest.name.clone(),
                elf: entry.manifest.elf.clone(),
                state: entry.state,
                restart_count: entry.restart_count,
                max_restarts: entry.manifest.max_restarts,
                restart: entry.manifest.restart,
                caps: entry.manifest.caps.clone(),
                grants: entry.manifest.grants.clone(),
            })
    }
}

fn backoff_delay(attempt: u32) -> u64 {
    let exponent = if attempt == 0 { 0 } else { attempt - 1 }.min(16);
    let factor = 1u64 << exponent;
    let delay = BACKOFF_BASE_MS.saturating_mul(factor);
    if delay > BACKOFF_MAX_MS {
        BACKOFF_MAX_MS
    } else {
        delay
    }
}

fn push_event(events: &mut VecDeque<ServiceEvent>, at_ms: u64, service: &str, kind: EventKind) {
    if events.len() >= MAX_EVENTS {
        let _ = events.pop_front();
    }
    events.push_back(ServiceEvent {
        at_ms,
        service: String::from(service),
        kind,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    const BASIC: &str =
        "# sample service\nname=notes\nelf=apps/notes.elf\ncaps=storage.read,storage.write\n";
    const RESTARTING: &str =
        "name=agent\nelf=apps/agent.elf\ncaps=net.client\nrestart=on_failure\nmax_restarts=3\n";

    fn manifest(text: &str) -> Result<ServiceManifest, ManifestError> {
        ServiceManifest::parse(text)
    }

    fn state_of(sup: &Supervisor, name: &str) -> Option<ServiceState> {
        sup.get(name).map(|snapshot| snapshot.state)
    }

    #[test]
    fn parse_valid_manifest_with_defaults_and_comments() -> Result<(), ManifestError> {
        let parsed = manifest("# comment\r\n\r\nname = notes \r\nelf=apps/notes.elf\r\ncaps=storage.read,storage.write\r\ngrants=storage.write:/data\r\n")?;
        assert_eq!(parsed.name(), "notes");
        assert_eq!(parsed.elf(), "apps/notes.elf");
        assert_eq!(
            parsed.caps(),
            &[String::from("storage.read"), String::from("storage.write")]
        );
        assert_eq!(parsed.grants(), &[String::from("storage.write:/data")]);
        assert_eq!(parsed.restart(), RestartPolicy::Never);
        assert_eq!(parsed.max_restarts(), 3);
        Ok(())
    }

    #[test]
    fn parse_full_manifest() -> Result<(), ManifestError> {
        let parsed = manifest(RESTARTING)?;
        assert_eq!(parsed.name(), "agent");
        assert_eq!(parsed.restart(), RestartPolicy::OnFailure);
        assert_eq!(parsed.max_restarts(), 3);
        let always = manifest("name=web\nelf=apps/web.elf\nrestart=always\nmax_restarts=0\n")?;
        assert_eq!(always.restart(), RestartPolicy::Always);
        assert_eq!(always.max_restarts(), 0);
        assert!(always.caps().is_empty());
        Ok(())
    }

    #[test]
    fn parse_rejects_malformed_and_unknown_input() {
        assert_eq!(
            ServiceManifest::parse(""),
            Err(ManifestError::MissingField("name"))
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\n"),
            Err(ManifestError::MissingField("elf"))
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\nelf=apps/n.elf\nbogus=1\n"),
            Err(ManifestError::UnknownKey)
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\nname=other\nelf=apps/n.elf\n"),
            Err(ManifestError::DuplicateKey)
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\nelf=apps/n.elf\ncaps=a\ncaps=b\n"),
            Err(ManifestError::DuplicateKey)
        );
        assert_eq!(
            ServiceManifest::parse("noequals\n"),
            Err(ManifestError::MalformedLine)
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\nelf=apps/n.elf\nrestart=sometimes\n"),
            Err(ManifestError::InvalidRestart)
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\nelf=apps/n.elf\nmax_restarts=33\n"),
            Err(ManifestError::InvalidMaxRestarts)
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\nelf=apps/n.elf\nmax_restarts=-1\n"),
            Err(ManifestError::InvalidMaxRestarts)
        );
        assert_eq!(
            ServiceManifest::parse(
                "name=notes\nelf=apps/n.elf\nmax_restarts=99999999999999999999\n"
            ),
            Err(ManifestError::InvalidMaxRestarts)
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\nelf=apps/n.elf\ncaps=storage.read,\n"),
            Err(ManifestError::InvalidCaps)
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\nelf=apps/n.elf\ncaps=a,a\n"),
            Err(ManifestError::InvalidCaps)
        );
        assert_eq!(
            ServiceManifest::parse("name=notes\nelf=apps/n.elf\ngrants=a;b\n"),
            Err(ManifestError::InvalidGrants)
        );
    }

    #[test]
    fn parse_rejects_unsafe_names_paths_and_oversized_input() {
        let long_name = "a".repeat(MAX_NAME_LEN + 1);
        assert_eq!(
            ServiceManifest::parse(&format!("name={long_name}\nelf=a.elf\n")),
            Err(ManifestError::InvalidName)
        );
        assert_eq!(
            ServiceManifest::parse("name=-bad\nelf=a.elf\n"),
            Err(ManifestError::InvalidName)
        );
        assert_eq!(
            ServiceManifest::parse("name=bad name\nelf=a.elf\n"),
            Err(ManifestError::InvalidName)
        );
        let long_elf = format!("apps/{}.elf", "x".repeat(MAX_ELF_LEN));
        assert_eq!(
            ServiceManifest::parse(&format!("name=ok\nelf={long_elf}\n")),
            Err(ManifestError::InvalidElf)
        );
        for bad_elf in [
            "/apps/a.elf",
            "apps/../a.elf",
            "apps/a.bin",
            "apps/./a.elf",
            "apps//a.elf",
            ".elf",
            "apps/a.elf/",
        ] {
            let text = format!("name=ok\nelf={bad_elf}\n");
            assert_eq!(
                ServiceManifest::parse(&text),
                Err(ManifestError::InvalidElf),
                "{bad_elf}"
            );
        }
        let caps: Vec<String> = (0..MAX_CAPS + 1).map(|i| format!("cap{i}")).collect();
        assert_eq!(
            ServiceManifest::parse(&format!("name=ok\nelf=a.elf\ncaps={}\n", caps.join(","))),
            Err(ManifestError::InvalidCaps)
        );
        let oversized = format!("name=ok\nelf=a.elf\n#{}", "x".repeat(MAX_MANIFEST_BYTES));
        assert_eq!(
            ServiceManifest::parse(&oversized),
            Err(ManifestError::TooLarge)
        );
        let many_lines = String::from("name=ok\nelf=a.elf\n") + &"\n".repeat(MAX_MANIFEST_LINES);
        assert_eq!(
            ServiceManifest::parse(&many_lines),
            Err(ManifestError::TooManyLines)
        );
        let long_line = format!("name=ok\nelf=a.elf\n#{}", "x".repeat(MAX_LINE_LEN));
        assert_eq!(
            ServiceManifest::parse(&long_line),
            Err(ManifestError::LineTooLong)
        );
    }

    #[test]
    fn lifecycle_start_run_exit_stop() -> Result<(), ManifestError> {
        let mut sup = Supervisor::new();
        assert_eq!(sup.register(manifest(BASIC)?), Ok(()));
        assert_eq!(
            sup.register(manifest(BASIC)?),
            Err(RegisterError::DuplicateName)
        );
        assert_eq!(sup.start("missing", 0), StartDecision::NotFound);
        assert_eq!(sup.start("notes", 100), StartDecision::Started);
        assert_eq!(sup.start("notes", 110), StartDecision::AlreadyActive);
        assert!(sup.on_started("notes", Some(42), 120));
        assert!(!sup.on_started("notes", Some(43), 130));
        assert_eq!(
            state_of(&sup, "notes"),
            Some(ServiceState::Running {
                pid: Some(42),
                since_ms: 120
            })
        );
        assert_eq!(sup.stop("notes", 200), StopDecision::Requested);
        assert_eq!(sup.stop("notes", 201), StopDecision::AlreadyStopping);
        assert_eq!(sup.stop("notes", 202), StopDecision::AlreadyStopping);
        assert_eq!(sup.on_exit("notes", 0, 250), ExitDecision::Stopped);
        assert_eq!(state_of(&sup, "notes"), Some(ServiceState::Stopped));
        assert_eq!(sup.stop("notes", 260), StopDecision::AlreadyStopped);
        assert_eq!(sup.on_exit("notes", 1, 270), ExitDecision::InvalidState);
        let kinds: Vec<EventKind> = sup.events().iter().map(|event| event.kind).collect();
        assert_eq!(
            kinds,
            vec![
                EventKind::Started,
                EventKind::Exited { status: 0 },
                EventKind::Stopped,
            ]
        );
        assert_eq!(sup.events().front().map(|event| event.at_ms), Some(100));
        assert_eq!(sup.events().back().map(|event| event.at_ms), Some(250));
        Ok(())
    }

    #[test]
    fn on_failure_restarts_with_exponential_backoff_then_fails() -> Result<(), ManifestError> {
        let mut sup = Supervisor::new();
        assert_eq!(sup.register(manifest(RESTARTING)?), Ok(()));
        let mut now = 0u64;
        assert_eq!(sup.start("agent", now), StartDecision::Started);
        assert!(sup.on_started("agent", Some(1), now));

        let expected_delays = [500u64, 1000, 2000];
        for (index, delay) in expected_delays.iter().enumerate() {
            let attempt = (index + 1) as u32;
            assert_eq!(
                sup.on_exit("agent", 2, now),
                ExitDecision::Restart {
                    delay_ms: *delay,
                    attempt
                }
            );
            assert_eq!(
                state_of(&sup, "agent"),
                Some(ServiceState::Backoff {
                    until_ms: now + *delay,
                    attempts: attempt
                })
            );
            assert_eq!(
                sup.get("agent").map(|snapshot| snapshot.restart_count),
                Some(attempt)
            );
            assert_eq!(
                sup.start("agent", now + 1),
                StartDecision::BackingOff {
                    until_ms: now + *delay
                }
            );
            assert!(sup.tick(now + *delay - 1).is_empty());
            now += *delay;
            let ready = sup.tick(now);
            assert_eq!(ready, vec![String::from("agent")]);
            assert_eq!(state_of(&sup, "agent"), Some(ServiceState::Starting));
            assert!(sup.tick(now).is_empty());
            assert!(sup.on_started("agent", None, now));
        }
        assert_eq!(sup.on_exit("agent", 1, now), ExitDecision::Failed);
        assert_eq!(state_of(&sup, "agent"), Some(ServiceState::Failed));
        assert_eq!(sup.start("agent", now + 1), StartDecision::Started);
        assert_eq!(
            sup.get("agent").map(|snapshot| snapshot.restart_count),
            Some(0)
        );
        Ok(())
    }

    #[test]
    fn backoff_is_capped_and_always_policy_restarts_clean_exits() -> Result<(), ManifestError> {
        assert_eq!(backoff_delay(1), 500);
        assert_eq!(backoff_delay(2), 1000);
        assert_eq!(backoff_delay(3), 2000);
        assert_eq!(backoff_delay(7), 30_000);
        assert_eq!(backoff_delay(32), 30_000);

        let parsed = manifest("name=web\nelf=apps/web.elf\nrestart=always\nmax_restarts=12\n")?;
        let mut sup = Supervisor::new();
        assert_eq!(sup.register(parsed), Ok(()));
        assert_eq!(sup.start("web", 0), StartDecision::Started);
        assert!(sup.on_started("web", None, 0));
        let mut now = 0u64;
        for attempt in 1..=12u32 {
            let expected = backoff_delay(attempt);
            assert_eq!(
                sup.on_exit("web", 0, now),
                ExitDecision::Restart {
                    delay_ms: expected,
                    attempt
                }
            );
            now = now.saturating_add(expected);
            assert_eq!(sup.tick(now), vec![String::from("web")]);
            assert!(sup.on_started("web", None, now));
        }
        assert_eq!(sup.on_exit("web", 0, now), ExitDecision::Failed);
        Ok(())
    }

    #[test]
    fn stop_cancels_backoff_and_never_policy_stops_cleanly() -> Result<(), ManifestError> {
        let mut sup = Supervisor::new();
        assert_eq!(sup.register(manifest(RESTARTING)?), Ok(()));
        assert_eq!(sup.register(manifest(BASIC)?), Ok(()));
        assert_eq!(sup.start("agent", 0), StartDecision::Started);
        assert!(sup.on_started("agent", Some(7), 0));
        assert_eq!(
            sup.on_exit("agent", 1, 10),
            ExitDecision::Restart {
                delay_ms: 500,
                attempt: 1
            }
        );
        assert_eq!(sup.stop("agent", 20), StopDecision::Stopped);
        assert_eq!(state_of(&sup, "agent"), Some(ServiceState::Stopped));
        assert!(sup.tick(10_000).is_empty());

        assert_eq!(sup.start("notes", 0), StartDecision::Started);
        assert!(sup.on_started("notes", Some(8), 0));
        assert_eq!(sup.on_exit("notes", 0, 50), ExitDecision::Stopped);
        assert_eq!(sup.start("notes", 60), StartDecision::Started);
        assert!(sup.on_started("notes", Some(9), 60));
        assert_eq!(sup.on_exit("notes", 1, 70), ExitDecision::Stopped);
        assert_eq!(state_of(&sup, "notes"), Some(ServiceState::Stopped));
        Ok(())
    }

    #[test]
    fn capacity_and_event_ring_are_bounded() -> Result<(), ManifestError> {
        let mut sup = Supervisor::new();
        for index in 0..MAX_SERVICES {
            let text = format!("name=svc{index}\nelf=apps/svc{index}.elf\ncaps=storage.read\n");
            assert_eq!(sup.register(manifest(&text)?), Ok(()));
        }
        let extra = manifest("name=overflow\nelf=apps/overflow.elf\n")?;
        assert_eq!(sup.register(extra), Err(RegisterError::Capacity));
        assert_eq!(sup.snapshot().len(), MAX_SERVICES);
        for index in 0..MAX_SERVICES {
            let name = format!("svc{index}");
            let _ = sup.start(&name, index as u64);
        }
        assert_eq!(sup.events().len(), MAX_EVENTS.min(MAX_SERVICES));
        for index in 0..MAX_EVENTS {
            let name = format!("svc{}", index % MAX_SERVICES);
            let at = 100 + index as u64;
            let _ = sup.stop(&name, at);
            let _ = sup.on_exit(&name, 0, at);
            let _ = sup.start(&name, at);
        }
        assert!(sup.events().len() <= MAX_EVENTS);
        assert_eq!(sup.events().len(), MAX_EVENTS);
        let mut previous = 0u64;
        for event in sup.events() {
            assert!(event.at_ms >= previous);
            previous = event.at_ms;
        }
        Ok(())
    }

    #[test]
    fn timestamp_saturation_and_backwards_tick() -> Result<(), ManifestError> {
        let mut sup = Supervisor::new();
        let parsed = manifest("name=agent\nelf=apps/agent.elf\nrestart=always\nmax_restarts=4\n")?;
        assert_eq!(sup.register(parsed), Ok(()));
        assert_eq!(sup.start("agent", 0), StartDecision::Started);
        assert!(sup.on_started("agent", None, 0));
        assert_eq!(
            sup.on_exit("agent", 0, u64::MAX - 10),
            ExitDecision::Restart {
                delay_ms: 500,
                attempt: 1
            }
        );
        assert_eq!(
            state_of(&sup, "agent"),
            Some(ServiceState::Backoff {
                until_ms: u64::MAX,
                attempts: 1
            })
        );
        assert!(sup.tick(0).is_empty());
        assert_eq!(sup.tick(u64::MAX), vec![String::from("agent")]);
        Ok(())
    }
}
