//! Bounded canonical value types shared by manifests, registry, consumers, and SDK.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use auxos_boot_handoff::sha256::Sha256;

use crate::error::RegistryError;

pub const MANIFEST_FORMAT: &str = "auxos.registry.manifest.v1";
pub const MAX_PACKAGE_NAME_LEN: usize = 48;
pub const MAX_PUBLISHER_NAME_LEN: usize = 32;
pub const MAX_CONSUMER_ID_LEN: usize = 32;
pub const MAX_VERSION: u32 = 65535;
pub const MAX_SUMMARY_LEN: usize = 160;
pub const MAX_PERMISSIONS: usize = 8;
pub const MAX_PERMISSION_LEN: usize = 48;
pub const MAX_STATE_ENTRIES: usize = 8;
pub const MAX_STATE_KEY_LEN: usize = 16;
pub const MAX_STATE_VALUE_LEN: usize = 64;
pub const MAX_MIGRATION_OPS: usize = 4;
pub const MAX_ARTIFACT_BYTES: usize = 65_536;
pub const MAX_REASON_LEN: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PackageKind {
    Component,
    Skill,
    Package,
}

impl PackageKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Component => "component",
            Self::Skill => "skill",
            Self::Package => "package",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "component" => Some(Self::Component),
            "skill" => Some(Self::Skill),
            "package" => Some(Self::Package),
            _ => None,
        }
    }
}

impl fmt::Display for PackageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Semantic version `major.minor.patch` with bounded 16-bit components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub fn parse(text: &str) -> Result<Self, RegistryError> {
        let mut parts = text.split('.');
        let major = parse_version_component(parts.next())?;
        let minor = parse_version_component(parts.next())?;
        let patch = parse_version_component(parts.next())?;
        if parts.next().is_some() {
            return Err(RegistryError::InvalidVersion);
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

fn parse_version_component(part: Option<&str>) -> Result<u32, RegistryError> {
    let Some(text) = part else {
        return Err(RegistryError::InvalidVersion);
    };
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return Err(RegistryError::InvalidVersion);
    }
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RegistryError::InvalidVersion);
    }
    let value: u32 = text.parse().map_err(|_| RegistryError::InvalidVersion)?;
    if value > MAX_VERSION {
        return Err(RegistryError::InvalidVersion);
    }
    Ok(value)
}

/// Validated permission token such as `fs.read:notes` or `skill.invoke:notes`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Permission(String);

impl Permission {
    pub fn parse(text: &str) -> Result<Self, RegistryError> {
        if text.is_empty() || text.len() > MAX_PERMISSION_LEN {
            return Err(RegistryError::InvalidPermission);
        }
        let valid = text.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        });
        if !valid {
            return Err(RegistryError::InvalidPermission);
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StateEntry {
    pub key: String,
    pub value: String,
}

impl StateEntry {
    pub fn new(key: &str, value: &str) -> Result<Self, RegistryError> {
        validate_state_key(key)?;
        validate_state_value(value)?;
        Ok(Self {
            key: key.to_string(),
            value: value.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationOp {
    Rename { from: String, to: String },
    Set { key: String, value: String },
    Remove { key: String },
}

impl MigrationOp {
    pub fn rename(from: &str, to: &str) -> Result<Self, RegistryError> {
        validate_state_key(from)?;
        validate_state_key(to)?;
        if from == to {
            return Err(RegistryError::InvalidMigration);
        }
        Ok(Self::Rename {
            from: from.to_string(),
            to: to.to_string(),
        })
    }

    pub fn set(key: &str, value: &str) -> Result<Self, RegistryError> {
        validate_state_key(key)?;
        validate_state_value(value)?;
        Ok(Self::Set {
            key: key.to_string(),
            value: value.to_string(),
        })
    }

    pub fn drop_key(key: &str) -> Result<Self, RegistryError> {
        validate_state_key(key)?;
        Ok(Self::Remove {
            key: key.to_string(),
        })
    }

    pub(crate) fn encode(&self) -> String {
        match self {
            Self::Rename { from, to } => format!("rename:{from}={to}"),
            Self::Set { key, value } => format!("set:{key}={value}"),
            Self::Remove { key } => format!("drop:{key}"),
        }
    }

    pub(crate) fn parse(token: &str) -> Result<Self, RegistryError> {
        if let Some(rest) = token.strip_prefix("rename:") {
            let Some((from, to)) = rest.split_once('=') else {
                return Err(RegistryError::InvalidMigration);
            };
            Self::rename(from, to)
        } else if let Some(rest) = token.strip_prefix("set:") {
            let Some((key, value)) = rest.split_once('=') else {
                return Err(RegistryError::InvalidMigration);
            };
            Self::set(key, value)
        } else if let Some(key) = token.strip_prefix("drop:") {
            Self::drop_key(key)
        } else {
            Err(RegistryError::InvalidMigration)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    pub from_schema: u16,
    pub ops: Vec<MigrationOp>,
}

impl Migration {
    pub fn new(from_schema: u16, ops: Vec<MigrationOp>) -> Result<Self, RegistryError> {
        if from_schema == 0 || ops.is_empty() || ops.len() > MAX_MIGRATION_OPS {
            return Err(RegistryError::InvalidMigration);
        }
        Ok(Self { from_schema, ops })
    }
}

/// Permissions added/removed between two manifests, sorted lexicographically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionDiff {
    pub added: Vec<Permission>,
    pub removed: Vec<Permission>,
    pub unchanged: Vec<Permission>,
}

impl PermissionDiff {
    pub fn between(current: &[Permission], candidate: &[Permission]) -> Self {
        let mut added = Vec::new();
        let mut unchanged = Vec::new();
        for permission in candidate {
            if current.contains(permission) {
                unchanged.push(permission.clone());
            } else {
                added.push(permission.clone());
            }
        }
        let mut removed = Vec::new();
        for permission in current {
            if !candidate.contains(permission) {
                removed.push(permission.clone());
            }
        }
        added.sort();
        removed.sort();
        unchanged.sort();
        Self {
            added,
            removed,
            unchanged,
        }
    }
}

/// Apply a single signed migration operation to a cloned state map.
pub(crate) fn apply_migration_op(
    op: &MigrationOp,
    state: &mut BTreeMap<String, String>,
) -> Result<(), RegistryError> {
    match op {
        MigrationOp::Rename { from, to } => {
            let Some(value) = state.remove(from) else {
                return Err(RegistryError::MigrationSourceMissing);
            };
            if state.contains_key(to) {
                return Err(RegistryError::MigrationTargetExists);
            }
            let _previous = state.insert(to.clone(), value);
        }
        MigrationOp::Set { key, value } => {
            if !state.contains_key(key) && state.len() >= MAX_STATE_ENTRIES {
                return Err(RegistryError::StateLimitReached);
            }
            let _previous = state.insert(key.clone(), value.clone());
        }
        MigrationOp::Remove { key } => {
            if state.remove(key).is_none() {
                return Err(RegistryError::MigrationSourceMissing);
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_package_name(name: &str) -> Result<(), RegistryError> {
    validate_identifier(
        name,
        MAX_PACKAGE_NAME_LEN,
        RegistryError::InvalidPackageName,
    )
}

pub(crate) fn validate_publisher_name(name: &str) -> Result<(), RegistryError> {
    validate_identifier(
        name,
        MAX_PUBLISHER_NAME_LEN,
        RegistryError::InvalidPublisherName,
    )
}

pub(crate) fn validate_consumer_id(name: &str) -> Result<(), RegistryError> {
    validate_identifier(name, MAX_CONSUMER_ID_LEN, RegistryError::InvalidConsumerId)
}

fn validate_identifier(
    text: &str,
    max_len: usize,
    error: RegistryError,
) -> Result<(), RegistryError> {
    if text.is_empty() || text.len() > max_len {
        return Err(error);
    }
    let bytes = text.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(error);
    }
    let valid = bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(*byte, b'.' | b'_' | b'-')
    });
    if valid { Ok(()) } else { Err(error) }
}

pub(crate) fn validate_summary(summary: &str) -> Result<(), RegistryError> {
    if summary.is_empty() || summary.len() > MAX_SUMMARY_LEN {
        return Err(RegistryError::InvalidSummary);
    }
    let valid = summary.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
    if valid {
        Ok(())
    } else {
        Err(RegistryError::InvalidSummary)
    }
}

pub(crate) fn validate_reason(reason: &str) -> Result<(), RegistryError> {
    if reason.is_empty() || reason.len() > MAX_REASON_LEN {
        return Err(RegistryError::InvalidReason);
    }
    let valid = reason.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
    if valid {
        Ok(())
    } else {
        Err(RegistryError::InvalidReason)
    }
}

pub(crate) fn validate_state_key(key: &str) -> Result<(), RegistryError> {
    if key.is_empty() || key.len() > MAX_STATE_KEY_LEN {
        return Err(RegistryError::InvalidStateKey);
    }
    let bytes = key.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(RegistryError::InvalidStateKey);
    }
    let valid = bytes
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(RegistryError::InvalidStateKey)
    }
}

pub(crate) fn validate_state_value(value: &str) -> Result<(), RegistryError> {
    if value.is_empty() || value.len() > MAX_STATE_VALUE_LEN {
        return Err(RegistryError::InvalidStateValue);
    }
    let valid = value
        .bytes()
        .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b';' && byte != b'=');
    if valid {
        Ok(())
    } else {
        Err(RegistryError::InvalidStateValue)
    }
}

pub(crate) fn parse_u16(text: &str) -> Result<u16, RegistryError> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return Err(RegistryError::InvalidManifest);
    }
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RegistryError::InvalidManifest);
    }
    text.parse().map_err(|_| RegistryError::InvalidManifest)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

pub(crate) fn hex_decode_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    let mut index = 0usize;
    while index < 32 {
        let high = hex_nibble(bytes[index * 2])?;
        let low = hex_nibble(bytes[index * 2 + 1])?;
        out[index] = (high << 4) | low;
        index += 1;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data)
}

pub(crate) fn encode_state_map(state: &BTreeMap<String, String>) -> Vec<u8> {
    let mut out = String::new();
    for (key, value) in state {
        out.push_str(key);
        out.push('=');
        out.push_str(value);
        out.push(';');
    }
    out.into_bytes()
}

pub fn state_digest(state: &BTreeMap<String, String>) -> [u8; 32] {
    Sha256::digest(&encode_state_map(state))
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}
