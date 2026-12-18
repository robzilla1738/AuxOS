//! Bounded identifiers, architectures, versions, components, and typed values.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::error::ContinuityError;
use crate::{MAX_BYTES_VALUE, MAX_COMPONENTS, MAX_FIELD_KEY_BYTES, MAX_NAME_BYTES, MAX_TEXT_BYTES};

/// Stable identifier for a logical machine endpoint.
pub type MachineId = u64;
/// Stable identifier for a human or service principal.
pub type PrincipalId = u64;
/// Stable identifier for a typed workspace.
pub type WorkspaceId = u64;
/// Stable identifier for an issued grant.
pub type GrantId = u64;
/// Stable identifier for an external effect declared by a workspace.
pub type EffectId = u64;
/// Stable identifier for an edit replica (one endpoint).
pub type ReplicaId = u64;

/// Target architecture label. Both labels are simulated endpoints in this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Architecture {
    X86_64,
    Aarch64,
}

impl Architecture {
    /// Stable report label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// Compact non-ambiguous tag used in digests.
    pub const fn tag(self) -> u8 {
        match self {
            Self::X86_64 => 1,
            Self::Aarch64 => 2,
        }
    }

    /// Whether endpoints with this label are software simulations only.
    pub const fn is_simulated(self) -> bool {
        true
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Semantic component version (`major.minor.patch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl Version {
    /// Constructs a version.
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parses a strict `major.minor.patch` string without leading zeros.
    pub fn parse(input: &str) -> Result<Self, ContinuityError> {
        let mut parts = input.split('.');
        let major = parse_version_part(parts.next())?;
        let minor = parse_version_part(parts.next())?;
        let patch = parse_version_part(parts.next())?;
        if parts.next().is_some() {
            return Err(ContinuityError::InvalidComponentVersion);
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

fn parse_version_part(part: Option<&str>) -> Result<u16, ContinuityError> {
    let Some(text) = part else {
        return Err(ContinuityError::InvalidComponentVersion);
    };
    if text.is_empty()
        || text.len() > 5
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(ContinuityError::InvalidComponentVersion);
    }
    text.parse::<u16>()
        .map_err(|_| ContinuityError::InvalidComponentVersion)
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Inclusive component version range required by a typed workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentRequirement {
    pub name: String,
    pub min: Version,
    pub max: Version,
}

impl ComponentRequirement {
    /// Creates a validated component requirement.
    pub fn new(name: &str, min: Version, max: Version) -> Result<Self, ContinuityError> {
        validate_name(name)?;
        if min > max {
            return Err(ContinuityError::InvalidComponentVersion);
        }
        Ok(Self {
            name: String::from(name),
            min,
            max,
        })
    }

    /// Whether `version` lies in the inclusive required range.
    pub fn accepts(&self, version: &Version) -> bool {
        *version >= self.min && *version <= self.max
    }

    /// Validates a requirement that may have been constructed through public fields.
    pub(crate) fn validate(&self) -> Result<(), ContinuityError> {
        validate_name(&self.name)?;
        if self.min > self.max {
            return Err(ContinuityError::InvalidComponentVersion);
        }
        Ok(())
    }
}

/// A component version advertised by an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentVersion {
    pub name: String,
    pub version: Version,
}

impl ComponentVersion {
    /// Creates a validated advertised component version.
    pub fn new(name: &str, version: Version) -> Result<Self, ContinuityError> {
        validate_name(name)?;
        Ok(Self {
            name: String::from(name),
            version,
        })
    }
}

/// Workspace kind carried through handoff as a typed schema discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkspaceKind {
    Document,
    Canvas,
    Outline,
    Tool,
}

impl WorkspaceKind {
    /// Stable report label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Canvas => "canvas",
            Self::Outline => "outline",
            Self::Tool => "tool",
        }
    }

    /// Compact tag used in digests.
    pub const fn tag(self) -> u8 {
        match self {
            Self::Document => 1,
            Self::Canvas => 2,
            Self::Outline => 3,
            Self::Tool => 4,
        }
    }
}

/// Typed value stored in a workspace field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedValue {
    Text(String),
    Integer(i64),
    Boolean(bool),
    Bytes(Vec<u8>),
}

impl TypedValue {
    /// Creates a validated text value.
    pub fn text(value: &str) -> Result<Self, ContinuityError> {
        let value = Self::Text(String::from(value));
        value.validate()?;
        Ok(value)
    }

    /// Creates a validated byte value.
    pub fn bytes(value: &[u8]) -> Result<Self, ContinuityError> {
        let value = Self::Bytes(value.to_vec());
        value.validate()?;
        Ok(value)
    }

    /// Creates an integer value.
    pub const fn integer(value: i64) -> Self {
        Self::Integer(value)
    }

    /// Creates a boolean value.
    pub const fn boolean(value: bool) -> Self {
        Self::Boolean(value)
    }

    /// Stable type label.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Text(_) => "text",
            Self::Integer(_) => "integer",
            Self::Boolean(_) => "boolean",
            Self::Bytes(_) => "bytes",
        }
    }

    /// Validates length bounds for text and byte values.
    pub fn validate(&self) -> Result<(), ContinuityError> {
        match self {
            Self::Text(text) if text.len() > MAX_TEXT_BYTES => Err(ContinuityError::InvalidValue),
            Self::Bytes(bytes) if bytes.len() > MAX_BYTES_VALUE => {
                Err(ContinuityError::InvalidValue)
            }
            Self::Text(_) | Self::Integer(_) | Self::Boolean(_) | Self::Bytes(_) => Ok(()),
        }
    }
}

/// One named typed field in a workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedField {
    pub key: String,
    pub value: TypedValue,
}

/// Validates a lowercase token name used for components and external services.
pub(crate) fn validate_name(value: &str) -> Result<(), ContinuityError> {
    if value.is_empty() || value.len() > MAX_NAME_BYTES || !value.bytes().all(is_name_byte) {
        return Err(ContinuityError::InvalidName);
    }
    Ok(())
}

/// Validates a workspace field key.
pub(crate) fn validate_field_key(value: &str) -> Result<(), ContinuityError> {
    if value.is_empty() || value.len() > MAX_FIELD_KEY_BYTES || !value.bytes().all(is_name_byte) {
        return Err(ContinuityError::InvalidFieldKey);
    }
    Ok(())
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-' | b':')
}

/// Validates a component list and returns it sorted by unique name.
pub(crate) fn validate_component_list(
    components: &mut [ComponentVersion],
) -> Result<(), ContinuityError> {
    if components.len() > MAX_COMPONENTS {
        return Err(ContinuityError::ComponentLimitReached);
    }
    for component in components.iter() {
        validate_name(&component.name)?;
    }
    components.sort_by(|left, right| left.name.cmp(&right.name));
    for pair in components.windows(2) {
        if pair[0].name == pair[1].name {
            return Err(ContinuityError::DuplicateComponent);
        }
    }
    Ok(())
}
