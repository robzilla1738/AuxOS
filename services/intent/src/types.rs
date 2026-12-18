//! Bounded scalar, text, digest, rights, and error types shared by the intent service.

use core::fmt;

use auxos_boot_handoff::sha256::Sha256;

/// Maximum bytes in a validated identifier (`Name`).
pub const MAX_NAME_BYTES: usize = 32;
/// Maximum bytes in a bounded display text value (`Text`).
pub const MAX_TEXT_BYTES: usize = 64;

/// Principal identifier (`0` is always invalid).
pub type PrincipalId = u32;

/// SHA-256 digest used for canonical plan, approval, policy, and receipt bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// Hash an arbitrary byte string with SHA-256.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes))
    }

    /// Raw digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Canonical, domain-separated digest writer.
#[derive(Debug)]
pub(crate) struct DigestWriter {
    hasher: Sha256,
}

impl DigestWriter {
    pub(crate) fn new(domain: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        Self { hasher }
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        let len = bytes.len() as u32;
        self.hasher.update(&len.to_be_bytes());
        self.hasher.update(bytes);
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.hasher.update(&[value]);
    }

    pub(crate) fn u16(&mut self, value: u16) {
        self.hasher.update(&value.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.hasher.update(&value.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.hasher.update(&value.to_be_bytes());
    }

    pub(crate) fn finish(self) -> Digest {
        Digest(self.hasher.finalize())
    }
}

/// Validated ASCII identifier (1..=32 bytes of `[A-Za-z0-9._:-]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name {
    bytes: [u8; MAX_NAME_BYTES],
    len: u8,
}

impl Name {
    /// Validate and copy an identifier.
    pub fn new(input: &[u8]) -> Result<Self, IntentError> {
        if input.is_empty() || input.len() > MAX_NAME_BYTES {
            return Err(IntentError::InvalidName);
        }
        for &byte in input {
            if !is_name_byte(byte) {
                return Err(IntentError::InvalidName);
            }
        }
        let mut bytes = [0u8; MAX_NAME_BYTES];
        bytes[..input.len()].copy_from_slice(input);
        Ok(Self {
            bytes,
            len: input.len() as u8,
        })
    }

    /// Validated bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// ASCII text view.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':')
}

/// Bounded UTF-8 display text without NUL bytes (0..=64 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Text {
    bytes: [u8; MAX_TEXT_BYTES],
    len: u8,
}

impl Text {
    /// Validate and copy bounded text.
    pub fn new(input: &[u8]) -> Result<Self, IntentError> {
        if input.len() > MAX_TEXT_BYTES || input.contains(&0) {
            return Err(IntentError::InvalidText);
        }
        if core::str::from_utf8(input).is_err() {
            return Err(IntentError::InvalidText);
        }
        let mut bytes = [0u8; MAX_TEXT_BYTES];
        bytes[..input.len()].copy_from_slice(input);
        Ok(Self {
            bytes,
            len: input.len() as u8,
        })
    }

    /// Validated bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// UTF-8 text view.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }
}

/// Requested/required authority bits for effects and data release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct Rights(u16);

impl Rights {
    /// No rights.
    pub const NONE: Self = Self(0);
    /// Read public local data.
    pub const READ_PUBLIC: Self = Self(1 << 0);
    /// Read private local data.
    pub const READ_PRIVATE: Self = Self(1 << 1);
    /// Write local state/branches.
    pub const WRITE_LOCAL: Self = Self(1 << 2);
    /// Receive data from a network endpoint.
    pub const NETWORK_READ: Self = Self(1 << 3);
    /// Send data or requests to a network endpoint.
    pub const NETWORK_WRITE: Self = Self(1 << 4);
    /// Publish or otherwise make output externally visible.
    pub const PUBLISH: Self = Self(1 << 5);
    /// Release private-derived data outside the local boundary.
    pub const EXPORT_PRIVATE: Self = Self(1 << 6);
    /// Spend task budget credits.
    pub const SPEND: Self = Self(1 << 7);
    /// Outbound sinks that can release data.
    pub const EXTERNAL_SINK: Self = Self((1 << 4) | (1 << 5));
    /// Every defined right bit.
    pub const ALL: Self = Self(0x00FF);

    /// Validate raw bits against the defined mask.
    pub const fn from_bits(bits: u16) -> Result<Self, IntentError> {
        if bits & !Self::ALL.0 != 0 {
            return Err(IntentError::InvalidRights);
        }
        Ok(Self(bits))
    }

    /// Raw bits.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Union of two right sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Intersection of two right sets.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether every right in `other` is present in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any right in `other` is present in `self`.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Whether no right is present.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Data exposure class of a provider; ordered from most local to most exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Privacy {
    /// Computation and storage stay local.
    Local,
    /// Data leaves the local boundary but remains encrypted to a trusted remote.
    EncryptedRemote,
    /// Data reaches a third party without local control.
    ThirdParty,
}

impl Privacy {
    /// Monotonic exposure rank (higher is less private).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Local => 0,
            Self::EncryptedRemote => 1,
            Self::ThirdParty => 2,
        }
    }

    /// Return the stricter (less exposed) of two privacy ceilings.
    pub const fn stricter(self, other: Self) -> Self {
        if self.rank() <= other.rank() {
            self
        } else {
            other
        }
    }

    pub(crate) const fn code(self) -> u8 {
        self.rank()
    }
}

/// Visibility/taint of task input data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Visibility {
    /// Public input.
    Public,
    /// Private input; reading it never authorizes its release.
    Private,
}

impl Visibility {
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Public => 0,
            Self::Private => 1,
        }
    }
}

/// Cancellation guarantee declared by a provider and plan action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cancellation {
    /// Cancellation is guaranteed only before dispatch begins.
    BeforeDispatch,
    /// Provider supports cooperative cancellation after dispatch.
    Cooperative,
    /// Once started, the action runs to completion.
    Unsupported,
}

impl Cancellation {
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::BeforeDispatch => 0,
            Self::Cooperative => 1,
            Self::Unsupported => 2,
        }
    }
}

/// Structured rejection reasons for intent resolution, validation, approval, policy, and views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentError {
    InvalidName,
    InvalidText,
    InvalidRights,
    InvalidType,
    InvalidProvider,
    ProviderExists,
    ProviderLimit,
    ProviderNotFound,
    InvalidTask,
    EmptyPlan,
    NonContiguousPlan,
    InvalidEndpoints,
    DuplicateActionId,
    InvalidActionDeadline,
    ActionDeadlineTooSmall,
    ActionSpendTooSmall,
    CancellationMismatch,
    EdgeOutOfRange,
    DuplicateEdge,
    LoopBoundInvalid,
    LoopStopMissing,
    UnboundedCycle,
    TypeMismatch,
    InputTypeMismatch,
    OutputTypeMismatch,
    VisibilityMismatch,
    DisconnectedPlan,
    PlanDeadlineExceeded,
    PlanSpendExceeded,
    DeadlineNotGranted,
    SpendNotGranted,
    PrivacyExceeded,
    InsufficientRights,
    PrivateReleaseNotAuthorized,
    CostOverflow,
    PlanCapacityExceeded,
    NoCompatiblePlan,
    InvalidInputVersions,
    InvalidApprovalContext,
    ApprovalPrincipalInvalid,
    ApprovalExpired,
    ApprovalPlanMismatch,
    ApprovalPayloadMismatch,
    ApprovalDestinationMismatch,
    ApprovalInputsMismatch,
    ApprovalPolicyMismatch,
    ApprovalExpiryMismatch,
    ApprovalTampered,
    InvalidPolicy,
    PolicyApprovalMismatch,
    PolicyApprovalExpired,
    PolicyApprovalPrincipalInvalid,
    PolicyNotFound,
    PolicyLimitReached,
    PolicyAlreadyInstalled,
    PolicyRevoked,
    PolicyExpired,
    PolicyClockRegression,
    PolicyOutOfScope,
    PolicyRateLimited,
    PolicyBudgetExceeded,
    InvalidView,
    ViewExists,
    ViewNotFound,
    ViewVersionNotFound,
    ViewVersionLimit,
    ViewCapacityLimit,
    DuplicateViewField,
    DuplicateActionSlot,
    EditLimitReached,
    EditNotFound,
    InvalidEdit,
}

impl IntentError {
    /// Stable machine-readable error name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidName => "invalid_name",
            Self::InvalidText => "invalid_text",
            Self::InvalidRights => "invalid_rights",
            Self::InvalidType => "invalid_type",
            Self::InvalidProvider => "invalid_provider",
            Self::ProviderExists => "provider_exists",
            Self::ProviderLimit => "provider_limit",
            Self::ProviderNotFound => "provider_not_found",
            Self::InvalidTask => "invalid_task",
            Self::EmptyPlan => "empty_plan",
            Self::NonContiguousPlan => "non_contiguous_plan",
            Self::InvalidEndpoints => "invalid_endpoints",
            Self::DuplicateActionId => "duplicate_action_id",
            Self::InvalidActionDeadline => "invalid_action_deadline",
            Self::ActionDeadlineTooSmall => "action_deadline_too_small",
            Self::ActionSpendTooSmall => "action_spend_too_small",
            Self::CancellationMismatch => "cancellation_mismatch",
            Self::EdgeOutOfRange => "edge_out_of_range",
            Self::DuplicateEdge => "duplicate_edge",
            Self::LoopBoundInvalid => "loop_bound_invalid",
            Self::LoopStopMissing => "loop_stop_missing",
            Self::UnboundedCycle => "unbounded_cycle",
            Self::TypeMismatch => "type_mismatch",
            Self::InputTypeMismatch => "input_type_mismatch",
            Self::OutputTypeMismatch => "output_type_mismatch",
            Self::VisibilityMismatch => "visibility_mismatch",
            Self::DisconnectedPlan => "disconnected_plan",
            Self::PlanDeadlineExceeded => "plan_deadline_exceeded",
            Self::PlanSpendExceeded => "plan_spend_exceeded",
            Self::DeadlineNotGranted => "deadline_not_granted",
            Self::SpendNotGranted => "spend_not_granted",
            Self::PrivacyExceeded => "privacy_exceeded",
            Self::InsufficientRights => "insufficient_rights",
            Self::PrivateReleaseNotAuthorized => "private_release_not_authorized",
            Self::CostOverflow => "cost_overflow",
            Self::PlanCapacityExceeded => "plan_capacity_exceeded",
            Self::NoCompatiblePlan => "no_compatible_plan",
            Self::InvalidInputVersions => "invalid_input_versions",
            Self::InvalidApprovalContext => "invalid_approval_context",
            Self::ApprovalPrincipalInvalid => "approval_principal_invalid",
            Self::ApprovalExpired => "approval_expired",
            Self::ApprovalPlanMismatch => "approval_plan_mismatch",
            Self::ApprovalPayloadMismatch => "approval_payload_mismatch",
            Self::ApprovalDestinationMismatch => "approval_destination_mismatch",
            Self::ApprovalInputsMismatch => "approval_inputs_mismatch",
            Self::ApprovalPolicyMismatch => "approval_policy_mismatch",
            Self::ApprovalExpiryMismatch => "approval_expiry_mismatch",
            Self::ApprovalTampered => "approval_tampered",
            Self::InvalidPolicy => "invalid_policy",
            Self::PolicyApprovalMismatch => "policy_approval_mismatch",
            Self::PolicyApprovalExpired => "policy_approval_expired",
            Self::PolicyApprovalPrincipalInvalid => "policy_approval_principal_invalid",
            Self::PolicyNotFound => "policy_not_found",
            Self::PolicyLimitReached => "policy_limit_reached",
            Self::PolicyAlreadyInstalled => "policy_already_installed",
            Self::PolicyRevoked => "policy_revoked",
            Self::PolicyExpired => "policy_expired",
            Self::PolicyClockRegression => "policy_clock_regression",
            Self::PolicyOutOfScope => "policy_out_of_scope",
            Self::PolicyRateLimited => "policy_rate_limited",
            Self::PolicyBudgetExceeded => "policy_budget_exceeded",
            Self::InvalidView => "invalid_view",
            Self::ViewExists => "view_exists",
            Self::ViewNotFound => "view_not_found",
            Self::ViewVersionNotFound => "view_version_not_found",
            Self::ViewVersionLimit => "view_version_limit",
            Self::ViewCapacityLimit => "view_capacity_limit",
            Self::DuplicateViewField => "duplicate_view_field",
            Self::DuplicateActionSlot => "duplicate_action_slot",
            Self::EditLimitReached => "edit_limit_reached",
            Self::EditNotFound => "edit_not_found",
            Self::InvalidEdit => "invalid_edit",
        }
    }
}

impl fmt::Display for IntentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
