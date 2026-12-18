//! AuxOS effect execution service (`EFFECT`, Release 2).
//!
//! Separates effect proposal, policy evaluation, canonical approval, durable
//! dispatch, reconciliation, and compensation. Source labels flow into derived
//! artifacts as a provenance lattice; authorized source-to-destination flows
//! are enforced independently of network authority. Credential validation and
//! secret access are confined to the executor, which emits only request-bound
//! authentication proofs to providers. The crate is deterministic, fixed
//! capacity, and `no_std` outside tests; live providers/network transports are
//! supplied behind the [`Provider`] trait.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_block_service::BlockDevice;
use auxos_boot_handoff::sha256::Sha256;
use auxos_identity_service::crypto::{AEAD_KEY_BYTES, hmac_sha256};
use auxos_identity_service::{
    CRED_SIGN, CRED_WRITE, CredentialId, IdentityService, KeyId, MAX_SECRET_BYTES, PrincipalId,
    SessionId,
};
use auxos_storage_service::{BranchId, DomainId, StorageError, StorageService};

/// STORE domain reserved for durable effect journal records.
pub const EFFECT_DOMAIN: DomainId = 3;
/// Maximum number of durable journal records retained across three branches.
pub const MAX_JOURNAL_RECORDS: usize = 12;
/// Canonical encoded size of one durable journal record (one STORE chunk).
pub const JOURNAL_RECORD_BYTES: usize = 127;
/// Maximum derived artifact payload bytes accepted by [`DerivedArtifact::derive`].
pub const MAX_CONTENT_BYTES: usize = 128;
/// Maximum source references carried into one derived artifact.
pub const MAX_SOURCES: usize = 4;
/// Rights required on the executor credential for provider delivery/compensation.
pub const EFFECT_CREDENTIAL_RIGHTS: u8 = CRED_SIGN | CRED_WRITE;

const JOURNAL_BRANCHES: [BranchId; 3] = [1, 2, 3];
const JOURNAL_OBJECTS_PER_BRANCH: usize = 4;
const JOURNAL_MAGIC: [u8; 4] = *b"AEJ1";
const JOURNAL_SCHEMA: u8 = 1;

const TRANSCRIPT_BYTES: usize = 160;
const AUTH_DOMAIN: &[u8] = b"auxos.effects.auth.v1";

/// Authority right: execute an approved local/provider dispatch.
pub const AUTH_EXECUTE: u16 = 1 << 0;
/// Authority right: intentionally release data to a non-local destination.
pub const AUTH_RELEASE: u16 = 1 << 1;
/// Authority right: use a network transport. Never by itself authorizes release.
pub const AUTH_NETWORK: u16 = 1 << 2;
/// Authority right: authorize declared compensation.
pub const AUTH_COMPENSATE: u16 = 1 << 3;

/// Effect service failure modes. No failure path yields an ambiguous success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectError {
    InvalidPolicy,
    InvalidProposal,
    InvalidApproval,
    UnauthorizedPrincipal,
    MissingAuthority,
    ProposalExpired,
    SpendLimitExceeded,
    DestinationNotAuthorized,
    NetworkRequired,
    ReleaseNotAuthorized,
    CompensationNotAuthorized,
    FlowDenied,
    RestrictedReleaseBlocked,
    StaleApproval,
    ProviderMismatch,
    ProviderRejected,
    ProviderAuthRejected,
    CredentialDenied,
    CredentialUnavailable,
    NoCompensationDeclared,
    CompensationUnsupported,
    EffectNotFound,
    EffectStateConflict,
    JournalFull,
    InvalidJournal,
    Storage(StorageError),
}

impl fmt::Display for EffectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InvalidPolicy => "invalid_policy",
            Self::InvalidProposal => "invalid_proposal",
            Self::InvalidApproval => "invalid_approval",
            Self::UnauthorizedPrincipal => "unauthorized_principal",
            Self::MissingAuthority => "missing_authority",
            Self::ProposalExpired => "proposal_expired",
            Self::SpendLimitExceeded => "spend_limit_exceeded",
            Self::DestinationNotAuthorized => "destination_not_authorized",
            Self::NetworkRequired => "network_required",
            Self::ReleaseNotAuthorized => "release_not_authorized",
            Self::CompensationNotAuthorized => "compensation_not_authorized",
            Self::FlowDenied => "flow_denied",
            Self::RestrictedReleaseBlocked => "restricted_release_blocked",
            Self::StaleApproval => "stale_approval",
            Self::ProviderMismatch => "provider_mismatch",
            Self::ProviderRejected => "provider_rejected",
            Self::ProviderAuthRejected => "provider_auth_rejected",
            Self::CredentialDenied => "credential_denied",
            Self::CredentialUnavailable => "credential_unavailable",
            Self::NoCompensationDeclared => "no_compensation_declared",
            Self::CompensationUnsupported => "compensation_unsupported",
            Self::EffectNotFound => "effect_not_found",
            Self::EffectStateConflict => "effect_state_conflict",
            Self::JournalFull => "journal_full",
            Self::InvalidJournal => "invalid_journal",
            Self::Storage(_) => "storage",
        };
        f.write_str(name)
    }
}

impl From<StorageError> for EffectError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

/// Sensitivity label ordered as a lattice: `Restricted` is the greatest element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Label {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Restricted = 3,
}

impl Label {
    /// Wire/canonical code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    const fn bit(self) -> u8 {
        1 << self.code()
    }
}

/// Bounded union of labels carried by provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LabelSet {
    bits: u8,
}

impl LabelSet {
    /// Empty label set.
    pub const EMPTY: Self = Self { bits: 0 };

    /// Insert one label into the set.
    pub fn insert(&mut self, label: Label) {
        self.bits |= label.bit();
    }

    /// Whether the label is present.
    pub const fn contains(self, label: Label) -> bool {
        self.bits & label.bit() != 0
    }

    /// Lattice join (union) of two label sets.
    pub const fn join(self, other: Self) -> Self {
        Self {
            bits: self.bits | other.bits,
        }
    }

    /// Raw bitmask for canonical evidence.
    pub const fn bits(self) -> u8 {
        self.bits
    }

    /// Highest classification present, if any.
    pub const fn classification(self) -> Option<Label> {
        if self.contains(Label::Restricted) {
            Some(Label::Restricted)
        } else if self.contains(Label::Confidential) {
            Some(Label::Confidential)
        } else if self.contains(Label::Internal) {
            Some(Label::Internal)
        } else if self.contains(Label::Public) {
            Some(Label::Public)
        } else {
            None
        }
    }
}

/// Destination class used for flow enforcement and destination grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DestinationClass {
    LocalVault = 0,
    TrustedService = 1,
    ExternalNetwork = 2,
}

impl DestinationClass {
    /// Canonical code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Destination grant bit for this class.
    pub const fn bit(self) -> u8 {
        1 << self.code()
    }
}

/// Destination identity plus its release class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Destination {
    pub id: u32,
    pub class: DestinationClass,
}

impl Destination {
    /// Construct a destination; zero identity is rejected.
    pub fn new(id: u32, class: DestinationClass) -> Result<Self, EffectError> {
        if id == 0 {
            return Err(EffectError::InvalidProposal);
        }
        Ok(Self { id, class })
    }
}

/// One pinned input source and its sensitivity label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceRef {
    pub id: u64,
    pub version: u64,
    pub digest: [u8; 32],
    pub label: Label,
}

impl SourceRef {
    /// Construct a validated source reference.
    pub fn new(id: u64, version: u64, digest: [u8; 32], label: Label) -> Result<Self, EffectError> {
        if id == 0 || version == 0 || digest == [0u8; 32] {
            return Err(EffectError::InvalidProposal);
        }
        Ok(Self {
            id,
            version,
            digest,
            label,
        })
    }

    const fn empty() -> Self {
        Self {
            id: 0,
            version: 0,
            digest: [0u8; 32],
            label: Label::Public,
        }
    }

    fn is_valid(&self) -> bool {
        self.id != 0 && self.version != 0 && self.digest != [0u8; 32]
    }
}

/// Derived output carrying provenance labels and pinned source versions.
///
/// Classification is the lattice join (maximum) of all source labels; every
/// individual source label remains recorded in the provenance list so derived
/// outputs cannot launder restricted inputs into a lower classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivedArtifact {
    digest: [u8; 32],
    content_len: u16,
    labels: LabelSet,
    classification: Label,
    sources: [SourceRef; MAX_SOURCES],
    source_count: u8,
}

impl DerivedArtifact {
    /// Derive an output from bounded content and one to four pinned sources.
    ///
    /// The output inherits the union of source labels as provenance and the
    /// maximum source label as its classification.
    pub fn derive(content: &[u8], sources: &[SourceRef]) -> Result<Self, EffectError> {
        if content.is_empty() || content.len() > MAX_CONTENT_BYTES {
            return Err(EffectError::InvalidProposal);
        }
        if sources.is_empty() || sources.len() > MAX_SOURCES {
            return Err(EffectError::InvalidProposal);
        }
        let mut labels = LabelSet::EMPTY;
        let mut filled = [SourceRef::empty(); MAX_SOURCES];
        let mut index = 0usize;
        while index < sources.len() {
            let source = sources[index];
            if !source.is_valid() {
                return Err(EffectError::InvalidProposal);
            }
            let mut earlier = 0usize;
            while earlier < index {
                if filled[earlier].id == source.id {
                    return Err(EffectError::InvalidProposal);
                }
                earlier += 1;
            }
            labels.insert(source.label);
            filled[index] = source;
            index += 1;
        }
        let classification = labels
            .classification()
            .ok_or(EffectError::InvalidProposal)?;
        Ok(Self {
            digest: Sha256::digest(content),
            content_len: content.len() as u16,
            labels,
            classification,
            sources: filled,
            source_count: sources.len() as u8,
        })
    }

    /// SHA-256 of the derived output content.
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Derived output length in bytes.
    pub const fn content_len(&self) -> u16 {
        self.content_len
    }

    /// All source labels carried in provenance.
    pub const fn labels(&self) -> LabelSet {
        self.labels
    }

    /// Joined classification used for release flow checks.
    pub const fn classification(&self) -> Label {
        self.classification
    }

    /// Pinned source references that produced this derived output.
    pub fn sources(&self) -> &[SourceRef] {
        &self.sources[..usize::from(self.source_count)]
    }
}

/// Declared compensation that may only run after a successful delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Compensation {
    None = 0,
    RetractDelivered = 1,
}

impl Compensation {
    /// Canonical code.
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Validated terms bundled into a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProposalTerms {
    pub credential_id: u32,
    pub compensation: Compensation,
    pub expires_at: u64,
    pub max_spend: u32,
}

impl ProposalTerms {
    /// Construct terms; credential and expiry must be nonzero.
    pub fn new(
        credential_id: u32,
        compensation: Compensation,
        expires_at: u64,
        max_spend: u32,
    ) -> Result<Self, EffectError> {
        if credential_id == 0 || expires_at == 0 {
            return Err(EffectError::InvalidProposal);
        }
        Ok(Self {
            credential_id,
            compensation,
            expires_at,
            max_spend,
        })
    }
}

/// Effect proposal. Carries only a credential handle, never secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectProposal {
    effect_id: u64,
    principal: u32,
    provider_id: u32,
    destination: Destination,
    artifact: DerivedArtifact,
    credential_id: u32,
    compensation: Compensation,
    expires_at: u64,
    max_spend: u32,
}

impl EffectProposal {
    /// Construct a proposal from validated artifacts, destination, and terms.
    pub fn new(
        effect_id: u64,
        principal: u32,
        provider_id: u32,
        destination: Destination,
        artifact: DerivedArtifact,
        terms: ProposalTerms,
    ) -> Result<Self, EffectError> {
        if effect_id == 0 || principal == 0 || provider_id == 0 || destination.id == 0 {
            return Err(EffectError::InvalidProposal);
        }
        if terms.credential_id == 0 || terms.expires_at == 0 {
            return Err(EffectError::InvalidProposal);
        }
        Ok(Self {
            effect_id,
            principal,
            provider_id,
            destination,
            artifact,
            credential_id: terms.credential_id,
            compensation: terms.compensation,
            expires_at: terms.expires_at,
            max_spend: terms.max_spend,
        })
    }

    pub const fn effect_id(&self) -> u64 {
        self.effect_id
    }

    pub const fn principal(&self) -> u32 {
        self.principal
    }

    pub const fn provider_id(&self) -> u32 {
        self.provider_id
    }

    pub const fn destination(&self) -> Destination {
        self.destination
    }

    pub const fn artifact(&self) -> &DerivedArtifact {
        &self.artifact
    }

    pub const fn credential_id(&self) -> u32 {
        self.credential_id
    }

    pub const fn compensation(&self) -> Compensation {
        self.compensation
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub const fn max_spend(&self) -> u32 {
        self.max_spend
    }
}

/// Authority grant for a principal. Network access and release are separate rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authority {
    principal: u32,
    rights: u16,
    destinations: u8,
    max_spend: u32,
}

impl Authority {
    /// Construct an authority grant; principal must be nonzero and destination
    /// bits must be within the three defined destination classes.
    pub fn new(
        principal: u32,
        rights: u16,
        destinations: u8,
        max_spend: u32,
    ) -> Result<Self, EffectError> {
        if principal == 0 || destinations & !0b111 != 0 {
            return Err(EffectError::InvalidPolicy);
        }
        Ok(Self {
            principal,
            rights,
            destinations,
            max_spend,
        })
    }

    pub const fn principal(&self) -> u32 {
        self.principal
    }

    pub const fn rights(&self) -> u16 {
        self.rights
    }

    pub const fn max_spend(&self) -> u32 {
        self.max_spend
    }

    pub const fn grants_destination(&self, class: DestinationClass) -> bool {
        self.destinations & class.bit() != 0
    }
}

/// Explicit source-label to destination-class flow authorization table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowPolicy {
    version: u32,
    allowed: u16,
}

impl FlowPolicy {
    /// Create an empty flow policy with a nonzero version.
    pub fn new(version: u32) -> Result<Self, EffectError> {
        if version == 0 {
            return Err(EffectError::InvalidPolicy);
        }
        Ok(Self {
            version,
            allowed: 0,
        })
    }

    /// Authorize one source-label to destination-class flow.
    pub const fn with_flow(mut self, from: Label, to: DestinationClass) -> Self {
        let index = (from.code() * 3 + to.code()) as u16;
        self.allowed |= 1 << index;
        self
    }

    /// Whether the flow policy explicitly authorizes this pair.
    pub const fn allows(&self, from: Label, to: DestinationClass) -> bool {
        let index = (from.code() * 3 + to.code()) as u16;
        self.allowed & (1 << index) != 0
    }

    pub const fn version(&self) -> u32 {
        self.version
    }
}

fn feed_u8(hasher: &mut Sha256, value: u8) {
    hasher.update(&[value]);
}

fn feed_u16(hasher: &mut Sha256, value: u16) {
    hasher.update(&value.to_le_bytes());
}

fn feed_u32(hasher: &mut Sha256, value: u32) {
    hasher.update(&value.to_le_bytes());
}

fn feed_u64(hasher: &mut Sha256, value: u64) {
    hasher.update(&value.to_le_bytes());
}

fn feed_sources(hasher: &mut Sha256, sources: &[SourceRef]) {
    feed_u64(hasher, sources.len() as u64);
    for source in sources {
        feed_u64(hasher, source.id);
        feed_u64(hasher, source.version);
        hasher.update(&source.digest);
        feed_u8(hasher, source.label.code());
    }
}

fn source_refs_digest(sources: &[SourceRef]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.effects.sources.v1");
    feed_u8(&mut hasher, 0);
    feed_sources(&mut hasher, sources);
    hasher.finalize()
}

fn compute_plan_digest(
    proposal: &EffectProposal,
    policy_version: u32,
    input_versions_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.effects.plan.v1");
    feed_u8(&mut hasher, 0);
    feed_u64(&mut hasher, proposal.effect_id);
    feed_u32(&mut hasher, proposal.principal);
    feed_u32(&mut hasher, proposal.provider_id);
    feed_u32(&mut hasher, proposal.destination.id);
    feed_u8(&mut hasher, proposal.destination.class.code());
    hasher.update(&proposal.artifact.digest);
    feed_u16(&mut hasher, proposal.artifact.content_len);
    feed_u8(&mut hasher, proposal.artifact.labels.bits());
    feed_u8(&mut hasher, proposal.artifact.classification.code());
    feed_sources(&mut hasher, proposal.artifact.sources());
    feed_u32(&mut hasher, proposal.credential_id);
    feed_u8(&mut hasher, proposal.compensation.code());
    feed_u64(&mut hasher, proposal.expires_at);
    feed_u32(&mut hasher, proposal.max_spend);
    feed_u32(&mut hasher, policy_version);
    hasher.update(input_versions_digest);
    hasher.finalize()
}

fn idempotency_key_for(effect_id: u64, plan_digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.effects.idempotency.v1");
    feed_u8(&mut hasher, 0);
    feed_u64(&mut hasher, effect_id);
    hasher.update(plan_digest);
    hasher.finalize()
}

/// Policy-evaluated canonical effect plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectPlan {
    proposal: EffectProposal,
    policy_version: u32,
    plan_digest: [u8; 32],
    input_versions_digest: [u8; 32],
    idempotency_key: [u8; 32],
}

impl EffectPlan {
    pub const fn proposal(&self) -> &EffectProposal {
        &self.proposal
    }

    pub const fn policy_version(&self) -> u32 {
        self.policy_version
    }

    pub const fn plan_digest(&self) -> [u8; 32] {
        self.plan_digest
    }

    pub const fn input_versions_digest(&self) -> [u8; 32] {
        self.input_versions_digest
    }

    pub const fn idempotency_key(&self) -> [u8; 32] {
        self.idempotency_key
    }

    /// Build the request passed to the executor/provider (no secret material).
    pub const fn request(&self) -> ProviderRequest {
        ProviderRequest {
            effect_id: self.proposal.effect_id,
            provider_id: self.proposal.provider_id,
            destination_id: self.proposal.destination.id,
            credential_id: self.proposal.credential_id,
            plan_digest: self.plan_digest,
            payload_digest: self.proposal.artifact.digest,
            idempotency_key: self.idempotency_key,
        }
    }
}

/// Evaluate policy for a proposal against authority, flow policy, and monotonic tick.
///
/// Checks rights, destination grant, expiry, spend, compensation authority,
/// network access, restricted-release blocking, and explicit label flow.
pub fn evaluate_policy(
    proposal: &EffectProposal,
    authority: &Authority,
    policy: &FlowPolicy,
    now_tick: u64,
) -> Result<EffectPlan, EffectError> {
    if policy.version() == 0 {
        return Err(EffectError::InvalidPolicy);
    }
    if authority.principal() != proposal.principal {
        return Err(EffectError::UnauthorizedPrincipal);
    }
    if authority.rights() & AUTH_EXECUTE == 0 {
        return Err(EffectError::MissingAuthority);
    }
    if now_tick >= proposal.expires_at {
        return Err(EffectError::ProposalExpired);
    }
    if proposal.max_spend > authority.max_spend {
        return Err(EffectError::SpendLimitExceeded);
    }
    let class = proposal.destination.class;
    if !authority.grants_destination(class) {
        return Err(EffectError::DestinationNotAuthorized);
    }
    if proposal.compensation != Compensation::None && authority.rights() & AUTH_COMPENSATE == 0 {
        return Err(EffectError::CompensationNotAuthorized);
    }
    if class != DestinationClass::LocalVault && authority.rights() & AUTH_RELEASE == 0 {
        return Err(EffectError::ReleaseNotAuthorized);
    }
    if class == DestinationClass::ExternalNetwork && authority.rights() & AUTH_NETWORK == 0 {
        return Err(EffectError::NetworkRequired);
    }
    if proposal.artifact.classification == Label::Restricted
        && class == DestinationClass::ExternalNetwork
    {
        return Err(EffectError::RestrictedReleaseBlocked);
    }
    if !policy.allows(proposal.artifact.classification, class) {
        return Err(EffectError::FlowDenied);
    }
    let input_versions_digest = source_refs_digest(proposal.artifact.sources());
    let plan_digest = compute_plan_digest(proposal, policy.version(), &input_versions_digest);
    let idempotency_key = idempotency_key_for(proposal.effect_id, &plan_digest);
    Ok(EffectPlan {
        proposal: *proposal,
        policy_version: policy.version(),
        plan_digest,
        input_versions_digest,
        idempotency_key,
    })
}

/// Canonical approval bound to plan digest, payload, destination identity,
/// pinned input versions, expiry, and policy version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    pub plan_digest: [u8; 32],
    pub payload_digest: [u8; 32],
    pub destination_id: u32,
    pub destination_class: DestinationClass,
    pub input_versions_digest: [u8; 32],
    pub expires_at: u64,
    pub policy_version: u32,
    pub approver: u32,
    pub approved_tick: u64,
}

impl Approval {
    /// Create a canonical approval for an evaluated plan.
    pub fn for_plan(
        plan: &EffectPlan,
        approver: u32,
        approved_tick: u64,
    ) -> Result<Self, EffectError> {
        let proposal = plan.proposal;
        if approver == 0 || approved_tick >= proposal.expires_at {
            return Err(EffectError::InvalidApproval);
        }
        Ok(Self {
            plan_digest: plan.plan_digest,
            payload_digest: proposal.artifact.digest,
            destination_id: proposal.destination.id,
            destination_class: proposal.destination.class,
            input_versions_digest: plan.input_versions_digest,
            expires_at: proposal.expires_at,
            policy_version: plan.policy_version,
            approver,
            approved_tick,
        })
    }

    /// Canonical digest of every approval binding field.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"auxos.effects.approval.v1");
        feed_u8(&mut hasher, 0);
        hasher.update(&self.plan_digest);
        hasher.update(&self.payload_digest);
        feed_u32(&mut hasher, self.destination_id);
        feed_u8(&mut hasher, self.destination_class.code());
        hasher.update(&self.input_versions_digest);
        feed_u64(&mut hasher, self.expires_at);
        feed_u32(&mut hasher, self.policy_version);
        feed_u32(&mut hasher, self.approver);
        feed_u64(&mut hasher, self.approved_tick);
        hasher.finalize()
    }
}

/// Verify approval binding, expiry, policy version, and current input versions.
///
/// Any changed bound value fails closed with [`EffectError::StaleApproval`].
pub fn verify_approval(
    plan: &EffectPlan,
    approval: &Approval,
    policy: &FlowPolicy,
    current_sources: &[SourceRef],
    now_tick: u64,
) -> Result<(), EffectError> {
    let proposal = plan.proposal;
    let binding_matches = approval.plan_digest == plan.plan_digest
        && approval.payload_digest == proposal.artifact.digest
        && approval.destination_id == proposal.destination.id
        && approval.destination_class == proposal.destination.class
        && approval.input_versions_digest == plan.input_versions_digest
        && approval.expires_at == proposal.expires_at
        && approval.policy_version == plan.policy_version;
    if !binding_matches
        || approval.approver == 0
        || approval.approved_tick >= approval.expires_at
        || policy.version() != plan.policy_version
        || now_tick < approval.approved_tick
        || now_tick >= approval.expires_at
        || source_refs_digest(current_sources) != plan.input_versions_digest
    {
        return Err(EffectError::StaleApproval);
    }
    Ok(())
}

/// Per-dispatch context: current policy, authority, inputs, and monotonic tick.
#[derive(Debug, Clone, Copy)]
pub struct DispatchContext<'a> {
    pub policy: &'a FlowPolicy,
    pub authority: &'a Authority,
    pub current_sources: &'a [SourceRef],
    pub now_tick: u64,
}

fn recheck_authorized(
    plan: &EffectPlan,
    approval: &Approval,
    context: &DispatchContext<'_>,
) -> Result<(), EffectError> {
    verify_approval(
        plan,
        approval,
        context.policy,
        context.current_sources,
        context.now_tick,
    )?;
    let current = evaluate_policy(
        plan.proposal(),
        context.authority,
        context.policy,
        context.now_tick,
    )?;
    if current.plan_digest != plan.plan_digest || current.policy_version != plan.policy_version {
        return Err(EffectError::StaleApproval);
    }
    Ok(())
}

/// Durable effect journal state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum JournalState {
    Dispatching = 1,
    Unknown = 2,
    Succeeded = 3,
    Failed = 4,
    ConfirmedNotApplied = 5,
    CompensationPending = 6,
    Compensated = 7,
    CompensationUnknown = 8,
}

impl JournalState {
    pub const fn code(self) -> u8 {
        self as u8
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Dispatching),
            2 => Some(Self::Unknown),
            3 => Some(Self::Succeeded),
            4 => Some(Self::Failed),
            5 => Some(Self::ConfirmedNotApplied),
            6 => Some(Self::CompensationPending),
            7 => Some(Self::Compensated),
            8 => Some(Self::CompensationUnknown),
            _ => None,
        }
    }
}

/// Append-only durable dispatch/reconciliation record (encoded in one chunk).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalRecord {
    pub effect_id: u64,
    pub provider_id: u32,
    pub credential_id: u32,
    pub plan_digest: [u8; 32],
    pub approval_digest: [u8; 32],
    pub payload_digest: [u8; 32],
    pub state: JournalState,
    pub attempt: u8,
    pub receipt_id: u64,
}

const EMPTY_JOURNAL_RECORD: JournalRecord = JournalRecord {
    effect_id: 0,
    provider_id: 0,
    credential_id: 0,
    plan_digest: [0u8; 32],
    approval_digest: [0u8; 32],
    payload_digest: [0u8; 32],
    state: JournalState::Dispatching,
    attempt: 0,
    receipt_id: 0,
};

fn encode_record(record: &JournalRecord) -> [u8; JOURNAL_RECORD_BYTES] {
    let mut buffer = [0u8; JOURNAL_RECORD_BYTES];
    let mut offset = 0usize;
    write_bytes(&mut buffer, &mut offset, &JOURNAL_MAGIC);
    write_bytes(&mut buffer, &mut offset, &[JOURNAL_SCHEMA]);
    write_bytes(&mut buffer, &mut offset, &[record.state.code()]);
    write_bytes(&mut buffer, &mut offset, &[record.attempt]);
    write_bytes(&mut buffer, &mut offset, &record.effect_id.to_le_bytes());
    write_bytes(&mut buffer, &mut offset, &record.provider_id.to_le_bytes());
    write_bytes(
        &mut buffer,
        &mut offset,
        &record.credential_id.to_le_bytes(),
    );
    write_bytes(&mut buffer, &mut offset, &record.plan_digest);
    write_bytes(&mut buffer, &mut offset, &record.approval_digest);
    write_bytes(&mut buffer, &mut offset, &record.payload_digest);
    write_bytes(&mut buffer, &mut offset, &record.receipt_id.to_le_bytes());
    buffer
}

fn write_bytes(buffer: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let end = *offset + bytes.len();
    if end <= buffer.len() {
        buffer[*offset..end].copy_from_slice(bytes);
        *offset = end;
    }
}

fn read_array<const N: usize>(buffer: &[u8], offset: &mut usize) -> Result<[u8; N], EffectError> {
    let end = offset.checked_add(N).ok_or(EffectError::InvalidJournal)?;
    let slice = buffer
        .get(*offset..end)
        .ok_or(EffectError::InvalidJournal)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    *offset = end;
    Ok(out)
}

fn decode_record(buffer: &[u8; JOURNAL_RECORD_BYTES]) -> Result<JournalRecord, EffectError> {
    let mut offset = 0usize;
    let magic: [u8; 4] = read_array(buffer, &mut offset)?;
    if magic != JOURNAL_MAGIC {
        return Err(EffectError::InvalidJournal);
    }
    let schema: [u8; 1] = read_array(buffer, &mut offset)?;
    if schema[0] != JOURNAL_SCHEMA {
        return Err(EffectError::InvalidJournal);
    }
    let state_raw: [u8; 1] = read_array(buffer, &mut offset)?;
    let state = JournalState::from_code(state_raw[0]).ok_or(EffectError::InvalidJournal)?;
    let attempt: [u8; 1] = read_array(buffer, &mut offset)?;
    let effect_id = u64::from_le_bytes(read_array(buffer, &mut offset)?);
    let provider_id = u32::from_le_bytes(read_array(buffer, &mut offset)?);
    let credential_id = u32::from_le_bytes(read_array(buffer, &mut offset)?);
    let plan_digest = read_array(buffer, &mut offset)?;
    let approval_digest = read_array(buffer, &mut offset)?;
    let payload_digest = read_array(buffer, &mut offset)?;
    let receipt_id = u64::from_le_bytes(read_array(buffer, &mut offset)?);
    if offset != JOURNAL_RECORD_BYTES {
        return Err(EffectError::InvalidJournal);
    }
    Ok(JournalRecord {
        effect_id,
        provider_id,
        credential_id,
        plan_digest,
        approval_digest,
        payload_digest,
        state,
        attempt: attempt[0],
        receipt_id,
    })
}

/// Durable append-only effect journal over encrypted STORE branches.
pub struct DurableJournal<S: BlockDevice> {
    store: StorageService<S>,
    records: [JournalRecord; MAX_JOURNAL_RECORDS],
    record_count: usize,
}

impl<S: BlockDevice> fmt::Debug for DurableJournal<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DurableJournal")
            .field("records", &&self.records[..self.record_count])
            .finish()
    }
}

impl<S: BlockDevice> DurableJournal<S> {
    /// Open or initialize a durable effect journal in `store`.
    pub fn open(device: S, master_key: &[u8; AEAD_KEY_BYTES]) -> Result<Self, EffectError> {
        let mut store = StorageService::open(device, master_key).map_err(EffectError::Storage)?;
        match store.create_domain(EFFECT_DOMAIN) {
            Ok(()) | Err(StorageError::DomainExists) => {}
            Err(error) => return Err(EffectError::Storage(error)),
        }
        let mut journal = Self {
            store,
            records: [EMPTY_JOURNAL_RECORD; MAX_JOURNAL_RECORDS],
            record_count: 0,
        };
        journal.replay()?;
        Ok(journal)
    }

    fn replay(&mut self) -> Result<(), EffectError> {
        let mut seen_gap = false;
        for branch in JOURNAL_BRANCHES {
            let mut slot = 0usize;
            while slot < JOURNAL_OBJECTS_PER_BRANCH {
                let mut name = [0u8; 2];
                name[0] = b'e';
                name[1] = b'1' + slot as u8;
                match self.store.object_id_by_name(EFFECT_DOMAIN, branch, &name) {
                    Ok(id) => {
                        if seen_gap || self.record_count >= MAX_JOURNAL_RECORDS {
                            return Err(EffectError::InvalidJournal);
                        }
                        let mut raw = [0u8; JOURNAL_RECORD_BYTES];
                        let written = self
                            .store
                            .read_object(EFFECT_DOMAIN, branch, id, &mut raw)
                            .map_err(EffectError::Storage)?;
                        if written != JOURNAL_RECORD_BYTES {
                            return Err(EffectError::InvalidJournal);
                        }
                        self.records[self.record_count] = decode_record(&raw)?;
                        self.record_count += 1;
                    }
                    Err(StorageError::ObjectNotFound) | Err(StorageError::BranchNotFound) => {
                        seen_gap = true;
                    }
                    Err(error) => return Err(EffectError::Storage(error)),
                }
                slot += 1;
            }
        }
        Ok(())
    }

    fn append(&mut self, record: JournalRecord) -> Result<(), EffectError> {
        if self.record_count >= MAX_JOURNAL_RECORDS {
            return Err(EffectError::JournalFull);
        }
        let index = self.record_count;
        let segment = index / JOURNAL_OBJECTS_PER_BRANCH;
        let slot = index % JOURNAL_OBJECTS_PER_BRANCH;
        let branch = JOURNAL_BRANCHES[segment];
        if slot == 0 {
            match self.store.create_branch(EFFECT_DOMAIN, branch) {
                Ok(()) | Err(StorageError::BranchExists) => {}
                Err(error) => return Err(EffectError::Storage(error)),
            }
        }
        let mut name = [0u8; 2];
        name[0] = b'e';
        name[1] = b'1' + slot as u8;
        let encoded = encode_record(&record);
        let _object_id = self
            .store
            .put_object(EFFECT_DOMAIN, branch, &name, &encoded)
            .map_err(EffectError::Storage)?;
        self.records[index] = record;
        self.record_count += 1;
        Ok(())
    }

    /// Number of durable records retained.
    pub const fn record_count(&self) -> usize {
        self.record_count
    }

    /// All durable records in append order.
    pub fn records(&self) -> &[JournalRecord] {
        &self.records[..self.record_count]
    }

    /// Remaining append capacity.
    pub const fn remaining(&self) -> usize {
        MAX_JOURNAL_RECORDS - self.record_count
    }

    /// Latest durable record for an effect, if any.
    pub fn latest(&self, effect_id: u64) -> Option<JournalRecord> {
        let mut index = self.record_count;
        while index > 0 {
            index -= 1;
            let record = self.records[index];
            if record.effect_id == effect_id {
                return Some(record);
            }
        }
        None
    }

    /// Consume the journal and return the underlying block device.
    pub fn into_device(self) -> S {
        self.store.into_device()
    }
}

/// Executor-only credential binding referencing identity service records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialBinding {
    pub session_id: SessionId,
    pub principal: PrincipalId,
    pub key_id: KeyId,
    pub credential_id: CredentialId,
    pub scope: u32,
    pub rights: u8,
}

impl CredentialBinding {
    /// Construct a binding; all identifiers and rights must be nonzero.
    pub fn new(
        session_id: SessionId,
        principal: PrincipalId,
        key_id: KeyId,
        credential_id: CredentialId,
        scope: u32,
        rights: u8,
    ) -> Result<Self, EffectError> {
        if session_id == 0
            || principal == 0
            || key_id == 0
            || credential_id == 0
            || scope == 0
            || rights == 0
        {
            return Err(EffectError::CredentialDenied);
        }
        Ok(Self {
            session_id,
            principal,
            key_id,
            credential_id,
            scope,
            rights,
        })
    }
}

/// Executor owning credential validation and secret access.
///
/// Public callers and providers receive only request-bound authentication
/// proofs; the decrypted key exists only inside executor stack frames and is
/// zeroized before returning.
pub struct Executor {
    identity: IdentityService,
    session_id: SessionId,
    principal: PrincipalId,
    key_id: KeyId,
    credential_id: CredentialId,
    scope: u32,
    rights: u8,
}

impl fmt::Debug for Executor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Executor")
            .field("principal", &self.principal)
            .field("credential_id", &self.credential_id)
            .field("scope", &self.scope)
            .field("rights", &self.rights)
            .finish()
    }
}

impl Executor {
    /// Create an executor after validating session ownership and credential.
    ///
    /// The executor credential must carry [`EFFECT_CREDENTIAL_RIGHTS`] in
    /// addition to any caller-requested rights; a partial-rights binding is
    /// rejected rather than used to sign provider proofs.
    pub fn new(identity: IdentityService, binding: CredentialBinding) -> Result<Self, EffectError> {
        if binding.session_id == 0
            || binding.principal == 0
            || binding.key_id == 0
            || binding.credential_id == 0
            || binding.scope == 0
            || binding.rights == 0
            || (binding.rights & EFFECT_CREDENTIAL_RIGHTS) != EFFECT_CREDENTIAL_RIGHTS
        {
            return Err(EffectError::CredentialDenied);
        }
        let session_principal = identity
            .session_principal(binding.session_id)
            .map_err(|_| EffectError::CredentialDenied)?;
        if session_principal != binding.principal {
            return Err(EffectError::CredentialDenied);
        }
        identity
            .validate_credential(
                binding.session_id,
                binding.credential_id,
                binding.scope,
                binding.rights,
            )
            .map_err(|_| EffectError::CredentialDenied)?;
        Ok(Self {
            identity,
            session_id: binding.session_id,
            principal: binding.principal,
            key_id: binding.key_id,
            credential_id: binding.credential_id,
            scope: binding.scope,
            rights: binding.rights,
        })
    }

    pub const fn credential_id(&self) -> CredentialId {
        self.credential_id
    }

    pub const fn principal(&self) -> PrincipalId {
        self.principal
    }

    pub const fn scope(&self) -> u32 {
        self.scope
    }

    /// Validate credential existence, scope, rights, expiry, and request match.
    pub fn authorize_request(&self, request: &ProviderRequest) -> Result<(), EffectError> {
        if request.credential_id != self.credential_id || request.destination_id != self.scope {
            return Err(EffectError::CredentialDenied);
        }
        self.identity
            .validate_credential(self.session_id, self.credential_id, self.scope, self.rights)
            .map_err(|_| EffectError::CredentialDenied)
    }

    fn with_auth_proof<R>(
        &mut self,
        request: &ProviderRequest,
        operation: AuthOperation,
        call: impl FnOnce(&AuthProof) -> R,
    ) -> Result<R, EffectError> {
        self.authorize_request(request)?;
        let mut secret = [0u8; MAX_SECRET_BYTES];
        let length = match self
            .identity
            .read_key(self.session_id, self.key_id, &mut secret)
        {
            Ok(length) => length,
            Err(_) => {
                zeroize(&mut secret);
                return Err(EffectError::CredentialUnavailable);
            }
        };
        let mac = auth_mac(&secret[..length], request, operation);
        zeroize(&mut secret);
        let proof = AuthProof {
            credential_id: self.credential_id,
            mac,
        };
        Ok(call(&proof))
    }

    /// Authenticate and invoke provider delivery. Secret stays inside executor.
    pub fn deliver<P: Provider>(
        &mut self,
        provider: &mut P,
        request: &ProviderRequest,
    ) -> Result<ProviderReply, EffectError> {
        self.with_auth_proof(request, AuthOperation::Deliver, |proof| {
            provider.deliver(request, proof)
        })
    }

    /// Authenticate and invoke declared provider compensation.
    pub fn compensate<P: Provider>(
        &mut self,
        provider: &mut P,
        request: &ProviderRequest,
    ) -> Result<ProviderReply, EffectError> {
        self.with_auth_proof(request, AuthOperation::Compensate, |proof| {
            provider.compensate(request, proof)
        })
    }

    /// Revoke this executor's credential; subsequent dispatches fail closed.
    pub fn revoke_credential(&mut self) -> Result<(), EffectError> {
        self.identity
            .revoke_credential(self.session_id, self.credential_id)
            .map_err(|_| EffectError::CredentialDenied)
    }
}

fn zeroize(bytes: &mut [u8]) {
    for byte in bytes {
        *byte = 0;
    }
}

/// Authentication operation covered by the request-bound proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOperation {
    Deliver = 1,
    Compensate = 2,
}

impl AuthOperation {
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Request-bound authentication proof emitted by the executor to a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthProof {
    pub credential_id: u32,
    pub mac: [u8; 32],
}

/// Provider request bound to the evaluated plan; carries no secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderRequest {
    pub effect_id: u64,
    pub provider_id: u32,
    pub destination_id: u32,
    pub credential_id: u32,
    pub plan_digest: [u8; 32],
    pub payload_digest: [u8; 32],
    pub idempotency_key: [u8; 32],
}

struct Transcript {
    bytes: [u8; TRANSCRIPT_BYTES],
    len: usize,
}

impl Transcript {
    const fn new() -> Self {
        Self {
            bytes: [0u8; TRANSCRIPT_BYTES],
            len: 0,
        }
    }

    fn push(&mut self, data: &[u8]) {
        let end = self.len + data.len();
        if end <= self.bytes.len() {
            self.bytes[self.len..end].copy_from_slice(data);
            self.len = end;
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Compute the request-bound authentication MAC for an executor credential.
///
/// Executors call this only after validating the credential; the raw secret is
/// never returned or included in the proof.
pub fn auth_mac(secret: &[u8], request: &ProviderRequest, operation: AuthOperation) -> [u8; 32] {
    let mut transcript = Transcript::new();
    transcript.push(AUTH_DOMAIN);
    transcript.push(&[0]);
    transcript.push(&[operation.code()]);
    transcript.push(&request.credential_id.to_le_bytes());
    transcript.push(&request.provider_id.to_le_bytes());
    transcript.push(&request.destination_id.to_le_bytes());
    transcript.push(&request.effect_id.to_le_bytes());
    transcript.push(&request.idempotency_key);
    transcript.push(&request.plan_digest);
    transcript.push(&request.payload_digest);
    hmac_sha256(secret, transcript.as_slice())
}

/// Provider capability and destination identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderDescriptor {
    pub id: u32,
    pub destination: Destination,
    pub dedup: bool,
    pub supports_compensation: bool,
}

/// Provider reply to a delivery or compensation attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderReply {
    Applied { receipt: u64 },
    ReplyLost,
    Rejected,
    AuthRejected,
}

/// Provider reconciliation status for an effect or compensation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderStatus {
    Applied { receipt: u64 },
    NotApplied,
    Unknown,
}

/// Reconciliation query bound to an effect and its idempotency key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderQuery {
    pub effect_id: u64,
    pub idempotency_key: [u8; 32],
}

/// External effect provider contract. Implementations are transport adapters;
/// test fixtures live only in tests.
pub trait Provider {
    fn descriptor(&self) -> ProviderDescriptor;
    fn deliver(&mut self, request: &ProviderRequest, auth: &AuthProof) -> ProviderReply;
    fn reconcile(&mut self, query: &ProviderQuery) -> ProviderStatus;
    fn compensate(&mut self, request: &ProviderRequest, auth: &AuthProof) -> ProviderReply;
    fn reconcile_compensation(&mut self, query: &ProviderQuery) -> ProviderStatus;
}

/// Outcome of a durable dispatch attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchOutcome {
    Applied { receipt: u64 },
    Unknown { effect_id: u64, attempts: u8 },
}

/// Outcome of provider reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Applied { receipt: u64 },
    NotApplied,
    Unknown,
}

/// Outcome of a durable compensation attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompensationOutcome {
    Compensated { receipt: u64 },
    Unknown { effect_id: u64 },
}

fn next_record(
    base: &JournalRecord,
    state: JournalState,
    attempt: u8,
    receipt_id: u64,
) -> JournalRecord {
    JournalRecord {
        effect_id: base.effect_id,
        provider_id: base.provider_id,
        credential_id: base.credential_id,
        plan_digest: base.plan_digest,
        approval_digest: base.approval_digest,
        payload_digest: base.payload_digest,
        state,
        attempt,
        receipt_id,
    }
}

fn request_from_record(record: &JournalRecord, descriptor: &ProviderDescriptor) -> ProviderRequest {
    ProviderRequest {
        effect_id: record.effect_id,
        provider_id: descriptor.id,
        destination_id: descriptor.destination.id,
        credential_id: record.credential_id,
        plan_digest: record.plan_digest,
        payload_digest: record.payload_digest,
        idempotency_key: idempotency_key_for(record.effect_id, &record.plan_digest),
    }
}

fn record_matches_plan(record: &JournalRecord, plan: &EffectPlan) -> bool {
    let proposal = plan.proposal();
    record.effect_id == proposal.effect_id()
        && record.provider_id == proposal.provider_id()
        && record.credential_id == proposal.credential_id()
        && record.plan_digest == plan.plan_digest()
        && record.payload_digest == proposal.artifact().digest()
}

fn check_provider<P: Provider>(
    provider: &P,
    plan: &EffectPlan,
) -> Result<ProviderDescriptor, EffectError> {
    let descriptor = provider.descriptor();
    let proposal = plan.proposal();
    if descriptor.id != proposal.provider_id() || descriptor.destination != proposal.destination() {
        return Err(EffectError::ProviderMismatch);
    }
    Ok(descriptor)
}

/// Durably dispatch an approved effect.
///
/// Writes a `Dispatching` journal record before any provider call. A lost reply
/// records `Unknown` and never resends on the next dispatch call.
pub fn dispatch<S: BlockDevice, P: Provider>(
    journal: &mut DurableJournal<S>,
    provider: &mut P,
    executor: &mut Executor,
    plan: &EffectPlan,
    approval: &Approval,
    context: &DispatchContext<'_>,
) -> Result<DispatchOutcome, EffectError> {
    let descriptor = check_provider(provider, plan)?;
    recheck_authorized(plan, approval, context)?;
    if let Some(record) = journal.latest(plan.proposal().effect_id()) {
        if !record_matches_plan(&record, plan) {
            return Err(EffectError::EffectStateConflict);
        }
        return match record.state {
            JournalState::Succeeded => Ok(DispatchOutcome::Applied {
                receipt: record.receipt_id,
            }),
            JournalState::Dispatching | JournalState::Unknown => Ok(DispatchOutcome::Unknown {
                effect_id: record.effect_id,
                attempts: record.attempt,
            }),
            _ => Err(EffectError::EffectStateConflict),
        };
    }
    if journal.remaining() < 2 {
        return Err(EffectError::JournalFull);
    }
    let request = plan.request();
    if descriptor.id != request.provider_id
        || descriptor.destination.id != request.destination_id
        || descriptor.destination.class != plan.proposal().destination.class
    {
        return Err(EffectError::ProviderMismatch);
    }
    executor.authorize_request(&request)?;
    let base = JournalRecord {
        effect_id: request.effect_id,
        provider_id: request.provider_id,
        credential_id: request.credential_id,
        plan_digest: request.plan_digest,
        approval_digest: approval.digest(),
        payload_digest: request.payload_digest,
        state: JournalState::Dispatching,
        attempt: 1,
        receipt_id: 0,
    };
    journal.append(base)?;
    let reply = match executor.deliver(provider, &request) {
        Ok(reply) => reply,
        Err(error) => {
            journal.append(next_record(&base, JournalState::Failed, 1, 0))?;
            return Err(error);
        }
    };
    match reply {
        ProviderReply::Applied { receipt } if receipt != 0 => {
            journal.append(next_record(&base, JournalState::Succeeded, 1, receipt))?;
            Ok(DispatchOutcome::Applied { receipt })
        }
        ProviderReply::Applied { .. } | ProviderReply::ReplyLost => {
            journal.append(next_record(&base, JournalState::Unknown, 1, 0))?;
            Ok(DispatchOutcome::Unknown {
                effect_id: request.effect_id,
                attempts: 1,
            })
        }
        ProviderReply::Rejected => {
            journal.append(next_record(&base, JournalState::Failed, 1, 0))?;
            Err(EffectError::ProviderRejected)
        }
        ProviderReply::AuthRejected => {
            journal.append(next_record(&base, JournalState::Failed, 1, 0))?;
            Err(EffectError::ProviderAuthRejected)
        }
    }
}

/// Reconcile an uncertain or in-flight effect with its provider.
///
/// Queries provider state first. Only a deduplicating provider may be retried
/// with the same idempotency key; non-deduplicating providers are never resent
/// and remain explicitly `Unknown` until the provider reports a definite state.
pub fn reconcile<S: BlockDevice, P: Provider>(
    journal: &mut DurableJournal<S>,
    provider: &mut P,
    executor: &mut Executor,
    effect_id: u64,
) -> Result<ReconcileOutcome, EffectError> {
    let Some(record) = journal.latest(effect_id) else {
        return Err(EffectError::EffectNotFound);
    };
    let descriptor = provider.descriptor();
    if descriptor.id != record.provider_id {
        return Err(EffectError::ProviderMismatch);
    }
    match record.state {
        JournalState::Succeeded => {
            return Ok(ReconcileOutcome::Applied {
                receipt: record.receipt_id,
            });
        }
        JournalState::ConfirmedNotApplied => return Ok(ReconcileOutcome::NotApplied),
        JournalState::Dispatching | JournalState::Unknown => {}
        _ => return Err(EffectError::EffectStateConflict),
    }
    let query = ProviderQuery {
        effect_id: record.effect_id,
        idempotency_key: idempotency_key_for(record.effect_id, &record.plan_digest),
    };
    match provider.reconcile(&query) {
        ProviderStatus::Applied { receipt } if receipt != 0 => {
            journal.append(next_record(
                &record,
                JournalState::Succeeded,
                record.attempt,
                receipt,
            ))?;
            Ok(ReconcileOutcome::Applied { receipt })
        }
        ProviderStatus::NotApplied => {
            journal.append(next_record(
                &record,
                JournalState::ConfirmedNotApplied,
                record.attempt,
                0,
            ))?;
            Ok(ReconcileOutcome::NotApplied)
        }
        ProviderStatus::Applied { .. } | ProviderStatus::Unknown => {
            if descriptor.dedup {
                if journal.remaining() < 1 {
                    return Err(EffectError::JournalFull);
                }
                let request = request_from_record(&record, &descriptor);
                let reply = executor.deliver(provider, &request)?;
                let next_attempt = record.attempt.saturating_add(1);
                match reply {
                    ProviderReply::Applied { receipt } if receipt != 0 => {
                        journal.append(next_record(
                            &record,
                            JournalState::Succeeded,
                            next_attempt,
                            receipt,
                        ))?;
                        Ok(ReconcileOutcome::Applied { receipt })
                    }
                    ProviderReply::ReplyLost | ProviderReply::Applied { .. } => {
                        if record.state == JournalState::Dispatching {
                            journal.append(next_record(
                                &record,
                                JournalState::Unknown,
                                next_attempt,
                                0,
                            ))?;
                        }
                        Ok(ReconcileOutcome::Unknown)
                    }
                    ProviderReply::Rejected => {
                        journal.append(next_record(
                            &record,
                            JournalState::Failed,
                            next_attempt,
                            0,
                        ))?;
                        Err(EffectError::ProviderRejected)
                    }
                    ProviderReply::AuthRejected => {
                        journal.append(next_record(
                            &record,
                            JournalState::Failed,
                            next_attempt,
                            0,
                        ))?;
                        Err(EffectError::ProviderAuthRejected)
                    }
                }
            } else {
                if record.state == JournalState::Dispatching && journal.remaining() >= 1 {
                    journal.append(next_record(
                        &record,
                        JournalState::Unknown,
                        record.attempt,
                        0,
                    ))?;
                }
                Ok(ReconcileOutcome::Unknown)
            }
        }
    }
}

/// Durably dispatch compensation for a successfully delivered effect.
pub fn compensate<S: BlockDevice, P: Provider>(
    journal: &mut DurableJournal<S>,
    provider: &mut P,
    executor: &mut Executor,
    plan: &EffectPlan,
    approval: &Approval,
    context: &DispatchContext<'_>,
) -> Result<CompensationOutcome, EffectError> {
    let descriptor = check_provider(provider, plan)?;
    if !descriptor.supports_compensation {
        return Err(EffectError::CompensationUnsupported);
    }
    if plan.proposal().compensation() == Compensation::None {
        return Err(EffectError::NoCompensationDeclared);
    }
    recheck_authorized(plan, approval, context)?;
    let effect_id = plan.proposal().effect_id();
    let Some(record) = journal.latest(effect_id) else {
        return Err(EffectError::EffectNotFound);
    };
    if !record_matches_plan(&record, plan) {
        return Err(EffectError::EffectStateConflict);
    }
    match record.state {
        JournalState::Compensated => {
            return Ok(CompensationOutcome::Compensated {
                receipt: record.receipt_id,
            });
        }
        JournalState::CompensationPending | JournalState::CompensationUnknown => {
            return Ok(CompensationOutcome::Unknown { effect_id });
        }
        JournalState::Succeeded => {}
        _ => return Err(EffectError::EffectStateConflict),
    }
    if journal.remaining() < 2 {
        return Err(EffectError::JournalFull);
    }
    let request = plan.request();
    executor.authorize_request(&request)?;
    let base = JournalRecord {
        effect_id: request.effect_id,
        provider_id: request.provider_id,
        credential_id: request.credential_id,
        plan_digest: request.plan_digest,
        approval_digest: approval.digest(),
        payload_digest: request.payload_digest,
        state: JournalState::CompensationPending,
        attempt: 1,
        receipt_id: 0,
    };
    journal.append(base)?;
    let reply = match executor.compensate(provider, &request) {
        Ok(reply) => reply,
        Err(error) => {
            journal.append(next_record(&base, JournalState::Failed, 1, 0))?;
            return Err(error);
        }
    };
    match reply {
        ProviderReply::Applied { receipt } if receipt != 0 => {
            journal.append(next_record(&base, JournalState::Compensated, 1, receipt))?;
            Ok(CompensationOutcome::Compensated { receipt })
        }
        ProviderReply::Applied { .. } | ProviderReply::ReplyLost => {
            journal.append(next_record(&base, JournalState::CompensationUnknown, 1, 0))?;
            Ok(CompensationOutcome::Unknown { effect_id })
        }
        ProviderReply::Rejected => {
            journal.append(next_record(&base, JournalState::Failed, 1, 0))?;
            Err(EffectError::ProviderRejected)
        }
        ProviderReply::AuthRejected => {
            journal.append(next_record(&base, JournalState::Failed, 1, 0))?;
            Err(EffectError::ProviderAuthRejected)
        }
    }
}

/// Reconcile a pending or unknown compensation with the provider.
pub fn reconcile_compensation<S: BlockDevice, P: Provider>(
    journal: &mut DurableJournal<S>,
    provider: &mut P,
    effect_id: u64,
) -> Result<ReconcileOutcome, EffectError> {
    let Some(record) = journal.latest(effect_id) else {
        return Err(EffectError::EffectNotFound);
    };
    let descriptor = provider.descriptor();
    if descriptor.id != record.provider_id {
        return Err(EffectError::ProviderMismatch);
    }
    match record.state {
        JournalState::Compensated => {
            return Ok(ReconcileOutcome::Applied {
                receipt: record.receipt_id,
            });
        }
        JournalState::CompensationPending | JournalState::CompensationUnknown => {}
        _ => return Err(EffectError::EffectStateConflict),
    }
    let query = ProviderQuery {
        effect_id: record.effect_id,
        idempotency_key: idempotency_key_for(record.effect_id, &record.plan_digest),
    };
    match provider.reconcile_compensation(&query) {
        ProviderStatus::Applied { receipt } if receipt != 0 => {
            journal.append(next_record(
                &record,
                JournalState::Compensated,
                record.attempt,
                receipt,
            ))?;
            Ok(ReconcileOutcome::Applied { receipt })
        }
        ProviderStatus::NotApplied => Ok(ReconcileOutcome::NotApplied),
        ProviderStatus::Applied { .. } | ProviderStatus::Unknown => {
            if record.state == JournalState::CompensationPending {
                if journal.remaining() < 1 {
                    return Err(EffectError::JournalFull);
                }
                journal.append(next_record(
                    &record,
                    JournalState::CompensationUnknown,
                    record.attempt,
                    0,
                ))?;
            }
            Ok(ReconcileOutcome::Unknown)
        }
    }
}
