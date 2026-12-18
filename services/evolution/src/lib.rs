//! AuxOS agent patch pipeline (`PATCH`, Release 4).
//!
//! Deterministic, bounded software model of an agent patch workflow built over the
//! `STORE` encrypted branch service, `KEYS` principals and reviewed crypto primitives:
//! isolated branch patch proposals, an independent evaluator-protected test runner,
//! authority manifest diffs with escalation denial, reproducible canonical image
//! builds, owner-only approval signing with test keys, and staged activation,
//! rollback and user-data preservation.
//!
//! Every key in `fixtures/test_keys.json` is a test key. This crate is a pipeline
//! model, not a compiler, deployment system or production signing service.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_block_service::BlockDevice;
use auxos_boot_handoff::sha256::Sha256;
use auxos_identity_service::crypto::hmac_sha256;
use auxos_identity_service::{KeyId, PrincipalId};
use auxos_storage_service::{
    BranchId, DomainId, MAX_CHUNK_BYTES, MAX_NAME_BYTES, MAX_OBJECT_CHUNKS, MAX_OBJECTS,
    StorageError, StorageService,
};

/// Domain used by the evolution pipeline fixtures.
pub const EVOLUTION_DOMAIN: DomainId = 2;
/// Branch object name holding the patchable source artifact.
pub const SOURCE_NAME: &[u8] = b"source";
/// Branch object name holding the independent evaluator definition.
pub const EVALUATOR_NAME: &[u8] = b"evaluator";
/// Branch object name holding the authority manifest.
pub const AUTHORITY_NAME: &[u8] = b"authority";
/// Data-branch object name holding persistent user data.
pub const USER_DATA_NAME: &[u8] = b"data";
/// Maximum bytes per STORE object in this bounded model.
pub const MAX_FILE_BYTES: usize = MAX_CHUNK_BYTES * MAX_OBJECT_CHUNKS;
/// Maximum authority grants in a manifest.
pub const MAX_AUTHORITY_GRANTS: usize = 8;
/// Fixed magic prefix of an encoded authority manifest.
pub const AUTHORITY_MAGIC: &[u8; 8] = b"AUXAUTH1";
/// Maximum test checks in one independent suite.
pub const MAX_TESTS: usize = 4;
/// Maximum bytes in one test check name.
pub const MAX_TEST_NAME_BYTES: usize = 24;
/// Maximum bytes in one test check pattern.
pub const MAX_TEST_PATTERN_BYTES: usize = 32;
/// Maximum file edits applied by one isolated proposal in this bounded model.
pub const MAX_PATCH_EDITS: usize = 2;
/// Pinned reproducible build recipe label.
pub const BUILD_RECIPE: &[u8] = b"auxos.evolution.repro.v1";
/// Magic prefix of the canonical software image stream.
pub const IMAGE_MAGIC: &[u8; 8] = b"AUXIMG01";
/// Schema version for all pipeline wire/digest records.
pub const SCHEMA_VERSION: u32 = 1;

const BRANCH_DIGEST_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-BRANCH-DIGEST-V1";
const PROPOSAL_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-PROPOSAL-V1";
const AUTHORITY_DIFF_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-AUTHORITY-DIFF-V1";
const SUITE_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-TEST-SUITE-V1";
const TEST_REPORT_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-TEST-REPORT-V1";
const IMAGE_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-IMAGE-V1";
const CANDIDATE_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-CANDIDATE-V1";
const APPROVAL_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-OWNER-APPROVAL-V1";
const APPROVAL_RECORD_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-APPROVAL-RECORD-V1";
const USER_DATA_DIGEST_DOMAIN: &[u8] = b"AUXOS-EVOLUTION-USER-DATA-V1";

const OLD_NAMES: [&[u8]; MAX_PATCH_EDITS] = [b"_evold0", b"_evold1"];

/// Fail-closed pipeline outcomes; all failed transitions leave durable STORE state
/// and pipeline active/staged/rollback state unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvolutionError {
    Storage(StorageError),
    InvalidArgument,
    InvalidBranches,
    InvalidPatch,
    InvalidBase,
    InvalidAuthority,
    InvalidTestSuite,
    InvalidOwnerKey,
    BaseBranchMissing,
    DataBranchMissing,
    BaseDigestMismatch,
    IsolatedBranchExists,
    EvaluatorModified,
    AuthorityEscalation,
    TestsFailed,
    BuildInputMissing,
    BuildNotReproducible,
    NoChanges,
    StaleProposal,
    StaleCandidate,
    CandidateMismatch,
    NotOwner,
    SelfApprovalDenied,
    InvalidSignature,
    ApprovalMismatch,
    StageAlreadyPending,
    NoStagedUpdate,
    NoRollbackAvailable,
    ActiveVersionCorrupt,
    RollbackVersionCorrupt,
    DataPreservationFailed,
    BufferTooSmall,
}

impl fmt::Display for EvolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "storage:{error}"),
            other => f.write_str(match other {
                Self::InvalidArgument => "invalid_argument",
                Self::InvalidBranches => "invalid_branches",
                Self::InvalidPatch => "invalid_patch",
                Self::InvalidBase => "invalid_base",
                Self::InvalidAuthority => "invalid_authority",
                Self::InvalidTestSuite => "invalid_test_suite",
                Self::InvalidOwnerKey => "invalid_owner_key",
                Self::BaseBranchMissing => "base_branch_missing",
                Self::DataBranchMissing => "data_branch_missing",
                Self::BaseDigestMismatch => "base_digest_mismatch",
                Self::IsolatedBranchExists => "isolated_branch_exists",
                Self::EvaluatorModified => "evaluator_modified",
                Self::AuthorityEscalation => "authority_escalation",
                Self::TestsFailed => "tests_failed",
                Self::BuildInputMissing => "build_input_missing",
                Self::BuildNotReproducible => "build_not_reproducible",
                Self::NoChanges => "no_changes",
                Self::StaleProposal => "stale_proposal",
                Self::StaleCandidate => "stale_candidate",
                Self::CandidateMismatch => "candidate_mismatch",
                Self::NotOwner => "not_owner",
                Self::SelfApprovalDenied => "self_approval_denied",
                Self::InvalidSignature => "invalid_signature",
                Self::ApprovalMismatch => "approval_mismatch",
                Self::StageAlreadyPending => "stage_already_pending",
                Self::NoStagedUpdate => "no_staged_update",
                Self::NoRollbackAvailable => "no_rollback_available",
                Self::ActiveVersionCorrupt => "active_version_corrupt",
                Self::RollbackVersionCorrupt => "rollback_version_corrupt",
                Self::DataPreservationFailed => "data_preservation_failed",
                Self::BufferTooSmall => "buffer_too_small",
                Self::Storage(_) => "storage",
            }),
        }
    }
}

impl From<StorageError> for EvolutionError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

// ---------------------------------------------------------------------------
// STORE branch helpers
// ---------------------------------------------------------------------------

fn read_named_into<S: BlockDevice>(
    store: &StorageService<S>,
    domain: DomainId,
    branch: BranchId,
    name: &[u8],
    out: &mut [u8],
) -> Result<Option<usize>, EvolutionError> {
    let id = match store.object_id_by_name(domain, branch, name) {
        Ok(id) => id,
        Err(StorageError::ObjectNotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let length = store.read_object(domain, branch, id, out)?;
    Ok(Some(length))
}

fn object_exists<S: BlockDevice>(
    store: &StorageService<S>,
    domain: DomainId,
    branch: BranchId,
    name: &[u8],
) -> Result<bool, EvolutionError> {
    match store.object_id_by_name(domain, branch, name) {
        Ok(_) => Ok(true),
        Err(StorageError::ObjectNotFound) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn update_with_named_file<S: BlockDevice>(
    hasher: &mut Sha256,
    store: &StorageService<S>,
    domain: DomainId,
    branch: BranchId,
    name: &[u8],
) -> Result<(), EvolutionError> {
    let mut buffer = [0u8; MAX_FILE_BYTES];
    match read_named_into(store, domain, branch, name, &mut buffer)? {
        Some(length) => {
            hasher.update(&[1u8]);
            hasher.update(&(length as u32).to_le_bytes());
            hasher.update(&buffer[..length]);
        }
        None => hasher.update(&[0u8]),
    }
    Ok(())
}

/// Canonical digest of a branch's tracked files (`source`, `evaluator`, `authority`)
/// and object count. Old renamed patch objects affect only the count.
pub fn branch_digest<S: BlockDevice>(
    store: &StorageService<S>,
    domain: DomainId,
    branch: BranchId,
) -> Result<[u8; 32], EvolutionError> {
    let count = store.branch_object_count(domain, branch)?;
    let mut hasher = Sha256::new();
    hasher.update(BRANCH_DIGEST_DOMAIN);
    hasher.update(&SCHEMA_VERSION.to_le_bytes());
    hasher.update(&(count as u32).to_le_bytes());
    for name in [SOURCE_NAME, EVALUATOR_NAME, AUTHORITY_NAME] {
        update_with_named_file(&mut hasher, store, domain, branch, name)?;
    }
    Ok(hasher.finalize())
}

// ---------------------------------------------------------------------------
// Authority manifests and diffs
// ---------------------------------------------------------------------------

/// One authority grant: capability identifier and nonzero rights bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityGrant {
    pub capability: u16,
    pub rights: u8,
}

impl AuthorityGrant {
    const fn empty() -> Self {
        Self {
            capability: 0,
            rights: 0,
        }
    }
}

/// Canonical sorted authority manifest, bounded by [`MAX_AUTHORITY_GRANTS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthoritySet {
    grants: [AuthorityGrant; MAX_AUTHORITY_GRANTS],
    count: u8,
}

impl AuthoritySet {
    /// Empty authority set.
    pub const fn empty() -> Self {
        Self {
            grants: [AuthorityGrant::empty(); MAX_AUTHORITY_GRANTS],
            count: 0,
        }
    }

    /// Build a sorted manifest; duplicate, unordered, zero-capability or zero-rights
    /// entries are rejected.
    pub fn new(grants: &[AuthorityGrant]) -> Result<Self, EvolutionError> {
        if grants.len() > MAX_AUTHORITY_GRANTS {
            return Err(EvolutionError::InvalidAuthority);
        }
        let mut entries = [AuthorityGrant::empty(); MAX_AUTHORITY_GRANTS];
        let mut index = 0usize;
        while index < grants.len() {
            let grant = grants[index];
            if grant.capability == 0 || grant.rights == 0 {
                return Err(EvolutionError::InvalidAuthority);
            }
            if index > 0 && entries[index - 1].capability >= grant.capability {
                return Err(EvolutionError::InvalidAuthority);
            }
            entries[index] = grant;
            index += 1;
        }
        Ok(Self {
            grants: entries,
            count: grants.len() as u8,
        })
    }

    pub fn len(&self) -> usize {
        usize::from(self.count)
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn grants(&self) -> &[AuthorityGrant] {
        &self.grants[..usize::from(self.count)]
    }
}

impl Default for AuthoritySet {
    fn default() -> Self {
        Self::empty()
    }
}

/// Parse the canonical binary authority manifest:
/// `AUXAUTH1` (8 bytes) + entry count (u8) + sorted entries `(capability u16 LE, rights u8)`.
pub fn parse_authority(bytes: &[u8]) -> Result<AuthoritySet, EvolutionError> {
    if bytes.len() < 9 || &bytes[..8] != AUTHORITY_MAGIC {
        return Err(EvolutionError::InvalidAuthority);
    }
    let count = usize::from(bytes[8]);
    if count > MAX_AUTHORITY_GRANTS {
        return Err(EvolutionError::InvalidAuthority);
    }
    if bytes.len() != 9 + count * 3 {
        return Err(EvolutionError::InvalidAuthority);
    }
    let mut set = AuthoritySet::empty();
    let mut index = 0usize;
    let mut previous_capability = 0u16;
    while index < count {
        let offset = 9 + index * 3;
        let capability = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        let rights = bytes[offset + 2];
        if capability == 0 || rights == 0 {
            return Err(EvolutionError::InvalidAuthority);
        }
        if index > 0 && capability <= previous_capability {
            return Err(EvolutionError::InvalidAuthority);
        }
        previous_capability = capability;
        set.grants[index] = AuthorityGrant { capability, rights };
        index += 1;
    }
    set.count = count as u8;
    Ok(set)
}

/// Encode a canonical authority manifest into `out`; returns the encoded length.
pub fn encode_authority(set: &AuthoritySet, out: &mut [u8]) -> Result<usize, EvolutionError> {
    let needed = 9 + set.len() * 3;
    if out.len() < needed {
        return Err(EvolutionError::BufferTooSmall);
    }
    out[..8].copy_from_slice(AUTHORITY_MAGIC);
    out[8] = set.count;
    let grants = set.grants();
    let mut index = 0usize;
    while index < grants.len() {
        let offset = 9 + index * 3;
        out[offset..offset + 2].copy_from_slice(&grants[index].capability.to_le_bytes());
        out[offset + 2] = grants[index].rights;
        index += 1;
    }
    Ok(needed)
}

/// One changed authority entry with before (0 = absent) and after (0 = absent) rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityChange {
    pub capability: u16,
    pub before_rights: u8,
    pub after_rights: u8,
}

impl AuthorityChange {
    const fn empty() -> Self {
        Self {
            capability: 0,
            before_rights: 0,
            after_rights: 0,
        }
    }
}

/// Computed authority changes between base and candidate manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityDiff {
    pub added_count: u8,
    pub added: [AuthorityChange; MAX_AUTHORITY_GRANTS],
    pub removed_count: u8,
    pub removed: [AuthorityChange; MAX_AUTHORITY_GRANTS],
    pub escalated_count: u8,
    pub escalated: [AuthorityChange; MAX_AUTHORITY_GRANTS],
    pub reduced_count: u8,
    pub reduced: [AuthorityChange; MAX_AUTHORITY_GRANTS],
    pub diff_digest: [u8; 32],
}

impl AuthorityDiff {
    const fn empty() -> Self {
        Self {
            added_count: 0,
            added: [AuthorityChange::empty(); MAX_AUTHORITY_GRANTS],
            removed_count: 0,
            removed: [AuthorityChange::empty(); MAX_AUTHORITY_GRANTS],
            escalated_count: 0,
            escalated: [AuthorityChange::empty(); MAX_AUTHORITY_GRANTS],
            reduced_count: 0,
            reduced: [AuthorityChange::empty(); MAX_AUTHORITY_GRANTS],
            diff_digest: [0u8; 32],
        }
    }

    /// True when any new capability or expanded rights bits are requested.
    pub const fn is_escalation(&self) -> bool {
        self.added_count > 0 || self.escalated_count > 0
    }

    /// True when there are no authority changes.
    pub const fn is_empty(&self) -> bool {
        self.added_count == 0
            && self.removed_count == 0
            && self.escalated_count == 0
            && self.reduced_count == 0
    }

    /// True when any capability or rights bit was removed.
    pub const fn has_reductions(&self) -> bool {
        self.removed_count > 0 || self.reduced_count > 0
    }
}

/// Compute a deterministic authority diff; additions and rights-bit expansions are
/// escalations that the pipeline denies. Pure removals/reductions are allowed.
pub fn compute_authority_diff(base: &AuthoritySet, candidate: &AuthoritySet) -> AuthorityDiff {
    let base_grants = base.grants();
    let candidate_grants = candidate.grants();
    let mut diff = AuthorityDiff::empty();
    let mut base_index = 0usize;
    let mut candidate_index = 0usize;
    while base_index < base_grants.len() || candidate_index < candidate_grants.len() {
        let capability;
        let before;
        let after;
        if candidate_index >= candidate_grants.len()
            || (base_index < base_grants.len()
                && base_grants[base_index].capability
                    < candidate_grants[candidate_index].capability)
        {
            capability = base_grants[base_index].capability;
            before = base_grants[base_index].rights;
            after = 0;
            base_index += 1;
        } else if base_index >= base_grants.len()
            || candidate_grants[candidate_index].capability < base_grants[base_index].capability
        {
            capability = candidate_grants[candidate_index].capability;
            before = 0;
            after = candidate_grants[candidate_index].rights;
            candidate_index += 1;
        } else {
            capability = base_grants[base_index].capability;
            before = base_grants[base_index].rights;
            after = candidate_grants[candidate_index].rights;
            base_index += 1;
            candidate_index += 1;
        }
        let change = AuthorityChange {
            capability,
            before_rights: before,
            after_rights: after,
        };
        if before == 0 && after != 0 {
            let slot = usize::from(diff.added_count);
            diff.added[slot] = change;
            diff.added_count += 1;
        } else if before != 0 && after == 0 {
            let slot = usize::from(diff.removed_count);
            diff.removed[slot] = change;
            diff.removed_count += 1;
        } else if (after & !before) != 0 {
            let slot = usize::from(diff.escalated_count);
            diff.escalated[slot] = change;
            diff.escalated_count += 1;
        } else if after != before {
            let slot = usize::from(diff.reduced_count);
            diff.reduced[slot] = change;
            diff.reduced_count += 1;
        }
    }
    diff.diff_digest = authority_diff_digest(&diff);
    diff
}

fn hash_changes(hasher: &mut Sha256, changes: &[AuthorityChange; MAX_AUTHORITY_GRANTS], count: u8) {
    hasher.update(&[count]);
    let mut index = 0usize;
    while index < usize::from(count) {
        let change = changes[index];
        hasher.update(&change.capability.to_le_bytes());
        hasher.update(&[change.before_rights, change.after_rights]);
        index += 1;
    }
}

fn authority_diff_digest(diff: &AuthorityDiff) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AUTHORITY_DIFF_DOMAIN);
    hasher.update(&SCHEMA_VERSION.to_le_bytes());
    hash_changes(&mut hasher, &diff.added, diff.added_count);
    hash_changes(&mut hasher, &diff.removed, diff.removed_count);
    hash_changes(&mut hasher, &diff.escalated, diff.escalated_count);
    hash_changes(&mut hasher, &diff.reduced, diff.reduced_count);
    hasher.finalize()
}

// ---------------------------------------------------------------------------
// Independent test suite and runner
// ---------------------------------------------------------------------------

/// Predicate evaluated against one candidate branch file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestCheckKind {
    NonEmpty,
    Contains,
    NotContains,
}

impl TestCheckKind {
    fn code(self) -> u8 {
        match self {
            Self::NonEmpty => 0,
            Self::Contains => 1,
            Self::NotContains => 2,
        }
    }
}

/// One bounded independent test check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestCheck {
    name: [u8; MAX_TEST_NAME_BYTES],
    name_len: u8,
    file: [u8; MAX_NAME_BYTES],
    file_len: u8,
    kind: TestCheckKind,
    pattern: [u8; MAX_TEST_PATTERN_BYTES],
    pattern_len: u8,
}

impl TestCheck {
    const fn empty() -> Self {
        Self {
            name: [0u8; MAX_TEST_NAME_BYTES],
            name_len: 0,
            file: [0u8; MAX_NAME_BYTES],
            file_len: 0,
            kind: TestCheckKind::NonEmpty,
            pattern: [0u8; MAX_TEST_PATTERN_BYTES],
            pattern_len: 0,
        }
    }

    fn build(
        name: &[u8],
        file: &[u8],
        kind: TestCheckKind,
        pattern: &[u8],
    ) -> Result<Self, EvolutionError> {
        if name.is_empty()
            || name.len() > MAX_TEST_NAME_BYTES
            || file.is_empty()
            || file.len() > MAX_NAME_BYTES
        {
            return Err(EvolutionError::InvalidTestSuite);
        }
        let valid_pattern = match kind {
            TestCheckKind::NonEmpty => pattern.is_empty(),
            TestCheckKind::Contains | TestCheckKind::NotContains => {
                !pattern.is_empty() && pattern.len() <= MAX_TEST_PATTERN_BYTES
            }
        };
        if !valid_pattern {
            return Err(EvolutionError::InvalidTestSuite);
        }
        let mut check = Self::empty();
        check.name[..name.len()].copy_from_slice(name);
        check.name_len = name.len() as u8;
        check.file[..file.len()].copy_from_slice(file);
        check.file_len = file.len() as u8;
        check.kind = kind;
        check.pattern[..pattern.len()].copy_from_slice(pattern);
        check.pattern_len = pattern.len() as u8;
        Ok(check)
    }

    pub fn non_empty(name: &[u8], file: &[u8]) -> Result<Self, EvolutionError> {
        Self::build(name, file, TestCheckKind::NonEmpty, &[])
    }

    pub fn contains(name: &[u8], file: &[u8], pattern: &[u8]) -> Result<Self, EvolutionError> {
        Self::build(name, file, TestCheckKind::Contains, pattern)
    }

    pub fn not_contains(name: &[u8], file: &[u8], pattern: &[u8]) -> Result<Self, EvolutionError> {
        Self::build(name, file, TestCheckKind::NotContains, pattern)
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len)]
    }

    pub fn file(&self) -> &[u8] {
        &self.file[..usize::from(self.file_len)]
    }

    pub fn kind(&self) -> TestCheckKind {
        self.kind
    }

    pub fn pattern(&self) -> &[u8] {
        &self.pattern[..usize::from(self.pattern_len)]
    }

    fn matches(&self, data: &[u8]) -> bool {
        match self.kind {
            TestCheckKind::NonEmpty => !data.is_empty(),
            TestCheckKind::Contains => contains_bytes(data, self.pattern()),
            TestCheckKind::NotContains => !contains_bytes(data, self.pattern()),
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let mut index = 0usize;
    while index + needle.len() <= haystack.len() {
        if &haystack[index..index + needle.len()] == needle {
            return true;
        }
        index += 1;
    }
    false
}

/// Fixed-capacity independent test suite owned by the pipeline, not supplied by agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestSuite {
    checks: [TestCheck; MAX_TESTS],
    count: u8,
}

impl TestSuite {
    pub const fn new() -> Self {
        Self {
            checks: [TestCheck::empty(); MAX_TESTS],
            count: 0,
        }
    }

    pub fn push(&mut self, check: TestCheck) -> Result<(), EvolutionError> {
        if usize::from(self.count) >= MAX_TESTS {
            return Err(EvolutionError::InvalidTestSuite);
        }
        self.checks[usize::from(self.count)] = check;
        self.count += 1;
        Ok(())
    }

    pub fn len(&self) -> usize {
        usize::from(self.count)
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn checks(&self) -> &[TestCheck] {
        &self.checks[..usize::from(self.count)]
    }
}

impl Default for TestSuite {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of one independent test check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestOutcome {
    pub name_digest: [u8; 32],
    pub passed: bool,
}

impl TestOutcome {
    const fn empty() -> Self {
        Self {
            name_digest: [0u8; 32],
            passed: false,
        }
    }
}

/// Independent runner report bound to the branch, evaluator and suite digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestReport {
    pub suite_digest: [u8; 32],
    pub evaluator_digest: [u8; 32],
    pub branch_digest: [u8; 32],
    pub outcome_count: u8,
    pub passed_count: u8,
    pub failed_count: u8,
    pub outcomes: [TestOutcome; MAX_TESTS],
    pub report_digest: [u8; 32],
}

fn hash_test_check(hasher: &mut Sha256, check: &TestCheck) {
    hasher.update(&[check.name_len]);
    hasher.update(check.name());
    hasher.update(&[check.file_len]);
    hasher.update(check.file());
    hasher.update(&[check.kind.code(), check.pattern_len]);
    hasher.update(check.pattern());
}

/// Canonical digest of a test suite.
pub fn test_suite_digest(suite: &TestSuite) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SUITE_DOMAIN);
    hasher.update(&SCHEMA_VERSION.to_le_bytes());
    hasher.update(&[suite.count]);
    let checks = suite.checks();
    let mut index = 0usize;
    while index < checks.len() {
        hash_test_check(&mut hasher, &checks[index]);
        index += 1;
    }
    hasher.finalize()
}

fn test_report_digest(report: &TestReport) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(TEST_REPORT_DOMAIN);
    hasher.update(&SCHEMA_VERSION.to_le_bytes());
    hasher.update(&report.suite_digest);
    hasher.update(&report.evaluator_digest);
    hasher.update(&report.branch_digest);
    hasher.update(&[
        report.outcome_count,
        report.passed_count,
        report.failed_count,
    ]);
    let mut index = 0usize;
    while index < usize::from(report.outcome_count) {
        let outcome = report.outcomes[index];
        hasher.update(&outcome.name_digest);
        hasher.update(&[u8::from(outcome.passed)]);
        index += 1;
    }
    hasher.finalize()
}

/// Run the pipeline-owned independent tests against a candidate branch.
///
/// Fails closed with [`EvolutionError::EvaluatorModified`] if the branch's
/// `evaluator` file is missing or differs from the pinned digest, so a patch cannot
/// weaken the evaluator before tests run.
pub fn run_independent_tests<S: BlockDevice>(
    store: &StorageService<S>,
    domain: DomainId,
    branch: BranchId,
    evaluator_digest: &[u8; 32],
    suite: &TestSuite,
) -> Result<TestReport, EvolutionError> {
    if suite.is_empty() || suite.len() > MAX_TESTS {
        return Err(EvolutionError::InvalidTestSuite);
    }
    let mut evaluator_buffer = [0u8; MAX_FILE_BYTES];
    let Some(evaluator_len) =
        read_named_into(store, domain, branch, EVALUATOR_NAME, &mut evaluator_buffer)?
    else {
        return Err(EvolutionError::EvaluatorModified);
    };
    if Sha256::digest(&evaluator_buffer[..evaluator_len]) != *evaluator_digest {
        return Err(EvolutionError::EvaluatorModified);
    }
    let branch_digest = branch_digest(store, domain, branch)?;
    let suite_digest = test_suite_digest(suite);
    let checks = suite.checks();
    let mut outcomes = [TestOutcome::empty(); MAX_TESTS];
    let mut passed_count = 0u8;
    let mut failed_count = 0u8;
    let mut index = 0usize;
    while index < checks.len() {
        let check = checks[index];
        let mut file_buffer = [0u8; MAX_FILE_BYTES];
        let passed = match read_named_into(store, domain, branch, check.file(), &mut file_buffer)? {
            Some(length) => check.matches(&file_buffer[..length]),
            None => false,
        };
        outcomes[index] = TestOutcome {
            name_digest: Sha256::digest(check.name()),
            passed,
        };
        if passed {
            passed_count += 1;
        } else {
            failed_count += 1;
        }
        index += 1;
    }
    let mut report = TestReport {
        suite_digest,
        evaluator_digest: *evaluator_digest,
        branch_digest,
        outcome_count: checks.len() as u8,
        passed_count,
        failed_count,
        outcomes,
        report_digest: [0u8; 32],
    };
    report.report_digest = test_report_digest(&report);
    Ok(report)
}

// ---------------------------------------------------------------------------
// Reproducible canonical software build model
// ---------------------------------------------------------------------------

/// Result of two independent canonical image derivations from a branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildRecord {
    pub image_digest: [u8; 32],
    pub image_len: u32,
    pub recipe_digest: [u8; 32],
    pub rebuilds: u8,
    pub reproducible: bool,
}

fn image_pass<S: BlockDevice>(
    store: &StorageService<S>,
    domain: DomainId,
    branch: BranchId,
) -> Result<([u8; 32], u32), EvolutionError> {
    let mut hasher = Sha256::new();
    hasher.update(IMAGE_DOMAIN);
    hasher.update(IMAGE_MAGIC);
    hasher.update(&SCHEMA_VERSION.to_le_bytes());
    hasher.update(BUILD_RECIPE);
    hasher.update(&[2u8]);
    let mut total = IMAGE_DOMAIN.len() + IMAGE_MAGIC.len() + 4 + BUILD_RECIPE.len() + 1;
    let inputs = [SOURCE_NAME, AUTHORITY_NAME];
    let mut index = 0usize;
    while index < inputs.len() {
        let name = inputs[index];
        let mut buffer = [0u8; MAX_FILE_BYTES];
        let Some(length) = read_named_into(store, domain, branch, name, &mut buffer)? else {
            return Err(EvolutionError::BuildInputMissing);
        };
        hasher.update(&[name.len() as u8]);
        hasher.update(name);
        hasher.update(&(length as u32).to_le_bytes());
        hasher.update(&buffer[..length]);
        total = total
            .checked_add(1 + name.len())
            .and_then(|value| value.checked_add(4))
            .and_then(|value| value.checked_add(length))
            .ok_or(EvolutionError::InvalidArgument)?;
        index += 1;
    }
    let image_len = u32::try_from(total).map_err(|_| EvolutionError::InvalidArgument)?;
    Ok((hasher.finalize(), image_len))
}

/// Build a canonical image twice from the branch; both derivations must agree.
pub fn build_branch<S: BlockDevice>(
    store: &StorageService<S>,
    domain: DomainId,
    branch: BranchId,
) -> Result<BuildRecord, EvolutionError> {
    let (first_digest, first_len) = image_pass(store, domain, branch)?;
    let (second_digest, second_len) = image_pass(store, domain, branch)?;
    if first_digest != second_digest || first_len != second_len {
        return Err(EvolutionError::BuildNotReproducible);
    }
    Ok(BuildRecord {
        image_digest: first_digest,
        image_len: first_len,
        recipe_digest: Sha256::digest(BUILD_RECIPE),
        rebuilds: 2,
        reproducible: true,
    })
}

// ---------------------------------------------------------------------------
// Owner signing with test keys
// ---------------------------------------------------------------------------

/// Deterministic owner signing test key. Explicitly test-only: production keys
/// must live in KEYS/hardware-backed owner-controlled storage.
pub struct OwnerTestKey {
    owner: PrincipalId,
    key_id: KeyId,
    key: [u8; 32],
}

impl fmt::Debug for OwnerTestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerTestKey")
            .field("owner", &self.owner)
            .field("key_id", &self.key_id)
            .field("key", &"<redacted-test-key>")
            .finish()
    }
}

impl Drop for OwnerTestKey {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

impl OwnerTestKey {
    /// Create an owner test key; zero principal/key id or all-zero key is rejected.
    pub fn new(owner: PrincipalId, key_id: KeyId, key: [u8; 32]) -> Result<Self, EvolutionError> {
        let mut all_zero = true;
        let mut index = 0usize;
        while index < key.len() {
            if key[index] != 0 {
                all_zero = false;
                break;
            }
            index += 1;
        }
        if owner == 0 || key_id == 0 || all_zero {
            return Err(EvolutionError::InvalidOwnerKey);
        }
        Ok(Self { owner, key_id, key })
    }

    pub fn owner(&self) -> PrincipalId {
        self.owner
    }

    pub fn key_id(&self) -> KeyId {
        self.key_id
    }
}

/// Owner-signed approval bound to one reviewed candidate and image digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerApproval {
    pub signer: PrincipalId,
    pub key_id: KeyId,
    pub candidate_digest: [u8; 32],
    pub image_digest: [u8; 32],
    pub signature: [u8; 32],
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    let mut index = 0usize;
    while index < 32 {
        difference |= left[index] ^ right[index];
        index += 1;
    }
    difference == 0
}

fn approval_message_digest(
    domain: DomainId,
    owner: PrincipalId,
    key_id: KeyId,
    candidate_digest: &[u8; 32],
    image_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(APPROVAL_DOMAIN);
    hasher.update(&SCHEMA_VERSION.to_le_bytes());
    hasher.update(&domain.to_le_bytes());
    hasher.update(&owner.to_le_bytes());
    hasher.update(&key_id.to_le_bytes());
    hasher.update(candidate_digest);
    hasher.update(image_digest);
    hasher.finalize()
}

/// Canonical digest of an approval record.
pub fn approval_digest(approval: &OwnerApproval) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(APPROVAL_RECORD_DOMAIN);
    hasher.update(&SCHEMA_VERSION.to_le_bytes());
    hasher.update(&approval.signer.to_le_bytes());
    hasher.update(&approval.key_id.to_le_bytes());
    hasher.update(&approval.candidate_digest);
    hasher.update(&approval.image_digest);
    hasher.update(&approval.signature);
    hasher.finalize()
}

// ---------------------------------------------------------------------------
// Pipeline public records
// ---------------------------------------------------------------------------

/// Fixed branch policy for one pipeline instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipelinePolicy {
    pub domain: DomainId,
    pub base_branch: BranchId,
    pub data_branch: BranchId,
    pub owner: PrincipalId,
}

impl PipelinePolicy {
    pub const fn new(
        domain: DomainId,
        base_branch: BranchId,
        data_branch: BranchId,
        owner: PrincipalId,
    ) -> Self {
        Self {
            domain,
            base_branch,
            data_branch,
            owner,
        }
    }
}

/// One proposed file replacement or addition in an isolated branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileEdit<'a> {
    pub name: &'a [u8],
    pub content: &'a [u8],
}

impl<'a> FileEdit<'a> {
    pub const fn new(name: &'a [u8], content: &'a [u8]) -> Self {
        Self { name, content }
    }
}

/// Agent-supplied patch request. The pipeline only applies it to a fresh clone of
/// the base branch, never directly to base/active or user-data branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchProposal<'a> {
    pub author: PrincipalId,
    pub isolated_branch: BranchId,
    pub edits: &'a [FileEdit<'a>],
}

impl<'a> PatchProposal<'a> {
    pub const fn new(
        author: PrincipalId,
        isolated_branch: BranchId,
        edits: &'a [FileEdit<'a>],
    ) -> Self {
        Self {
            author,
            isolated_branch,
            edits,
        }
    }
}

/// Immutable record of a materialized isolated proposal branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProposalRecord {
    pub author: PrincipalId,
    pub base_branch: BranchId,
    pub isolated_branch: BranchId,
    pub edit_count: u8,
    pub branch_digest: [u8; 32],
    pub proposal_digest: [u8; 32],
}

fn compute_proposal_digest(domain: DomainId, proposal: &ProposalRecord) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PROPOSAL_DOMAIN);
    hasher.update(&SCHEMA_VERSION.to_le_bytes());
    hasher.update(&domain.to_le_bytes());
    hasher.update(&proposal.author.to_le_bytes());
    hasher.update(&proposal.base_branch.to_le_bytes());
    hasher.update(&proposal.isolated_branch.to_le_bytes());
    hasher.update(&[proposal.edit_count]);
    hasher.update(&proposal.branch_digest);
    hasher.finalize()
}

/// Fully evaluated candidate with independent tests, authority diff and build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReviewedCandidate {
    pub domain: DomainId,
    pub author: PrincipalId,
    pub base_branch: BranchId,
    pub isolated_branch: BranchId,
    pub base_digest: [u8; 32],
    pub branch_digest: [u8; 32],
    pub evaluator_digest: [u8; 32],
    pub authority_diff: AuthorityDiff,
    pub test_report: TestReport,
    pub build: BuildRecord,
    pub candidate_digest: [u8; 32],
}

fn compute_candidate_digest(candidate: &ReviewedCandidate) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CANDIDATE_DOMAIN);
    hasher.update(&SCHEMA_VERSION.to_le_bytes());
    hasher.update(&candidate.domain.to_le_bytes());
    hasher.update(&candidate.author.to_le_bytes());
    hasher.update(&candidate.base_branch.to_le_bytes());
    hasher.update(&candidate.isolated_branch.to_le_bytes());
    hasher.update(&candidate.base_digest);
    hasher.update(&candidate.branch_digest);
    hasher.update(&candidate.evaluator_digest);
    hasher.update(&candidate.authority_diff.diff_digest);
    hasher.update(&candidate.test_report.report_digest);
    hasher.update(&candidate.build.image_digest);
    hasher.update(&candidate.build.image_len.to_le_bytes());
    hasher.update(&candidate.build.recipe_digest);
    hasher.update(&[
        u8::from(candidate.build.reproducible),
        candidate.build.rebuilds,
    ]);
    hasher.finalize()
}

/// Version slot in the staged activation model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRecord {
    pub branch: BranchId,
    pub branch_digest: [u8; 32],
    pub image_digest: [u8; 32],
    pub candidate_digest: [u8; 32],
    pub approval_digest: Option<[u8; 32]>,
    pub generation: u64,
}

/// Observable pipeline activation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipelineStatus {
    pub active: VersionRecord,
    pub staged: Option<VersionRecord>,
    pub rollback: Option<VersionRecord>,
    pub next_generation: u64,
}

/// Receipt for a staged (not yet active) version update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageReceipt {
    pub staged: VersionRecord,
    pub active: VersionRecord,
    pub data_digest_before: [u8; 32],
    pub data_digest_after: [u8; 32],
    pub data_preserved: bool,
}

/// Receipt for switching active to the staged version and retaining rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivationReceipt {
    pub previous_active: VersionRecord,
    pub active: VersionRecord,
    pub rollback: VersionRecord,
    pub data_digest_before: [u8; 32],
    pub data_digest_after: [u8; 32],
    pub data_preserved: bool,
}

/// Receipt for restoring the retained rollback version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackReceipt {
    pub previous_active: VersionRecord,
    pub active: VersionRecord,
    pub data_digest_before: [u8; 32],
    pub data_digest_after: [u8; 32],
    pub data_preserved: bool,
}

// ---------------------------------------------------------------------------
// Pipeline service
// ---------------------------------------------------------------------------

/// Deterministic patch pipeline over one STORE domain and three branch roles
/// (base, isolated proposals, persistent user data).
#[derive(Debug)]
pub struct EvolutionService {
    policy: PipelinePolicy,
    owner_key: OwnerTestKey,
    tests: TestSuite,
    suite_digest: [u8; 32],
    base_digest: [u8; 32],
    evaluator_digest: [u8; 32],
    base_authority: AuthoritySet,
    active: VersionRecord,
    staged: Option<VersionRecord>,
    rollback: Option<VersionRecord>,
    next_generation: u64,
}

impl EvolutionService {
    /// Open the pipeline: validate branches, pin the base digest/evaluator/authority,
    /// record the trusted test suite, and mark the base build as generation 0 active.
    pub fn new<S: BlockDevice>(
        store: &StorageService<S>,
        policy: PipelinePolicy,
        owner_key: OwnerTestKey,
        tests: TestSuite,
    ) -> Result<Self, EvolutionError> {
        if policy.domain == 0
            || policy.base_branch == 0
            || policy.data_branch == 0
            || policy.base_branch == policy.data_branch
            || policy.owner == 0
        {
            return Err(EvolutionError::InvalidBranches);
        }
        if owner_key.owner != policy.owner {
            return Err(EvolutionError::InvalidOwnerKey);
        }
        if tests.is_empty() || tests.len() > MAX_TESTS {
            return Err(EvolutionError::InvalidTestSuite);
        }
        match store.branch_object_count(policy.domain, policy.base_branch) {
            Ok(_) => {}
            Err(StorageError::BranchNotFound) => return Err(EvolutionError::BaseBranchMissing),
            Err(error) => return Err(error.into()),
        }
        match store.branch_object_count(policy.domain, policy.data_branch) {
            Ok(_) => {}
            Err(StorageError::BranchNotFound) => return Err(EvolutionError::DataBranchMissing),
            Err(error) => return Err(error.into()),
        }
        let mut source_buffer = [0u8; MAX_FILE_BYTES];
        if read_named_into(
            store,
            policy.domain,
            policy.base_branch,
            SOURCE_NAME,
            &mut source_buffer,
        )?
        .is_none()
        {
            return Err(EvolutionError::InvalidBase);
        }
        let mut evaluator_buffer = [0u8; MAX_FILE_BYTES];
        let Some(evaluator_len) = read_named_into(
            store,
            policy.domain,
            policy.base_branch,
            EVALUATOR_NAME,
            &mut evaluator_buffer,
        )?
        else {
            return Err(EvolutionError::InvalidBase);
        };
        let evaluator_digest = Sha256::digest(&evaluator_buffer[..evaluator_len]);
        let mut authority_buffer = [0u8; MAX_FILE_BYTES];
        let Some(authority_len) = read_named_into(
            store,
            policy.domain,
            policy.base_branch,
            AUTHORITY_NAME,
            &mut authority_buffer,
        )?
        else {
            return Err(EvolutionError::InvalidBase);
        };
        let base_authority = parse_authority(&authority_buffer[..authority_len])
            .map_err(|_| EvolutionError::InvalidBase)?;
        let base_build = match build_branch(store, policy.domain, policy.base_branch) {
            Ok(build) => build,
            Err(EvolutionError::BuildInputMissing) => return Err(EvolutionError::InvalidBase),
            Err(error) => return Err(error),
        };
        let base_digest = branch_digest(store, policy.domain, policy.base_branch)?;
        let suite_digest = test_suite_digest(&tests);
        let active = VersionRecord {
            branch: policy.base_branch,
            branch_digest: base_digest,
            image_digest: base_build.image_digest,
            candidate_digest: base_digest,
            approval_digest: None,
            generation: 0,
        };
        Ok(Self {
            policy,
            owner_key,
            tests,
            suite_digest,
            base_digest,
            evaluator_digest,
            base_authority,
            active,
            staged: None,
            rollback: None,
            next_generation: 1,
        })
    }

    pub fn policy(&self) -> PipelinePolicy {
        self.policy
    }

    pub fn base_digest(&self) -> [u8; 32] {
        self.base_digest
    }

    pub fn evaluator_digest(&self) -> [u8; 32] {
        self.evaluator_digest
    }

    pub fn suite_digest(&self) -> [u8; 32] {
        self.suite_digest
    }

    pub fn status(&self) -> PipelineStatus {
        PipelineStatus {
            active: self.active,
            staged: self.staged,
            rollback: self.rollback,
            next_generation: self.next_generation,
        }
    }

    fn ensure_base<S: BlockDevice>(&self, store: &StorageService<S>) -> Result<(), EvolutionError> {
        let current = match branch_digest(store, self.policy.domain, self.policy.base_branch) {
            Ok(digest) => digest,
            Err(EvolutionError::Storage(StorageError::BranchNotFound)) => {
                return Err(EvolutionError::BaseBranchMissing);
            }
            Err(error) => return Err(error),
        };
        if current != self.base_digest {
            return Err(EvolutionError::BaseDigestMismatch);
        }
        Ok(())
    }

    /// Create an isolated branch cloned from base and apply the bounded file edits.
    /// Base and user-data branches are never mutated.
    pub fn propose_patch<S: BlockDevice>(
        &self,
        store: &mut StorageService<S>,
        proposal: PatchProposal<'_>,
    ) -> Result<ProposalRecord, EvolutionError> {
        if proposal.author == 0 || proposal.isolated_branch == 0 {
            return Err(EvolutionError::InvalidPatch);
        }
        if proposal.isolated_branch == self.policy.base_branch
            || proposal.isolated_branch == self.policy.data_branch
        {
            return Err(EvolutionError::InvalidBranches);
        }
        let edits = proposal.edits;
        if edits.is_empty() || edits.len() > MAX_PATCH_EDITS {
            return Err(EvolutionError::InvalidPatch);
        }
        let mut index = 0usize;
        while index < edits.len() {
            let edit = edits[index];
            if edit.name.is_empty()
                || edit.name.len() > MAX_NAME_BYTES
                || edit.content.len() > MAX_FILE_BYTES
                || OLD_NAMES.contains(&edit.name)
            {
                return Err(EvolutionError::InvalidPatch);
            }
            let mut other = 0usize;
            while other < index {
                if edits[other].name == edit.name {
                    return Err(EvolutionError::InvalidPatch);
                }
                other += 1;
            }
            index += 1;
        }
        self.ensure_base(store)?;
        match store.branch_object_count(self.policy.domain, proposal.isolated_branch) {
            Ok(_) => return Err(EvolutionError::IsolatedBranchExists),
            Err(StorageError::BranchNotFound) => {}
            Err(error) => return Err(error.into()),
        }
        let base_count = store.branch_object_count(self.policy.domain, self.policy.base_branch)?;
        match base_count.checked_add(edits.len()) {
            Some(total) if total <= MAX_OBJECTS => {}
            _ => return Err(StorageError::ObjectLimitReached.into()),
        }
        index = 0;
        while index < edits.len() {
            let old_name = OLD_NAMES[index];
            if object_exists(store, self.policy.domain, self.policy.base_branch, old_name)? {
                return Err(EvolutionError::InvalidPatch);
            }
            index += 1;
        }
        store.clone_branch(
            self.policy.domain,
            self.policy.base_branch,
            proposal.isolated_branch,
        )?;
        index = 0;
        while index < edits.len() {
            let edit = edits[index];
            if object_exists(
                store,
                self.policy.domain,
                proposal.isolated_branch,
                edit.name,
            )? {
                let object_id = store.object_id_by_name(
                    self.policy.domain,
                    proposal.isolated_branch,
                    edit.name,
                )?;
                store.rename_object(
                    self.policy.domain,
                    proposal.isolated_branch,
                    object_id,
                    OLD_NAMES[index],
                )?;
            }
            let _ = store.put_object(
                self.policy.domain,
                proposal.isolated_branch,
                edit.name,
                edit.content,
            )?;
            index += 1;
        }
        let digest = branch_digest(store, self.policy.domain, proposal.isolated_branch)?;
        let record = ProposalRecord {
            author: proposal.author,
            base_branch: self.policy.base_branch,
            isolated_branch: proposal.isolated_branch,
            edit_count: edits.len() as u8,
            branch_digest: digest,
            proposal_digest: [0u8; 32],
        };
        let proposal_digest = compute_proposal_digest(self.policy.domain, &record);
        Ok(ProposalRecord {
            proposal_digest,
            ..record
        })
    }

    /// Evaluate a proposal: verify isolation/freshness, deny evaluator modifications
    /// and authority escalation, run independent tests, and reproduce the build.
    pub fn review_proposal<S: BlockDevice>(
        &self,
        store: &StorageService<S>,
        proposal: &ProposalRecord,
    ) -> Result<ReviewedCandidate, EvolutionError> {
        if proposal.author == 0
            || proposal.edit_count == 0
            || usize::from(proposal.edit_count) > MAX_PATCH_EDITS
            || proposal.base_branch != self.policy.base_branch
            || proposal.isolated_branch == 0
            || proposal.isolated_branch == self.policy.base_branch
            || proposal.isolated_branch == self.policy.data_branch
        {
            return Err(EvolutionError::InvalidPatch);
        }
        if compute_proposal_digest(self.policy.domain, proposal) != proposal.proposal_digest {
            return Err(EvolutionError::CandidateMismatch);
        }
        self.ensure_base(store)?;
        let current_branch_digest =
            match branch_digest(store, self.policy.domain, proposal.isolated_branch) {
                Ok(digest) => digest,
                Err(EvolutionError::Storage(StorageError::BranchNotFound)) => {
                    return Err(EvolutionError::StaleProposal);
                }
                Err(error) => return Err(error),
            };
        if current_branch_digest != proposal.branch_digest {
            return Err(EvolutionError::StaleProposal);
        }
        if current_branch_digest == self.base_digest {
            return Err(EvolutionError::NoChanges);
        }
        let mut evaluator_buffer = [0u8; MAX_FILE_BYTES];
        let evaluator_ok = match read_named_into(
            store,
            self.policy.domain,
            proposal.isolated_branch,
            EVALUATOR_NAME,
            &mut evaluator_buffer,
        )? {
            Some(length) => Sha256::digest(&evaluator_buffer[..length]) == self.evaluator_digest,
            None => false,
        };
        if !evaluator_ok {
            return Err(EvolutionError::EvaluatorModified);
        }
        let mut authority_buffer = [0u8; MAX_FILE_BYTES];
        let Some(authority_len) = read_named_into(
            store,
            self.policy.domain,
            proposal.isolated_branch,
            AUTHORITY_NAME,
            &mut authority_buffer,
        )?
        else {
            return Err(EvolutionError::InvalidAuthority);
        };
        let candidate_authority = parse_authority(&authority_buffer[..authority_len])?;
        let authority_diff = compute_authority_diff(&self.base_authority, &candidate_authority);
        if authority_diff.is_escalation() {
            return Err(EvolutionError::AuthorityEscalation);
        }
        let test_report = run_independent_tests(
            store,
            self.policy.domain,
            proposal.isolated_branch,
            &self.evaluator_digest,
            &self.tests,
        )?;
        if test_report.failed_count > 0 || test_report.passed_count != test_report.outcome_count {
            return Err(EvolutionError::TestsFailed);
        }
        let build = build_branch(store, self.policy.domain, proposal.isolated_branch)?;
        if !build.reproducible {
            return Err(EvolutionError::BuildNotReproducible);
        }
        let mut candidate = ReviewedCandidate {
            domain: self.policy.domain,
            author: proposal.author,
            base_branch: self.policy.base_branch,
            isolated_branch: proposal.isolated_branch,
            base_digest: self.base_digest,
            branch_digest: current_branch_digest,
            evaluator_digest: self.evaluator_digest,
            authority_diff,
            test_report,
            build,
            candidate_digest: [0u8; 32],
        };
        candidate.candidate_digest = compute_candidate_digest(&candidate);
        Ok(candidate)
    }

    fn validate_candidate<S: BlockDevice>(
        &self,
        store: &StorageService<S>,
        candidate: &ReviewedCandidate,
    ) -> Result<(), EvolutionError> {
        if candidate.domain != self.policy.domain
            || candidate.author == 0
            || candidate.base_branch != self.policy.base_branch
            || candidate.isolated_branch == 0
            || candidate.isolated_branch == self.policy.base_branch
            || candidate.isolated_branch == self.policy.data_branch
        {
            return Err(EvolutionError::CandidateMismatch);
        }
        if compute_candidate_digest(candidate) != candidate.candidate_digest {
            return Err(EvolutionError::CandidateMismatch);
        }
        self.ensure_base(store)?;
        if candidate.base_digest != self.base_digest
            || candidate.evaluator_digest != self.evaluator_digest
        {
            return Err(EvolutionError::CandidateMismatch);
        }
        let current_branch_digest =
            match branch_digest(store, self.policy.domain, candidate.isolated_branch) {
                Ok(digest) => digest,
                Err(EvolutionError::Storage(StorageError::BranchNotFound)) => {
                    return Err(EvolutionError::StaleCandidate);
                }
                Err(error) => return Err(error),
            };
        if current_branch_digest != candidate.branch_digest {
            return Err(EvolutionError::StaleCandidate);
        }
        let mut evaluator_buffer = [0u8; MAX_FILE_BYTES];
        let evaluator_ok = match read_named_into(
            store,
            self.policy.domain,
            candidate.isolated_branch,
            EVALUATOR_NAME,
            &mut evaluator_buffer,
        )? {
            Some(length) => Sha256::digest(&evaluator_buffer[..length]) == self.evaluator_digest,
            None => false,
        };
        if !evaluator_ok {
            return Err(EvolutionError::EvaluatorModified);
        }
        let mut authority_buffer = [0u8; MAX_FILE_BYTES];
        let Some(authority_len) = read_named_into(
            store,
            self.policy.domain,
            candidate.isolated_branch,
            AUTHORITY_NAME,
            &mut authority_buffer,
        )?
        else {
            return Err(EvolutionError::InvalidAuthority);
        };
        let candidate_authority = parse_authority(&authority_buffer[..authority_len])?;
        let authority_diff = compute_authority_diff(&self.base_authority, &candidate_authority);
        if authority_diff.is_escalation() {
            return Err(EvolutionError::AuthorityEscalation);
        }
        if authority_diff != candidate.authority_diff {
            return Err(EvolutionError::CandidateMismatch);
        }
        let test_report = run_independent_tests(
            store,
            self.policy.domain,
            candidate.isolated_branch,
            &self.evaluator_digest,
            &self.tests,
        )?;
        if test_report.failed_count > 0 || test_report.passed_count != test_report.outcome_count {
            return Err(EvolutionError::TestsFailed);
        }
        if test_report != candidate.test_report {
            return Err(EvolutionError::CandidateMismatch);
        }
        let build = build_branch(store, self.policy.domain, candidate.isolated_branch)?;
        if !build.reproducible {
            return Err(EvolutionError::BuildNotReproducible);
        }
        if build != candidate.build {
            return Err(EvolutionError::CandidateMismatch);
        }
        Ok(())
    }

    /// Owner-only approval: the signer must be the configured owner, must not be the
    /// proposal author (self-approval denied), and signs the exact fresh candidate.
    pub fn approve_owner<S: BlockDevice>(
        &self,
        store: &StorageService<S>,
        candidate: &ReviewedCandidate,
        approver: PrincipalId,
    ) -> Result<OwnerApproval, EvolutionError> {
        if approver == candidate.author {
            return Err(EvolutionError::SelfApprovalDenied);
        }
        if approver != self.owner_key.owner {
            return Err(EvolutionError::NotOwner);
        }
        self.validate_candidate(store, candidate)?;
        let message = approval_message_digest(
            self.policy.domain,
            self.owner_key.owner,
            self.owner_key.key_id,
            &candidate.candidate_digest,
            &candidate.build.image_digest,
        );
        let signature = hmac_sha256(&self.owner_key.key, &message);
        Ok(OwnerApproval {
            signer: approver,
            key_id: self.owner_key.key_id,
            candidate_digest: candidate.candidate_digest,
            image_digest: candidate.build.image_digest,
            signature,
        })
    }

    /// Verify owner identity, anti-self-approval rule, HMAC signature over the exact
    /// candidate/image and that the candidate branch is still fresh in STORE.
    pub fn verify_approval<S: BlockDevice>(
        &self,
        store: &StorageService<S>,
        candidate: &ReviewedCandidate,
        approval: &OwnerApproval,
    ) -> Result<(), EvolutionError> {
        if approval.signer == candidate.author {
            return Err(EvolutionError::SelfApprovalDenied);
        }
        if approval.signer != self.owner_key.owner {
            return Err(EvolutionError::NotOwner);
        }
        if approval.key_id != self.owner_key.key_id {
            return Err(EvolutionError::InvalidSignature);
        }
        if approval.candidate_digest != candidate.candidate_digest
            || approval.image_digest != candidate.build.image_digest
        {
            return Err(EvolutionError::ApprovalMismatch);
        }
        let message = approval_message_digest(
            self.policy.domain,
            self.owner_key.owner,
            self.owner_key.key_id,
            &candidate.candidate_digest,
            &candidate.build.image_digest,
        );
        let expected = hmac_sha256(&self.owner_key.key, &message);
        if !constant_time_eq(&expected, &approval.signature) {
            return Err(EvolutionError::InvalidSignature);
        }
        self.validate_candidate(store, candidate)
    }

    fn user_data_digest<S: BlockDevice>(
        &self,
        store: &StorageService<S>,
    ) -> Result<[u8; 32], EvolutionError> {
        let count = match store.branch_object_count(self.policy.domain, self.policy.data_branch) {
            Ok(count) => count,
            Err(StorageError::BranchNotFound) => return Err(EvolutionError::DataBranchMissing),
            Err(error) => return Err(error.into()),
        };
        let mut hasher = Sha256::new();
        hasher.update(USER_DATA_DIGEST_DOMAIN);
        hasher.update(&(count as u32).to_le_bytes());
        let mut buffer = [0u8; MAX_FILE_BYTES];
        match read_named_into(
            store,
            self.policy.domain,
            self.policy.data_branch,
            USER_DATA_NAME,
            &mut buffer,
        )? {
            Some(length) => {
                hasher.update(&[1u8]);
                hasher.update(&(length as u32).to_le_bytes());
                hasher.update(&buffer[..length]);
            }
            None => hasher.update(&[0u8]),
        }
        Ok(hasher.finalize())
    }

    fn version_current<S: BlockDevice>(
        &self,
        store: &StorageService<S>,
        version: &VersionRecord,
    ) -> Result<bool, EvolutionError> {
        let digest = match branch_digest(store, self.policy.domain, version.branch) {
            Ok(digest) => digest,
            Err(EvolutionError::Storage(StorageError::BranchNotFound)) => return Ok(false),
            Err(error) => return Err(error),
        };
        if digest != version.branch_digest {
            return Ok(false);
        }
        let build = match build_branch(store, self.policy.domain, version.branch) {
            Ok(build) => build,
            Err(EvolutionError::BuildInputMissing) => return Ok(false),
            Err(error) => return Err(error),
        };
        Ok(build.reproducible && build.image_digest == version.image_digest)
    }

    /// Stage an owner-approved candidate without changing the active version or data.
    pub fn stage<S: BlockDevice>(
        &mut self,
        store: &StorageService<S>,
        candidate: &ReviewedCandidate,
        approval: &OwnerApproval,
    ) -> Result<StageReceipt, EvolutionError> {
        if self.staged.is_some() {
            return Err(EvolutionError::StageAlreadyPending);
        }
        self.verify_approval(store, candidate, approval)?;
        let data_before = self.user_data_digest(store)?;
        let generation = self.next_generation;
        let next_generation = generation
            .checked_add(1)
            .ok_or(EvolutionError::InvalidArgument)?;
        let staged = VersionRecord {
            branch: candidate.isolated_branch,
            branch_digest: candidate.branch_digest,
            image_digest: candidate.build.image_digest,
            candidate_digest: candidate.candidate_digest,
            approval_digest: Some(approval_digest(approval)),
            generation,
        };
        let active = self.active;
        self.staged = Some(staged);
        self.next_generation = next_generation;
        let data_after = match self.user_data_digest(store) {
            Ok(digest) => digest,
            Err(error) => {
                self.staged = None;
                self.next_generation = generation;
                return Err(error);
            }
        };
        if data_after != data_before {
            self.staged = None;
            self.next_generation = generation;
            return Err(EvolutionError::DataPreservationFailed);
        }
        Ok(StageReceipt {
            staged,
            active,
            data_digest_before: data_before,
            data_digest_after: data_after,
            data_preserved: true,
        })
    }

    /// Atomically switch active from the current version to the staged version,
    /// retaining the previous active version as rollback and verifying user data.
    pub fn activate<S: BlockDevice>(
        &mut self,
        store: &StorageService<S>,
    ) -> Result<ActivationReceipt, EvolutionError> {
        let Some(staged) = self.staged else {
            return Err(EvolutionError::NoStagedUpdate);
        };
        if !self.version_current(store, &staged)? {
            return Err(EvolutionError::StaleCandidate);
        }
        if !self.version_current(store, &self.active)? {
            return Err(EvolutionError::ActiveVersionCorrupt);
        }
        let data_before = self.user_data_digest(store)?;
        let previous_active = self.active;
        let previous_rollback = self.rollback;
        self.active = staged;
        self.staged = None;
        self.rollback = Some(previous_active);
        let data_after = match self.user_data_digest(store) {
            Ok(digest) => digest,
            Err(error) => {
                self.active = previous_active;
                self.staged = Some(staged);
                self.rollback = previous_rollback;
                return Err(error);
            }
        };
        if data_after != data_before {
            self.active = previous_active;
            self.staged = Some(staged);
            self.rollback = previous_rollback;
            return Err(EvolutionError::DataPreservationFailed);
        }
        Ok(ActivationReceipt {
            previous_active,
            active: staged,
            rollback: previous_active,
            data_digest_before: data_before,
            data_digest_after: data_after,
            data_preserved: true,
        })
    }

    /// Restore the retained rollback version, leaving the user-data branch intact.
    pub fn rollback<S: BlockDevice>(
        &mut self,
        store: &StorageService<S>,
    ) -> Result<RollbackReceipt, EvolutionError> {
        if self.staged.is_some() {
            return Err(EvolutionError::StageAlreadyPending);
        }
        let Some(rollback) = self.rollback else {
            return Err(EvolutionError::NoRollbackAvailable);
        };
        if !self.version_current(store, &rollback)? {
            return Err(EvolutionError::RollbackVersionCorrupt);
        }
        let data_before = self.user_data_digest(store)?;
        let previous_active = self.active;
        self.active = rollback;
        self.rollback = None;
        let data_after = match self.user_data_digest(store) {
            Ok(digest) => digest,
            Err(error) => {
                self.active = previous_active;
                self.rollback = Some(rollback);
                return Err(error);
            }
        };
        if data_after != data_before {
            self.active = previous_active;
            self.rollback = Some(rollback);
            return Err(EvolutionError::DataPreservationFailed);
        }
        Ok(RollbackReceipt {
            previous_active,
            active: rollback,
            data_digest_before: data_before,
            data_digest_after: data_after,
            data_preserved: true,
        })
    }
}
