//! AuxOS Release 2 — scoped, tamper-evident evidence service (`AUDIT`).
//!
//! Fixed-capacity, allocation-free capture of scoped decisions, model versions, result
//! references, measured charges, and external fixture effects. Records form a SHA-256 hash
//! chain anchored by HMAC-SHA256 signed checkpoints over a Merkle root of record hashes.
//! Sensitive fields are redacted before storage, retention is enforced on query/export and
//! tombstones carry keyed purge receipts, and scoped exports are sealed with an HMAC.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod crypto;

use crate::crypto::{HmacSha256, Sha256};
pub use crypto::{hmac_sha256, sha256};

use core::fmt::{self, Write};

pub const DIGEST_LEN: usize = 32;
pub type Digest = [u8; DIGEST_LEN];
pub const ZERO_DIGEST: Digest = [0u8; DIGEST_LEN];

pub type GrantId = u32;
pub type OperatorId = u32;
pub type FixtureId = u32;
pub type ResultId = u32;

pub const MAX_RECORDS: usize = 32;
pub const MAX_CHECKPOINTS: usize = 16;
pub const ANCHOR_INTERVAL: u64 = 4;
pub const MAX_PUBLIC_TEXT: usize = 32;
pub const MAX_EXPORT_RECORDS: usize = 16;
pub const MAX_EXPORT_BYTES: usize = 8192;
pub const NO_EXPIRY: u64 = u64::MAX;
pub const EXPORT_MAGIC: [u8; 8] = *b"AUXEV001";
pub const EXPORT_VERSION: u16 = 1;
pub const EXPORT_HEADER_LEN: usize = 58;

const RECORD_HASH_DOMAIN: &[u8] = b"auxos.evidence.record.v1\0";
const PAYLOAD_HASH_DOMAIN: &[u8] = b"auxos.evidence.payload.v1\0";
const CHECKPOINT_MAC_DOMAIN: &[u8] = b"auxos.evidence.checkpoint.v1\0";
const PURGE_RECEIPT_DOMAIN: &[u8] = b"auxos.evidence.purge.v1\0";
const MERKLE_NODE_DOMAIN: &[u8] = b"auxos.evidence.merkle.node.v1\0";
const EXPORT_MAC_DOMAIN: &[u8] = b"auxos.evidence.export.v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub workspace: u32,
    pub task: u16,
}

impl Scope {
    pub fn new(workspace: u32, task: u16) -> Result<Self, EvidenceError> {
        if workspace == 0 {
            return Err(EvidenceError::InvalidScope);
        }
        Ok(Self { workspace, task })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lineage {
    pub grant: GrantId,
    pub operator: OperatorId,
    pub fixture: FixtureId,
}

impl Lineage {
    pub const fn new(grant: GrantId, operator: OperatorId, fixture: FixtureId) -> Self {
        Self {
            grant,
            operator,
            fixture,
        }
    }

    pub const fn none() -> Self {
        Self::new(0, 0, 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionClass {
    Session,
    Standard,
    Extended,
    LegalHold,
}

impl RetentionClass {
    const fn code(self) -> u8 {
        match self {
            Self::Session => 1,
            Self::Standard => 2,
            Self::Extended => 3,
            Self::LegalHold => 4,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Standard => "standard",
            Self::Extended => "extended",
            Self::LegalHold => "legal_hold",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub session_ttl: u64,
    pub standard_ttl: u64,
    pub extended_ttl: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            session_ttl: 50,
            standard_ttl: 1_000,
            extended_ttl: 10_000,
        }
    }
}

impl RetentionPolicy {
    fn deadline(self, class: RetentionClass, tick: u64) -> Result<u64, EvidenceError> {
        let ttl = match class {
            RetentionClass::Session => self.session_ttl,
            RetentionClass::Standard => self.standard_ttl,
            RetentionClass::Extended => self.extended_ttl,
            RetentionClass::LegalHold => return Ok(NO_EXPIRY),
        };
        tick.checked_add(ttl)
            .ok_or(EvidenceError::RetentionOverflow)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataClass {
    Public,
    Secret,
    Payload,
}

impl DataClass {
    const fn code(self) -> u8 {
        match self {
            Self::Public => 1,
            Self::Secret => 2,
            Self::Payload => 3,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Secret => "secret",
            Self::Payload => "payload",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedactionPolicy {
    pub include_digests: bool,
    pub include_lengths: bool,
    pub public_text_limit: u8,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            include_digests: true,
            include_lengths: true,
            public_text_limit: 24,
        }
    }
}

impl RedactionPolicy {
    fn is_valid(self) -> bool {
        usize::from(self.public_text_limit) <= MAX_PUBLIC_TEXT
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedactedValue {
    pub class: DataClass,
    pub redacted: bool,
    pub digest: Digest,
    pub length: u32,
    pub text: [u8; MAX_PUBLIC_TEXT],
    pub text_len: u8,
}

impl RedactedValue {
    pub fn text(&self) -> &[u8] {
        let end = usize::from(self.text_len).min(MAX_PUBLIC_TEXT);
        &self.text[..end]
    }
}

pub fn redact(
    policy: &RedactionPolicy,
    class: DataClass,
    raw: &[u8],
) -> Result<RedactedValue, EvidenceError> {
    if !policy.is_valid() {
        return Err(EvidenceError::InvalidRedactionPolicy);
    }
    let length = u32::try_from(raw.len()).map_err(|_| EvidenceError::ContentTooLong)?;
    let digest = if policy.include_digests {
        sha256(raw)
    } else {
        ZERO_DIGEST
    };
    let stored_length = if policy.include_lengths { length } else { 0 };
    match class {
        DataClass::Public => {
            let limit = usize::from(policy.public_text_limit);
            let take = raw.len().min(limit);
            let mut text = [0u8; MAX_PUBLIC_TEXT];
            for (slot, byte) in text.iter_mut().zip(raw.iter().take(take)) {
                *slot = if byte.is_ascii_graphic() || *byte == b' ' {
                    *byte
                } else {
                    b'?'
                };
            }
            Ok(RedactedValue {
                class,
                redacted: false,
                digest,
                length: stored_length,
                text,
                text_len: take as u8,
            })
        }
        DataClass::Secret | DataClass::Payload => Ok(RedactedValue {
            class,
            redacted: true,
            digest,
            length: stored_length,
            text: [0u8; MAX_PUBLIC_TEXT],
            text_len: 0,
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionVerdict {
    Approved,
    Denied,
    Deferred,
}

impl DecisionVerdict {
    const fn code(self) -> u8 {
        match self {
            Self::Approved => 1,
            Self::Denied => 2,
            Self::Deferred => 3,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Deferred => "deferred",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectOutcome {
    Succeeded,
    Failed,
    Indeterminate,
}

impl EffectOutcome {
    const fn code(self) -> u8 {
        match self {
            Self::Succeeded => 1,
            Self::Failed => 2,
            Self::Indeterminate => 3,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Indeterminate => "indeterminate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargeResource {
    Cpu,
    Memory,
    Pinned,
    Cache,
    Network,
    Storage,
}

impl ChargeResource {
    const fn code(self) -> u8 {
        match self {
            Self::Cpu => 1,
            Self::Memory => 2,
            Self::Pinned => 3,
            Self::Cache => 4,
            Self::Network => 5,
            Self::Storage => 6,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Pinned => "pinned",
            Self::Cache => "cache",
            Self::Network => "network",
            Self::Storage => "storage",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordTag {
    Decision,
    ModelVersion,
    ResultRef,
    Charge,
    ExternalEffect,
    Redacted,
    Purged,
}

impl RecordTag {
    const fn code(self) -> u8 {
        match self {
            Self::Decision => 1,
            Self::ModelVersion => 2,
            Self::ResultRef => 3,
            Self::Charge => 4,
            Self::ExternalEffect => 5,
            Self::Redacted => 6,
            Self::Purged => 7,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::ModelVersion => "model_version",
            Self::ResultRef => "result_ref",
            Self::Charge => "charge",
            Self::ExternalEffect => "external_effect",
            Self::Redacted => "redacted",
            Self::Purged => "purged",
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Decision),
            2 => Some(Self::ModelVersion),
            3 => Some(Self::ResultRef),
            4 => Some(Self::Charge),
            5 => Some(Self::ExternalEffect),
            6 => Some(Self::Redacted),
            7 => Some(Self::Purged),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordPayload {
    Decision {
        proposal_digest: Digest,
        policy_digest: Digest,
        verdict: DecisionVerdict,
    },
    ModelVersion {
        model_id: u32,
        version: u32,
        weights_digest: Digest,
    },
    ResultRef {
        result_id: ResultId,
        digest: Digest,
        bytes: u64,
    },
    Charge {
        resource: ChargeResource,
        measured: u64,
        limit: u64,
    },
    ExternalEffect {
        fixture_digest: Digest,
        effect_digest: Digest,
        outcome: EffectOutcome,
    },
    Redacted {
        value: RedactedValue,
    },
    Purged {
        original: RecordTag,
        purged_at: u64,
    },
}

impl RecordPayload {
    pub const fn tag(&self) -> RecordTag {
        match self {
            Self::Decision { .. } => RecordTag::Decision,
            Self::ModelVersion { .. } => RecordTag::ModelVersion,
            Self::ResultRef { .. } => RecordTag::ResultRef,
            Self::Charge { .. } => RecordTag::Charge,
            Self::ExternalEffect { .. } => RecordTag::ExternalEffect,
            Self::Redacted { .. } => RecordTag::Redacted,
            Self::Purged { .. } => RecordTag::Purged,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordMeta {
    pub tick: u64,
    pub scope: Scope,
    pub lineage: Lineage,
    pub retention: RetentionClass,
}

impl RecordMeta {
    pub const fn new(tick: u64, scope: Scope, lineage: Lineage, retention: RetentionClass) -> Self {
        Self {
            tick,
            scope,
            lineage,
            retention,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: u64,
    pub tick: u64,
    pub scope: Scope,
    pub lineage: Lineage,
    pub retention: RetentionClass,
    pub retain_until: u64,
    pub payload: RecordPayload,
    pub content_digest: Digest,
    pub prev_hash: Digest,
    pub record_hash: Digest,
    pub purge_receipt: Digest,
}

impl AuditRecord {
    pub const fn tag(&self) -> RecordTag {
        self.payload.tag()
    }

    pub const fn is_purged(&self) -> bool {
        matches!(self.payload, RecordPayload::Purged { .. })
    }

    pub const fn is_expired(&self, now: u64) -> bool {
        match self.retention {
            RetentionClass::LegalHold => false,
            _ => now >= self.retain_until,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub count: u32,
    pub seq: u64,
    pub chain_hash: Digest,
    pub merkle_root: Digest,
    pub created_tick: u64,
    pub mac: Digest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrityReport {
    pub records: u32,
    pub anchored_records: u32,
    pub unanchored_records: u32,
    pub checkpoints: u32,
    pub purged_records: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeReport {
    pub purged: u32,
    pub already_purged: u32,
    pub legal_holds_retained: u32,
    pub active_remaining: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelVersionRef {
    pub model_id: u32,
    pub version: u32,
    pub digest: Digest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultReference {
    pub result_id: ResultId,
    pub digest: Digest,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixtureTrace {
    pub fixture: FixtureId,
    pub fixture_digest: Digest,
    pub grant: GrantId,
    pub operator: OperatorId,
    pub effect_outcome: Option<EffectOutcome>,
    pub effect_digest: Digest,
    pub decision: Option<DecisionVerdict>,
    pub model: Option<ModelVersionRef>,
    pub result: Option<ResultReference>,
    pub measured_charges: u64,
    pub record_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryFilter {
    pub scope: Scope,
    pub now: u64,
    pub include_expired: bool,
    pub include_purged: bool,
    pub fixture: Option<FixtureId>,
    pub grant: Option<GrantId>,
    pub operator: Option<OperatorId>,
    pub tag: Option<RecordTag>,
}

impl QueryFilter {
    pub const fn new(scope: Scope, now: u64) -> Self {
        Self {
            scope,
            now,
            include_expired: false,
            include_purged: false,
            fixture: None,
            grant: None,
            operator: None,
            tag: None,
        }
    }

    #[must_use]
    pub const fn include_expired(mut self, include: bool) -> Self {
        self.include_expired = include;
        self
    }

    #[must_use]
    pub const fn include_purged(mut self, include: bool) -> Self {
        self.include_purged = include;
        self
    }

    #[must_use]
    pub const fn fixture(mut self, fixture: FixtureId) -> Self {
        self.fixture = Some(fixture);
        self
    }

    #[must_use]
    pub const fn grant(mut self, grant: GrantId) -> Self {
        self.grant = Some(grant);
        self
    }

    #[must_use]
    pub const fn operator(mut self, operator: OperatorId) -> Self {
        self.operator = Some(operator);
        self
    }

    #[must_use]
    pub const fn tag(mut self, tag: RecordTag) -> Self {
        self.tag = Some(tag);
        self
    }
}

#[derive(Debug)]
pub struct ScopedIter<'a, 'b> {
    log: &'a EvidenceLog,
    indices: &'b [usize],
    pos: usize,
}

impl<'a> Iterator for ScopedIter<'a, '_> {
    type Item = &'a AuditRecord;

    fn next(&mut self) -> Option<Self::Item> {
        let index = *self.indices.get(self.pos)?;
        self.pos += 1;
        self.log.records[..self.log.record_count].get(index)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.indices.len().saturating_sub(self.pos);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for ScopedIter<'_, '_> {}

#[derive(Debug)]
pub struct ScopedRecords<'a> {
    log: &'a EvidenceLog,
    indices: [usize; MAX_RECORDS],
    len: usize,
}

impl<'a> ScopedRecords<'a> {
    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, position: usize) -> Option<&'a AuditRecord> {
        if position >= self.len {
            return None;
        }
        let index = *self.indices.get(position)?;
        self.log.records[..self.log.record_count].get(index)
    }

    pub fn iter(&self) -> ScopedIter<'a, '_> {
        ScopedIter {
            log: self.log,
            indices: &self.indices[..self.len],
            pos: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportHeader {
    pub scope: Scope,
    pub exported_at: u64,
    pub record_count: u16,
    pub records_digest: Digest,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExportBundle {
    pub scope: Scope,
    pub exported_at: u64,
    pub record_count: u16,
    pub records_digest: Digest,
    pub len: u16,
    pub mac: Digest,
    pub bytes: [u8; MAX_EXPORT_BYTES],
}

impl ExportBundle {
    pub fn as_bytes(&self) -> &[u8] {
        let end = usize::from(self.len).min(MAX_EXPORT_BYTES);
        &self.bytes[..end]
    }

    pub fn verify(&self, key: &[u8; DIGEST_LEN]) -> Result<ExportHeader, EvidenceError> {
        verify_export(self, key)
    }
}

impl fmt::Debug for ExportBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportBundle")
            .field("scope", &self.scope)
            .field("exported_at", &self.exported_at)
            .field("record_count", &self.record_count)
            .field("records_digest", &self.records_digest)
            .field("len", &self.len)
            .field("mac", &self.mac)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceError {
    InvalidScope,
    InvalidLineage,
    InvalidPayload,
    InvalidRedactedValue,
    InvalidRedactionPolicy,
    ContentTooLong,
    TickRegression,
    RetentionOverflow,
    ChargeOverflow,
    RecordLimit,
    CheckpointLimit,
    CheckpointNotAdvanced,
    NoRecordsToAnchor,
    FixtureNotFound,
    MissingLineage,
    MissingExternalEffect,
    ConflictingLineage,
    PayloadInvariant { seq: u64 },
    NonContiguousSequence { expected: u64, found: u64 },
    ChainMismatch { seq: u64 },
    RecordHashMismatch { seq: u64 },
    PayloadMismatch { seq: u64 },
    InvalidPurgeReceipt { seq: u64 },
    UnexpectedPurgeReceipt { seq: u64 },
    CheckpointOutOfRange { index: u32 },
    CheckpointOrder { index: u32 },
    CheckpointHeadMismatch { index: u32 },
    CheckpointRootMismatch { index: u32 },
    CheckpointSignatureInvalid { index: u32 },
    HistoryTooLarge,
    ExportTooLarge,
    ExportMalformed,
    ExportMetadataMismatch,
    ExportRootMismatch,
    ExportMacMismatch,
    RenderBufferTooSmall,
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScope => write!(f, "invalid_scope"),
            Self::InvalidLineage => write!(f, "invalid_lineage"),
            Self::InvalidPayload => write!(f, "invalid_payload"),
            Self::InvalidRedactedValue => write!(f, "invalid_redacted_value"),
            Self::InvalidRedactionPolicy => write!(f, "invalid_redaction_policy"),
            Self::ContentTooLong => write!(f, "content_too_long"),
            Self::TickRegression => write!(f, "tick_regression"),
            Self::RetentionOverflow => write!(f, "retention_overflow"),
            Self::ChargeOverflow => write!(f, "charge_overflow"),
            Self::RecordLimit => write!(f, "record_limit"),
            Self::CheckpointLimit => write!(f, "checkpoint_limit"),
            Self::CheckpointNotAdvanced => write!(f, "checkpoint_not_advanced"),
            Self::NoRecordsToAnchor => write!(f, "no_records_to_anchor"),
            Self::FixtureNotFound => write!(f, "fixture_not_found"),
            Self::MissingLineage => write!(f, "missing_lineage"),
            Self::MissingExternalEffect => write!(f, "missing_external_effect"),
            Self::ConflictingLineage => write!(f, "conflicting_lineage"),
            Self::PayloadInvariant { seq } => write!(f, "payload_invariant:{seq}"),
            Self::NonContiguousSequence { expected, found } => {
                write!(f, "non_contiguous_sequence:{expected}:{found}")
            }
            Self::ChainMismatch { seq } => write!(f, "chain_mismatch:{seq}"),
            Self::RecordHashMismatch { seq } => write!(f, "record_hash_mismatch:{seq}"),
            Self::PayloadMismatch { seq } => write!(f, "payload_mismatch:{seq}"),
            Self::InvalidPurgeReceipt { seq } => write!(f, "invalid_purge_receipt:{seq}"),
            Self::UnexpectedPurgeReceipt { seq } => write!(f, "unexpected_purge_receipt:{seq}"),
            Self::CheckpointOutOfRange { index } => {
                write!(f, "checkpoint_out_of_range:{index}")
            }
            Self::CheckpointOrder { index } => write!(f, "checkpoint_order:{index}"),
            Self::CheckpointHeadMismatch { index } => {
                write!(f, "checkpoint_head_mismatch:{index}")
            }
            Self::CheckpointRootMismatch { index } => {
                write!(f, "checkpoint_root_mismatch:{index}")
            }
            Self::CheckpointSignatureInvalid { index } => {
                write!(f, "checkpoint_signature_invalid:{index}")
            }
            Self::HistoryTooLarge => write!(f, "history_too_large"),
            Self::ExportTooLarge => write!(f, "export_too_large"),
            Self::ExportMalformed => write!(f, "export_malformed"),
            Self::ExportMetadataMismatch => write!(f, "export_metadata_mismatch"),
            Self::ExportRootMismatch => write!(f, "export_root_mismatch"),
            Self::ExportMacMismatch => write!(f, "export_mac_mismatch"),
            Self::RenderBufferTooSmall => write!(f, "render_buffer_too_small"),
        }
    }
}

#[derive(Clone)]
pub struct EvidenceLog {
    key: [u8; DIGEST_LEN],
    retention: RetentionPolicy,
    redaction: RedactionPolicy,
    records: [AuditRecord; MAX_RECORDS],
    record_count: usize,
    checkpoints: [Checkpoint; MAX_CHECKPOINTS],
    checkpoint_count: usize,
}

const EMPTY_RECORD: AuditRecord = AuditRecord {
    seq: 0,
    tick: 0,
    scope: Scope {
        workspace: 0,
        task: 0,
    },
    lineage: Lineage::none(),
    retention: RetentionClass::Session,
    retain_until: 0,
    payload: RecordPayload::Purged {
        original: RecordTag::Purged,
        purged_at: 0,
    },
    content_digest: ZERO_DIGEST,
    prev_hash: ZERO_DIGEST,
    record_hash: ZERO_DIGEST,
    purge_receipt: ZERO_DIGEST,
};

const EMPTY_CHECKPOINT: Checkpoint = Checkpoint {
    count: 0,
    seq: 0,
    chain_hash: ZERO_DIGEST,
    merkle_root: ZERO_DIGEST,
    created_tick: 0,
    mac: ZERO_DIGEST,
};

impl fmt::Debug for EvidenceLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvidenceLog")
            .field("retention", &self.retention)
            .field("redaction", &self.redaction)
            .field("records", &&self.records[..self.record_count])
            .field("checkpoints", &&self.checkpoints[..self.checkpoint_count])
            .finish()
    }
}

impl EvidenceLog {
    pub fn new(key: [u8; DIGEST_LEN]) -> Self {
        Self {
            key,
            retention: RetentionPolicy::default(),
            redaction: RedactionPolicy::default(),
            records: [EMPTY_RECORD; MAX_RECORDS],
            record_count: 0,
            checkpoints: [EMPTY_CHECKPOINT; MAX_CHECKPOINTS],
            checkpoint_count: 0,
        }
    }

    pub fn with_policies(
        key: [u8; DIGEST_LEN],
        retention: RetentionPolicy,
        redaction: RedactionPolicy,
    ) -> Result<Self, EvidenceError> {
        if !redaction.is_valid() {
            return Err(EvidenceError::InvalidRedactionPolicy);
        }
        Ok(Self {
            key,
            retention,
            redaction,
            records: [EMPTY_RECORD; MAX_RECORDS],
            record_count: 0,
            checkpoints: [EMPTY_CHECKPOINT; MAX_CHECKPOINTS],
            checkpoint_count: 0,
        })
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records[..self.record_count]
    }

    pub fn checkpoints(&self) -> &[Checkpoint] {
        &self.checkpoints[..self.checkpoint_count]
    }

    pub fn latest_tick(&self) -> u64 {
        let record_tick = if self.record_count == 0 {
            0
        } else {
            self.records[self.record_count - 1].tick
        };
        let checkpoint_tick = if self.checkpoint_count == 0 {
            0
        } else {
            self.checkpoints[self.checkpoint_count - 1].created_tick
        };
        record_tick.max(checkpoint_tick)
    }

    pub fn retention_policy(&self) -> &RetentionPolicy {
        &self.retention
    }

    pub fn redaction_policy(&self) -> &RedactionPolicy {
        &self.redaction
    }

    pub fn append(
        &mut self,
        meta: RecordMeta,
        payload: RecordPayload,
    ) -> Result<u64, EvidenceError> {
        if meta.scope.workspace == 0 {
            return Err(EvidenceError::InvalidScope);
        }
        validate_payload_for_append(&payload, meta.lineage, &self.redaction)?;
        if self.record_count >= MAX_RECORDS {
            return Err(EvidenceError::RecordLimit);
        }
        if meta.tick < self.latest_tick() {
            return Err(EvidenceError::TickRegression);
        }
        let retain_until = self.retention.deadline(meta.retention, meta.tick)?;
        let seq = self.record_count as u64 + 1;
        let auto_anchor = seq.is_multiple_of(ANCHOR_INTERVAL);
        if auto_anchor && self.checkpoint_count >= MAX_CHECKPOINTS {
            return Err(EvidenceError::CheckpointLimit);
        }
        let content_digest = hash_payload(&payload);
        let prev_hash = if self.record_count == 0 {
            ZERO_DIGEST
        } else {
            self.records[self.record_count - 1].record_hash
        };
        let mut record = AuditRecord {
            seq,
            tick: meta.tick,
            scope: meta.scope,
            lineage: meta.lineage,
            retention: meta.retention,
            retain_until,
            payload,
            content_digest,
            prev_hash,
            record_hash: ZERO_DIGEST,
            purge_receipt: ZERO_DIGEST,
        };
        record.record_hash = compute_record_hash(&record);
        self.records[self.record_count] = record;
        self.record_count += 1;
        if auto_anchor {
            let checkpoint = self.checkpoint_for(meta.tick);
            self.checkpoints[self.checkpoint_count] = checkpoint;
            self.checkpoint_count += 1;
        }
        Ok(seq)
    }

    pub fn append_redacted(
        &mut self,
        meta: RecordMeta,
        class: DataClass,
        raw: &[u8],
    ) -> Result<u64, EvidenceError> {
        let value = redact(&self.redaction, class, raw)?;
        self.append(meta, RecordPayload::Redacted { value })
    }

    pub fn create_checkpoint(&mut self, tick: u64) -> Result<Checkpoint, EvidenceError> {
        if self.record_count == 0 {
            return Err(EvidenceError::NoRecordsToAnchor);
        }
        if tick < self.latest_tick() {
            return Err(EvidenceError::TickRegression);
        }
        let count = self.record_count as u32;
        if self.checkpoint_count > 0 && self.checkpoints[self.checkpoint_count - 1].count == count {
            return Err(EvidenceError::CheckpointNotAdvanced);
        }
        if self.checkpoint_count >= MAX_CHECKPOINTS {
            return Err(EvidenceError::CheckpointLimit);
        }
        let checkpoint = self.checkpoint_for(tick);
        self.checkpoints[self.checkpoint_count] = checkpoint;
        self.checkpoint_count += 1;
        Ok(checkpoint)
    }

    pub fn verify(&self) -> Result<IntegrityReport, EvidenceError> {
        verify_history(
            &self.records[..self.record_count],
            &self.checkpoints[..self.checkpoint_count],
            &self.key,
        )
    }

    pub fn query(&self, filter: &QueryFilter) -> ScopedRecords<'_> {
        let mut indices = [0usize; MAX_RECORDS];
        let mut len = 0usize;
        for (index, record) in self.records[..self.record_count].iter().enumerate() {
            if record.scope != filter.scope {
                continue;
            }
            if record.is_purged() {
                if !filter.include_purged {
                    continue;
                }
            } else if !filter.include_expired && record.is_expired(filter.now) {
                continue;
            }
            if let Some(fixture) = filter.fixture
                && record.lineage.fixture != fixture
            {
                continue;
            }
            if let Some(grant) = filter.grant
                && record.lineage.grant != grant
            {
                continue;
            }
            if let Some(operator) = filter.operator
                && record.lineage.operator != operator
            {
                continue;
            }
            if let Some(tag) = filter.tag
                && record.tag() != tag
            {
                continue;
            }
            indices[len] = index;
            len += 1;
        }
        ScopedRecords {
            log: self,
            indices,
            len,
        }
    }

    pub fn trace_fixture(
        &self,
        fixture: FixtureId,
        now: u64,
    ) -> Result<FixtureTrace, EvidenceError> {
        if fixture == 0 {
            return Err(EvidenceError::FixtureNotFound);
        }
        let mut grant = 0u32;
        let mut operator = 0u32;
        let mut fixture_digest = ZERO_DIGEST;
        let mut effect_digest = ZERO_DIGEST;
        let mut effect_outcome = None;
        let mut decision = None;
        let mut model = None;
        let mut result = None;
        let mut measured_charges = 0u64;
        let mut record_count = 0u32;
        let mut saw_effect = false;
        for record in &self.records[..self.record_count] {
            if record.lineage.fixture != fixture {
                continue;
            }
            if record.is_expired(now) || record.is_purged() {
                continue;
            }
            if record.lineage.grant != 0 {
                if grant != 0 && grant != record.lineage.grant {
                    return Err(EvidenceError::ConflictingLineage);
                }
                grant = record.lineage.grant;
            }
            if record.lineage.operator != 0 {
                if operator != 0 && operator != record.lineage.operator {
                    return Err(EvidenceError::ConflictingLineage);
                }
                operator = record.lineage.operator;
            }
            match &record.payload {
                RecordPayload::ExternalEffect {
                    fixture_digest: digest,
                    effect_digest: outcome_digest,
                    outcome,
                } => {
                    if record.lineage.grant == 0 || record.lineage.operator == 0 {
                        return Err(EvidenceError::MissingLineage);
                    }
                    fixture_digest = *digest;
                    effect_digest = *outcome_digest;
                    effect_outcome = Some(*outcome);
                    saw_effect = true;
                }
                RecordPayload::Decision { verdict, .. } => decision = Some(*verdict),
                RecordPayload::ModelVersion {
                    model_id,
                    version,
                    weights_digest,
                } => {
                    model = Some(ModelVersionRef {
                        model_id: *model_id,
                        version: *version,
                        digest: *weights_digest,
                    });
                }
                RecordPayload::ResultRef {
                    result_id,
                    digest,
                    bytes,
                } => {
                    result = Some(ResultReference {
                        result_id: *result_id,
                        digest: *digest,
                        bytes: *bytes,
                    });
                }
                RecordPayload::Charge { measured, .. } => {
                    measured_charges = measured_charges
                        .checked_add(*measured)
                        .ok_or(EvidenceError::ChargeOverflow)?;
                }
                RecordPayload::Redacted { .. } | RecordPayload::Purged { .. } => {}
            }
            record_count += 1;
        }
        if record_count == 0 {
            return Err(EvidenceError::FixtureNotFound);
        }
        if grant == 0 || operator == 0 {
            return Err(EvidenceError::MissingLineage);
        }
        if !saw_effect {
            return Err(EvidenceError::MissingExternalEffect);
        }
        Ok(FixtureTrace {
            fixture,
            fixture_digest,
            grant,
            operator,
            effect_outcome,
            effect_digest,
            decision,
            model,
            result,
            measured_charges,
            record_count,
        })
    }

    pub fn purge_expired(&mut self, now: u64) -> Result<PurgeReport, EvidenceError> {
        let mut purged = 0u32;
        let mut already_purged = 0u32;
        let mut legal_holds_retained = 0u32;
        for index in 0..self.record_count {
            if self.records[index].is_purged() {
                already_purged += 1;
                continue;
            }
            if self.records[index].retention == RetentionClass::LegalHold {
                legal_holds_retained += 1;
                continue;
            }
            if !self.records[index].is_expired(now) {
                continue;
            }
            let original = self.records[index].tag();
            let record_hash = self.records[index].record_hash;
            let receipt = purge_receipt(&self.key, &record_hash, original, now);
            self.records[index].payload = RecordPayload::Purged {
                original,
                purged_at: now,
            };
            self.records[index].purge_receipt = receipt;
            purged += 1;
        }
        let active_remaining = self.records[..self.record_count]
            .iter()
            .filter(|record| !record.is_purged())
            .count() as u32;
        Ok(PurgeReport {
            purged,
            already_purged,
            legal_holds_retained,
            active_remaining,
        })
    }

    pub fn export_scoped(&self, scope: Scope, now: u64) -> Result<ExportBundle, EvidenceError> {
        if scope.workspace == 0 {
            return Err(EvidenceError::InvalidScope);
        }
        let mut selected = [0usize; MAX_EXPORT_RECORDS];
        let mut count = 0usize;
        for (index, record) in self.records[..self.record_count].iter().enumerate() {
            if record.scope != scope || record.is_purged() || record.is_expired(now) {
                continue;
            }
            if count >= MAX_EXPORT_RECORDS {
                return Err(EvidenceError::ExportTooLarge);
            }
            selected[count] = index;
            count += 1;
        }
        let mut hashes = [ZERO_DIGEST; MAX_EXPORT_RECORDS];
        for (slot, index) in hashes.iter_mut().zip(selected.iter().take(count)) {
            *slot = self.records[*index].record_hash;
        }
        let records_digest = merkle_root(&hashes[..count]);
        let mut bytes = [0u8; MAX_EXPORT_BYTES];
        let len = {
            let mut writer = ByteWriter::new(&mut bytes);
            writer.write(&EXPORT_MAGIC)?;
            writer.u16(EXPORT_VERSION)?;
            writer.u32(scope.workspace)?;
            writer.u16(scope.task)?;
            writer.u64(now)?;
            let count_u16 = u16::try_from(count).map_err(|_| EvidenceError::ExportTooLarge)?;
            writer.u16(count_u16)?;
            writer.write(&records_digest)?;
            for index in selected.iter().take(count) {
                encode_export_record(&self.records[*index], &mut writer)?;
            }
            writer.len()
        };
        let len_u16 = u16::try_from(len).map_err(|_| EvidenceError::ExportTooLarge)?;
        let mut mac = HmacSha256::new(&self.key);
        mac.update(EXPORT_MAC_DOMAIN);
        mac.update(&bytes[..len]);
        let mac = mac.finalize();
        Ok(ExportBundle {
            scope,
            exported_at: now,
            record_count: count as u16,
            records_digest,
            len: len_u16,
            mac,
            bytes,
        })
    }

    pub fn render_redacted(&self, now: u64, out: &mut [u8]) -> Result<usize, EvidenceError> {
        let mut writer = SliceWriter { buf: out, len: 0 };
        match self.write_log(now, &mut writer) {
            Ok(()) => Ok(writer.len),
            Err(_) => Err(EvidenceError::RenderBufferTooSmall),
        }
    }

    fn checkpoint_for(&self, tick: u64) -> Checkpoint {
        let mut hashes = [ZERO_DIGEST; MAX_RECORDS];
        for (slot, record) in hashes
            .iter_mut()
            .zip(self.records[..self.record_count].iter())
        {
            *slot = record.record_hash;
        }
        let last = &self.records[self.record_count - 1];
        let mut checkpoint = Checkpoint {
            count: self.record_count as u32,
            seq: last.seq,
            chain_hash: last.record_hash,
            merkle_root: merkle_root(&hashes[..self.record_count]),
            created_tick: tick,
            mac: ZERO_DIGEST,
        };
        checkpoint.mac = checkpoint_mac(&self.key, &checkpoint);
        checkpoint
    }

    fn write_log<W: Write>(&self, now: u64, out: &mut W) -> fmt::Result {
        for record in &self.records[..self.record_count] {
            if record.is_purged() || record.is_expired(now) {
                continue;
            }
            write!(
                out,
                "seq={} tick={} scope={}:{} grant={} operator={} fixture={} retention={} ",
                record.seq,
                record.tick,
                record.scope.workspace,
                record.scope.task,
                record.lineage.grant,
                record.lineage.operator,
                record.lineage.fixture,
                record.retention.label()
            )?;
            write_payload(out, &record.payload)?;
            write!(out, " hash=")?;
            write_hex(out, &record.record_hash)?;
            writeln!(out)?;
        }
        Ok(())
    }
}

impl fmt::Display for EvidenceLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_log(self.latest_tick(), f)
    }
}

pub fn hash_payload(payload: &RecordPayload) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(PAYLOAD_HASH_DOMAIN);
    hasher.update(&[payload.tag().code()]);
    match payload {
        RecordPayload::Decision {
            proposal_digest,
            policy_digest,
            verdict,
        } => {
            hasher.update(proposal_digest);
            hasher.update(policy_digest);
            hasher.update(&[verdict.code()]);
        }
        RecordPayload::ModelVersion {
            model_id,
            version,
            weights_digest,
        } => {
            hasher.update(&model_id.to_le_bytes());
            hasher.update(&version.to_le_bytes());
            hasher.update(weights_digest);
        }
        RecordPayload::ResultRef {
            result_id,
            digest,
            bytes,
        } => {
            hasher.update(&result_id.to_le_bytes());
            hasher.update(digest);
            hasher.update(&bytes.to_le_bytes());
        }
        RecordPayload::Charge {
            resource,
            measured,
            limit,
        } => {
            hasher.update(&[resource.code()]);
            hasher.update(&measured.to_le_bytes());
            hasher.update(&limit.to_le_bytes());
        }
        RecordPayload::ExternalEffect {
            fixture_digest,
            effect_digest,
            outcome,
        } => {
            hasher.update(fixture_digest);
            hasher.update(effect_digest);
            hasher.update(&[outcome.code()]);
        }
        RecordPayload::Redacted { value } => {
            hasher.update(&[value.class.code(), u8::from(value.redacted)]);
            hasher.update(&value.digest);
            hasher.update(&value.length.to_le_bytes());
            hasher.update(&[value.text_len]);
            hasher.update(&value.text);
        }
        RecordPayload::Purged {
            original,
            purged_at,
        } => {
            hasher.update(&[original.code()]);
            hasher.update(&purged_at.to_le_bytes());
        }
    }
    hasher.finalize()
}

pub fn compute_record_hash(record: &AuditRecord) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(RECORD_HASH_DOMAIN);
    hasher.update(&record.seq.to_le_bytes());
    hasher.update(&record.tick.to_le_bytes());
    hasher.update(&record.scope.workspace.to_le_bytes());
    hasher.update(&record.scope.task.to_le_bytes());
    hasher.update(&record.lineage.grant.to_le_bytes());
    hasher.update(&record.lineage.operator.to_le_bytes());
    hasher.update(&record.lineage.fixture.to_le_bytes());
    hasher.update(&[record.retention.code()]);
    hasher.update(&record.retain_until.to_le_bytes());
    hasher.update(&record.content_digest);
    hasher.update(&record.prev_hash);
    hasher.finalize()
}

pub fn verify_history(
    records: &[AuditRecord],
    checkpoints: &[Checkpoint],
    key: &[u8; DIGEST_LEN],
) -> Result<IntegrityReport, EvidenceError> {
    if records.len() > MAX_RECORDS {
        return Err(EvidenceError::HistoryTooLarge);
    }
    let mut purged_records = 0u32;
    let mut prev_hash = ZERO_DIGEST;
    let mut previous_tick = 0u64;
    for (index, record) in records.iter().enumerate() {
        let expected_seq = index as u64 + 1;
        if record.seq != expected_seq {
            return Err(EvidenceError::NonContiguousSequence {
                expected: expected_seq,
                found: record.seq,
            });
        }
        if record.tick < previous_tick {
            return Err(EvidenceError::TickRegression);
        }
        previous_tick = record.tick;
        if record.prev_hash != prev_hash {
            return Err(EvidenceError::ChainMismatch { seq: record.seq });
        }
        if record.record_hash != compute_record_hash(record) {
            return Err(EvidenceError::RecordHashMismatch { seq: record.seq });
        }
        match &record.payload {
            RecordPayload::Purged {
                original,
                purged_at,
            } => {
                let expected_receipt =
                    purge_receipt(key, &record.record_hash, *original, *purged_at);
                if !digest_eq(&record.purge_receipt, &expected_receipt) {
                    return Err(EvidenceError::InvalidPurgeReceipt { seq: record.seq });
                }
                purged_records += 1;
            }
            payload => {
                if record.purge_receipt != ZERO_DIGEST {
                    return Err(EvidenceError::UnexpectedPurgeReceipt { seq: record.seq });
                }
                if hash_payload(payload) != record.content_digest {
                    return Err(EvidenceError::PayloadMismatch { seq: record.seq });
                }
                if !payload_is_valid(payload) {
                    return Err(EvidenceError::PayloadInvariant { seq: record.seq });
                }
            }
        }
        prev_hash = record.record_hash;
    }
    let mut previous_count = 0u32;
    let mut previous_created_tick = 0u64;
    let mut anchored_records = 0u32;
    for (index, checkpoint) in checkpoints.iter().enumerate() {
        let index = index as u32;
        let count = checkpoint.count as usize;
        if count == 0 || count > records.len() {
            return Err(EvidenceError::CheckpointOutOfRange { index });
        }
        if checkpoint.count <= previous_count {
            return Err(EvidenceError::CheckpointOrder { index });
        }
        let covered = &records[..count];
        let last = &covered[count - 1];
        if checkpoint.seq != last.seq || checkpoint.chain_hash != last.record_hash {
            return Err(EvidenceError::CheckpointHeadMismatch { index });
        }
        let mut hashes = [ZERO_DIGEST; MAX_RECORDS];
        for (slot, record) in hashes.iter_mut().zip(covered.iter()) {
            *slot = record.record_hash;
        }
        if checkpoint.merkle_root != merkle_root(&hashes[..count]) {
            return Err(EvidenceError::CheckpointRootMismatch { index });
        }
        let expected_mac = checkpoint_mac(key, checkpoint);
        if !digest_eq(&checkpoint.mac, &expected_mac) {
            return Err(EvidenceError::CheckpointSignatureInvalid { index });
        }
        if checkpoint.created_tick < last.tick || checkpoint.created_tick < previous_created_tick {
            return Err(EvidenceError::TickRegression);
        }
        previous_count = checkpoint.count;
        previous_created_tick = checkpoint.created_tick;
        anchored_records = checkpoint.count;
    }
    let total = records.len() as u32;
    Ok(IntegrityReport {
        records: total,
        anchored_records,
        unanchored_records: total - anchored_records,
        checkpoints: checkpoints.len() as u32,
        purged_records,
    })
}

pub fn verify_export(
    bundle: &ExportBundle,
    key: &[u8; DIGEST_LEN],
) -> Result<ExportHeader, EvidenceError> {
    let len = usize::from(bundle.len);
    if !(EXPORT_HEADER_LEN..=MAX_EXPORT_BYTES).contains(&len) {
        return Err(EvidenceError::ExportMalformed);
    }
    let bytes = bundle
        .bytes
        .get(..len)
        .ok_or(EvidenceError::ExportMalformed)?;
    let mut mac = HmacSha256::new(key);
    mac.update(EXPORT_MAC_DOMAIN);
    mac.update(bytes);
    let expected_mac = mac.finalize();
    if !digest_eq(&bundle.mac, &expected_mac) {
        return Err(EvidenceError::ExportMacMismatch);
    }
    let mut reader = ByteReader::new(bytes);
    let magic = reader.read(8).ok_or(EvidenceError::ExportMalformed)?;
    if magic != EXPORT_MAGIC.as_slice() {
        return Err(EvidenceError::ExportMalformed);
    }
    let version = reader.u16().ok_or(EvidenceError::ExportMalformed)?;
    if version != EXPORT_VERSION {
        return Err(EvidenceError::ExportMalformed);
    }
    let workspace = reader.u32().ok_or(EvidenceError::ExportMalformed)?;
    let task = reader.u16().ok_or(EvidenceError::ExportMalformed)?;
    let exported_at = reader.u64().ok_or(EvidenceError::ExportMalformed)?;
    let record_count = reader.u16().ok_or(EvidenceError::ExportMalformed)?;
    let digest_bytes = reader
        .read(DIGEST_LEN)
        .ok_or(EvidenceError::ExportMalformed)?;
    let records_digest: Digest = digest_bytes
        .try_into()
        .map_err(|_| EvidenceError::ExportMalformed)?;
    let header = ExportHeader {
        scope: Scope { workspace, task },
        exported_at,
        record_count,
        records_digest,
    };
    if header.scope != bundle.scope
        || header.exported_at != bundle.exported_at
        || header.record_count != bundle.record_count
        || header.records_digest != bundle.records_digest
    {
        return Err(EvidenceError::ExportMetadataMismatch);
    }
    let count = usize::from(record_count);
    if count > MAX_EXPORT_RECORDS {
        return Err(EvidenceError::ExportMalformed);
    }
    let mut hashes = [ZERO_DIGEST; MAX_EXPORT_RECORDS];
    for slot in hashes.iter_mut().take(count) {
        skip_export_bytes(&mut reader, 8)?;
        skip_export_bytes(&mut reader, 8)?;
        skip_export_bytes(&mut reader, 4)?;
        skip_export_bytes(&mut reader, 2)?;
        skip_export_bytes(&mut reader, 12)?;
        skip_export_bytes(&mut reader, 1)?;
        skip_export_bytes(&mut reader, 8)?;
        let tag_code = reader.u8().ok_or(EvidenceError::ExportMalformed)?;
        let tag = RecordTag::from_code(tag_code).ok_or(EvidenceError::ExportMalformed)?;
        let payload_len = payload_encoded_len(tag).ok_or(EvidenceError::ExportMalformed)?;
        skip_export_bytes(&mut reader, payload_len)?;
        skip_export_bytes(&mut reader, DIGEST_LEN)?;
        skip_export_bytes(&mut reader, DIGEST_LEN)?;
        let hash_bytes = reader
            .read(DIGEST_LEN)
            .ok_or(EvidenceError::ExportMalformed)?;
        let hash: Digest = hash_bytes
            .try_into()
            .map_err(|_| EvidenceError::ExportMalformed)?;
        *slot = hash;
        skip_export_bytes(&mut reader, DIGEST_LEN)?;
    }
    if reader.remaining() != 0 {
        return Err(EvidenceError::ExportMalformed);
    }
    if merkle_root(&hashes[..count]) != header.records_digest {
        return Err(EvidenceError::ExportRootMismatch);
    }
    Ok(header)
}

fn validate_payload_for_append(
    payload: &RecordPayload,
    lineage: Lineage,
    redaction: &RedactionPolicy,
) -> Result<(), EvidenceError> {
    match payload {
        RecordPayload::Purged { .. } => Err(EvidenceError::InvalidPayload),
        RecordPayload::Decision { .. } => {
            if lineage.grant == 0 || lineage.operator == 0 {
                Err(EvidenceError::InvalidLineage)
            } else {
                Ok(())
            }
        }
        RecordPayload::ExternalEffect { .. } => {
            if lineage.fixture == 0 || lineage.grant == 0 || lineage.operator == 0 {
                Err(EvidenceError::InvalidLineage)
            } else {
                Ok(())
            }
        }
        RecordPayload::Redacted { value } => {
            if redacted_value_is_valid(value) && redacted_value_respects_policy(value, redaction) {
                Ok(())
            } else {
                Err(EvidenceError::InvalidRedactedValue)
            }
        }
        RecordPayload::ModelVersion { .. }
        | RecordPayload::ResultRef { .. }
        | RecordPayload::Charge { .. } => Ok(()),
    }
}

fn payload_is_valid(payload: &RecordPayload) -> bool {
    match payload {
        RecordPayload::Redacted { value } => redacted_value_is_valid(value),
        RecordPayload::Purged { .. } => false,
        _ => true,
    }
}

fn redacted_value_is_valid(value: &RedactedValue) -> bool {
    let end = usize::from(value.text_len);
    if end > MAX_PUBLIC_TEXT {
        return false;
    }
    match value.class {
        DataClass::Public => {
            if value.redacted {
                return false;
            }
            if value.text[..end]
                .iter()
                .any(|byte| !(byte.is_ascii_graphic() || *byte == b' '))
            {
                return false;
            }
            value.text[end..].iter().all(|byte| *byte == 0)
        }
        DataClass::Secret | DataClass::Payload => {
            value.redacted && value.text_len == 0 && value.text.iter().all(|byte| *byte == 0)
        }
    }
}

fn redacted_value_respects_policy(value: &RedactedValue, policy: &RedactionPolicy) -> bool {
    if !policy.is_valid() {
        return false;
    }
    if !policy.include_digests && value.digest != ZERO_DIGEST {
        return false;
    }
    if !policy.include_lengths && value.length != 0 {
        return false;
    }
    match value.class {
        DataClass::Public => value.text_len <= policy.public_text_limit,
        DataClass::Secret | DataClass::Payload => true,
    }
}

fn checkpoint_mac(key: &[u8; DIGEST_LEN], checkpoint: &Checkpoint) -> Digest {
    let mut mac = HmacSha256::new(key);
    mac.update(CHECKPOINT_MAC_DOMAIN);
    mac.update(&checkpoint.count.to_le_bytes());
    mac.update(&checkpoint.seq.to_le_bytes());
    mac.update(&checkpoint.chain_hash);
    mac.update(&checkpoint.merkle_root);
    mac.update(&checkpoint.created_tick.to_le_bytes());
    mac.finalize()
}

fn purge_receipt(
    key: &[u8; DIGEST_LEN],
    record_hash: &Digest,
    original: RecordTag,
    purged_at: u64,
) -> Digest {
    let mut mac = HmacSha256::new(key);
    mac.update(PURGE_RECEIPT_DOMAIN);
    mac.update(record_hash);
    mac.update(&[original.code()]);
    mac.update(&purged_at.to_le_bytes());
    mac.finalize()
}

fn merkle_root(hashes: &[Digest]) -> Digest {
    if hashes.is_empty() {
        return ZERO_DIGEST;
    }
    let mut level = [ZERO_DIGEST; MAX_RECORDS];
    for (slot, hash) in level.iter_mut().zip(hashes.iter()) {
        *slot = *hash;
    }
    let mut count = hashes.len();
    while count > 1 {
        let parents = count.div_ceil(2);
        for index in 0..parents {
            let left = level[2 * index];
            let right = if 2 * index + 1 < count {
                level[2 * index + 1]
            } else {
                left
            };
            let mut hasher = Sha256::new();
            hasher.update(MERKLE_NODE_DOMAIN);
            hasher.update(&left);
            hasher.update(&right);
            level[index] = hasher.finalize();
        }
        count = parents;
    }
    level[0]
}

fn digest_eq(left: &Digest, right: &Digest) -> bool {
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn payload_encoded_len(tag: RecordTag) -> Option<usize> {
    match tag {
        RecordTag::Decision => Some(65),
        RecordTag::ModelVersion => Some(40),
        RecordTag::ResultRef => Some(44),
        RecordTag::Charge => Some(17),
        RecordTag::ExternalEffect => Some(65),
        RecordTag::Redacted => Some(71),
        RecordTag::Purged => Some(9),
    }
}

fn encode_export_record(
    record: &AuditRecord,
    writer: &mut ByteWriter<'_>,
) -> Result<(), EvidenceError> {
    writer.u64(record.seq)?;
    writer.u64(record.tick)?;
    writer.u32(record.scope.workspace)?;
    writer.u16(record.scope.task)?;
    writer.u32(record.lineage.grant)?;
    writer.u32(record.lineage.operator)?;
    writer.u32(record.lineage.fixture)?;
    writer.u8(record.retention.code())?;
    writer.u64(record.retain_until)?;
    writer.u8(record.tag().code())?;
    encode_export_payload(&record.payload, writer)?;
    writer.write(&record.content_digest)?;
    writer.write(&record.prev_hash)?;
    writer.write(&record.record_hash)?;
    writer.write(&record.purge_receipt)?;
    Ok(())
}

fn encode_export_payload(
    payload: &RecordPayload,
    writer: &mut ByteWriter<'_>,
) -> Result<(), EvidenceError> {
    match payload {
        RecordPayload::Decision {
            proposal_digest,
            policy_digest,
            verdict,
        } => {
            writer.write(proposal_digest)?;
            writer.write(policy_digest)?;
            writer.u8(verdict.code())?;
        }
        RecordPayload::ModelVersion {
            model_id,
            version,
            weights_digest,
        } => {
            writer.u32(*model_id)?;
            writer.u32(*version)?;
            writer.write(weights_digest)?;
        }
        RecordPayload::ResultRef {
            result_id,
            digest,
            bytes,
        } => {
            writer.u32(*result_id)?;
            writer.write(digest)?;
            writer.u64(*bytes)?;
        }
        RecordPayload::Charge {
            resource,
            measured,
            limit,
        } => {
            writer.u8(resource.code())?;
            writer.u64(*measured)?;
            writer.u64(*limit)?;
        }
        RecordPayload::ExternalEffect {
            fixture_digest,
            effect_digest,
            outcome,
        } => {
            writer.write(fixture_digest)?;
            writer.write(effect_digest)?;
            writer.u8(outcome.code())?;
        }
        RecordPayload::Redacted { value } => {
            writer.u8(value.class.code())?;
            writer.u8(u8::from(value.redacted))?;
            writer.write(&value.digest)?;
            writer.u32(value.length)?;
            writer.u8(value.text_len)?;
            writer.write(&value.text)?;
        }
        RecordPayload::Purged {
            original,
            purged_at,
        } => {
            writer.u8(original.code())?;
            writer.u64(*purged_at)?;
        }
    }
    Ok(())
}

fn write_payload<W: Write>(out: &mut W, payload: &RecordPayload) -> fmt::Result {
    match payload {
        RecordPayload::Decision {
            proposal_digest,
            policy_digest,
            verdict,
        } => {
            write!(out, "decision proposal=")?;
            write_hex(out, proposal_digest)?;
            write!(out, " policy=")?;
            write_hex(out, policy_digest)?;
            write!(out, " verdict={}", verdict.label())?;
        }
        RecordPayload::ModelVersion {
            model_id,
            version,
            weights_digest,
        } => {
            write!(out, "model id={model_id} version={version} digest=")?;
            write_hex(out, weights_digest)?;
        }
        RecordPayload::ResultRef {
            result_id,
            digest,
            bytes,
        } => {
            write!(out, "result id={result_id} bytes={bytes} digest=")?;
            write_hex(out, digest)?;
        }
        RecordPayload::Charge {
            resource,
            measured,
            limit,
        } => {
            write!(
                out,
                "charge resource={} measured={measured} limit={limit}",
                resource.label()
            )?;
        }
        RecordPayload::ExternalEffect {
            fixture_digest,
            effect_digest,
            outcome,
        } => {
            write!(out, "effect fixture_digest=")?;
            write_hex(out, fixture_digest)?;
            write!(out, " effect_digest=")?;
            write_hex(out, effect_digest)?;
            write!(out, " outcome={}", outcome.label())?;
        }
        RecordPayload::Redacted { value } => {
            if value.class == DataClass::Public {
                write!(out, "[public len={} ", value.length)?;
                match core::str::from_utf8(value.text()) {
                    Ok(text) => write!(out, "\"{text}\"")?,
                    Err(_) => write!(out, "\"<invalid>\"")?,
                }
                if value.digest != ZERO_DIGEST {
                    write!(out, " digest=")?;
                    write_hex(out, &value.digest)?;
                }
                write!(out, "]")?;
            } else {
                write!(
                    out,
                    "[redacted:{} len={}",
                    value.class.label(),
                    value.length
                )?;
                if value.digest != ZERO_DIGEST {
                    write!(out, " digest=")?;
                    write_hex(out, &value.digest)?;
                }
                write!(out, "]")?;
            }
        }
        RecordPayload::Purged {
            original,
            purged_at,
        } => {
            write!(out, "purged original={} at={purged_at}", original.label())?;
        }
    }
    Ok(())
}

fn write_hex<W: Write>(out: &mut W, digest: &Digest) -> fmt::Result {
    for byte in digest {
        write!(out, "{byte:02x}")?;
    }
    Ok(())
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let bytes = text.as_bytes();
        let end = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
        let destination = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        destination.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

struct ByteWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> ByteWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), EvidenceError> {
        let end = self
            .len
            .checked_add(bytes.len())
            .ok_or(EvidenceError::ExportTooLarge)?;
        let destination = self
            .buf
            .get_mut(self.len..end)
            .ok_or(EvidenceError::ExportTooLarge)?;
        destination.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    fn u8(&mut self, value: u8) -> Result<(), EvidenceError> {
        self.write(&[value])
    }

    fn u16(&mut self, value: u16) -> Result<(), EvidenceError> {
        self.write(&value.to_le_bytes())
    }

    fn u32(&mut self, value: u32) -> Result<(), EvidenceError> {
        self.write(&value.to_le_bytes())
    }

    fn u64(&mut self, value: u64) -> Result<(), EvidenceError> {
        self.write(&value.to_le_bytes())
    }
}

struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.read(1)?.first().copied()
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.read(2)?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.read(4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes = self.read(8)?;
        Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}

fn skip_export_bytes(reader: &mut ByteReader<'_>, len: usize) -> Result<(), EvidenceError> {
    reader
        .read(len)
        .map(|_| ())
        .ok_or(EvidenceError::ExportMalformed)
}
