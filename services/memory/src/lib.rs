//! AuxOS scoped durable memory service (`MEM`, Release 2).
//!
//! Separates temporary context, saved preferences, project facts, and private notes;
//! stores source/author/scope/expiry/correction history; maintains workspace-scoped
//! retrieval indexes; records permanent deletion tombstones that immediately block
//! retrieval and invalidate derived indexes; and filters restored backups through the
//! trusted deletion log, reporting retained inaccessible backup copies separately.
//!
//! Active facts are fixed-capacity `no_std` records. Backups are written as one encrypted
//! `services/storage` object per fact into a dedicated branch, so export/restore uses the
//! storage service's authenticated, checksummed, crash-safe chunk/manifest format.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_block_service::BlockDevice;
use auxos_boot_handoff::sha256::Sha256;
use auxos_storage_service::{
    BranchId, DomainId, MAX_CHUNK_BYTES, MAX_CHUNKS, MAX_OBJECT_CHUNKS, MAX_OBJECTS, StorageError,
    StorageService,
};

pub type WorkspaceId = u16;
pub type FactId = u32;

pub const MAX_FACTS: usize = 4;
pub const MAX_DELETIONS: usize = 8;
pub const MAX_INDEX_ENTRIES: usize = 64;
pub const MAX_TOKENS_PER_FACT: usize = 16;
pub const MAX_TOKEN_BYTES: usize = 32;
pub const MAX_QUERY_TOKENS: usize = 8;
pub const MAX_KEY_BYTES: usize = 16;
pub const MAX_VALUE_BYTES: usize = 64;
pub const MAX_AUTHOR_BYTES: usize = 16;
pub const MAX_SOURCE_BYTES: usize = 24;
pub const MAX_HISTORY_PER_FACT: usize = 2;
pub const NO_EXPIRY: u64 = u64::MAX;

const BACKUP_MAGIC: [u8; 8] = *b"AUXMEM01";
pub const BACKUP_SCHEMA_VERSION: u16 = 1;
/// Serialized size of one backup record (magic 8 + schema 2 + payload 348).
pub const FACT_SERIALIZED_BYTES: usize = 358;
const BACKUP_NAME_LEN: usize = 5;

const _: () = assert!(FACT_SERIALIZED_BYTES <= MAX_CHUNK_BYTES * MAX_OBJECT_CHUNKS);
const _: () = assert!(MAX_FACTS <= MAX_OBJECTS);
const _: () = assert!(FACT_SERIALIZED_BYTES.div_ceil(MAX_CHUNK_BYTES) * MAX_FACTS <= MAX_CHUNKS);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactKind {
    TemporaryContext,
    SavedPreference,
    ProjectFact,
    PrivateNote,
}

impl FactKind {
    const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::TemporaryContext),
            1 => Some(Self::SavedPreference),
            2 => Some(Self::ProjectFact),
            3 => Some(Self::PrivateNote),
            _ => None,
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::TemporaryContext => 0,
            Self::SavedPreference => 1,
            Self::ProjectFact => 2,
            Self::PrivateNote => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveRule {
    SessionOnly,
    ExplicitSave,
    WorkspacePolicy,
    OwnerConfirmed,
}

impl SaveRule {
    const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::SessionOnly),
            1 => Some(Self::ExplicitSave),
            2 => Some(Self::WorkspacePolicy),
            3 => Some(Self::OwnerConfirmed),
            _ => None,
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::SessionOnly => 0,
            Self::ExplicitSave => 1,
            Self::WorkspacePolicy => 2,
            Self::OwnerConfirmed => 3,
        }
    }
}

const fn compatible_save_rule(kind: FactKind, rule: SaveRule) -> bool {
    matches!(
        (kind, rule),
        (FactKind::TemporaryContext, SaveRule::SessionOnly)
            | (FactKind::SavedPreference, SaveRule::ExplicitSave)
            | (FactKind::ProjectFact, SaveRule::WorkspacePolicy)
            | (FactKind::PrivateNote, SaveRule::OwnerConfirmed)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryScope {
    pub kind: FactKind,
    pub save_rule: SaveRule,
}

impl MemoryScope {
    pub const fn new(kind: FactKind, save_rule: SaveRule) -> Self {
        Self { kind, save_rule }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provenance<'a> {
    pub author: &'a [u8],
    pub source: &'a [u8],
    pub source_digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorrectionRecord {
    pub revision: u32,
    pub previous_value_digest: [u8; 32],
    pub changed_tick: u64,
    pub author_len: u8,
    pub author: [u8; MAX_AUTHOR_BYTES],
}

impl CorrectionRecord {
    const fn empty() -> Self {
        Self {
            revision: 0,
            previous_value_digest: [0u8; 32],
            changed_tick: 0,
            author_len: 0,
            author: [0u8; MAX_AUTHOR_BYTES],
        }
    }

    pub fn author_bytes(&self) -> &[u8] {
        &self.author[..usize::from(self.author_len)]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fact {
    pub id: FactId,
    pub workspace: WorkspaceId,
    pub kind: FactKind,
    pub save_rule: SaveRule,
    pub key_len: u8,
    pub key: [u8; MAX_KEY_BYTES],
    pub value_len: u8,
    pub value: [u8; MAX_VALUE_BYTES],
    pub author_len: u8,
    pub author: [u8; MAX_AUTHOR_BYTES],
    pub source_len: u8,
    pub source: [u8; MAX_SOURCE_BYTES],
    pub source_digest: [u8; 32],
    pub value_digest: [u8; 32],
    pub expires_at_tick: u64,
    pub created_tick: u64,
    pub updated_tick: u64,
    pub revision: u32,
    pub history_len: u8,
    pub history: [CorrectionRecord; MAX_HISTORY_PER_FACT],
}

impl Fact {
    const fn empty() -> Self {
        Self {
            id: 0,
            workspace: 0,
            kind: FactKind::TemporaryContext,
            save_rule: SaveRule::SessionOnly,
            key_len: 0,
            key: [0u8; MAX_KEY_BYTES],
            value_len: 0,
            value: [0u8; MAX_VALUE_BYTES],
            author_len: 0,
            author: [0u8; MAX_AUTHOR_BYTES],
            source_len: 0,
            source: [0u8; MAX_SOURCE_BYTES],
            source_digest: [0u8; 32],
            value_digest: [0u8; 32],
            expires_at_tick: NO_EXPIRY,
            created_tick: 0,
            updated_tick: 0,
            revision: 0,
            history_len: 0,
            history: [CorrectionRecord::empty(); MAX_HISTORY_PER_FACT],
        }
    }

    pub fn key_bytes(&self) -> &[u8] {
        &self.key[..usize::from(self.key_len)]
    }

    pub fn value_bytes(&self) -> &[u8] {
        &self.value[..usize::from(self.value_len)]
    }

    pub fn author_bytes(&self) -> &[u8] {
        &self.author[..usize::from(self.author_len)]
    }

    pub fn source_bytes(&self) -> &[u8] {
        &self.source[..usize::from(self.source_len)]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeletionRecord {
    pub fact_id: FactId,
    pub workspace: WorkspaceId,
    pub kind: FactKind,
    pub key_digest: [u8; 32],
    pub deleted_at_tick: u64,
}

impl DeletionRecord {
    const fn empty() -> Self {
        Self {
            fact_id: 0,
            workspace: 0,
            kind: FactKind::TemporaryContext,
            key_digest: [0u8; 32],
            deleted_at_tick: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeletionReport {
    pub fact_id: FactId,
    pub workspace: WorkspaceId,
    pub deleted_at_tick: u64,
    pub retrieval_blocked: bool,
    pub index_entries_invalidated: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupReport {
    pub schema_version: u16,
    pub facts_written: usize,
    pub bytes_written: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreReport {
    pub backup_objects: usize,
    pub restored_facts: usize,
    pub filtered_deleted: usize,
    pub filtered_expired: usize,
    pub retained_inaccessible_copies: usize,
    pub deletion_records_reapplied: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryError {
    InvalidArgument,
    InvalidSaveRule,
    KeyTooLong,
    ValueTooLong,
    AuthorTooLong,
    SourceTooLong,
    InvalidExpiry,
    FactLimitReached,
    FactNotFound,
    FactDeleted,
    FactExpired,
    KeyExists,
    HistoryLimitReached,
    DeletionLimitReached,
    DeletionLogFull,
    IndexFull,
    TokenLimitReached,
    QueryTooLong,
    BufferTooSmall,
    ClockOverflow,
    CounterExhausted,
    BackupBranchNotEmpty,
    UnsupportedBackupSchema,
    CorruptBackup,
    Storage(StorageError),
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "storage:{error}"),
            other => f.write_str(match other {
                Self::InvalidArgument => "invalid_argument",
                Self::InvalidSaveRule => "invalid_save_rule",
                Self::KeyTooLong => "key_too_long",
                Self::ValueTooLong => "value_too_long",
                Self::AuthorTooLong => "author_too_long",
                Self::SourceTooLong => "source_too_long",
                Self::InvalidExpiry => "invalid_expiry",
                Self::FactLimitReached => "fact_limit_reached",
                Self::FactNotFound => "fact_not_found",
                Self::FactDeleted => "fact_deleted",
                Self::FactExpired => "fact_expired",
                Self::KeyExists => "key_exists",
                Self::HistoryLimitReached => "history_limit_reached",
                Self::DeletionLimitReached => "deletion_limit_reached",
                Self::DeletionLogFull => "deletion_log_full",
                Self::IndexFull => "index_full",
                Self::TokenLimitReached => "token_limit_reached",
                Self::QueryTooLong => "query_too_long",
                Self::BufferTooSmall => "buffer_too_small",
                Self::ClockOverflow => "clock_overflow",
                Self::CounterExhausted => "counter_exhausted",
                Self::BackupBranchNotEmpty => "backup_branch_not_empty",
                Self::UnsupportedBackupSchema => "unsupported_backup_schema",
                Self::CorruptBackup => "corrupt_backup",
                Self::Storage(_) => "storage",
            }),
        }
    }
}

impl From<StorageError> for MemoryError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

#[derive(Debug, Clone, Copy)]
struct FactRecord {
    used: bool,
    deleted: bool,
    fact: Fact,
}

impl FactRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            deleted: false,
            fact: Fact::empty(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct IndexEntry {
    used: bool,
    workspace: WorkspaceId,
    fact_id: FactId,
    token_hash: [u8; 32],
}

impl IndexEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            workspace: 0,
            fact_id: 0,
            token_hash: [0u8; 32],
        }
    }
}

/// Scoped fixed-capacity durable memory service.
#[derive(Debug)]
pub struct MemoryService {
    facts: [FactRecord; MAX_FACTS],
    deletions: [DeletionRecord; MAX_DELETIONS],
    deletion_count: usize,
    index: [IndexEntry; MAX_INDEX_ENTRIES],
    next_fact_id: FactId,
    now_ticks: u64,
}

impl MemoryService {
    pub fn new(start_ticks: u64) -> Self {
        Self {
            facts: [FactRecord::empty(); MAX_FACTS],
            deletions: [DeletionRecord::empty(); MAX_DELETIONS],
            deletion_count: 0,
            index: [IndexEntry::empty(); MAX_INDEX_ENTRIES],
            next_fact_id: 1,
            now_ticks: start_ticks,
        }
    }

    pub fn now_ticks(&self) -> u64 {
        self.now_ticks
    }

    pub fn advance_clock(&mut self, delta: u64) -> Result<u64, MemoryError> {
        let next = self
            .now_ticks
            .checked_add(delta)
            .ok_or(MemoryError::ClockOverflow)?;
        self.now_ticks = next;
        Ok(next)
    }

    pub fn live_fact_count(&self) -> usize {
        self.facts
            .iter()
            .filter(|record| record.used && !record.deleted)
            .count()
    }

    pub fn index_entry_count(&self) -> usize {
        self.index.iter().filter(|entry| entry.used).count()
    }

    pub fn deletion_records(&self) -> &[DeletionRecord] {
        &self.deletions[..self.deletion_count]
    }

    pub fn put_fact(
        &mut self,
        workspace: WorkspaceId,
        scope: MemoryScope,
        key: &[u8],
        value: &[u8],
        provenance: Provenance<'_>,
        expires_at_tick: u64,
    ) -> Result<FactId, MemoryError> {
        let kind = scope.kind;
        let save_rule = scope.save_rule;
        if workspace == 0 {
            return Err(MemoryError::InvalidArgument);
        }
        if !compatible_save_rule(kind, save_rule) {
            return Err(MemoryError::InvalidSaveRule);
        }
        validate_text(key, MAX_KEY_BYTES, true, MemoryError::KeyTooLong)?;
        validate_text(value, MAX_VALUE_BYTES, true, MemoryError::ValueTooLong)?;
        validate_provenance(provenance)?;
        validate_expiry(kind, expires_at_tick, self.now_ticks)?;

        let mut index = 0usize;
        while index < MAX_FACTS {
            let record = self.facts[index];
            if record.used
                && !record.deleted
                && record.fact.workspace == workspace
                && record.fact.key_bytes() == key
            {
                return Err(MemoryError::KeyExists);
            }
            index += 1;
        }

        let Some(slot) = self.facts.iter().position(|record| !record.used) else {
            return Err(MemoryError::FactLimitReached);
        };
        if self.next_fact_id == FactId::MAX {
            return Err(MemoryError::CounterExhausted);
        }
        let fact_id = self.next_fact_id;
        let (token_hashes, token_count) = collect_fact_tokens(key, value)?;
        self.ensure_index_capacity(workspace, fact_id, token_count)?;

        let mut fact = Fact::empty();
        fact.id = fact_id;
        fact.workspace = workspace;
        fact.kind = kind;
        fact.save_rule = save_rule;
        fact.key_len = key.len() as u8;
        fact.key[..key.len()].copy_from_slice(key);
        fact.value_len = value.len() as u8;
        fact.value[..value.len()].copy_from_slice(value);
        fact.author_len = provenance.author.len() as u8;
        fact.author[..provenance.author.len()].copy_from_slice(provenance.author);
        fact.source_len = provenance.source.len() as u8;
        fact.source[..provenance.source.len()].copy_from_slice(provenance.source);
        fact.source_digest = provenance.source_digest;
        fact.value_digest = Sha256::digest(value);
        fact.expires_at_tick = expires_at_tick;
        fact.created_tick = self.now_ticks;
        fact.updated_tick = self.now_ticks;
        fact.revision = 1;

        self.insert_prepared_tokens(workspace, fact_id, &token_hashes[..token_count]);
        self.facts[slot] = FactRecord {
            used: true,
            deleted: false,
            fact,
        };
        self.next_fact_id += 1;
        Ok(fact_id)
    }

    pub fn correct_fact(
        &mut self,
        workspace: WorkspaceId,
        fact_id: FactId,
        new_value: &[u8],
        provenance: Provenance<'_>,
        new_expires_at_tick: u64,
    ) -> Result<Fact, MemoryError> {
        validate_text(new_value, MAX_VALUE_BYTES, true, MemoryError::ValueTooLong)?;
        validate_provenance(provenance)?;
        let slot = self
            .find_fact_slot(workspace, fact_id)
            .ok_or(MemoryError::FactNotFound)?;
        if self.facts[slot].deleted {
            return Err(MemoryError::FactDeleted);
        }
        let current = self.facts[slot].fact;
        validate_expiry(current.kind, new_expires_at_tick, self.now_ticks)?;
        if is_expired(&current, self.now_ticks) {
            return Err(MemoryError::FactExpired);
        }
        if usize::from(current.history_len) >= MAX_HISTORY_PER_FACT {
            return Err(MemoryError::HistoryLimitReached);
        }

        let (token_hashes, token_count) = collect_fact_tokens(current.key_bytes(), new_value)?;
        self.ensure_index_capacity(workspace, fact_id, token_count)?;
        let _ = self.remove_index_for_fact(workspace, fact_id);
        self.insert_prepared_tokens(workspace, fact_id, &token_hashes[..token_count]);

        let mut updated = current;
        let new_revision = current.revision + 1;
        let history_index = usize::from(current.history_len);
        updated.history[history_index] = CorrectionRecord {
            revision: new_revision,
            previous_value_digest: current.value_digest,
            changed_tick: self.now_ticks,
            author_len: provenance.author.len() as u8,
            author: padded(provenance.author),
        };
        updated.history_len += 1;
        updated.revision = new_revision;
        updated.value = padded(new_value);
        updated.value_len = new_value.len() as u8;
        updated.value_digest = Sha256::digest(new_value);
        updated.author_len = provenance.author.len() as u8;
        updated.author = padded(provenance.author);
        updated.source_len = provenance.source.len() as u8;
        updated.source = padded(provenance.source);
        updated.source_digest = provenance.source_digest;
        updated.expires_at_tick = new_expires_at_tick;
        updated.updated_tick = self.now_ticks;
        self.facts[slot].fact = updated;
        Ok(updated)
    }

    pub fn delete_fact(
        &mut self,
        workspace: WorkspaceId,
        fact_id: FactId,
    ) -> Result<DeletionReport, MemoryError> {
        let slot = self
            .find_fact_slot(workspace, fact_id)
            .ok_or(MemoryError::FactNotFound)?;
        if self.facts[slot].deleted {
            return Err(MemoryError::FactDeleted);
        }
        if self.deletion_count >= MAX_DELETIONS {
            return Err(MemoryError::DeletionLimitReached);
        }
        let current = self.facts[slot].fact;
        let key_digest = Sha256::digest(current.key_bytes());
        let invalidated = self.remove_index_for_fact(workspace, fact_id);
        self.deletions[self.deletion_count] = DeletionRecord {
            fact_id,
            workspace,
            kind: current.kind,
            key_digest,
            deleted_at_tick: self.now_ticks,
        };
        self.deletion_count += 1;

        let mut cleared = Fact::empty();
        cleared.id = fact_id;
        cleared.workspace = workspace;
        cleared.kind = current.kind;
        cleared.save_rule = current.save_rule;
        self.facts[slot] = FactRecord {
            used: true,
            deleted: true,
            fact: cleared,
        };
        Ok(DeletionReport {
            fact_id,
            workspace,
            deleted_at_tick: self.now_ticks,
            retrieval_blocked: true,
            index_entries_invalidated: invalidated,
        })
    }

    pub fn get_fact(&self, workspace: WorkspaceId, fact_id: FactId) -> Result<Fact, MemoryError> {
        let slot = self
            .find_fact_slot(workspace, fact_id)
            .ok_or(MemoryError::FactNotFound)?;
        let record = &self.facts[slot];
        if record.deleted {
            return Err(MemoryError::FactDeleted);
        }
        if is_expired(&record.fact, self.now_ticks) {
            return Err(MemoryError::FactExpired);
        }
        Ok(record.fact)
    }

    pub fn retrieve(
        &self,
        workspace: WorkspaceId,
        query: &[u8],
        kind_filter: Option<FactKind>,
        out: &mut [Fact],
    ) -> Result<usize, MemoryError> {
        if workspace == 0 {
            return Err(MemoryError::InvalidArgument);
        }
        let mut query_hashes = [[0u8; 32]; MAX_QUERY_TOKENS];
        let mut query_count = 0usize;
        if !query.is_empty() {
            let mut cursor = 0usize;
            let mut token = [0u8; MAX_TOKEN_BYTES];
            while let Some(length) = next_token(query, &mut cursor, &mut token) {
                let hash = Sha256::digest(&token[..length]);
                let mut duplicate = false;
                let mut seen = 0usize;
                while seen < query_count {
                    if query_hashes[seen] == hash {
                        duplicate = true;
                        break;
                    }
                    seen += 1;
                }
                if !duplicate {
                    if query_count >= MAX_QUERY_TOKENS {
                        return Err(MemoryError::QueryTooLong);
                    }
                    query_hashes[query_count] = hash;
                    query_count += 1;
                }
            }
            if query_count == 0 {
                return Ok(0);
            }
        }

        let mut count = 0usize;
        let mut slot = 0usize;
        while slot < MAX_FACTS {
            let record = self.facts[slot];
            if record.used && !record.deleted {
                let fact = record.fact;
                if fact.workspace == workspace
                    && kind_filter.is_none_or(|kind| fact.kind == kind)
                    && !is_expired(&fact, self.now_ticks)
                    && self.fact_matches_query(workspace, fact.id, &query_hashes[..query_count])
                {
                    if count >= out.len() {
                        return Err(MemoryError::BufferTooSmall);
                    }
                    out[count] = fact;
                    count += 1;
                }
            }
            slot += 1;
        }
        // Deterministic order by stable fact ID regardless of slot reuse.
        let mut index = 1usize;
        while index < count {
            let mut move_index = index;
            while move_index > 0 && out[move_index - 1].id > out[move_index].id {
                out.swap(move_index - 1, move_index);
                move_index -= 1;
            }
            index += 1;
        }
        Ok(count)
    }

    pub fn rebuild_index(&mut self) -> Result<usize, MemoryError> {
        let mut index = 0usize;
        while index < MAX_INDEX_ENTRIES {
            self.index[index] = IndexEntry::empty();
            index += 1;
        }
        let mut entries = 0usize;
        let mut slot = 0usize;
        while slot < MAX_FACTS {
            let record = self.facts[slot];
            if record.used && !record.deleted {
                let fact = record.fact;
                let (token_hashes, token_count) =
                    collect_fact_tokens(fact.key_bytes(), fact.value_bytes())?;
                if entries + token_count > MAX_INDEX_ENTRIES {
                    return Err(MemoryError::IndexFull);
                }
                self.insert_prepared_tokens(fact.workspace, fact.id, &token_hashes[..token_count]);
                entries += token_count;
            }
            slot += 1;
        }
        Ok(entries)
    }

    pub fn backup_to_storage<S: BlockDevice>(
        &self,
        store: &mut StorageService<S>,
        domain: DomainId,
        branch: BranchId,
    ) -> Result<BackupReport, MemoryError> {
        let existing = store.branch_object_count(domain, branch)?;
        if existing != 0 {
            return Err(MemoryError::BackupBranchNotEmpty);
        }
        let mut buffer = [0u8; FACT_SERIALIZED_BYTES];
        let mut facts_written = 0usize;
        let mut slot = 0usize;
        while slot < MAX_FACTS {
            let record = self.facts[slot];
            if record.used && !record.deleted {
                encode_fact(&record.fact, &mut buffer);
                let name = backup_name(slot);
                let _object_id = store.put_object(domain, branch, &name, &buffer)?;
                facts_written += 1;
            }
            slot += 1;
        }
        Ok(BackupReport {
            schema_version: BACKUP_SCHEMA_VERSION,
            facts_written,
            bytes_written: facts_written * FACT_SERIALIZED_BYTES,
        })
    }

    pub fn restore_from_storage<S: BlockDevice>(
        store: &StorageService<S>,
        domain: DomainId,
        branch: BranchId,
        deletion_log: &[DeletionRecord],
        now_ticks: u64,
    ) -> Result<(Self, RestoreReport), MemoryError> {
        if deletion_log.len() > MAX_DELETIONS {
            return Err(MemoryError::DeletionLogFull);
        }
        let backup_objects = store.branch_object_count(domain, branch)?;
        if backup_objects > MAX_FACTS {
            return Err(MemoryError::CorruptBackup);
        }
        let mut service = Self::new(now_ticks);
        let mut max_deleted_id = 0u32;
        let mut deleted_index = 0usize;
        while deleted_index < deletion_log.len() {
            let record = deletion_log[deleted_index];
            if record.fact_id == 0 || record.workspace == 0 {
                return Err(MemoryError::CorruptBackup);
            }
            service.deletions[deleted_index] = record;
            if record.fact_id > max_deleted_id {
                max_deleted_id = record.fact_id;
            }
            deleted_index += 1;
        }
        service.deletion_count = deletion_log.len();

        let mut seen_ids = [0u32; MAX_FACTS];
        let mut seen_count = 0usize;
        let mut restored_facts = 0usize;
        let mut filtered_deleted = 0usize;
        let mut filtered_expired = 0usize;
        let mut max_seen_id = 0u32;
        let mut buffer = [0u8; FACT_SERIALIZED_BYTES];
        let mut slot = 0usize;
        while slot < MAX_FACTS {
            let name = backup_name(slot);
            let object_id = match store.object_id_by_name(domain, branch, &name) {
                Ok(id) => id,
                Err(StorageError::ObjectNotFound) => {
                    slot += 1;
                    continue;
                }
                Err(error) => return Err(MemoryError::Storage(error)),
            };
            let length = match store.read_object(domain, branch, object_id, &mut buffer) {
                Ok(length) => length,
                Err(StorageError::BufferTooSmall) => return Err(MemoryError::CorruptBackup),
                Err(error) => return Err(MemoryError::Storage(error)),
            };
            if length != FACT_SERIALIZED_BYTES {
                return Err(MemoryError::CorruptBackup);
            }
            let fact = decode_fact(&buffer)?;
            let mut duplicate = false;
            let mut seen_index = 0usize;
            while seen_index < seen_count {
                if seen_ids[seen_index] == fact.id {
                    duplicate = true;
                    break;
                }
                seen_index += 1;
            }
            if duplicate || seen_count >= MAX_FACTS {
                return Err(MemoryError::CorruptBackup);
            }
            seen_ids[seen_count] = fact.id;
            seen_count += 1;
            if fact.id > max_seen_id {
                max_seen_id = fact.id;
            }

            let mut deleted = false;
            let mut log_index = 0usize;
            while log_index < deletion_log.len() {
                let record = deletion_log[log_index];
                if record.workspace == fact.workspace && record.fact_id == fact.id {
                    deleted = true;
                    break;
                }
                log_index += 1;
            }
            if deleted {
                filtered_deleted += 1;
                slot += 1;
                continue;
            }
            if is_expired(&fact, now_ticks) {
                filtered_expired += 1;
                slot += 1;
                continue;
            }
            let Some(target_slot) = service.facts.iter().position(|record| !record.used) else {
                return Err(MemoryError::CorruptBackup);
            };
            service.facts[target_slot] = FactRecord {
                used: true,
                deleted: false,
                fact,
            };
            restored_facts += 1;
            slot += 1;
        }
        let filtered_total = filtered_deleted + filtered_expired;
        if restored_facts + filtered_total != backup_objects {
            return Err(MemoryError::CorruptBackup);
        }
        let _ = service.rebuild_index()?;
        let max_id = max_seen_id.max(max_deleted_id);
        service.next_fact_id = max_id.checked_add(1).ok_or(MemoryError::CounterExhausted)?;
        let report = RestoreReport {
            backup_objects,
            restored_facts,
            filtered_deleted,
            filtered_expired,
            retained_inaccessible_copies: filtered_total,
            deletion_records_reapplied: deletion_log.len(),
        };
        Ok((service, report))
    }

    fn find_fact_slot(&self, workspace: WorkspaceId, fact_id: FactId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_FACTS {
            let record = self.facts[index];
            if record.used && record.fact.workspace == workspace && record.fact.id == fact_id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn ensure_index_capacity(
        &self,
        workspace: WorkspaceId,
        fact_id: FactId,
        new_count: usize,
    ) -> Result<(), MemoryError> {
        let mut used = 0usize;
        let mut own = 0usize;
        let mut index = 0usize;
        while index < MAX_INDEX_ENTRIES {
            let entry = self.index[index];
            if entry.used {
                used += 1;
                if entry.workspace == workspace && entry.fact_id == fact_id {
                    own += 1;
                }
            }
            index += 1;
        }
        if used - own + new_count > MAX_INDEX_ENTRIES {
            return Err(MemoryError::IndexFull);
        }
        Ok(())
    }

    fn remove_index_for_fact(&mut self, workspace: WorkspaceId, fact_id: FactId) -> usize {
        let mut removed = 0usize;
        let mut index = 0usize;
        while index < MAX_INDEX_ENTRIES {
            let entry = &mut self.index[index];
            if entry.used && entry.workspace == workspace && entry.fact_id == fact_id {
                entry.used = false;
                removed += 1;
            }
            index += 1;
        }
        removed
    }

    fn insert_prepared_tokens(
        &mut self,
        workspace: WorkspaceId,
        fact_id: FactId,
        token_hashes: &[[u8; 32]],
    ) {
        let mut inserted = 0usize;
        let mut index = 0usize;
        while index < MAX_INDEX_ENTRIES && inserted < token_hashes.len() {
            if !self.index[index].used {
                self.index[index] = IndexEntry {
                    used: true,
                    workspace,
                    fact_id,
                    token_hash: token_hashes[inserted],
                };
                inserted += 1;
            }
            index += 1;
        }
    }

    fn fact_matches_query(
        &self,
        workspace: WorkspaceId,
        fact_id: FactId,
        query_hashes: &[[u8; 32]],
    ) -> bool {
        let mut query_index = 0usize;
        while query_index < query_hashes.len() {
            let hash = query_hashes[query_index];
            let mut found = false;
            let mut index = 0usize;
            while index < MAX_INDEX_ENTRIES {
                let entry = self.index[index];
                if entry.used
                    && entry.workspace == workspace
                    && entry.fact_id == fact_id
                    && entry.token_hash == hash
                {
                    found = true;
                    break;
                }
                index += 1;
            }
            if !found {
                return false;
            }
            query_index += 1;
        }
        true
    }
}

fn padded<const N: usize>(source: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out[..source.len()].copy_from_slice(source);
    out
}

fn validate_text(
    bytes: &[u8],
    limit: usize,
    non_empty: bool,
    too_long: MemoryError,
) -> Result<(), MemoryError> {
    if non_empty && bytes.is_empty() {
        return Err(MemoryError::InvalidArgument);
    }
    if bytes.len() > limit {
        return Err(too_long);
    }
    Ok(())
}

fn validate_provenance(provenance: Provenance<'_>) -> Result<(), MemoryError> {
    if provenance.author.is_empty() {
        return Err(MemoryError::InvalidArgument);
    }
    if provenance.author.len() > MAX_AUTHOR_BYTES {
        return Err(MemoryError::AuthorTooLong);
    }
    if provenance.source.is_empty() {
        return Err(MemoryError::InvalidArgument);
    }
    if provenance.source.len() > MAX_SOURCE_BYTES {
        return Err(MemoryError::SourceTooLong);
    }
    Ok(())
}

fn validate_expiry(
    kind: FactKind,
    expires_at_tick: u64,
    now_ticks: u64,
) -> Result<(), MemoryError> {
    if matches!(kind, FactKind::TemporaryContext) && expires_at_tick == NO_EXPIRY {
        return Err(MemoryError::InvalidExpiry);
    }
    if expires_at_tick != NO_EXPIRY && expires_at_tick <= now_ticks {
        return Err(MemoryError::InvalidExpiry);
    }
    Ok(())
}

fn is_expired(fact: &Fact, now_ticks: u64) -> bool {
    fact.expires_at_tick != NO_EXPIRY && now_ticks >= fact.expires_at_tick
}

fn token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn lower_ascii(byte: u8) -> u8 {
    if byte.is_ascii_uppercase() {
        byte + 32
    } else {
        byte
    }
}

fn next_token(text: &[u8], cursor: &mut usize, token: &mut [u8; MAX_TOKEN_BYTES]) -> Option<usize> {
    loop {
        while *cursor < text.len() && !token_char(text[*cursor]) {
            *cursor += 1;
        }
        if *cursor >= text.len() {
            return None;
        }
        let mut length = 0usize;
        let mut overflow = false;
        while *cursor < text.len() && token_char(text[*cursor]) {
            let byte = lower_ascii(text[*cursor]);
            if length < MAX_TOKEN_BYTES {
                token[length] = byte;
                length += 1;
            } else {
                overflow = true;
            }
            *cursor += 1;
        }
        if !overflow && length > 0 {
            return Some(length);
        }
    }
}

fn collect_fact_tokens(
    key: &[u8],
    value: &[u8],
) -> Result<([[u8; 32]; MAX_TOKENS_PER_FACT], usize), MemoryError> {
    let mut hashes = [[0u8; 32]; MAX_TOKENS_PER_FACT];
    let mut count = 0usize;
    let mut token = [0u8; MAX_TOKEN_BYTES];
    let mut text_index = 0usize;
    while text_index < 2 {
        let text = if text_index == 0 { key } else { value };
        let mut cursor = 0usize;
        while let Some(length) = next_token(text, &mut cursor, &mut token) {
            let hash = Sha256::digest(&token[..length]);
            let mut duplicate = false;
            let mut existing = 0usize;
            while existing < count {
                if hashes[existing] == hash {
                    duplicate = true;
                    break;
                }
                existing += 1;
            }
            if !duplicate {
                if count >= MAX_TOKENS_PER_FACT {
                    return Err(MemoryError::TokenLimitReached);
                }
                hashes[count] = hash;
                count += 1;
            }
        }
        text_index += 1;
    }
    Ok((hashes, count))
}

fn backup_name(slot: usize) -> [u8; BACKUP_NAME_LEN] {
    let mut name = *b"mem-0";
    name[4] = b'0' + slot as u8;
    name
}

fn put_u16(out: &mut [u8], offset: usize, value: u16) {
    out[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get_u16(source: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([source[offset], source[offset + 1]])
}

fn get_u32(source: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        source[offset],
        source[offset + 1],
        source[offset + 2],
        source[offset + 3],
    ])
}

fn get_u64(source: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        source[offset],
        source[offset + 1],
        source[offset + 2],
        source[offset + 3],
        source[offset + 4],
        source[offset + 5],
        source[offset + 6],
        source[offset + 7],
    ])
}

fn copy_fixed<const N: usize>(source: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&source[offset..offset + N]);
    out
}

fn encode_fact(fact: &Fact, out: &mut [u8; FACT_SERIALIZED_BYTES]) {
    out.fill(0);
    out[0..8].copy_from_slice(&BACKUP_MAGIC);
    put_u16(out, 8, BACKUP_SCHEMA_VERSION);
    out[10] = 0x01;
    put_u32(out, 11, fact.id);
    put_u16(out, 15, fact.workspace);
    out[17] = fact.kind.code();
    out[18] = fact.save_rule.code();
    out[19] = fact.key_len;
    out[20..36].copy_from_slice(&fact.key);
    out[36] = fact.value_len;
    out[37..101].copy_from_slice(&fact.value);
    out[101] = fact.author_len;
    out[102..118].copy_from_slice(&fact.author);
    out[118] = fact.source_len;
    out[119..143].copy_from_slice(&fact.source);
    out[143..175].copy_from_slice(&fact.source_digest);
    out[175..207].copy_from_slice(&fact.value_digest);
    put_u64(out, 207, fact.expires_at_tick);
    put_u64(out, 215, fact.created_tick);
    put_u64(out, 223, fact.updated_tick);
    put_u32(out, 231, fact.revision);
    out[235] = fact.history_len;
    let mut history_index = 0usize;
    while history_index < MAX_HISTORY_PER_FACT {
        let history = fact.history[history_index];
        let base = 236 + history_index * 61;
        put_u32(out, base, history.revision);
        out[base + 4..base + 36].copy_from_slice(&history.previous_value_digest);
        put_u64(out, base + 36, history.changed_tick);
        out[base + 44] = history.author_len;
        out[base + 45..base + 61].copy_from_slice(&history.author);
        history_index += 1;
    }
}

fn decode_fact(bytes: &[u8; FACT_SERIALIZED_BYTES]) -> Result<Fact, MemoryError> {
    if bytes[0..8] != BACKUP_MAGIC {
        return Err(MemoryError::CorruptBackup);
    }
    let schema = get_u16(bytes, 8);
    if schema != BACKUP_SCHEMA_VERSION {
        return Err(MemoryError::UnsupportedBackupSchema);
    }
    if bytes[10] != 0x01 {
        return Err(MemoryError::CorruptBackup);
    }
    let id = get_u32(bytes, 11);
    let workspace = get_u16(bytes, 15);
    let kind = FactKind::from_u8(bytes[17]).ok_or(MemoryError::CorruptBackup)?;
    let save_rule = SaveRule::from_u8(bytes[18]).ok_or(MemoryError::CorruptBackup)?;
    if id == 0 || workspace == 0 || !compatible_save_rule(kind, save_rule) {
        return Err(MemoryError::CorruptBackup);
    }
    let key_len = bytes[19];
    let value_len = bytes[36];
    let author_len = bytes[101];
    let source_len = bytes[118];
    if key_len == 0
        || usize::from(key_len) > MAX_KEY_BYTES
        || value_len == 0
        || usize::from(value_len) > MAX_VALUE_BYTES
        || author_len == 0
        || usize::from(author_len) > MAX_AUTHOR_BYTES
        || source_len == 0
        || usize::from(source_len) > MAX_SOURCE_BYTES
    {
        return Err(MemoryError::CorruptBackup);
    }
    let key = copy_fixed::<MAX_KEY_BYTES>(bytes, 20);
    let value = copy_fixed::<MAX_VALUE_BYTES>(bytes, 37);
    let author = copy_fixed::<MAX_AUTHOR_BYTES>(bytes, 102);
    let source = copy_fixed::<MAX_SOURCE_BYTES>(bytes, 119);
    require_zero_tail(&key[usize::from(key_len)..])?;
    require_zero_tail(&value[usize::from(value_len)..])?;
    require_zero_tail(&author[usize::from(author_len)..])?;
    require_zero_tail(&source[usize::from(source_len)..])?;
    let source_digest = copy_fixed::<32>(bytes, 143);
    let value_digest = copy_fixed::<32>(bytes, 175);
    if Sha256::digest(&value[..usize::from(value_len)]) != value_digest {
        return Err(MemoryError::CorruptBackup);
    }
    let expires_at_tick = get_u64(bytes, 207);
    let created_tick = get_u64(bytes, 215);
    let updated_tick = get_u64(bytes, 223);
    let revision = get_u32(bytes, 231);
    let history_len = bytes[235];
    if usize::from(history_len) > MAX_HISTORY_PER_FACT
        || revision != u32::from(history_len) + 1
        || updated_tick < created_tick
        || (expires_at_tick != NO_EXPIRY && expires_at_tick <= created_tick)
        || (matches!(kind, FactKind::TemporaryContext) && expires_at_tick == NO_EXPIRY)
    {
        return Err(MemoryError::CorruptBackup);
    }
    let mut history = [CorrectionRecord::empty(); MAX_HISTORY_PER_FACT];
    let mut previous_tick = created_tick;
    let mut history_index = 0usize;
    while history_index < MAX_HISTORY_PER_FACT {
        let base = 236 + history_index * 61;
        let entry_revision = get_u32(bytes, base);
        let previous_value_digest = copy_fixed::<32>(bytes, base + 4);
        let changed_tick = get_u64(bytes, base + 36);
        let entry_author_len = bytes[base + 44];
        let entry_author = copy_fixed::<MAX_AUTHOR_BYTES>(bytes, base + 45);
        if history_index < usize::from(history_len) {
            if entry_author_len == 0
                || usize::from(entry_author_len) > MAX_AUTHOR_BYTES
                || entry_revision != history_index as u32 + 2
                || changed_tick < previous_tick
                || changed_tick > updated_tick
            {
                return Err(MemoryError::CorruptBackup);
            }
            require_zero_tail(&entry_author[usize::from(entry_author_len)..])?;
            previous_tick = changed_tick;
            history[history_index] = CorrectionRecord {
                revision: entry_revision,
                previous_value_digest,
                changed_tick,
                author_len: entry_author_len,
                author: entry_author,
            };
        } else {
            if entry_revision != 0
                || previous_value_digest != [0u8; 32]
                || changed_tick != 0
                || entry_author_len != 0
                || entry_author != [0u8; MAX_AUTHOR_BYTES]
            {
                return Err(MemoryError::CorruptBackup);
            }
        }
        history_index += 1;
    }
    if previous_tick != updated_tick {
        return Err(MemoryError::CorruptBackup);
    }
    let fact = Fact {
        id,
        workspace,
        kind,
        save_rule,
        key_len,
        key,
        value_len,
        value,
        author_len,
        author,
        source_len,
        source,
        source_digest,
        value_digest,
        expires_at_tick,
        created_tick,
        updated_tick,
        revision,
        history_len,
        history,
    };
    if let Err(_error) = collect_fact_tokens(fact.key_bytes(), fact.value_bytes()) {
        return Err(MemoryError::CorruptBackup);
    }
    Ok(fact)
}

fn require_zero_tail(bytes: &[u8]) -> Result<(), MemoryError> {
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != 0 {
            return Err(MemoryError::CorruptBackup);
        }
        index += 1;
    }
    Ok(())
}
