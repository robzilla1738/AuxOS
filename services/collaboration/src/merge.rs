//! Branch state, named fields, and explicit three-way merging.
//!
//! Text is merged by unioning CRDT operations (always converging). Named fields, binary
//! descriptors, and project settings use an explicit three-way comparison against a caller
//! supplied base: non-conflicting changes merge, while contested keys are returned in a
//! [`ConflictReport`] without mutating any branch.

use auxos_boot_handoff::sha256::Sha256;

use crate::CollabError;
use crate::crdt::{CrdtText, MAX_TEXT_BYTES, ReplicaId};

/// Maximum named fields per branch state.
pub const MAX_FIELDS: usize = 8;
/// Maximum bytes in a field key.
pub const MAX_FIELD_KEY_BYTES: usize = 16;
/// Maximum bytes in a field value.
pub const MAX_FIELD_VALUE_BYTES: usize = 32;
/// Maximum conflicts reported by one three-way merge (union of three field sets).
pub const MAX_CONFLICTS: usize = MAX_FIELDS * 3;

/// One immutable named field (used for artifact descriptors and project settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataField {
    key: [u8; MAX_FIELD_KEY_BYTES],
    key_len: u8,
    value: [u8; MAX_FIELD_VALUE_BYTES],
    value_len: u8,
}

impl DataField {
    pub fn new(key: &[u8], value: &[u8]) -> Result<Self, CollabError> {
        if key.is_empty() || key.len() > MAX_FIELD_KEY_BYTES || value.len() > MAX_FIELD_VALUE_BYTES
        {
            return Err(CollabError::InvalidField);
        }
        let mut field = Self {
            key: [0u8; MAX_FIELD_KEY_BYTES],
            key_len: key.len() as u8,
            value: [0u8; MAX_FIELD_VALUE_BYTES],
            value_len: value.len() as u8,
        };
        field.key[..key.len()].copy_from_slice(key);
        field.value[..value.len()].copy_from_slice(value);
        Ok(field)
    }

    pub fn key(&self) -> &[u8] {
        &self.key[..self.key_len as usize]
    }

    pub fn value(&self) -> &[u8] {
        &self.value[..self.value_len as usize]
    }
}

/// Bounded set of unique named fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldStore {
    fields: [Option<DataField>; MAX_FIELDS],
}

impl FieldStore {
    pub const fn new() -> Self {
        Self {
            fields: [None; MAX_FIELDS],
        }
    }

    pub fn field_count(&self) -> usize {
        let mut count = 0usize;
        for index in 0..MAX_FIELDS {
            if self.fields[index].is_some() {
                count += 1;
            }
        }
        count
    }

    pub fn field_at(&self, index: usize) -> Option<DataField> {
        if index >= MAX_FIELDS {
            return None;
        }
        self.fields[index]
    }

    pub fn get_field(&self, key: &[u8]) -> Option<DataField> {
        for index in 0..MAX_FIELDS {
            if let Some(field) = self.fields[index]
                && field.key() == key
            {
                return Some(field);
            }
        }
        None
    }

    pub fn set(&mut self, key: &[u8], value: &[u8]) -> Result<(), CollabError> {
        let field = DataField::new(key, value)?;
        self.set_field(field)
    }

    pub fn set_field(&mut self, field: DataField) -> Result<(), CollabError> {
        for index in 0..MAX_FIELDS {
            if let Some(existing) = self.fields[index]
                && existing.key() == field.key()
            {
                self.fields[index] = Some(field);
                return Ok(());
            }
        }
        for index in 0..MAX_FIELDS {
            if self.fields[index].is_none() {
                self.fields[index] = Some(field);
                return Ok(());
            }
        }
        Err(CollabError::FieldLimitReached)
    }

    /// Remove a field key; returns whether a field was present.
    pub fn remove(&mut self, key: &[u8]) -> Result<bool, CollabError> {
        if key.is_empty() || key.len() > MAX_FIELD_KEY_BYTES {
            return Err(CollabError::InvalidField);
        }
        for index in 0..MAX_FIELDS {
            if let Some(existing) = self.fields[index]
                && existing.key() == key
            {
                self.fields[index] = None;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl Default for FieldStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Document state shared by a branch or captured as a merge base.
#[derive(Debug, Clone)]
pub struct BranchState {
    text: CrdtText,
    fields: FieldStore,
}

impl BranchState {
    pub fn new(replica: ReplicaId) -> Self {
        Self {
            text: CrdtText::new(replica),
            fields: FieldStore::new(),
        }
    }

    pub fn from_text(replica: ReplicaId, text: &str) -> Result<Self, CollabError> {
        let mut state = Self::new(replica);
        for ch in text.chars() {
            let index = state.text.visible_len();
            let _op = state.text.local_insert(index, ch)?;
        }
        Ok(state)
    }

    pub fn text(&self) -> &CrdtText {
        &self.text
    }

    pub fn text_mut(&mut self) -> &mut CrdtText {
        &mut self.text
    }

    pub fn fields(&self) -> &FieldStore {
        &self.fields
    }

    pub fn with_text_replica(&self, replica: ReplicaId) -> Self {
        let mut clone = self.clone();
        clone.text.set_replica(replica);
        clone
    }

    pub(crate) fn set_fields(&mut self, fields: FieldStore) {
        self.fields = fields;
    }

    pub fn set_field(&mut self, key: &[u8], value: &[u8]) -> Result<(), CollabError> {
        self.fields.set(key, value)
    }

    pub fn remove_field(&mut self, key: &[u8]) -> Result<bool, CollabError> {
        self.fields.remove(key)
    }

    pub fn field(&self, key: &[u8]) -> Option<DataField> {
        self.fields.get_field(key)
    }

    /// Canonical SHA-256 digest over rendered text and key-sorted fields.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"auxos.share.branch_state.v1");
        let mut buffer = [0u8; MAX_TEXT_BYTES];
        let text_len = self.text.render(&mut buffer).unwrap_or_default();
        hasher.update(&(text_len as u64).to_le_bytes());
        hasher.update(&buffer[..text_len]);
        hasher.update(&(self.fields.field_count() as u32).to_le_bytes());

        let mut processed = [false; MAX_FIELDS];
        loop {
            let mut best: Option<(usize, DataField)> = None;
            let mut index = 0usize;
            while index < MAX_FIELDS {
                if !processed[index]
                    && let Some(field) = self.fields.field_at(index)
                {
                    let smaller = match best {
                        None => true,
                        Some((_, best_field)) => field.key() < best_field.key(),
                    };
                    if smaller {
                        best = Some((index, field));
                    }
                }
                index += 1;
            }
            let Some((index, field)) = best else {
                break;
            };
            processed[index] = true;
            hasher.update(&[field.key().len() as u8]);
            hasher.update(field.key());
            hasher.update(&[field.value().len() as u8]);
            hasher.update(field.value());
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeyBuf {
    bytes: [u8; MAX_FIELD_KEY_BYTES],
    len: u8,
}

impl KeyBuf {
    fn from_key(key: &[u8]) -> Self {
        let mut bytes = [0u8; MAX_FIELD_KEY_BYTES];
        let len = if key.len() > MAX_FIELD_KEY_BYTES {
            MAX_FIELD_KEY_BYTES
        } else {
            key.len()
        };
        bytes[..len].copy_from_slice(&key[..len]);
        Self {
            bytes,
            len: len as u8,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

/// Explicit comparison for one contested field key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldConflict {
    key: KeyBuf,
    base: Option<DataField>,
    ours: Option<DataField>,
    theirs: Option<DataField>,
}

impl FieldConflict {
    pub fn key(&self) -> &[u8] {
        self.key.as_slice()
    }

    pub fn base(&self) -> Option<DataField> {
        self.base
    }

    pub fn ours(&self) -> Option<DataField> {
        self.ours
    }

    pub fn theirs(&self) -> Option<DataField> {
        self.theirs
    }
}

/// Bounded list of contested fields that require explicit local resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictReport {
    conflicts: [Option<FieldConflict>; MAX_CONFLICTS],
    len: usize,
}

impl ConflictReport {
    const fn new() -> Self {
        Self {
            conflicts: [None; MAX_CONFLICTS],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn conflict(&self, index: usize) -> Option<&FieldConflict> {
        if index >= self.len {
            return None;
        }
        self.conflicts[index].as_ref()
    }
}

impl Default for ConflictReport {
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome of a three-way comparison: either a clean merged state or explicit conflicts.
#[derive(Debug, Clone)]
pub struct MergeOutcome {
    merged: Option<BranchState>,
    conflicts: ConflictReport,
}

impl MergeOutcome {
    pub fn is_clean(&self) -> bool {
        self.merged.is_some()
    }

    pub fn merged(&self) -> Option<&BranchState> {
        self.merged.as_ref()
    }

    pub fn into_merged(self) -> Option<BranchState> {
        self.merged
    }

    pub fn conflicts(&self) -> &ConflictReport {
        &self.conflicts
    }
}

/// Compute an explicit three-way merge of `ours` and `theirs` against `base`.
///
/// Text operations are unioned by the sequence CRDT and always converge. Fields present in
/// one or both branches are compared with `base`: one-sided changes apply cleanly, matching
/// changes apply cleanly, and divergent changes or delete/modify disagreements produce a
/// conflict report without returning a merged state.
pub fn three_way_merge(
    base: &BranchState,
    ours: &BranchState,
    theirs: &BranchState,
) -> Result<MergeOutcome, CollabError> {
    let mut keys = [None; MAX_CONFLICTS];
    let mut key_count = 0usize;
    for store_index in 0..3 {
        let store = match store_index {
            0 => &base.fields,
            1 => &ours.fields,
            _ => &theirs.fields,
        };
        for field_index in 0..MAX_FIELDS {
            let Some(field) = store.field_at(field_index) else {
                continue;
            };
            let key = KeyBuf::from_key(field.key());
            let mut seen = false;
            let mut existing = 0usize;
            while existing < key_count {
                if keys[existing] == Some(key) {
                    seen = true;
                    break;
                }
                existing += 1;
            }
            if !seen {
                if key_count >= MAX_CONFLICTS {
                    return Err(CollabError::FieldLimitReached);
                }
                keys[key_count] = Some(key);
                key_count += 1;
            }
        }
    }

    let mut chosen = [None; MAX_CONFLICTS];
    let mut conflicts = ConflictReport::new();
    for index in 0..key_count {
        let Some(key) = keys[index] else {
            continue;
        };
        let base_field = base.fields.get_field(key.as_slice());
        let ours_field = ours.fields.get_field(key.as_slice());
        let theirs_field = theirs.fields.get_field(key.as_slice());

        if ours_field == theirs_field {
            chosen[index] = ours_field;
        } else if ours_field == base_field {
            chosen[index] = theirs_field;
        } else if theirs_field == base_field {
            chosen[index] = ours_field;
        } else {
            if conflicts.len >= MAX_CONFLICTS {
                return Err(CollabError::FieldLimitReached);
            }
            conflicts.conflicts[conflicts.len] = Some(FieldConflict {
                key,
                base: base_field,
                ours: ours_field,
                theirs: theirs_field,
            });
            conflicts.len += 1;
        }
    }

    if !conflicts.is_empty() {
        return Ok(MergeOutcome {
            merged: None,
            conflicts,
        });
    }

    let mut fields = FieldStore::new();
    for field in chosen.iter().take(key_count).flatten() {
        fields.set_field(*field)?;
    }

    let mut text = ours.text.clone();
    let _base_merge = text.merge(&base.text)?;
    let _theirs_merge = text.merge(&theirs.text)?;

    Ok(MergeOutcome {
        merged: Some(BranchState { text, fields }),
        conflicts: ConflictReport::new(),
    })
}
