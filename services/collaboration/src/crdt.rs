//! Deterministic sequence CRDT for collaboratively editable text.
//!
//! Insert operations form a tree via a left-origin reference. Children of one origin are
//! ordered by descending [`OpId`], and deletions are monotonic tombstones identified by a
//! dedicated operation ID. Document state is the set of unique operations, so applying
//! operations in any order, duplicating them, or exchanging them after a partition yields
//! the same visible text on every replica.

use crate::CollabError;

/// Maximum stored operations (inserts plus deletes) per document replica.
pub const MAX_DOC_OPS: usize = 128;

/// Maximum rendered UTF-8 bytes for a full document.
pub const MAX_TEXT_BYTES: usize = MAX_DOC_OPS * 4;

/// Replica identifier carried by each operation ID (zero is reserved for branch storage).
pub type ReplicaId = u32;

/// Globally unique operation identifier `(counter, replica)`.
///
/// `counter` is a Lamport counter: locally generated operations always use a counter greater
/// than every counter already present in the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OpId {
    pub counter: u64,
    pub replica: ReplicaId,
}

impl OpId {
    pub const fn new(counter: u64, replica: ReplicaId) -> Self {
        Self { counter, replica }
    }
}

/// Payload of a text operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextOpKind {
    /// Insert `ch` after `origin` (`None` inserts at the document root).
    Insert { origin: Option<OpId>, ch: char },
    /// Tombstone the insert operation `target`.
    Delete { target: OpId },
}

/// One text CRDT operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextOp {
    pub id: OpId,
    pub kind: TextOpKind,
}

/// Result of applying one operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied,
    Duplicate,
}

/// Counts returned by merging another replica into a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeStats {
    pub applied: usize,
    pub duplicates: usize,
}

/// Fixed-capacity sequence CRDT document replica.
#[derive(Debug, Clone)]
pub struct CrdtText {
    replica: ReplicaId,
    clock: u64,
    len: usize,
    ops: [Option<TextOp>; MAX_DOC_OPS],
}

impl CrdtText {
    /// Create an empty replica. A zero replica may store and merge operations but cannot
    /// generate local edits.
    pub fn new(replica: ReplicaId) -> Self {
        Self {
            replica,
            clock: 0,
            len: 0,
            ops: [None; MAX_DOC_OPS],
        }
    }

    pub const fn replica(&self) -> ReplicaId {
        self.replica
    }

    pub const fn operation_count(&self) -> usize {
        self.len
    }

    pub const fn clock(&self) -> u64 {
        self.clock
    }

    /// Return the operation at storage index `index`.
    pub fn op_at(&self, index: usize) -> Option<TextOp> {
        if index >= self.len {
            return None;
        }
        self.ops[index]
    }

    /// Clone the operation set with a different local replica identifier.
    pub fn with_replica(&self, replica: ReplicaId) -> Self {
        let mut clone = self.clone();
        clone.replica = replica;
        clone
    }

    pub(crate) fn set_replica(&mut self, replica: ReplicaId) {
        self.replica = replica;
    }

    /// Number of visible characters (excluding tombstones and unresolved inserts).
    pub fn visible_len(&self) -> usize {
        let mut count = 0usize;
        self.traverse_visible(|_, _| count += 1);
        count
    }

    /// Render visible text into `out`, returning the UTF-8 byte length.
    ///
    /// Returns `BufferTooSmall` without modifying `out` if it cannot hold the full text.
    pub fn render(&self, out: &mut [u8]) -> Result<usize, CollabError> {
        let mut needed = 0usize;
        self.traverse_visible(|_, ch| needed += ch.len_utf8());
        if needed > out.len() {
            return Err(CollabError::BufferTooSmall);
        }
        let mut position = 0usize;
        self.traverse_visible(|_, ch| {
            let mut encoded = [0u8; 4];
            let bytes = ch.encode_utf8(&mut encoded).as_bytes();
            out[position..position + bytes.len()].copy_from_slice(bytes);
            position += bytes.len();
        });
        Ok(position)
    }

    /// Create and apply a local insert before visible character `index`.
    pub fn local_insert(&mut self, index: usize, ch: char) -> Result<TextOp, CollabError> {
        if self.replica == 0 {
            return Err(CollabError::InvalidOperation);
        }
        if index > self.visible_len() {
            return Err(CollabError::InvalidIndex);
        }
        if self.len >= MAX_DOC_OPS {
            return Err(CollabError::DocumentFull);
        }
        let counter = self
            .clock
            .checked_add(1)
            .ok_or(CollabError::CounterExhausted)?;
        let id = OpId::new(counter, self.replica);
        let origin = if index == 0 {
            None
        } else {
            Some(
                self.nth_visible_id(index - 1)
                    .ok_or(CollabError::InvalidIndex)?,
            )
        };
        let op = TextOp {
            id,
            kind: TextOpKind::Insert { origin, ch },
        };
        self.push_op(op);
        Ok(op)
    }

    /// Create and apply a local delete of visible character `index`.
    pub fn local_delete(&mut self, index: usize) -> Result<TextOp, CollabError> {
        if self.replica == 0 {
            return Err(CollabError::InvalidOperation);
        }
        if index >= self.visible_len() {
            return Err(CollabError::InvalidIndex);
        }
        if self.len >= MAX_DOC_OPS {
            return Err(CollabError::DocumentFull);
        }
        let counter = self
            .clock
            .checked_add(1)
            .ok_or(CollabError::CounterExhausted)?;
        let id = OpId::new(counter, self.replica);
        let target = self
            .nth_visible_id(index)
            .ok_or(CollabError::InvalidIndex)?;
        let op = TextOp {
            id,
            kind: TextOpKind::Delete { target },
        };
        self.push_op(op);
        Ok(op)
    }

    /// Apply an operation arriving from another replica. Duplicate identical operations are
    /// idempotent; reusing an ID with a different payload returns `IdCollision`.
    pub fn apply_op(&mut self, op: &TextOp) -> Result<ApplyOutcome, CollabError> {
        Self::validate_op(op)?;
        if let Some(existing) = self.find_op(op.id) {
            if existing == *op {
                return Ok(ApplyOutcome::Duplicate);
            }
            return Err(CollabError::IdCollision);
        }
        if self.len >= MAX_DOC_OPS {
            return Err(CollabError::DocumentFull);
        }
        self.push_op(*op);
        Ok(ApplyOutcome::Applied)
    }

    /// Atomically union all operations from `other` into this replica.
    pub fn merge(&mut self, other: &CrdtText) -> Result<MergeStats, CollabError> {
        let mut to_add = 0usize;
        for index in 0..other.len {
            let Some(op) = other.ops[index] else {
                continue;
            };
            Self::validate_op(&op)?;
            if let Some(existing) = self.find_op(op.id) {
                if existing != op {
                    return Err(CollabError::IdCollision);
                }
            } else {
                to_add += 1;
            }
        }
        if self.len + to_add > MAX_DOC_OPS {
            return Err(CollabError::DocumentFull);
        }

        let mut applied = 0usize;
        let mut duplicates = 0usize;
        for index in 0..other.len {
            let Some(op) = other.ops[index] else {
                continue;
            };
            if let Some(existing) = self.find_op(op.id) {
                if existing != op {
                    return Err(CollabError::IdCollision);
                }
                duplicates += 1;
            } else {
                self.push_op(op);
                applied += 1;
            }
        }
        Ok(MergeStats {
            applied,
            duplicates,
        })
    }

    fn push_op(&mut self, op: TextOp) {
        self.ops[self.len] = Some(op);
        self.len += 1;
        if op.id.counter > self.clock {
            self.clock = op.id.counter;
        }
    }

    fn find_op(&self, id: OpId) -> Option<TextOp> {
        for index in 0..self.len {
            if let Some(op) = self.ops[index]
                && op.id == id
            {
                return Some(op);
            }
        }
        None
    }

    fn validate_op(op: &TextOp) -> Result<(), CollabError> {
        if !Self::valid_id(op.id) {
            return Err(CollabError::InvalidOperation);
        }
        match op.kind {
            TextOpKind::Insert { origin, .. } => {
                if let Some(origin_id) = origin
                    && (!Self::valid_id(origin_id) || origin_id == op.id)
                {
                    return Err(CollabError::InvalidOperation);
                }
                Ok(())
            }
            TextOpKind::Delete { target } => {
                if !Self::valid_id(target) || target == op.id {
                    return Err(CollabError::InvalidOperation);
                }
                Ok(())
            }
        }
    }

    const fn valid_id(id: OpId) -> bool {
        id.counter != 0 && id.replica != 0
    }

    fn is_deleted(&self, target: OpId) -> bool {
        for index in 0..self.len {
            if let Some(op) = self.ops[index]
                && let TextOpKind::Delete { target: deleted } = op.kind
                && deleted == target
            {
                return true;
            }
        }
        false
    }

    fn nth_visible_id(&self, index: usize) -> Option<OpId> {
        let mut remaining = index;
        let mut found = None;
        self.traverse_visible(|id, _| {
            if found.is_some() {
                return;
            }
            if remaining == 0 {
                found = Some(id);
            } else {
                remaining -= 1;
            }
        });
        found
    }

    fn traverse_visible<F: FnMut(OpId, char)>(&self, mut visit: F) {
        let mut visited = [false; MAX_DOC_OPS];
        self.visit_children(None, &mut visited, &mut visit);
    }

    fn visit_children<F: FnMut(OpId, char)>(
        &self,
        parent: Option<OpId>,
        visited: &mut [bool; MAX_DOC_OPS],
        visit: &mut F,
    ) {
        loop {
            let mut best: Option<(OpId, usize, char)> = None;
            let mut index = 0usize;
            while index < self.len {
                if !visited[index]
                    && let Some(op) = self.ops[index]
                    && let TextOpKind::Insert { origin, ch } = op.kind
                    && origin == parent
                {
                    let replace = match best {
                        None => true,
                        Some((best_id, _, _)) => op.id > best_id,
                    };
                    if replace {
                        best = Some((op.id, index, ch));
                    }
                }
                index += 1;
            }
            let Some((id, index, ch)) = best else {
                return;
            };
            visited[index] = true;
            if !self.is_deleted(id) {
                visit(id, ch);
            }
            self.visit_children(Some(id), visited, visit);
        }
    }
}
