//! Deterministic three-way reconciliation of typed workspaces.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::effects::{EffectState, ExternalEffect};
use crate::error::ContinuityError;
use crate::types::{EffectId, TypedField, TypedValue};
use crate::workspace::{EditOpId, EditRecord, Workspace, validate_edit_record};
use crate::{MAX_EDIT_LOG, MAX_EFFECTS, MAX_WORKSPACE_FIELDS};

/// One contested typed field found by a three-way reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldConflict {
    pub key: String,
    pub base: Option<TypedValue>,
    pub origin: Option<TypedValue>,
    pub destination: Option<TypedValue>,
}

/// Explicit deterministic side choice for one conflicting field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictChoiceSide {
    KeepOrigin,
    KeepDestination,
}

/// Caller-selected resolution for one conflicting field key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictChoice {
    pub key: String,
    pub side: ConflictChoiceSide,
}

impl ConflictChoice {
    /// Creates a resolution choice for `key`.
    pub fn new(key: &str, side: ConflictChoiceSide) -> Self {
        Self {
            key: String::from(key),
            side,
        }
    }
}

/// Explicit conflict report returned instead of silently overwriting contested fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictReport {
    conflicts: Vec<FieldConflict>,
    base_digest: [u8; 32],
    origin_digest: [u8; 32],
    destination_digest: [u8; 32],
}

impl ConflictReport {
    /// Conflicting fields sorted by key.
    pub fn conflicts(&self) -> &[FieldConflict] {
        &self.conflicts
    }

    /// Number of conflicting fields.
    pub fn conflict_count(&self) -> usize {
        self.conflicts.len()
    }

    /// Digest of the base workspace used for this report.
    pub const fn base_digest(&self) -> [u8; 32] {
        self.base_digest
    }

    /// Digest of the origin workspace used for this report.
    pub const fn origin_digest(&self) -> [u8; 32] {
        self.origin_digest
    }

    /// Digest of the destination workspace used for this report.
    pub const fn destination_digest(&self) -> [u8; 32] {
        self.destination_digest
    }

    /// Resolves every contested field with an explicit deterministic choice.
    ///
    /// Every conflict must have exactly one choice and no non-conflicting key may be chosen.
    /// The edit logs and effects are always unioned, so no accepted edit or effect declaration
    /// is dropped even when values conflict.
    pub fn resolve(
        &self,
        base: &Workspace,
        origin: &Workspace,
        destination: &Workspace,
        choices: &[ConflictChoice],
    ) -> Result<Workspace, ContinuityError> {
        ensure_same_workspace(base, origin, destination)?;
        if base.digest() != self.base_digest
            || origin.digest() != self.origin_digest
            || destination.digest() != self.destination_digest
        {
            return Err(ContinuityError::ConflictResolutionMismatch);
        }
        let conflict_keys: BTreeSet<String> = self
            .conflicts
            .iter()
            .map(|conflict| conflict.key.clone())
            .collect();
        let mut choice_map: BTreeMap<String, ConflictChoiceSide> = BTreeMap::new();
        for choice in choices {
            if !conflict_keys.contains(&choice.key) {
                return Err(ContinuityError::InvalidConflictChoice);
            }
            if choice_map.insert(choice.key.clone(), choice.side).is_some() {
                return Err(ContinuityError::InvalidConflictChoice);
            }
        }
        if choice_map.len() != conflict_keys.len() {
            return Err(ContinuityError::UnresolvedConflict);
        }

        let merged_log = merge_logs(base, origin, destination)?;
        let merged_effects = merge_effects(base, origin, destination)?;
        let keys = collect_keys(base, origin, destination);
        let mut fields = Vec::new();
        for key in keys {
            let base_value = base.field(&key).cloned();
            let origin_value = origin.field(&key).cloned();
            let destination_value = destination.field(&key).cloned();
            if let Some(side) = choice_map.get(&key) {
                let selected = match side {
                    ConflictChoiceSide::KeepOrigin => origin_value,
                    ConflictChoiceSide::KeepDestination => destination_value,
                };
                if let Some(value) = selected {
                    fields.push(TypedField { key, value });
                }
            } else {
                match reconcile_field(&base_value, &origin_value, &destination_value) {
                    MergedField::Clean(value) => {
                        if conflict_keys.contains(&key) {
                            return Err(ContinuityError::ConflictResolutionMismatch);
                        }
                        if let Some(value) = value {
                            fields.push(TypedField { key, value });
                        }
                    }
                    MergedField::Conflict => {
                        if !conflict_keys.contains(&key) {
                            return Err(ContinuityError::ConflictResolutionMismatch);
                        }
                        return Err(ContinuityError::UnresolvedConflict);
                    }
                }
            }
        }
        if fields.len() > MAX_WORKSPACE_FIELDS {
            return Err(ContinuityError::FieldLimitReached);
        }
        Workspace::from_parts(base, fields, merged_log, merged_effects)
    }
}

/// Outcome of deterministic three-way reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reconciliation {
    Clean(Workspace),
    Conflict(ConflictReport),
}

impl Reconciliation {
    /// Whether reconciliation merged without conflicts.
    pub const fn is_clean(&self) -> bool {
        matches!(self, Self::Clean(_))
    }

    /// Clean merged workspace, if any.
    pub const fn merged(&self) -> Option<&Workspace> {
        match self {
            Self::Clean(workspace) => Some(workspace),
            Self::Conflict(_) => None,
        }
    }

    /// Consumes the outcome and returns the clean merged workspace, if any.
    pub fn into_merged(self) -> Option<Workspace> {
        match self {
            Self::Clean(workspace) => Some(workspace),
            Self::Conflict(_) => None,
        }
    }

    /// Explicit conflict report, if any.
    pub const fn conflict_report(&self) -> Option<&ConflictReport> {
        match self {
            Self::Clean(_) => None,
            Self::Conflict(report) => Some(report),
        }
    }

    /// Number of contested fields (zero when clean).
    pub fn conflict_count(&self) -> usize {
        match self {
            Self::Clean(_) => 0,
            Self::Conflict(report) => report.conflict_count(),
        }
    }
}

/// Deterministically reconciles `base`, `origin` (offline/in-flight edits), and `destination`.
///
/// Typed fields use an explicit three-way rule: identical changes converge; one-sided changes
/// apply cleanly; divergent changes or delete/modify disagreements produce a [`ConflictReport`]
/// with no merged workspace. Edit logs and effect declarations are always unioned; duplicate
/// identical edit ids are idempotent and mismatched duplicate ids fail with `EditIdCollision`.
pub fn three_way_reconcile(
    base: &Workspace,
    origin: &Workspace,
    destination: &Workspace,
) -> Result<Reconciliation, ContinuityError> {
    ensure_same_workspace(base, origin, destination)?;
    let merged_log = merge_logs(base, origin, destination)?;
    let merged_effects = merge_effects(base, origin, destination)?;
    let keys = collect_keys(base, origin, destination);
    let mut fields = Vec::new();
    let mut conflicts = Vec::new();
    for key in keys {
        let base_value = base.field(&key).cloned();
        let origin_value = origin.field(&key).cloned();
        let destination_value = destination.field(&key).cloned();
        match reconcile_field(&base_value, &origin_value, &destination_value) {
            MergedField::Clean(value) => {
                if let Some(value) = value {
                    fields.push(TypedField { key, value });
                }
            }
            MergedField::Conflict => conflicts.push(FieldConflict {
                key,
                base: base_value,
                origin: origin_value,
                destination: destination_value,
            }),
        }
    }
    if !conflicts.is_empty() {
        return Ok(Reconciliation::Conflict(ConflictReport {
            conflicts,
            base_digest: base.digest(),
            origin_digest: origin.digest(),
            destination_digest: destination.digest(),
        }));
    }
    if fields.len() > MAX_WORKSPACE_FIELDS {
        return Err(ContinuityError::FieldLimitReached);
    }
    let merged = Workspace::from_parts(base, fields, merged_log, merged_effects)?;
    Ok(Reconciliation::Clean(merged))
}

enum MergedField {
    Clean(Option<TypedValue>),
    Conflict,
}

fn reconcile_field(
    base: &Option<TypedValue>,
    origin: &Option<TypedValue>,
    destination: &Option<TypedValue>,
) -> MergedField {
    if origin == destination {
        MergedField::Clean(origin.clone())
    } else if origin == base {
        MergedField::Clean(destination.clone())
    } else if destination == base {
        MergedField::Clean(origin.clone())
    } else {
        MergedField::Conflict
    }
}

fn ensure_same_workspace(
    base: &Workspace,
    origin: &Workspace,
    destination: &Workspace,
) -> Result<(), ContinuityError> {
    if base.id() != origin.id()
        || base.id() != destination.id()
        || base.kind() != origin.kind()
        || base.kind() != destination.kind()
        || base.schema_version() != origin.schema_version()
        || base.schema_version() != destination.schema_version()
        || base.required_components() != origin.required_components()
        || base.required_components() != destination.required_components()
    {
        return Err(ContinuityError::WorkspaceMismatch);
    }
    Ok(())
}

fn collect_keys(base: &Workspace, origin: &Workspace, destination: &Workspace) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for workspace in [base, origin, destination] {
        for field in workspace.fields() {
            let _ = keys.insert(field.key.clone());
        }
    }
    keys
}

fn merge_logs(
    base: &Workspace,
    origin: &Workspace,
    destination: &Workspace,
) -> Result<Vec<EditRecord>, ContinuityError> {
    let mut merged: BTreeMap<EditOpId, EditRecord> = BTreeMap::new();
    for workspace in [base, origin, destination] {
        for record in workspace.edit_log() {
            validate_edit_record(record)?;
            if let Some(existing) = merged.get(&record.id) {
                if existing != record {
                    return Err(ContinuityError::EditIdCollision);
                }
            } else {
                let _ = merged.insert(record.id, record.clone());
            }
        }
    }
    if merged.len() > MAX_EDIT_LOG {
        return Err(ContinuityError::EditLogFull);
    }
    Ok(merged.into_values().collect())
}

fn merge_effects(
    base: &Workspace,
    origin: &Workspace,
    destination: &Workspace,
) -> Result<Vec<ExternalEffect>, ContinuityError> {
    let mut merged: BTreeMap<EffectId, ExternalEffect> = BTreeMap::new();
    for workspace in [base, origin, destination] {
        for effect in workspace.effects() {
            effect.validate()?;
            if let Some(existing) = merged.get(&effect.effect_id()) {
                if !existing.same_request(effect) {
                    return Err(ContinuityError::EffectIdCollision);
                }
                let state = join_effect_state(existing.state(), effect.state())?;
                let _ = merged.insert(effect.effect_id(), existing.with_state(state));
            } else {
                let _ = merged.insert(effect.effect_id(), effect.clone());
            }
        }
    }
    if merged.len() > MAX_EFFECTS {
        return Err(ContinuityError::EffectLimitReached);
    }
    let effects: Vec<ExternalEffect> = merged.into_values().collect();
    for (index, effect) in effects.iter().enumerate() {
        for other in effects.iter().skip(index + 1) {
            if effect.idempotency_key() == other.idempotency_key() {
                return Err(ContinuityError::IdempotencyConflict);
            }
        }
    }
    Ok(effects)
}

fn join_effect_state(
    left: EffectState,
    right: EffectState,
) -> Result<EffectState, ContinuityError> {
    match (left, right) {
        (EffectState::Committed { receipt_id: a }, EffectState::Committed { receipt_id: b }) => {
            if a == b {
                Ok(left)
            } else {
                Err(ContinuityError::EffectReceiptMismatch)
            }
        }
        (EffectState::Committed { .. }, _) => Ok(left),
        (_, EffectState::Committed { .. }) => Ok(right),
        (EffectState::Dispatched, _) | (_, EffectState::Dispatched) => Ok(EffectState::Dispatched),
        (EffectState::Pending, EffectState::Pending) => Ok(EffectState::Pending),
    }
}
