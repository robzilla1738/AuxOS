//! Typed workspace state, bounded edit log, and canonical digest encoding.

use alloc::string::String;
use alloc::vec::Vec;

use crate::effects::{EffectState, ExternalEffect};
use crate::error::ContinuityError;
use crate::sha256::Sha256;
use crate::types::{
    ComponentRequirement, EffectId, ReplicaId, TypedField, TypedValue, Version, WorkspaceId,
    WorkspaceKind, validate_field_key,
};
use crate::{MAX_COMPONENTS, MAX_EDIT_LOG, MAX_EFFECTS, MAX_WORKSPACE_FIELDS};

/// Globally ordered edit identifier: `(replica, seq)` with `seq >= 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EditOpId {
    pub replica: ReplicaId,
    pub seq: u64,
}

/// One recorded edit operation in a workspace edit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditRecord {
    pub id: EditOpId,
    pub key: String,
    pub value: Option<TypedValue>,
}

pub(crate) fn validate_edit_record(record: &EditRecord) -> Result<(), ContinuityError> {
    if record.id.replica == 0 || record.id.seq == 0 {
        return Err(ContinuityError::InvalidArgument);
    }
    validate_field_key(&record.key)?;
    if let Some(value) = &record.value {
        value.validate()?;
    }
    Ok(())
}

/// Bounded typed workspace: identified schema/profile, typed fields, edit history, and effects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    id: WorkspaceId,
    kind: WorkspaceKind,
    schema_version: u32,
    required_components: Vec<ComponentRequirement>,
    fields: Vec<TypedField>,
    edit_log: Vec<EditRecord>,
    effects: Vec<ExternalEffect>,
}

impl Workspace {
    /// Creates an empty validated workspace with sorted component requirements.
    pub fn new(
        id: WorkspaceId,
        kind: WorkspaceKind,
        schema_version: u32,
        mut required_components: Vec<ComponentRequirement>,
    ) -> Result<Self, ContinuityError> {
        if id == 0 || schema_version == 0 {
            return Err(ContinuityError::InvalidArgument);
        }
        if required_components.len() > MAX_COMPONENTS {
            return Err(ContinuityError::ComponentLimitReached);
        }
        for requirement in required_components.iter() {
            requirement.validate()?;
        }
        required_components.sort_by(|left, right| left.name.cmp(&right.name));
        for pair in required_components.windows(2) {
            if pair[0].name == pair[1].name {
                return Err(ContinuityError::DuplicateComponent);
            }
        }
        Ok(Self {
            id,
            kind,
            schema_version,
            required_components,
            fields: Vec::new(),
            edit_log: Vec::new(),
            effects: Vec::new(),
        })
    }

    /// Workspace identifier.
    pub const fn id(&self) -> WorkspaceId {
        self.id
    }

    /// Typed workspace kind.
    pub const fn kind(&self) -> WorkspaceKind {
        self.kind
    }

    /// Schema version required to interpret the workspace.
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Component version requirements sorted by component name.
    pub fn required_components(&self) -> &[ComponentRequirement] {
        &self.required_components
    }

    /// Typed fields sorted by key.
    pub fn fields(&self) -> &[TypedField] {
        &self.fields
    }

    /// Looks up one typed field by key.
    pub fn field(&self, key: &str) -> Option<&TypedValue> {
        self.fields
            .iter()
            .find(|field| field.key == key)
            .map(|field| &field.value)
    }

    /// Full audit edit log sorted by [`EditOpId`].
    pub fn edit_log(&self) -> &[EditRecord] {
        &self.edit_log
    }

    /// Declared external effects sorted by effect id.
    pub fn effects(&self) -> &[ExternalEffect] {
        &self.effects
    }

    /// Looks up one external effect by id.
    pub fn effect(&self, effect_id: EffectId) -> Option<&ExternalEffect> {
        self.effects
            .iter()
            .find(|effect| effect.effect_id() == effect_id)
    }

    /// Applies a local edit atomically.
    ///
    /// Duplicate identical edit ids are idempotent and return `Ok(false)`. Reusing an edit id
    /// with a different payload returns [`ContinuityError::EditIdCollision`] without mutation.
    pub fn apply_edit(&mut self, record: EditRecord) -> Result<bool, ContinuityError> {
        validate_edit_record(&record)?;
        if let Some(existing) = self.edit_log.iter().find(|entry| entry.id == record.id) {
            if *existing == record {
                return Ok(false);
            }
            return Err(ContinuityError::EditIdCollision);
        }
        if self.edit_log.len() >= MAX_EDIT_LOG {
            return Err(ContinuityError::EditLogFull);
        }
        let field_index = self.fields.iter().position(|field| field.key == record.key);
        match &record.value {
            None => {
                if field_index.is_none() {
                    return Err(ContinuityError::FieldNotFound);
                }
            }
            Some(value) => {
                value.validate()?;
                if field_index.is_none() && self.fields.len() >= MAX_WORKSPACE_FIELDS {
                    return Err(ContinuityError::FieldLimitReached);
                }
            }
        }

        match record.value.clone() {
            Some(value) => {
                if let Some(index) = field_index {
                    self.fields[index].value = value;
                } else {
                    let insert_at = self
                        .fields
                        .partition_point(|field| field.key.as_str() < record.key.as_str());
                    self.fields.insert(
                        insert_at,
                        TypedField {
                            key: record.key.clone(),
                            value,
                        },
                    );
                }
            }
            None => {
                if let Some(index) = field_index {
                    let _ = self.fields.remove(index);
                }
            }
        }
        let log_at = self.edit_log.partition_point(|entry| entry.id < record.id);
        self.edit_log.insert(log_at, record);
        Ok(true)
    }

    pub(crate) fn insert_effect(&mut self, effect: ExternalEffect) -> Result<(), ContinuityError> {
        effect.validate()?;
        if self
            .effects
            .iter()
            .any(|existing| existing.effect_id() == effect.effect_id())
        {
            return Err(ContinuityError::EffectIdCollision);
        }
        if self
            .effects
            .iter()
            .any(|existing| existing.idempotency_key() == effect.idempotency_key())
        {
            return Err(ContinuityError::IdempotencyConflict);
        }
        if self.effects.len() >= MAX_EFFECTS {
            return Err(ContinuityError::EffectLimitReached);
        }
        let insert_at = self
            .effects
            .partition_point(|existing| existing.effect_id() < effect.effect_id());
        self.effects.insert(insert_at, effect);
        Ok(())
    }

    pub(crate) fn set_effect_state(
        &mut self,
        effect_id: EffectId,
        state: EffectState,
    ) -> Result<(), ContinuityError> {
        let index = self
            .effects
            .iter()
            .position(|effect| effect.effect_id() == effect_id)
            .ok_or(ContinuityError::EffectNotFound)?;
        let existing_state = self.effects[index].state();
        if existing_state.is_committed() && existing_state != state {
            return Err(ContinuityError::InvalidEffectState);
        }
        let updated = self.effects[index].with_state(state);
        updated.validate()?;
        self.effects[index] = updated;
        Ok(())
    }

    pub(crate) fn from_parts(
        template: &Self,
        fields: Vec<TypedField>,
        edit_log: Vec<EditRecord>,
        effects: Vec<ExternalEffect>,
    ) -> Result<Self, ContinuityError> {
        if fields.len() > MAX_WORKSPACE_FIELDS {
            return Err(ContinuityError::FieldLimitReached);
        }
        for (index, field) in fields.iter().enumerate() {
            validate_field_key(&field.key)?;
            field.value.validate()?;
            if index > 0 && fields[index - 1].key >= field.key {
                return Err(ContinuityError::InvalidArgument);
            }
        }
        if edit_log.len() > MAX_EDIT_LOG {
            return Err(ContinuityError::EditLogFull);
        }
        for (index, record) in edit_log.iter().enumerate() {
            validate_edit_record(record)?;
            if index > 0 && edit_log[index - 1].id >= record.id {
                return Err(ContinuityError::EditIdCollision);
            }
        }
        if effects.len() > MAX_EFFECTS {
            return Err(ContinuityError::EffectLimitReached);
        }
        for (index, effect) in effects.iter().enumerate() {
            effect.validate()?;
            if index > 0 && effects[index - 1].effect_id() >= effect.effect_id() {
                return Err(ContinuityError::EffectIdCollision);
            }
        }
        for (index, effect) in effects.iter().enumerate() {
            for other in effects.iter().skip(index + 1) {
                if effect.idempotency_key() == other.idempotency_key() {
                    return Err(ContinuityError::IdempotencyConflict);
                }
            }
        }
        Ok(Self {
            id: template.id,
            kind: template.kind,
            schema_version: template.schema_version,
            required_components: template.required_components.clone(),
            fields,
            edit_log,
            effects,
        })
    }

    /// Canonical SHA-256 over all workspace content.
    pub fn digest(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        self.encode_canonical(&mut bytes);
        Sha256::digest(&bytes)
    }

    fn encode_canonical(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"auxos.continuity.workspace.v1\0");
        push_u64(out, self.id);
        out.push(self.kind.tag());
        push_u32(out, self.schema_version);
        push_u32(out, self.required_components.len() as u32);
        for requirement in &self.required_components {
            push_str(out, &requirement.name);
            push_version(out, requirement.min);
            push_version(out, requirement.max);
        }
        push_u32(out, self.fields.len() as u32);
        for field in &self.fields {
            push_str(out, &field.key);
            push_value(out, &field.value);
        }
        push_u32(out, self.edit_log.len() as u32);
        for record in &self.edit_log {
            push_u64(out, record.id.replica);
            push_u64(out, record.id.seq);
            push_str(out, &record.key);
            match &record.value {
                None => out.push(0),
                Some(value) => {
                    out.push(1);
                    push_value(out, value);
                }
            }
        }
        push_u32(out, self.effects.len() as u32);
        for effect in &self.effects {
            push_u64(out, effect.effect_id());
            push_u64(out, effect.idempotency_key());
            push_str(out, effect.service());
            push_bytes(out, effect.payload());
            match effect.state() {
                EffectState::Pending => out.push(1),
                EffectState::Dispatched => out.push(2),
                EffectState::Committed { receipt_id } => {
                    out.push(3);
                    push_u64(out, receipt_id);
                }
            }
        }
    }

    /// Verifies sorted ordering, uniqueness, bounds, and valid values of every stored item.
    pub fn check_invariants(&self) -> bool {
        if self.id == 0
            || self.schema_version == 0
            || self.required_components.len() > MAX_COMPONENTS
            || self.fields.len() > MAX_WORKSPACE_FIELDS
            || self.edit_log.len() > MAX_EDIT_LOG
            || self.effects.len() > MAX_EFFECTS
        {
            return false;
        }
        for (index, requirement) in self.required_components.iter().enumerate() {
            if requirement.validate().is_err()
                || (index > 0 && self.required_components[index - 1].name >= requirement.name)
            {
                return false;
            }
        }
        for (index, field) in self.fields.iter().enumerate() {
            if validate_field_key(&field.key).is_err()
                || field.value.validate().is_err()
                || (index > 0 && self.fields[index - 1].key >= field.key)
            {
                return false;
            }
        }
        for (index, record) in self.edit_log.iter().enumerate() {
            if validate_edit_record(record).is_err()
                || (index > 0 && self.edit_log[index - 1].id >= record.id)
            {
                return false;
            }
        }
        for (index, effect) in self.effects.iter().enumerate() {
            if effect.validate().is_err()
                || (index > 0 && self.effects[index - 1].effect_id() >= effect.effect_id())
            {
                return false;
            }
            for other in self.effects.iter().skip(index + 1) {
                if effect.idempotency_key() == other.idempotency_key() {
                    return false;
                }
            }
        }
        true
    }
}

fn push_version(out: &mut Vec<u8>, version: Version) {
    out.extend_from_slice(&version.major.to_be_bytes());
    out.extend_from_slice(&version.minor.to_be_bytes());
    out.extend_from_slice(&version.patch.to_be_bytes());
}

fn push_value(out: &mut Vec<u8>, value: &TypedValue) {
    match value {
        TypedValue::Text(text) => {
            out.push(1);
            push_str(out, text);
        }
        TypedValue::Integer(integer) => {
            out.push(2);
            out.extend_from_slice(&integer.to_be_bytes());
        }
        TypedValue::Boolean(boolean) => {
            out.push(3);
            out.push(u8::from(*boolean));
        }
        TypedValue::Bytes(bytes) => {
            out.push(4);
            push_bytes(out, bytes);
        }
    }
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_str(out: &mut Vec<u8>, value: &str) {
    push_bytes(out, value.as_bytes());
}

fn push_bytes(out: &mut Vec<u8>, value: &[u8]) {
    push_u32(out, value.len() as u32);
    out.extend_from_slice(value);
}
