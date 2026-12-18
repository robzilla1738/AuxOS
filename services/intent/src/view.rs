//! Versioned reusable views with separately stored manual edits.
//!
//! A view version stores layout fields and action references only; no grants or rights.
//! User edits live in a separate `EditStore` keyed by `(user, view_id)` and are applied on
//! top of any resolved version, so model refreshes preserve manual changes.

use crate::types::{IntentError, Name, PrincipalId, Text};

/// Maximum pinned view tools.
pub const MAX_VIEWS: usize = 4;
/// Maximum retained versions per view.
pub const MAX_VIEW_VERSIONS: usize = 4;
/// Maximum layout fields per view.
pub const MAX_VIEW_FIELDS: usize = 4;
/// Maximum action references per view.
pub const MAX_VIEW_ACTIONS: usize = 3;
/// Maximum `(user, view)` manual-edit records.
pub const MAX_EDIT_ENTRIES: usize = 8;

/// View tool slot identifier (`1..=MAX_VIEWS`).
pub type ViewId = u16;

/// One bounded display field in a view layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewField {
    /// Field key used to match manual overrides across versions.
    pub key: Name,
    /// Field display value.
    pub value: Text,
}

/// Reference from a view slot to an action already declared by the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionRef {
    /// Stable view slot name.
    pub slot: Name,
    /// Declared action identity; carries no authority by itself.
    pub action: Name,
}

/// One immutable published version of a reusable view tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewVersion {
    /// Monotonic version number starting at `1`.
    pub version: u32,
    /// Layout fields in display order.
    pub layout: [Option<ViewField>; MAX_VIEW_FIELDS],
    /// Action references in slot order.
    pub actions: [Option<ActionRef>; MAX_VIEW_ACTIONS],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ViewTool {
    latest_version: u32,
    versions: [Option<ViewVersion>; MAX_VIEW_VERSIONS],
}

fn view_index(view_id: ViewId) -> Result<usize, IntentError> {
    if view_id == 0 || view_id as usize > MAX_VIEWS {
        return Err(IntentError::InvalidView);
    }
    Ok((view_id - 1) as usize)
}

fn build_layout(layout: &[ViewField]) -> Result<[Option<ViewField>; MAX_VIEW_FIELDS], IntentError> {
    if layout.len() > MAX_VIEW_FIELDS {
        return Err(IntentError::ViewCapacityLimit);
    }
    let mut slots = [None; MAX_VIEW_FIELDS];
    let mut index = 0usize;
    while index < layout.len() {
        let mut previous = 0usize;
        while previous < index {
            if layout[previous].key == layout[index].key {
                return Err(IntentError::DuplicateViewField);
            }
            previous += 1;
        }
        slots[index] = Some(layout[index]);
        index += 1;
    }
    Ok(slots)
}

fn build_actions(
    actions: &[ActionRef],
) -> Result<[Option<ActionRef>; MAX_VIEW_ACTIONS], IntentError> {
    if actions.len() > MAX_VIEW_ACTIONS {
        return Err(IntentError::ViewCapacityLimit);
    }
    let mut slots = [None; MAX_VIEW_ACTIONS];
    let mut index = 0usize;
    while index < actions.len() {
        let mut previous = 0usize;
        while previous < index {
            if actions[previous].slot == actions[index].slot {
                return Err(IntentError::DuplicateActionSlot);
            }
            previous += 1;
        }
        slots[index] = Some(actions[index]);
        index += 1;
    }
    Ok(slots)
}

/// Fixed-capacity library of pinned, versioned reusable views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolLibrary {
    views: [Option<ViewTool>; MAX_VIEWS],
}

impl Default for ToolLibrary {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolLibrary {
    /// Empty tool library.
    pub const fn new() -> Self {
        Self {
            views: [None; MAX_VIEWS],
        }
    }

    /// Pin a generated view as a reusable tool, creating version `1`.
    pub fn pin(
        &mut self,
        view_id: ViewId,
        layout: &[ViewField],
        actions: &[ActionRef],
    ) -> Result<u32, IntentError> {
        let index = view_index(view_id)?;
        if self.views[index].is_some() {
            return Err(IntentError::ViewExists);
        }
        let layout_slots = build_layout(layout)?;
        let action_slots = build_actions(actions)?;
        let mut versions = [None; MAX_VIEW_VERSIONS];
        versions[0] = Some(ViewVersion {
            version: 1,
            layout: layout_slots,
            actions: action_slots,
        });
        self.views[index] = Some(ViewTool {
            latest_version: 1,
            versions,
        });
        Ok(1)
    }

    /// Publish a refreshed generated version while retaining all earlier versions.
    pub fn publish_version(
        &mut self,
        view_id: ViewId,
        layout: &[ViewField],
        actions: &[ActionRef],
    ) -> Result<u32, IntentError> {
        let index = view_index(view_id)?;
        let Some(tool) = self.views[index].as_mut() else {
            return Err(IntentError::ViewNotFound);
        };
        let Some(next) = tool.latest_version.checked_add(1) else {
            return Err(IntentError::ViewVersionLimit);
        };
        if next as usize > MAX_VIEW_VERSIONS {
            return Err(IntentError::ViewVersionLimit);
        }
        let layout_slots = build_layout(layout)?;
        let action_slots = build_actions(actions)?;
        tool.versions[(next - 1) as usize] = Some(ViewVersion {
            version: next,
            layout: layout_slots,
            actions: action_slots,
        });
        tool.latest_version = next;
        Ok(next)
    }

    /// Latest generated version for a pinned tool.
    pub fn latest_version(&self, view_id: ViewId) -> Result<u32, IntentError> {
        let index = view_index(view_id)?;
        let Some(tool) = self.views[index].as_ref() else {
            return Err(IntentError::ViewNotFound);
        };
        Ok(tool.latest_version)
    }

    /// Retrieve one retained generated version.
    pub fn version(&self, view_id: ViewId, version: u32) -> Result<&ViewVersion, IntentError> {
        let index = view_index(view_id)?;
        let Some(tool) = self.views[index].as_ref() else {
            return Err(IntentError::ViewNotFound);
        };
        if version == 0 || version > tool.latest_version || version as usize > MAX_VIEW_VERSIONS {
            return Err(IntentError::ViewVersionNotFound);
        }
        let Some(stored) = tool.versions[(version - 1) as usize].as_ref() else {
            return Err(IntentError::ViewVersionNotFound);
        };
        Ok(stored)
    }

    /// Resolve one version with the user's manual layout overrides applied on top.
    pub fn resolve(
        &self,
        view_id: ViewId,
        version: u32,
        edits: &EditStore,
        user: PrincipalId,
    ) -> Result<ResolvedView, IntentError> {
        if user == 0 {
            return Err(IntentError::InvalidEdit);
        }
        let base = self.version(view_id, version)?;
        let overrides = edits.edits_for(user, view_id);
        let mut layout = [None; MAX_VIEW_FIELDS];
        let mut index = 0usize;
        while index < MAX_VIEW_FIELDS {
            if let Some(field) = base.layout[index] {
                let mut resolved = field;
                if let Some(entry) = overrides {
                    let mut override_index = 0usize;
                    while override_index < MAX_VIEW_FIELDS {
                        if let Some(edit) = entry.overrides[override_index]
                            && edit.key == field.key
                        {
                            resolved.value = edit.value;
                            break;
                        }
                        override_index += 1;
                    }
                }
                layout[index] = Some(resolved);
            }
            index += 1;
        }
        Ok(ResolvedView {
            view_id,
            version: base.version,
            layout,
            actions: base.actions,
        })
    }
}

/// One manual override for a layout field key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FieldEdit {
    key: Name,
    value: Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UserViewEdits {
    user: PrincipalId,
    view_id: ViewId,
    overrides: [Option<FieldEdit>; MAX_VIEW_FIELDS],
}

/// Fixed-capacity manual edit store kept separate from generated view versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditStore {
    entries: [Option<UserViewEdits>; MAX_EDIT_ENTRIES],
}

impl Default for EditStore {
    fn default() -> Self {
        Self::new()
    }
}

impl EditStore {
    /// Empty edit store.
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_EDIT_ENTRIES],
        }
    }

    fn entry_index(&self, user: PrincipalId, view_id: ViewId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_EDIT_ENTRIES {
            if let Some(entry) = self.entries[index]
                && entry.user == user
                && entry.view_id == view_id
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn edits_for(&self, user: PrincipalId, view_id: ViewId) -> Option<&UserViewEdits> {
        let index = self.entry_index(user, view_id)?;
        self.entries[index].as_ref()
    }

    fn validate_edit_key(user: PrincipalId, view_id: ViewId) -> Result<(), IntentError> {
        if user == 0 {
            return Err(IntentError::InvalidEdit);
        }
        let _ = view_index(view_id)?;
        Ok(())
    }

    /// Record or replace one manual field override for a user and view.
    pub fn set_override(
        &mut self,
        user: PrincipalId,
        view_id: ViewId,
        key: Name,
        value: Text,
    ) -> Result<(), IntentError> {
        Self::validate_edit_key(user, view_id)?;
        if let Some(index) = self.entry_index(user, view_id) {
            let Some(entry) = self.entries[index].as_mut() else {
                return Err(IntentError::EditNotFound);
            };
            let mut free = None;
            let mut slot = 0usize;
            while slot < MAX_VIEW_FIELDS {
                match entry.overrides[slot] {
                    Some(existing) if existing.key == key => {
                        entry.overrides[slot] = Some(FieldEdit { key, value });
                        return Ok(());
                    }
                    None if free.is_none() => free = Some(slot),
                    _ => {}
                }
                slot += 1;
            }
            if let Some(free_slot) = free {
                entry.overrides[free_slot] = Some(FieldEdit { key, value });
                return Ok(());
            }
            return Err(IntentError::EditLimitReached);
        }
        let mut entry_slot = 0usize;
        while entry_slot < MAX_EDIT_ENTRIES {
            if self.entries[entry_slot].is_none() {
                let mut overrides = [None; MAX_VIEW_FIELDS];
                overrides[0] = Some(FieldEdit { key, value });
                self.entries[entry_slot] = Some(UserViewEdits {
                    user,
                    view_id,
                    overrides,
                });
                return Ok(());
            }
            entry_slot += 1;
        }
        Err(IntentError::EditLimitReached)
    }

    /// Remove one manual override, freeing its slot when the record becomes empty.
    pub fn clear_override(
        &mut self,
        user: PrincipalId,
        view_id: ViewId,
        key: Name,
    ) -> Result<(), IntentError> {
        Self::validate_edit_key(user, view_id)?;
        let Some(index) = self.entry_index(user, view_id) else {
            return Err(IntentError::EditNotFound);
        };
        let Some(entry) = self.entries[index].as_mut() else {
            return Err(IntentError::EditNotFound);
        };
        let mut found = false;
        let mut slot = 0usize;
        while slot < MAX_VIEW_FIELDS {
            if let Some(existing) = entry.overrides[slot]
                && existing.key == key
            {
                entry.overrides[slot] = None;
                found = true;
                break;
            }
            slot += 1;
        }
        if !found {
            return Err(IntentError::EditNotFound);
        }
        let empty = entry.overrides.iter().all(Option::is_none);
        if empty {
            self.entries[index] = None;
        }
        Ok(())
    }
}

/// A view version with the user's manual overrides applied; actions remain separate from grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedView {
    /// Pinned view id.
    pub view_id: ViewId,
    /// Resolved generated version.
    pub version: u32,
    /// Layout fields with manual overrides preserved.
    pub layout: [Option<ViewField>; MAX_VIEW_FIELDS],
    /// Action references (no rights or grants attached).
    pub actions: [Option<ActionRef>; MAX_VIEW_ACTIONS],
}

impl ResolvedView {
    /// Look up the resolved value for one layout field key.
    pub fn field_value(&self, key: Name) -> Option<Text> {
        for field in self.layout.iter().flatten() {
            if field.key == key {
                return Some(field.value);
            }
        }
        None
    }

    /// Look up the declared action identity for one action slot.
    pub fn action_for(&self, slot: Name) -> Option<Name> {
        for action in self.actions.iter().flatten() {
            if action.slot == slot {
                return Some(action.action);
            }
        }
        None
    }
}
