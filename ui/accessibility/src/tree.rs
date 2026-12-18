//! Bounded accessible tree, semantic roles, validation invariants and screen-reader projection.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::error::AccessError;
use crate::geometry::{LOGICAL_VIEWPORT_HEIGHT, LOGICAL_VIEWPORT_WIDTH, Rect};

pub type NodeId = usize;

pub const MAX_NODES: usize = 96;
pub const MAX_DEPTH: usize = 8;
pub const MAX_KEY_BYTES: usize = 64;
pub const MAX_NAME_BYTES: usize = 512;
pub const MAX_TEXT_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Application,
    Heading,
    Paragraph,
    Region,
    TextInput,
    Button,
    Toggle,
    Status,
    Dialog,
    ProtectedConfirmation,
}

impl Role {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Heading => "heading",
            Self::Paragraph => "paragraph",
            Self::Region => "region",
            Self::TextInput => "text-input",
            Self::Button => "button",
            Self::Toggle => "toggle",
            Self::Status => "status",
            Self::Dialog => "dialog",
            Self::ProtectedConfirmation => "protected-confirmation",
        }
    }

    pub const fn spoken(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Heading => "heading",
            Self::Paragraph => "text",
            Self::Region => "region",
            Self::TextInput => "text field",
            Self::Button => "button",
            Self::Toggle => "toggle button",
            Self::Status => "status",
            Self::Dialog => "dialog",
            Self::ProtectedConfirmation => "protected confirmation dialog",
        }
    }

    pub const fn is_modal_role(self) -> bool {
        matches!(self, Self::Dialog | Self::ProtectedConfirmation)
    }

    pub const fn is_interactive(self) -> bool {
        matches!(self, Self::Button | Self::Toggle | Self::TextInput)
    }

    pub const fn is_landmark(self) -> bool {
        matches!(
            self,
            Self::Region | Self::Dialog | Self::ProtectedConfirmation
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Inspect,
    Edit,
    Finish,
    Stop,
    Back,
    Confirm,
    Cancel,
    Toggle,
}

impl Action {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Edit => "edit",
            Self::Finish => "finish",
            Self::Stop => "stop",
            Self::Back => "back",
            Self::Confirm => "confirm",
            Self::Cancel => "cancel",
            Self::Toggle => "toggle",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveKind {
    Off,
    Polite,
    Assertive,
}

impl LiveKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Polite => "polite",
            Self::Assertive => "assertive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NodeStates {
    pub focusable: bool,
    pub disabled: bool,
    pub hidden: bool,
    pub required: bool,
    pub protected: bool,
    pub modal: bool,
    pub checked: Option<bool>,
    pub expanded: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessibleNode {
    pub key: String,
    pub role: Role,
    pub name: String,
    pub description: String,
    pub value: String,
    pub states: NodeStates,
    pub bounds: Rect,
    pub action: Option<Action>,
    pub live: LiveKind,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
}

impl AccessibleNode {
    pub fn new(key: &str, role: Role, name: &str, bounds: Rect) -> Self {
        Self {
            key: key.to_string(),
            role,
            name: name.to_string(),
            description: String::new(),
            value: String::new(),
            states: NodeStates::default(),
            bounds,
            action: None,
            live: LiveKind::Off,
            parent: None,
            children: Vec::new(),
        }
    }

    pub fn with_description(mut self, description: &str) -> Self {
        self.description = description.to_string();
        self
    }

    pub fn with_value(mut self, value: &str) -> Self {
        self.value = value.to_string();
        self
    }

    pub fn with_focusable(mut self) -> Self {
        self.states.focusable = true;
        self
    }

    pub fn with_disabled(mut self) -> Self {
        self.states.disabled = true;
        self
    }

    pub fn with_hidden(mut self) -> Self {
        self.states.hidden = true;
        self
    }

    pub fn with_required(mut self) -> Self {
        self.states.required = true;
        self
    }

    pub fn with_protected(mut self) -> Self {
        self.states.protected = true;
        self
    }

    pub fn with_modal(mut self) -> Self {
        self.states.modal = true;
        self
    }

    pub fn with_checked(mut self, checked: bool) -> Self {
        self.states.checked = Some(checked);
        self
    }

    pub fn with_expanded(mut self, expanded: bool) -> Self {
        self.states.expanded = Some(expanded);
        self
    }

    pub fn with_action(mut self, action: Action) -> Self {
        self.action = Some(action);
        self
    }

    pub fn with_live(mut self, live: LiveKind) -> Self {
        self.live = live;
        self
    }

    /// Text spoken when this live region changes: value if present, otherwise name.
    pub fn live_text(&self) -> &str {
        if self.value.is_empty() {
            &self.name
        } else {
            &self.value
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessibleTree {
    nodes: Vec<AccessibleNode>,
}

impl AccessibleTree {
    /// Creates a tree with a validated root application node covering the logical viewport.
    pub fn application(root_name: &str) -> Result<Self, AccessError> {
        validate_name(root_name)?;
        let root = AccessibleNode::new(
            "application",
            Role::Application,
            root_name,
            Rect::new(0, 0, LOGICAL_VIEWPORT_WIDTH, LOGICAL_VIEWPORT_HEIGHT),
        );
        Ok(Self { nodes: vec![root] })
    }

    pub const fn root_id(&self) -> NodeId {
        0
    }

    pub fn node(&self, id: NodeId) -> Option<&AccessibleNode> {
        self.nodes.get(id)
    }

    pub fn nodes(&self) -> &[AccessibleNode] {
        &self.nodes
    }

    pub fn add_child(
        &mut self,
        parent: NodeId,
        mut node: AccessibleNode,
    ) -> Result<NodeId, AccessError> {
        if self.nodes.len() >= MAX_NODES {
            return Err(AccessError::TooManyNodes);
        }
        if parent >= self.nodes.len() {
            return Err(AccessError::MissingParent);
        }
        if !is_valid_key(&node.key) {
            return Err(AccessError::InvalidName);
        }
        validate_name(&node.name)?;
        validate_optional_text(&node.description)?;
        validate_optional_text(&node.value)?;
        if !node.bounds.is_valid_logical() {
            return Err(AccessError::InvalidBounds);
        }
        if self.nodes.iter().any(|existing| existing.key == node.key) {
            return Err(AccessError::DuplicateKey);
        }
        node.parent = Some(parent);
        node.children.clear();
        let id = self.nodes.len();
        self.nodes.push(node);
        if let Some(parent_node) = self.nodes.get_mut(parent) {
            parent_node.children.push(id);
        }
        Ok(id)
    }

    pub fn by_key(&self, key: &str) -> Option<NodeId> {
        self.nodes.iter().position(|node| node.key == key)
    }

    pub fn preorder(&self) -> Vec<NodeId> {
        let mut order = Vec::with_capacity(self.nodes.len());
        let mut stack = vec![self.root_id()];
        while let Some(id) = stack.pop() {
            let Some(node) = self.nodes.get(id) else {
                continue;
            };
            order.push(id);
            for child in node.children.iter().rev() {
                stack.push(*child);
            }
        }
        order
    }

    /// Visible nodes in semantic reading order. A hidden node hides its entire subtree.
    pub fn visible_preorder(&self) -> Vec<NodeId> {
        let mut order = Vec::with_capacity(self.nodes.len());
        let mut stack = vec![self.root_id()];
        while let Some(id) = stack.pop() {
            let Some(node) = self.nodes.get(id) else {
                continue;
            };
            if node.states.hidden {
                continue;
            }
            order.push(id);
            for child in node.children.iter().rev() {
                stack.push(*child);
            }
        }
        order
    }

    pub fn depth(&self, id: NodeId) -> usize {
        let mut depth = 0;
        let mut current = self.nodes.get(id).and_then(|node| node.parent);
        while let Some(parent) = current {
            depth += 1;
            if depth > MAX_DEPTH {
                break;
            }
            current = self.nodes.get(parent).and_then(|node| node.parent);
        }
        depth
    }

    /// True when `node` is `ancestor` or one of its descendants.
    pub fn is_within(&self, node: NodeId, ancestor: NodeId) -> bool {
        if node == ancestor {
            return true;
        }
        let mut current = self.nodes.get(node).and_then(|item| item.parent);
        let mut steps = 0;
        while let Some(parent) = current {
            if parent == ancestor {
                return true;
            }
            if steps >= MAX_DEPTH {
                break;
            }
            steps += 1;
            current = self.nodes.get(parent).and_then(|item| item.parent);
        }
        false
    }

    /// The single visible modal scope, if any. Validation rejects multiple visible modals.
    pub fn active_modal(&self) -> Option<NodeId> {
        self.visible_preorder().into_iter().rev().find(|id| {
            self.nodes
                .get(*id)
                .is_some_and(|node| node.states.modal && node.role.is_modal_role())
        })
    }

    /// Focusable, visible, enabled nodes in semantic reading order, restricted to an active modal.
    pub fn focus_order(&self, modal: Option<NodeId>) -> Vec<NodeId> {
        self.visible_preorder()
            .into_iter()
            .filter(|id| {
                let Some(node) = self.nodes.get(*id) else {
                    return false;
                };
                if !node.states.focusable || node.states.disabled {
                    return false;
                }
                match modal {
                    Some(scope) => self.is_within(*id, scope),
                    None => true,
                }
            })
            .collect()
    }

    pub fn validate(&self) -> Result<(), AccessError> {
        let Some(root) = self.nodes.first() else {
            return Err(AccessError::InvalidRoot);
        };
        if self.nodes.len() > MAX_NODES {
            return Err(AccessError::TooManyNodes);
        }
        if root.role != Role::Application || root.parent.is_some() {
            return Err(AccessError::InvalidRoot);
        }
        if !root.bounds.is_valid_logical() {
            return Err(AccessError::InvalidBounds);
        }

        let mut visible_modals = 0usize;
        for (id, node) in self.nodes.iter().enumerate() {
            if !is_valid_key(&node.key) {
                return Err(AccessError::InvalidName);
            }
            validate_name(&node.name)?;
            validate_optional_text(&node.description)?;
            validate_optional_text(&node.value)?;
            if !node.bounds.is_valid_logical() {
                return Err(AccessError::InvalidBounds);
            }
            for earlier in self.nodes.iter().take(id) {
                if earlier.key == node.key {
                    return Err(AccessError::DuplicateKey);
                }
            }

            if id == self.root_id() {
                if node.parent.is_some() {
                    return Err(AccessError::InvalidRoot);
                }
            } else {
                match node.parent {
                    Some(parent) if parent < id && parent < self.nodes.len() => {
                        let Some(parent_node) = self.nodes.get(parent) else {
                            return Err(AccessError::MissingParent);
                        };
                        if !parent_node.children.contains(&id) {
                            return Err(AccessError::MissingParent);
                        }
                    }
                    _ => return Err(AccessError::MissingParent),
                }
            }

            let mut seen_children = Vec::with_capacity(node.children.len());
            for &child in &node.children {
                if child >= self.nodes.len() || child == id || seen_children.contains(&child) {
                    return Err(AccessError::MissingParent);
                }
                let Some(child_node) = self.nodes.get(child) else {
                    return Err(AccessError::MissingParent);
                };
                if child_node.parent != Some(id) {
                    return Err(AccessError::MissingParent);
                }
                seen_children.push(child);
            }

            if self.depth(id) > MAX_DEPTH {
                return Err(AccessError::TooDeep);
            }

            match node.role {
                Role::Button => {
                    if node.action.is_none() {
                        return Err(AccessError::InvalidActionBinding);
                    }
                }
                Role::Toggle => {
                    if node.action != Some(Action::Toggle) {
                        return Err(AccessError::InvalidActionBinding);
                    }
                }
                Role::TextInput => {
                    if !matches!(node.action, None | Some(Action::Edit)) {
                        return Err(AccessError::InvalidActionBinding);
                    }
                }
                _ => {
                    if node.action.is_some() {
                        return Err(AccessError::InvalidActionBinding);
                    }
                }
            }

            if node.role.is_interactive() && !node.states.focusable {
                return Err(AccessError::InvalidFocusable);
            }

            if node.action == Some(Action::Confirm) {
                if node.role != Role::Button || !node.states.protected {
                    return Err(AccessError::InvalidActionBinding);
                }
                if !self.has_protected_confirmation_ancestor(id) {
                    return Err(AccessError::InvalidProtectedConfirmation);
                }
            }

            if node.states.modal {
                if !node.role.is_modal_role() {
                    return Err(AccessError::InvalidModal);
                }
                if !node.states.hidden {
                    visible_modals = visible_modals.saturating_add(1);
                }
            }

            if node.role == Role::ProtectedConfirmation {
                if !node.states.protected
                    || !node.states.modal
                    || node.parent != Some(self.root_id())
                {
                    return Err(AccessError::InvalidProtectedConfirmation);
                }
                if self.protected_dialog_complete(id) != Some(()) {
                    return Err(AccessError::InvalidProtectedConfirmation);
                }
            }
        }

        if visible_modals > 1 {
            return Err(AccessError::InvalidModal);
        }
        Ok(())
    }

    fn has_protected_confirmation_ancestor(&self, id: NodeId) -> bool {
        let mut current = self.nodes.get(id).and_then(|node| node.parent);
        let mut steps = 0;
        while let Some(parent) = current {
            if let Some(node) = self.nodes.get(parent) {
                if node.role == Role::ProtectedConfirmation
                    && node.states.protected
                    && node.states.modal
                {
                    return true;
                }
                current = node.parent;
            } else {
                return false;
            }
            if steps >= MAX_DEPTH {
                return false;
            }
            steps += 1;
        }
        false
    }

    fn protected_dialog_complete(&self, dialog: NodeId) -> Option<()> {
        let mut has_cancel = false;
        let mut has_confirm = false;
        for id in self.preorder() {
            if id == dialog || !self.is_within(id, dialog) {
                continue;
            }
            if let Some(node) = self.nodes.get(id) {
                if node.role == Role::Button && node.action == Some(Action::Cancel) {
                    has_cancel = true;
                }
                if node.role == Role::Button
                    && node.action == Some(Action::Confirm)
                    && node.states.protected
                {
                    has_confirm = true;
                }
            }
        }
        if has_cancel && has_confirm {
            Some(())
        } else {
            None
        }
    }
}

fn is_valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_BYTES
}

fn validate_name(name: &str) -> Result<(), AccessError> {
    if name.trim().is_empty() {
        return Err(AccessError::InvalidName);
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(AccessError::TextTooLong);
    }
    Ok(())
}

fn validate_optional_text(text: &str) -> Result<(), AccessError> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(AccessError::TextTooLong);
    }
    Ok(())
}

fn projection_field(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '|' => out.push_str("\\|"),
            other => out.push(other),
        }
    }
    out
}

/// Deterministic screen-reader projection independent of scale, layout direction and motion.
/// Every line contains depth, role, key, name, description, value, states, action, live kind
/// and a focus marker for the focused node.
pub fn write_screen_reader_projection(
    tree: &AccessibleTree,
    focused: Option<NodeId>,
    out: &mut String,
) {
    for id in tree.preorder() {
        let Some(node) = tree.node(id) else {
            continue;
        };
        let depth = tree.depth(id);
        let mut indent = String::new();
        for _ in 0..depth {
            indent.push_str("  ");
        }
        let mut state_fields = Vec::new();
        if node.states.focusable {
            state_fields.push("focusable");
        }
        if node.states.disabled {
            state_fields.push("disabled");
        }
        if node.states.hidden {
            state_fields.push("hidden");
        }
        if node.states.required {
            state_fields.push("required");
        }
        if node.states.protected {
            state_fields.push("protected");
        }
        if node.states.modal {
            state_fields.push("modal");
        }
        if let Some(checked) = node.states.checked {
            state_fields.push(if checked { "checked" } else { "unchecked" });
        }
        if let Some(expanded) = node.states.expanded {
            state_fields.push(if expanded { "expanded" } else { "collapsed" });
        }
        let states = if state_fields.is_empty() {
            "none".to_string()
        } else {
            state_fields.join(",")
        };
        let action = match node.action {
            Some(action) => action.label(),
            None => "none",
        };
        let focus_marker = if focused == Some(id) { " focused" } else { "" };
        out.push_str(&format!(
            "{indent}{}|{}|name={}|desc={}|value={}|states={}|action={}|live={}{}\n",
            node.role.label(),
            projection_field(&node.key),
            projection_field(&node.name),
            projection_field(&node.description),
            projection_field(&node.value),
            states,
            action,
            node.live.label(),
            focus_marker,
        ));
    }
}
