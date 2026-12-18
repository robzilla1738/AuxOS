//! AuxOS Release 2 generated Rune view model (`VIEWS`).
//!
//! Parses a bounded declarative view tree, validates layout, accessibility, action declarations,
//! and the reserved protected-approval region, then binds only declared actions. The headless
//! runtime preserves user edits across model refreshes, maintains deterministic focus order, and
//! provides a built-in editable fallback when a generated model is unavailable.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

pub const VIEWPORT_WIDTH: u32 = 640;
pub const VIEWPORT_HEIGHT: u32 = 400;
pub const PROTECTED_APPROVAL_RECT: Rect = Rect {
    x: 0,
    y: 320,
    width: 640,
    height: 80,
};
pub const PROTECTED_APPROVAL_ACTION: &str = "approve_release";

pub const MAX_SOURCE_BYTES: usize = 8_192;
pub const MAX_NODES: usize = 64;
pub const MAX_TREE_DEPTH: usize = 8;
pub const MAX_ACTIONS: usize = 16;
pub const MAX_KEY_BYTES: usize = 32;
pub const MAX_NAME_BYTES: usize = 96;
pub const MAX_TEXT_BYTES: usize = 128;
pub const MAX_EDITS: usize = 32;
pub const MAX_TOKEN_BYTES: usize = 192;
const MAX_TOKENS_PER_LINE: usize = 16;

pub const FALLBACK_ROOT_KEY: &str = "fallback-root";
pub const FALLBACK_TITLE_KEY: &str = "fallback-title";
pub const FALLBACK_EDITOR_KEY: &str = "fallback-editor";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub fn overlaps(self, other: Self) -> bool {
        let ax = i64::from(self.x);
        let ay = i64::from(self.y);
        let ar = ax + i64::from(self.width);
        let ab = ay + i64::from(self.height);
        let bx = i64::from(other.x);
        let by = i64::from(other.y);
        let br = bx + i64::from(other.width);
        let bb = by + i64::from(other.height);
        ax < br && bx < ar && ay < bb && by < ab
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Group,
    Text,
    Button,
    Input,
    Checkbox,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Group => "group",
            Self::Text => "text",
            Self::Button => "button",
            Self::Input => "input",
            Self::Checkbox => "checkbox",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "group" => Some(Self::Group),
            "text" => Some(Self::Text),
            "button" => Some(Self::Button),
            "input" => Some(Self::Input),
            "checkbox" => Some(Self::Checkbox),
            _ => None,
        }
    }

    pub const fn is_interactive(self) -> bool {
        matches!(self, Self::Button | Self::Input | Self::Checkbox)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionDecl {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub key: String,
    pub role: Role,
    pub bounds: Rect,
    pub name: String,
    pub text: String,
    pub value: String,
    pub action: Option<String>,
    pub editable: bool,
    pub disabled: bool,
    pub children: Vec<Node>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewTree {
    pub model: u64,
    pub width: u32,
    pub height: u32,
    pub actions: Vec<ActionDecl>,
    pub root: Node,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewError {
    SourceTooLarge,
    MissingView,
    UnclosedView,
    TrailingContent,
    InvalidHeader,
    MissingRoot,
    MultipleRoots,
    MalformedSyntax,
    TokenTooLong,
    TooManyTokens,
    TooManyNodes,
    TreeTooDeep,
    TooManyActions,
    UnknownRole(String),
    UnknownAttribute(String),
    DuplicateAttribute(String),
    MissingAttribute(&'static str),
    InvalidNumber,
    InvalidBounds,
    InvalidBool,
    InvalidKey(String),
    ReservedKey(String),
    DuplicateKey(String),
    DuplicateAction(String),
    InvalidActionId(String),
    ActionNameInvalid(String),
    ProtectedAction(String),
    UndeclaredAction(String),
    ActionOnNonInteractive(String),
    MissingAction(String),
    MissingAccessibleName(String),
    MissingText(String),
    InvalidAttribute { key: String, field: &'static str },
    ChildrenNotAllowed(String),
    AccessibleNameTooLong(String),
    TextTooLong(String),
    InvalidTextChar(String),
    InvalidViewport(u32, u32),
    InvalidRoot,
    OutOfBounds(String),
    ProtectedRegionOverlap(String),
    ChildOutsideParent { child: String, parent: String },
    SiblingOverlap { first: String, second: String },
}

impl fmt::Display for ViewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceTooLarge => write!(f, "source exceeds {MAX_SOURCE_BYTES} bytes"),
            Self::MissingView => f.write_str("missing view header"),
            Self::UnclosedView => f.write_str("unclosed view block"),
            Self::TrailingContent => f.write_str("content after view block"),
            Self::InvalidHeader => f.write_str("invalid view header"),
            Self::MissingRoot => f.write_str("missing root node"),
            Self::MultipleRoots => f.write_str("multiple root nodes"),
            Self::MalformedSyntax => f.write_str("malformed view syntax"),
            Self::TokenTooLong => write!(f, "token exceeds {MAX_TOKEN_BYTES} bytes"),
            Self::TooManyTokens => write!(f, "line exceeds {MAX_TOKENS_PER_LINE} tokens"),
            Self::TooManyNodes => write!(f, "tree exceeds {MAX_NODES} nodes"),
            Self::TreeTooDeep => write!(f, "tree exceeds depth {MAX_TREE_DEPTH}"),
            Self::TooManyActions => write!(f, "view exceeds {MAX_ACTIONS} actions"),
            Self::UnknownRole(role) => write!(f, "unknown role `{role}`"),
            Self::UnknownAttribute(attr) => write!(f, "unknown attribute `{attr}`"),
            Self::DuplicateAttribute(attr) => write!(f, "duplicate attribute `{attr}`"),
            Self::MissingAttribute(attr) => write!(f, "missing attribute `{attr}`"),
            Self::InvalidNumber => f.write_str("invalid number"),
            Self::InvalidBounds => f.write_str("bounds must be four comma-separated integers"),
            Self::InvalidBool => f.write_str("boolean must be true or false"),
            Self::InvalidKey(key) => write!(f, "invalid key `{key}`"),
            Self::ReservedKey(key) => write!(f, "reserved key `{key}`"),
            Self::DuplicateKey(key) => write!(f, "duplicate key `{key}`"),
            Self::DuplicateAction(id) => write!(f, "duplicate action `{id}`"),
            Self::InvalidActionId(id) => write!(f, "invalid action id `{id}`"),
            Self::ActionNameInvalid(id) => write!(f, "invalid action name for `{id}`"),
            Self::ProtectedAction(id) => write!(f, "protected action `{id}` is reserved"),
            Self::UndeclaredAction(id) => write!(f, "action `{id}` is not declared"),
            Self::ActionOnNonInteractive(key) => {
                write!(f, "action bound to non-interactive node `{key}`")
            }
            Self::MissingAction(key) => write!(f, "interactive node `{key}` has no action"),
            Self::MissingAccessibleName(key) => {
                write!(f, "node `{key}` requires an accessible name")
            }
            Self::MissingText(key) => write!(f, "text node `{key}` requires text"),
            Self::InvalidAttribute { key, field } => {
                write!(f, "attribute `{field}` is not valid on node `{key}`")
            }
            Self::ChildrenNotAllowed(key) => write!(f, "node `{key}` cannot have children"),
            Self::AccessibleNameTooLong(key) => {
                write!(
                    f,
                    "accessible name on `{key}` exceeds {MAX_NAME_BYTES} bytes"
                )
            }
            Self::TextTooLong(key) => {
                write!(f, "text on `{key}` exceeds {MAX_TEXT_BYTES} bytes")
            }
            Self::InvalidTextChar(key) => write!(f, "text on `{key}` contains control characters"),
            Self::InvalidViewport(width, height) => {
                write!(f, "viewport {width}x{height} does not match AuxOS viewport")
            }
            Self::InvalidRoot => f.write_str("root node must be a group"),
            Self::OutOfBounds(key) => {
                write!(f, "node `{key}` has invalid or out-of-viewport bounds")
            }
            Self::ProtectedRegionOverlap(key) => {
                write!(f, "node `{key}` overlaps the protected approval region")
            }
            Self::ChildOutsideParent { child, parent } => {
                write!(f, "node `{child}` is outside parent `{parent}` bounds")
            }
            Self::SiblingOverlap { first, second } => {
                write!(f, "sibling nodes `{first}` and `{second}` overlap")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessibilityEntry {
    pub key: String,
    pub role: Role,
    pub name: String,
    pub value: Option<String>,
    pub focusable: bool,
    pub focused: bool,
    pub disabled: bool,
    pub bounds: Rect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedView {
    model: u64,
    width: u32,
    height: u32,
    actions: Vec<ActionDecl>,
    root: Node,
}

impl ValidatedView {
    pub const fn model(&self) -> u64 {
        self.model
    }

    pub const fn viewport(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn actions(&self) -> &[ActionDecl] {
        &self.actions
    }

    pub fn root(&self) -> &Node {
        &self.root
    }

    pub fn node(&self, key: &str) -> Option<&Node> {
        find_node(&self.root, key)
    }

    pub fn focus_order(&self) -> Vec<&Node> {
        let mut nodes = Vec::new();
        collect_focus(&self.root, &mut nodes);
        nodes
    }

    pub fn accessibility(&self, focused: Option<&str>) -> Vec<AccessibilityEntry> {
        let mut entries = Vec::new();
        collect_accessibility(&self.root, focused, &mut entries);
        entries
    }

    fn node_mut(&mut self, key: &str) -> Option<&mut Node> {
        find_node_mut(&mut self.root, key)
    }

    fn focus_keys(&self) -> Vec<String> {
        self.focus_order()
            .into_iter()
            .map(|node| node.key.clone())
            .collect()
    }

    fn first_focusable_key(&self) -> Option<String> {
        self.focus_order()
            .into_iter()
            .next()
            .map(|node| node.key.clone())
    }

    fn enabled_binding(&self, action_id: &str) -> Option<&Node> {
        find_enabled_binding(&self.root, action_id)
    }
}

fn find_node<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    if node.key == key {
        return Some(node);
    }
    for child in &node.children {
        if let Some(found) = find_node(child, key) {
            return Some(found);
        }
    }
    None
}

fn find_node_mut<'a>(node: &'a mut Node, key: &str) -> Option<&'a mut Node> {
    if node.key == key {
        return Some(node);
    }
    for child in &mut node.children {
        if let Some(found) = find_node_mut(child, key) {
            return Some(found);
        }
    }
    None
}

fn collect_focus<'a>(node: &'a Node, out: &mut Vec<&'a Node>) {
    if node.role.is_interactive() && !node.disabled {
        out.push(node);
    }
    for child in &node.children {
        collect_focus(child, out);
    }
}

fn collect_accessibility(node: &Node, focused: Option<&str>, out: &mut Vec<AccessibilityEntry>) {
    out.push(AccessibilityEntry {
        key: node.key.clone(),
        role: node.role,
        name: node.name.clone(),
        value: if node.role == Role::Input {
            Some(node.value.clone())
        } else {
            None
        },
        focusable: node.role.is_interactive() && !node.disabled,
        focused: focused == Some(node.key.as_str()),
        disabled: node.disabled,
        bounds: node.bounds,
    });
    for child in &node.children {
        collect_accessibility(child, focused, out);
    }
}

fn find_enabled_binding<'a>(node: &'a Node, action_id: &str) -> Option<&'a Node> {
    if !node.disabled && node.action.as_deref() == Some(action_id) {
        return Some(node);
    }
    for child in &node.children {
        if let Some(found) = find_enabled_binding(child, action_id) {
            return Some(found);
        }
    }
    None
}

pub fn is_protected_action(action_id: &str) -> bool {
    action_id == PROTECTED_APPROVAL_ACTION
}

fn is_reserved_key(key: &str) -> bool {
    key == "protected" || key.starts_with("protected-")
}

fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_KEY_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

fn is_valid_text(value: &str) -> bool {
    !value.chars().any(char::is_control)
}

fn split_attribute(token: &str) -> Option<(&str, &str)> {
    let (name, value) = token.split_once('=')?;
    if name.is_empty() {
        return None;
    }
    Some((name, value))
}

fn parse_u32(value: &str) -> Option<u32> {
    value.parse::<u32>().ok()
}

fn parse_u64(value: &str) -> Option<u64> {
    value.parse::<u64>().ok()
}

fn parse_i32(value: &str) -> Option<i32> {
    value.parse::<i32>().ok()
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_bounds(value: &str) -> Result<Rect, ViewError> {
    let mut parts = value.split(',');
    let x = parts
        .next()
        .and_then(parse_i32)
        .ok_or(ViewError::InvalidBounds)?;
    let y = parts
        .next()
        .and_then(parse_i32)
        .ok_or(ViewError::InvalidBounds)?;
    let width = parts
        .next()
        .and_then(parse_i32)
        .ok_or(ViewError::InvalidBounds)?;
    let height = parts
        .next()
        .and_then(parse_i32)
        .ok_or(ViewError::InvalidBounds)?;
    if parts.next().is_some() {
        return Err(ViewError::InvalidBounds);
    }
    Ok(Rect {
        x,
        y,
        width,
        height,
    })
}

fn push_token(
    tokens: &mut Vec<String>,
    current: &mut String,
    active: &mut bool,
) -> Result<(), ViewError> {
    if tokens.len() >= MAX_TOKENS_PER_LINE {
        return Err(ViewError::TooManyTokens);
    }
    tokens.push(core::mem::take(current));
    *active = false;
    Ok(())
}

fn tokenize_line(line: &str) -> Result<Vec<String>, ViewError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut active = false;
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_whitespace() => {
                if active {
                    push_token(&mut tokens, &mut current, &mut active)?;
                }
            }
            '#' if !active => break,
            '{' | '}' => {
                if active {
                    push_token(&mut tokens, &mut current, &mut active)?;
                }
                if tokens.len() >= MAX_TOKENS_PER_LINE {
                    return Err(ViewError::TooManyTokens);
                }
                tokens.push(if ch == '{' {
                    "{".to_string()
                } else {
                    "}".to_string()
                });
            }
            '"' => {
                active = true;
                let mut closed = false;
                while let Some(inner) = chars.next() {
                    match inner {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => {
                            let Some(escaped) = chars.next() else {
                                return Err(ViewError::MalformedSyntax);
                            };
                            match escaped {
                                '\\' => current.push('\\'),
                                '"' => current.push('"'),
                                _ => return Err(ViewError::MalformedSyntax),
                            }
                        }
                        c if c.is_control() => return Err(ViewError::MalformedSyntax),
                        c => current.push(c),
                    }
                    if current.len() > MAX_TOKEN_BYTES {
                        return Err(ViewError::TokenTooLong);
                    }
                }
                if !closed {
                    return Err(ViewError::MalformedSyntax);
                }
            }
            c => {
                if c.is_control() {
                    return Err(ViewError::MalformedSyntax);
                }
                active = true;
                current.push(c);
                if current.len() > MAX_TOKEN_BYTES {
                    return Err(ViewError::TokenTooLong);
                }
            }
        }
    }
    if active {
        push_token(&mut tokens, &mut current, &mut active)?;
    }
    Ok(tokens)
}

fn parse_header(tokens: &[String]) -> Result<(u32, u32, u64), ViewError> {
    if tokens.len() < 2 || tokens[0] != "view" || tokens[tokens.len() - 1] != "{" {
        return Err(ViewError::InvalidHeader);
    }
    let mut width = None;
    let mut height = None;
    let mut model = None;
    for token in &tokens[1..tokens.len() - 1] {
        let (name, value) = split_attribute(token).ok_or(ViewError::InvalidHeader)?;
        match name {
            "width" => {
                if width.is_some() {
                    return Err(ViewError::DuplicateAttribute(name.to_string()));
                }
                width = Some(parse_u32(value).ok_or(ViewError::InvalidNumber)?);
            }
            "height" => {
                if height.is_some() {
                    return Err(ViewError::DuplicateAttribute(name.to_string()));
                }
                height = Some(parse_u32(value).ok_or(ViewError::InvalidNumber)?);
            }
            "model" => {
                if model.is_some() {
                    return Err(ViewError::DuplicateAttribute(name.to_string()));
                }
                model = Some(parse_u64(value).ok_or(ViewError::InvalidNumber)?);
            }
            _ => return Err(ViewError::UnknownAttribute(name.to_string())),
        }
    }
    let width = width.ok_or(ViewError::MissingAttribute("width"))?;
    let height = height.ok_or(ViewError::MissingAttribute("height"))?;
    let model = model.ok_or(ViewError::MissingAttribute("model"))?;
    Ok((width, height, model))
}

fn parse_action_line(tokens: &[String]) -> Result<ActionDecl, ViewError> {
    if tokens.len() != 3 {
        return Err(ViewError::MalformedSyntax);
    }
    let id = tokens[1].clone();
    let (name_key, name) = split_attribute(&tokens[2]).ok_or(ViewError::MalformedSyntax)?;
    if name_key != "name" {
        return Err(ViewError::UnknownAttribute(name_key.to_string()));
    }
    Ok(ActionDecl {
        id,
        name: name.to_string(),
    })
}

fn set_string(slot: &mut Option<String>, value: &str, attr: &str) -> Result<(), ViewError> {
    if slot.is_some() {
        return Err(ViewError::DuplicateAttribute(attr.to_string()));
    }
    *slot = Some(value.to_string());
    Ok(())
}

fn set_bool(slot: &mut Option<bool>, value: &str, attr: &str) -> Result<(), ViewError> {
    if slot.is_some() {
        return Err(ViewError::DuplicateAttribute(attr.to_string()));
    }
    *slot = Some(parse_bool(value).ok_or(ViewError::InvalidBool)?);
    Ok(())
}

fn parse_node_line(tokens: &[String]) -> Result<(Node, bool), ViewError> {
    let role = Role::parse(&tokens[0]).ok_or_else(|| ViewError::UnknownRole(tokens[0].clone()))?;
    let opens_block = tokens[tokens.len() - 1] == "{";
    let end = if opens_block {
        tokens.len() - 1
    } else {
        tokens.len()
    };
    let mut key = None;
    let mut bounds = None;
    let mut name = None;
    let mut text = None;
    let mut value = None;
    let mut action = None;
    let mut editable = None;
    let mut disabled = None;
    for token in &tokens[1..end] {
        if token == "{" || token == "}" {
            return Err(ViewError::MalformedSyntax);
        }
        let (attr, raw) = split_attribute(token).ok_or(ViewError::MalformedSyntax)?;
        match attr {
            "key" => set_string(&mut key, raw, attr)?,
            "bounds" => {
                if bounds.is_some() {
                    return Err(ViewError::DuplicateAttribute(attr.to_string()));
                }
                bounds = Some(parse_bounds(raw)?);
            }
            "name" => set_string(&mut name, raw, attr)?,
            "text" => set_string(&mut text, raw, attr)?,
            "value" => set_string(&mut value, raw, attr)?,
            "action" => set_string(&mut action, raw, attr)?,
            "editable" => set_bool(&mut editable, raw, attr)?,
            "disabled" => set_bool(&mut disabled, raw, attr)?,
            _ => return Err(ViewError::UnknownAttribute(attr.to_string())),
        }
    }
    let key = key.ok_or(ViewError::MissingAttribute("key"))?;
    let bounds = bounds.ok_or(ViewError::MissingAttribute("bounds"))?;
    Ok((
        Node {
            key,
            role,
            bounds,
            name: name.unwrap_or_default(),
            text: text.unwrap_or_default(),
            value: value.unwrap_or_default(),
            action,
            editable: editable.unwrap_or(false),
            disabled: disabled.unwrap_or(false),
            children: Vec::new(),
        },
        opens_block,
    ))
}

fn attach_node(root: &mut Option<Node>, stack: &mut [Node], node: Node) -> Result<(), ViewError> {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(node);
        return Ok(());
    }
    if root.is_some() {
        return Err(ViewError::MultipleRoots);
    }
    *root = Some(node);
    Ok(())
}

pub fn parse_view(source: &str) -> Result<ViewTree, ViewError> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(ViewError::SourceTooLarge);
    }
    let mut in_view = false;
    let mut view_closed = false;
    let mut width = None;
    let mut height = None;
    let mut model = None;
    let mut actions = Vec::new();
    let mut root = None;
    let mut stack: Vec<Node> = Vec::new();
    let mut node_count = 0usize;
    let mut saw_node = false;

    for line in source.lines() {
        let tokens = tokenize_line(line)?;
        if tokens.is_empty() {
            continue;
        }
        if view_closed {
            return Err(ViewError::TrailingContent);
        }
        if !in_view {
            let (parsed_width, parsed_height, parsed_model) = parse_header(&tokens)?;
            width = Some(parsed_width);
            height = Some(parsed_height);
            model = Some(parsed_model);
            in_view = true;
            continue;
        }
        if tokens.len() == 1 && tokens[0] == "}" {
            if let Some(node) = stack.pop() {
                attach_node(&mut root, &mut stack, node)?;
            } else {
                view_closed = true;
            }
            continue;
        }
        if tokens[0] == "}" || tokens[0] == "{" {
            return Err(ViewError::MalformedSyntax);
        }
        if tokens[0] == "action" {
            if !stack.is_empty() || saw_node || root.is_some() {
                return Err(ViewError::MalformedSyntax);
            }
            if actions.len() >= MAX_ACTIONS {
                return Err(ViewError::TooManyActions);
            }
            actions.push(parse_action_line(&tokens)?);
            continue;
        }
        let (node, opens_block) = parse_node_line(&tokens)?;
        node_count = node_count.checked_add(1).ok_or(ViewError::TooManyNodes)?;
        if node_count > MAX_NODES {
            return Err(ViewError::TooManyNodes);
        }
        if stack.len() + 1 > MAX_TREE_DEPTH {
            return Err(ViewError::TreeTooDeep);
        }
        if stack.is_empty() && root.is_some() {
            return Err(ViewError::MultipleRoots);
        }
        saw_node = true;
        if opens_block {
            stack.push(node);
        } else if let Some(parent) = stack.last_mut() {
            parent.children.push(node);
        } else {
            root = Some(node);
        }
    }

    if !in_view {
        return Err(ViewError::MissingView);
    }
    if !view_closed {
        return Err(ViewError::UnclosedView);
    }
    let root = root.ok_or(ViewError::MissingRoot)?;
    let width = width.ok_or(ViewError::InvalidHeader)?;
    let height = height.ok_or(ViewError::InvalidHeader)?;
    let model = model.ok_or(ViewError::InvalidHeader)?;
    Ok(ViewTree {
        model,
        width,
        height,
        actions,
        root,
    })
}

fn fill_text_names(node: &mut Node, depth: usize) -> Result<(), ViewError> {
    if depth > MAX_TREE_DEPTH {
        return Err(ViewError::TreeTooDeep);
    }
    if node.role == Role::Text && node.name.is_empty() && !node.text.is_empty() {
        node.name = node.text.clone();
    }
    for child in &mut node.children {
        fill_text_names(child, depth + 1)?;
    }
    Ok(())
}

fn reject_attribute(node: &Node, field: &'static str, present: bool) -> Result<(), ViewError> {
    if present {
        return Err(ViewError::InvalidAttribute {
            key: node.key.clone(),
            field,
        });
    }
    Ok(())
}

fn validate_node(
    node: &Node,
    parent: Option<&Node>,
    actions: &[ActionDecl],
    keys: &mut Vec<String>,
    depth: usize,
) -> Result<(), ViewError> {
    if depth > MAX_TREE_DEPTH {
        return Err(ViewError::TreeTooDeep);
    }
    if keys.len() >= MAX_NODES {
        return Err(ViewError::TooManyNodes);
    }
    if !is_identifier(&node.key) {
        return Err(ViewError::InvalidKey(node.key.clone()));
    }
    if is_reserved_key(&node.key) {
        return Err(ViewError::ReservedKey(node.key.clone()));
    }
    if keys.iter().any(|key| key == &node.key) {
        return Err(ViewError::DuplicateKey(node.key.clone()));
    }
    keys.push(node.key.clone());

    let bounds = node.bounds;
    if bounds.x < 0 || bounds.y < 0 || bounds.width <= 0 || bounds.height <= 0 {
        return Err(ViewError::OutOfBounds(node.key.clone()));
    }
    let right = i64::from(bounds.x) + i64::from(bounds.width);
    let bottom = i64::from(bounds.y) + i64::from(bounds.height);
    if right > i64::from(VIEWPORT_WIDTH) || bottom > i64::from(VIEWPORT_HEIGHT) {
        return Err(ViewError::OutOfBounds(node.key.clone()));
    }
    if bounds.overlaps(PROTECTED_APPROVAL_RECT) {
        return Err(ViewError::ProtectedRegionOverlap(node.key.clone()));
    }
    if let Some(parent) = parent {
        let parent_bounds = parent.bounds;
        let parent_right = i64::from(parent_bounds.x) + i64::from(parent_bounds.width);
        let parent_bottom = i64::from(parent_bounds.y) + i64::from(parent_bounds.height);
        if bounds.x < parent_bounds.x
            || bounds.y < parent_bounds.y
            || right > parent_right
            || bottom > parent_bottom
        {
            return Err(ViewError::ChildOutsideParent {
                child: node.key.clone(),
                parent: parent.key.clone(),
            });
        }
    }

    match node.role {
        Role::Group => {
            reject_attribute(node, "text", !node.text.is_empty())?;
            reject_attribute(node, "value", !node.value.is_empty())?;
            reject_attribute(node, "editable", node.editable)?;
            reject_attribute(node, "disabled", node.disabled)?;
        }
        Role::Text => {
            if node.text.is_empty() {
                return Err(ViewError::MissingText(node.key.clone()));
            }
            reject_attribute(node, "value", !node.value.is_empty())?;
            reject_attribute(node, "editable", node.editable)?;
            reject_attribute(node, "disabled", node.disabled)?;
            if !node.children.is_empty() {
                return Err(ViewError::ChildrenNotAllowed(node.key.clone()));
            }
        }
        Role::Button | Role::Checkbox => {
            if node.name.is_empty() {
                return Err(ViewError::MissingAccessibleName(node.key.clone()));
            }
            if node.action.is_none() {
                return Err(ViewError::MissingAction(node.key.clone()));
            }
            reject_attribute(node, "text", !node.text.is_empty())?;
            reject_attribute(node, "value", !node.value.is_empty())?;
            reject_attribute(node, "editable", node.editable)?;
            if !node.children.is_empty() {
                return Err(ViewError::ChildrenNotAllowed(node.key.clone()));
            }
        }
        Role::Input => {
            if node.name.is_empty() {
                return Err(ViewError::MissingAccessibleName(node.key.clone()));
            }
            reject_attribute(node, "text", !node.text.is_empty())?;
            if !node.children.is_empty() {
                return Err(ViewError::ChildrenNotAllowed(node.key.clone()));
            }
        }
    }

    if let Some(action_id) = &node.action {
        if !node.role.is_interactive() {
            return Err(ViewError::ActionOnNonInteractive(node.key.clone()));
        }
        if !is_identifier(action_id) {
            return Err(ViewError::InvalidActionId(action_id.clone()));
        }
        if is_protected_action(action_id) {
            return Err(ViewError::ProtectedAction(action_id.clone()));
        }
        if !actions.iter().any(|action| action.id == *action_id) {
            return Err(ViewError::UndeclaredAction(action_id.clone()));
        }
    }

    if node.text.len() > MAX_TEXT_BYTES || node.value.len() > MAX_TEXT_BYTES {
        return Err(ViewError::TextTooLong(node.key.clone()));
    }
    if node.name.len() > MAX_NAME_BYTES {
        return Err(ViewError::AccessibleNameTooLong(node.key.clone()));
    }
    if !is_valid_text(&node.name) {
        return Err(ViewError::InvalidTextChar(node.key.clone()));
    }
    if !is_valid_text(&node.text) || !is_valid_text(&node.value) {
        return Err(ViewError::InvalidTextChar(node.key.clone()));
    }

    if node.role == Role::Group {
        let mut previous: Vec<&Node> = Vec::new();
        for child in &node.children {
            validate_node(child, Some(node), actions, keys, depth + 1)?;
            if let Some(other) = previous
                .iter()
                .find(|prior| prior.bounds.overlaps(child.bounds))
            {
                return Err(ViewError::SiblingOverlap {
                    first: other.key.clone(),
                    second: child.key.clone(),
                });
            }
            previous.push(child);
        }
    }
    Ok(())
}

pub fn validate_view(mut tree: ViewTree) -> Result<ValidatedView, ViewError> {
    if tree.width != VIEWPORT_WIDTH || tree.height != VIEWPORT_HEIGHT {
        return Err(ViewError::InvalidViewport(tree.width, tree.height));
    }
    if tree.root.role != Role::Group {
        return Err(ViewError::InvalidRoot);
    }
    if tree.actions.len() > MAX_ACTIONS {
        return Err(ViewError::TooManyActions);
    }
    for (index, action) in tree.actions.iter().enumerate() {
        if !is_identifier(&action.id) {
            return Err(ViewError::InvalidActionId(action.id.clone()));
        }
        if is_protected_action(&action.id) {
            return Err(ViewError::ProtectedAction(action.id.clone()));
        }
        if tree.actions[..index]
            .iter()
            .any(|prior| prior.id == action.id)
        {
            return Err(ViewError::DuplicateAction(action.id.clone()));
        }
        if action.name.is_empty()
            || action.name.len() > MAX_NAME_BYTES
            || !is_valid_text(&action.name)
        {
            return Err(ViewError::ActionNameInvalid(action.id.clone()));
        }
    }
    fill_text_names(&mut tree.root, 1)?;
    let mut keys = Vec::new();
    validate_node(&tree.root, None, &tree.actions, &mut keys, 1)?;
    Ok(ValidatedView {
        model: tree.model,
        width: tree.width,
        height: tree.height,
        actions: tree.actions,
        root: tree.root,
    })
}

pub fn compile_view(source: &str) -> Result<ValidatedView, ViewError> {
    validate_view(parse_view(source)?)
}

fn fallback_view() -> ValidatedView {
    let title = Node {
        key: FALLBACK_TITLE_KEY.to_string(),
        role: Role::Text,
        bounds: Rect {
            x: 16,
            y: 16,
            width: 400,
            height: 24,
        },
        name: "Editable fallback".to_string(),
        text: "Generated view unavailable. Local edits remain editable.".to_string(),
        value: String::new(),
        action: None,
        editable: false,
        disabled: false,
        children: Vec::new(),
    };
    let editor = Node {
        key: FALLBACK_EDITOR_KEY.to_string(),
        role: Role::Input,
        bounds: Rect {
            x: 16,
            y: 56,
            width: 400,
            height: 120,
        },
        name: "Fallback notes".to_string(),
        text: String::new(),
        value: String::new(),
        action: None,
        editable: true,
        disabled: false,
        children: Vec::new(),
    };
    let root = Node {
        key: FALLBACK_ROOT_KEY.to_string(),
        role: Role::Group,
        bounds: Rect {
            x: 0,
            y: 0,
            width: 640,
            height: 320,
        },
        name: "Fallback editor".to_string(),
        text: String::new(),
        value: String::new(),
        action: None,
        editable: false,
        disabled: false,
        children: vec![title, editor],
    };
    ValidatedView {
        model: 0,
        width: VIEWPORT_WIDTH,
        height: VIEWPORT_HEIGHT,
        actions: Vec::new(),
        root,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputProvenance {
    HardwareTrusted,
    SyntheticScripted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshReport {
    pub model: u64,
    pub applied_edits: usize,
    pub kept_edits: usize,
    pub focus: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiEvent {
    FocusMoved {
        key: Option<String>,
    },
    Edited {
        key: String,
        value: String,
    },
    Activated {
        action_id: String,
        node_key: String,
        model: u64,
        provenance: InputProvenance,
    },
    Refreshed(RefreshReport),
    EnteredFallback {
        focus: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiError {
    View(ViewError),
    UnknownNode(String),
    NotFocusable(String),
    Disabled(String),
    NotEditable(String),
    NoAction(String),
    NoFocusedNode,
    ProtectedApprovalDenied(String),
    UndeclaredAction(String),
    ActionNotBound(String),
    EditLimitReached,
    TextTooLong(String),
    InvalidText,
}

impl fmt::Display for UiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::View(error) => write!(f, "view:{error}"),
            Self::UnknownNode(key) => write!(f, "unknown node `{key}`"),
            Self::NotFocusable(key) => write!(f, "node `{key}` is not focusable"),
            Self::Disabled(key) => write!(f, "node `{key}` is disabled"),
            Self::NotEditable(key) => write!(f, "node `{key}` is not editable"),
            Self::NoAction(key) => write!(f, "node `{key}` has no bound action"),
            Self::NoFocusedNode => f.write_str("no focused node"),
            Self::ProtectedApprovalDenied(action) => {
                write!(f, "protected approval `{action}` requires compositor input")
            }
            Self::UndeclaredAction(action) => write!(f, "action `{action}` is not declared"),
            Self::ActionNotBound(action) => {
                write!(f, "action `{action}` has no enabled binding")
            }
            Self::EditLimitReached => write!(f, "edit overlay exceeds {MAX_EDITS} entries"),
            Self::TextTooLong(key) => {
                write!(f, "edit on `{key}` exceeds {MAX_TEXT_BYTES} bytes")
            }
            Self::InvalidText => f.write_str("edit contains control characters"),
        }
    }
}

impl From<ViewError> for UiError {
    fn from(error: ViewError) -> Self {
        Self::View(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EditEntry {
    key: String,
    value: String,
}

#[derive(Debug, Clone)]
pub struct GeneratedUi {
    view: ValidatedView,
    fallback: bool,
    focus: Option<String>,
    edits: Vec<EditEntry>,
}

impl GeneratedUi {
    pub fn new(source: &str) -> Result<Self, ViewError> {
        let view = compile_view(source)?;
        let focus = view.first_focusable_key();
        Ok(Self {
            view,
            fallback: false,
            focus,
            edits: Vec::new(),
        })
    }

    pub fn from_source_or_fallback(source: &str) -> Self {
        match Self::new(source) {
            Ok(ui) => ui,
            Err(_) => Self::fallback(),
        }
    }

    pub fn fallback() -> Self {
        let view = fallback_view();
        let focus = view.first_focusable_key();
        Self {
            view,
            fallback: true,
            focus,
            edits: Vec::new(),
        }
    }

    pub const fn is_fallback(&self) -> bool {
        self.fallback
    }

    pub fn view(&self) -> &ValidatedView {
        &self.view
    }

    pub fn focused_key(&self) -> Option<&str> {
        self.focus.as_deref()
    }

    pub fn edit(&mut self, key: &str, value: &str) -> Result<UiEvent, UiError> {
        if value.len() > MAX_TEXT_BYTES {
            return Err(UiError::TextTooLong(key.to_string()));
        }
        if !is_valid_text(value) {
            return Err(UiError::InvalidText);
        }
        let existing = self.edits.iter().position(|entry| entry.key == key);
        let edits_full = existing.is_none() && self.edits.len() >= MAX_EDITS;
        {
            let node = self
                .view
                .node_mut(key)
                .ok_or_else(|| UiError::UnknownNode(key.to_string()))?;
            if !node.editable {
                return Err(UiError::NotEditable(key.to_string()));
            }
            if node.disabled {
                return Err(UiError::Disabled(key.to_string()));
            }
            if edits_full {
                return Err(UiError::EditLimitReached);
            }
            node.value = value.to_string();
        }
        match existing {
            Some(index) => self.edits[index].value = value.to_string(),
            None => self.edits.push(EditEntry {
                key: key.to_string(),
                value: value.to_string(),
            }),
        }
        Ok(UiEvent::Edited {
            key: key.to_string(),
            value: value.to_string(),
        })
    }

    pub fn focus_next(&mut self) -> UiEvent {
        self.move_focus(true)
    }

    pub fn focus_previous(&mut self) -> UiEvent {
        self.move_focus(false)
    }

    fn move_focus(&mut self, forward: bool) -> UiEvent {
        let order = self.view.focus_keys();
        if order.is_empty() {
            self.focus = None;
            return UiEvent::FocusMoved { key: None };
        }
        let current = self
            .focus
            .as_deref()
            .and_then(|key| order.iter().position(|candidate| candidate == key));
        let next = match (current, forward) {
            (Some(index), true) => (index + 1) % order.len(),
            (Some(index), false) => (index + order.len() - 1) % order.len(),
            (None, true) => 0,
            (None, false) => order.len() - 1,
        };
        let key = order[next].clone();
        self.focus = Some(key.clone());
        UiEvent::FocusMoved { key: Some(key) }
    }

    pub fn focus_key(&mut self, key: &str) -> Result<UiEvent, UiError> {
        let node = self
            .view
            .node(key)
            .ok_or_else(|| UiError::UnknownNode(key.to_string()))?;
        if !node.role.is_interactive() {
            return Err(UiError::NotFocusable(key.to_string()));
        }
        if node.disabled {
            return Err(UiError::Disabled(key.to_string()));
        }
        self.focus = Some(key.to_string());
        Ok(UiEvent::FocusMoved {
            key: Some(key.to_string()),
        })
    }

    pub fn activate_focused(&mut self, provenance: InputProvenance) -> Result<UiEvent, UiError> {
        let key = self.focus.clone().ok_or(UiError::NoFocusedNode)?;
        self.activate_key(&key, provenance)
    }

    pub fn activate_key(
        &mut self,
        key: &str,
        provenance: InputProvenance,
    ) -> Result<UiEvent, UiError> {
        let node = self
            .view
            .node(key)
            .ok_or_else(|| UiError::UnknownNode(key.to_string()))?;
        if !node.role.is_interactive() {
            return Err(UiError::NoAction(key.to_string()));
        }
        if node.disabled {
            return Err(UiError::Disabled(key.to_string()));
        }
        let action_id = node
            .action
            .as_deref()
            .ok_or_else(|| UiError::NoAction(key.to_string()))?;
        if is_protected_action(action_id) {
            return Err(UiError::ProtectedApprovalDenied(action_id.to_string()));
        }
        Ok(UiEvent::Activated {
            action_id: action_id.to_string(),
            node_key: node.key.clone(),
            model: self.view.model(),
            provenance,
        })
    }

    pub fn activate_action(
        &mut self,
        action_id: &str,
        provenance: InputProvenance,
    ) -> Result<UiEvent, UiError> {
        if is_protected_action(action_id) {
            return Err(UiError::ProtectedApprovalDenied(action_id.to_string()));
        }
        if !self
            .view
            .actions
            .iter()
            .any(|action| action.id == action_id)
        {
            return Err(UiError::UndeclaredAction(action_id.to_string()));
        }
        let node = self
            .view
            .enabled_binding(action_id)
            .ok_or_else(|| UiError::ActionNotBound(action_id.to_string()))?;
        Ok(UiEvent::Activated {
            action_id: action_id.to_string(),
            node_key: node.key.clone(),
            model: self.view.model(),
            provenance,
        })
    }

    pub fn refresh(&mut self, source: &str) -> Result<RefreshReport, ViewError> {
        let mut view = compile_view(source)?;
        let applied_edits = apply_edits(&mut view, &self.edits);
        let focus = match self.focus.as_deref() {
            Some(key)
                if view
                    .node(key)
                    .is_some_and(|node| node.role.is_interactive() && !node.disabled) =>
            {
                Some(key.to_string())
            }
            _ => view.first_focusable_key(),
        };
        self.view = view;
        self.fallback = false;
        self.focus = focus.clone();
        Ok(RefreshReport {
            model: self.view.model(),
            applied_edits,
            kept_edits: self.edits.len(),
            focus,
        })
    }

    pub fn enter_fallback(&mut self) -> UiEvent {
        let mut view = fallback_view();
        let _ = apply_edits(&mut view, &self.edits);
        let focus = view.first_focusable_key();
        self.view = view;
        self.fallback = true;
        self.focus = focus.clone();
        UiEvent::EnteredFallback { focus }
    }
}

fn apply_edits(view: &mut ValidatedView, edits: &[EditEntry]) -> usize {
    let mut applied = 0usize;
    for edit in edits {
        if let Some(node) = view.node_mut(&edit.key)
            && node.editable
        {
            node.value = edit.value.clone();
            applied += 1;
        }
    }
    applied
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptStep<'a> {
    FocusNext,
    FocusPrevious,
    FocusKey {
        key: &'a str,
    },
    Edit {
        key: &'a str,
        value: &'a str,
    },
    ActivateFocused {
        provenance: InputProvenance,
    },
    ActivateKey {
        key: &'a str,
        provenance: InputProvenance,
    },
    ActivateAction {
        action_id: &'a str,
        provenance: InputProvenance,
    },
    Refresh {
        source: &'a str,
    },
    EnterFallback,
}

pub fn run_script(ui: &mut GeneratedUi, steps: &[ScriptStep<'_>]) -> Vec<Result<UiEvent, UiError>> {
    steps
        .iter()
        .map(|step| match *step {
            ScriptStep::FocusNext => Ok(ui.focus_next()),
            ScriptStep::FocusPrevious => Ok(ui.focus_previous()),
            ScriptStep::FocusKey { key } => ui.focus_key(key),
            ScriptStep::Edit { key, value } => ui.edit(key, value),
            ScriptStep::ActivateFocused { provenance } => ui.activate_focused(provenance),
            ScriptStep::ActivateKey { key, provenance } => ui.activate_key(key, provenance),
            ScriptStep::ActivateAction {
                action_id,
                provenance,
            } => ui.activate_action(action_id, provenance),
            ScriptStep::Refresh { source } => ui
                .refresh(source)
                .map(UiEvent::Refreshed)
                .map_err(UiError::View),
            ScriptStep::EnterFallback => Ok(ui.enter_fallback()),
        })
        .collect()
}
