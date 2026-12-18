//! Deterministic Rune presentation scene, semantic output and durable user-edit store.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use auxos_surface_platform::inspector::{
    CONTENT_AREA_KEY, GRANT_BADGE_KEY, INCREMENT_COUNTER_KEY, InspectorState, LAST_OUTCOME_KEY,
    PROTECTED_APPROVAL_RECT, READ_DOCUMENT_KEY, ROOT_KEY, rects_overlap,
};
use auxos_surface_platform::semantic::{
    MAX_ELEMENTS, SemanticElement, TinyText, build_semantic_elements, validate_layout,
    write_snapshot_projection,
};

use crate::error::GraphicsError;
use crate::protected::ProtectedSurface;
use crate::raster::{Color, ImagePattern, PaintOp};

pub const MAX_PAINT_OPS: usize = 64;
pub const MAX_EDITS: usize = 2;
pub const MAX_EDIT_BYTES: usize = 64;
pub const SCENE_CHECKPOINT: &str = "renderer_frame";

const COLOR_BACKGROUND: Color = Color::rgb(18, 20, 26);
const COLOR_PANEL: Color = Color::rgb(29, 33, 43);
const COLOR_HEADER: Color = Color::rgb(41, 47, 63);
const COLOR_STATUS_PANEL: Color = Color::rgb(25, 29, 38);
const COLOR_ACTIONS: Color = Color::rgb(32, 38, 50);
const COLOR_BUTTON_READ: Color = Color::rgb(47, 77, 121);
const COLOR_BUTTON_INCREMENT: Color = Color::rgb(41, 91, 73);
const COLOR_BUTTON_FOCUS: Color = Color::rgb(184, 145, 51);
const COLOR_EDIT_BOX: Color = Color::rgb(33, 39, 51);
const COLOR_BORDER: Color = Color::rgb(88, 100, 124);
const COLOR_TEXT: Color = Color::rgb(232, 236, 244);
const COLOR_TEXT_EDIT: Color = Color::rgb(244, 226, 164);

/// Bounded editable fields owned by the presentation session, not by a renderer backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditField {
    InspectorNote,
    DocumentSnippet,
}

impl EditField {
    pub const ALL: [Self; MAX_EDITS] = [Self::InspectorNote, Self::DocumentSnippet];

    pub const fn index(self) -> usize {
        match self {
            Self::InspectorNote => 0,
            Self::DocumentSnippet => 1,
        }
    }

    pub const fn key(self) -> &'static str {
        match self {
            Self::InspectorNote => "user-edit-inspector-note",
            Self::DocumentSnippet => "user-edit-document-snippet",
        }
    }

    pub const fn path(self) -> &'static str {
        match self {
            Self::InspectorNote => {
                "grant-inspector-root/untrusted-inspector-panel/user-edit-inspector-note"
            }
            Self::DocumentSnippet => {
                "grant-inspector-root/untrusted-inspector-panel/user-edit-document-snippet"
            }
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::InspectorNote => "User note",
            Self::DocumentSnippet => "Document snippet",
        }
    }

    pub const fn rect(self) -> [f32; 4] {
        match self {
            Self::InspectorNote => [20.0, 232.0, 600.0, 30.0],
            Self::DocumentSnippet => [20.0, 268.0, 600.0, 30.0],
        }
    }
}

/// Fixed-capacity store for user edits. It lives in the session so renderer loss/restart cannot
/// discard user-authored content.
#[derive(Debug, Clone, PartialEq)]
pub struct EditStore {
    slots: [TinyText; MAX_EDITS],
}

impl EditStore {
    pub const fn new() -> Self {
        Self {
            slots: [TinyText::empty(); MAX_EDITS],
        }
    }

    pub fn get(&self, field: EditField) -> TinyText {
        self.slots[field.index()]
    }

    pub fn as_str(&self, field: EditField) -> &str {
        self.slots[field.index()].as_str()
    }

    pub fn set(&mut self, field: EditField, text: &str) -> Result<(), GraphicsError> {
        if text.len() > MAX_EDIT_BYTES {
            return Err(GraphicsError::EditTooLarge);
        }
        let mut value = TinyText::empty();
        value
            .write_str(text)
            .map_err(|_| GraphicsError::EditTooLarge)?;
        self.slots[field.index()] = value;
        Ok(())
    }
}

impl Default for EditStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Owned semantic node for CPU/simulated-accelerated parity and tolerance comparison.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SemanticNode {
    pub key: &'static str,
    pub path: &'static str,
    pub role: &'static str,
    pub label: TinyText,
    pub accessible_name: TinyText,
    pub text: TinyText,
    pub focusable: bool,
    pub focused: bool,
    pub bound_action: Option<&'static str>,
    pub rect: [f32; 4],
}

impl SemanticNode {
    fn from_element(element: SemanticElement) -> Self {
        Self {
            key: element.key,
            path: element.path,
            role: element.role,
            label: element.label,
            accessible_name: element.accessible_name,
            text: element.text,
            focusable: element.focusable,
            focused: element.focused,
            bound_action: element.bound_action,
            rect: element.rect,
        }
    }
}

/// Semantic output presented with a frame, including the canonical platform snapshot projection.
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticOutput {
    pub checkpoint: &'static str,
    pub time_ms: u64,
    pub platform_projection: String,
    pub nodes: Vec<SemanticNode>,
    pub protected_rect: [f32; 4],
}

/// One bounded Rune presentation frame: untrusted paint operations plus system semantics.
#[derive(Debug, Clone, PartialEq)]
pub struct RuneFrame {
    id: u64,
    ops: Vec<PaintOp>,
    semantics: SemanticOutput,
    protected: ProtectedSurface,
}

impl RuneFrame {
    /// Build the deterministic Rune grant-inspector frame from inspector state and durable edits.
    pub fn from_inspector(
        frame_id: u64,
        state: &InspectorState,
        edits: &EditStore,
        time_ms: u64,
    ) -> Result<Self, GraphicsError> {
        if frame_id == 0 {
            return Err(GraphicsError::InvalidFrameId);
        }
        let protected = ProtectedSurface::system();
        let elements = build_semantic_elements(state);
        let mut ops = Vec::new();
        let mut index = 0usize;
        while index < MAX_ELEMENTS {
            let element = elements[index];
            if !is_protected_element(element) {
                push_element_ops(&mut ops, element, state)?;
            }
            index += 1;
        }
        let mut field_index = 0usize;
        while field_index < EditField::ALL.len() {
            let field = EditField::ALL[field_index];
            let rect = field.rect();
            if rects_overlap(rect, PROTECTED_APPROVAL_RECT) {
                return Err(GraphicsError::ProtectedRegionOverlap);
            }
            push_op(
                &mut ops,
                PaintOp::Fill {
                    rect,
                    color: COLOR_EDIT_BOX,
                },
            )?;
            push_op(
                &mut ops,
                PaintOp::Border {
                    rect,
                    color: COLOR_BORDER,
                    thickness: 1,
                },
            )?;
            let text = edits.get(field);
            if !text.is_empty() {
                push_op(
                    &mut ops,
                    PaintOp::Text {
                        origin: [rect[0] + 8.0, rect[1] + 11.0],
                        text,
                        color: COLOR_TEXT_EDIT,
                    },
                )?;
            }
            field_index += 1;
        }

        validate_layout(&elements, ops.len()).map_err(|_| GraphicsError::SceneInvalid)?;
        if ops.len() > MAX_PAINT_OPS {
            return Err(GraphicsError::SceneLimitExceeded);
        }

        let mut nodes = Vec::with_capacity(MAX_ELEMENTS + MAX_EDITS);
        index = 0;
        while index < MAX_ELEMENTS {
            nodes.push(SemanticNode::from_element(elements[index]));
            index += 1;
        }
        field_index = 0;
        while field_index < EditField::ALL.len() {
            let field = EditField::ALL[field_index];
            let text = edits.get(field);
            nodes.push(SemanticNode {
                key: field.key(),
                path: field.path(),
                role: "text",
                label: text_with(field.label()),
                accessible_name: text,
                text,
                focusable: false,
                focused: false,
                bound_action: None,
                rect: field.rect(),
            });
            field_index += 1;
        }
        protected.validate_semantics(&nodes)?;

        let mut projection = String::new();
        write_snapshot_projection(state, SCENE_CHECKPOINT, time_ms, &mut projection);
        let semantics = SemanticOutput {
            checkpoint: SCENE_CHECKPOINT,
            time_ms,
            platform_projection: projection,
            nodes,
            protected_rect: protected.rect(),
        };
        let frame = Self {
            id: frame_id,
            ops,
            semantics,
            protected,
        };
        frame.validate()?;
        Ok(frame)
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn ops(&self) -> &[PaintOp] {
        &self.ops
    }

    pub fn semantics(&self) -> &SemanticOutput {
        &self.semantics
    }

    pub fn protected(&self) -> &ProtectedSurface {
        &self.protected
    }

    /// Add an untrusted paint operation for fixture/overlap testing. Rasterization always clips
    /// untrusted operations away from the protected band.
    pub fn push_op(&mut self, op: PaintOp) -> Result<(), GraphicsError> {
        push_op(&mut self.ops, op)
    }

    pub fn validate(&self) -> Result<(), GraphicsError> {
        if self.id == 0 {
            return Err(GraphicsError::InvalidFrameId);
        }
        if self.ops.len() > MAX_PAINT_OPS {
            return Err(GraphicsError::SceneLimitExceeded);
        }
        if self.semantics.protected_rect != self.protected.rect()
            || self.semantics.protected_rect != PROTECTED_APPROVAL_RECT
        {
            return Err(GraphicsError::ProtectedSurfaceDamaged);
        }
        if self.semantics.nodes.is_empty() || self.semantics.nodes.len() > 128 {
            return Err(GraphicsError::SceneInvalid);
        }
        self.protected.validate_semantics(&self.semantics.nodes)
    }
}

fn push_op(ops: &mut Vec<PaintOp>, op: PaintOp) -> Result<(), GraphicsError> {
    if ops.len() >= MAX_PAINT_OPS {
        return Err(GraphicsError::SceneLimitExceeded);
    }
    ops.push(op);
    Ok(())
}

fn text_with(value: &str) -> TinyText {
    let mut out = TinyText::empty();
    let _ = out.write_str(value);
    out
}

fn is_protected_element(element: SemanticElement) -> bool {
    element
        .path
        .starts_with("grant-inspector-root/protected-approval-region")
}

fn push_element_ops(
    ops: &mut Vec<PaintOp>,
    element: SemanticElement,
    state: &InspectorState,
) -> Result<(), GraphicsError> {
    let rect = element.rect;
    match element.role {
        "group" => {
            if element.key == ROOT_KEY {
                push_op(
                    ops,
                    PaintOp::Fill {
                        rect,
                        color: COLOR_BACKGROUND,
                    },
                )?;
            } else if element.key == CONTENT_AREA_KEY {
                push_op(
                    ops,
                    PaintOp::Fill {
                        rect,
                        color: COLOR_PANEL,
                    },
                )?;
                push_op(
                    ops,
                    PaintOp::Border {
                        rect,
                        color: COLOR_BORDER,
                        thickness: 1,
                    },
                )?;
            } else if element.key == "header-bar" {
                push_op(
                    ops,
                    PaintOp::Fill {
                        rect,
                        color: COLOR_HEADER,
                    },
                )?;
            } else if element.key == "status-panel" {
                push_op(
                    ops,
                    PaintOp::Fill {
                        rect,
                        color: COLOR_STATUS_PANEL,
                    },
                )?;
                push_op(
                    ops,
                    PaintOp::Border {
                        rect,
                        color: COLOR_BORDER,
                        thickness: 1,
                    },
                )?;
            } else if element.key == "actions-row" {
                push_op(
                    ops,
                    PaintOp::Fill {
                        rect,
                        color: COLOR_ACTIONS,
                    },
                )?;
            }
        }
        "status" => {
            if element.key == GRANT_BADGE_KEY {
                push_op(
                    ops,
                    PaintOp::Image {
                        rect,
                        pattern: ImagePattern::GrantBadge,
                    },
                )?;
            } else if !element.text.is_empty() {
                let color = if element.key == LAST_OUTCOME_KEY && state.last_rejection.is_some() {
                    COLOR_REJECTION_TEXT
                } else {
                    COLOR_TEXT
                };
                push_op(
                    ops,
                    PaintOp::Text {
                        origin: [rect[0] + 2.0, rect[1] + 4.0],
                        text: element.text,
                        color,
                    },
                )?;
            }
        }
        "text" => {
            if !element.text.is_empty() {
                push_op(
                    ops,
                    PaintOp::Text {
                        origin: [rect[0] + 2.0, rect[1] + 4.0],
                        text: element.text,
                        color: COLOR_TEXT,
                    },
                )?;
            }
        }
        "button" => {
            let base = if element.key == READ_DOCUMENT_KEY {
                COLOR_BUTTON_READ
            } else if element.key == INCREMENT_COUNTER_KEY {
                COLOR_BUTTON_INCREMENT
            } else {
                COLOR_ACTION_BUTTON
            };
            push_op(ops, PaintOp::Fill { rect, color: base })?;
            let border = if element.focused {
                COLOR_BUTTON_FOCUS
            } else {
                COLOR_BORDER
            };
            push_op(
                ops,
                PaintOp::Border {
                    rect,
                    color: border,
                    thickness: if element.focused { 2 } else { 1 },
                },
            )?;
        }
        _ => {}
    }
    Ok(())
}

const COLOR_ACTION_BUTTON: Color = Color::rgb(58, 66, 84);
const COLOR_REJECTION_TEXT: Color = Color::rgb(246, 160, 148);
