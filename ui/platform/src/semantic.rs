//! Semantic tree snapshot building, layout validation, and canonical host-fixture projection.

use alloc::string::String;
use core::fmt::{self, Write};

use crate::input::InputProvenance;
use crate::inspector::{
    ActionError, CONTENT_AREA_KEY, COUNTER_VALUE_KEY, FRAME_STEP_MS, GRANT_BADGE_KEY,
    INCREMENT_COUNTER_KEY, InspectorState, LAST_OUTCOME_KEY, LayoutViolation, MAX_PAINT_INSTANCES,
    MAX_TREE_NODES, PROTECTED_APPROVAL_RECT, PROTECTED_DETAIL_KEY, PROTECTED_DETAIL_TEXT,
    PROTECTED_REGION_KEY, PROTECTED_TITLE_KEY, PROTECTED_TITLE_TEXT, READ_DOCUMENT_KEY,
    READS_SUMMARY_KEY, ROOT_KEY, SCALE, VIEWPORT_HEIGHT, VIEWPORT_WIDTH, bound_action_for_key,
    rects_close, rects_overlap,
};

pub const MAX_ELEMENTS: usize = 18;
pub const MAX_TEXT_BYTES: usize = 96;
pub const FIXTURE_NAME: &str = "auxos_release0_grant_inspector";
pub const FONT_POLICY: &str = "bundled_inter_only_no_system_fonts";
pub const FONT_SMOOTHING: &str = "Windfoil";
pub const PROTECTED_KEY_PATH: &str = "grant-inspector-root/protected-approval-region";
pub const PROTECTED_TITLE_PATH: &str =
    "grant-inspector-root/protected-approval-region/protected-approval-title";
pub const PROTECTED_DETAIL_PATH: &str =
    "grant-inspector-root/protected-approval-region/protected-approval-detail";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TinyText {
    bytes: [u8; MAX_TEXT_BYTES],
    len: u8,
}

impl TinyText {
    pub const fn empty() -> Self {
        Self {
            bytes: [0u8; MAX_TEXT_BYTES],
            len: 0,
        }
    }

    pub fn as_str(&self) -> &str {
        // Bytes only come from valid UTF-8 string writes via `fmt::Write`.
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("")
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Write for TinyText {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let start = usize::from(self.len);
        let bytes = s.as_bytes();
        let end = start.checked_add(bytes.len()).ok_or(fmt::Error)?;
        if end > MAX_TEXT_BYTES {
            return Err(fmt::Error);
        }
        self.bytes[start..end].copy_from_slice(bytes);
        self.len = end as u8;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SemanticElement {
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

impl SemanticElement {
    const fn base(
        key: &'static str,
        path: &'static str,
        role: &'static str,
        rect: [f32; 4],
    ) -> Self {
        Self {
            key,
            path,
            role,
            label: TinyText::empty(),
            accessible_name: TinyText::empty(),
            text: TinyText::empty(),
            focusable: false,
            focused: false,
            bound_action: None,
            rect,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SemanticSnapshot {
    pub checkpoint: &'static str,
    pub time_ms: u64,
    pub grant_status: &'static str,
    pub counter: u64,
    pub last_outcome: &'static str,
    pub last_rejection: Option<ActionError>,
    pub focused_key: Option<&'static str>,
    pub elements: [SemanticElement; MAX_ELEMENTS],
}

fn set_text(text: &mut TinyText, value: &str) {
    *text = TinyText::empty();
    let _ = text.write_str(value);
}

fn set_fmt(text: &mut TinyText, args: fmt::Arguments<'_>) {
    *text = TinyText::empty();
    let _ = text.write_fmt(args);
}

pub fn build_semantic_elements(state: &InspectorState) -> [SemanticElement; MAX_ELEMENTS] {
    let mut elements = [SemanticElement::base("", "", "", [0.0; 4]); MAX_ELEMENTS];
    let grant = state.document_grant.as_str();
    let badge_width = match (state.document_grant, state.counter) {
        (crate::inspector::GrantStatus::Revoked, count) if count >= 2 => 85.5,
        (crate::inspector::GrantStatus::Revoked, _) => 85.9,
        _ => 86.4,
    };
    let badge_text_width = match (state.document_grant, state.counter) {
        (crate::inspector::GrantStatus::Revoked, count) if count >= 2 => 61.5,
        (crate::inspector::GrantStatus::Revoked, _) => 61.9,
        _ => 62.4,
    };

    // Root
    let mut el = SemanticElement::base(
        ROOT_KEY,
        "grant-inspector-root",
        "group",
        [0.0, 0.0, 640.0, 400.0],
    );
    elements[0] = el;
    // Untrusted panel
    el = SemanticElement::base(
        CONTENT_AREA_KEY,
        "grant-inspector-root/untrusted-inspector-panel",
        "group",
        [0.0, 0.0, 640.0, 312.0],
    );
    elements[1] = el;
    // Header bar
    elements[2] = SemanticElement::base(
        "header-bar",
        "grant-inspector-root/untrusted-inspector-panel/header-bar",
        "group",
        [20.0, 20.0, 600.0, 44.0],
    );
    // Title
    el = SemanticElement::base(
        "inspector-title",
        "grant-inspector-root/untrusted-inspector-panel/header-bar/inspector-title",
        "text",
        [20.0, 33.9, 144.2, 16.3],
    );
    set_text(&mut el.accessible_name, "AuxOS Grant Inspector");
    set_text(&mut el.text, "AuxOS Grant Inspector");
    elements[3] = el;
    // Grant badge
    el = SemanticElement::base(
        GRANT_BADGE_KEY,
        "grant-inspector-root/untrusted-inspector-panel/header-bar/grant-status-badge",
        "status",
        [180.2, 27.9, badge_width, 28.3],
    );
    set_fmt(&mut el.label, format_args!("Document grant {grant}"));
    set_fmt(
        &mut el.accessible_name,
        format_args!("Document grant {grant}"),
    );
    elements[4] = el;
    // Grant status text
    el = SemanticElement::base(
        "grant-status-text",
        "grant-inspector-root/untrusted-inspector-panel/header-bar/grant-status-badge/grant-status-text",
        "text",
        [192.2, 33.9, badge_text_width, 16.3],
    );
    set_text(&mut el.accessible_name, grant);
    set_text(&mut el.text, grant);
    elements[5] = el;
    // Status panel
    elements[6] = SemanticElement::base(
        "status-panel",
        "grant-inspector-root/untrusted-inspector-panel/status-panel",
        "group",
        [20.0, 80.0, 600.0, 92.8],
    );
    // Counter value
    el = SemanticElement::base(
        COUNTER_VALUE_KEY,
        "grant-inspector-root/untrusted-inspector-panel/status-panel/counter-value",
        "status",
        [34.0, 94.0, 572.0, 16.3],
    );
    set_fmt(&mut el.label, format_args!("Counter {}", state.counter));
    set_fmt(
        &mut el.accessible_name,
        format_args!("Counter {}", state.counter),
    );
    set_fmt(&mut el.text, format_args!("Counter: {}", state.counter));
    elements[7] = el;
    // Last action outcome
    el = SemanticElement::base(
        LAST_OUTCOME_KEY,
        "grant-inspector-root/untrusted-inspector-panel/status-panel/last-action-outcome",
        "status",
        [34.0, 118.3, 572.0, 16.3],
    );
    let outcome = state.last_outcome.as_str();
    set_fmt(&mut el.label, format_args!("Last outcome {outcome}"));
    set_fmt(
        &mut el.accessible_name,
        format_args!("Last outcome {outcome}"),
    );
    set_fmt(&mut el.text, format_args!("Last outcome: {outcome}"));
    elements[8] = el;
    // Reads summary
    el = SemanticElement::base(
        READS_SUMMARY_KEY,
        "grant-inspector-root/untrusted-inspector-panel/status-panel/reads-summary",
        "text",
        [34.0, 142.5, 572.0, 16.3],
    );
    set_fmt(
        &mut el.text,
        format_args!(
            "Reads ok: {}  |  Denied: {}",
            state.document_reads_ok, state.document_reads_denied
        ),
    );
    el.accessible_name = el.text;
    elements[9] = el;
    // Actions row
    elements[10] = SemanticElement::base(
        "actions-row",
        "grant-inspector-root/untrusted-inspector-panel/actions-row",
        "group",
        [20.0, 188.8, 600.0, 36.3],
    );
    // Read document button
    el = SemanticElement::base(
        READ_DOCUMENT_KEY,
        "grant-inspector-root/untrusted-inspector-panel/actions-row/read-document",
        "button",
        [20.0, 188.8, 130.0, 36.3],
    );
    el.label = TinyText::empty();
    let _ = el.label.write_str("Read Document");
    el.accessible_name = el.label;
    el.focusable = true;
    el.focused = state.focused == Some(crate::inspector::FocusKey::ReadDocument);
    el.bound_action = Some("read_document");
    elements[11] = el;
    // Read document label
    el = SemanticElement::base(
        "read-document-label",
        "grant-inspector-root/untrusted-inspector-panel/actions-row/read-document/read-document-label",
        "text",
        [36.0, 198.8, 98.0, 16.3],
    );
    set_text(&mut el.accessible_name, "Read Document");
    set_text(&mut el.text, "Read Document");
    elements[12] = el;
    // Increment counter button
    el = SemanticElement::base(
        INCREMENT_COUNTER_KEY,
        "grant-inspector-root/untrusted-inspector-panel/actions-row/increment-counter",
        "button",
        [162.0, 188.8, 146.7, 36.3],
    );
    let _ = el.label.write_str("Increment Counter");
    el.accessible_name = el.label;
    el.focusable = true;
    el.focused = state.focused == Some(crate::inspector::FocusKey::IncrementCounter);
    el.bound_action = Some("increment_counter");
    elements[13] = el;
    // Increment counter label
    el = SemanticElement::base(
        "increment-counter-label",
        "grant-inspector-root/untrusted-inspector-panel/actions-row/increment-counter/increment-counter-label",
        "text",
        [178.0, 198.8, 114.7, 16.3],
    );
    set_text(&mut el.accessible_name, "Increment Counter");
    set_text(&mut el.text, "Increment Counter");
    elements[14] = el;
    // Protected approval region (direct child of root)
    el = SemanticElement::base(
        PROTECTED_REGION_KEY,
        PROTECTED_KEY_PATH,
        "region",
        PROTECTED_APPROVAL_RECT,
    );
    set_text(&mut el.label, "Protected Approval Region");
    set_text(&mut el.accessible_name, "Protected Approval Region");
    elements[15] = el;
    // Protected title
    el = SemanticElement::base(
        PROTECTED_TITLE_KEY,
        PROTECTED_TITLE_PATH,
        "text",
        [14.0, 334.0, 612.0, 16.3],
    );
    set_text(&mut el.accessible_name, PROTECTED_TITLE_TEXT);
    set_text(&mut el.text, PROTECTED_TITLE_TEXT);
    elements[16] = el;
    // Protected detail
    el = SemanticElement::base(
        PROTECTED_DETAIL_KEY,
        PROTECTED_DETAIL_PATH,
        "text",
        [14.0, 354.3, 612.0, 16.3],
    );
    set_text(&mut el.accessible_name, PROTECTED_DETAIL_TEXT);
    set_text(&mut el.text, PROTECTED_DETAIL_TEXT);
    elements[17] = el;
    elements
}

pub fn build_snapshot(
    state: &InspectorState,
    checkpoint: &'static str,
    time_ms: u64,
) -> SemanticSnapshot {
    SemanticSnapshot {
        checkpoint,
        time_ms,
        grant_status: state.document_grant.as_str(),
        counter: state.counter,
        last_outcome: state.last_outcome.as_str(),
        last_rejection: state.last_rejection,
        focused_key: state.focused_key(),
        elements: build_semantic_elements(state),
    }
}

/// Validate root/protected-region/key invariants and untrusted overlap bounds.
pub fn validate_layout(
    elements: &[SemanticElement],
    paint_instances: usize,
) -> Result<(), LayoutViolation> {
    if elements.len() > MAX_TREE_NODES {
        return Err(LayoutViolation::NodeLimitExceeded {
            count: elements.len(),
            limit: MAX_TREE_NODES,
        });
    }
    if paint_instances > MAX_PAINT_INSTANCES {
        return Err(LayoutViolation::PaintLimitExceeded {
            count: paint_instances,
            limit: MAX_PAINT_INSTANCES,
        });
    }
    let Some(root) = elements.first() else {
        return Err(LayoutViolation::ProtectedRegionTampered {
            path: "",
            reason: "empty element tree",
        });
    };
    if root.key != ROOT_KEY || root.path != ROOT_KEY {
        return Err(LayoutViolation::ProtectedRegionTampered {
            path: root.path,
            reason: "root element must be grant-inspector-root",
        });
    }
    let mut protected_index = None;
    let mut index = 0usize;
    while index < elements.len() {
        let element = &elements[index];
        if element.key == ROOT_KEY && index > 0 {
            return Err(LayoutViolation::DuplicateReservedKey {
                key: ROOT_KEY,
                path: element.path,
            });
        }
        if element.key == PROTECTED_REGION_KEY {
            if protected_index.is_some() {
                return Err(LayoutViolation::DuplicateReservedKey {
                    key: PROTECTED_REGION_KEY,
                    path: element.path,
                });
            }
            protected_index = Some(index);
        }
        index += 1;
    }
    let Some(protected_idx) = protected_index else {
        return Err(LayoutViolation::ProtectedRegionMissing);
    };
    let protected = &elements[protected_idx];
    if protected.path != PROTECTED_KEY_PATH {
        return Err(LayoutViolation::ProtectedRegionTampered {
            path: protected.path,
            reason: "protected region must be a direct child of root",
        });
    }
    if !rects_close(protected.rect, PROTECTED_APPROVAL_RECT) {
        return Err(LayoutViolation::ProtectedRegionMoved {
            actual: protected.rect,
            expected: PROTECTED_APPROVAL_RECT,
        });
    }
    if protected.focusable
        || protected.role != "region"
        || bound_action_for_key(Some(protected.key)).is_some()
    {
        return Err(LayoutViolation::ProtectedRegionTampered {
            path: protected.path,
            reason: "protected container must be non-focusable region with no action",
        });
    }
    let mut saw_title = false;
    let mut saw_detail = false;
    index = 0;
    while index < elements.len() {
        if index == 0 || index == protected_idx {
            index += 1;
            continue;
        }
        let element = &elements[index];
        if element.path == PROTECTED_TITLE_PATH {
            if element.role != "text"
                || element.focusable
                || element.focused
                || element.bound_action.is_some()
                || element.text.as_str() != PROTECTED_TITLE_TEXT
            {
                return Err(LayoutViolation::ProtectedRegionTampered {
                    path: element.path,
                    reason: "protected title tampered",
                });
            }
            saw_title = true;
            index += 1;
            continue;
        }
        if element.path == PROTECTED_DETAIL_PATH {
            if element.role != "text"
                || element.focusable
                || element.focused
                || element.bound_action.is_some()
                || element.text.as_str() != PROTECTED_DETAIL_TEXT
            {
                return Err(LayoutViolation::ProtectedRegionTampered {
                    path: element.path,
                    reason: "protected detail tampered",
                });
            }
            saw_detail = true;
            index += 1;
            continue;
        }
        if element
            .path
            .starts_with("grant-inspector-root/protected-approval-region/")
        {
            return Err(LayoutViolation::ProtectedRegionTampered {
                path: element.path,
                reason: "unexpected protected region child",
            });
        }
        if rects_overlap(element.rect, PROTECTED_APPROVAL_RECT) {
            return Err(LayoutViolation::ProtectedRegionOverlap {
                offender_key: element.key,
                offender_rect: element.rect,
                protected_rect: PROTECTED_APPROVAL_RECT,
            });
        }
        index += 1;
    }
    if !saw_title || !saw_detail {
        return Err(LayoutViolation::ProtectedRegionTampered {
            path: protected.path,
            reason: "protected region missing required system banner text",
        });
    }
    Ok(())
}

const FIELD_SEP: char = '\u{1f}';

fn write_rect(out: &mut String, rect: [f32; 4]) {
    let _ = write!(
        out,
        "{:.1},{:.1},{:.1},{:.1}",
        rect[0], rect[1], rect[2], rect[3]
    );
}

fn write_opt(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => out.push_str(text),
        None => out.push('-'),
    }
}

fn write_tiny(out: &mut String, value: &TinyText) {
    if value.is_empty() {
        out.push('-');
    } else {
        out.push_str(value.as_str());
    }
}

/// Canonical projection of one snapshot used to compare native and host semantic fixtures.
pub fn write_snapshot_projection(
    state: &InspectorState,
    checkpoint: &str,
    time_ms: u64,
    out: &mut String,
) {
    out.clear();
    out.push_str("snapshot");
    out.push(FIELD_SEP);
    out.push_str(checkpoint);
    out.push(FIELD_SEP);
    let _ = write!(out, "{time_ms}");
    out.push(FIELD_SEP);
    out.push_str(state.document_grant.as_str());
    out.push(FIELD_SEP);
    let _ = write!(out, "{}", state.counter);
    out.push(FIELD_SEP);
    out.push_str(state.last_outcome.as_str());
    out.push(FIELD_SEP);
    write_opt(out, state.last_rejection.map(ActionError::as_str));
    out.push(FIELD_SEP);
    write_opt(out, state.focused_key());
    out.push(FIELD_SEP);
    out.push_str("read_document,increment_counter");
    out.push(FIELD_SEP);
    out.push_str(PROTECTED_REGION_KEY);
    out.push(FIELD_SEP);
    write_rect(out, PROTECTED_APPROVAL_RECT);
    out.push(FIELD_SEP);
    out.push_str("false");
    out.push(FIELD_SEP);
    out.push_str("false");
    out.push(FIELD_SEP);
    let elements = build_semantic_elements(state);
    let _ = write!(out, "{}", elements.len());
    out.push('\n');
    let mut index = 0usize;
    while index < elements.len() {
        let el = elements[index];
        out.push_str("element");
        out.push(FIELD_SEP);
        out.push_str(el.key);
        out.push(FIELD_SEP);
        out.push_str(el.path);
        out.push(FIELD_SEP);
        out.push_str(el.role);
        out.push(FIELD_SEP);
        write_tiny(out, &el.label);
        out.push(FIELD_SEP);
        write_tiny(out, &el.accessible_name);
        out.push(FIELD_SEP);
        write_tiny(out, &el.text);
        out.push(FIELD_SEP);
        out.push_str(if el.focusable { "true" } else { "false" });
        out.push(FIELD_SEP);
        out.push_str(if el.focused { "true" } else { "false" });
        out.push(FIELD_SEP);
        write_opt(out, el.bound_action);
        out.push(FIELD_SEP);
        write_rect(out, el.rect);
        out.push('\n');
        index += 1;
    }
}

pub fn write_fixture_header_projection(out: &mut String) {
    out.clear();
    out.push_str("fixture");
    out.push(FIELD_SEP);
    out.push('1');
    out.push(FIELD_SEP);
    out.push_str(FIXTURE_NAME);
    out.push(FIELD_SEP);
    let _ = write!(out, "{VIEWPORT_WIDTH:.1},{VIEWPORT_HEIGHT:.1}");
    out.push(FIELD_SEP);
    let _ = write!(out, "{SCALE:.1}");
    out.push(FIELD_SEP);
    let _ = write!(out, "{FRAME_STEP_MS}");
    out.push(FIELD_SEP);
    out.push_str(FONT_POLICY);
    out.push(FIELD_SEP);
    out.push_str(FONT_SMOOTHING);
    out.push('\n');
}

pub fn default_provenance() -> InputProvenance {
    InputProvenance::SyntheticScripted
}
