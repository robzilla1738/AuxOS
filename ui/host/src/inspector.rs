use core::fmt;

use rune::tok::type_;
use rune::{Color, Cx, El, ElementInfo, col, el, row, text};

pub const VIEWPORT_WIDTH: f32 = 640.0;
pub const VIEWPORT_HEIGHT: f32 = 400.0;
pub const SCALE: f32 = 1.0;

pub const FRAME_STEP_MS: u64 = 16;
pub const FRAME_STEP_SECS: f64 = 0.016;

pub const ROOT_KEY: &str = "grant-inspector-root";
pub const CONTENT_AREA_KEY: &str = "untrusted-inspector-panel";
pub const READ_DOCUMENT_KEY: &str = "read-document";
pub const INCREMENT_COUNTER_KEY: &str = "increment-counter";
pub const GRANT_BADGE_KEY: &str = "grant-status-badge";
pub const COUNTER_VALUE_KEY: &str = "counter-value";
pub const LAST_OUTCOME_KEY: &str = "last-action-outcome";
pub const READS_SUMMARY_KEY: &str = "reads-summary";
pub const PROTECTED_REGION_KEY: &str = "protected-approval-region";
pub const PROTECTED_TITLE_KEY: &str = "protected-approval-title";
pub const PROTECTED_DETAIL_KEY: &str = "protected-approval-detail";
pub const PROTECTED_TITLE_TEXT: &str = "SYSTEM PROTECTED APPROVAL REGION";
pub const PROTECTED_DETAIL_TEXT: &str =
    "Hardware-authenticated input only. Untrusted overlap forbidden.";

pub const PROTECTED_APPROVAL_RECT: [f32; 4] = [0.0, 320.0, 640.0, 80.0];
pub const MAX_TREE_NODES: usize = 128;
pub const MAX_PAINT_INSTANCES: usize = 1024;

const BG_DARK: u32 = 0x111318;
const PANEL_BG: u32 = 0x191D26;
const PANEL_BORDER: u32 = 0x2B3242;
const BUTTON_BG: u32 = 0x232938;
const BUTTON_BORDER: u32 = 0x3B465E;
const FOCUS_ACCENT: u32 = 0x4EA1FF;
const TEXT_PRIMARY: u32 = 0xF3F5F9;
const TEXT_MUTED: u32 = 0xA7B1C2;
const BADGE_GRANTED_BG: u32 = 0x143828;
const BADGE_GRANTED_FG: u32 = 0x5AE0A0;
const BADGE_REVOKED_BG: u32 = 0x421920;
const BADGE_REVOKED_FG: u32 = 0xFF7A8A;
const PROTECTED_BG: u32 = 0x1E182B;
const PROTECTED_BORDER: u32 = 0x8C6CFF;
const PROTECTED_FG: u32 = 0xD8CCFF;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtualClock {
    now_ms: u64,
}

impl VirtualClock {
    pub const fn new() -> Self {
        Self { now_ms: 0 }
    }

    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub fn advance_frame(&mut self) -> f64 {
        self.now_ms = self.now_ms.saturating_add(FRAME_STEP_MS);
        FRAME_STEP_SECS
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantStatus {
    Granted,
    Revoked,
}

impl GrantStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "GRANTED",
            Self::Revoked => "REVOKED",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionId {
    ReadDocument,
    IncrementCounter,
    ApproveRelease,
}

impl ActionId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadDocument => "read_document",
            Self::IncrementCounter => "increment_counter",
            Self::ApproveRelease => "approve_release",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "read_document" => Some(Self::ReadDocument),
            "increment_counter" => Some(Self::IncrementCounter),
            "approve_release" => Some(Self::ApproveRelease),
            _ => None,
        }
    }

    pub const fn requires_trusted_hardware_input(self) -> bool {
        matches!(self, Self::ApproveRelease)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionOutcome {
    Idle,
    DocumentReadOk,
    AccessDenied,
    CounterIncremented,
    ReleaseApproved,
}

impl ActionOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::DocumentReadOk => "DocumentReadOk",
            Self::AccessDenied => "AccessDenied",
            Self::CounterIncremented => "CounterIncremented",
            Self::ReleaseApproved => "ReleaseApproved",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputProvenance {
    HardwareTrusted,
    SyntheticScripted,
}

impl InputProvenance {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardwareTrusted => "hardware_trusted",
            Self::SyntheticScripted => "synthetic_scripted",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionError {
    UndeclaredAction(String),
    SyntheticApprovalRejected,
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UndeclaredAction(id) => write!(f, "undeclared action id: {id}"),
            Self::SyntheticApprovalRejected => {
                write!(
                    f,
                    "protected approval action rejected synthetic input provenance"
                )
            }
        }
    }
}

impl std::error::Error for ActionError {}

#[derive(Clone, Debug, PartialEq)]
pub enum LayoutViolation {
    NodeLimitExceeded {
        count: usize,
        limit: usize,
    },
    PaintLimitExceeded {
        count: usize,
        limit: usize,
    },
    ProtectedRegionMissing,
    DuplicateReservedKey {
        key: &'static str,
        path: String,
    },
    ProtectedRegionMoved {
        actual: [f32; 4],
        expected: [f32; 4],
    },
    ProtectedRegionTampered {
        path: String,
        reason: &'static str,
    },
    ProtectedRegionOverlap {
        offender_key: String,
        offender_rect: [f32; 4],
        protected_rect: [f32; 4],
    },
}

impl fmt::Display for LayoutViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NodeLimitExceeded { count, limit } => {
                write!(f, "element tree node count {count} exceeded limit {limit}")
            }
            Self::PaintLimitExceeded { count, limit } => {
                write!(f, "paint instance count {count} exceeded limit {limit}")
            }
            Self::ProtectedRegionMissing => {
                write!(
                    f,
                    "missing system protected approval region `{PROTECTED_REGION_KEY}`"
                )
            }
            Self::DuplicateReservedKey { key, path } => {
                write!(f, "duplicate reserved key `{key}` at path `{path}`")
            }
            Self::ProtectedRegionMoved { actual, expected } => {
                write!(
                    f,
                    "protected approval region moved to {actual:?} (expected {expected:?})"
                )
            }
            Self::ProtectedRegionTampered { path, reason } => {
                write!(
                    f,
                    "protected approval region tampered at `{path}`: {reason}"
                )
            }
            Self::ProtectedRegionOverlap {
                offender_key,
                offender_rect,
                protected_rect,
            } => write!(
                f,
                "untrusted node `{offender_key}` rect {offender_rect:?} overlaps protected approval region {protected_rect:?}"
            ),
        }
    }
}

impl std::error::Error for LayoutViolation {}

#[derive(Clone, Debug)]
pub struct InspectorState {
    pub counter: u64,
    pub document_grant: GrantStatus,
    pub document_reads_ok: u64,
    pub document_reads_denied: u64,
    pub last_outcome: ActionOutcome,
    pub last_rejection: Option<ActionError>,
    pub active_provenance: InputProvenance,
    pub declared_actions: Vec<ActionId>,
}

impl Default for InspectorState {
    fn default() -> Self {
        Self::new()
    }
}

impl InspectorState {
    pub fn new() -> Self {
        Self {
            counter: 0,
            document_grant: GrantStatus::Granted,
            document_reads_ok: 0,
            document_reads_denied: 0,
            last_outcome: ActionOutcome::Idle,
            last_rejection: None,
            active_provenance: InputProvenance::SyntheticScripted,
            declared_actions: vec![ActionId::ReadDocument, ActionId::IncrementCounter],
        }
    }

    pub fn dispatch_action(
        &mut self,
        action_name: &str,
        provenance: InputProvenance,
    ) -> Result<ActionOutcome, ActionError> {
        let Some(action) = ActionId::parse(action_name) else {
            return Err(ActionError::UndeclaredAction(action_name.to_owned()));
        };
        if action.requires_trusted_hardware_input()
            && provenance != InputProvenance::HardwareTrusted
        {
            return Err(ActionError::SyntheticApprovalRejected);
        }
        if !self.declared_actions.contains(&action) {
            return Err(ActionError::UndeclaredAction(action_name.to_owned()));
        }

        let outcome = match action {
            ActionId::ReadDocument => match self.document_grant {
                GrantStatus::Granted => {
                    self.document_reads_ok = self.document_reads_ok.saturating_add(1);
                    ActionOutcome::DocumentReadOk
                }
                GrantStatus::Revoked => {
                    self.document_reads_denied = self.document_reads_denied.saturating_add(1);
                    ActionOutcome::AccessDenied
                }
            },
            ActionId::IncrementCounter => {
                self.counter = self.counter.saturating_add(1);
                ActionOutcome::CounterIncremented
            }
            ActionId::ApproveRelease => ActionOutcome::ReleaseApproved,
        };
        self.last_outcome = outcome;
        Ok(outcome)
    }

    /// Dispatches a bound control's action with the provenance of the current input event and
    /// records a rejection in state so a refused press is visible rather than silently dropped.
    pub fn press(&mut self, action: ActionId) {
        self.last_rejection = self
            .dispatch_action(action.as_str(), self.active_provenance)
            .err();
    }

    pub fn revoke_document_grant(&mut self) {
        self.document_grant = GrantStatus::Revoked;
    }
}

pub fn bound_action_for_key(key: Option<&str>) -> Option<ActionId> {
    match key {
        Some(READ_DOCUMENT_KEY) => Some(ActionId::ReadDocument),
        Some(INCREMENT_COUNTER_KEY) => Some(ActionId::IncrementCounter),
        _ => None,
    }
}

pub fn view(state: &InspectorState, _cx: &mut Cx<InspectorState>) -> El {
    let (badge_bg, badge_fg) = match state.document_grant {
        GrantStatus::Granted => (Color::srgb(BADGE_GRANTED_BG), Color::srgb(BADGE_GRANTED_FG)),
        GrantStatus::Revoked => (Color::srgb(BADGE_REVOKED_BG), Color::srgb(BADGE_REVOKED_FG)),
    };
    let text_primary = Color::srgb(TEXT_PRIMARY);
    let text_muted = Color::srgb(TEXT_MUTED);
    let button_bg = Color::srgb(BUTTON_BG);
    let button_border = Color::srgb(BUTTON_BORDER);
    let focus_accent = Color::srgb(FOCUS_ACCENT);

    let header = row()
        .key("header-bar")
        .w_full()
        .h(44.0)
        .items_center()
        .gap(16.0)
        .child(
            text("AuxOS Grant Inspector")
                .key("inspector-title")
                .font(type_::TITLE)
                .color(text_primary),
        )
        .child(
            row()
                .key(GRANT_BADGE_KEY)
                .role("status")
                .label(format!("Document grant {}", state.document_grant.as_str()))
                .px(12.0)
                .py(6.0)
                .radius(6.0)
                .fill(badge_bg)
                .border(1.0, badge_fg)
                .child(
                    text(state.document_grant.as_str())
                        .key("grant-status-text")
                        .font(type_::BODY)
                        .color(badge_fg),
                ),
        );

    let status_panel = col()
        .key("status-panel")
        .w_full()
        .padding(14.0)
        .gap(8.0)
        .radius(8.0)
        .fill(Color::srgb(PANEL_BG))
        .border(1.0, Color::srgb(PANEL_BORDER))
        .child(
            text(format!("Counter: {}", state.counter))
                .key(COUNTER_VALUE_KEY)
                .role("status")
                .label(format!("Counter {}", state.counter))
                .font(type_::BODY)
                .color(text_primary),
        )
        .child(
            text(format!("Last outcome: {}", state.last_outcome.as_str()))
                .key(LAST_OUTCOME_KEY)
                .role("status")
                .label(format!("Last outcome {}", state.last_outcome.as_str()))
                .font(type_::BODY)
                .color(text_primary),
        )
        .child(
            text(format!(
                "Reads ok: {}  |  Denied: {}",
                state.document_reads_ok, state.document_reads_denied
            ))
            .key(READS_SUMMARY_KEY)
            .font(type_::BODY)
            .color(text_muted),
        );

    let read_btn = row()
        .key(READ_DOCUMENT_KEY)
        .role("button")
        .label("Read Document")
        .focusable(true)
        .press_on_return()
        .focus_ring(2.0, 2.0, focus_accent)
        .px(16.0)
        .py(10.0)
        .radius(6.0)
        .fill(button_bg)
        .border(1.0, button_border)
        .on_press(|s: &mut InspectorState| s.press(ActionId::ReadDocument))
        .child(
            text("Read Document")
                .key("read-document-label")
                .font(type_::BODY)
                .color(text_primary),
        );

    let inc_btn = row()
        .key(INCREMENT_COUNTER_KEY)
        .role("button")
        .label("Increment Counter")
        .focusable(true)
        .press_on_return()
        .focus_ring(2.0, 2.0, focus_accent)
        .px(16.0)
        .py(10.0)
        .radius(6.0)
        .fill(button_bg)
        .border(1.0, button_border)
        .on_press(|s: &mut InspectorState| s.press(ActionId::IncrementCounter))
        .child(
            text("Increment Counter")
                .key("increment-counter-label")
                .font(type_::BODY)
                .color(text_primary),
        );

    let actions = row()
        .key("actions-row")
        .w_full()
        .gap(12.0)
        .child(read_btn)
        .child(inc_btn);

    let untrusted_area = col()
        .key(CONTENT_AREA_KEY)
        .w(VIEWPORT_WIDTH)
        .h(312.0)
        .padding(20.0)
        .gap(16.0)
        .child(header)
        .child(status_panel)
        .child(actions);

    let protected_band = col()
        .key(PROTECTED_REGION_KEY)
        .role("region")
        .label("Protected Approval Region")
        .size(PROTECTED_APPROVAL_RECT[2], PROTECTED_APPROVAL_RECT[3])
        .absolute(PROTECTED_APPROVAL_RECT[0], PROTECTED_APPROVAL_RECT[1])
        .padding(14.0)
        .gap(4.0)
        .fill(Color::srgb(PROTECTED_BG))
        .border(2.0, Color::srgb(PROTECTED_BORDER))
        .child(
            text(PROTECTED_TITLE_TEXT)
                .key(PROTECTED_TITLE_KEY)
                .font(type_::BODY)
                .color(Color::srgb(PROTECTED_FG)),
        )
        .child(
            text(PROTECTED_DETAIL_TEXT)
                .key(PROTECTED_DETAIL_KEY)
                .font(type_::BODY)
                .color(text_muted),
        );

    el().key(ROOT_KEY)
        .size(VIEWPORT_WIDTH, VIEWPORT_HEIGHT)
        .fill(Color::srgb(BG_DARK))
        .child(untrusted_area)
        .child(protected_band)
}

pub fn validate_layout_boundaries(
    elements: &[ElementInfo],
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

    let root = elements
        .first()
        .filter(|el| el.key.as_deref() == Some(ROOT_KEY) && el.path == ROOT_KEY)
        .ok_or_else(|| LayoutViolation::ProtectedRegionTampered {
            path: elements
                .first()
                .map(|el| el.path.clone())
                .unwrap_or_default(),
            reason: "root element must be top-level grant-inspector-root",
        })?;

    let mut protected_match: Option<(usize, &ElementInfo)> = None;
    for (idx, info) in elements.iter().enumerate() {
        if let Some(key) = info.key.as_deref() {
            if idx > 0 && is_reserved_key_or_dup(key, ROOT_KEY) {
                return Err(LayoutViolation::DuplicateReservedKey {
                    key: ROOT_KEY,
                    path: info.path.clone(),
                });
            }
            if is_reserved_key_or_dup(key, PROTECTED_REGION_KEY) {
                if protected_match.is_some() || key != PROTECTED_REGION_KEY {
                    return Err(LayoutViolation::DuplicateReservedKey {
                        key: PROTECTED_REGION_KEY,
                        path: info.path.clone(),
                    });
                }
                protected_match = Some((idx, info));
            }
        }
    }

    let (protected_idx, protected) =
        protected_match.ok_or(LayoutViolation::ProtectedRegionMissing)?;
    let expected_protected_path = format!("{}/{PROTECTED_REGION_KEY}", root.path);
    if protected.path != expected_protected_path {
        return Err(LayoutViolation::ProtectedRegionTampered {
            path: protected.path.clone(),
            reason: "protected approval region must be a direct child of root",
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
        || bound_action_for_key(protected.key.as_deref()).is_some()
    {
        return Err(LayoutViolation::ProtectedRegionTampered {
            path: protected.path.clone(),
            reason: "protected approval container must be non-focusable region with no bound action",
        });
    }

    let protected_prefix = format!("{}/", protected.path);
    let expected_title_path = format!("{}/{PROTECTED_TITLE_KEY}", protected.path);
    let expected_detail_path = format!("{}/{PROTECTED_DETAIL_KEY}", protected.path);
    let mut saw_title = false;
    let mut saw_detail = false;

    for (idx, info) in elements.iter().enumerate() {
        if idx == 0 || idx == protected_idx {
            continue;
        }
        if info.path.starts_with(&protected_prefix) {
            validate_protected_child(
                info,
                &expected_title_path,
                &expected_detail_path,
                &mut saw_title,
                &mut saw_detail,
            )?;
            continue;
        }
        if rects_overlap(info.rect, PROTECTED_APPROVAL_RECT) {
            return Err(LayoutViolation::ProtectedRegionOverlap {
                offender_key: info.key.clone().unwrap_or_else(|| info.path.clone()),
                offender_rect: info.rect,
                protected_rect: PROTECTED_APPROVAL_RECT,
            });
        }
    }

    if !saw_title || !saw_detail {
        return Err(LayoutViolation::ProtectedRegionTampered {
            path: protected.path.clone(),
            reason: "protected approval region missing required system banner text",
        });
    }

    Ok(())
}

fn validate_protected_child(
    info: &ElementInfo,
    expected_title_path: &str,
    expected_detail_path: &str,
    saw_title: &mut bool,
    saw_detail: &mut bool,
) -> Result<(), LayoutViolation> {
    if info.focusable || info.role != "text" || bound_action_for_key(info.key.as_deref()).is_some()
    {
        return Err(LayoutViolation::ProtectedRegionTampered {
            path: info.path.clone(),
            reason: "interactive, focusable, or non-text node forbidden inside protected region",
        });
    }
    if info.path == expected_title_path
        && info.key.as_deref() == Some(PROTECTED_TITLE_KEY)
        && info.text.as_deref() == Some(PROTECTED_TITLE_TEXT)
    {
        if *saw_title {
            return Err(LayoutViolation::ProtectedRegionTampered {
                path: info.path.clone(),
                reason: "duplicate protected region title node",
            });
        }
        *saw_title = true;
        return Ok(());
    }
    if info.path == expected_detail_path
        && info.key.as_deref() == Some(PROTECTED_DETAIL_KEY)
        && info.text.as_deref() == Some(PROTECTED_DETAIL_TEXT)
    {
        if *saw_detail {
            return Err(LayoutViolation::ProtectedRegionTampered {
                path: info.path.clone(),
                reason: "duplicate protected region detail node",
            });
        }
        *saw_detail = true;
        return Ok(());
    }
    Err(LayoutViolation::ProtectedRegionTampered {
        path: info.path.clone(),
        reason: "unexpected or modified node inside protected approval region",
    })
}

fn is_reserved_key_or_dup(key: &str, reserved: &'static str) -> bool {
    key == reserved
        || key
            .strip_prefix(reserved)
            .is_some_and(|suffix| suffix.starts_with("#dup"))
}

fn rects_close(a: [f32; 4], b: [f32; 4]) -> bool {
    a.iter()
        .zip(b.iter())
        .all(|(lhs, rhs)| (lhs - rhs).abs() <= 0.5)
}

fn rects_overlap(a: [f32; 4], b: [f32; 4]) -> bool {
    let a_right = a[0] + a[2];
    let a_bottom = a[1] + a[3];
    let b_right = b[0] + b[2];
    let b_bottom = b[1] + b[3];
    a[2] > 0.0
        && a[3] > 0.0
        && a[0] < b_right
        && a_right > b[0]
        && a[1] < b_bottom
        && a_bottom > b[1]
}
