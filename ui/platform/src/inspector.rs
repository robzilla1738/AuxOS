//! Native Rune grant inspector state machine and layout validation.

use core::fmt;

use crate::input::{InputEventKind, InputProvenance, Key};

pub const VIEWPORT_WIDTH: f32 = 640.0;
pub const VIEWPORT_HEIGHT: f32 = 400.0;
pub const SCALE: f32 = 1.0;
pub const FRAME_STEP_MS: u64 = 16;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionError {
    UndeclaredAction,
    SyntheticApprovalRejected,
}

impl ActionError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UndeclaredAction => "undeclared action id",
            Self::SyntheticApprovalRejected => "protected approval rejected synthetic input",
        }
    }
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusKey {
    ReadDocument,
    IncrementCounter,
}

impl FocusKey {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadDocument => READ_DOCUMENT_KEY,
            Self::IncrementCounter => INCREMENT_COUNTER_KEY,
        }
    }
}

const DECLARED_ACTIONS: [ActionId; 2] = [ActionId::ReadDocument, ActionId::IncrementCounter];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectorState {
    pub counter: u64,
    pub document_grant: GrantStatus,
    pub document_reads_ok: u64,
    pub document_reads_denied: u64,
    pub last_outcome: ActionOutcome,
    pub last_rejection: Option<ActionError>,
    pub active_provenance: InputProvenance,
    pub focused: Option<FocusKey>,
}

impl InspectorState {
    pub const fn new() -> Self {
        Self {
            counter: 0,
            document_grant: GrantStatus::Granted,
            document_reads_ok: 0,
            document_reads_denied: 0,
            last_outcome: ActionOutcome::Idle,
            last_rejection: None,
            active_provenance: InputProvenance::SyntheticScripted,
            focused: None,
        }
    }

    pub fn declared_actions(&self) -> &'static [ActionId] {
        &DECLARED_ACTIONS
    }

    pub fn focused_key(&self) -> Option<&'static str> {
        self.focused.map(FocusKey::as_str)
    }

    pub fn dispatch_action(
        &mut self,
        action: ActionId,
        provenance: InputProvenance,
    ) -> Result<ActionOutcome, ActionError> {
        if action.requires_trusted_hardware_input()
            && provenance != InputProvenance::HardwareTrusted
        {
            return Err(ActionError::SyntheticApprovalRejected);
        }
        if !DECLARED_ACTIONS.contains(&action) {
            return Err(ActionError::UndeclaredAction);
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

    pub fn dispatch_action_name(
        &mut self,
        action_name: &str,
        provenance: InputProvenance,
    ) -> Result<ActionOutcome, ActionError> {
        let Some(action) = ActionId::parse(action_name) else {
            return Err(ActionError::UndeclaredAction);
        };
        self.dispatch_action(action, provenance)
    }

    pub fn press_focused(
        &mut self,
        provenance: InputProvenance,
    ) -> Option<Result<ActionOutcome, ActionError>> {
        let action = match self.focused? {
            FocusKey::ReadDocument => ActionId::ReadDocument,
            FocusKey::IncrementCounter => ActionId::IncrementCounter,
        };
        let result = self.dispatch_action(action, provenance);
        if let Err(err) = result {
            self.last_rejection = Some(err);
        }
        Some(result)
    }

    pub fn revoke_document_grant(&mut self) {
        self.document_grant = GrantStatus::Revoked;
    }

    pub fn handle_tab(&mut self) {
        self.focused = match self.focused {
            None | Some(FocusKey::IncrementCounter) => Some(FocusKey::ReadDocument),
            Some(FocusKey::ReadDocument) => Some(FocusKey::IncrementCounter),
        };
    }

    /// Apply one service input event; returns false when a synthetic event tries to revoke a grant.
    pub fn apply_input_event(&mut self, kind: InputEventKind, provenance: InputProvenance) -> bool {
        self.active_provenance = provenance;
        match kind {
            InputEventKind::Key(Key::Tab) => {
                self.handle_tab();
                true
            }
            InputEventKind::Key(Key::Enter) => {
                let _ = self.press_focused(provenance);
                true
            }
            InputEventKind::SupervisorRevokeDocumentGrant => {
                if provenance != InputProvenance::HardwareTrusted {
                    self.last_rejection = Some(ActionError::SyntheticApprovalRejected);
                    return false;
                }
                self.revoke_document_grant();
                true
            }
        }
    }
}

impl Default for InspectorState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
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
        path: &'static str,
    },
    ProtectedRegionMoved {
        actual: [f32; 4],
        expected: [f32; 4],
    },
    ProtectedRegionTampered {
        path: &'static str,
        reason: &'static str,
    },
    ProtectedRegionOverlap {
        offender_key: &'static str,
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
            Self::ProtectedRegionMissing => f.write_str("missing protected approval region"),
            Self::DuplicateReservedKey { key, path } => {
                write!(f, "duplicate reserved key `{key}` at path `{path}`")
            }
            Self::ProtectedRegionMoved { actual, expected } => {
                write!(
                    f,
                    "protected region moved to {actual:?} expected {expected:?}"
                )
            }
            Self::ProtectedRegionTampered { path, reason } => {
                write!(f, "protected region tampered at `{path}`: {reason}")
            }
            Self::ProtectedRegionOverlap {
                offender_key,
                offender_rect,
                protected_rect,
            } => write!(
                f,
                "untrusted node `{offender_key}` rect {offender_rect:?} overlaps protected region {protected_rect:?}"
            ),
        }
    }
}

pub fn bound_action_for_key(key: Option<&str>) -> Option<ActionId> {
    match key {
        Some(READ_DOCUMENT_KEY) => Some(ActionId::ReadDocument),
        Some(INCREMENT_COUNTER_KEY) => Some(ActionId::IncrementCounter),
        _ => None,
    }
}

pub fn rects_close(a: [f32; 4], b: [f32; 4]) -> bool {
    let mut index = 0usize;
    while index < 4 {
        if (a[index] - b[index]).abs() > 0.15 {
            return false;
        }
        index += 1;
    }
    true
}

pub fn rects_overlap(a: [f32; 4], b: [f32; 4]) -> bool {
    let overlap_x = a[0] < b[0] + b[2] && b[0] < a[0] + a[2];
    let overlap_y = a[1] < b[1] + b[3] && b[1] < a[1] + a[3];
    overlap_x && overlap_y
}
