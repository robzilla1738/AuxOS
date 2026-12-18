//! Reference draft-send workflow operated by keyboard, spoken output and alternative controls,
//! including an explicit protected confirmation dialog.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::AccessError;
use crate::geometry::Rect;
use crate::session::{
    AccessibilitySession, InputEvent, InputSource, Key, Preferences, SessionEvent,
};
use crate::tree::{AccessibleNode, AccessibleTree, Action, LiveKind, NodeId, Role};

pub const APP_NAME: &str = "AuxOS Release Draft";
pub const RELEASE_DESTINATION: &str = "release channel";
pub const INITIAL_DRAFT: &str = "Release notes draft: verified offline build.";
pub const MAX_DRAFT_CHARS: usize = 96;

pub const KEY_DRAFT: &str = "draft";
pub const KEY_INSPECT: &str = "inspect";
pub const KEY_EDIT: &str = "edit";
pub const KEY_STOP: &str = "stop";
pub const KEY_FINISH: &str = "finish";
pub const KEY_BACK: &str = "back";
pub const KEY_CANCEL: &str = "cancel";
pub const KEY_CONFIRM: &str = "confirm";
pub const KEY_STATUS: &str = "status";
pub const KEY_DIALOG: &str = "protected-confirmation";

const STATUS_READY: &str = "Ready. Inspect, edit, or finish; stop is always available.";
const STATUS_INSPECT: &str = "Plan details opened.";
const STATUS_RETURNED: &str = "Returned to workflow. Draft preserved.";
const STATUS_CANCELLED: &str = "Protected confirmation cancelled. Nothing was sent.";
const STATUS_STOP_FOCUS: &str = "Stop control focused. Activate to stop the workflow.";
const STATUS_FINISHED: &str = "Workflow finished. Draft sent.";
const STATUS_STOPPED: &str = "Workflow stopped. No changes applied.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowPhase {
    Review,
    Inspect,
    Confirming,
    Finished,
    Stopped,
}

impl WorkflowPhase {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Inspect => "inspect",
            Self::Confirming => "confirming",
            Self::Finished => "finished",
            Self::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowOutcome {
    Finished { draft: String, destination: String },
    Stopped,
}

impl WorkflowOutcome {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Finished { .. } => "finished",
            Self::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReferenceWorkflow {
    session: AccessibilitySession,
    phase: WorkflowPhase,
    draft: String,
    status_message: String,
    outcome: Option<WorkflowOutcome>,
}

impl ReferenceWorkflow {
    pub fn new(preferences: Preferences) -> Result<Self, AccessError> {
        preferences.validate()?;
        let draft = INITIAL_DRAFT.to_string();
        let status_message = STATUS_READY.to_string();
        let tree = build_review_tree(&draft, &status_message)?;
        let session = AccessibilitySession::new(tree, preferences)?;
        Ok(Self {
            session,
            phase: WorkflowPhase::Review,
            draft,
            status_message,
            outcome: None,
        })
    }

    pub fn session(&self) -> &AccessibilitySession {
        &self.session
    }

    /// Mutable session access is intended for preferences and settings commands, not direct
    /// tree mutation; workflow state transitions flow through `handle_input`.
    pub fn session_mut(&mut self) -> &mut AccessibilitySession {
        &mut self.session
    }

    pub const fn phase(&self) -> WorkflowPhase {
        self.phase
    }

    pub fn draft(&self) -> &str {
        &self.draft
    }

    pub fn status_message(&self) -> &str {
        &self.status_message
    }

    pub fn outcome(&self) -> Option<&WorkflowOutcome> {
        self.outcome.as_ref()
    }

    pub fn is_finished(&self) -> bool {
        matches!(
            self.outcome.as_ref(),
            Some(WorkflowOutcome::Finished { .. })
        )
    }

    pub fn handle_key(
        &mut self,
        source: InputSource,
        key: Key,
    ) -> Result<Vec<SessionEvent>, AccessError> {
        self.handle_input(source, InputEvent::Key(key))
    }

    pub fn handle_input(
        &mut self,
        source: InputSource,
        input: InputEvent,
    ) -> Result<Vec<SessionEvent>, AccessError> {
        let events = self.session.handle_input(source, input)?;
        let mut rebuild = false;
        for event in &events {
            match event {
                SessionEvent::TextCommit { key, text }
                    if key == KEY_DRAFT && self.phase == WorkflowPhase::Review =>
                {
                    if self.apply_text_commit(text) {
                        rebuild = true;
                    }
                }
                SessionEvent::TextBackspace { key }
                    if key == KEY_DRAFT && self.phase == WorkflowPhase::Review =>
                {
                    if self.apply_text_backspace() {
                        rebuild = true;
                    }
                }
                SessionEvent::Activated { action, .. } => {
                    self.apply_action(*action)?;
                }
                SessionEvent::BackRequested => {
                    self.apply_back()?;
                }
                SessionEvent::StopRequested => {
                    self.stop_workflow()?;
                }
                _ => {}
            }
        }
        if rebuild {
            self.rebuild()?;
        }
        Ok(events)
    }

    fn apply_text_commit(&mut self, text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        let current = self.draft.chars().count();
        let added = text.chars().count();
        if current.saturating_add(added) > MAX_DRAFT_CHARS {
            let next_status = format!("Draft limit of {MAX_DRAFT_CHARS} characters reached.");
            if next_status != self.status_message {
                self.status_message = next_status;
                return true;
            }
            return false;
        }
        self.draft.push_str(text);
        true
    }

    fn apply_text_backspace(&mut self) -> bool {
        self.draft.pop().is_some()
    }

    fn apply_action(&mut self, action: Action) -> Result<(), AccessError> {
        match (self.phase, action) {
            (WorkflowPhase::Review, Action::Inspect) => {
                self.phase = WorkflowPhase::Inspect;
                self.status_message = STATUS_INSPECT.to_string();
                self.rebuild()?;
            }
            (WorkflowPhase::Review, Action::Edit) => {
                let _events = self.session.focus_key(KEY_DRAFT)?;
            }
            (WorkflowPhase::Review, Action::Finish) => {
                self.phase = WorkflowPhase::Confirming;
                self.rebuild()?;
            }
            (WorkflowPhase::Review, Action::Stop) => {
                self.stop_workflow()?;
            }
            (WorkflowPhase::Inspect, Action::Back) => {
                self.phase = WorkflowPhase::Review;
                self.status_message = STATUS_RETURNED.to_string();
                self.rebuild()?;
                self.focus_key_if_needed(KEY_INSPECT)?;
            }
            (WorkflowPhase::Confirming, Action::Cancel) => {
                self.phase = WorkflowPhase::Review;
                self.status_message = STATUS_CANCELLED.to_string();
                self.rebuild()?;
                self.focus_key_if_needed(KEY_FINISH)?;
            }
            (WorkflowPhase::Confirming, Action::Confirm) => {
                if self.outcome.is_some() {
                    return Ok(());
                }
                self.phase = WorkflowPhase::Finished;
                self.status_message = STATUS_FINISHED.to_string();
                self.outcome = Some(WorkflowOutcome::Finished {
                    draft: self.draft.clone(),
                    destination: RELEASE_DESTINATION.to_string(),
                });
                self.rebuild()?;
            }
            _ => {}
        }
        Ok(())
    }

    fn apply_back(&mut self) -> Result<(), AccessError> {
        match self.phase {
            WorkflowPhase::Confirming => self.apply_action(Action::Cancel)?,
            WorkflowPhase::Inspect => self.apply_action(Action::Back)?,
            WorkflowPhase::Review => {
                self.status_message = STATUS_STOP_FOCUS.to_string();
                self.rebuild()?;
                self.focus_key_if_needed(KEY_STOP)?;
            }
            WorkflowPhase::Finished | WorkflowPhase::Stopped => {}
        }
        Ok(())
    }

    fn stop_workflow(&mut self) -> Result<(), AccessError> {
        if matches!(self.phase, WorkflowPhase::Finished | WorkflowPhase::Stopped) {
            return Ok(());
        }
        self.phase = WorkflowPhase::Stopped;
        self.status_message = STATUS_STOPPED.to_string();
        self.outcome = Some(WorkflowOutcome::Stopped);
        self.rebuild()?;
        Ok(())
    }

    fn build_tree(&self) -> Result<AccessibleTree, AccessError> {
        match self.phase {
            WorkflowPhase::Review => build_review_tree(&self.draft, &self.status_message),
            WorkflowPhase::Inspect => build_inspect_tree(&self.status_message),
            WorkflowPhase::Confirming => build_confirmation_tree(&self.draft),
            WorkflowPhase::Finished => build_finished_tree(&self.draft, &self.status_message),
            WorkflowPhase::Stopped => build_stopped_tree(&self.status_message),
        }
    }

    fn rebuild(&mut self) -> Result<(), AccessError> {
        let tree = self.build_tree()?;
        self.session.sync_tree(tree)
    }

    fn focus_key_if_needed(&mut self, key: &str) -> Result<(), AccessError> {
        if self.session.focused_key() == Some(key) {
            return Ok(());
        }
        if self.session.tree().by_key(key).is_some() {
            let _events = self.session.focus_key(key)?;
        }
        Ok(())
    }
}

fn add(
    tree: &mut AccessibleTree,
    parent: NodeId,
    node: AccessibleNode,
) -> Result<NodeId, AccessError> {
    tree.add_child(parent, node)
}

fn build_review_tree(draft: &str, status: &str) -> Result<AccessibleTree, AccessError> {
    let mut tree = AccessibleTree::application(APP_NAME)?;
    let root = tree.root_id();
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "heading",
            Role::Heading,
            "Release draft workflow",
            Rect::new(40, 24, 560, 28),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "instructions",
            Role::Paragraph,
            "Inspect the plan, edit the draft, then finish to send the release draft.",
            Rect::new(40, 56, 560, 24),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_STATUS,
            Role::Status,
            "Status",
            Rect::new(40, 84, 560, 24),
        )
        .with_value(status)
        .with_live(LiveKind::Polite),
    )?;
    let summary = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "plan-summary",
            Role::Region,
            "Plan summary",
            Rect::new(40, 112, 560, 72),
        ),
    )?;
    let _ = add(
        &mut tree,
        summary,
        AccessibleNode::new(
            "plan-action",
            Role::Paragraph,
            "Staged action: send the release draft to the release channel.",
            Rect::new(48, 124, 544, 24),
        ),
    )?;
    let _ = add(
        &mut tree,
        summary,
        AccessibleNode::new(
            "plan-notes",
            Role::Paragraph,
            "Source notes: reviewed locally; no model inference required.",
            Rect::new(48, 152, 544, 24),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_DRAFT,
            Role::TextInput,
            "Draft text",
            Rect::new(40, 196, 560, 44),
        )
        .with_description("Editable draft. Type to append text or use the Edit draft button.")
        .with_value(draft)
        .with_focusable(),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_INSPECT,
            Role::Button,
            "Inspect plan",
            Rect::new(40, 256, 128, 36),
        )
        .with_action(Action::Inspect)
        .with_focusable(),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_EDIT,
            Role::Button,
            "Edit draft",
            Rect::new(176, 256, 120, 36),
        )
        .with_action(Action::Edit)
        .with_focusable(),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_STOP,
            Role::Button,
            "Stop workflow",
            Rect::new(304, 256, 132, 36),
        )
        .with_action(Action::Stop)
        .with_focusable(),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_FINISH,
            Role::Button,
            "Finish and send",
            Rect::new(444, 256, 156, 36),
        )
        .with_description("Opens the protected confirmation.")
        .with_action(Action::Finish)
        .with_focusable(),
    )?;
    Ok(tree)
}

fn build_inspect_tree(status: &str) -> Result<AccessibleTree, AccessError> {
    let mut tree = AccessibleTree::application(APP_NAME)?;
    let root = tree.root_id();
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "inspect-heading",
            Role::Heading,
            "Plan details",
            Rect::new(40, 24, 560, 28),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_STATUS,
            Role::Status,
            "Status",
            Rect::new(40, 56, 560, 24),
        )
        .with_value(status)
        .with_live(LiveKind::Polite),
    )?;
    let details = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "plan-details",
            Role::Region,
            "Plan details",
            Rect::new(40, 88, 560, 176),
        ),
    )?;
    let _ = add(
        &mut tree,
        details,
        AccessibleNode::new(
            "detail-action",
            Role::Paragraph,
            "Staged action: send the release draft to the release channel.",
            Rect::new(48, 100, 544, 28),
        ),
    )?;
    let _ = add(
        &mut tree,
        details,
        AccessibleNode::new(
            "detail-confirm",
            Role::Paragraph,
            "Protected confirmation is required before sending.",
            Rect::new(48, 140, 544, 24),
        ),
    )?;
    let _ = add(
        &mut tree,
        details,
        AccessibleNode::new(
            "detail-offline",
            Role::Paragraph,
            "All steps are available without model inference.",
            Rect::new(48, 172, 544, 24),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_BACK,
            Role::Button,
            "Back to workflow",
            Rect::new(40, 288, 200, 36),
        )
        .with_action(Action::Back)
        .with_focusable(),
    )?;
    Ok(tree)
}

fn build_confirmation_tree(draft: &str) -> Result<AccessibleTree, AccessError> {
    let mut tree = AccessibleTree::application(APP_NAME)?;
    let root = tree.root_id();
    let dialog = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_DIALOG,
            Role::ProtectedConfirmation,
            "Confirm send",
            Rect::new(80, 60, 480, 280),
        )
        .with_description(
            "Review the staged draft and destination. Send only after explicit confirmation. Press Tab to move to Confirm send, or choose Cancel to return.",
        )
        .with_protected()
        .with_modal(),
    )?;
    let _ = add(
        &mut tree,
        dialog,
        AccessibleNode::new(
            "confirm-heading",
            Role::Heading,
            "Protected confirmation",
            Rect::new(104, 80, 432, 28),
        ),
    )?;
    let _ = add(
        &mut tree,
        dialog,
        AccessibleNode::new(
            "confirm-draft",
            Role::Paragraph,
            &format!("Draft preview: {draft}"),
            Rect::new(104, 116, 432, 44),
        ),
    )?;
    let _ = add(
        &mut tree,
        dialog,
        AccessibleNode::new(
            "confirm-destination",
            Role::Paragraph,
            &format!("Destination: {RELEASE_DESTINATION}"),
            Rect::new(104, 168, 432, 24),
        ),
    )?;
    let _ = add(
        &mut tree,
        dialog,
        AccessibleNode::new(
            "confirm-instructions",
            Role::Paragraph,
            "Choose Cancel to return, or Confirm send to finish.",
            Rect::new(104, 200, 432, 36),
        ),
    )?;
    let _ = add(
        &mut tree,
        dialog,
        AccessibleNode::new(
            KEY_CANCEL,
            Role::Button,
            "Cancel",
            Rect::new(104, 280, 180, 36),
        )
        .with_action(Action::Cancel)
        .with_focusable(),
    )?;
    let _ = add(
        &mut tree,
        dialog,
        AccessibleNode::new(
            KEY_CONFIRM,
            Role::Button,
            "Confirm send",
            Rect::new(316, 280, 220, 36),
        )
        .with_description("Sends the draft to the release channel. Requires explicit confirmation.")
        .with_action(Action::Confirm)
        .with_focusable()
        .with_protected(),
    )?;
    Ok(tree)
}

fn build_finished_tree(draft: &str, status: &str) -> Result<AccessibleTree, AccessError> {
    let mut tree = AccessibleTree::application(APP_NAME)?;
    let root = tree.root_id();
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "finished-heading",
            Role::Heading,
            "Workflow finished",
            Rect::new(40, 24, 560, 28),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "finished-summary",
            Role::Paragraph,
            &format!("Draft sent to {RELEASE_DESTINATION}."),
            Rect::new(40, 64, 560, 24),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "finished-draft",
            Role::Paragraph,
            &format!("Sent draft: {draft}"),
            Rect::new(40, 96, 560, 44),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_STATUS,
            Role::Status,
            "Status",
            Rect::new(40, 152, 560, 24),
        )
        .with_value(status)
        .with_live(LiveKind::Assertive),
    )?;
    Ok(tree)
}

fn build_stopped_tree(status: &str) -> Result<AccessibleTree, AccessError> {
    let mut tree = AccessibleTree::application(APP_NAME)?;
    let root = tree.root_id();
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "stopped-heading",
            Role::Heading,
            "Workflow stopped",
            Rect::new(40, 24, 560, 28),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            "stopped-summary",
            Role::Paragraph,
            "No changes were applied.",
            Rect::new(40, 64, 560, 24),
        ),
    )?;
    let _ = add(
        &mut tree,
        root,
        AccessibleNode::new(
            KEY_STATUS,
            Role::Status,
            "Status",
            Rect::new(40, 100, 560, 24),
        )
        .with_value(status)
        .with_live(LiveKind::Assertive),
    )?;
    Ok(tree)
}
