//! Accessibility contract tests for ACCESS: semantic tree validation, keyboard+spoken-only
//! reference workflow with protected confirmation, variable scale/RTL/reduced-motion variants,
//! screen-reader speech/live announcements, magnification, contrast, input methods and
//! alternative controls.

use auxos_accessibility::alternatives::{
    ControlScheme, SwitchScanner, VoiceIntent, parse_voice_command,
};
use auxos_accessibility::contrast::{
    Color, ContrastMode, ContrastSettings, contrast_ratio_x100, meets_contrast,
};
use auxos_accessibility::error::AccessError;
use auxos_accessibility::geometry::{
    LayoutDirection, Rect, is_valid_scale, scaled_viewport, transform_rect,
};
use auxos_accessibility::input_method::{
    ImeKey, ImeOutcome, InputLanguage, InputMethod, pinyin_candidates,
};
use auxos_accessibility::magnifier::{
    MAGNIFIER_ZOOM_STEPS, MAX_MAGNIFIER_ZOOM_PERCENT, MIN_MAGNIFIER_ZOOM_PERCENT, Magnifier,
};
use auxos_accessibility::reader::{
    Politeness, ScreenReader, SpeechVerbosity, format_spoken_node, write_speech_projection,
};
use auxos_accessibility::session::{
    AccessibilitySession, InputEvent, InputSource, Key, Preferences, SessionEvent,
};
use auxos_accessibility::tree::{
    AccessibleNode, AccessibleTree, Action, LiveKind, MAX_DEPTH, MAX_NAME_BYTES, MAX_NODES, Role,
    write_screen_reader_projection,
};
use auxos_accessibility::workflow::{
    INITIAL_DRAFT, KEY_BACK, KEY_CANCEL, KEY_CONFIRM, KEY_DIALOG, KEY_DRAFT, KEY_EDIT, KEY_FINISH,
    KEY_INSPECT, KEY_STOP, MAX_DRAFT_CHARS, RELEASE_DESTINATION, ReferenceWorkflow,
    WorkflowOutcome, WorkflowPhase,
};

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!("expected Ok"),
    }
}

fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!("expected Err"),
        Err(error) => error,
    }
}

fn must_some<T>(value: Option<T>) -> T {
    match value {
        Some(value) => value,
        None => unreachable!("expected Some"),
    }
}

fn press(workflow: &mut ReferenceWorkflow, key: Key) {
    let _ = must_ok(workflow.handle_key(InputSource::Keyboard, key));
}

fn press_input(workflow: &mut ReferenceWorkflow, source: InputSource, input: InputEvent) {
    let _ = must_ok(workflow.handle_input(source, input));
}

fn type_text(workflow: &mut ReferenceWorkflow, text: &str) {
    for ch in text.chars() {
        press(workflow, Key::Char(ch));
    }
}

fn last_spoken(workflow: &ReferenceWorkflow) -> String {
    match workflow.session().reader().last_utterance() {
        Some(utterance) => utterance.text.clone(),
        None => String::new(),
    }
}

fn all_spoken(workflow: &ReferenceWorkflow) -> String {
    let parts: Vec<&str> = workflow
        .session()
        .reader()
        .transcript()
        .iter()
        .map(|utterance| utterance.text.as_str())
        .collect();
    parts.join(" | ")
}

fn tab_to(workflow: &mut ReferenceWorkflow, key: &str, expected_name: &str) {
    for _ in 0..32 {
        press(workflow, Key::Tab);
        if last_spoken(workflow).contains(expected_name) {
            assert_eq!(workflow.session().focused_key(), Some(key));
            return;
        }
    }
    unreachable!("focus target not reached by keyboard");
}

fn scan_to(workflow: &mut ReferenceWorkflow, key: &str, expected_name: &str) {
    for _ in 0..32 {
        press_input(
            workflow,
            InputSource::AssistiveSwitch,
            InputEvent::SwitchTick,
        );
        if last_spoken(workflow).contains(expected_name) {
            assert_eq!(workflow.session().focused_key(), Some(key));
            return;
        }
    }
    unreachable!("focus target not reached by single switch");
}

fn screen_reader_tree(workflow: &ReferenceWorkflow) -> String {
    let mut out = String::new();
    write_screen_reader_projection(
        workflow.session().tree(),
        workflow.session().focus(),
        &mut out,
    );
    out
}

fn simple_session_tree() -> AccessibleTree {
    let mut tree = must_ok(AccessibleTree::application("Simple"));
    let root = tree.root_id();
    let _ = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new("alpha", Role::Button, "Alpha", Rect::new(10, 10, 100, 30))
                .with_action(Action::Inspect)
                .with_focusable(),
        ),
    );
    let _ = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new("beta", Role::Button, "Beta", Rect::new(120, 10, 100, 30))
                .with_action(Action::Edit)
                .with_focusable(),
        ),
    );
    let _ = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new("skip", Role::Button, "Skip", Rect::new(230, 10, 100, 30))
                .with_action(Action::Stop)
                .with_focusable()
                .with_disabled(),
        ),
    );
    let _ = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new(
                "hidden",
                Role::Button,
                "Hidden",
                Rect::new(340, 10, 100, 30),
            )
            .with_action(Action::Stop)
            .with_focusable()
            .with_hidden(),
        ),
    );
    let _ = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new("status", Role::Status, "Status", Rect::new(10, 60, 300, 24))
                .with_value("one")
                .with_live(LiveKind::Polite),
        ),
    );
    tree
}

fn protected_confirmation_tree(description: &str) -> Result<AccessibleTree, AccessError> {
    let mut tree = AccessibleTree::application("Prompt")?;
    let root = tree.root_id();
    let dialog = tree.add_child(
        root,
        AccessibleNode::new(
            KEY_DIALOG,
            Role::ProtectedConfirmation,
            "Confirm",
            Rect::new(80, 60, 480, 280),
        )
        .with_description(description)
        .with_protected()
        .with_modal(),
    )?;
    let _ = tree.add_child(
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
    let _ = tree.add_child(
        dialog,
        AccessibleNode::new(
            KEY_CONFIRM,
            Role::Button,
            "Confirm send",
            Rect::new(316, 280, 220, 36),
        )
        .with_action(Action::Confirm)
        .with_focusable()
        .with_protected(),
    )?;
    Ok(tree)
}

fn protected_tree_with_missing_confirm() -> AccessibleTree {
    let mut tree = must_ok(AccessibleTree::application("Dialog"));
    let root = tree.root_id();
    let dialog = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new(
                KEY_DIALOG,
                Role::ProtectedConfirmation,
                "Confirm",
                Rect::new(80, 60, 480, 280),
            )
            .with_protected()
            .with_modal(),
        ),
    );
    let _ = must_ok(
        tree.add_child(
            dialog,
            AccessibleNode::new(
                KEY_CANCEL,
                Role::Button,
                "Cancel",
                Rect::new(104, 280, 180, 36),
            )
            .with_action(Action::Cancel)
            .with_focusable(),
        ),
    );
    tree
}

#[test]
fn tree_validation_rejects_malformed_accessibility_trees() {
    let good = simple_session_tree();
    must_ok(good.validate());
    let ids = good.focus_order(None);
    let keys: Vec<&str> = ids
        .iter()
        .filter_map(|id| good.node(*id))
        .map(|node| node.key.as_str())
        .collect();
    assert_eq!(keys, vec!["alpha", "beta"]);

    let mut tree = simple_session_tree();
    let root = tree.root_id();
    assert_eq!(
        must_err(
            tree.add_child(
                root,
                AccessibleNode::new("alpha", Role::Button, "Dup", Rect::new(10, 100, 50, 20))
                    .with_action(Action::Inspect)
                    .with_focusable(),
            )
        ),
        AccessError::DuplicateKey
    );
    assert_eq!(
        must_err(
            tree.add_child(
                99,
                AccessibleNode::new("orphan", Role::Button, "Orphan", Rect::new(10, 100, 50, 20))
                    .with_action(Action::Inspect)
                    .with_focusable(),
            )
        ),
        AccessError::MissingParent
    );
    assert_eq!(
        must_err(tree.add_child(
            root,
            AccessibleNode::new(
                "bad-bounds",
                Role::Paragraph,
                "Bad",
                Rect::new(630, 10, 50, 20)
            ),
        )),
        AccessError::InvalidBounds
    );
    assert_eq!(
        must_err(tree.add_child(
            root,
            AccessibleNode::new(
                "zero-bounds",
                Role::Paragraph,
                "Bad",
                Rect::new(10, 10, 0, 20)
            ),
        )),
        AccessError::InvalidBounds
    );
    assert_eq!(
        must_err(tree.add_child(
            root,
            AccessibleNode::new(
                "empty-name",
                Role::Paragraph,
                "  ",
                Rect::new(10, 100, 50, 20)
            ),
        )),
        AccessError::InvalidName
    );
    let long_name = "a".repeat(MAX_NAME_BYTES + 1);
    assert_eq!(
        must_err(tree.add_child(
            root,
            AccessibleNode::new(
                "long",
                Role::Paragraph,
                &long_name,
                Rect::new(10, 100, 50, 20)
            ),
        )),
        AccessError::TextTooLong
    );

    let mut no_action = must_ok(AccessibleTree::application("NoAction"));
    let root = no_action.root_id();
    let _ = must_ok(
        no_action.add_child(
            root,
            AccessibleNode::new("button", Role::Button, "Button", Rect::new(10, 10, 80, 24))
                .with_focusable(),
        ),
    );
    assert_eq!(
        must_err(no_action.validate()),
        AccessError::InvalidActionBinding
    );

    let mut not_focusable = must_ok(AccessibleTree::application("NotFocusable"));
    let root = not_focusable.root_id();
    let _ = must_ok(
        not_focusable.add_child(
            root,
            AccessibleNode::new("button", Role::Button, "Button", Rect::new(10, 10, 80, 24))
                .with_action(Action::Inspect),
        ),
    );
    assert_eq!(
        must_err(not_focusable.validate()),
        AccessError::InvalidFocusable
    );

    let mut confirm_outside = must_ok(AccessibleTree::application("ConfirmOutside"));
    let root = confirm_outside.root_id();
    let _ = must_ok(
        confirm_outside.add_child(
            root,
            AccessibleNode::new(
                "confirm",
                Role::Button,
                "Confirm",
                Rect::new(10, 10, 80, 24),
            )
            .with_action(Action::Confirm)
            .with_focusable()
            .with_protected(),
        ),
    );
    assert_eq!(
        must_err(confirm_outside.validate()),
        AccessError::InvalidProtectedConfirmation
    );

    assert_eq!(
        must_err(protected_tree_with_missing_confirm().validate()),
        AccessError::InvalidProtectedConfirmation
    );

    let mut nested_dialog = must_ok(AccessibleTree::application("NestedDialog"));
    let root = nested_dialog.root_id();
    let region = must_ok(nested_dialog.add_child(
        root,
        AccessibleNode::new(
            "region",
            Role::Region,
            "Region",
            Rect::new(10, 10, 500, 300),
        ),
    ));
    let dialog = must_ok(
        nested_dialog.add_child(
            region,
            AccessibleNode::new(
                KEY_DIALOG,
                Role::ProtectedConfirmation,
                "Confirm",
                Rect::new(20, 20, 400, 240),
            )
            .with_protected()
            .with_modal(),
        ),
    );
    let _ = must_ok(
        nested_dialog.add_child(
            dialog,
            AccessibleNode::new(
                KEY_CANCEL,
                Role::Button,
                "Cancel",
                Rect::new(30, 200, 80, 24),
            )
            .with_action(Action::Cancel)
            .with_focusable(),
        ),
    );
    let _ = must_ok(
        nested_dialog.add_child(
            dialog,
            AccessibleNode::new(
                KEY_CONFIRM,
                Role::Button,
                "Confirm",
                Rect::new(130, 200, 80, 24),
            )
            .with_action(Action::Confirm)
            .with_focusable()
            .with_protected(),
        ),
    );
    assert_eq!(
        must_err(nested_dialog.validate()),
        AccessError::InvalidProtectedConfirmation
    );

    let mut unprotected_confirm = must_ok(AccessibleTree::application("Unprotected"));
    let root = unprotected_confirm.root_id();
    let dialog = must_ok(
        unprotected_confirm.add_child(
            root,
            AccessibleNode::new(
                KEY_DIALOG,
                Role::ProtectedConfirmation,
                "Confirm",
                Rect::new(80, 60, 480, 280),
            )
            .with_protected()
            .with_modal(),
        ),
    );
    let _ = must_ok(
        unprotected_confirm.add_child(
            dialog,
            AccessibleNode::new(
                KEY_CANCEL,
                Role::Button,
                "Cancel",
                Rect::new(104, 280, 180, 36),
            )
            .with_action(Action::Cancel)
            .with_focusable(),
        ),
    );
    let _ = must_ok(
        unprotected_confirm.add_child(
            dialog,
            AccessibleNode::new(
                KEY_CONFIRM,
                Role::Button,
                "Confirm",
                Rect::new(316, 280, 220, 36),
            )
            .with_action(Action::Confirm)
            .with_focusable(),
        ),
    );
    assert_eq!(
        must_err(unprotected_confirm.validate()),
        AccessError::InvalidProtectedConfirmation
    );

    let mut non_modal_role = must_ok(AccessibleTree::application("Modal"));
    let root = non_modal_role.root_id();
    let _ = must_ok(non_modal_role.add_child(
        root,
        AccessibleNode::new("p", Role::Paragraph, "Text", Rect::new(10, 10, 100, 20)).with_modal(),
    ));
    assert_eq!(
        must_err(non_modal_role.validate()),
        AccessError::InvalidModal
    );

    let mut two_modals = must_ok(AccessibleTree::application("TwoModals"));
    let root = two_modals.root_id();
    let _ = must_ok(two_modals.add_child(
        root,
        AccessibleNode::new("d1", Role::Dialog, "One", Rect::new(10, 10, 200, 100)).with_modal(),
    ));
    let _ = must_ok(two_modals.add_child(
        root,
        AccessibleNode::new("d2", Role::Dialog, "Two", Rect::new(10, 120, 200, 100)).with_modal(),
    ));
    assert_eq!(must_err(two_modals.validate()), AccessError::InvalidModal);

    let mut deep = must_ok(AccessibleTree::application("Deep"));
    let root = deep.root_id();
    let mut parent = root;
    for depth in 0..=MAX_DEPTH {
        parent = must_ok(deep.add_child(
            parent,
            AccessibleNode::new(
                &format!("region-{depth}"),
                Role::Region,
                "Region",
                Rect::new(10, 10, 100, 20),
            ),
        ));
    }
    assert_eq!(must_err(deep.validate()), AccessError::TooDeep);

    let mut crowded = must_ok(AccessibleTree::application("Crowded"));
    let root = crowded.root_id();
    for index in 0..(MAX_NODES - 1) {
        let _ = must_ok(crowded.add_child(
            root,
            AccessibleNode::new(
                &format!("p-{index}"),
                Role::Paragraph,
                "Text",
                Rect::new(10, 10, 20, 20),
            ),
        ));
    }
    assert_eq!(
        must_err(crowded.add_child(
            root,
            AccessibleNode::new(
                "overflow",
                Role::Paragraph,
                "Text",
                Rect::new(10, 10, 20, 20)
            ),
        )),
        AccessError::TooManyNodes
    );
}

#[test]
fn keyboard_and_spoken_only_reference_workflow_finishes_via_protected_confirmation() {
    let mut workflow = must_ok(ReferenceWorkflow::new(Preferences::default()));
    assert_eq!(workflow.phase(), WorkflowPhase::Review);
    assert_eq!(workflow.session().focused_key(), Some(KEY_DRAFT));
    assert_eq!(workflow.draft(), INITIAL_DRAFT);
    assert!(last_spoken(&workflow).contains("Draft text, text field, 1 of 5"));
    assert!(last_spoken(&workflow).contains("value: Release notes draft"));

    let heading = must_some(workflow.session_mut().read_next_heading());
    assert!(heading.contains("Release draft workflow, heading"));
    let landmark = must_some(workflow.session_mut().read_next_landmark());
    assert!(landmark.contains("Plan summary, region"));
    assert!(must_some(workflow.session_mut().read_focused()).contains("Draft text"));

    // Inspect route by keyboard, read all, then Back.
    tab_to(&mut workflow, KEY_INSPECT, "Inspect plan");
    assert!(last_spoken(&workflow).contains("Inspect plan, button"));
    press(&mut workflow, Key::Enter);
    assert_eq!(workflow.phase(), WorkflowPhase::Inspect);
    assert_eq!(workflow.session().focused_key(), Some(KEY_BACK));
    assert!(all_spoken(&workflow).contains("Plan details opened."));
    assert!(last_spoken(&workflow).contains("Back to workflow"));
    assert!(workflow.session_mut().read_all() >= 6);
    assert!(all_spoken(&workflow).contains("Plan details, heading"));
    assert!(all_spoken(&workflow).contains("Protected confirmation is required before sending."));
    press(&mut workflow, Key::Enter);
    assert_eq!(workflow.phase(), WorkflowPhase::Review);
    assert!(all_spoken(&workflow).contains("Returned to workflow. Draft preserved."));
    assert_eq!(workflow.session().focused_key(), Some(KEY_INSPECT));
    assert_eq!(workflow.draft(), INITIAL_DRAFT);

    // Edit route: keyboard activation, direct text, pinyin composition, backspace, read back.
    tab_to(&mut workflow, KEY_EDIT, "Edit draft");
    press(&mut workflow, Key::Enter);
    assert_eq!(workflow.session().focused_key(), Some(KEY_DRAFT));
    assert!(last_spoken(&workflow).contains("Draft text, text field"));
    type_text(&mut workflow, " OK");
    assert!(workflow.draft().ends_with(" OK"));
    assert!(all_spoken(&workflow).contains("Inserted O."));

    workflow
        .session_mut()
        .set_input_language(InputLanguage::Pinyin);
    assert!(all_spoken(&workflow).contains("Input method Pinyin."));
    type_text(&mut workflow, "ni");
    assert_eq!(workflow.session().input_method().preedit(), "ni");
    assert!(all_spoken(&workflow).contains("Composing ni. Candidate 1 of 3: 你."));
    press(&mut workflow, Key::ArrowDown);
    assert!(all_spoken(&workflow).contains("Composing ni. Candidate 2 of 3: 呢."));
    press(&mut workflow, Key::ArrowUp);
    press(&mut workflow, Key::Space);
    assert!(workflow.draft().ends_with('你'));
    assert!(all_spoken(&workflow).contains("Inserted 你."));
    type_text(&mut workflow, "hao");
    press(&mut workflow, Key::ArrowDown);
    assert!(all_spoken(&workflow).contains("Composing hao. Candidate 2 of 3: 号."));
    press(&mut workflow, Key::ArrowUp);
    press(&mut workflow, Key::Space);
    assert!(workflow.draft().ends_with("你好"));
    type_text(&mut workflow, "!");
    assert!(workflow.draft().ends_with("你好!"));
    press(&mut workflow, Key::F2);
    assert!(
        last_spoken(&workflow)
            .contains("value: Release notes draft: verified offline build. OK你好!")
    );
    press(&mut workflow, Key::Backspace);
    assert!(workflow.draft().ends_with("你好"));
    assert!(all_spoken(&workflow).contains("Deleted last character."));
    type_text(&mut workflow, "?");
    assert!(workflow.draft().ends_with("你好?"));
    press(&mut workflow, Key::F2);
    assert!(
        last_spoken(&workflow)
            .contains("value: Release notes draft: verified offline build. OK你好?")
    );

    // Stop control is reachable by keyboard, but this run finishes instead.
    tab_to(&mut workflow, KEY_STOP, "Stop workflow");
    assert!(last_spoken(&workflow).contains("Stop workflow, button"));
    tab_to(&mut workflow, KEY_FINISH, "Finish and send");
    assert!(last_spoken(&workflow).contains("Finish and send, button"));
    press(&mut workflow, Key::Enter);
    assert_eq!(workflow.phase(), WorkflowPhase::Confirming);
    assert_eq!(workflow.session().presented_modal_key(), Some(KEY_DIALOG));
    assert_eq!(workflow.session().focused_key(), Some(KEY_CANCEL));
    assert!(all_spoken(&workflow).contains("protected confirmation dialog"));
    assert!(last_spoken(&workflow).contains("Cancel, button, 1 of 2"));
    let transcript_before_prompt = workflow.session().reader().transcript().len();

    // Cancel via Escape keeps the draft and returns focus to Finish.
    press(&mut workflow, Key::Escape);
    assert_eq!(workflow.phase(), WorkflowPhase::Review);
    assert_eq!(workflow.session().focused_key(), Some(KEY_FINISH));
    assert!(all_spoken(&workflow).contains("Protected confirmation cancelled. Nothing was sent."));
    assert!(workflow.outcome().is_none());
    assert!(workflow.draft().ends_with("你好?"));
    press(&mut workflow, Key::Enter);
    assert_eq!(workflow.phase(), WorkflowPhase::Confirming);
    assert_eq!(workflow.session().focused_key(), Some(KEY_CANCEL));
    assert!(all_spoken(&workflow).contains("protected confirmation dialog"));
    assert!(
        all_spoken(&workflow)
            .contains("Press Tab to move to Confirm send, or choose Cancel to return.")
    );
    assert!(workflow.session().reader().transcript().len() > transcript_before_prompt);

    // Tab focuses the protected Confirm button; Enter completes the workflow.
    press(&mut workflow, Key::Tab);
    assert_eq!(workflow.session().focused_key(), Some(KEY_CONFIRM));
    assert!(last_spoken(&workflow).contains("Confirm send, button, 2 of 2, protected"));
    let pre_confirm_len = workflow.session().reader().transcript().len();
    press(&mut workflow, Key::Enter);
    assert_eq!(workflow.phase(), WorkflowPhase::Finished);
    assert!(workflow.is_finished());
    assert!(all_spoken(&workflow).contains("Workflow finished. Draft sent."));
    let outcome = must_some(workflow.outcome().cloned());
    assert_eq!(outcome.label(), "finished");
    match outcome {
        WorkflowOutcome::Finished { draft, destination } => {
            assert_eq!(draft, workflow.draft());
            assert!(draft.ends_with("你好?"));
            assert_eq!(destination, RELEASE_DESTINATION);
        }
        WorkflowOutcome::Stopped => unreachable!("expected finished outcome"),
    }
    let transcript = workflow.session().reader().transcript();
    let prompt_index = transcript
        .iter()
        .position(|u| u.text.contains("protected confirmation dialog"))
        .unwrap_or(usize::MAX);
    let finished_index = transcript
        .iter()
        .position(|u| u.text == "Workflow finished. Draft sent.")
        .unwrap_or(0);
    assert!(prompt_index < finished_index);
    assert!(workflow.session().reader().transcript().len() > pre_confirm_len);
    assert_eq!(workflow.session().focus(), None);
}

fn run_screenplay(prefs: Preferences) -> ScreenplayRun {
    let mut workflow = must_ok(ReferenceWorkflow::new(prefs));
    let surface = workflow.session().magnifier().surface();
    let draft_rect = must_some(workflow.session().node_physical_rect_by_key(KEY_DRAFT));
    let inspect_rect = must_some(workflow.session().node_physical_rect_by_key(KEY_INSPECT));
    let finish_rect = must_some(workflow.session().node_physical_rect_by_key(KEY_FINISH));
    let mut projections = vec![screen_reader_tree(&workflow)];

    let _ = must_some(workflow.session_mut().read_next_heading());
    let _ = must_some(workflow.session_mut().read_next_landmark());
    tab_to(&mut workflow, KEY_INSPECT, "Inspect plan");
    press(&mut workflow, Key::Enter);
    projections.push(screen_reader_tree(&workflow));
    let _ = workflow.session_mut().read_all();
    press(&mut workflow, Key::Enter);
    projections.push(screen_reader_tree(&workflow));

    tab_to(&mut workflow, KEY_EDIT, "Edit draft");
    press(&mut workflow, Key::Enter);
    type_text(&mut workflow, " ok");
    workflow
        .session_mut()
        .set_input_language(InputLanguage::Pinyin);
    type_text(&mut workflow, "nihao");
    press(&mut workflow, Key::Space);
    press(&mut workflow, Key::F2);
    assert!(workflow.draft().ends_with(" ok你好"));

    tab_to(&mut workflow, KEY_STOP, "Stop workflow");
    tab_to(&mut workflow, KEY_FINISH, "Finish and send");
    press(&mut workflow, Key::Enter);
    projections.push(screen_reader_tree(&workflow));
    press(&mut workflow, Key::Tab);
    press(&mut workflow, Key::Enter);
    projections.push(screen_reader_tree(&workflow));

    let outcome = must_some(workflow.outcome().cloned());
    let transcript = all_spoken(&workflow);
    let mut speech = String::new();
    write_speech_projection(workflow.session().reader(), &mut speech);
    ScreenplayRun {
        transcript,
        speech_projection: speech,
        projections,
        outcome,
        draft: workflow.draft().to_string(),
        draft_rect,
        inspect_rect,
        finish_rect,
        surface,
        reduced_motion: workflow.session().preferences().reduced_motion,
        magnifier_animating: workflow.session().magnifier().is_animating(),
        magnifier_source: workflow.session().magnifier().source_rect(),
        magnifier_target: workflow.session().magnifier().target_source_rect(),
    }
}

#[derive(Debug)]
struct ScreenplayRun {
    transcript: String,
    speech_projection: String,
    projections: Vec<String>,
    outcome: WorkflowOutcome,
    draft: String,
    draft_rect: Rect,
    inspect_rect: Rect,
    finish_rect: Rect,
    surface: Rect,
    reduced_motion: bool,
    magnifier_animating: bool,
    magnifier_source: Rect,
    magnifier_target: Rect,
}

#[test]
fn variant_scale_rtl_and_reduced_motion_preserve_actions_and_semantics() {
    let variants = [
        Preferences {
            scale_percent: 100,
            direction: LayoutDirection::Ltr,
            reduced_motion: false,
            ..Preferences::default()
        },
        Preferences {
            scale_percent: 100,
            direction: LayoutDirection::Rtl,
            reduced_motion: false,
            magnifier_enabled: true,
            ..Preferences::default()
        },
        Preferences {
            scale_percent: 150,
            direction: LayoutDirection::Ltr,
            reduced_motion: true,
            magnifier_enabled: true,
            ..Preferences::default()
        },
        Preferences {
            scale_percent: 150,
            direction: LayoutDirection::Rtl,
            reduced_motion: true,
            contrast_mode: ContrastMode::High,
            ..Preferences::default()
        },
    ];
    let runs: Vec<ScreenplayRun> = variants
        .iter()
        .map(|prefs| run_screenplay(*prefs))
        .collect();
    let baseline = runs
        .first()
        .unwrap_or_else(|| unreachable!("baseline missing"));
    for run in &runs {
        assert_eq!(run.outcome, baseline.outcome);
        assert_eq!(run.outcome.label(), "finished");
        assert_eq!(run.draft, baseline.draft);
        assert_eq!(run.transcript, baseline.transcript);
        assert_eq!(run.speech_projection, baseline.speech_projection);
        assert_eq!(run.projections, baseline.projections);
        assert!(run.transcript.contains("protected confirmation dialog"));
        assert!(run.transcript.contains("Workflow finished. Draft sent."));
    }
    let reduced_run = runs
        .get(2)
        .unwrap_or_else(|| unreachable!("reduced run missing"));
    assert!(reduced_run.reduced_motion);
    assert!(!reduced_run.magnifier_animating);
    assert_eq!(reduced_run.magnifier_source, reduced_run.magnifier_target);

    // Same scale, LTR vs RTL: exact horizontal mirror, equal size and y, same semantic tree.
    for pair in [(&runs[0], &runs[1]), (&runs[2], &runs[3])] {
        let (ltr, rtl) = pair;
        assert_eq!(ltr.surface.width, rtl.surface.width);
        assert_eq!(ltr.surface.height, rtl.surface.height);
        for (l, r) in [
            (&ltr.draft_rect, &rtl.draft_rect),
            (&ltr.inspect_rect, &rtl.inspect_rect),
            (&ltr.finish_rect, &rtl.finish_rect),
        ] {
            assert_eq!(l.width, r.width);
            assert_eq!(l.height, r.height);
            assert_eq!(l.y, r.y);
            assert_eq!(r.x, ltr.surface.width - l.x - l.width);
        }
    }
    assert_eq!(runs[0].surface.width, 640);
    assert_eq!(runs[2].surface.width, scaled_viewport(150).0);
    assert_eq!(runs[2].surface.height, scaled_viewport(150).1);
    for (rect100, rect150) in [
        (&runs[0].draft_rect, &runs[2].draft_rect),
        (&runs[0].inspect_rect, &runs[2].inspect_rect),
        (&runs[0].finish_rect, &runs[2].finish_rect),
    ] {
        assert_eq!(rect150.width, (rect100.width * 3 + 1) / 2);
        assert_eq!(rect150.height, (rect100.height * 3 + 1) / 2);
    }
    let logical_finish = Rect::new(444, 256, 156, 36);
    assert_eq!(
        transform_rect(logical_finish, 150, LayoutDirection::Rtl),
        runs[3].finish_rect
    );
    assert!(is_valid_scale(50));
    assert!(is_valid_scale(300));
    assert!(!is_valid_scale(49));
    assert!(!is_valid_scale(301));

    // Direction-aware arrow navigation: RTL mirrors Right/Left, Tab order is unchanged.
    let mut ltr = must_ok(ReferenceWorkflow::new(Preferences {
        direction: LayoutDirection::Ltr,
        ..Preferences::default()
    }));
    assert_eq!(ltr.session().focused_key(), Some(KEY_DRAFT));
    press(&mut ltr, Key::ArrowRight);
    assert_eq!(ltr.session().focused_key(), Some(KEY_INSPECT));
    press(&mut ltr, Key::ArrowLeft);
    assert_eq!(ltr.session().focused_key(), Some(KEY_DRAFT));
    press(&mut ltr, Key::End);
    assert_eq!(ltr.session().focused_key(), Some(KEY_FINISH));
    press(&mut ltr, Key::Home);
    assert_eq!(ltr.session().focused_key(), Some(KEY_DRAFT));
    press(&mut ltr, Key::BackTab);
    assert_eq!(ltr.session().focused_key(), Some(KEY_FINISH));

    let mut rtl = must_ok(ReferenceWorkflow::new(Preferences {
        direction: LayoutDirection::Rtl,
        ..Preferences::default()
    }));
    assert_eq!(rtl.session().focused_key(), Some(KEY_DRAFT));
    press(&mut rtl, Key::ArrowLeft);
    assert_eq!(rtl.session().focused_key(), Some(KEY_INSPECT));
    press(&mut rtl, Key::ArrowRight);
    assert_eq!(rtl.session().focused_key(), Some(KEY_DRAFT));
    press(&mut rtl, Key::Tab);
    assert_eq!(rtl.session().focused_key(), Some(KEY_INSPECT));

    // Runtime settings changes speak, preserve focus/draft and recompute geometry.
    let mut runtime = must_ok(ReferenceWorkflow::new(Preferences::default()));
    type_text(&mut runtime, "!");
    let draft_before = runtime.draft().to_string();
    must_ok(runtime.session_mut().set_scale(150));
    assert!(last_spoken(&runtime).contains("Scale 150 percent."));
    assert_eq!(
        must_some(runtime.session().node_physical_rect_by_key(KEY_DRAFT)).width,
        840
    );
    runtime.session_mut().set_direction(LayoutDirection::Rtl);
    assert!(last_spoken(&runtime).contains("Layout right to left."));
    let rtl_draft = must_some(runtime.session().node_physical_rect_by_key(KEY_DRAFT));
    assert_eq!(rtl_draft.x, 960 - 60 - 840);
    assert_eq!(runtime.draft(), draft_before);
    assert_eq!(runtime.session().focused_key(), Some(KEY_DRAFT));
    runtime.session_mut().set_reduced_motion(true);
    assert!(last_spoken(&runtime).contains("Reduced motion enabled."));
    runtime.session_mut().set_reduced_motion(false);
    assert!(last_spoken(&runtime).contains("Reduced motion disabled."));
    assert_eq!(
        must_err(runtime.session_mut().set_scale(301)),
        AccessError::InvalidScale
    );
    assert_eq!(
        must_err(runtime.session_mut().set_magnifier_zoom(401)),
        AccessError::InvalidZoom
    );
    assert_eq!(
        must_err(ReferenceWorkflow::new(Preferences {
            scale_percent: 20,
            ..Preferences::default()
        })),
        AccessError::InvalidScale
    );
    assert_eq!(
        must_err(ReferenceWorkflow::new(Preferences {
            magnifier_zoom_percent: 500,
            ..Preferences::default()
        })),
        AccessError::InvalidZoom
    );
}

#[test]
fn protected_confirmation_rejects_synthetic_activation_and_requires_explicit_focus() {
    let mut workflow = must_ok(ReferenceWorkflow::new(Preferences::default()));
    assert_eq!(
        must_err(
            workflow
                .session_mut()
                .handle_input(InputSource::Keyboard, InputEvent::SwitchTick)
        ),
        AccessError::AlternativeControlDisabled
    );
    tab_to(&mut workflow, KEY_FINISH, "Finish and send");
    press(&mut workflow, Key::Enter);
    assert_eq!(workflow.phase(), WorkflowPhase::Confirming);
    assert_eq!(workflow.session().focused_key(), Some(KEY_CANCEL));
    assert_eq!(
        must_err(workflow.session_mut().focus_key("missing")),
        AccessError::FocusNotAvailable
    );
    press(&mut workflow, Key::Tab);
    assert_eq!(workflow.session().focused_key(), Some(KEY_CONFIRM));
    let spoken_before = all_spoken(&workflow);
    assert_eq!(
        must_err(workflow.handle_key(InputSource::Synthetic, Key::Enter)),
        AccessError::SyntheticProtectedInput
    );
    assert_eq!(
        must_err(workflow.handle_key(InputSource::Synthetic, Key::Space)),
        AccessError::SyntheticProtectedInput
    );
    assert_eq!(workflow.phase(), WorkflowPhase::Confirming);
    assert!(workflow.outcome().is_none());
    assert_eq!(all_spoken(&workflow), spoken_before);
    press(&mut workflow, Key::BackTab);
    assert_eq!(workflow.session().focused_key(), Some(KEY_CANCEL));
    press(&mut workflow, Key::Tab);
    press(&mut workflow, Key::Enter);
    assert_eq!(workflow.phase(), WorkflowPhase::Finished);

    // Confirm actions cannot exist outside a validated protected dialog.
    let mut tree = must_ok(AccessibleTree::application("BadConfirm"));
    let root = tree.root_id();
    let _ = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new(
                KEY_CONFIRM,
                Role::Button,
                "Confirm",
                Rect::new(10, 10, 100, 30),
            )
            .with_action(Action::Confirm)
            .with_focusable()
            .with_protected(),
        ),
    );
    assert_eq!(
        must_err(tree.validate()),
        AccessError::InvalidProtectedConfirmation
    );
}

#[test]
fn stop_and_escape_routes_apply_no_effects_and_announce() {
    let mut workflow = must_ok(ReferenceWorkflow::new(Preferences::default()));
    press(&mut workflow, Key::Escape);
    assert_eq!(workflow.phase(), WorkflowPhase::Review);
    assert_eq!(workflow.session().focused_key(), Some(KEY_STOP));
    assert!(all_spoken(&workflow).contains("Stop control focused. Activate to stop the workflow."));
    assert!(last_spoken(&workflow).contains("Stop workflow, button"));
    press(&mut workflow, Key::Enter);
    assert_eq!(workflow.phase(), WorkflowPhase::Stopped);
    assert_eq!(
        must_some(workflow.outcome().cloned()),
        WorkflowOutcome::Stopped
    );
    assert!(!workflow.is_finished());
    assert!(all_spoken(&workflow).contains("Workflow stopped. No changes applied."));
    let stopped_transcript = all_spoken(&workflow);
    press(&mut workflow, Key::Enter);
    press(&mut workflow, Key::Escape);
    assert_eq!(all_spoken(&workflow), stopped_transcript);
    assert_eq!(workflow.phase(), WorkflowPhase::Stopped);

    let mut second = must_ok(ReferenceWorkflow::new(Preferences::default()));
    tab_to(&mut second, KEY_STOP, "Stop workflow");
    press(&mut second, Key::Enter);
    assert_eq!(second.phase(), WorkflowPhase::Stopped);
    assert_eq!(second.outcome(), Some(&WorkflowOutcome::Stopped));
}

#[test]
fn magnification_follows_focus_pans_zooms_and_respects_reduced_motion() {
    let mut workflow = must_ok(ReferenceWorkflow::new(Preferences {
        magnifier_enabled: true,
        magnifier_zoom_percent: 200,
        ..Preferences::default()
    }));
    let session = workflow.session_mut();
    assert!(session.magnifier().enabled());
    assert_eq!(session.magnifier().zoom_percent(), 200);
    assert_eq!(session.magnifier().surface(), Rect::new(0, 0, 640, 400));
    assert!(!session.magnifier().is_animating());
    assert!(session.magnifier().source_rect().is_valid_logical());
    let focus_center = must_some(session.focused_physical_rect()).center();
    assert!(session.magnifier().output_point(focus_center).is_some());

    // Focus far outside the source viewport triggers an animated pan.
    let _ = must_ok(session.focus_key(KEY_FINISH));
    assert!(session.magnifier().is_animating());
    assert!(session.magnifier().enabled());
    assert_eq!(
        session.magnifier().target_source_rect(),
        Rect::new(280, 118, 320, 200)
    );
    session.advance_motion(60);
    assert!(session.magnifier().is_animating());
    assert_eq!(
        session.magnifier().source_rect(),
        Rect::new(160, 118, 320, 200)
    );
    session.advance_motion(60);
    assert!(!session.magnifier().is_animating());
    assert_eq!(
        session.magnifier().source_rect(),
        Rect::new(280, 118, 320, 200)
    );
    let finish_center = must_some(session.focused_physical_rect()).center();
    assert!(session.magnifier().output_point(finish_center).is_some());

    // Zoom changes source size, keeps focus visible, rejects invalid zoom.
    must_ok(session.set_magnifier_zoom(300));
    assert_eq!(session.magnifier().source_size(), (213, 133));
    assert!(last_session_spoken(session).contains("Magnifier zoom 300 percent."));
    assert!(session.magnifier().is_animating());
    session.advance_motion(120);
    assert!(!session.magnifier().is_animating());
    let source = session.magnifier().source_rect();
    assert!(source.width == 213 && source.height == 133);
    assert!(source.x >= 0 && source.y >= 0);
    assert!(source.right() <= session.magnifier().surface().width);
    assert!(source.bottom() <= session.magnifier().surface().height);
    let finish_rect = must_some(session.focused_physical_rect());
    assert!(source.contains(finish_rect.center()));
    let mapped = must_some(session.magnifier().output_point(finish_rect.center()));
    assert!(mapped.x >= 0 && mapped.y >= 0);
    assert!(mapped.x < session.magnifier().surface().width);
    assert!(mapped.y < session.magnifier().surface().height);
    assert_eq!(
        must_err(session.set_magnifier_zoom(100)),
        AccessError::InvalidZoom
    );
    assert_eq!(
        must_err(session.set_magnifier_zoom(401)),
        AccessError::InvalidZoom
    );

    // Reduced motion snaps animations and pans clamp to the surface edge.
    session.set_reduced_motion(true);
    assert!(last_session_spoken(session).contains("Reduced motion enabled."));
    assert!(!session.magnifier().is_animating());
    assert_eq!(
        session.magnifier().source_rect(),
        session.magnifier().target_source_rect()
    );
    session.pan_magnifier(-10_000, -10_000);
    assert_eq!(session.magnifier().source_rect().x, 0);
    assert_eq!(session.magnifier().source_rect().y, 0);
    session.pan_magnifier(10_000, 10_000);
    let clamped = session.magnifier().source_rect();
    assert_eq!(clamped.x, 640 - 213);
    assert_eq!(clamped.y, 400 - 133);
    session.set_reduced_motion(false);
    assert!(last_session_spoken(session).contains("Reduced motion disabled."));
    let _ = must_ok(session.focus_key(KEY_DRAFT));
    assert!(session.magnifier().is_animating());
    session.set_reduced_motion(true);
    assert!(!session.magnifier().is_animating());
    assert_eq!(
        session.magnifier().source_rect(),
        session.magnifier().target_source_rect()
    );

    // Runtime zoom steps and toggle.
    must_ok(session.toggle_magnifier());
    assert!(!session.magnifier().enabled());
    assert!(last_session_spoken(session).contains("Magnifier off."));
    must_ok(session.magnify_in());
    assert!(session.magnifier().enabled());
    assert_eq!(session.magnifier().zoom_percent(), 400);
    must_ok(session.magnify_out());
    assert_eq!(session.magnifier().zoom_percent(), 300);
    must_ok(session.set_magnifier_zoom(MIN_MAGNIFIER_ZOOM_PERCENT));
    must_ok(session.magnify_out());
    assert_eq!(
        session.magnifier().zoom_percent(),
        MIN_MAGNIFIER_ZOOM_PERCENT
    );
    assert_eq!(
        MAGNIFIER_ZOOM_STEPS,
        [150, 200, 300, MAX_MAGNIFIER_ZOOM_PERCENT]
    );

    // Scaling and RTL updates recompute the magnifier surface and keep the source in bounds.
    must_ok(session.set_scale(150));
    session.set_direction(LayoutDirection::Rtl);
    let surface = session.magnifier().surface();
    assert_eq!(surface, Rect::new(0, 0, 960, 600));
    let source = session.magnifier().source_rect();
    assert!(source.x >= 0 && source.y >= 0);
    assert!(source.right() <= surface.width && source.bottom() <= surface.height);
    let state = session.screen_reader_projection();
    assert!(state.contains("draft"));
}

#[test]
fn contrast_modes_adjust_palettes_and_meet_wcag_ratios() {
    assert_eq!(
        contrast_ratio_x100(Color::new(0, 0, 0), Color::new(255, 255, 255)),
        2100
    );
    assert_eq!(
        contrast_ratio_x100(Color::new(255, 255, 255), Color::new(255, 255, 255)),
        100
    );
    assert_eq!(
        contrast_ratio_x100(Color::new(10, 20, 30), Color::new(200, 210, 220)),
        contrast_ratio_x100(Color::new(200, 210, 220), Color::new(10, 20, 30))
    );
    assert!(meets_contrast(
        Color::new(0, 0, 0),
        Color::new(255, 255, 255),
        1500
    ));

    let normal = ContrastMode::Normal.palette();
    let increased = ContrastMode::Increased.palette();
    let high = ContrastMode::High.palette();
    let normal_fg = contrast_ratio_x100(normal.foreground, normal.background);
    let increased_fg = contrast_ratio_x100(increased.foreground, increased.background);
    let high_fg = contrast_ratio_x100(high.foreground, high.background);
    assert!(normal_fg >= ContrastMode::Normal.minimum_ratio_x100());
    assert!(increased_fg >= ContrastMode::Increased.minimum_ratio_x100());
    assert!(high_fg >= ContrastMode::High.minimum_ratio_x100());
    assert!(normal_fg < increased_fg);
    assert!(increased_fg < high_fg);
    for (mode, palette) in [
        (ContrastMode::Normal, normal),
        (ContrastMode::Increased, increased),
        (ContrastMode::High, high),
    ] {
        let minimum = mode.minimum_ratio_x100();
        for color in [
            palette.foreground,
            palette.muted,
            palette.accent,
            palette.focus_ring,
        ] {
            assert!(
                meets_contrast(color, palette.background, minimum),
                "{} failed contrast in {}",
                color.r,
                mode.label()
            );
        }
        assert!(meets_contrast(
            palette.protected_foreground,
            palette.protected_background,
            minimum
        ));
    }
    assert!(meets_contrast(
        high.protected_foreground,
        high.protected_background,
        1500
    ));
    assert_eq!(ContrastMode::Normal.next(), ContrastMode::Increased);
    assert_eq!(ContrastMode::Increased.next(), ContrastMode::High);
    assert_eq!(ContrastMode::High.next(), ContrastMode::Normal);
    assert_eq!(ContrastMode::Normal.previous(), ContrastMode::High);
    assert_eq!(ContrastSettings::default().mode(), ContrastMode::Normal);
    let mut settings = ContrastSettings::new(ContrastMode::Normal);
    assert_eq!(settings.next(), ContrastMode::Increased);
    assert_eq!(settings.palette(), increased);
    assert_eq!(settings.previous(), ContrastMode::Normal);

    let mut workflow = must_ok(ReferenceWorkflow::new(Preferences {
        contrast_mode: ContrastMode::Normal,
        ..Preferences::default()
    }));
    assert_eq!(workflow.session().contrast_mode(), ContrastMode::Normal);
    assert_eq!(workflow.session().palette(), normal);
    workflow.session_mut().next_contrast();
    assert_eq!(workflow.session().contrast_mode(), ContrastMode::Increased);
    assert!(last_spoken(&workflow).contains("Contrast Increased."));
    workflow.session_mut().next_contrast();
    assert_eq!(workflow.session().contrast_mode(), ContrastMode::High);
    assert_eq!(workflow.session().palette(), high);
    assert!(last_spoken(&workflow).contains("Contrast High."));
    workflow.session_mut().next_contrast();
    assert_eq!(workflow.session().contrast_mode(), ContrastMode::Normal);
    workflow.session_mut().previous_contrast();
    assert_eq!(workflow.session().contrast_mode(), ContrastMode::High);
    workflow.session_mut().set_contrast_mode(ContrastMode::High);
    let count_before = workflow.session().reader().transcript().len();
    workflow.session_mut().set_contrast_mode(ContrastMode::High);
    assert_eq!(workflow.session().reader().transcript().len(), count_before);
}

#[test]
fn input_methods_compose_candidates_dead_keys_and_bounded_preedit() {
    let mut ime = InputMethod::new(InputLanguage::Latin);
    assert_eq!(
        ime.process_key(ImeKey::Char('a')),
        ImeOutcome::Committed("a".to_string())
    );
    assert_eq!(ime.process_key(ImeKey::Backspace), ImeOutcome::Ignored);
    assert_eq!(ime.process_key(ImeKey::Cancel), ImeOutcome::Ignored);
    assert_eq!(InputLanguage::Latin.next(), InputLanguage::Pinyin);
    assert_eq!(InputLanguage::Pinyin.next(), InputLanguage::DeadKeys);
    assert_eq!(InputLanguage::DeadKeys.next(), InputLanguage::Latin);

    let mut pinyin = InputMethod::new(InputLanguage::Pinyin);
    assert_eq!(pinyin.process_key(ImeKey::Char('n')), ImeOutcome::Updated);
    assert_eq!(pinyin.process_key(ImeKey::Char('i')), ImeOutcome::Updated);
    assert!(pinyin.is_composing());
    assert_eq!(pinyin.preedit(), "ni");
    assert_eq!(pinyin.candidates().len(), 3);
    assert_eq!(pinyin.process_key(ImeKey::Char('\n')), ImeOutcome::Ignored);
    assert_eq!(pinyin.preedit(), "ni");
    assert_eq!(pinyin.candidates().len(), 3);
    assert_eq!(pinyin.selected_candidate(), Some("你"));
    assert!(must_some(pinyin.summary()).contains("Candidate 1 of 3: 你."));
    assert_eq!(
        pinyin.process_key(ImeKey::CandidateNext),
        ImeOutcome::Updated
    );
    assert_eq!(pinyin.selected_candidate(), Some("呢"));
    assert_eq!(
        pinyin.process_key(ImeKey::CandidatePrevious),
        ImeOutcome::Updated
    );
    assert_eq!(pinyin.selected_candidate(), Some("你"));
    assert_eq!(
        pinyin.process_key(ImeKey::Char(' ')),
        ImeOutcome::Committed("你".to_string())
    );
    assert!(!pinyin.is_composing());
    assert_eq!(pinyin.process_key(ImeKey::Char('h')), ImeOutcome::Updated);
    assert_eq!(pinyin.process_key(ImeKey::Char('a')), ImeOutcome::Updated);
    assert_eq!(pinyin.process_key(ImeKey::Char('o')), ImeOutcome::Updated);
    assert_eq!(
        pinyin.process_key(ImeKey::Char('2')),
        ImeOutcome::Committed("号".to_string())
    );
    assert_eq!(
        pinyin.process_key(ImeKey::Char(' ')),
        ImeOutcome::Committed(" ".to_string())
    );

    for ch in "nihao".chars() {
        assert_eq!(pinyin.process_key(ImeKey::Char(ch)), ImeOutcome::Updated);
    }
    assert_eq!(pinyin.candidates(), &["你好".to_string()]);
    assert_eq!(
        pinyin.process_key(ImeKey::Commit),
        ImeOutcome::Committed("你好".to_string())
    );
    assert_eq!(pinyin.process_key(ImeKey::Commit), ImeOutcome::Ignored);

    for ch in "ni".chars() {
        assert_eq!(pinyin.process_key(ImeKey::Char(ch)), ImeOutcome::Updated);
    }
    assert_eq!(
        pinyin.process_key(ImeKey::Char('!')),
        ImeOutcome::Committed("你!".to_string())
    );
    assert_eq!(pinyin.process_key(ImeKey::Cancel), ImeOutcome::Ignored);
    assert_eq!(pinyin.process_key(ImeKey::Char('n')), ImeOutcome::Updated);
    assert_eq!(pinyin.process_key(ImeKey::Backspace), ImeOutcome::Cancelled);
    assert!(!pinyin.is_composing());
    assert_eq!(pinyin.process_key(ImeKey::Cancel), ImeOutcome::Ignored);
    for _ in 0..40 {
        let _ = pinyin.process_key(ImeKey::Char('a'));
    }
    assert_eq!(pinyin.preedit().chars().count(), 32);
    assert_eq!(pinyin.process_key(ImeKey::Char('a')), ImeOutcome::Ignored);
    pinyin.clear();
    let mut candidates = Vec::new();
    pinyin_candidates("hao", &mut candidates);
    assert_eq!(candidates.len(), 3);
    assert_eq!(candidates.first().map(String::as_str), Some("好"));

    let mut dead = InputMethod::new(InputLanguage::DeadKeys);
    assert_eq!(dead.process_key(ImeKey::Char('\'')), ImeOutcome::Updated);
    assert_eq!(dead.dead_key(), Some('\''));
    assert!(must_some(dead.summary()).contains("dead key"));
    assert_eq!(dead.process_key(ImeKey::Char('\n')), ImeOutcome::Ignored);
    assert_eq!(dead.dead_key(), Some('\''));
    assert!(dead.is_composing());
    assert_eq!(
        dead.process_key(ImeKey::Char('e')),
        ImeOutcome::Committed("é".to_string())
    );
    assert!(!dead.is_composing());
    assert_eq!(dead.process_key(ImeKey::Char('~')), ImeOutcome::Updated);
    assert_eq!(
        dead.process_key(ImeKey::Char('n')),
        ImeOutcome::Committed("ñ".to_string())
    );
    assert_eq!(dead.process_key(ImeKey::Char('"')), ImeOutcome::Updated);
    assert_eq!(
        dead.process_key(ImeKey::Char('u')),
        ImeOutcome::Committed("ü".to_string())
    );
    assert_eq!(dead.process_key(ImeKey::Char('\'')), ImeOutcome::Updated);
    assert_eq!(
        dead.process_key(ImeKey::Char('x')),
        ImeOutcome::Committed("'x".to_string())
    );
    assert_eq!(dead.process_key(ImeKey::Char('\'')), ImeOutcome::Updated);
    assert_eq!(dead.process_key(ImeKey::Backspace), ImeOutcome::Cancelled);
    assert_eq!(dead.process_key(ImeKey::Char('\'')), ImeOutcome::Updated);
    assert_eq!(
        dead.process_key(ImeKey::Commit),
        ImeOutcome::Committed("'".to_string())
    );
    assert_eq!(
        dead.process_key(ImeKey::Char('z')),
        ImeOutcome::Committed("z".to_string())
    );
    dead.set_language(InputLanguage::Latin);
    assert_eq!(dead.language(), InputLanguage::Latin);
}

#[test]
fn screen_reader_speech_live_announcements_focus_history_and_projection() {
    let mut reader = ScreenReader::new(true, SpeechVerbosity::Standard);
    let first = must_some(reader.speak("polite one", Politeness::Polite));
    let second = must_some(reader.speak("polite two", Politeness::Polite));
    assert!(second > first);
    assert_eq!(reader.pending_len(), 2);
    let alert = must_some(reader.speak("alert", Politeness::Assertive));
    assert!(alert > second);
    assert_eq!(reader.pending_len(), 1);
    let pending = must_some(reader.next_pending());
    assert_eq!(pending.text, "alert");
    assert_eq!(pending.politeness, Politeness::Assertive);
    assert_eq!(reader.transcript().len(), 3);
    reader.set_enabled(false);
    assert!(reader.speak("silent", Politeness::Polite).is_none());
    assert_eq!(reader.transcript().len(), 3);
    let mut speech = String::new();
    write_speech_projection(&reader, &mut speech);
    assert!(speech.contains("1|polite|polite one"));
    assert!(speech.contains("3|assertive|alert"));
    let mut escape_reader = ScreenReader::new(true, SpeechVerbosity::Standard);
    assert!(
        escape_reader
            .speak("line|break\r\nnext", Politeness::Polite)
            .is_some()
    );
    let mut escaped = String::new();
    write_speech_projection(&escape_reader, &mut escaped);
    assert_eq!(escaped, "1|polite|line\\|break\\r\\nnext\n");

    let tree = simple_session_tree();
    let alpha = must_some(tree.by_key("alpha"));
    let alpha_node = must_some(tree.node(alpha));
    let terse = format_spoken_node(alpha_node, Some((1, 2)), SpeechVerbosity::Terse);
    let standard = format_spoken_node(alpha_node, Some((1, 2)), SpeechVerbosity::Standard);
    let verbose = format_spoken_node(
        &alpha_node.clone().with_description("First action"),
        Some((1, 2)),
        SpeechVerbosity::Verbose,
    );
    assert_eq!(terse, "Alpha, button");
    assert_eq!(standard, "Alpha, button, 1 of 2");
    assert!(verbose.contains("1 of 2"));
    assert!(verbose.contains("First action"));

    let prefs = Preferences {
        speech_verbosity: SpeechVerbosity::Standard,
        ..Preferences::default()
    };
    let mut session = must_ok(AccessibilitySession::new(tree, prefs));
    assert_eq!(session.focused_key(), Some("alpha"));
    assert!(all_session_spoken(&session).contains("Alpha, button, 1 of 2"));
    let _ = must_ok(session.focus_key("beta"));
    assert_eq!(session.focused_key(), Some("beta"));
    let _ = must_err(session.focus_key("skip"));
    assert_eq!(
        must_err(session.focus_key("skip")),
        AccessError::FocusNotAvailable
    );
    assert_eq!(
        must_err(session.focus_key("hidden")),
        AccessError::FocusNotAvailable
    );

    let mut changed_tree = must_ok(AccessibleTree::application("Simple"));
    let root = changed_tree.root_id();
    let _ = must_ok(
        changed_tree.add_child(
            root,
            AccessibleNode::new("alpha", Role::Button, "Alpha", Rect::new(10, 10, 100, 30))
                .with_action(Action::Inspect)
                .with_focusable(),
        ),
    );
    let _ = must_ok(
        changed_tree.add_child(
            root,
            AccessibleNode::new("beta", Role::Button, "Beta", Rect::new(120, 10, 100, 30))
                .with_action(Action::Edit)
                .with_focusable(),
        ),
    );
    let _ = must_ok(
        changed_tree.add_child(
            root,
            AccessibleNode::new("status", Role::Status, "Status", Rect::new(10, 60, 300, 24))
                .with_value("draft updated")
                .with_live(LiveKind::Polite),
        ),
    );
    must_ok(session.sync_tree(changed_tree));
    assert_eq!(session.focused_key(), Some("beta"));
    assert!(last_session_spoken(&session).contains("draft updated"));
    assert_eq!(
        must_some(session.reader().last_utterance()).politeness,
        Politeness::Polite
    );

    let mut urgent_tree = must_ok(AccessibleTree::application("Simple"));
    let root = urgent_tree.root_id();
    let _ = must_ok(
        urgent_tree.add_child(
            root,
            AccessibleNode::new("alpha", Role::Button, "Alpha", Rect::new(10, 10, 100, 30))
                .with_action(Action::Inspect)
                .with_focusable(),
        ),
    );
    let _ = must_ok(
        urgent_tree.add_child(
            root,
            AccessibleNode::new("beta", Role::Button, "Beta", Rect::new(120, 10, 100, 30))
                .with_action(Action::Edit)
                .with_focusable(),
        ),
    );
    let _ = must_ok(
        urgent_tree.add_child(
            root,
            AccessibleNode::new("status", Role::Status, "Status", Rect::new(10, 60, 300, 24))
                .with_value("urgent alert")
                .with_live(LiveKind::Assertive),
        ),
    );
    must_ok(session.sync_tree(urgent_tree));
    assert_eq!(session.focused_key(), Some("beta"));
    assert_eq!(last_session_spoken(&session), "urgent alert");
    assert_eq!(
        must_some(session.reader().last_utterance()).politeness,
        Politeness::Assertive
    );

    let _ = must_ok(session.focus_key("alpha"));
    let _ = must_ok(session.focus_key("beta"));
    session.set_speech_verbosity(SpeechVerbosity::Verbose);
    assert!(last_session_spoken(&session).contains("Speech verbosity verbose."));
    let read = must_some(session.read_focused());
    assert!(read.contains("Beta, button, 2 of 2"));
    assert!(session.read_all() >= 3);
    let mut projection = String::new();
    write_screen_reader_projection(session.tree(), session.focus(), &mut projection);
    assert!(projection.contains("button|beta|name=Beta"));
    assert!(projection.contains("focused"));
    session.set_screen_reader_enabled(false);
    let len = session.reader().transcript().len();
    assert!(session.read_focused().is_some());
    assert_eq!(session.reader().transcript().len(), len);
    session.set_screen_reader_enabled(true);
    assert!(last_session_spoken(&session).contains("Screen reader enabled."));
}

fn all_session_spoken(session: &AccessibilitySession) -> String {
    let parts: Vec<&str> = session
        .reader()
        .transcript()
        .iter()
        .map(|utterance| utterance.text.as_str())
        .collect();
    parts.join(" | ")
}

fn last_session_spoken(session: &AccessibilitySession) -> String {
    match session.reader().last_utterance() {
        Some(utterance) => utterance.text.clone(),
        None => String::new(),
    }
}

#[test]
fn alternative_controls_voice_and_switch_complete_workflow_and_protected_confirmation() {
    assert_eq!(parse_voice_command("next"), Some(VoiceIntent::Next));
    assert_eq!(
        parse_voice_command("  NEXT   item "),
        Some(VoiceIntent::Next)
    );
    assert_eq!(parse_voice_command("read all"), Some(VoiceIntent::ReadAll));
    assert_eq!(
        parse_voice_command("confirm send"),
        Some(VoiceIntent::Confirm)
    );
    assert_eq!(
        parse_voice_command("stop workflow"),
        Some(VoiceIntent::Stop)
    );
    assert_eq!(parse_voice_command("open the pod bay doors"), None);
    assert_eq!(ControlScheme::Keyboard.next(), ControlScheme::SingleSwitch);
    assert_eq!(ControlScheme::SingleSwitch.next(), ControlScheme::Voice);
    assert_eq!(ControlScheme::Voice.next(), ControlScheme::Keyboard);

    let mut scanner = SwitchScanner::new();
    scanner.sync(1, 4);
    assert_eq!(scanner.cursor(), 1);
    assert_eq!(scanner.tick(4), Some(2));
    assert_eq!(scanner.tick(4), Some(3));
    assert_eq!(scanner.tick(4), Some(0));
    scanner.note_selection();
    assert_eq!(scanner.ticks(), 3);
    assert_eq!(scanner.selections(), 1);
    assert_eq!(scanner.tick(0), None);

    // Voice-only route, including protected confirmation.
    let mut voice = must_ok(ReferenceWorkflow::new(Preferences {
        control_scheme: ControlScheme::Voice,
        ..Preferences::default()
    }));
    assert_eq!(
        must_err(voice.handle_input(
            InputSource::Keyboard,
            InputEvent::Voice("bogus".to_string())
        )),
        AccessError::UnknownVoiceCommand
    );
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("next heading".to_string()),
    );
    assert!(last_spoken(&voice).contains("Release draft workflow, heading"));
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("next region".to_string()),
    );
    assert!(last_spoken(&voice).contains("Plan summary, region"));
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("next".to_string()),
    );
    assert_eq!(voice.session().focused_key(), Some(KEY_INSPECT));
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("activate".to_string()),
    );
    assert_eq!(voice.phase(), WorkflowPhase::Inspect);
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("read all".to_string()),
    );
    assert!(all_spoken(&voice).contains("Plan details, heading"));
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("back".to_string()),
    );
    assert_eq!(voice.phase(), WorkflowPhase::Review);
    assert_eq!(voice.session().focused_key(), Some(KEY_INSPECT));
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("next".to_string()),
    );
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("next".to_string()),
    );
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("next".to_string()),
    );
    assert_eq!(voice.session().focused_key(), Some(KEY_FINISH));
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("activate".to_string()),
    );
    assert_eq!(voice.phase(), WorkflowPhase::Confirming);
    assert_eq!(voice.session().focused_key(), Some(KEY_CANCEL));
    assert_eq!(
        must_err(voice.handle_input(
            InputSource::VoiceControl,
            InputEvent::Voice("confirm".to_string())
        )),
        AccessError::VoiceActionUnavailable
    );
    assert_eq!(voice.phase(), WorkflowPhase::Confirming);
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("next".to_string()),
    );
    assert_eq!(voice.session().focused_key(), Some(KEY_CONFIRM));
    assert_eq!(
        must_err(voice.handle_input(
            InputSource::Synthetic,
            InputEvent::Voice("confirm".to_string())
        )),
        AccessError::SyntheticProtectedInput
    );
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("confirm".to_string()),
    );
    assert_eq!(voice.phase(), WorkflowPhase::Finished);
    assert!(voice.is_finished());
    assert!(all_spoken(&voice).contains("protected confirmation dialog"));

    // Voice settings commands and stop escape route.
    let mut voice_settings = must_ok(ReferenceWorkflow::new(Preferences {
        control_scheme: ControlScheme::Voice,
        ..Preferences::default()
    }));
    press_input(
        &mut voice_settings,
        InputSource::VoiceControl,
        InputEvent::Voice("magnify in".to_string()),
    );
    assert!(voice_settings.session().magnifier().enabled());
    assert_eq!(voice_settings.session().magnifier().zoom_percent(), 300);
    press_input(
        &mut voice_settings,
        InputSource::VoiceControl,
        InputEvent::Voice("less contrast".to_string()),
    );
    assert_eq!(voice_settings.session().contrast_mode(), ContrastMode::High);
    press_input(
        &mut voice_settings,
        InputSource::VoiceControl,
        InputEvent::Voice("stop".to_string()),
    );
    assert_eq!(voice_settings.phase(), WorkflowPhase::Stopped);
    assert_eq!(voice_settings.outcome(), Some(&WorkflowOutcome::Stopped));
    assert_eq!(
        must_err(voice_settings.handle_input(InputSource::VoiceControl, InputEvent::SwitchTick)),
        AccessError::AlternativeControlDisabled
    );
    press_input(
        &mut voice_settings,
        InputSource::VoiceControl,
        InputEvent::Voice("toggle magnifier".to_string()),
    );
    assert!(!voice_settings.session().magnifier().enabled());

    // Single-switch route, including safe default Cancel and explicit Confirm.
    let mut switch = must_ok(ReferenceWorkflow::new(Preferences {
        control_scheme: ControlScheme::SingleSwitch,
        ..Preferences::default()
    }));
    scan_to(&mut switch, KEY_INSPECT, "Inspect plan");
    press_input(
        &mut switch,
        InputSource::AssistiveSwitch,
        InputEvent::SwitchSelect,
    );
    assert_eq!(switch.phase(), WorkflowPhase::Inspect);
    assert_eq!(switch.session().focused_key(), Some(KEY_BACK));
    press_input(
        &mut switch,
        InputSource::AssistiveSwitch,
        InputEvent::SwitchSelect,
    );
    assert_eq!(switch.phase(), WorkflowPhase::Review);
    assert_eq!(switch.session().focused_key(), Some(KEY_INSPECT));
    scan_to(&mut switch, KEY_FINISH, "Finish and send");
    press_input(
        &mut switch,
        InputSource::AssistiveSwitch,
        InputEvent::SwitchSelect,
    );
    assert_eq!(switch.phase(), WorkflowPhase::Confirming);
    assert_eq!(switch.session().focused_key(), Some(KEY_CANCEL));
    press_input(
        &mut switch,
        InputSource::AssistiveSwitch,
        InputEvent::SwitchSelect,
    );
    assert_eq!(switch.phase(), WorkflowPhase::Review);
    assert!(all_spoken(&switch).contains("Protected confirmation cancelled. Nothing was sent."));
    assert_eq!(switch.session().focused_key(), Some(KEY_FINISH));
    press_input(
        &mut switch,
        InputSource::AssistiveSwitch,
        InputEvent::SwitchSelect,
    );
    assert_eq!(switch.phase(), WorkflowPhase::Confirming);
    assert_eq!(switch.session().focused_key(), Some(KEY_CANCEL));
    scan_to(&mut switch, KEY_CONFIRM, "Confirm send");
    let selections_before = switch.session().scanner().selections();
    let focus_before = switch.session().focused_key().map(str::to_string);
    assert_eq!(
        must_err(switch.handle_input(InputSource::Synthetic, InputEvent::SwitchSelect)),
        AccessError::SyntheticProtectedInput
    );
    assert_eq!(switch.phase(), WorkflowPhase::Confirming);
    assert_eq!(
        switch.session().focused_key().map(str::to_string),
        focus_before
    );
    assert_eq!(switch.session().scanner().selections(), selections_before);
    press_input(
        &mut switch,
        InputSource::AssistiveSwitch,
        InputEvent::SwitchSelect,
    );
    assert_eq!(switch.phase(), WorkflowPhase::Finished);
    assert!(switch.is_finished());
    assert_eq!(
        switch.session().scanner().selections(),
        selections_before + 1
    );
    assert!(switch.session().scanner().selections() >= 4);
    assert!(all_spoken(&switch).contains("protected confirmation dialog"));
}

#[test]
fn workflow_bounds_draft_growth_and_keeps_semantic_status_live() {
    let mut workflow = must_ok(ReferenceWorkflow::new(Preferences::default()));
    let allowed = MAX_DRAFT_CHARS - workflow.draft().chars().count();
    type_text(&mut workflow, &"x".repeat(allowed));
    assert_eq!(workflow.draft().chars().count(), MAX_DRAFT_CHARS);
    type_text(&mut workflow, "y");
    assert_eq!(workflow.draft().chars().count(), MAX_DRAFT_CHARS);
    assert!(all_spoken(&workflow).contains(&format!(
        "Draft limit of {MAX_DRAFT_CHARS} characters reached."
    )));
    assert_eq!(workflow.phase(), WorkflowPhase::Review);

    let hidden_tree = simple_session_tree();
    let session = must_ok(AccessibilitySession::new(
        hidden_tree,
        Preferences::default(),
    ));
    assert_eq!(session.focus_order().len(), 2);
    let mut projection = String::new();
    session.write_state_projection(&mut projection);
    assert!(projection.contains("status"));
    assert!(projection.contains("direction=left-to-right"));
}

#[test]
fn hidden_subtrees_are_inaccessible_and_live_transitions_announce() {
    let mut initial = must_ok(AccessibleTree::application("Transitions"));
    let root = initial.root_id();
    let _ = must_ok(
        initial.add_child(
            root,
            AccessibleNode::new("status", Role::Status, "Status", Rect::new(10, 10, 300, 24))
                .with_value("one"),
        ),
    );
    let mut session = must_ok(AccessibilitySession::new(initial, Preferences::default()));
    assert!(session.reader().last_utterance().is_none());
    let mut live = must_ok(AccessibleTree::application("Transitions"));
    let root = live.root_id();
    let _ = must_ok(
        live.add_child(
            root,
            AccessibleNode::new("status", Role::Status, "Status", Rect::new(10, 10, 300, 24))
                .with_value("one")
                .with_live(LiveKind::Polite),
        ),
    );
    must_ok(session.sync_tree(live));
    assert_eq!(last_session_spoken(&session), "one");

    let mut tree = must_ok(AccessibleTree::application("Hidden"));
    let root = tree.root_id();
    let group = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new(
                "group",
                Role::Region,
                "Hidden group",
                Rect::new(10, 10, 500, 200),
            )
            .with_hidden(),
        ),
    );
    let _ = must_ok(
        tree.add_child(
            group,
            AccessibleNode::new(
                "hidden-child",
                Role::Button,
                "Hidden child",
                Rect::new(20, 20, 100, 30),
            )
            .with_action(Action::Inspect)
            .with_focusable(),
        ),
    );
    let _ = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new(
                "visible",
                Role::Button,
                "Visible button",
                Rect::new(20, 220, 100, 30),
            )
            .with_action(Action::Inspect)
            .with_focusable(),
        ),
    );
    must_ok(tree.validate());
    let order: Vec<&str> = tree
        .focus_order(None)
        .iter()
        .filter_map(|id| tree.node(*id))
        .map(|node| node.key.as_str())
        .collect();
    assert_eq!(order, vec!["visible"]);
    let mut session = must_ok(AccessibilitySession::new(tree, Preferences::default()));
    assert_eq!(session.focused_key(), Some("visible"));
    assert_eq!(
        must_err(session.focus_key("hidden-child")),
        AccessError::FocusNotAvailable
    );
    assert_eq!(session.read_all(), 1);
    assert!(!all_session_spoken(&session).contains("Hidden child"));

    let mut visible_tree = must_ok(AccessibleTree::application("Focus"));
    let root = visible_tree.root_id();
    let group = must_ok(visible_tree.add_child(
        root,
        AccessibleNode::new("group", Role::Region, "Group", Rect::new(10, 10, 500, 200)),
    ));
    let _ = must_ok(
        visible_tree.add_child(
            group,
            AccessibleNode::new("child", Role::Button, "Child", Rect::new(20, 20, 100, 30))
                .with_action(Action::Inspect)
                .with_focusable(),
        ),
    );
    let _ = must_ok(
        visible_tree.add_child(
            root,
            AccessibleNode::new(
                "outside",
                Role::Button,
                "Outside",
                Rect::new(20, 220, 100, 30),
            )
            .with_action(Action::Inspect)
            .with_focusable(),
        ),
    );
    let mut focus_session = must_ok(AccessibilitySession::new(
        visible_tree,
        Preferences::default(),
    ));
    assert_eq!(focus_session.focused_key(), Some("child"));
    let mut hidden_tree = must_ok(AccessibleTree::application("Focus"));
    let root = hidden_tree.root_id();
    let group = must_ok(
        hidden_tree.add_child(
            root,
            AccessibleNode::new("group", Role::Region, "Group", Rect::new(10, 10, 500, 200))
                .with_hidden(),
        ),
    );
    let _ = must_ok(
        hidden_tree.add_child(
            group,
            AccessibleNode::new("child", Role::Button, "Child", Rect::new(20, 20, 100, 30))
                .with_action(Action::Inspect)
                .with_focusable(),
        ),
    );
    let _ = must_ok(
        hidden_tree.add_child(
            root,
            AccessibleNode::new(
                "outside",
                Role::Button,
                "Outside",
                Rect::new(20, 220, 100, 30),
            )
            .with_action(Action::Inspect)
            .with_focusable(),
        ),
    );
    must_ok(focus_session.sync_tree(hidden_tree));
    assert_eq!(focus_session.focused_key(), Some("outside"));
    assert_eq!(focus_session.read_all(), 1);
}

#[test]
fn changed_protected_modal_prompt_is_represented_and_unchanged_prompt_is_not_repeated() {
    let mut session = must_ok(AccessibilitySession::new(
        must_ok(protected_confirmation_tree("First review prompt.")),
        Preferences::default(),
    ));
    assert_eq!(session.focused_key(), Some(KEY_CANCEL));
    assert_eq!(session.presented_modal_key(), Some(KEY_DIALOG));
    assert!(all_session_spoken(&session).contains("First review prompt."));
    let transcript_len = session.reader().transcript().len();
    must_ok(session.sync_tree(must_ok(protected_confirmation_tree("First review prompt."))));
    assert_eq!(session.reader().transcript().len(), transcript_len);
    must_ok(session.sync_tree(must_ok(protected_confirmation_tree(
        "Second review prompt.",
    ))));
    assert!(session.reader().transcript().len() > transcript_len);
    assert!(last_session_spoken(&session).contains("Second review prompt."));
    assert_eq!(session.presented_modal_key(), Some(KEY_DIALOG));
    let _ = must_ok(session.focus_key(KEY_CONFIRM));
    let events = must_ok(session.handle_key(InputSource::Keyboard, Key::Enter));
    assert!(events.iter().any(|event| matches!(
        event,
        SessionEvent::Activated {
            action: Action::Confirm,
            ..
        }
    )));
}

#[test]
fn runtime_settings_updates_are_reflected_in_preferences() {
    let mut workflow = must_ok(ReferenceWorkflow::new(Preferences::default()));
    let session = workflow.session_mut();
    session.set_contrast_mode(ContrastMode::High);
    assert_eq!(session.preferences().contrast_mode, ContrastMode::High);
    session.set_screen_reader_enabled(false);
    assert!(!session.preferences().screen_reader_enabled);
    session.set_speech_verbosity(SpeechVerbosity::Verbose);
    assert_eq!(
        session.preferences().speech_verbosity,
        SpeechVerbosity::Verbose
    );
    session.set_screen_reader_enabled(true);
    assert!(session.preferences().screen_reader_enabled);
    must_ok(session.set_magnifier_enabled(true));
    assert!(session.preferences().magnifier_enabled);
    must_ok(session.set_magnifier_zoom(300));
    assert_eq!(session.preferences().magnifier_zoom_percent, 300);
    must_ok(session.set_magnifier_enabled(false));
    assert!(!session.preferences().magnifier_enabled);
}

#[test]
fn magnifier_surface_resize_and_reduced_follow_keep_bounds() {
    let mut magnifier = Magnifier::new();
    magnifier.set_surface(Rect::new(0, 0, 960, 600), true);
    must_ok(magnifier.set_zoom_percent(300, None, true));
    magnifier.set_enabled(true, Some(Rect::new(880, 520, 80, 40)), true);
    assert_eq!(
        magnifier.target_source_rect(),
        Rect::new(640, 400, 320, 200)
    );
    magnifier.pan_by(-540, -300, false);
    assert!(magnifier.is_animating());
    magnifier.advance_motion(1, false);
    magnifier.set_surface(Rect::new(0, 0, 640, 400), false);
    magnifier.advance_motion(1, false);
    let source = magnifier.source_rect();
    assert!(source.x >= 0 && source.y >= 0);
    assert!(source.right() <= 640 && source.bottom() <= 400);
    let target = magnifier.target_source_rect();
    magnifier.follow_focus(target, true);
    assert!(!magnifier.is_animating());
    assert_eq!(magnifier.source_rect(), magnifier.target_source_rect());

    let mut zooming = Magnifier::new();
    zooming.set_surface(Rect::new(0, 0, 960, 600), true);
    must_ok(zooming.set_zoom_percent(300, None, true));
    zooming.set_enabled(true, Some(Rect::new(880, 520, 80, 40)), true);
    assert_eq!(zooming.target_source_rect(), Rect::new(640, 400, 320, 200));
    must_ok(zooming.set_zoom_percent(150, Some(Rect::new(20, 20, 80, 40)), false));
    let zoomed = zooming.source_rect();
    assert!(zoomed.x >= 0 && zoomed.y >= 0);
    assert!(zoomed.right() <= 960 && zoomed.bottom() <= 600);
    zooming.advance_motion(1, false);
    let zoomed = zooming.source_rect();
    assert!(zoomed.x >= 0 && zoomed.y >= 0);
    assert!(zoomed.right() <= 960 && zoomed.bottom() <= 600);
}

#[test]
fn session_clears_ime_when_focus_stops_accepting_text() {
    let mut tree = must_ok(AccessibleTree::application("ImeSync"));
    let root = tree.root_id();
    let _ = must_ok(
        tree.add_child(
            root,
            AccessibleNode::new(
                "field",
                Role::TextInput,
                "Field",
                Rect::new(20, 20, 300, 40),
            )
            .with_focusable(),
        ),
    );
    let prefs = Preferences {
        input_language: InputLanguage::Pinyin,
        ..Preferences::default()
    };
    let mut session = must_ok(AccessibilitySession::new(tree, prefs));
    assert_eq!(session.focused_key(), Some("field"));
    let _ = must_ok(session.handle_key(InputSource::Keyboard, Key::Char('n')));
    assert!(session.input_method().is_composing());
    let mut changed = must_ok(AccessibleTree::application("ImeSync"));
    let root = changed.root_id();
    let _ = must_ok(
        changed.add_child(
            root,
            AccessibleNode::new("field", Role::Button, "Field", Rect::new(20, 20, 300, 40))
                .with_action(Action::Inspect)
                .with_focusable(),
        ),
    );
    must_ok(session.sync_tree(changed));
    assert_eq!(session.focused_key(), Some("field"));
    assert!(!session.input_method().is_composing());
    assert_eq!(session.input_method().preedit(), "");
}

#[test]
fn access_drill_reports_end_to_end_pass() {
    let prefs = Preferences {
        scale_percent: 150,
        direction: LayoutDirection::Rtl,
        reduced_motion: true,
        contrast_mode: ContrastMode::High,
        magnifier_enabled: true,
        ..Preferences::default()
    };
    let run = run_screenplay(prefs);
    assert_eq!(run.outcome.label(), "finished");
    assert!(run.transcript.contains("protected confirmation dialog"));
    assert!(run.transcript.contains("Workflow finished. Draft sent."));
    assert_eq!(run.magnifier_source, run.magnifier_target);
    assert!(!run.magnifier_animating);

    let mut voice = must_ok(ReferenceWorkflow::new(Preferences {
        control_scheme: ControlScheme::Voice,
        ..Preferences::default()
    }));
    for _ in 0..4 {
        press_input(
            &mut voice,
            InputSource::VoiceControl,
            InputEvent::Voice("next".to_string()),
        );
    }
    assert_eq!(voice.session().focused_key(), Some(KEY_FINISH));
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("activate".to_string()),
    );
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("next".to_string()),
    );
    press_input(
        &mut voice,
        InputSource::VoiceControl,
        InputEvent::Voice("confirm".to_string()),
    );
    assert!(voice.is_finished());

    let mut ime = InputMethod::new(InputLanguage::Pinyin);
    for ch in "nihao".chars() {
        let _ = ime.process_key(ImeKey::Char(ch));
    }
    assert_eq!(
        ime.process_key(ImeKey::Commit),
        ImeOutcome::Committed("你好".to_string())
    );
    assert_eq!(
        contrast_ratio_x100(Color::new(0, 0, 0), Color::new(255, 255, 255)),
        2100
    );
    let mut tree = simple_session_tree();
    let root = tree.root_id();
    assert_eq!(
        must_err(
            tree.add_child(
                root,
                AccessibleNode::new("alpha", Role::Button, "Dup", Rect::new(10, 80, 50, 20))
                    .with_action(Action::Inspect)
                    .with_focusable(),
            )
        ),
        AccessError::DuplicateKey
    );
    must_ok(tree.validate());
    let mut scanner = SwitchScanner::new();
    assert_eq!(scanner.tick(2), Some(1));
    assert_eq!(
        parse_voice_command("confirm send"),
        Some(VoiceIntent::Confirm)
    );

    println!(
        "ACCESS_DRILL status=pass keyboard_spoken=1 protected_confirmation=1 scale=1 rtl=1 reduced_motion=1 screen_reader=1 live_announcements=1 magnification=1 contrast=1 input_methods=1 alternative_controls=1 semantic_navigation=1 tree_validation=1"
    );
}
