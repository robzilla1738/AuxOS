//! Headless generated-view contract tests: parser/validator bounds, action identity and
//! declaration binding, accessibility metadata, invalid layouts, focus order, model refresh
//! with preserved edits, protected-approval denial, and the built-in editable fallback.

use auxos_generated_ui::{
    AccessibilityEntry, FALLBACK_EDITOR_KEY, GeneratedUi, InputProvenance, MAX_ACTIONS, MAX_EDITS,
    MAX_NAME_BYTES, MAX_NODES, MAX_SOURCE_BYTES, MAX_TEXT_BYTES, MAX_TOKEN_BYTES, MAX_TREE_DEPTH,
    PROTECTED_APPROVAL_ACTION, Rect, RefreshReport, Role, ScriptStep, UiError, UiEvent, ViewError,
    compile_view, parse_view, run_script, validate_view,
};

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn fixture_source(model: u64, title: &str, status: &str, note: &str, disable_done: bool) -> String {
    let disabled = if disable_done { " disabled=true" } else { "" };
    format!(
        "view width=640 height=400 model={model} {{\n  \
           action refresh name=\"Refresh model\"\n  \
           action toggle name=\"Toggle done\"\n  \
           action open_item name=\"Open item\"\n  \
           group key=root bounds=0,0,640,320 name=\"Workspace\" {{\n    \
             group key=header bounds=16,16,600,32 name=\"Header\" {{\n      \
               text key=title bounds=20,20,300,24 text=\"{title}\"\n    \
             }}\n    \
             button key=refresh bounds=16,60,120,32 name=\"Refresh\" action=refresh\n    \
             input key=note bounds=16,104,300,40 name=\"Release note\" value=\"{note}\" editable=true\n    \
             checkbox key=done bounds=16,156,200,32 name=\"Mark done\" action=toggle{disabled}\n    \
             text key=status bounds=16,200,300,24 text=\"{status}\"\n    \
             button key=open bounds=16,236,120,32 name=\"Open item\" action=open_item\n  \
           }}\n\
         }}"
    )
}

fn view_with(body: &str) -> String {
    format!("view width=640 height=400 model=1 {{\n{body}\n}}")
}

fn view_with_actions(actions: &str, nodes: &str) -> String {
    format!("view width=640 height=400 model=1 {{\n{actions}\n{nodes}\n}}")
}

fn actions_and_tree(actions: &str, children: &str) -> String {
    format!(
        "view width=640 height=400 model=1 {{\n{actions}\n  \
           group key=root bounds=0,0,640,320 {{\n{children}\n  }}\n}}"
    )
}

fn compile_err(source: &str) -> ViewError {
    must_err(compile_view(source))
}

fn parse_err(source: &str) -> ViewError {
    must_err(parse_view(source))
}

#[test]
fn scripted_views_drill_covers_acceptance() {
    let source1 = fixture_source(1, "Tasks", "Ready", "Initial", false);
    let mut ui = must_ok(GeneratedUi::new(&source1));

    assert_eq!(ui.view().model(), 1);
    assert_eq!(ui.view().viewport(), (640, 400));
    assert!(!ui.is_fallback());
    assert_eq!(ui.focused_key(), Some("refresh"));

    let declared: Vec<&str> = ui
        .view()
        .actions()
        .iter()
        .map(|action| action.id.as_str())
        .collect();
    assert_eq!(declared, vec!["refresh", "toggle", "open_item"]);

    let focus_order: Vec<&str> = ui
        .view()
        .focus_order()
        .into_iter()
        .map(|node| node.key.as_str())
        .collect();
    assert_eq!(focus_order, vec!["refresh", "note", "done", "open"]);

    let entries = ui.view().accessibility(ui.focused_key());
    assert_eq!(entries.len(), 8);
    assert_eq!(
        entries[0],
        AccessibilityEntry {
            key: "root".to_string(),
            role: Role::Group,
            name: "Workspace".to_string(),
            value: None,
            focusable: false,
            focused: false,
            disabled: false,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 640,
                height: 320,
            },
        }
    );
    assert_eq!(entries[1].key, "header");
    assert_eq!(entries[2].key, "title");
    assert_eq!(entries[2].role, Role::Text);
    assert_eq!(entries[2].name, "Tasks");
    assert_eq!(entries[3].key, "refresh");
    assert_eq!(entries[3].name, "Refresh");
    assert!(entries[3].focusable);
    assert!(entries[3].focused);
    assert_eq!(entries[4].key, "note");
    assert_eq!(entries[4].role, Role::Input);
    assert_eq!(entries[4].name, "Release note");
    assert_eq!(entries[4].value.as_deref(), Some("Initial"));
    assert_eq!(entries[5].key, "done");
    assert_eq!(entries[5].role, Role::Checkbox);
    assert_eq!(entries[6].role, Role::Text);
    assert_eq!(entries[6].name, "Ready");
    assert_eq!(entries[7].key, "open");
    assert_eq!(entries[7].role, Role::Button);

    let steps = [
        ScriptStep::Edit {
            key: "note",
            value: "Edited release note",
        },
        ScriptStep::FocusNext,
        ScriptStep::FocusNext,
        ScriptStep::ActivateFocused {
            provenance: InputProvenance::SyntheticScripted,
        },
        ScriptStep::ActivateAction {
            action_id: "refresh",
            provenance: InputProvenance::HardwareTrusted,
        },
        ScriptStep::ActivateAction {
            action_id: PROTECTED_APPROVAL_ACTION,
            provenance: InputProvenance::HardwareTrusted,
        },
        ScriptStep::ActivateAction {
            action_id: PROTECTED_APPROVAL_ACTION,
            provenance: InputProvenance::SyntheticScripted,
        },
        ScriptStep::ActivateKey {
            key: "protected-approval-region",
            provenance: InputProvenance::HardwareTrusted,
        },
        ScriptStep::Edit {
            key: "title",
            value: "Nope",
        },
        ScriptStep::FocusPrevious,
        ScriptStep::FocusKey { key: "done" },
    ];
    let events = run_script(&mut ui, &steps);
    assert_eq!(events.len(), steps.len());
    assert_eq!(
        events[0],
        Ok(UiEvent::Edited {
            key: "note".to_string(),
            value: "Edited release note".to_string(),
        })
    );
    assert_eq!(
        events[1],
        Ok(UiEvent::FocusMoved {
            key: Some("note".to_string()),
        })
    );
    assert_eq!(
        events[2],
        Ok(UiEvent::FocusMoved {
            key: Some("done".to_string()),
        })
    );
    assert_eq!(
        events[3],
        Ok(UiEvent::Activated {
            action_id: "toggle".to_string(),
            node_key: "done".to_string(),
            model: 1,
            provenance: InputProvenance::SyntheticScripted,
        })
    );
    assert_eq!(
        events[4],
        Ok(UiEvent::Activated {
            action_id: "refresh".to_string(),
            node_key: "refresh".to_string(),
            model: 1,
            provenance: InputProvenance::HardwareTrusted,
        })
    );
    assert_eq!(
        events[5],
        Err(UiError::ProtectedApprovalDenied(
            PROTECTED_APPROVAL_ACTION.to_string()
        ))
    );
    assert_eq!(
        events[6],
        Err(UiError::ProtectedApprovalDenied(
            PROTECTED_APPROVAL_ACTION.to_string()
        ))
    );
    assert_eq!(
        events[7],
        Err(UiError::UnknownNode(
            "protected-approval-region".to_string()
        ))
    );
    assert_eq!(events[8], Err(UiError::NotEditable("title".to_string())));
    assert_eq!(
        events[9],
        Ok(UiEvent::FocusMoved {
            key: Some("note".to_string()),
        })
    );
    assert_eq!(
        events[10],
        Ok(UiEvent::FocusMoved {
            key: Some("done".to_string()),
        })
    );
    assert_eq!(
        ui.view().node("note").map(|node| node.value.as_str()),
        Some("Edited release note")
    );

    let protected_source = view_with_actions(
        "  action approve_release name=\"Approve release\"",
        "  group key=root bounds=0,0,640,320",
    );
    assert_eq!(
        compile_err(&protected_source),
        ViewError::ProtectedAction(PROTECTED_APPROVAL_ACTION.to_string())
    );
    let undeclared_source = actions_and_tree(
        "",
        "    button key=b bounds=16,60,120,32 name=\"Button\" action=missing",
    );
    assert_eq!(
        compile_err(&undeclared_source),
        ViewError::UndeclaredAction("missing".to_string())
    );

    let source2 = fixture_source(2, "Tasks v2", "Refreshed", "Model default", false);
    let refresh_steps = [ScriptStep::Refresh { source: &source2 }];
    let refresh_events = run_script(&mut ui, &refresh_steps);
    assert_eq!(
        refresh_events[0],
        Ok(UiEvent::Refreshed(RefreshReport {
            model: 2,
            applied_edits: 1,
            kept_edits: 1,
            focus: Some("done".to_string()),
        }))
    );
    assert_eq!(ui.view().model(), 2);
    assert_eq!(ui.focused_key(), Some("done"));
    assert_eq!(
        ui.view().node("note").map(|node| node.value.as_str()),
        Some("Edited release note")
    );
    assert_eq!(
        ui.view().node("title").map(|node| node.text.as_str()),
        Some("Tasks v2")
    );
    assert_eq!(
        ui.view().node("status").map(|node| node.text.as_str()),
        Some("Refreshed")
    );

    let invalid_layout = view_with("  group key=root bounds=0,0,640,400");
    let failed_steps = [ScriptStep::Refresh {
        source: &invalid_layout,
    }];
    let failed_events = run_script(&mut ui, &failed_steps);
    assert_eq!(
        failed_events[0],
        Err(UiError::View(ViewError::ProtectedRegionOverlap(
            "root".to_string()
        )))
    );
    assert_eq!(ui.view().model(), 2);
    assert_eq!(ui.focused_key(), Some("done"));
    assert_eq!(
        ui.view().node("note").map(|node| node.value.as_str()),
        Some("Edited release note")
    );

    let fallback_steps = [
        ScriptStep::EnterFallback,
        ScriptStep::Edit {
            key: FALLBACK_EDITOR_KEY,
            value: "Offline fallback edit",
        },
        ScriptStep::FocusNext,
    ];
    let fallback_events = run_script(&mut ui, &fallback_steps);
    assert_eq!(
        fallback_events[0],
        Ok(UiEvent::EnteredFallback {
            focus: Some(FALLBACK_EDITOR_KEY.to_string()),
        })
    );
    assert_eq!(
        fallback_events[1],
        Ok(UiEvent::Edited {
            key: FALLBACK_EDITOR_KEY.to_string(),
            value: "Offline fallback edit".to_string(),
        })
    );
    assert_eq!(
        fallback_events[2],
        Ok(UiEvent::FocusMoved {
            key: Some(FALLBACK_EDITOR_KEY.to_string()),
        })
    );
    assert!(ui.is_fallback());
    assert_eq!(ui.focused_key(), Some(FALLBACK_EDITOR_KEY));
    let fallback_entries = ui.view().accessibility(ui.focused_key());
    assert_eq!(fallback_entries.len(), 3);
    assert_eq!(fallback_entries[0].name, "Fallback editor");
    assert_eq!(fallback_entries[1].name, "Editable fallback");
    assert_eq!(fallback_entries[2].name, "Fallback notes");
    assert_eq!(fallback_entries[2].role, Role::Input);
    assert_eq!(
        fallback_entries[2].value.as_deref(),
        Some("Offline fallback edit")
    );
    assert!(fallback_entries[2].focused);

    let source3 = fixture_source(3, "Tasks v3", "Fresh", "Model default", false);
    let report = must_ok(ui.refresh(&source3));
    assert_eq!(
        report,
        RefreshReport {
            model: 3,
            applied_edits: 1,
            kept_edits: 2,
            focus: Some("refresh".to_string()),
        }
    );
    assert!(!ui.is_fallback());
    assert_eq!(
        ui.view().node("note").map(|node| node.value.as_str()),
        Some("Edited release note")
    );
    let _ = ui.enter_fallback();
    assert_eq!(
        ui.view()
            .node(FALLBACK_EDITOR_KEY)
            .map(|node| node.value.as_str()),
        Some("Offline fallback edit")
    );

    println!(
        "VIEWS_DRILL status=pass action_identity=1 actions_declared_only=1 accessibility=1 invalid_layouts=1 node_bounds=1 action_bounds=1 parser=1 model_refresh=1 edits_preserved=1 focus_order=1 protected_approval=denied fallback_editor=1"
    );
}

#[test]
fn source_or_fallback_use_editable_builtin_on_invalid_model() {
    let mut ui = GeneratedUi::from_source_or_fallback("not a view");
    assert!(ui.is_fallback());
    assert_eq!(ui.view().model(), 0);
    assert_eq!(ui.focused_key(), Some(FALLBACK_EDITOR_KEY));
    assert_eq!(
        ui.view().node(FALLBACK_EDITOR_KEY).map(|n| n.editable),
        Some(true)
    );
    assert_eq!(
        must_ok(ui.edit(FALLBACK_EDITOR_KEY, "Fallback draft")),
        UiEvent::Edited {
            key: FALLBACK_EDITOR_KEY.to_string(),
            value: "Fallback draft".to_string(),
        }
    );
    assert_eq!(
        ui.focus_previous(),
        UiEvent::FocusMoved {
            key: Some(FALLBACK_EDITOR_KEY.to_string()),
        }
    );
    assert_eq!(
        must_err(ui.activate_focused(InputProvenance::HardwareTrusted)),
        UiError::NoAction(FALLBACK_EDITOR_KEY.to_string())
    );
}

#[test]
fn focus_order_wraps_skips_disabled_nodes_and_repairs_after_refresh() {
    let disabled_source = fixture_source(1, "Tasks", "Ready", "Initial", true);
    let mut ui = must_ok(GeneratedUi::new(&disabled_source));
    assert_eq!(ui.focused_key(), Some("refresh"));
    let order: Vec<&str> = ui
        .view()
        .focus_order()
        .into_iter()
        .map(|node| node.key.as_str())
        .collect();
    assert_eq!(order, vec!["refresh", "note", "open"]);

    assert_eq!(
        ui.focus_next(),
        UiEvent::FocusMoved {
            key: Some("note".to_string()),
        }
    );
    assert_eq!(
        ui.focus_next(),
        UiEvent::FocusMoved {
            key: Some("open".to_string()),
        }
    );
    assert_eq!(
        ui.focus_next(),
        UiEvent::FocusMoved {
            key: Some("refresh".to_string()),
        }
    );
    assert_eq!(
        ui.focus_previous(),
        UiEvent::FocusMoved {
            key: Some("open".to_string()),
        }
    );
    assert_eq!(
        must_err(ui.focus_key("title")),
        UiError::NotFocusable("title".to_string())
    );
    assert_eq!(
        must_err(ui.focus_key("done")),
        UiError::Disabled("done".to_string())
    );
    assert_eq!(
        must_err(ui.focus_key("missing")),
        UiError::UnknownNode("missing".to_string())
    );
    assert_eq!(
        must_err(ui.activate_key("note", InputProvenance::HardwareTrusted)),
        UiError::NoAction("note".to_string())
    );
    assert_eq!(
        must_err(ui.activate_key("done", InputProvenance::HardwareTrusted)),
        UiError::Disabled("done".to_string())
    );
    assert_eq!(
        must_err(ui.activate_key("missing", InputProvenance::HardwareTrusted)),
        UiError::UnknownNode("missing".to_string())
    );
    assert_eq!(
        must_err(ui.activate_action("missing", InputProvenance::HardwareTrusted)),
        UiError::UndeclaredAction("missing".to_string())
    );
    assert_eq!(must_err(ui.edit("note", "bad\ntext")), UiError::InvalidText);

    let enabled_source = fixture_source(2, "Tasks", "Ready", "Initial", false);
    let report = must_ok(ui.refresh(&enabled_source));
    assert_eq!(report.model, 2);
    assert_eq!(report.focus, Some("open".to_string()));
    assert_eq!(ui.focused_key(), Some("open"));

    let removed_focus = fixture_source(3, "Tasks", "Ready", "Initial", true);
    let _ = must_ok(ui.focus_key("done"));
    let report = must_ok(ui.refresh(&removed_focus));
    assert_eq!(report.focus, Some("refresh".to_string()));
    assert_eq!(ui.focused_key(), Some("refresh"));
}

#[test]
fn parser_accepts_minimal_view_and_rejects_malformed_or_unbounded_sources() {
    let minimal = "view width=640 height=400 model=7 {\n  group key=root bounds=0,0,640,320\n}\n";
    let parsed = must_ok(parse_view(minimal));
    assert_eq!(parsed.model, 7);
    assert_eq!((parsed.width, parsed.height), (640, 400));
    assert_eq!(parsed.root.key, "root");
    assert_eq!(parsed.root.role, Role::Group);
    let validated = must_ok(validate_view(parsed));
    assert_eq!(validated.model(), 7);

    let oversized = "#".repeat(MAX_SOURCE_BYTES + 1);
    assert_eq!(parse_err(&oversized), ViewError::SourceTooLarge);
    assert_eq!(parse_err(""), ViewError::MissingView);
    assert_eq!(parse_err("# only comment\n"), ViewError::MissingView);
    assert_eq!(
        parse_err("view width=640 height=400 model=1 {\n}"),
        ViewError::MissingRoot
    );
    assert_eq!(
        parse_err("view width=640 height=400 model=1 {\n  group key=root bounds=0,0,640,320 {\n}"),
        ViewError::UnclosedView
    );
    assert_eq!(
        parse_err(&format!("{minimal}}}")),
        ViewError::TrailingContent
    );
    assert_eq!(
        parse_err("view width=640 height=400 model=1"),
        ViewError::InvalidHeader
    );
    assert_eq!(
        parse_err("view width=640 height=400 {\n}"),
        ViewError::MissingAttribute("model")
    );
    assert_eq!(
        parse_err("view width=nope height=400 model=1 {\n}"),
        ViewError::InvalidNumber
    );
    assert_eq!(
        parse_err("view width=640 height=400 model=1 model=2 {\n}"),
        ViewError::DuplicateAttribute("model".to_string())
    );
    assert_eq!(
        parse_err("view width=640 height=400 model=1 extra=1 {\n}"),
        ViewError::UnknownAttribute("extra".to_string())
    );
    assert_eq!(
        parse_err(&view_with(
            "  group key=root bounds=0,0,640,320\n  group key=other bounds=0,0,640,320"
        )),
        ViewError::MultipleRoots
    );
    assert_eq!(
        parse_err(&view_with("  dialog key=root bounds=0,0,640,320")),
        ViewError::UnknownRole("dialog".to_string())
    );
    assert_eq!(
        parse_err(&view_with(
            "  group key=root bounds=0,0,640,320 name=\"unterminated"
        )),
        ViewError::MalformedSyntax
    );
    assert_eq!(
        parse_err(&view_with("  group key=root bounds=0,0,640,320 extra")),
        ViewError::MalformedSyntax
    );
    assert_eq!(parse_err(&view_with("  {")), ViewError::MalformedSyntax);
    assert_eq!(parse_err(&view_with("  }")), ViewError::TrailingContent);
    assert_eq!(
        parse_err(&view_with("  group key=root key=other bounds=0,0,640,320")),
        ViewError::DuplicateAttribute("key".to_string())
    );
    assert_eq!(
        parse_err(&view_with(
            "  group key=root bounds=0,0,640,320 onclick=true"
        )),
        ViewError::UnknownAttribute("onclick".to_string())
    );
    assert_eq!(
        parse_err(&view_with("  group key=root bounds=0,0,640")),
        ViewError::InvalidBounds
    );
    assert_eq!(
        parse_err(&view_with("  group key=root bounds=0,0,640,nope")),
        ViewError::InvalidBounds
    );
    assert_eq!(
        parse_err(&view_with("  group key=root bounds=0,0,640,320,1")),
        ViewError::InvalidBounds
    );
    assert_eq!(
        parse_err(&view_with(
            "  input key=note bounds=0,0,100,20 name=\"N\" editable=yes"
        )),
        ViewError::InvalidBool
    );
    let long_token = format!(
        "view width=640 height=400 model=1 {{\n  group key=root bounds=0,0,640,320 {{\n    text key=t bounds=16,16,100,20 text=\"{}\"\n  }}\n}}",
        "x".repeat(MAX_TOKEN_BYTES)
    );
    assert_eq!(parse_err(&long_token), ViewError::TokenTooLong);
    let many_tokens = format!(
        "view width=640 height=400 model=1 {{\n  group {} bounds=0,0,640,320\n}}",
        "a=b ".repeat(17)
    );
    assert_eq!(parse_err(&many_tokens), ViewError::TooManyTokens);
    assert_eq!(
        parse_err(&view_with_actions(
            "  action refresh",
            "  group key=root bounds=0,0,640,320"
        )),
        ViewError::MalformedSyntax
    );
    assert_eq!(
        parse_err(&view_with_actions(
            "  action refresh label=\"Refresh\"",
            "  group key=root bounds=0,0,640,320"
        )),
        ViewError::UnknownAttribute("label".to_string())
    );
    assert_eq!(
        parse_err(&view_with_actions(
            "  action refresh name=\"Refresh\" label=\"R\"",
            "  group key=root bounds=0,0,640,320"
        )),
        ViewError::MalformedSyntax
    );
    assert_eq!(
        parse_err(&view_with_actions(
            "  action refresh name=\"Refresh\"\n  group key=root bounds=0,0,640,320\n  action late name=\"Late\"",
            ""
        )),
        ViewError::MalformedSyntax
    );
}

#[test]
fn node_action_and_depth_limits_fail_closed() {
    let mut too_many_nodes = String::from(
        "view width=640 height=400 model=1 {\n  group key=root bounds=0,0,640,320 {\n",
    );
    for index in 0..MAX_NODES {
        too_many_nodes.push_str(&format!(
            "    text key=t{index} bounds=16,16,100,20 text=\"x\"\n"
        ));
    }
    too_many_nodes.push_str("  }\n}\n");
    assert_eq!(parse_err(&too_many_nodes), ViewError::TooManyNodes);

    let mut too_deep = String::from("view width=640 height=400 model=1 {\n");
    for index in 0..=MAX_TREE_DEPTH {
        too_deep.push_str(&format!(
            "{}group key=g{index} bounds=0,0,640,320 {{\n",
            "  ".repeat(index + 1)
        ));
    }
    for _ in 0..=MAX_TREE_DEPTH {
        too_deep.push_str("}\n");
    }
    too_deep.push_str("}\n");
    assert_eq!(parse_err(&too_deep), ViewError::TreeTooDeep);

    let mut too_many_actions = String::from("view width=640 height=400 model=1 {\n");
    for index in 0..=MAX_ACTIONS {
        too_many_actions.push_str(&format!("  action a{index} name=\"Action {index}\"\n"));
    }
    too_many_actions.push_str("  group key=root bounds=0,0,640,320\n}\n");
    assert_eq!(parse_err(&too_many_actions), ViewError::TooManyActions);

    let duplicate_actions = view_with_actions(
        "  action refresh name=\"Refresh\"\n  action refresh name=\"Again\"",
        "  group key=root bounds=0,0,640,320",
    );
    assert_eq!(
        compile_err(&duplicate_actions),
        ViewError::DuplicateAction("refresh".to_string())
    );
}

#[test]
fn invalid_layouts_accessibility_and_actions_are_rejected() {
    assert_eq!(
        compile_err(&view_with("  group key=root bounds=0,0,640,400")),
        ViewError::ProtectedRegionOverlap("root".to_string())
    );
    assert_eq!(
        compile_err(&view_with("  group key=root bounds=0,0,641,320")),
        ViewError::OutOfBounds("root".to_string())
    );
    assert_eq!(
        compile_err(&view_with("  group key=root bounds=-1,0,640,320")),
        ViewError::OutOfBounds("root".to_string())
    );
    assert_eq!(
        compile_err(&view_with("  group key=root bounds=0,0,0,320")),
        ViewError::OutOfBounds("root".to_string())
    );
    assert_eq!(
        compile_err(&view_with("  group key=root bounds=0,0,640,321")),
        ViewError::ProtectedRegionOverlap("root".to_string())
    );
    assert_eq!(
        compile_err("view width=320 height=200 model=1 {\n  group key=root bounds=0,0,320,200\n}"),
        ViewError::InvalidViewport(320, 200)
    );
    assert_eq!(
        compile_err(&view_with(
            "  text key=root bounds=16,16,100,20 text=\"Not a group\""
        )),
        ViewError::InvalidRoot
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    text key=protected-approval-region bounds=16,16,100,20 text=\"Spoof\""
        )),
        ViewError::ReservedKey("protected-approval-region".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    text key=t bounds=16,300,100,24 text=\"Overlap\""
        )),
        ViewError::ProtectedRegionOverlap("t".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    text key=same bounds=16,16,100,20 text=\"One\"\n    text key=same bounds=16,60,100,20 text=\"Two\""
        )),
        ViewError::DuplicateKey("same".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    group key=box bounds=100,100,100,50 {\n      text key=t bounds=50,50,60,20 text=\"X\"\n    }"
        )),
        ViewError::ChildOutsideParent {
            child: "t".to_string(),
            parent: "box".to_string(),
        }
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "  action a name=\"A\"",
            "    button key=first bounds=16,60,120,32 name=\"First\" action=a\n    button key=second bounds=100,60,120,32 name=\"Second\" action=a"
        )),
        ViewError::SiblingOverlap {
            first: "first".to_string(),
            second: "second".to_string(),
        }
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    button key=b bounds=16,60,120,32 name=\"Button\" action=missing"
        )),
        ViewError::UndeclaredAction("missing".to_string())
    );
    assert_eq!(
        compile_err(&view_with_actions(
            "  action approve_release name=\"Approve\"",
            "  group key=root bounds=0,0,640,320"
        )),
        ViewError::ProtectedAction(PROTECTED_APPROVAL_ACTION.to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    button key=b bounds=16,60,120,32 name=\"Button\" action=approve_release"
        )),
        ViewError::ProtectedAction(PROTECTED_APPROVAL_ACTION.to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "  action refresh name=\"\"",
            "    button key=b bounds=16,60,120,32 name=\"B\" action=refresh"
        )),
        ViewError::ActionNameInvalid("refresh".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "  action Refresh name=\"Refresh\"",
            "    button key=b bounds=16,60,120,32 name=\"B\" action=Refresh"
        )),
        ViewError::InvalidActionId("Refresh".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "  action a name=\"A\"",
            "    text key=t bounds=16,16,100,20 text=\"Hi\" action=a"
        )),
        ViewError::ActionOnNonInteractive("t".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "  action a name=\"A\"",
            "    button key=b bounds=16,60,120,32 name=\"\" action=a"
        )),
        ViewError::MissingAccessibleName("b".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    button key=b bounds=16,60,120,32 name=\"Button\""
        )),
        ViewError::MissingAction("b".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    input key=note bounds=16,60,120,32 editable=true"
        )),
        ViewError::MissingAccessibleName("note".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree("", "    text key=t bounds=16,16,100,20")),
        ViewError::MissingText("t".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    text key=t bounds=16,16,100,20 text=\"Hi\" editable=true"
        )),
        ViewError::InvalidAttribute {
            key: "t".to_string(),
            field: "editable",
        }
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    group key=box bounds=16,16,100,50 disabled=true"
        )),
        ViewError::InvalidAttribute {
            key: "box".to_string(),
            field: "disabled",
        }
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "  action a name=\"A\"",
            "    button key=b bounds=16,60,120,32 name=\"Button\" action=a {\n      text key=t bounds=20,64,80,20 text=\"X\"\n    }"
        )),
        ViewError::ChildrenNotAllowed("b".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    text key=Bad! bounds=16,16,100,20 text=\"X\""
        )),
        ViewError::InvalidKey("Bad!".to_string())
    );
    let long_name = "N".repeat(MAX_NAME_BYTES + 1);
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            &format!("    input key=note bounds=16,60,120,32 name=\"{long_name}\" editable=true")
        )),
        ViewError::AccessibleNameTooLong("note".to_string())
    );
    let long_text = "x".repeat(MAX_TEXT_BYTES + 1);
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            &format!("    text key=t bounds=16,16,100,20 text=\"{long_text}\"")
        )),
        ViewError::TextTooLong("t".to_string())
    );
    assert!(
        compile_view(&actions_and_tree(
            "",
            "    input key=note bounds=16,60,120,32 name=\"Note\" editable=true"
        ))
        .is_ok()
    );
}

#[test]
fn role_attributes_and_nested_layouts_fail_closed() {
    assert_eq!(
        compile_err(&actions_and_tree(
            "  action a name=\"A\"",
            "    button key=b bounds=16,60,120,32 name=\"B\" text=\"Ignored\" action=a"
        )),
        ViewError::InvalidAttribute {
            key: "b".to_string(),
            field: "text",
        }
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "  action a name=\"A\"",
            "    checkbox key=c bounds=16,60,120,32 name=\"C\" text=\"Ignored\" action=a"
        )),
        ViewError::InvalidAttribute {
            key: "c".to_string(),
            field: "text",
        }
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    input key=note bounds=16,60,120,32 name=\"Note\" text=\"Ignored\""
        )),
        ViewError::InvalidAttribute {
            key: "note".to_string(),
            field: "text",
        }
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    group key=box bounds=16,16,100,50 text=\"Ignored\""
        )),
        ViewError::InvalidAttribute {
            key: "box".to_string(),
            field: "text",
        }
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    text key=protected bounds=16,16,100,20 text=\"Reserved\""
        )),
        ViewError::ReservedKey("protected".to_string())
    );
    assert_eq!(
        compile_err(&actions_and_tree(
            "",
            "    group key=box bounds=100,100,200,100 {\n      text key=first bounds=110,110,80,20 text=\"One\"\n      text key=second bounds=150,110,80,20 text=\"Two\"\n    }"
        )),
        ViewError::SiblingOverlap {
            first: "first".to_string(),
            second: "second".to_string(),
        }
    );
}

#[test]
fn edit_limits_disabled_nodes_and_action_binding_edges() {
    let source = actions_and_tree(
        "  action refresh name=\"Refresh\"\n  action idle name=\"Idle\"",
        "    input key=locked bounds=16,16,200,32 name=\"Locked\" editable=true disabled=true\n    input key=plain bounds=16,60,200,32 name=\"Plain\" value=\"v\"\n    input key=live bounds=16,104,200,32 name=\"Live\" editable=true action=refresh\n    button key=off bounds=16,152,200,32 name=\"Off\" action=idle disabled=true",
    );
    let mut ui = must_ok(GeneratedUi::new(&source));
    assert_eq!(
        must_err(ui.edit("locked", "x")),
        UiError::Disabled("locked".to_string())
    );
    assert_eq!(
        must_err(ui.edit("plain", "x")),
        UiError::NotEditable("plain".to_string())
    );
    assert_eq!(
        must_err(ui.edit("missing", "x")),
        UiError::UnknownNode("missing".to_string())
    );
    assert_eq!(
        must_err(ui.edit("live", &"x".repeat(MAX_TEXT_BYTES + 1))),
        UiError::TextTooLong("live".to_string())
    );
    assert_eq!(must_err(ui.edit("live", "bad\ntext")), UiError::InvalidText);
    assert_eq!(
        must_err(ui.activate_action("idle", InputProvenance::HardwareTrusted)),
        UiError::ActionNotBound("idle".to_string())
    );
    assert_eq!(
        must_err(ui.activate_action("missing", InputProvenance::HardwareTrusted)),
        UiError::UndeclaredAction("missing".to_string())
    );
    assert_eq!(
        must_ok(ui.activate_action("refresh", InputProvenance::HardwareTrusted)),
        UiEvent::Activated {
            action_id: "refresh".to_string(),
            node_key: "live".to_string(),
            model: 1,
            provenance: InputProvenance::HardwareTrusted,
        }
    );
    assert_eq!(
        must_err(ui.activate_key("plain", InputProvenance::HardwareTrusted)),
        UiError::NoAction("plain".to_string())
    );

    let mut crowded = String::from(
        "view width=640 height=400 model=1 {\n  group key=root bounds=0,0,640,320 {\n",
    );
    let mut index = 0usize;
    while index <= MAX_EDITS {
        let column = index % 4;
        let row = index / 4;
        let x = 16 + column * 160;
        let y = 16 + row * 32;
        crowded.push_str(&format!(
            "    input key=f{index} bounds={x},{y},140,28 name=\"Field {index}\" editable=true\n"
        ));
        index += 1;
    }
    crowded.push_str("  }\n}\n");
    let mut full = must_ok(GeneratedUi::new(&crowded));
    let mut edit_index = 0usize;
    while edit_index < MAX_EDITS {
        let key = format!("f{edit_index}");
        let _ = must_ok(full.edit(&key, &format!("v{edit_index}")));
        edit_index += 1;
    }
    let _ = must_ok(full.edit("f0", "updated"));
    assert_eq!(
        must_err(full.edit(&format!("f{MAX_EDITS}"), "overflow")),
        UiError::EditLimitReached
    );
    assert_eq!(
        full.view().node("f0").map(|node| node.value.as_str()),
        Some("updated")
    );
}
