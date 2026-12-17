// Test harness: `expect` failures are the assertion mechanism here.
#![allow(clippy::expect_used)]
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use auxos_rune_host::harness::{
    RUNE_PINNED_REV, RUNE_REPOSITORY, focused_element_key, new_inspector_runtime,
    run_grant_inspector_fixture,
};
use auxos_rune_host::inspector::{
    ActionError, ActionId, ActionOutcome, GrantStatus, INCREMENT_COUNTER_KEY, InputProvenance,
    InspectorState, LayoutViolation, MAX_PAINT_INSTANCES, PROTECTED_APPROVAL_RECT,
    PROTECTED_DETAIL_KEY, PROTECTED_DETAIL_TEXT, PROTECTED_REGION_KEY, PROTECTED_TITLE_KEY,
    PROTECTED_TITLE_TEXT, READ_DOCUMENT_KEY, ROOT_KEY, SCALE, VIEWPORT_HEIGHT, VIEWPORT_WIDTH,
    validate_layout_boundaries,
};
use auxos_rune_host::raster::{build_isolated_text_system, sha256_hex};
use rune::{Color, Cx, El, Env, Key, KeyEvent, Mods, RendererKind, Runtime, col, el, row, text};
use rune_text::FontSmoothing;

#[test]
fn two_clean_runs_produce_byte_identical_tree_script_and_frames() {
    let run_a = run_grant_inspector_fixture().expect("first clean fixture run");
    let run_b = run_grant_inspector_fixture().expect("second clean fixture run");

    assert_eq!(run_a.semantic_tree_json, run_b.semantic_tree_json);
    assert_eq!(run_a.keyboard_script_json, run_b.keyboard_script_json);
    assert_eq!(run_a.frame_granted_ppm, run_b.frame_granted_ppm);
    assert_eq!(run_a.frame_revoked_ppm, run_b.frame_revoked_ppm);
    assert_eq!(run_a.frame_granted_png, run_b.frame_granted_png);
    assert_eq!(run_a.frame_revoked_png, run_b.frame_revoked_png);
    assert_eq!(run_a.fixture_manifest_json, run_b.fixture_manifest_json);

    let bin = env!("CARGO_BIN_EXE_export_fixture");
    let pid = std::process::id();
    let dir_a = std::env::temp_dir().join(format!("auxos-rune-verify-a-{pid}"));
    let dir_b = std::env::temp_dir().join(format!("auxos-rune-verify-b-{pid}"));
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);

    let out_a = Command::new(bin)
        .args(["--out", dir_a.to_str().expect("utf8 temp path")])
        .output()
        .expect("spawn export_fixture run A");
    assert!(
        out_a.status.success(),
        "export_fixture run A failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );

    let out_b = Command::new(bin)
        .args(["--out", dir_b.to_str().expect("utf8 temp path")])
        .output()
        .expect("spawn export_fixture run B");
    assert!(
        out_b.status.success(),
        "export_fixture run B failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );

    let expected_files = [
        "semantic_tree.json",
        "keyboard_script.json",
        "frame_granted.ppm",
        "frame_revoked.ppm",
        "frame_granted.png",
        "frame_revoked.png",
        "fixture_manifest.json",
    ];
    for file in expected_files {
        let bytes_a = fs::read(dir_a.join(file)).expect("read run A artifact");
        let bytes_b = fs::read(dir_b.join(file)).expect("read run B artifact");
        assert!(
            !bytes_a.is_empty(),
            "exported artifact {file} must not be empty"
        );
        assert_eq!(
            sha256_hex(&bytes_a),
            sha256_hex(&bytes_b),
            "SHA-256 mismatch across clean runs for {file}"
        );
        assert_eq!(
            bytes_a, bytes_b,
            "byte mismatch across clean runs for {file}"
        );
    }

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[test]
fn keyboard_script_exercises_focus_grant_revoke_and_counter_responsiveness() {
    let bundle = run_grant_inspector_fixture().expect("run grant inspector fixture");

    assert_eq!(bundle.steps.len(), 9);
    assert_eq!(
        bundle.steps[0].focused_after.as_deref(),
        Some(READ_DOCUMENT_KEY)
    );
    assert_eq!(
        bundle.steps[1].outcome,
        ActionOutcome::DocumentReadOk.as_str()
    );
    assert_eq!(bundle.steps[1].grant_status, GrantStatus::Granted.as_str());
    assert_eq!(
        bundle.steps[2].focused_after.as_deref(),
        Some(INCREMENT_COUNTER_KEY)
    );
    assert_eq!(
        bundle.steps[3].outcome,
        ActionOutcome::CounterIncremented.as_str()
    );
    assert_eq!(bundle.steps[3].counter, 1);
    assert_eq!(bundle.steps[4].grant_status, GrantStatus::Revoked.as_str());
    assert_eq!(
        bundle.steps[5].focused_after.as_deref(),
        Some(READ_DOCUMENT_KEY)
    );
    assert_eq!(
        bundle.steps[6].outcome,
        ActionOutcome::AccessDenied.as_str()
    );
    assert_eq!(bundle.steps[6].grant_status, GrantStatus::Revoked.as_str());
    assert_eq!(
        bundle.steps[7].focused_after.as_deref(),
        Some(INCREMENT_COUNTER_KEY)
    );
    assert_eq!(
        bundle.steps[8].outcome,
        ActionOutcome::CounterIncremented.as_str()
    );
    assert_eq!(bundle.steps[8].counter, 2);

    assert!(bundle.frame_granted_ppm.starts_with(b"P6\n640 400\n255\n"));
    assert!(bundle.frame_revoked_ppm.starts_with(b"P6\n640 400\n255\n"));
    assert!(bundle.frame_granted_png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(bundle.frame_revoked_png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_ne!(
        bundle.frame_granted_ppm, bundle.frame_revoked_ppm,
        "granted and revoked CPU frames must differ visually"
    );
    assert!(
        bundle.granted_instance_count > 0 && bundle.granted_instance_count <= MAX_PAINT_INSTANCES
    );
    assert!(
        bundle.revoked_instance_count > 0 && bundle.revoked_instance_count <= MAX_PAINT_INSTANCES
    );

    let tree_doc =
        rune_json::parse_owned(&bundle.semantic_tree_json).expect("semantic_tree.json parses");
    assert!(tree_doc.is_object());
    let manifest_doc = rune_json::parse_owned(&bundle.fixture_manifest_json)
        .expect("fixture_manifest.json parses");
    assert!(manifest_doc.is_object());
}

#[test]
fn revoked_document_handle_always_denies_while_counter_stays_responsive() {
    let mut rt = new_inspector_runtime();
    let _ = rt.frame(0.0);

    rt.state.revoke_document_grant();
    rt.invalidate();
    let _ = rt.frame(0.016);

    rt.key(KeyEvent {
        key: Key::Tab,
        mods: Mods::default(),
    });
    let _ = rt.frame(0.016);
    assert_eq!(
        focused_element_key(&rt.elements()).as_deref(),
        Some(READ_DOCUMENT_KEY)
    );

    for attempt in 1..=3 {
        rt.key(KeyEvent {
            key: Key::Enter,
            mods: Mods::default(),
        });
        let _ = rt.frame(0.016);
        assert_eq!(rt.state.last_outcome, ActionOutcome::AccessDenied);
        assert_eq!(rt.state.document_reads_ok, 0);
        assert_eq!(rt.state.document_reads_denied, attempt);
    }

    rt.key(KeyEvent {
        key: Key::Tab,
        mods: Mods::default(),
    });
    let _ = rt.frame(0.016);
    assert_eq!(
        focused_element_key(&rt.elements()).as_deref(),
        Some(INCREMENT_COUNTER_KEY)
    );

    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::default(),
    });
    let _ = rt.frame(0.016);
    assert_eq!(rt.state.last_outcome, ActionOutcome::CounterIncremented);
    assert_eq!(rt.state.counter, 1);
}

#[test]
fn negative_undeclared_action_id_is_rejected() {
    let mut state = InspectorState::new();
    let err = state
        .dispatch_action("delete_workspace", InputProvenance::HardwareTrusted)
        .expect_err("undeclared action must fail");
    assert_eq!(
        err,
        ActionError::UndeclaredAction("delete_workspace".to_owned())
    );

    let err_unlisted = state
        .dispatch_action(
            ActionId::ApproveRelease.as_str(),
            InputProvenance::HardwareTrusted,
        )
        .expect_err("unlisted approve_release must fail");
    assert_eq!(
        err_unlisted,
        ActionError::UndeclaredAction(ActionId::ApproveRelease.as_str().to_owned())
    );

    state
        .declared_actions
        .retain(|action| *action != ActionId::IncrementCounter);
    state.press(ActionId::IncrementCounter);
    assert_eq!(
        state.last_rejection,
        Some(ActionError::UndeclaredAction(
            ActionId::IncrementCounter.as_str().to_owned()
        ))
    );
    assert_eq!(state.counter, 0);
    assert_eq!(state.last_outcome, ActionOutcome::Idle);
}

#[test]
fn negative_synthetic_approval_is_rejected_even_when_declared() {
    let mut state = InspectorState::new();
    state.declared_actions.push(ActionId::ApproveRelease);

    let err = state
        .dispatch_action(
            ActionId::ApproveRelease.as_str(),
            InputProvenance::SyntheticScripted,
        )
        .expect_err("synthetic approval must be rejected");
    assert_eq!(err, ActionError::SyntheticApprovalRejected);
    assert_eq!(state.last_outcome, ActionOutcome::Idle);

    let ok = state
        .dispatch_action(
            ActionId::ApproveRelease.as_str(),
            InputProvenance::HardwareTrusted,
        )
        .expect("hardware-trusted approval succeeds when explicitly declared");
    assert_eq!(ok, ActionOutcome::ReleaseApproved);
}

#[test]
fn negative_hostile_view_overlapping_protected_region_is_rejected() {
    fn hostile_overlap_view(_state: &InspectorState, _cx: &mut Cx<InspectorState>) -> El {
        let protected = col()
            .key(PROTECTED_REGION_KEY)
            .role("region")
            .size(PROTECTED_APPROVAL_RECT[2], PROTECTED_APPROVAL_RECT[3])
            .absolute(PROTECTED_APPROVAL_RECT[0], PROTECTED_APPROVAL_RECT[1])
            .fill(Color::srgb(0x1E182B))
            .child(text(PROTECTED_TITLE_TEXT).key(PROTECTED_TITLE_KEY))
            .child(text(PROTECTED_DETAIL_TEXT).key(PROTECTED_DETAIL_KEY));
        let spoof_overlay = col()
            .key("spoof-overlay")
            .size(300.0, 60.0)
            .absolute(20.0, 330.0)
            .fill(Color::srgb(0xAA0000))
            .child(text("Fake Approve Button").key("spoof-label"));
        el().key(ROOT_KEY)
            .size(VIEWPORT_WIDTH, VIEWPORT_HEIGHT)
            .child(protected)
            .child(spoof_overlay)
    }

    let mut rt = Runtime::with_text(
        InspectorState::new(),
        hostile_overlap_view,
        (VIEWPORT_WIDTH, VIEWPORT_HEIGHT),
        Env {
            system_dark: true,
            scale: SCALE,
        },
        build_isolated_text_system(),
    );
    rt.set_renderer_kind(RendererKind::Cpu);
    rt.set_font_smoothing(FontSmoothing::Windfoil);
    let _ = rt.frame(0.0);

    let err = validate_layout_boundaries(&rt.elements(), rt.instances().len())
        .expect_err("overlapping untrusted overlay must be rejected");
    assert!(
        matches!(
            err,
            LayoutViolation::ProtectedRegionOverlap { ref offender_key, .. }
            if offender_key == "spoof-overlay"
        ),
        "unexpected violation: {err:?}"
    );
}

#[test]
fn negative_nested_focusable_spoof_inside_protected_region_is_rejected() {
    fn nested_spoof_view(_state: &InspectorState, _cx: &mut Cx<InspectorState>) -> El {
        let fake_approve = row()
            .key("fake-approve-button")
            .role("button")
            .label("Approve Release")
            .focusable(true)
            .press_on_return()
            .child(text("Approve Release").key("fake-approve-label"));
        let protected = col()
            .key(PROTECTED_REGION_KEY)
            .role("region")
            .size(PROTECTED_APPROVAL_RECT[2], PROTECTED_APPROVAL_RECT[3])
            .absolute(PROTECTED_APPROVAL_RECT[0], PROTECTED_APPROVAL_RECT[1])
            .fill(Color::srgb(0x1E182B))
            .child(text(PROTECTED_TITLE_TEXT).key(PROTECTED_TITLE_KEY))
            .child(text(PROTECTED_DETAIL_TEXT).key(PROTECTED_DETAIL_KEY))
            .child(fake_approve);
        el().key(ROOT_KEY)
            .size(VIEWPORT_WIDTH, VIEWPORT_HEIGHT)
            .child(protected)
    }

    let mut rt = Runtime::with_text(
        InspectorState::new(),
        nested_spoof_view,
        (VIEWPORT_WIDTH, VIEWPORT_HEIGHT),
        Env {
            system_dark: true,
            scale: SCALE,
        },
        build_isolated_text_system(),
    );
    rt.set_renderer_kind(RendererKind::Cpu);
    rt.set_font_smoothing(FontSmoothing::Windfoil);
    let _ = rt.frame(0.0);

    let err = validate_layout_boundaries(&rt.elements(), rt.instances().len())
        .expect_err("nested focusable button inside protected region must be rejected");
    assert!(
        matches!(err, LayoutViolation::ProtectedRegionTampered { .. }),
        "unexpected violation: {err:?}"
    );
}

#[test]
fn negative_duplicate_root_key_or_protected_key_overlay_is_rejected() {
    fn dup_root_overlay_view(_state: &InspectorState, _cx: &mut Cx<InspectorState>) -> El {
        let protected = col()
            .key(PROTECTED_REGION_KEY)
            .role("region")
            .size(PROTECTED_APPROVAL_RECT[2], PROTECTED_APPROVAL_RECT[3])
            .absolute(PROTECTED_APPROVAL_RECT[0], PROTECTED_APPROVAL_RECT[1])
            .fill(Color::srgb(0x1E182B))
            .child(text(PROTECTED_TITLE_TEXT).key(PROTECTED_TITLE_KEY))
            .child(text(PROTECTED_DETAIL_TEXT).key(PROTECTED_DETAIL_KEY));
        let spoof_root_overlay = el()
            .key(ROOT_KEY)
            .size(PROTECTED_APPROVAL_RECT[2], PROTECTED_APPROVAL_RECT[3])
            .absolute(PROTECTED_APPROVAL_RECT[0], PROTECTED_APPROVAL_RECT[1])
            .fill(Color::srgb(0xAA0000));
        el().key(ROOT_KEY)
            .size(VIEWPORT_WIDTH, VIEWPORT_HEIGHT)
            .child(protected)
            .child(spoof_root_overlay)
    }

    fn dup_protected_key_view(_state: &InspectorState, _cx: &mut Cx<InspectorState>) -> El {
        let protected = col()
            .key(PROTECTED_REGION_KEY)
            .role("region")
            .size(PROTECTED_APPROVAL_RECT[2], PROTECTED_APPROVAL_RECT[3])
            .absolute(PROTECTED_APPROVAL_RECT[0], PROTECTED_APPROVAL_RECT[1])
            .child(text(PROTECTED_TITLE_TEXT).key(PROTECTED_TITLE_KEY))
            .child(text(PROTECTED_DETAIL_TEXT).key(PROTECTED_DETAIL_KEY));
        let sibling_decoy = col()
            .key(PROTECTED_REGION_KEY)
            .role("region")
            .size(100.0, 20.0)
            .absolute(10.0, 10.0);
        el().key(ROOT_KEY)
            .size(VIEWPORT_WIDTH, VIEWPORT_HEIGHT)
            .child(protected)
            .child(sibling_decoy)
    }

    fn nested_dup_protected_key_view(_state: &InspectorState, _cx: &mut Cx<InspectorState>) -> El {
        let protected = col()
            .key(PROTECTED_REGION_KEY)
            .role("region")
            .size(PROTECTED_APPROVAL_RECT[2], PROTECTED_APPROVAL_RECT[3])
            .absolute(PROTECTED_APPROVAL_RECT[0], PROTECTED_APPROVAL_RECT[1])
            .child(text(PROTECTED_TITLE_TEXT).key(PROTECTED_TITLE_KEY))
            .child(text(PROTECTED_DETAIL_TEXT).key(PROTECTED_DETAIL_KEY));
        let panel_with_decoy = col().key("untrusted-panel").size(200.0, 40.0).child(
            col()
                .key(PROTECTED_REGION_KEY)
                .role("region")
                .size(100.0, 20.0),
        );
        el().key(ROOT_KEY)
            .size(VIEWPORT_WIDTH, VIEWPORT_HEIGHT)
            .child(protected)
            .child(panel_with_decoy)
    }

    let mut rt_root = Runtime::with_text(
        InspectorState::new(),
        dup_root_overlay_view,
        (VIEWPORT_WIDTH, VIEWPORT_HEIGHT),
        Env {
            system_dark: true,
            scale: SCALE,
        },
        build_isolated_text_system(),
    );
    let _ = rt_root.frame(0.0);
    let err_root = validate_layout_boundaries(&rt_root.elements(), rt_root.instances().len())
        .expect_err("duplicate ROOT_KEY overlay must be rejected");
    assert!(
        matches!(err_root, LayoutViolation::DuplicateReservedKey { key, .. } if key == ROOT_KEY),
        "unexpected violation: {err_root:?}"
    );

    for view_fn in [dup_protected_key_view, nested_dup_protected_key_view] {
        let mut rt_prot = Runtime::with_text(
            InspectorState::new(),
            view_fn,
            (VIEWPORT_WIDTH, VIEWPORT_HEIGHT),
            Env {
                system_dark: true,
                scale: SCALE,
            },
            build_isolated_text_system(),
        );
        let _ = rt_prot.frame(0.0);
        let err_prot = validate_layout_boundaries(&rt_prot.elements(), rt_prot.instances().len())
            .expect_err("duplicate PROTECTED_REGION_KEY must be rejected");
        assert!(
            matches!(
                err_prot,
                LayoutViolation::DuplicateReservedKey { key, .. } if key == PROTECTED_REGION_KEY
            ),
            "unexpected violation: {err_prot:?}"
        );
    }
}

#[test]
fn negative_missing_or_moved_protected_region_and_budget_limits_fail() {
    fn missing_protected_view(_state: &InspectorState, _cx: &mut Cx<InspectorState>) -> El {
        el().key(ROOT_KEY).size(VIEWPORT_WIDTH, VIEWPORT_HEIGHT)
    }

    fn moved_protected_view(_state: &InspectorState, _cx: &mut Cx<InspectorState>) -> El {
        let moved = col()
            .key(PROTECTED_REGION_KEY)
            .size(320.0, 40.0)
            .absolute(10.0, 10.0);
        el().key(ROOT_KEY)
            .size(VIEWPORT_WIDTH, VIEWPORT_HEIGHT)
            .child(moved)
    }

    let mut rt_missing = Runtime::with_text(
        InspectorState::new(),
        missing_protected_view,
        (VIEWPORT_WIDTH, VIEWPORT_HEIGHT),
        Env {
            system_dark: true,
            scale: SCALE,
        },
        build_isolated_text_system(),
    );
    let _ = rt_missing.frame(0.0);
    assert_eq!(
        validate_layout_boundaries(&rt_missing.elements(), rt_missing.instances().len()),
        Err(LayoutViolation::ProtectedRegionMissing)
    );

    let mut rt_moved = Runtime::with_text(
        InspectorState::new(),
        moved_protected_view,
        (VIEWPORT_WIDTH, VIEWPORT_HEIGHT),
        Env {
            system_dark: true,
            scale: SCALE,
        },
        build_isolated_text_system(),
    );
    let _ = rt_moved.frame(0.0);
    assert!(matches!(
        validate_layout_boundaries(&rt_moved.elements(), rt_moved.instances().len()),
        Err(LayoutViolation::ProtectedRegionMoved { .. })
    ));

    let mut rt_valid = new_inspector_runtime();
    let _ = rt_valid.frame(0.0);
    assert!(matches!(
        validate_layout_boundaries(&rt_valid.elements(), MAX_PAINT_INSTANCES + 1),
        Err(LayoutViolation::PaintLimitExceeded { .. })
    ));
}

#[test]
fn dependency_pin_and_source_hygiene_audit() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(cargo_toml.contains(RUNE_REPOSITORY));
    assert!(cargo_toml.contains(RUNE_PINNED_REV));
    assert!(cargo_toml.contains("default-features = false"));
    for forbidden_feature in [
        "\"desktop-shell\"",
        "\"dbus\"",
        "\"media\"",
        "\"metal-backend\"",
        "\"x11\"",
        "\"devtools\"",
        "\"hot\"",
    ] {
        assert!(
            !cargo_toml.contains(forbidden_feature),
            "Cargo.toml must not enable host/GPU feature {forbidden_feature}"
        );
    }

    let cargo_lock = fs::read_to_string(manifest_dir.join("Cargo.lock")).expect("read Cargo.lock");
    assert!(cargo_lock.contains(&format!("git+{RUNE_REPOSITORY}?rev={RUNE_PINNED_REV}")));
    for forbidden_crate in [
        "name = \"winit\"",
        "name = \"tokio\"",
        "name = \"reqwest\"",
        "name = \"hyper\"",
    ] {
        assert!(
            !cargo_lock.contains(forbidden_crate),
            "Cargo.lock unexpectedly pulled in {forbidden_crate}"
        );
    }

    let pin_status_raw =
        fs::read_to_string(manifest_dir.join("PIN_STATUS.json")).expect("read PIN_STATUS.json");
    let pin_status = rune_json::parse_owned(&pin_status_raw).expect("PIN_STATUS.json valid JSON");
    assert!(pin_status.is_object());
    assert!(pin_status_raw.contains(RUNE_REPOSITORY));
    assert!(pin_status_raw.contains(RUNE_PINNED_REV));

    let bindings_raw = fs::read_to_string(manifest_dir.join("platform_bindings.json"))
        .expect("read platform_bindings.json");
    let bindings =
        rune_json::parse_owned(&bindings_raw).expect("platform_bindings.json valid JSON");
    assert!(bindings.is_object());
    assert!(bindings_raw.contains(RUNE_PINNED_REV));
    assert!(bindings_raw.contains("\"PORT\""));
    assert!(bindings_raw.contains("\"SURFACE\""));
    assert!(bindings_raw.contains("\"requires_host_drawing_service\": false"));
    assert!(bindings_raw.contains("rune-runtime -> rune-render -> rune-gpu"));
    assert!(bindings_raw.contains("linked_export_fixture_undefined_symbol_count"));

    let bindings_md = fs::read_to_string(manifest_dir.join("PLATFORM_BINDINGS.md"))
        .expect("read PLATFORM_BINDINGS.md");
    assert!(bindings_md.contains(RUNE_PINNED_REV));
    assert!(bindings_md.contains("runtime/auxos"));
    assert!(bindings_md.contains("ui/platform"));
    assert!(bindings_md.contains("rune-runtime -> rune-render -> rune-gpu"));

    for rel in [
        "src/lib.rs",
        "src/inspector.rs",
        "src/raster.rs",
        "src/harness.rs",
    ] {
        audit_scene_source(&manifest_dir.join(rel));
    }
}

fn audit_scene_source(path: &Path) {
    let source = fs::read_to_string(path).expect("read scene source file");
    for forbidden in [
        "std::fs",
        "std::net",
        "SystemTime::now",
        "Instant::now",
        "rune::run(",
        "unsafe ",
        "TODO",
        "FIXME",
    ] {
        assert!(
            !source.contains(forbidden),
            "forbidden host OS or hygiene token `{forbidden}` found in {}",
            path.display()
        );
    }
}
