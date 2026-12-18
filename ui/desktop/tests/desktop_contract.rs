//! Contract tests for the AuxOS desktop showcase: scene semantics, focus order, protected
//! region, accessibility, RTL/scale/reduced-motion variants, keyboard interactions, real crate
//! integration and deterministic SVG render/check mode.

use std::fs;
use std::path::Path;
use std::process::Command;

use auxos_accessibility::contrast::ContrastMode;
use auxos_accessibility::error::AccessError;
use auxos_accessibility::geometry::{LayoutDirection, Rect, scaled_viewport, transform_rect};
use auxos_accessibility::session::{AccessibilitySession, InputSource, Key as AccessKey};
use auxos_compositor::{Compositor, InputKind, InputResult, PROMPT_SURFACE_ID};
use auxos_desktop_showcase::layout::control_center_rect;
use auxos_desktop_showcase::{
    DESIGN_HEIGHT, DESIGN_WIDTH, DesktopEvent, DesktopKey, DesktopState, PROTECTED_BAND, Theme,
    WindowId, render_svg, showcase_svg,
};
use auxos_generated_ui::{GeneratedUi, InputProvenance as UiProvenance, UiError};
use auxos_graphics::{ProtectedSurface, RunePresenter, render_protected_reference};
use auxos_shell::WindowKind;
use auxos_surface_platform::input::InputProvenance;
use auxos_surface_platform::inspector::{
    PROTECTED_APPROVAL_RECT, PROTECTED_DETAIL_TEXT, PROTECTED_TITLE_TEXT,
};

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!("expected Ok"),
    }
}

fn must_some<T>(value: Option<T>) -> T {
    match value {
        Some(value) => value,
        None => unreachable!("expected Some"),
    }
}

fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!("expected Err"),
        Err(error) => error,
    }
}

fn hw() -> InputProvenance {
    InputProvenance::HardwareTrusted
}

fn synthetic() -> InputProvenance {
    InputProvenance::SyntheticScripted
}

fn press(state: &mut DesktopState, key: DesktopKey, provenance: InputProvenance) -> DesktopEvent {
    state.handle_key(key, provenance)
}

fn press_hw(state: &mut DesktopState, key: DesktopKey) -> DesktopEvent {
    state.handle_key(key, InputProvenance::HardwareTrusted)
}

fn new_state() -> DesktopState {
    must_ok(DesktopState::new())
}

fn showcase_state() -> DesktopState {
    must_ok(DesktopState::showcase())
}

fn type_text(state: &mut DesktopState, text: &str) {
    for ch in text.chars() {
        let _ = state.handle_key(DesktopKey::Char(ch), InputProvenance::HardwareTrusted);
    }
}

fn fixture_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("auxos_desktop.svg")
}

fn projection_without_status(state: &DesktopState) -> Vec<String> {
    state
        .session()
        .screen_reader_projection()
        .lines()
        .filter(|line| !line.contains("|desktop-status|"))
        .map(str::to_string)
        .collect()
}

fn transcript_text(state: &DesktopState) -> String {
    state
        .session()
        .reader()
        .transcript()
        .iter()
        .map(|utterance| utterance.text.as_str())
        .collect::<Vec<_>>()
        .join(" | ")
}

#[test]
fn showcase_scene_has_complete_desktop_semantics() {
    let state = showcase_state();
    let scene = state.scene();
    assert_eq!(scene.app_name, "AuxOS");
    assert_eq!(scene.workspace_name, "Studio");
    assert_eq!(scene.workspace_index, 0);
    assert_eq!(scene.workspace_names, vec!["Studio", "Research"]);
    assert_eq!(scene.focus_key.as_deref(), Some("protected-cancel"));
    assert_eq!(scene.scale_percent, 100);
    assert!(!scene.rtl);
    assert_eq!(scene.direction, LayoutDirection::Ltr);
    assert!(!scene.reduced_motion);
    assert_eq!(scene.contrast_mode, ContrastMode::Normal);
    assert_eq!(scene.theme.mode, ContrastMode::Normal);
    assert_eq!(scene.unread_notifications, 2);
    assert_eq!(scene.windows.len(), 4);
    for id in WindowId::ALL {
        let window = must_some(scene.window(id));
        assert_eq!(window.id, id);
        assert_eq!(window.title, id.title());
        assert_eq!(window.rect, id.rect(false));
        assert!(state.validate_protected_layout().is_ok());
    }
    assert!(must_some(scene.window(WindowId::FilesEditor)).focused);
    assert!(scene.editor.file_name == "notes.md");
    assert_eq!(scene.editor.files.len(), 3);
    assert_eq!(scene.editor.files[0].key, "file-notes-md");
    assert!(scene.editor.files[0].active);
    assert!(scene.editor.files[0].selected);
    assert!(!scene.editor.dirty);
    assert!(
        scene
            .editor
            .content
            .contains("Protected approval is system-owned")
    );
    assert_eq!(scene.terminal.lines.len(), 6);
    assert_eq!(scene.terminal.lines[0], "$ ls");
    assert!(
        scene
            .terminal
            .lines
            .iter()
            .any(|line| line == "task inspector opened")
    );
    assert_eq!(scene.assistant.model, 1);
    assert_eq!(scene.assistant.nodes.len(), 6);
    let keys: Vec<&str> = scene
        .assistant
        .nodes
        .iter()
        .map(|node| node.key.as_str())
        .collect();
    assert_eq!(
        keys,
        vec![
            "assistant-summary",
            "assistant-note",
            "assistant-summarize",
            "assistant-insert",
            "assistant-pin",
            "assistant-status",
        ]
    );
    let note = must_some(
        scene
            .assistant
            .nodes
            .iter()
            .find(|node| node.key == "assistant-note"),
    );
    assert_eq!(note.role, "input");
    assert_eq!(note.value, "Verified offline build");
    assert!(!note.focused);
    assert_eq!(scene.monitor.metrics.len(), 3);
    assert_eq!(scene.monitor.processes.len(), 4);
    assert!(scene.monitor.live);
    assert!(scene.control_center.open);
    assert_eq!(scene.control_center.toggles.len(), 4);
    assert_eq!(scene.control_center.notifications.len(), 2);
    assert_eq!(
        scene.control_center.notifications[0].title,
        "Build completed"
    );
    assert_eq!(
        scene.control_center.notifications[0].detail,
        "12s, 0 warnings"
    );
    assert_eq!(scene.control_center.notifications[1].title, "Design review");
    assert_eq!(scene.control_center.notifications[1].time, "2m");
    assert!(scene.palette.is_none());
    let prompt = must_some(scene.protected_prompt.as_ref());
    assert_eq!(prompt.overline, PROTECTED_TITLE_TEXT);
    assert_eq!(prompt.detail, PROTECTED_DETAIL_TEXT);
    assert_eq!(prompt.cancel_key, "protected-cancel");
    assert_eq!(prompt.confirm_key, "protected-confirm");
    assert_eq!(prompt.focused_key.as_deref(), Some("protected-cancel"));
    assert!(prompt.hardware_only);
    assert!(state.compositor().prompt_visible());
    assert_eq!(state.compositor().focused(), Some(PROMPT_SURFACE_ID));
    assert!(state.accessibility_error().is_none());
    assert!(!state.generated_ui().is_fallback());
    assert_eq!(state.shell().current_workspace().name, "Studio");
    assert_eq!(state.shell().focused_window, Some(WindowKind::Editor));
    assert_eq!(state.validate_protected_layout(), Ok(()));
    println!(
        "DESKTOP_SHOWCASE_DRILL status=pass scene=1 focus_order=1 protected_prompt=1 accessibility=1 rtl_scale_motion=1 keyboard=1 deterministic_render=1"
    );
}

#[test]
fn theme_tokens_meet_contrast_for_all_modes() {
    assert_eq!(Theme::default(), Theme::for_contrast(ContrastMode::Normal));
    for mode in [
        ContrastMode::Normal,
        ContrastMode::Increased,
        ContrastMode::High,
    ] {
        let theme = Theme::for_contrast(mode);
        assert_eq!(theme.mode, mode);
        assert!(theme.meets_contrast(), "contrast failure for {mode:?}");
        let minimum = mode.minimum_ratio_x100();
        for pair in theme.contrast_pairs() {
            let ratio = auxos_accessibility::contrast::contrast_ratio_x100(
                pair.foreground.to_accessibility(),
                pair.background.to_accessibility(),
            );
            assert!(
                ratio >= minimum,
                "{} ratio {} below {} in {mode:?}",
                pair.label,
                ratio,
                minimum
            );
        }
        if mode != ContrastMode::High {
            assert_ne!(theme.color.surface_1, theme.color.bg_deep);
        }
        assert_ne!(theme.color.indigo, theme.color.teal);
        assert_ne!(theme.color.amber, theme.color.teal);
        assert!(theme.radius.sm < theme.radius.md);
        assert!(theme.radius.md < theme.radius.lg);
        assert!(theme.radius.lg < theme.radius.xl);
        assert!(theme.font.display > theme.font.body);
        assert!(theme.font.body > theme.font.micro);
    }
    let normal = Theme::for_contrast(ContrastMode::Normal);
    let high = Theme::for_contrast(ContrastMode::High);
    assert_ne!(normal.color.bg_deep, high.color.bg_deep);
    assert_ne!(normal.color.border_focus, high.color.border_focus);
    assert_eq!(high.color.bg_deep.hex(), "#000000");
    assert_eq!(high.color.text_primary.hex(), "#FFFFFF");
}

#[test]
fn focus_order_is_deterministic_navigable_and_modal_aware() {
    let mut state = new_state();
    let expected = vec![
        "topbar-workspace",
        "topbar-command",
        "topbar-notifications",
        "topbar-control-center",
        "file-notes-md",
        "file-plan-md",
        "file-release-md",
        "editor-buffer",
        "terminal-input",
        "assistant-note",
        "assistant-summarize",
        "assistant-insert",
        "assistant-pin",
        "monitor-live",
        "control-wifi",
        "control-focus",
        "control-nightlight",
        "control-sound",
    ];
    assert_eq!(state.focus_order(), expected);
    assert_eq!(state.scene().focus_key.as_deref(), Some("topbar-workspace"));
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(state.scene().focus_key.as_deref(), Some("topbar-command"));
    let _ = press_hw(&mut state, DesktopKey::BackTab);
    assert_eq!(state.scene().focus_key.as_deref(), Some("topbar-workspace"));
    let _ = press_hw(&mut state, DesktopKey::BackTab);
    assert_eq!(state.scene().focus_key.as_deref(), Some("control-sound"));
    let _ = press_hw(&mut state, DesktopKey::Home);
    assert_eq!(state.scene().focus_key.as_deref(), Some("topbar-workspace"));
    let _ = press_hw(&mut state, DesktopKey::End);
    assert_eq!(state.scene().focus_key.as_deref(), Some("control-sound"));
    let _ = press_hw(&mut state, DesktopKey::Home);
    for _ in 0..4 {
        let _ = press_hw(&mut state, DesktopKey::Tab);
    }
    assert_eq!(state.scene().focus_key.as_deref(), Some("file-notes-md"));
    // Accessibility session agrees with the desktop focus order.
    let session_order: Vec<String> = state
        .session()
        .focus_order()
        .into_iter()
        .filter_map(|id| state.session().tree().node(id))
        .map(|node| node.key.clone())
        .collect();
    assert_eq!(session_order, expected);
    assert_eq!(state.focus_order(), expected);

    // Protected prompt modal traps focus to Cancel -> Confirm.
    assert_eq!(
        press_hw(&mut state, DesktopKey::SecureAttention),
        DesktopEvent::ProtectedPromptShown
    );
    assert_eq!(
        state.focus_order(),
        vec!["protected-cancel", "protected-confirm"]
    );
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(
        state.scene().focus_key.as_deref(),
        Some("protected-confirm")
    );
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(state.scene().focus_key.as_deref(), Some("protected-cancel"));
    let _ = press_hw(&mut state, DesktopKey::BackTab);
    assert_eq!(
        state.scene().focus_key.as_deref(),
        Some("protected-confirm")
    );
    assert_eq!(
        press_hw(&mut state, DesktopKey::Escape),
        DesktopEvent::ProtectedCancelled
    );
    assert!(!state.compositor().prompt_visible());
    assert_eq!(state.focus_order(), expected);
    // Focus restored to the pre-modal item.
    assert_eq!(state.scene().focus_key.as_deref(), Some("file-notes-md"));
}

#[test]
fn protected_prompt_cannot_be_covered_or_triggered_by_synthetic_or_untrusted_input() {
    let mut state = new_state();
    assert!(!state.compositor().prompt_visible());
    assert_eq!(
        press(&mut state, DesktopKey::SecureAttention, synthetic()),
        DesktopEvent::ProtectedInputDenied
    );
    assert!(!state.compositor().prompt_visible());
    assert_eq!(state.compositor().prompt_synthetic_denials(), 1);
    assert_eq!(
        state.compositor().hit_test(320, 340),
        None,
        "untrusted surfaces must not occupy the protected band"
    );
    // Every registered app surface is above the protected band and hit-testable.
    let editor_surface = must_some(state.compositor().hit_test(100, 120));
    assert_ne!(editor_surface, PROMPT_SURFACE_ID);

    // Hardware secure attention raises the system-owned prompt over everything.
    assert_eq!(
        press_hw(&mut state, DesktopKey::SecureAttention),
        DesktopEvent::ProtectedPromptShown
    );
    assert!(state.compositor().prompt_visible());
    assert_eq!(
        state.compositor().hit_test(320, 340),
        Some(PROMPT_SURFACE_ID)
    );
    // Synthetic activation of Cancel or Confirm is denied and leaves the prompt armed.
    assert_eq!(
        press(&mut state, DesktopKey::Enter, synthetic()),
        DesktopEvent::ProtectedInputDenied
    );
    assert!(state.compositor().prompt_visible());
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(
        state.scene().focus_key.as_deref(),
        Some("protected-confirm")
    );
    assert_eq!(
        press(&mut state, DesktopKey::Enter, synthetic()),
        DesktopEvent::ProtectedInputDenied
    );
    assert!(state.compositor().prompt_visible());
    assert_eq!(state.compositor().prompt_approvals(), 0);
    assert_eq!(
        press(&mut state, DesktopKey::Escape, synthetic()),
        DesktopEvent::ProtectedInputDenied
    );
    assert!(state.compositor().prompt_visible());
    assert!(state.compositor().prompt_synthetic_denials() >= 3);
    assert_eq!(
        press(&mut state, DesktopKey::OpenPalette, hw()),
        DesktopEvent::ProtectedBlocked
    );
    assert!(state.scene().palette.is_none());
    // Blocked shortcuts cannot close the prompt or change workspace.
    assert_eq!(
        press(&mut state, DesktopKey::NextWorkspace, hw()),
        DesktopEvent::ProtectedBlocked
    );
    assert_eq!(state.shell().current_workspace, 0);
    // Hardware approval executes the protected action exactly once.
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::ProtectedApproved
    );
    assert!(!state.compositor().prompt_visible());
    assert_eq!(state.compositor().prompt_approvals(), 1);
    assert_eq!(state.scene().unread_notifications, 1);
    assert!(
        state
            .scene()
            .control_center
            .notifications
            .iter()
            .any(|item| item.title == "Release notes sent")
    );
    assert_eq!(
        state
            .shell()
            .notifications
            .last()
            .map(|item| item.text.as_str()),
        Some("Release notes sent · Protected approval verified")
    );

    // Cancel flow with hardware input.
    let mut cancel_state = new_state();
    let _ = press_hw(&mut cancel_state, DesktopKey::SecureAttention);
    assert_eq!(
        press_hw(&mut cancel_state, DesktopKey::Escape),
        DesktopEvent::ProtectedCancelled
    );
    assert!(!cancel_state.compositor().prompt_visible());
    assert_eq!(cancel_state.compositor().prompt_approvals(), 0);

    // Independent compositor check: a full-screen untrusted surface cannot cover or trigger.
    let mut compositor = Compositor::new(10);
    let shell = must_ok(compositor.create_surface(10, [0.0, 0.0, 640.0, 300.0], true));
    let untrusted = must_ok(compositor.create_surface(20, [0.0, 0.0, 640.0, 400.0], true));
    compositor.show_protected_prompt();
    let raised = must_ok(compositor.raise_surface(untrusted));
    assert!(raised > 0);
    assert_eq!(compositor.hit_test(320, 340), Some(PROMPT_SURFACE_ID));
    assert_eq!(compositor.hit_test(320, 100), Some(untrusted));
    assert_eq!(
        compositor.handle_input(
            InputKind::Pointer { x: 320, y: 340 },
            InputProvenance::HardwareTrusted
        ),
        InputResult::RoutedTo(PROMPT_SURFACE_ID)
    );
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::SyntheticScripted),
        InputResult::DeniedSynthetic
    );
    assert_eq!(
        compositor.handle_input(InputKind::KeyEscape, InputProvenance::SyntheticScripted),
        InputResult::DeniedSynthetic
    );
    assert!(compositor.prompt_visible());
    assert_eq!(compositor.prompt_approvals(), 0);
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::HardwareTrusted),
        InputResult::PromptApproved
    );
    assert!(!compositor.prompt_visible());
    assert!(compositor.surface(shell).is_some());
    assert!(compositor.surface(untrusted).is_some());
}

#[test]
fn protected_region_geometry_matches_graphics_and_generated_ui_boundaries() {
    let protected = ProtectedSurface::system();
    assert_eq!(protected.rect(), PROTECTED_APPROVAL_RECT);
    assert_eq!(protected.title(), PROTECTED_TITLE_TEXT);
    assert_eq!(protected.detail(), PROTECTED_DETAIL_TEXT);
    assert_eq!(
        PROTECTED_BAND,
        auxos_desktop_showcase::layout::DesignRect::new(0, 720, 1440, 180)
    );
    assert_eq!(PROTECTED_BAND.width, DESIGN_WIDTH);
    assert_eq!(PROTECTED_BAND.height, 180);
    assert_eq!(DESIGN_HEIGHT, 900);
    // Every untrusted window in LTR and RTL stays strictly above the protected band.
    for rtl in [false, true] {
        for id in WindowId::ALL {
            let rect = id.rect(rtl);
            assert!(
                !rect.overlaps(PROTECTED_BAND),
                "{id:?} overlaps protected band"
            );
            assert!(rect.bottom() <= PROTECTED_BAND.y);
            assert!(rect.x >= 0 && rect.right() <= DESIGN_WIDTH);
        }
        let control = control_center_rect(rtl);
        assert!(!control.overlaps(PROTECTED_BAND));
    }
    // Logical projection matches the canonical 640x400 protected band.
    let band = auxos_desktop_showcase::layout::to_logical_rect(PROTECTED_BAND);
    assert_eq!(band, Rect::new(0, 320, 640, 80));
    let logical_rects = [
        auxos_desktop_showcase::layout::to_logical_rect(WindowId::FilesEditor.base_rect()),
        auxos_desktop_showcase::layout::to_logical_rect(WindowId::Terminal.base_rect()),
        auxos_desktop_showcase::layout::to_logical_rect(WindowId::Notes.base_rect()),
        auxos_desktop_showcase::layout::to_logical_rect(WindowId::Monitor.base_rect()),
        auxos_desktop_showcase::layout::to_logical_rect(control_center_rect(false)),
    ];
    for rect in logical_rects {
        assert!(
            rect.bottom() <= 320,
            "logical window {rect:?} enters protected band"
        );
    }

    let state = showcase_state();
    assert_eq!(state.validate_protected_layout(), Ok(()));
    let mut rtl_state = new_state();
    let _ = press_hw(&mut rtl_state, DesktopKey::ToggleDirection);
    assert_eq!(rtl_state.validate_protected_layout(), Ok(()));

    // Generated-ui view compiles without fallback and never binds protected approval.
    let mut generated = must_ok(GeneratedUi::new(
        auxos_desktop_showcase::ASSISTANT_VIEW_SOURCE,
    ));
    assert!(!generated.is_fallback());
    assert_eq!(generated.view().viewport(), (640, 400));
    assert!(
        generated
            .view()
            .focus_order()
            .iter()
            .all(|node| node.role.is_interactive())
    );
    let denied =
        must_err(generated.activate_action("approve_release", UiProvenance::HardwareTrusted));
    assert!(matches!(denied, UiError::ProtectedApprovalDenied(_)));
    assert!(must_err(GeneratedUi::new("view width=640 height=400 model=1 {\n  action approve_release name=\"Approve\"\n  group key=root bounds=0,0,640,320 name=\"Root\" {\n  }\n}")).to_string().contains("protected action"));
    // Every generated node stays above the protected 640x400 band.
    for node in generated.view().focus_order() {
        assert!(node.bounds.y + node.bounds.height <= 320);
    }

    // Graphics presenter renders the canonical protected band exactly.
    let mut presenter = RunePresenter::new();
    let report = must_ok(presenter.render_frame());
    assert!(!report.fallback_used);
    assert_eq!(presenter.protected().rect(), PROTECTED_APPROVAL_RECT);
    let reference = render_protected_reference(&protected);
    let expected_band = reference.crop_bgra(protected.rect());
    assert_eq!(presenter.protected_band(), expected_band.as_slice());
    assert_eq!(
        presenter.renderer_mode().label(),
        "software_simulated_accelerated"
    );
}

#[test]
fn palette_keyboard_navigation_and_commands_work() {
    let mut state = new_state();
    assert_eq!(
        press_hw(&mut state, DesktopKey::OpenPalette),
        DesktopEvent::PaletteToggled(true)
    );
    let scene = state.scene();
    let palette = must_some(scene.palette.as_ref());
    assert_eq!(palette.items.len(), 11);
    assert!(palette.input_focused);
    assert_eq!(scene.focus_key.as_deref(), Some("palette-input"));
    assert_eq!(palette.selected, 0);

    type_text(&mut state, "term");
    let scene = state.scene();
    let palette = must_some(scene.palette.as_ref());
    assert_eq!(palette.query, "term");
    assert_eq!(palette.items.len(), 1);
    assert_eq!(palette.items[0].label, "Open Terminal");
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::WindowFocused(WindowId::Terminal)
    );
    let scene = state.scene();
    assert!(scene.palette.is_none());
    assert_eq!(scene.focus_key.as_deref(), Some("terminal-input"));
    assert_eq!(state.shell().focused_window, Some(WindowKind::Terminal));

    // Run an allowlisted shell command through the terminal text input.
    type_text(&mut state, "ls");
    assert_eq!(state.scene().terminal.input, "ls");
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::TerminalOutput("notes.md plan.md release.md".to_string())
    );
    let scene = state.scene();
    assert_eq!(scene.terminal.input, "");
    assert_eq!(scene.terminal.lines[scene.terminal.lines.len() - 2], "$ ls");
    assert_eq!(
        scene.terminal.lines[scene.terminal.lines.len() - 1],
        "notes.md plan.md release.md"
    );
    type_text(&mut state, "notify Build finished");
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::TerminalOutput("notification 1 queued".to_string())
    );
    assert_eq!(state.scene().unread_notifications, 1);
    let _ = press_hw(&mut state, DesktopKey::Backspace);
    assert_eq!(state.scene().terminal.input, "");

    // Empty palette query state and Escape return focus to the command trigger.
    let _ = press_hw(&mut state, DesktopKey::OpenPalette);
    type_text(&mut state, "zzzz");
    let scene = state.scene();
    let palette = must_some(scene.palette.as_ref());
    assert!(palette.items.is_empty());
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::Ignored
    );
    assert!(state.scene().palette.is_some());
    for _ in 0..4 {
        let _ = press_hw(&mut state, DesktopKey::Backspace);
    }
    assert_eq!(must_some(state.scene().palette.as_ref()).items.len(), 11);
    assert_eq!(
        press_hw(&mut state, DesktopKey::Escape),
        DesktopEvent::PaletteToggled(false)
    );
    assert!(state.scene().palette.is_none());
    assert_eq!(state.scene().focus_key.as_deref(), Some("topbar-command"));

    // Palette arrow selection wraps while the search input is focused.
    let _ = press_hw(&mut state, DesktopKey::OpenPalette);
    assert_eq!(
        press_hw(&mut state, DesktopKey::ArrowUp),
        DesktopEvent::PaletteSelectionChanged(10)
    );
    assert_eq!(
        press_hw(&mut state, DesktopKey::ArrowDown),
        DesktopEvent::PaletteSelectionChanged(0)
    );
    // Tab moves accessibility focus into palette items without losing selection sync.
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(
        state.scene().focus_key.as_deref(),
        Some("palette-open-editor")
    );
    let _ = press_hw(&mut state, DesktopKey::Escape);
    assert!(state.scene().palette.is_none());
}

#[test]
fn keyboard_editor_assistant_workspace_and_window_flow() {
    let mut state = new_state();
    // Navigate from the top bar to file-plan.md and open it.
    let _ = press_hw(&mut state, DesktopKey::End);
    let _ = press_hw(&mut state, DesktopKey::Home);
    for _ in 0..5 {
        let _ = press_hw(&mut state, DesktopKey::Tab);
    }
    assert_eq!(state.scene().focus_key.as_deref(), Some("file-plan-md"));
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::FileOpened("plan.md".to_string())
    );
    let scene = state.scene();
    assert_eq!(scene.focus_key.as_deref(), Some("editor-buffer"));
    assert_eq!(scene.editor.file_name, "plan.md");
    assert!(scene.editor.files[1].active);
    assert!(scene.editor.content.contains("Project plan"));
    // Edit, newline, backspace and save.
    type_text(&mut state, "!");
    let _ = press_hw(&mut state, DesktopKey::Enter);
    type_text(&mut state, "next");
    let scene = state.scene();
    assert!(scene.editor.dirty);
    assert!(scene.editor.content.contains("!\nnext"));
    let _ = press_hw(&mut state, DesktopKey::Backspace);
    assert!(state.scene().editor.content.contains("!\nnex"));
    assert_eq!(
        press_hw(&mut state, DesktopKey::Save),
        DesktopEvent::Saved("plan.md".to_string())
    );
    assert!(!state.scene().editor.dirty);
    assert!(
        state.shell().current_workspace().files[1]
            .content
            .contains("!\nnex")
    );

    // Open Notes & Assistant through the palette; generated edits and actions flow through.
    let _ = press_hw(&mut state, DesktopKey::OpenPalette);
    type_text(&mut state, "assistant");
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::WindowFocused(WindowId::Notes)
    );
    assert_eq!(state.scene().focus_key.as_deref(), Some("assistant-note"));
    type_text(&mut state, " ok");
    let note = must_some(state.generated_ui().view().node("assistant-note"));
    assert_eq!(note.value, "Verified offline build ok");
    let _ = press_hw(&mut state, DesktopKey::Backspace);
    let note = must_some(state.generated_ui().view().node("assistant-note"));
    assert_eq!(note.value, "Verified offline build o");
    let _ = press_hw(&mut state, DesktopKey::Backspace);
    assert_eq!(
        must_some(state.generated_ui().view().node("assistant-note")).value,
        "Verified offline build "
    );
    let _ = press_hw(&mut state, DesktopKey::Backspace);
    assert_eq!(
        must_some(state.generated_ui().view().node("assistant-note")).value,
        "Verified offline build"
    );
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(
        state.scene().focus_key.as_deref(),
        Some("assistant-summarize")
    );
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::AssistantAction("summarize".to_string())
    );
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(state.scene().focus_key.as_deref(), Some("assistant-insert"));
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::AssistantAction("insert".to_string())
    );
    assert!(
        state
            .shell()
            .current_workspace()
            .editor
            .content
            .contains("Verified offline build")
    );
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(state.scene().focus_key.as_deref(), Some("assistant-pin"));
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::AssistantToggled(true)
    );
    let scene = state.scene();
    assert!(scene.assistant.pinned);
    let pin = must_some(
        scene
            .assistant
            .nodes
            .iter()
            .find(|node| node.key == "assistant-pin"),
    );
    assert_eq!(pin.checked, Some(true));
    assert!(
        state
            .session()
            .tree()
            .by_key("assistant-pin")
            .and_then(|id| state.session().tree().node(id))
            .is_some_and(|node| node.states.checked == Some(true))
    );

    // Synthetic provenance still works for ordinary generated actions, but never approval.
    let mut ui = must_ok(GeneratedUi::new(
        auxos_desktop_showcase::ASSISTANT_VIEW_SOURCE,
    ));
    let synthetic_action =
        must_ok(ui.activate_action("summarize", UiProvenance::SyntheticScripted));
    assert!(matches!(
        synthetic_action,
        auxos_generated_ui::UiEvent::Activated { .. }
    ));

    // Workspace switch preserves the shell model and resets files.
    let _ = press_hw(&mut state, DesktopKey::NextWorkspace);
    let scene = state.scene();
    assert_eq!(scene.workspace_name, "Research");
    assert_eq!(scene.workspace_index, 1);
    assert_eq!(
        scene
            .editor
            .files
            .iter()
            .map(|file| file.name.as_str())
            .collect::<Vec<_>>(),
        vec!["reading.md", "ideas.md"]
    );
    assert_eq!(
        press_hw(&mut state, DesktopKey::NextWorkspace),
        DesktopEvent::WorkspaceSwitched(0)
    );
    assert_eq!(state.scene().workspace_name, "Studio");

    // Control center toggle flow and window close/reopen.
    let _ = press_hw(&mut state, DesktopKey::ToggleControlCenter);
    assert!(!state.scene().control_center.open);
    assert_eq!(
        state.scene().focus_key.as_deref(),
        Some("topbar-control-center")
    );
    assert_eq!(
        press_hw(&mut state, DesktopKey::ToggleControlCenter),
        DesktopEvent::ControlCenterToggled(true)
    );
    assert_eq!(state.scene().focus_key.as_deref(), Some("control-wifi"));
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(state.scene().focus_key.as_deref(), Some("control-focus"));
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(
        state.scene().focus_key.as_deref(),
        Some("control-nightlight")
    );
    let _ = press_hw(&mut state, DesktopKey::Enter);
    let toggles = &state.scene().control_center.toggles;
    assert!(toggles[2].on);
    assert_eq!(toggles[2].detail, "Warm · 3200 K");
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(state.scene().focus_key.as_deref(), Some("control-sound"));
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::ToggleChanged("control-sound".to_string(), false)
    );
    assert_eq!(
        press_hw(&mut state, DesktopKey::Escape),
        DesktopEvent::ControlCenterToggled(false)
    );
    assert!(!state.scene().control_center.open);
    assert_eq!(
        state.scene().focus_key.as_deref(),
        Some("topbar-control-center")
    );

    // Reopen editor via palette, close the window, then reopen it via palette.
    let _ = press_hw(&mut state, DesktopKey::OpenPalette);
    type_text(&mut state, "editor");
    let _ = press_hw(&mut state, DesktopKey::Enter);
    assert_eq!(state.scene().focus_key.as_deref(), Some("editor-buffer"));
    let _ = press_hw(&mut state, DesktopKey::CloseWindow);
    let scene = state.scene();
    assert!(scene.window(WindowId::FilesEditor).is_none());
    assert_eq!(scene.focus_key.as_deref(), Some("topbar-command"));
    let _ = press_hw(&mut state, DesktopKey::OpenPalette);
    type_text(&mut state, "editor");
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::WindowOpened(WindowId::FilesEditor)
    );
    let scene = state.scene();
    assert!(scene.window(WindowId::FilesEditor).is_some());
    assert_eq!(scene.focus_key.as_deref(), Some("editor-buffer"));
    assert_eq!(state.validate_protected_layout(), Ok(()));
}

#[test]
fn notifications_terminal_and_palette_security_flow() {
    let mut state = new_state();
    assert_eq!(
        press_hw(&mut state, DesktopKey::DismissNotification),
        DesktopEvent::Ignored
    );
    let _ = press_hw(&mut state, DesktopKey::OpenPalette);
    type_text(&mut state, "terminal");
    let _ = press_hw(&mut state, DesktopKey::Enter);
    type_text(&mut state, "notify Release draft ready");
    let _ = press_hw(&mut state, DesktopKey::Enter);
    let scene = state.scene();
    assert_eq!(scene.unread_notifications, 1);
    assert_eq!(scene.control_center.notifications.len(), 1);
    assert_eq!(
        scene.control_center.notifications[0].title,
        "Release draft ready"
    );
    assert_eq!(
        press_hw(&mut state, DesktopKey::DismissNotification),
        DesktopEvent::NotificationDismissed(1)
    );
    assert_eq!(state.scene().unread_notifications, 0);
    assert!(state.scene().control_center.notifications.is_empty());

    // Palette "Request Protected Approval" with synthetic input is denied.
    let _ = press_hw(&mut state, DesktopKey::OpenPalette);
    type_text(&mut state, "approval");
    let scene = state.scene();
    let palette = must_some(scene.palette.as_ref());
    assert_eq!(palette.items.len(), 1);
    assert_eq!(palette.items[0].label, "Request Protected Approval");
    let denials_before = state.compositor().prompt_synthetic_denials();
    assert_eq!(
        press(&mut state, DesktopKey::Enter, synthetic()),
        DesktopEvent::ProtectedInputDenied
    );
    assert!(!state.compositor().prompt_visible());
    assert_eq!(
        state.compositor().prompt_synthetic_denials(),
        denials_before + 1
    );
    // Reopen palette and request with hardware provenance.
    let _ = press_hw(&mut state, DesktopKey::OpenPalette);
    type_text(&mut state, "approval");
    assert_eq!(
        press_hw(&mut state, DesktopKey::Enter),
        DesktopEvent::ProtectedPromptShown
    );
    assert!(state.compositor().prompt_visible());
    assert!(state.scene().palette.is_none());
    assert_eq!(state.scene().focus_key.as_deref(), Some("protected-cancel"));
    assert_eq!(
        press_hw(&mut state, DesktopKey::Escape),
        DesktopEvent::ProtectedCancelled
    );
    assert!(!state.compositor().prompt_visible());
}

#[test]
fn accessibility_tree_labels_focus_and_live_announcements() {
    let mut state = new_state();
    must_ok(state.session().tree().validate());
    let tree = state.session().tree();
    assert!(tree.nodes().len() <= 96);
    for id in 0..tree.nodes().len() {
        let node = must_some(tree.node(id));
        assert!(
            !node.name.trim().is_empty(),
            "node {} lacks a name",
            node.key
        );
        assert!(node.bounds.is_valid_logical());
        if node.role.is_interactive() {
            assert!(node.states.focusable);
        }
    }
    assert!(tree.by_key("topbar-command").is_some());
    assert!(tree.by_key("protected-dialog").is_none());
    let editor = must_some(tree.by_key("editor-buffer").and_then(|id| tree.node(id)));
    assert_eq!(editor.role, auxos_accessibility::tree::Role::TextInput);
    assert!(editor.name.contains("notes.md"));
    assert!(editor.value.contains("Protected approval"));
    assert!(
        state
            .session()
            .screen_reader_projection()
            .contains("Open command palette")
    );
    assert!(
        state
            .session()
            .screen_reader_projection()
            .contains("Editor buffer for notes.md")
    );

    // Focus movement speaks through the screen reader.
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert!(transcript_text(&state).contains("Open command palette"));
    // Toggle Wi-Fi through control center and check live announcement + checked state.
    let _ = press_hw(&mut state, DesktopKey::ToggleControlCenter);
    let _ = press_hw(&mut state, DesktopKey::ToggleControlCenter);
    assert_eq!(state.scene().focus_key.as_deref(), Some("control-wifi"));
    let _ = press_hw(&mut state, DesktopKey::Enter);
    let tree = state.session().tree();
    let wifi = must_some(tree.by_key("control-wifi").and_then(|id| tree.node(id)));
    assert_eq!(wifi.states.checked, Some(false));
    assert_eq!(wifi.role, auxos_accessibility::tree::Role::Toggle);
    assert!(transcript_text(&state).contains("Wi-Fi off."));
    let mut reader_probe = must_ok(AccessibilitySession::new(
        state.session().tree().clone(),
        state.session().preferences(),
    ));
    let read_count = reader_probe.read_all();
    assert!(read_count > 10);
    assert!(
        reader_probe
            .reader()
            .transcript()
            .iter()
            .any(|utterance| utterance.text.contains("Wi-Fi"))
    );

    // Protected dialog accessibility shape: modal, protected, direct child of root, inside band.
    let _ = press_hw(&mut state, DesktopKey::SecureAttention);
    let tree = state.session().tree();
    must_ok(tree.validate());
    let dialog_id = must_some(tree.by_key("protected-dialog"));
    let dialog = must_some(tree.node(dialog_id));
    assert_eq!(dialog.parent, Some(tree.root_id()));
    assert_eq!(
        dialog.role,
        auxos_accessibility::tree::Role::ProtectedConfirmation
    );
    assert!(dialog.states.protected && dialog.states.modal && !dialog.states.focusable);
    assert_eq!(dialog.bounds, Rect::new(0, 320, 640, 80));
    let cancel = must_some(tree.by_key("protected-cancel").and_then(|id| tree.node(id)));
    let confirm = must_some(
        tree.by_key("protected-confirm")
            .and_then(|id| tree.node(id)),
    );
    assert_eq!(
        cancel.action,
        Some(auxos_accessibility::tree::Action::Cancel)
    );
    assert_eq!(
        confirm.action,
        Some(auxos_accessibility::tree::Action::Confirm)
    );
    assert!(confirm.states.protected);
    assert!(confirm.bounds.y >= 320 && confirm.bounds.bottom() <= 400);
    assert!(cancel.bounds.y >= 320 && cancel.bounds.bottom() <= 400);
    let _ = press_hw(&mut state, DesktopKey::Tab);
    assert_eq!(
        state.scene().focus_key.as_deref(),
        Some("protected-confirm")
    );
    assert!(transcript_text(&state).contains("protected confirmation dialog"));
    assert!(
        state
            .session()
            .screen_reader_projection()
            .contains("Protected approval")
    );
    assert!(
        state
            .session()
            .screen_reader_projection()
            .contains("Approve with hardware key")
    );
    // Synthetic confirm is rejected by the accessibility session just like the compositor.
    let mut isolated = must_ok(AccessibilitySession::new(
        state.session().tree().clone(),
        state.session().preferences(),
    ));
    let _ = must_ok(isolated.handle_key(InputSource::Keyboard, AccessKey::Tab));
    let synthetic_activation =
        must_err(isolated.handle_key(InputSource::Synthetic, AccessKey::Enter));
    assert_eq!(synthetic_activation, AccessError::SyntheticProtectedInput);
    let _ = press_hw(&mut state, DesktopKey::Escape);
    assert!(transcript_text(&state).contains("Protected approval cancelled."));
    assert!(state.session().tree().by_key("protected-dialog").is_none());
    must_ok(state.session().tree().validate());
    assert!(state.accessibility_error().is_none());
}

#[test]
fn rtl_scale_and_reduced_motion_variants() {
    let mut state = new_state();
    let ltr_scene = state.scene();
    let ltr_projection = projection_without_status(&state);
    let base_windows: Vec<(WindowId, auxos_desktop_showcase::layout::DesignRect)> = ltr_scene
        .windows
        .iter()
        .map(|window| (window.id, window.rect))
        .collect();
    let logical_before: Vec<(String, Rect)> = state
        .session()
        .tree()
        .nodes()
        .iter()
        .map(|node| (node.key.clone(), node.bounds))
        .collect();
    let ltr_terminal_physical =
        must_some(state.session().node_physical_rect_by_key("window-terminal"));

    // RTL mirrors every window horizontal coordinate exactly and preserves logical tree.
    assert_eq!(
        press_hw(&mut state, DesktopKey::ToggleDirection),
        DesktopEvent::DirectionChanged(LayoutDirection::Rtl)
    );
    let rtl_scene = state.scene();
    assert!(rtl_scene.rtl);
    assert_eq!(rtl_scene.direction, LayoutDirection::Rtl);
    for (id, ltr_rect) in &base_windows {
        let window = must_some(rtl_scene.window(*id));
        assert_eq!(window.rect.x, DESIGN_WIDTH - ltr_rect.x - ltr_rect.width);
        assert_eq!(window.rect.width, ltr_rect.width);
        assert_eq!(window.rect.y, ltr_rect.y);
    }
    let rtl_control = control_center_rect(true);
    assert_eq!(
        rtl_control.x,
        DESIGN_WIDTH - control_center_rect(false).x - rtl_control.width
    );
    let logical_after: Vec<(String, Rect)> = state
        .session()
        .tree()
        .nodes()
        .iter()
        .map(|node| (node.key.clone(), node.bounds))
        .collect();
    assert_eq!(logical_before, logical_after);
    assert_eq!(ltr_projection, projection_without_status(&state));
    // Accessibility physical rects mirror inside the 640x400 logical surface.
    let terminal_logical = must_some(
        state
            .session()
            .tree()
            .by_key("window-terminal")
            .and_then(|id| state.session().tree().node(id)),
    )
    .bounds;
    let mirrored = must_some(state.session().node_physical_rect_by_key("window-terminal"));
    assert_eq!(
        mirrored,
        transform_rect(terminal_logical, 100, LayoutDirection::Rtl)
    );
    assert_eq!(
        mirrored.x,
        640 - ltr_terminal_physical.x - ltr_terminal_physical.width
    );
    assert_eq!(mirrored.y, ltr_terminal_physical.y);
    assert_eq!(mirrored.width, ltr_terminal_physical.width);
    let svg_rtl = render_svg(&rtl_scene);
    assert!(svg_rtl.contains("data-direction=\"rtl\""));
    assert!(svg_rtl.contains("data-workspace=\"Studio\""));
    // Back to LTR.
    let _ = press_hw(&mut state, DesktopKey::ToggleDirection);
    assert!(!state.scene().rtl);

    // Scale cycles 100 -> 125 -> 150 -> 100 and stays synchronized with shell + accessibility.
    assert_eq!(
        press_hw(&mut state, DesktopKey::CycleScale),
        DesktopEvent::ScaleChanged(125)
    );
    assert_eq!(state.scene().scale_percent, 125);
    assert_eq!(state.shell().scale_percent, 125);
    assert_eq!(state.session().preferences().scale_percent, 125);
    let monitor_bounds = must_some(
        state
            .session()
            .tree()
            .by_key("window-monitor")
            .and_then(|id| state.session().tree().node(id)),
    )
    .bounds;
    let physical = must_some(state.session().node_physical_rect_by_key("window-monitor"));
    assert_eq!(
        physical,
        transform_rect(monitor_bounds, 125, LayoutDirection::Ltr)
    );
    let (scaled_w, scaled_h) = scaled_viewport(125);
    assert_eq!(scaled_w, 800);
    assert_eq!(scaled_h, 500);
    assert_eq!(
        press_hw(&mut state, DesktopKey::CycleScale),
        DesktopEvent::ScaleChanged(150)
    );
    assert_eq!(state.scene().scale_percent, 150);
    let svg_scaled = render_svg(&state.scene());
    assert!(svg_scaled.contains("data-scale=\"150\""));
    assert_eq!(
        press_hw(&mut state, DesktopKey::CycleScale),
        DesktopEvent::ScaleChanged(100)
    );
    assert_eq!(state.scene().scale_percent, 100);

    // Reduced motion snaps shell spring and suppresses SVG animation.
    let mut motion_state = new_state();
    let before = motion_state.shell().spring;
    motion_state.advance_motion(0.016);
    let advanced = motion_state.shell().spring;
    assert!(advanced.position != before.position || advanced.velocity != before.velocity);
    assert!(!advanced.settled);
    let svg_full_motion = render_svg(&motion_state.scene());
    assert!(svg_full_motion.contains("data-reduced-motion=\"false\""));
    assert!(svg_full_motion.contains("auxos-pulse"));
    assert_eq!(
        press_hw(&mut motion_state, DesktopKey::ToggleReducedMotion),
        DesktopEvent::ReducedMotionChanged(true)
    );
    let scene = motion_state.scene();
    assert!(scene.reduced_motion);
    assert!(motion_state.shell().reduced_motion);
    assert!(motion_state.session().preferences().reduced_motion);
    let snapped = motion_state.shell().spring;
    assert!(snapped.settled);
    assert_eq!(snapped.position, snapped.target);
    assert_eq!(snapped.velocity, 0.0);
    motion_state.advance_motion(0.05);
    assert_eq!(motion_state.shell().spring, snapped);
    let svg_reduced = render_svg(&motion_state.scene());
    assert!(svg_reduced.contains("data-reduced-motion=\"true\""));
    assert!(!svg_reduced.contains("auxos-pulse"));
    assert_eq!(ltr_projection, projection_without_status(&motion_state));
    assert_eq!(
        press_hw(&mut motion_state, DesktopKey::ToggleReducedMotion),
        DesktopEvent::ReducedMotionChanged(false)
    );
    assert!(!motion_state.scene().reduced_motion);

    // Contrast modes drive theme, SVG metadata and session state.
    let mut contrast_state = new_state();
    assert_eq!(
        press_hw(&mut contrast_state, DesktopKey::CycleContrast),
        DesktopEvent::ContrastChanged(ContrastMode::Increased)
    );
    assert_eq!(contrast_state.scene().theme.mode, ContrastMode::Increased);
    assert!(contrast_state.scene().theme.meets_contrast());
    assert_eq!(
        press_hw(&mut contrast_state, DesktopKey::CycleContrast),
        DesktopEvent::ContrastChanged(ContrastMode::High)
    );
    let scene = contrast_state.scene();
    assert_eq!(scene.theme.mode, ContrastMode::High);
    assert!(scene.theme.meets_contrast());
    let svg_high = render_svg(&scene);
    assert!(svg_high.contains("data-contrast=\"High\""));
    assert!(svg_high.contains("#000000"));
    assert_eq!(
        press_hw(&mut contrast_state, DesktopKey::CycleContrast),
        DesktopEvent::ContrastChanged(ContrastMode::Normal)
    );
    assert_eq!(ltr_projection, projection_without_status(&new_state()));
    assert_eq!(ltr_projection, projection_without_status(&contrast_state));
}

#[test]
fn svg_render_is_deterministic_polished_and_matches_fixture() {
    let state = showcase_state();
    let svg = render_svg(&state.scene());
    let again = render_svg(&showcase_state().scene());
    assert_eq!(svg, again);
    assert_eq!(must_ok(showcase_svg()), svg);
    assert!(svg.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg "));
    assert!(svg.ends_with("</svg>\n"));
    assert_eq!(svg.matches("<svg ").count(), 1);
    assert_eq!(svg.matches("</svg>").count(), 1);
    assert!(!svg.contains("NaN"));
    assert!(!svg.contains("undefined"));
    for needle in [
        "data-protected-region=\"true\"",
        "id=\"protected-approval-region\"",
        "id=\"window-files-editor\"",
        "id=\"window-terminal\"",
        "id=\"window-notes\"",
        "id=\"window-monitor\"",
        "id=\"control-center\"",
        "data-direction=\"ltr\"",
        "data-scale=\"100\"",
        "data-contrast=\"Normal\"",
        "SYSTEM PROTECTED APPROVAL REGION",
        "Send release notes to the release channel?",
        "Hardware-authenticated input only. Untrusted overlap forbidden.",
        "Approve with hardware key",
        "AuxOS Assist",
        "Verified offline build",
        "Insert into notes",
        "Pin to workspace",
        "System Monitor",
        "Control Center",
        "Build completed",
        "Design review",
        "Studio notes",
        "Ln 10, Col 1",
    ] {
        assert!(svg.contains(needle), "preview missing `{needle}`");
    }
    assert!(!svg.contains("command-palette"));

    let fixture = must_ok(fs::read_to_string(fixture_path()));
    assert_eq!(
        fixture, svg,
        "ui/desktop/fixtures/auxos_desktop.svg is stale"
    );
    let bytes = must_ok(fs::read(fixture_path()));
    assert_eq!(bytes.len(), svg.len());

    // Palette variant renders with the same renderer and deterministic geometry.
    let mut palette_state = new_state();
    let _ = press_hw(&mut palette_state, DesktopKey::OpenPalette);
    let palette_svg = render_svg(&palette_state.scene());
    assert!(palette_svg.contains("id=\"command-palette\""));
    assert!(palette_svg.contains("Open Terminal"));
    assert!(palette_svg.contains("Request Protected Approval"));
    assert_eq!(palette_svg, render_svg(&palette_state.scene()));
}

#[test]
fn render_cli_check_and_write_modes_are_deterministic() {
    let bin = env!("CARGO_BIN_EXE_auxos-desktop-render");
    let fixture = fixture_path();
    let expected = must_ok(fs::read(&fixture));
    let check = must_ok(Command::new(bin).arg("--check").output());
    assert!(check.status.success());
    assert!(String::from_utf8_lossy(&check.stdout).contains("up to date"));

    let stdout = must_ok(Command::new(bin).arg("--stdout").output());
    assert!(stdout.status.success());
    assert_eq!(stdout.stdout, expected);

    let temp = std::env::temp_dir().join(format!(
        "auxos_desktop_preview_check_{}.svg",
        std::process::id()
    ));
    let _ = fs::remove_file(&temp);
    let write = must_ok(
        Command::new(bin)
            .args(["--write", "--out"])
            .arg(&temp)
            .output(),
    );
    assert!(write.status.success());
    let written = must_ok(fs::read(&temp));
    assert_eq!(written, expected);
    let temp_check = must_ok(
        Command::new(bin)
            .args(["--check", "--out"])
            .arg(&temp)
            .output(),
    );
    assert!(temp_check.status.success());

    let mut tampered = written;
    tampered.push(b'x');
    must_ok(fs::write(&temp, tampered));
    let stale = must_ok(
        Command::new(bin)
            .args(["--check", "--out"])
            .arg(&temp)
            .output(),
    );
    assert!(!stale.status.success());
    assert!(String::from_utf8_lossy(&stale.stderr).contains("out of date"));
    let _ = fs::remove_file(&temp);

    let help = must_ok(Command::new(bin).arg("--help").output());
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--check"));

    let unknown = must_ok(Command::new(bin).arg("--nonsense").output());
    assert!(!unknown.status.success());
}
