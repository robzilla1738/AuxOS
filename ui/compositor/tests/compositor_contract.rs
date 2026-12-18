//! Focus, secure attention, protected prompts, surface quotas, input provenance,
//! scoped clipboard, and separate recovery UI tests for the compositor model.

use auxos_compositor::{
    ClipboardDomain, Compositor, CompositorError, InputKind, InputResult, Layer,
    MAX_CLIPBOARD_BYTES, MAX_SURFACES_PER_CLIENT, PROMPT_RECT, PROMPT_SURFACE_ID, RECOVERY_RECT,
    RECOVERY_SURFACE_ID, RecoveryAction, SurfaceId, SurfaceInfo,
};
use auxos_surface_platform::input::InputProvenance;

fn must_ok<T>(result: Result<T, CompositorError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T>(result: Result<T, CompositorError>) -> CompositorError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn must_surface(compositor: &Compositor, id: SurfaceId) -> SurfaceInfo {
    match compositor.surface(id) {
        Some(info) => info,
        None => unreachable!(),
    }
}

#[test]
fn protected_prompt_cannot_be_covered_and_requires_hardware_input() {
    let mut compositor = Compositor::new(10);
    let shell = must_ok(compositor.create_surface(10, [0.0, 0.0, 640.0, 300.0], true));
    let untrusted = must_ok(compositor.create_surface(20, [0.0, 0.0, 640.0, 400.0], true));
    assert!(compositor.shell_running());
    assert_eq!(compositor.focused(), None);

    // Keyboard focus cycles across visible focusable app surfaces.
    assert_eq!(
        compositor.handle_input(InputKind::KeyTab, InputProvenance::HardwareTrusted),
        InputResult::FocusMoved(Some(shell))
    );
    assert_eq!(
        compositor.handle_input(InputKind::KeyTab, InputProvenance::SyntheticScripted),
        InputResult::FocusMoved(Some(untrusted))
    );
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::HardwareTrusted),
        InputResult::RoutedTo(untrusted)
    );

    compositor.show_protected_prompt();
    assert!(compositor.prompt_visible());
    assert_eq!(compositor.focused(), Some(PROMPT_SURFACE_ID));
    let prompt_info = must_surface(&compositor, PROMPT_SURFACE_ID);
    let untrusted_info = must_surface(&compositor, untrusted);
    assert_eq!(prompt_info.layer, Layer::SystemPrompt);
    assert_eq!(prompt_info.rect, PROMPT_RECT);
    assert_eq!(untrusted_info.layer, Layer::Normal);
    assert!(untrusted_info.overlaps_rect(PROMPT_RECT));
    assert_eq!(compositor.hit_test(320, 340), Some(PROMPT_SURFACE_ID));
    assert_eq!(compositor.hit_test(320, 10), Some(untrusted));

    // Raising/covering from an untrusted surface cannot displace the system prompt layer.
    let raised_z = must_ok(compositor.raise_surface(untrusted));
    assert!(raised_z > 0);
    assert_eq!(compositor.hit_test(320, 340), Some(PROMPT_SURFACE_ID));
    assert_eq!(
        compositor.handle_input(
            InputKind::Pointer { x: 320, y: 340 },
            InputProvenance::HardwareTrusted
        ),
        InputResult::RoutedTo(PROMPT_SURFACE_ID)
    );
    assert_eq!(
        must_err(compositor.destroy_surface(PROMPT_SURFACE_ID)),
        CompositorError::SystemOwned
    );
    assert_eq!(
        must_err(compositor.resize_surface(RECOVERY_SURFACE_ID, RECOVERY_RECT)),
        CompositorError::SystemOwned
    );
    let recovery_info = must_surface(&compositor, RECOVERY_SURFACE_ID);
    assert_eq!(recovery_info.layer, Layer::Recovery);
    assert_eq!(recovery_info.domain, ClipboardDomain::System);

    // Synthetic input cannot approve, route pointer, or cancel the protected prompt.
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::SyntheticScripted),
        InputResult::DeniedSynthetic
    );
    assert_eq!(
        compositor.handle_input(InputKind::KeyTab, InputProvenance::SyntheticScripted),
        InputResult::DeniedSynthetic
    );
    assert_eq!(
        compositor.handle_input(
            InputKind::Pointer { x: 320, y: 340 },
            InputProvenance::SyntheticScripted
        ),
        InputResult::DeniedSynthetic
    );
    assert_eq!(
        compositor.handle_input(InputKind::KeyEscape, InputProvenance::SyntheticScripted),
        InputResult::DeniedSynthetic
    );
    assert_eq!(compositor.prompt_approvals(), 0);
    assert_eq!(compositor.prompt_synthetic_denials(), 4);
    assert!(compositor.prompt_visible());

    // Only hardware-trusted input cancels or approves; focus restores after dismissal.
    assert_eq!(
        compositor.handle_input(InputKind::KeyEscape, InputProvenance::HardwareTrusted),
        InputResult::PromptCancelled
    );
    assert!(!compositor.prompt_visible());
    assert_eq!(compositor.focused(), Some(untrusted));

    assert_eq!(
        compositor.handle_input(
            InputKind::SecureAttention,
            InputProvenance::SyntheticScripted
        ),
        InputResult::DeniedSynthetic
    );
    assert!(!compositor.secure_attention_active());
    assert_eq!(
        compositor.handle_input(InputKind::SecureAttention, InputProvenance::HardwareTrusted),
        InputResult::SecureAttentionActivated
    );
    assert!(compositor.secure_attention_active());
    assert!(compositor.prompt_visible());
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::HardwareTrusted),
        InputResult::PromptApproved
    );
    assert_eq!(compositor.prompt_approvals(), 1);
    assert!(!compositor.prompt_visible());
    assert!(!compositor.secure_attention_active());
    assert_eq!(compositor.focused(), Some(untrusted));
    assert_eq!(
        compositor.last_input_provenance(),
        Some(InputProvenance::HardwareTrusted)
    );

    // Hidden/removed surfaces are skipped by focus and destroyed surfaces release state.
    must_ok(compositor.set_surface_visible(untrusted, false));
    assert_eq!(compositor.focused(), Some(shell));
    assert_eq!(compositor.hit_test(320, 100), Some(shell));
    assert_eq!(compositor.hit_test(320, 340), None);
    must_ok(compositor.set_surface_visible(untrusted, true));
    must_ok(compositor.destroy_surface(shell));
    assert_eq!(compositor.focused(), Some(untrusted));
    must_ok(compositor.destroy_surface(untrusted));
    assert_eq!(compositor.focused(), None);
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::HardwareTrusted),
        InputResult::Ignored
    );
}

#[test]
fn surface_quotas_and_client_limits_are_enforced_and_released() {
    let mut compositor = Compositor::new(10);
    let a1 = must_ok(compositor.create_surface(20, [0.0, 0.0, 640.0, 400.0], true));
    let a2 = must_ok(compositor.create_surface(20, [0.0, 0.0, 640.0, 400.0], true));
    assert_eq!(compositor.client_pixels(20), 512_000);
    assert!(compositor.client_pixels(20) <= 600_000);
    // Per-client pixel quota (3 * 256000 > 600000) fails before surface-count limit.
    assert_eq!(
        must_err(compositor.create_surface(20, [0.0, 0.0, 640.0, 400.0], true)),
        CompositorError::QuotaExceeded
    );
    assert_eq!(
        must_err(compositor.create_surface(20, [0.0, 0.0, 300.0, 300.0], true)),
        CompositorError::QuotaExceeded
    );
    // Invalid geometry and client validation fail closed.
    assert_eq!(
        must_err(compositor.create_surface(0, [0.0, 0.0, 10.0, 10.0], true)),
        CompositorError::InvalidClient
    );
    assert_eq!(
        must_err(compositor.create_surface(30, [630.0, 0.0, 20.0, 10.0], true)),
        CompositorError::InvalidRect
    );
    assert_eq!(
        must_err(compositor.create_surface(30, [0.0, 0.0, 0.0, 10.0], true)),
        CompositorError::InvalidRect
    );

    // Another client can use its own quota and total quota.
    let b1 = must_ok(compositor.create_surface(30, [0.0, 0.0, 100.0, 100.0], true));
    assert_eq!(
        must_err(compositor.resize_surface(b1, [0.0, 0.0, 650.0, 400.0])),
        CompositorError::InvalidRect
    );
    // Total quota: 512000 (client20) + 256000 (b1 full) = 768000; another 256000
    // exceeds 1,000,000 total.
    must_ok(compositor.resize_surface(b1, [0.0, 0.0, 640.0, 400.0]));
    let b2 = must_ok(compositor.create_surface(30, [0.0, 0.0, 100.0, 100.0], true));
    assert_eq!(
        must_err(compositor.resize_surface(b2, [0.0, 0.0, 640.0, 400.0])),
        CompositorError::QuotaExceeded
    );
    let b3 = must_ok(compositor.create_surface(30, [0.0, 0.0, 100.0, 100.0], true));
    assert_eq!(
        must_err(compositor.create_surface(30, [0.0, 0.0, 100.0, 100.0], true)),
        CompositorError::ClientSurfaceLimitReached
    );
    assert_eq!(compositor.client_pixels(30), 256_000 + 10_000 + 10_000);
    // MAX_SURFACES bound: 2 system + 2 (client20) + 3 (client30) = 7, one user slot left.
    let c1 = must_ok(compositor.create_surface(40, [0.0, 0.0, 100.0, 100.0], true));
    assert!(c1 > 0);
    assert_eq!(
        must_err(compositor.create_surface(50, [0.0, 0.0, 10.0, 10.0], true)),
        CompositorError::SurfaceLimitReached
    );

    // Destroying releases quota and allows a new surface; resizing releases pixels.
    must_ok(compositor.destroy_surface(a2));
    assert_eq!(compositor.client_pixels(20), 256_000);
    must_ok(compositor.resize_surface(a1, [0.0, 0.0, 100.0, 100.0]));
    assert_eq!(compositor.client_pixels(20), 10_000);
    let a3 = must_ok(compositor.create_surface(20, [0.0, 0.0, 100.0, 100.0], true));
    assert!(a3 > a2);
    assert_eq!(
        must_err(compositor.raise_surface(PROMPT_SURFACE_ID)),
        CompositorError::SystemOwned
    );
    assert_eq!(
        must_err(compositor.move_surface(RECOVERY_SURFACE_ID, 0.0, 0.0)),
        CompositorError::SystemOwned
    );
    assert_eq!(
        must_err(compositor.set_surface_visible(RECOVERY_SURFACE_ID, false)),
        CompositorError::SystemOwned
    );
    assert_eq!(
        must_err(compositor.move_surface(a3, 700.0, 0.0)),
        CompositorError::InvalidRect
    );
    assert_eq!(MAX_SURFACES_PER_CLIENT, 3);
    assert!(b2 < b3);
}

#[test]
fn clipboard_is_domain_scoped_cleared_on_termination_and_recovery_ui_survives_shell() {
    let mut compositor = Compositor::new(10);
    let shell = must_ok(compositor.create_surface(10, [0.0, 0.0, 640.0, 300.0], true));
    let app = must_ok(compositor.create_surface(20, [0.0, 0.0, 100.0, 100.0], true));
    must_ok(compositor.clipboard_copy(shell, b"workspace-note"));
    let mut out = [0u8; 64];
    assert_eq!(
        must_ok(compositor.clipboard_paste(app, &mut out)),
        b"workspace-note".len()
    );
    assert_eq!(&out[..14], b"workspace-note");
    assert_eq!(
        must_err(compositor.clipboard_paste(app, &mut [0u8; 2])),
        CompositorError::BufferTooSmall
    );
    assert_eq!(
        must_err(compositor.clipboard_copy(shell, &[0u8; MAX_CLIPBOARD_BYTES + 1])),
        CompositorError::ClipboardTooLarge
    );
    assert_eq!(
        must_err(compositor.clipboard_copy(shell, b"")),
        CompositorError::ClipboardTooLarge
    );

    // System clipboard domain is inaccessible to untrusted app surfaces.
    compositor.clear_clipboard_owned_by(shell, 10);
    compositor.show_protected_prompt();
    must_ok(compositor.clipboard_copy(PROMPT_SURFACE_ID, b"system-secret"));
    assert_eq!(
        compositor.handle_input(InputKind::KeyEscape, InputProvenance::HardwareTrusted),
        InputResult::PromptCancelled
    );
    assert_eq!(
        must_err(compositor.clipboard_paste(app, &mut out)),
        CompositorError::ClipboardEmpty
    );
    assert_eq!(
        compositor.handle_input(InputKind::KeyTab, InputProvenance::HardwareTrusted),
        InputResult::FocusMoved(Some(shell))
    );

    // Terminate the shell: its surfaces and clipboard entry disappear, unrelated app remains,
    // and the separate recovery UI becomes focused and usable with hardware input only.
    let removed = compositor.terminate_shell();
    assert!(removed >= 1);
    assert!(!compositor.shell_running());
    assert_eq!(compositor.surface(shell), None);
    assert!(compositor.surface(app).is_some());
    assert!(compositor.recovery_visible());
    assert_eq!(compositor.focused(), Some(RECOVERY_SURFACE_ID));
    assert_eq!(compositor.hit_test(10, 10), Some(RECOVERY_SURFACE_ID));
    assert_eq!(
        must_err(compositor.clipboard_paste(app, &mut out)),
        CompositorError::ClipboardEmpty
    );
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::SyntheticScripted),
        InputResult::DeniedSynthetic
    );
    assert_eq!(compositor.recovery_actions_taken(), 0);
    assert_eq!(
        compositor.handle_input(InputKind::KeyTab, InputProvenance::HardwareTrusted),
        InputResult::RecoveryNavigation(RecoveryAction::RestartShell)
    );
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::SyntheticScripted),
        InputResult::DeniedSynthetic
    );
    assert!(!compositor.shell_running());
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::HardwareTrusted),
        InputResult::RecoveryAction(RecoveryAction::RestartShell)
    );
    assert!(compositor.shell_running());
    assert_eq!(compositor.recovery_actions_taken(), 1);
    assert!(compositor.recovery_visible());
    assert_eq!(
        compositor.handle_input(
            InputKind::Pointer { x: 10, y: 10 },
            InputProvenance::HardwareTrusted
        ),
        InputResult::RoutedTo(RECOVERY_SURFACE_ID)
    );
    assert_eq!(
        compositor.handle_input(
            InputKind::Pointer { x: 10, y: 10 },
            InputProvenance::SyntheticScripted
        ),
        InputResult::DeniedSynthetic
    );
    assert_eq!(
        compositor.focused_recovery_action(),
        RecoveryAction::RestartShell
    );

    // Entering recovery directly also works and stays usable after shell destruction.
    compositor.enter_recovery();
    assert!(compositor.recovery_visible());
    assert_eq!(compositor.focused(), Some(RECOVERY_SURFACE_ID));
    assert_eq!(
        compositor.handle_input(InputKind::KeyEnter, InputProvenance::HardwareTrusted),
        InputResult::RecoveryAction(RecoveryAction::RecoverSession)
    );

    println!(
        "COMP_DRILL status=pass untrusted_cover=blocked synthetic_approval=denied secure_attention=hardware_only focus_cycles=2 surface_quotas=enforced clipboard_scoped=1 clipboard_cleared=1 shell_termination_recovery=usable recovery_action=restart_shell recovery_ui=separate"
    );
}
