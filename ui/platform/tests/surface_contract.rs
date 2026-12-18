//! Display handoff/completion-fence, input endpoint, grant inspector script, semantic
//! layout, and canonical host-fixture projection tests.

use auxos_surface_platform::display::{
    DisplayError, DisplayService, FRAME_BYTES, VIEWPORT_HEIGHT, VIEWPORT_WIDTH,
};
use auxos_surface_platform::fixture::{
    HOST_SCRIPT, HostScriptEntry, ScriptStepRecord, write_step_projection,
};
use auxos_surface_platform::input::{
    InputError, InputEventKind, InputProvenance, InputService, Key, MAX_INPUT_EVENTS,
};
use auxos_surface_platform::inspector::{
    ActionError, ActionId, ActionOutcome, FocusKey, GrantStatus, InspectorState, LayoutViolation,
    MAX_PAINT_INSTANCES, PROTECTED_APPROVAL_RECT, PROTECTED_DETAIL_KEY, PROTECTED_REGION_KEY,
    PROTECTED_TITLE_KEY, READ_DOCUMENT_KEY,
};
use auxos_surface_platform::semantic::{
    MAX_ELEMENTS, build_snapshot, validate_layout, write_fixture_header_projection,
    write_snapshot_projection,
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

#[test]
fn display_handoff_requires_acquire_and_release_completion_fences() {
    assert_eq!(
        (VIEWPORT_WIDTH, VIEWPORT_HEIGHT, FRAME_BYTES),
        (640, 400, 1_024_000)
    );
    let mut display = DisplayService::new();
    assert_eq!(display.presented_frames(), 0);
    assert_eq!(
        must_err(display.acquire_back_buffer(0)),
        DisplayError::InvalidProducer
    );

    let (lease1, acquire1) = must_ok(display.acquire_back_buffer(7));
    assert_eq!(lease1.surface(), 1);
    assert_eq!(lease1.generation(), 1);
    assert_eq!(lease1.producer(), 7);
    assert!(acquire1.is_signaled());
    assert_eq!(acquire1.sequence(), 1);
    assert_eq!(lease1.acquire_sequence(), 1);
    assert_eq!(display.handoff_count(), 1);
    assert_eq!(display.last_acquire_fence(), Some(acquire1));
    assert_eq!(
        must_err(display.acquire_back_buffer(7)),
        DisplayError::BufferBusy
    );

    let mut back = vec![0x11u8; FRAME_BYTES];
    let mut front = vec![0u8; FRAME_BYTES];
    let mut present = must_ok(display.prepare_present(lease1));
    assert_eq!(present.release_fence().sequence(), 2);
    assert!(!present.release_fence().is_signaled());
    assert_eq!(
        must_err(display.scanout(present, &back, &mut front)),
        DisplayError::FenceNotSignaled
    );
    assert!(front.iter().all(|&byte| byte == 0));

    must_ok(present.signal_release());
    assert!(present.release_fence().is_signaled());
    assert_eq!(
        must_err(present.signal_release()),
        DisplayError::StateCorrupt
    );
    let receipt = must_ok(display.scanout(present, &back, &mut front));
    assert_eq!(receipt.frame_sequence, 1);
    assert_eq!(receipt.surface_generation, 1);
    assert_eq!(receipt.bytes_scanned_out, FRAME_BYTES);
    assert_eq!(receipt.release_fence_sequence, 2);
    assert!(front == back);
    assert_eq!(display.front_generation(), 1);
    assert_eq!(display.presented_frames(), 1);
    assert_eq!(display.last_release_fence(), Some(present.release_fence()));

    // A stale lease from generation 1 is rejected once generation 2 is acquired.
    let (lease2, acquire2) = must_ok(display.acquire_back_buffer(9));
    assert_eq!(lease2.generation(), 2);
    assert!(acquire2.is_signaled());
    assert_eq!(acquire2.sequence(), 3);
    assert_eq!(
        must_err(display.prepare_present(lease1)),
        DisplayError::StaleLease
    );

    back.fill(0x22);
    let mut present2 = must_ok(display.prepare_present(lease2));
    must_ok(present2.signal_release());
    let mut short = vec![0u8; FRAME_BYTES - 1];
    assert_eq!(
        must_err(display.scanout(present2, &back, &mut short)),
        DisplayError::InvalidBufferSize
    );
    // The failed scanout left the pending present state intact, so a correct buffer works.
    let receipt2 = must_ok(display.scanout(present2, &back, &mut front));
    assert_eq!(receipt2.frame_sequence, 2);
    assert_eq!(receipt2.surface_generation, 2);
    assert!(front.iter().all(|&byte| byte == 0x22));
    assert_eq!(display.handoff_count(), 2);
}

#[test]
fn input_endpoint_scopes_keyboard_and_supervisor_events_with_provenance() {
    let mut service = InputService::new();
    assert_eq!(
        must_err(service.attach_consumer(0)),
        InputError::InvalidConsumer
    );
    let endpoint = must_ok(service.attach_consumer(77));
    assert_eq!(endpoint.consumer(), 77);
    assert_eq!(
        must_err(service.attach_consumer(88)),
        InputError::EndpointAlreadyAttached
    );
    assert!(must_ok(service.poll(endpoint)).is_none());

    let script: [HostScriptEntry; 9] = HOST_SCRIPT;
    let mut index = 0usize;
    while index < script.len() {
        let entry = script[index];
        must_ok(service.post(endpoint, entry.kind, entry.provenance));
        index += 1;
    }
    assert_eq!(service.queued(), 9);
    assert_eq!(service.posted(), 9);
    assert_eq!(service.delivered(), 0);
    assert_eq!(service.hardware_count(), 1);
    assert_eq!(service.synthetic_count(), 8);

    let mut polled = 0usize;
    while let Some(event) = must_ok(service.poll(endpoint)) {
        let expected = script[polled];
        assert_eq!(event.kind, expected.kind);
        assert_eq!(event.provenance, expected.provenance);
        polled += 1;
    }
    assert_eq!(polled, 9);
    assert_eq!(service.delivered(), 9);
    assert_eq!(service.queued(), 0);

    let mut filled = 0usize;
    while filled < MAX_INPUT_EVENTS {
        must_ok(service.post(
            endpoint,
            InputEventKind::Key(Key::Tab),
            InputProvenance::SyntheticScripted,
        ));
        filled += 1;
    }
    assert_eq!(
        must_err(service.post(
            endpoint,
            InputEventKind::Key(Key::Tab),
            InputProvenance::SyntheticScripted,
        )),
        InputError::QueueFull
    );
}

#[test]
fn inspector_script_changes_focus_grant_outcome_and_counter_matching_host_contract() {
    let mut service = InputService::new();
    let endpoint = must_ok(service.attach_consumer(1));
    let mut state = InspectorState::new();
    let mut steps = [ScriptStepRecord {
        step: 0,
        time_ms: 0,
        event: "",
        provenance: "",
        focused_before: None,
        focused_after: None,
        grant_status: "",
        outcome: "",
        counter: 0,
        checkpoint: None,
    }; 9];
    let expected_outcomes = [
        ActionOutcome::Idle,
        ActionOutcome::DocumentReadOk,
        ActionOutcome::DocumentReadOk,
        ActionOutcome::CounterIncremented,
        ActionOutcome::CounterIncremented,
        ActionOutcome::CounterIncremented,
        ActionOutcome::AccessDenied,
        ActionOutcome::AccessDenied,
        ActionOutcome::CounterIncremented,
    ];
    let expected_focus = [
        Some(READ_DOCUMENT_KEY),
        Some(READ_DOCUMENT_KEY),
        Some("increment-counter"),
        Some("increment-counter"),
        Some("increment-counter"),
        Some(READ_DOCUMENT_KEY),
        Some(READ_DOCUMENT_KEY),
        Some("increment-counter"),
        Some("increment-counter"),
    ];
    let expected_counters = [0u64, 0, 0, 1, 1, 1, 1, 1, 2];
    let expected_grants = [
        "GRANTED", "GRANTED", "GRANTED", "GRANTED", "REVOKED", "REVOKED", "REVOKED", "REVOKED",
        "REVOKED",
    ];

    let mut index = 0usize;
    while index < HOST_SCRIPT.len() {
        let entry = HOST_SCRIPT[index];
        let focused_before = state.focused_key();
        must_ok(service.post(endpoint, entry.kind, entry.provenance));
        let Some(event) = must_ok(service.poll(endpoint)) else {
            unreachable!()
        };
        assert!(state.apply_input_event(event.kind, event.provenance));
        let time_ms = (index as u64 + 1) * 16;
        assert_eq!(state.last_outcome, expected_outcomes[index]);
        assert_eq!(state.focused_key(), expected_focus[index]);
        assert_eq!(state.counter, expected_counters[index]);
        assert_eq!(state.document_grant.as_str(), expected_grants[index]);
        assert!(state.last_rejection.is_none());
        steps[index] = ScriptStepRecord {
            step: index + 1,
            time_ms,
            event: entry.kind.event_name(),
            provenance: entry.provenance.as_str(),
            focused_before,
            focused_after: state.focused_key(),
            grant_status: state.document_grant.as_str(),
            outcome: state.last_outcome.as_str(),
            counter: state.counter,
            checkpoint: entry.checkpoint,
        };
        index += 1;
    }

    assert_eq!(state.document_reads_ok, 1);
    assert_eq!(state.document_reads_denied, 1);
    assert_eq!(state.document_grant, GrantStatus::Revoked);
    assert_eq!(steps[1].checkpoint, Some("post_read_granted"));
    assert_eq!(steps[3].checkpoint, Some("post_increment"));
    assert_eq!(steps[6].checkpoint, Some("post_revoke_denied"));
    assert_eq!(steps[8].checkpoint, Some("post_revoke_counter_responsive"));
    let mut projection = String::new();
    write_step_projection(&steps[6], &mut projection);
    assert!(projection.contains("post_revoke_denied") || projection.contains("key_return"));
    assert!(projection.contains("AccessDenied"));
    assert!(projection.contains("REVOKED"));

    // Negative paths: synthetic revocation/approval and undeclared actions fail closed.
    let mut negative = InspectorState::new();
    assert!(!negative.apply_input_event(
        InputEventKind::SupervisorRevokeDocumentGrant,
        InputProvenance::SyntheticScripted,
    ));
    assert_eq!(negative.document_grant, GrantStatus::Granted);
    assert_eq!(
        negative.last_rejection,
        Some(ActionError::SyntheticApprovalRejected)
    );
    assert_eq!(
        must_err(
            negative.dispatch_action(ActionId::ApproveRelease, InputProvenance::SyntheticScripted)
        ),
        ActionError::SyntheticApprovalRejected
    );
    assert_eq!(
        must_err(
            negative.dispatch_action(ActionId::ApproveRelease, InputProvenance::HardwareTrusted)
        ),
        ActionError::UndeclaredAction
    );
    assert_eq!(
        must_err(
            negative.dispatch_action_name("delete_workspace", InputProvenance::HardwareTrusted)
        ),
        ActionError::UndeclaredAction
    );
}

#[test]
fn semantic_snapshots_match_host_layout_and_validate_protected_region() {
    let mut state = InspectorState::new();
    let initial = build_snapshot(&state, "initial", 0);
    assert_eq!(initial.elements.len(), MAX_ELEMENTS);
    assert_eq!(initial.elements[0].key, "grant-inspector-root");
    assert_eq!(initial.elements[15].key, PROTECTED_REGION_KEY);
    assert_eq!(initial.elements[15].rect, PROTECTED_APPROVAL_RECT);
    assert_eq!(initial.elements[16].key, PROTECTED_TITLE_KEY);
    assert_eq!(initial.elements[17].key, PROTECTED_DETAIL_KEY);
    assert_eq!(initial.focused_key, None);
    assert_eq!(initial.counter, 0);
    must_ok(validate_layout(&initial.elements, 250));

    state.handle_tab();
    assert_eq!(
        must_ok(state.dispatch_action(ActionId::ReadDocument, InputProvenance::SyntheticScripted)),
        ActionOutcome::DocumentReadOk
    );
    let granted = build_snapshot(&state, "post_read_granted", 32);
    assert_eq!(granted.focused_key, Some(READ_DOCUMENT_KEY));
    assert!(granted.elements[11].focused);
    assert_eq!(granted.elements[7].text.as_str(), "Counter: 0");
    assert_eq!(
        granted.elements[8].text.as_str(),
        "Last outcome: DocumentReadOk"
    );
    assert_eq!(
        granted.elements[9].text.as_str(),
        "Reads ok: 1  |  Denied: 0"
    );
    must_ok(validate_layout(&granted.elements, 250));

    state.revoke_document_grant();
    state.focused = Some(FocusKey::ReadDocument);
    assert_eq!(
        must_ok(state.dispatch_action(ActionId::ReadDocument, InputProvenance::SyntheticScripted)),
        ActionOutcome::AccessDenied
    );
    let revoked = build_snapshot(&state, "post_revoke_denied", 112);
    assert_eq!(revoked.grant_status, "REVOKED");
    assert_eq!(revoked.last_outcome, "AccessDenied");
    assert_eq!(revoked.elements[4].label.as_str(), "Document grant REVOKED");
    assert_eq!(revoked.elements[5].text.as_str(), "REVOKED");
    assert_eq!(
        revoked.elements[9].text.as_str(),
        "Reads ok: 1  |  Denied: 1"
    );
    must_ok(validate_layout(&revoked.elements, 250));

    let mut snapshot_projection = String::new();
    write_snapshot_projection(&state, "post_revoke_denied", 112, &mut snapshot_projection);
    assert!(snapshot_projection.starts_with("snapshot\u{1f}post_revoke_denied\u{1f}112"));
    assert!(snapshot_projection.contains("element\u{1f}protected-approval-region"));
    assert!(snapshot_projection.contains("AccessDenied"));
    let mut header_projection = String::new();
    write_fixture_header_projection(&mut header_projection);
    assert!(header_projection.contains("auxos_release0_grant_inspector"));
    assert!(header_projection.contains("Windfoil"));

    // Negative layout paths: overlap, moved region, tampered banner, bounds.
    let mut overlap = initial.elements;
    overlap[1].rect = [0.0, 0.0, 640.0, 360.0];
    assert!(matches!(
        must_err(validate_layout(&overlap, 1)),
        LayoutViolation::ProtectedRegionOverlap {
            offender_key: "untrusted-inspector-panel",
            ..
        }
    ));
    let mut moved = initial.elements;
    moved[15].rect = [0.0, 300.0, 640.0, 80.0];
    assert!(matches!(
        must_err(validate_layout(&moved, 1)),
        LayoutViolation::ProtectedRegionMoved { .. }
    ));
    let mut tampered = initial.elements;
    tampered[17].bound_action = Some("read_document");
    assert!(matches!(
        must_err(validate_layout(&tampered, 1)),
        LayoutViolation::ProtectedRegionTampered { .. }
    ));
    assert!(matches!(
        must_err(validate_layout(&initial.elements, MAX_PAINT_INSTANCES + 1)),
        LayoutViolation::PaintLimitExceeded { .. }
    ));
    let over_limit = [initial.elements[0]; 129];
    assert!(matches!(
        must_err(validate_layout(&over_limit, 1)),
        LayoutViolation::NodeLimitExceeded { .. }
    ));

    println!(
        "SURFACE_DRILL status=pass display_handoff=1 completion_fences=1 input_endpoint=1 script_steps=9 revoked_read_denied=1 unrelated_counter_responsive=1 semantic_nodes=18 protected_region=1 layout_checks=1"
    );
}
