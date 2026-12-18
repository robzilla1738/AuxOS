//! Deterministic compatibility drill and fail-closed bridge contract tests.

use auxos_guests_runtime::{
    AuditDecision, BridgeGrant, BridgeOperation, BridgeResource, BridgeState, BrowserRequest,
    ClipboardGrant, CompatError, CompatRuntime, DeviceClass, DeviceEvent, DeviceGrant, DeviceMask,
    DisplayFrame, DisplayGrant, FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH, GuestId,
    GuestKind, LegacyToolRequest, MAX_AUDIT_EVENTS, MAX_DEVICE_EVENTS, MAX_GUESTS,
    MAX_NATIVE_WORKSPACES, NetworkGrant, NetworkRequest, StorageGrant, WorkspaceId,
};

const DISPLAY_COLUMNS: usize = 80;
const DISPLAY_ROWS: usize = 16;
const DISPLAY_FRAMES: u32 = 4;
const CLIPBOARD_BYTES: usize = 512;
const STORAGE_ENTRIES: usize = 16;
const STORAGE_VALUE_BYTES: usize = 1024;
const NETWORK_REQUESTS: u32 = 4;
const NETWORK_RESPONSE_BYTES: usize = 512;

fn ok<T>(result: Result<T, CompatError>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => unreachable!("{context}: unexpected {error:?}"),
    }
}

fn some<T>(value: Option<T>, context: &str) -> T {
    match value {
        Some(value) => value,
        None => unreachable!("{context}: value missing"),
    }
}

fn assert_err<T>(result: Result<T, CompatError>, expected: CompatError, context: &str) {
    assert_eq!(result.err(), Some(expected), "{context}");
}

fn display_grant() -> BridgeGrant {
    BridgeGrant::Display(ok(
        DisplayGrant::new(DISPLAY_COLUMNS, DISPLAY_ROWS, DISPLAY_FRAMES),
        "display grant",
    ))
}

fn clipboard_grant() -> BridgeGrant {
    BridgeGrant::Clipboard(ok(
        ClipboardGrant::new(true, true, CLIPBOARD_BYTES),
        "clipboard grant",
    ))
}

fn storage_grant() -> BridgeGrant {
    BridgeGrant::Storage(ok(
        StorageGrant::new(true, STORAGE_ENTRIES, STORAGE_VALUE_BYTES),
        "storage grant",
    ))
}

fn network_grant() -> BridgeGrant {
    BridgeGrant::Network(ok(
        NetworkGrant::new(
            &[FIXTURE_NETWORK_HOST],
            NETWORK_REQUESTS,
            NETWORK_RESPONSE_BYTES,
        ),
        "network grant",
    ))
}

fn standard_grant(resource: BridgeResource) -> BridgeGrant {
    match resource {
        BridgeResource::Display => display_grant(),
        BridgeResource::Clipboard => clipboard_grant(),
        BridgeResource::Storage => storage_grant(),
        BridgeResource::Device => BridgeGrant::Device(ok(
            DeviceGrant::new(DeviceMask::KEYBOARD | DeviceMask::POINTER),
            "device grant",
        )),
        BridgeResource::Network => network_grant(),
    }
}

fn grant_browser_bridges(runtime: &mut CompatRuntime, guest: GuestId) {
    ok(
        runtime.grant_bridge(guest, display_grant()),
        "grant browser display",
    );
    ok(
        runtime.grant_bridge(guest, clipboard_grant()),
        "grant browser clipboard",
    );
    ok(
        runtime.grant_bridge(guest, storage_grant()),
        "grant browser storage",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Device(ok(DeviceGrant::new(DeviceMask::POINTER), "pointer grant")),
        ),
        "grant browser pointer device",
    );
    ok(
        runtime.grant_bridge(guest, network_grant()),
        "grant browser network",
    );
}

fn grant_legacy_bridges(runtime: &mut CompatRuntime, guest: GuestId) {
    ok(
        runtime.grant_bridge(guest, display_grant()),
        "grant legacy display",
    );
    ok(
        runtime.grant_bridge(guest, clipboard_grant()),
        "grant legacy clipboard",
    );
    ok(
        runtime.grant_bridge(guest, storage_grant()),
        "grant legacy storage",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Device(ok(DeviceGrant::new(DeviceMask::KEYBOARD), "keyboard grant")),
        ),
        "grant legacy keyboard device",
    );
}

fn grant_standard_bridges(runtime: &mut CompatRuntime, guest: GuestId) {
    for resource in BridgeResource::ALL {
        ok(
            runtime.grant_bridge(guest, standard_grant(resource)),
            "grant standard bridge",
        );
    }
}

#[test]
fn compat_drill() {
    let mut runtime = CompatRuntime::new();
    assert_eq!(runtime.audit_log().len(), 0);
    assert_eq!(runtime.display_revision(), 0);
    assert!(runtime.last_presented_frame().is_none());
    assert_eq!(runtime.clipboard_snapshot(), "");

    let workspace = ok(
        runtime.create_native_workspace("Native Notes"),
        "create native workspace",
    );
    ok(
        runtime.write_native_file(workspace, "notes/plan.txt", b"native workspace content\n"),
        "write native file",
    );
    let native_before = ok(
        runtime.native_workspace_snapshot(workspace),
        "native snapshot before guests",
    );
    assert_eq!(native_before.name, "Native Notes");
    assert_eq!(native_before.files.len(), 1);
    assert_eq!(
        ok(
            runtime.read_native_file(workspace, "notes/plan.txt"),
            "read native file",
        ),
        b"native workspace content\n".to_vec()
    );

    // Browser guest: explicit grants for all five resources, pointer-only device scope.
    let browser = ok(runtime.spawn_guest(GuestKind::Browser), "spawn browser");
    grant_browser_bridges(&mut runtime, browser);
    for resource in BridgeResource::ALL {
        assert_eq!(
            ok(runtime.bridge_state(browser, resource), "browser state"),
            BridgeState::Granted
        );
    }
    let pointer = DeviceEvent::Pointer {
        x: 42,
        y: 17,
        pressed: true,
    };
    ok(
        runtime.queue_device_event(browser, pointer),
        "queue pointer event",
    );
    let browser_events_before = runtime.audit_log().len();
    let browser_outcome = ok(
        runtime.run_browser_workflow(
            browser,
            &BrowserRequest::new(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
        ),
        "browser workflow",
    );
    let browser_events = runtime.audit_log()[browser_events_before..].to_vec();
    assert_eq!(browser_outcome.guest, browser);
    assert_eq!(browser_outcome.generation, 1);
    assert_eq!(browser_outcome.status, 200);
    assert_eq!(browser_outcome.url, "https://docs.auxos.test/index.html");
    assert_eq!(
        browser_outcome.page_body,
        "AuxOS guest network fixture: isolated bridge page."
    );
    assert_eq!(browser_outcome.clipboard_text, browser_outcome.page_body);
    assert_eq!(browser_outcome.storage_key, "cache/last_page");
    assert_eq!(browser_outcome.pointer_event, Some(pointer));
    assert_eq!(browser_events.len(), 5);
    let expected_browser_ops = [
        BridgeOperation::NetworkRequest,
        BridgeOperation::DevicePoll,
        BridgeOperation::StorageWrite,
        BridgeOperation::ClipboardWrite,
        BridgeOperation::DisplayPresent,
    ];
    for (event, expected) in browser_events.iter().zip(expected_browser_ops.iter()) {
        assert_eq!(event.operation, *expected);
        assert_eq!(event.guest, browser);
        assert_eq!(event.generation, 1);
        assert_eq!(event.resource, expected.resource());
        assert_eq!(event.decision, AuditDecision::Allowed);
        assert!(event.bytes > 0);
    }
    let browser_frame = some(runtime.last_presented_frame(), "browser frame");
    assert_eq!(browser_frame.guest, browser);
    assert_eq!(browser_frame.generation, 1);
    assert_eq!(browser_frame.revision, browser_outcome.display_revision);
    assert_eq!(browser_frame.frame.rows(), 5);
    assert_eq!(
        browser_frame.frame.lines().first().map(String::as_str),
        Some("AuxBrowser")
    );
    assert!(
        browser_frame
            .frame
            .lines()
            .iter()
            .any(|line| line.as_str() == "pointer: x=42 y=17 pressed=true")
    );
    assert_eq!(runtime.clipboard_snapshot(), browser_outcome.page_body);
    assert_eq!(
        ok(
            runtime.storage_read(browser, "cache/last_page"),
            "browser cache read",
        ),
        browser_outcome.page_body.as_bytes().to_vec()
    );
    assert_eq!(
        ok(runtime.storage_list(browser), "browser storage list"),
        vec![String::from("cache/last_page")]
    );

    // Legacy tool: display/clipboard/storage/keyboard grants, no network grant.
    let legacy = ok(
        runtime.spawn_guest(GuestKind::LegacyTool),
        "spawn legacy tool",
    );
    grant_legacy_bridges(&mut runtime, legacy);
    assert_eq!(
        ok(
            runtime.bridge_state(legacy, BridgeResource::Network),
            "legacy network state",
        ),
        BridgeState::NotGranted
    );
    assert_eq!(
        ok(
            runtime.bridge_state(legacy, BridgeResource::Device),
            "legacy device state",
        ),
        BridgeState::Granted
    );
    let key = DeviceEvent::Key {
        code: u16::from(b'A'),
        pressed: true,
    };
    ok(
        runtime.queue_device_event(legacy, key),
        "queue keyboard event",
    );
    let legacy_events_before = runtime.audit_log().len();
    let legacy_outcome = ok(
        runtime.run_legacy_tool(legacy, &LegacyToolRequest::new("status:")),
        "legacy workflow",
    );
    let legacy_events = runtime.audit_log()[legacy_events_before..].to_vec();
    assert_eq!(legacy_outcome.guest, legacy);
    assert_eq!(legacy_outcome.generation, 1);
    assert_eq!(legacy_outcome.document, "status:A");
    assert_eq!(legacy_outcome.clipboard, browser_outcome.page_body);
    assert_eq!(legacy_outcome.key_event, Some(key));
    assert_eq!(legacy_outcome.storage_key, "draft.txt");
    assert_eq!(legacy_events.len(), 4);
    let expected_legacy_ops = [
        BridgeOperation::DevicePoll,
        BridgeOperation::ClipboardRead,
        BridgeOperation::StorageWrite,
        BridgeOperation::DisplayPresent,
    ];
    for (event, expected) in legacy_events.iter().zip(expected_legacy_ops.iter()) {
        assert_eq!(event.operation, *expected);
        assert_eq!(event.guest, legacy);
        assert_eq!(event.generation, 1);
        assert_eq!(event.resource, expected.resource());
        assert_eq!(event.decision, AuditDecision::Allowed);
        assert!(event.bytes > 0);
    }
    let legacy_frame = some(runtime.last_presented_frame(), "legacy frame");
    assert_eq!(legacy_frame.guest, legacy);
    assert_eq!(
        legacy_frame.frame.lines().first().map(String::as_str),
        Some("AuxLegacy")
    );
    assert!(
        legacy_frame
            .frame
            .lines()
            .iter()
            .any(|line| line.as_str() == "document: status:A")
    );
    let expected_clipboard_line = format!("clipboard: {}", browser_outcome.page_body);
    assert!(
        legacy_frame
            .frame
            .lines()
            .iter()
            .any(|line| line.as_str() == expected_clipboard_line.as_str())
    );
    assert_eq!(
        ok(
            runtime.storage_read(legacy, "draft.txt"),
            "legacy draft read"
        ),
        b"status:A".to_vec()
    );
    assert_eq!(
        ok(runtime.storage_list(legacy), "legacy storage list"),
        vec![String::from("draft.txt")]
    );
    assert_err(
        runtime.network_request(
            legacy,
            &NetworkRequest::get(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
        ),
        CompatError::BridgeNotGranted,
        "legacy network without grant",
    );
    let legacy_network_denial = some(runtime.audit_log().last(), "legacy network denial");
    assert_eq!(legacy_network_denial.guest, legacy);
    assert_eq!(
        legacy_network_denial.operation,
        BridgeOperation::NetworkRequest
    );
    assert_eq!(
        legacy_network_denial.decision,
        AuditDecision::DeniedNotGranted
    );

    // Revoke every bridge resource in turn: access fails closed with no side effects, then an
    // explicit regrant restores access without replaying the denied attempt.
    let mut revoked_count = 0usize;
    for resource in BridgeResource::ALL {
        ok(
            runtime.revoke_bridge(browser, resource),
            "revoke bridge resource",
        );
        assert_eq!(
            ok(runtime.bridge_state(browser, resource), "revoked state"),
            BridgeState::Revoked
        );
        let probe_events_before = runtime.audit_log().len();
        let queued_device_probe = DeviceEvent::Pointer {
            x: 1,
            y: 2,
            pressed: false,
        };
        match resource {
            BridgeResource::Display => {
                let revision_before = runtime.display_revision();
                let frame = ok(DisplayFrame::new(&["blocked"]), "blocked frame");
                assert_err(
                    runtime.display_present(browser, frame),
                    CompatError::BridgeRevoked,
                    "revoked display",
                );
                assert_eq!(runtime.display_revision(), revision_before);
            }
            BridgeResource::Clipboard => {
                let clipboard_before = String::from(runtime.clipboard_snapshot());
                assert_err(
                    runtime.clipboard_write(browser, "must-not-write"),
                    CompatError::BridgeRevoked,
                    "revoked clipboard",
                );
                assert_eq!(runtime.clipboard_snapshot(), clipboard_before);
            }
            BridgeResource::Storage => {
                assert_err(
                    runtime.storage_write(browser, "blocked.txt", b"nope"),
                    CompatError::BridgeRevoked,
                    "revoked storage",
                );
            }
            BridgeResource::Device => {
                ok(
                    runtime.queue_device_event(browser, queued_device_probe),
                    "queue while device revoked",
                );
                assert_err(
                    runtime.device_poll(browser, DeviceClass::Pointer),
                    CompatError::BridgeRevoked,
                    "revoked device",
                );
            }
            BridgeResource::Network => {
                assert_err(
                    runtime.network_request(
                        browser,
                        &NetworkRequest::get(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
                    ),
                    CompatError::BridgeRevoked,
                    "revoked network",
                );
            }
        }
        assert_eq!(
            runtime.audit_log().len(),
            probe_events_before + 1,
            "revoked probe records exactly one denial"
        );
        let denial = some(runtime.audit_log().last(), "revocation denial event");
        assert_eq!(denial.guest, browser);
        assert_eq!(denial.resource, resource);
        assert_eq!(denial.decision, AuditDecision::DeniedRevoked);
        assert_eq!(denial.bytes, 0);

        ok(
            runtime.grant_bridge(browser, standard_grant(resource)),
            "explicit regrant",
        );
        assert_eq!(
            ok(runtime.bridge_state(browser, resource), "regranted state"),
            BridgeState::Granted
        );
        match resource {
            BridgeResource::Display => {
                let frame = ok(DisplayFrame::new(&["restored"]), "restored frame");
                let _ = ok(runtime.display_present(browser, frame), "display restored");
            }
            BridgeResource::Clipboard => {
                ok(
                    runtime.clipboard_write(browser, "restored"),
                    "clipboard restored",
                );
                assert_eq!(runtime.clipboard_snapshot(), "restored");
            }
            BridgeResource::Storage => {
                assert_err(
                    runtime.storage_read(browser, "blocked.txt"),
                    CompatError::NotFound,
                    "revoked write left no entry",
                );
                ok(
                    runtime.storage_write(browser, "restored.txt", b"ok"),
                    "storage restored",
                );
                assert_eq!(
                    ok(
                        runtime.storage_read(browser, "restored.txt"),
                        "restored storage read",
                    ),
                    b"ok".to_vec()
                );
            }
            BridgeResource::Device => {
                assert_eq!(
                    ok(
                        runtime.device_poll(browser, DeviceClass::Pointer),
                        "device restored",
                    ),
                    Some(queued_device_probe)
                );
            }
            BridgeResource::Network => {
                let _ = ok(
                    runtime.network_request(
                        browser,
                        &NetworkRequest::get(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
                    ),
                    "network restored",
                );
            }
        }
        revoked_count += 1;
    }
    assert_eq!(revoked_count, BridgeResource::ALL.len());

    // A revoked bridge in the middle of a workflow stops subsequent access and side effects.
    ok(
        runtime.revoke_bridge(browser, BridgeResource::Clipboard),
        "revoke clipboard mid workflow",
    );
    let revision_before_stop = runtime.display_revision();
    let stop_events_before = runtime.audit_log().len();
    assert_err(
        runtime.run_browser_workflow(
            browser,
            &BrowserRequest::new(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
        ),
        CompatError::BridgeRevoked,
        "workflow stops at revoked clipboard",
    );
    assert_eq!(
        runtime.display_revision(),
        revision_before_stop,
        "revoked clipboard prevents display presentation"
    );
    let stop_events = runtime.audit_log()[stop_events_before..].to_vec();
    assert_eq!(stop_events.len(), 4);
    let stop_ops: Vec<BridgeOperation> = stop_events.iter().map(|event| event.operation).collect();
    assert_eq!(
        stop_ops,
        vec![
            BridgeOperation::NetworkRequest,
            BridgeOperation::DevicePoll,
            BridgeOperation::StorageWrite,
            BridgeOperation::ClipboardWrite,
        ]
    );
    assert_eq!(stop_events[0].decision, AuditDecision::Allowed);
    assert_eq!(stop_events[1].decision, AuditDecision::Allowed);
    assert_eq!(stop_events[2].decision, AuditDecision::Allowed);
    assert_eq!(stop_events[3].decision, AuditDecision::DeniedRevoked);
    assert!(!stop_ops.contains(&BridgeOperation::DisplayPresent));

    // Guest storage is a separate namespace from native workspaces.
    assert_eq!(
        ok(
            runtime.native_workspace_snapshot(workspace),
            "native snapshot after guests",
        ),
        native_before
    );
    ok(
        runtime.storage_write(browser, "notes/plan.txt", b"guest overwrite"),
        "guest writes colliding path",
    );
    assert_eq!(
        ok(
            runtime.read_native_file(workspace, "notes/plan.txt"),
            "native isolated read",
        ),
        b"native workspace content\n".to_vec()
    );
    assert_eq!(
        ok(
            runtime.native_workspace_snapshot(workspace),
            "native snapshot after collision",
        ),
        native_before
    );

    // Restart clears guest-local state and grants but leaves native workspaces and host fixtures
    // intact.
    let pre_restart_info = ok(runtime.guest_info(browser), "pre restart guest info");
    let display_before_restart = runtime.display_revision();
    let clipboard_before_restart = String::from(runtime.clipboard_snapshot());
    let native_before_restart = ok(
        runtime.native_workspace_snapshot(workspace),
        "native snapshot before restart",
    );
    let new_generation = ok(runtime.restart_guest(browser), "restart browser guest");
    assert_eq!(new_generation, pre_restart_info.generation + 1);
    let restarted_info = ok(runtime.guest_info(browser), "restarted guest info");
    assert_eq!(restarted_info.kind, GuestKind::Browser);
    assert_eq!(restarted_info.generation, new_generation);
    assert_eq!(restarted_info.storage_entries, 0);
    assert_eq!(restarted_info.device_events, 0);
    for resource in BridgeResource::ALL {
        assert_eq!(
            ok(runtime.bridge_state(browser, resource), "restarted state"),
            BridgeState::NotGranted
        );
    }
    assert_eq!(runtime.display_revision(), display_before_restart);
    assert_eq!(runtime.clipboard_snapshot(), clipboard_before_restart);
    assert_eq!(
        ok(
            runtime.native_workspace_snapshot(workspace),
            "native snapshot post restart",
        ),
        native_before_restart
    );
    assert_eq!(
        ok(
            runtime.read_native_file(workspace, "notes/plan.txt"),
            "native read post restart",
        ),
        b"native workspace content\n".to_vec()
    );
    assert_err(
        runtime.storage_list(browser),
        CompatError::BridgeNotGranted,
        "restarted guest has no inherited storage grant",
    );
    let reset_denial = some(runtime.audit_log().last(), "restarted guest denial");
    assert_eq!(reset_denial.generation, new_generation);
    assert_eq!(reset_denial.decision, AuditDecision::DeniedNotGranted);

    grant_standard_bridges(&mut runtime, browser);
    let restarted_browser = ok(
        runtime.run_browser_workflow(
            browser,
            &BrowserRequest::new(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
        ),
        "restarted browser workflow",
    );
    assert_eq!(restarted_browser.generation, new_generation);
    assert_eq!(restarted_browser.status, 200);
    assert_eq!(restarted_browser.page_body, browser_outcome.page_body);
    assert_eq!(restarted_browser.pointer_event, None);
    let workflow_last = some(runtime.audit_log().last(), "restarted workflow audit");
    assert_eq!(workflow_last.generation, new_generation);
    assert_eq!(workflow_last.operation, BridgeOperation::DisplayPresent);
    assert_eq!(workflow_last.decision, AuditDecision::Allowed);
    assert_eq!(
        ok(runtime.storage_list(browser), "fresh storage list"),
        vec![String::from("cache/last_page")]
    );
    assert_eq!(
        ok(
            runtime.native_workspace_snapshot(workspace),
            "native snapshot after restarted workflow",
        ),
        native_before
    );

    println!(
        "COMPAT_DRILL status=pass web_workflow=1 legacy_tool=1 bridges=5 revocations={revoked_count} revoke_fail_closed=1 restart_native_intact=1 audit_events={} isolated=1",
        runtime.audit_log().len()
    );
}

#[test]
fn grants_permissions_and_quotas_fail_closed_with_audit() {
    let mut runtime = CompatRuntime::new();
    assert_err(
        runtime.guest_info(GuestId::new(99)),
        CompatError::UnknownGuest,
        "unknown guest info",
    );
    assert_err(
        runtime.clipboard_read(GuestId::new(99)),
        CompatError::UnknownGuest,
        "unknown guest bridge op",
    );
    assert_eq!(runtime.audit_log().len(), 0);
    assert_err(
        runtime.create_native_workspace(""),
        CompatError::InvalidRequest,
        "empty workspace name",
    );
    let workspace = ok(
        runtime.create_native_workspace("Docs"),
        "workspace creation",
    );
    assert_err(
        runtime.write_native_file(workspace, "../escape", b"x"),
        CompatError::InvalidRequest,
        "native traversal path",
    );
    assert_err(
        runtime.write_native_file(workspace, "big.bin", &[0u8; 4097]),
        CompatError::QuotaExceeded,
        "native file quota",
    );
    assert_err(
        runtime.read_native_file(workspace, "missing.txt"),
        CompatError::NotFound,
        "missing native file",
    );
    assert_err(
        runtime.read_native_file(WorkspaceId::new(77), "x"),
        CompatError::UnknownWorkspace,
        "unknown workspace",
    );

    assert_err(
        DisplayGrant::new(0, 10, 1),
        CompatError::InvalidGrant,
        "zero display columns",
    );
    assert_err(
        ClipboardGrant::new(false, false, 16),
        CompatError::InvalidGrant,
        "clipboard without direction",
    );
    assert_err(
        StorageGrant::new(true, 0, 16),
        CompatError::InvalidGrant,
        "zero storage entries",
    );
    assert_err(
        DeviceGrant::new(DeviceMask::EMPTY),
        CompatError::InvalidGrant,
        "empty device mask",
    );
    assert_err(
        NetworkGrant::new(&[], 1, 16),
        CompatError::InvalidGrant,
        "empty host allowlist",
    );
    assert_err(
        NetworkGrant::new(&["bad host"], 1, 16),
        CompatError::InvalidGrant,
        "malformed host",
    );

    let guest = ok(runtime.spawn_guest(GuestKind::Browser), "spawn guest");
    assert_err(
        runtime.clipboard_read(guest),
        CompatError::BridgeNotGranted,
        "clipboard without grant",
    );
    let ungranted_event = some(runtime.audit_log().last(), "ungranted audit");
    assert_eq!(ungranted_event.operation, BridgeOperation::ClipboardRead);
    assert_eq!(ungranted_event.decision, AuditDecision::DeniedNotGranted);
    assert_err(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Display(DisplayGrant {
                max_columns: 0,
                max_rows: 16,
                max_frames: 1,
            }),
        ),
        CompatError::InvalidGrant,
        "invalid public grant fields",
    );

    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Clipboard(ok(
                ClipboardGrant::new(true, false, 8),
                "read-only clipboard",
            )),
        ),
        "grant read-only clipboard",
    );
    assert_eq!(ok(runtime.clipboard_read(guest), "read-only read"), "");
    assert_err(
        runtime.grant_bridge(guest, clipboard_grant()),
        CompatError::BridgeAlreadyGranted,
        "duplicate clipboard grant",
    );
    assert_err(
        runtime.clipboard_write(guest, "blocked"),
        CompatError::PermissionDenied,
        "read-only clipboard write",
    );
    assert_eq!(runtime.clipboard_snapshot(), "");
    let permission_event = some(runtime.audit_log().last(), "clipboard permission audit");
    assert_eq!(permission_event.decision, AuditDecision::DeniedPermission);
    ok(
        runtime.revoke_bridge(guest, BridgeResource::Clipboard),
        "revoke clipboard",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Clipboard(ok(ClipboardGrant::new(true, true, 8), "small clipboard")),
        ),
        "grant small clipboard",
    );
    assert_err(
        runtime.clipboard_write(guest, "123456789"),
        CompatError::QuotaExceeded,
        "clipboard byte quota",
    );
    assert_eq!(runtime.clipboard_snapshot(), "");
    let clipboard_quota = some(runtime.audit_log().last(), "clipboard quota audit");
    assert_eq!(clipboard_quota.decision, AuditDecision::DeniedQuota);
    ok(
        runtime.clipboard_write(guest, "12345678"),
        "exact clipboard quota",
    );
    assert_eq!(
        ok(runtime.clipboard_read(guest), "clipboard readback"),
        "12345678"
    );

    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Storage(ok(StorageGrant::new(true, 2, 4), "bounded storage")),
        ),
        "grant bounded storage",
    );
    ok(
        runtime.storage_write(guest, "a", b"1234"),
        "first storage entry",
    );
    ok(
        runtime.storage_write(guest, "b", b"1234"),
        "second storage entry",
    );
    assert_err(
        runtime.storage_write(guest, "c", b"1"),
        CompatError::QuotaExceeded,
        "storage entry quota",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "storage entry quota audit").decision,
        AuditDecision::DeniedQuota
    );
    assert_err(
        runtime.storage_write(guest, "a", b"12345"),
        CompatError::QuotaExceeded,
        "storage value quota",
    );
    assert_err(
        runtime.storage_write(guest, "../escape", b"1"),
        CompatError::InvalidRequest,
        "storage traversal key",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "storage invalid key audit").decision,
        AuditDecision::DeniedInvalidRequest
    );
    ok(
        runtime.storage_write(guest, "a", b"xy"),
        "replace storage entry at capacity",
    );
    assert_eq!(
        ok(runtime.storage_read(guest, "a"), "storage read"),
        b"xy".to_vec()
    );
    assert_eq!(
        ok(runtime.storage_list(guest), "storage list"),
        vec![String::from("a"), String::from("b")]
    );
    assert_err(
        runtime.storage_read(guest, "missing"),
        CompatError::NotFound,
        "missing storage key",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "storage not found audit").decision,
        AuditDecision::DeniedNotFound
    );
    ok(
        runtime.revoke_bridge(guest, BridgeResource::Storage),
        "revoke storage",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Storage(ok(StorageGrant::new(false, 2, 4), "read-only storage")),
        ),
        "grant read-only storage",
    );
    assert_err(
        runtime.storage_write(guest, "c", b"1"),
        CompatError::PermissionDenied,
        "read-only storage write",
    );
    assert_eq!(
        ok(runtime.storage_read(guest, "a"), "read-only storage read"),
        b"xy".to_vec()
    );

    assert_err(
        DisplayFrame::new(&[]),
        CompatError::InvalidRequest,
        "empty display frame",
    );
    assert_err(
        DisplayFrame::new(&["bad\nline"]),
        CompatError::InvalidRequest,
        "nonprintable display line",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Display(ok(DisplayGrant::new(10, 2, 1), "small display grant")),
        ),
        "grant small display",
    );
    assert_err(
        runtime.display_present(guest, ok(DisplayFrame::new(&["01234567890"]), "wide frame")),
        CompatError::PermissionDenied,
        "display width policy",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "display width audit").decision,
        AuditDecision::DeniedPermission
    );
    assert_err(
        runtime.display_present(
            guest,
            ok(DisplayFrame::new(&["one", "two", "three"]), "tall frame"),
        ),
        CompatError::PermissionDenied,
        "display row policy",
    );
    assert_eq!(
        runtime.display_revision(),
        0,
        "denied frames leave no display side effect"
    );
    let first_frame = ok(
        runtime.display_present(guest, ok(DisplayFrame::new(&["ok"]), "valid frame")),
        "first display frame",
    );
    assert_eq!(first_frame.revision, 1);
    assert_eq!((first_frame.rows, first_frame.columns), (1, 2));
    assert_eq!(runtime.display_revision(), 1);
    assert_eq!(
        some(runtime.last_presented_frame(), "presented frame").guest,
        guest
    );
    assert_err(
        runtime.display_present(guest, ok(DisplayFrame::new(&["again"]), "second frame")),
        CompatError::QuotaExceeded,
        "display frame quota",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "display quota audit").decision,
        AuditDecision::DeniedQuota
    );
    assert_eq!(runtime.display_revision(), 1);

    let key = DeviceEvent::Key {
        code: u16::from(b'Z'),
        pressed: true,
    };
    let click = DeviceEvent::Pointer {
        x: 3,
        y: 4,
        pressed: true,
    };
    ok(
        runtime.queue_device_event(guest, key),
        "queue keyboard event",
    );
    ok(
        runtime.queue_device_event(guest, click),
        "queue pointer event",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Device(ok(
                DeviceGrant::new(DeviceMask::POINTER),
                "pointer device grant",
            )),
        ),
        "grant pointer-only device",
    );
    assert_err(
        runtime.device_poll(guest, DeviceClass::Keyboard),
        CompatError::PermissionDenied,
        "keyboard device policy",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "device permission audit").decision,
        AuditDecision::DeniedPermission
    );
    assert_eq!(
        ok(
            runtime.device_poll(guest, DeviceClass::Pointer),
            "pointer poll",
        ),
        Some(click)
    );
    assert_eq!(
        ok(
            runtime.device_poll(guest, DeviceClass::Pointer),
            "empty pointer poll",
        ),
        None
    );
    let empty_poll = some(runtime.audit_log().last(), "empty poll audit");
    assert_eq!(empty_poll.decision, AuditDecision::Allowed);
    assert_eq!(empty_poll.bytes, 0);
    ok(
        runtime.revoke_bridge(guest, BridgeResource::Device),
        "revoke device",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Device(ok(
                DeviceGrant::new(DeviceMask::KEYBOARD),
                "keyboard device grant",
            )),
        ),
        "grant keyboard-only device",
    );
    assert_eq!(
        ok(
            runtime.device_poll(guest, DeviceClass::Keyboard),
            "keyboard poll",
        ),
        Some(key)
    );

    let overflow_guest = ok(
        runtime.spawn_guest(GuestKind::LegacyTool),
        "spawn overflow guest",
    );
    for _ in 0..MAX_DEVICE_EVENTS {
        ok(
            runtime.queue_device_event(
                overflow_guest,
                DeviceEvent::Key {
                    code: 0,
                    pressed: true,
                },
            ),
            "queue device event",
        );
    }
    assert_err(
        runtime.queue_device_event(
            overflow_guest,
            DeviceEvent::Key {
                code: 0,
                pressed: true,
            },
        ),
        CompatError::QuotaExceeded,
        "device queue capacity",
    );
    assert_eq!(
        ok(runtime.guest_info(overflow_guest), "overflow guest info",).device_events,
        MAX_DEVICE_EVENTS
    );

    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Network(ok(
                NetworkGrant::new(&[FIXTURE_NETWORK_HOST], 1, 512),
                "one request network",
            )),
        ),
        "grant one-request network",
    );
    assert_err(
        runtime.network_request(guest, &NetworkRequest::get("api.auxos.test", "/notes")),
        CompatError::PermissionDenied,
        "network host allowlist",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "network host audit").decision,
        AuditDecision::DeniedPermission
    );
    assert_err(
        runtime.network_request(
            guest,
            &NetworkRequest::get(FIXTURE_NETWORK_HOST, "/missing"),
        ),
        CompatError::NotFound,
        "missing fixture route",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "network route audit").decision,
        AuditDecision::DeniedNotFound
    );
    assert_err(
        runtime.network_request(
            guest,
            &NetworkRequest::get(FIXTURE_NETWORK_HOST, "no-slash"),
        ),
        CompatError::InvalidRequest,
        "malformed network path",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "network path audit").decision,
        AuditDecision::DeniedInvalidRequest
    );
    let page = ok(
        runtime.network_request(
            guest,
            &NetworkRequest::get(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
        ),
        "fixture page request",
    );
    assert_eq!(page.status, 200);
    assert_eq!(
        page.body,
        "AuxOS guest network fixture: isolated bridge page."
    );
    assert_err(
        runtime.network_request(
            guest,
            &NetworkRequest::get(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
        ),
        CompatError::QuotaExceeded,
        "network request quota",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "network quota audit").decision,
        AuditDecision::DeniedQuota
    );

    ok(
        runtime.revoke_bridge(guest, BridgeResource::Network),
        "revoke network",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Network(ok(
                NetworkGrant::new(&[FIXTURE_NETWORK_HOST, "api.auxos.test"], 2, 16),
                "small response network",
            )),
        ),
        "grant small-response network",
    );
    assert_err(
        runtime.network_request(
            guest,
            &NetworkRequest::get(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
        ),
        CompatError::QuotaExceeded,
        "network response quota",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "network response audit").decision,
        AuditDecision::DeniedQuota
    );
    let posted = ok(
        runtime.network_request(
            guest,
            &NetworkRequest::post("api.auxos.test", "/notes", "hello"),
        ),
        "post fixture route",
    );
    assert_eq!(posted.status, 201);
    assert_eq!(posted.body, "note accepted");
    let posted_event = some(runtime.audit_log().last(), "post audit");
    assert_eq!(posted_event.resource, BridgeResource::Network);
    assert_eq!(posted_event.decision, AuditDecision::Allowed);
    assert_eq!(posted_event.bytes, posted.body.len());
    let second_post = ok(
        runtime.network_request(
            guest,
            &NetworkRequest::post("api.auxos.test", "/notes", "again"),
        ),
        "second post fixture route",
    );
    assert_eq!(second_post.status, 201);
    assert_err(
        runtime.network_request(
            guest,
            &NetworkRequest::post("api.auxos.test", "/notes", "third"),
        ),
        CompatError::QuotaExceeded,
        "post request quota",
    );

    let tombstone_guest = ok(
        runtime.spawn_guest(GuestKind::LegacyTool),
        "spawn tombstone guest",
    );
    ok(
        runtime.revoke_bridge(tombstone_guest, BridgeResource::Network),
        "revoke absent network bridge",
    );
    assert_eq!(
        ok(
            runtime.bridge_state(tombstone_guest, BridgeResource::Network),
            "tombstone state",
        ),
        BridgeState::Revoked
    );
    assert_err(
        runtime.network_request(
            tombstone_guest,
            &NetworkRequest::get(FIXTURE_NETWORK_HOST, FIXTURE_NETWORK_PAGE_PATH),
        ),
        CompatError::BridgeRevoked,
        "revoked absent network fails closed",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "tombstone network denial audit",).decision,
        AuditDecision::DeniedRevoked
    );

    let events = runtime.audit_log();
    assert!(!events.is_empty());
    assert_eq!(some(events.first(), "first audit event").sequence, 1);
    for pair in events.windows(2) {
        assert_eq!(
            pair[1].sequence,
            pair[0].sequence + 1,
            "audit sequence is contiguous"
        );
    }
}

#[test]
fn guests_are_isolated_and_full_audit_fails_closed() {
    let mut runtime = CompatRuntime::new();
    let first = ok(runtime.spawn_guest(GuestKind::Browser), "spawn first guest");
    let second = ok(
        runtime.spawn_guest(GuestKind::LegacyTool),
        "spawn second guest",
    );
    ok(
        runtime.grant_bridge(first, standard_grant(BridgeResource::Storage)),
        "grant first storage",
    );
    ok(
        runtime.grant_bridge(first, standard_grant(BridgeResource::Device)),
        "grant first device",
    );
    ok(
        runtime.storage_write(first, "secret.txt", b"alpha"),
        "first storage write",
    );
    assert_err(
        runtime.storage_list(second),
        CompatError::BridgeNotGranted,
        "second guest storage ungranted",
    );
    let denied = some(runtime.audit_log().last(), "second guest denial");
    assert_eq!(denied.guest, second);
    assert_eq!(denied.decision, AuditDecision::DeniedNotGranted);
    ok(
        runtime.grant_bridge(second, standard_grant(BridgeResource::Storage)),
        "grant second storage",
    );
    assert_err(
        runtime.storage_read(second, "secret.txt"),
        CompatError::NotFound,
        "cross-guest storage hidden",
    );
    assert_eq!(
        ok(runtime.storage_list(second), "second storage list"),
        Vec::<String>::new()
    );
    ok(
        runtime.storage_write(second, "other.txt", b"beta"),
        "second storage write",
    );
    assert_eq!(
        ok(runtime.storage_list(first), "first storage list"),
        vec![String::from("secret.txt")]
    );

    let first_key = DeviceEvent::Key {
        code: u16::from(b'Q'),
        pressed: true,
    };
    let second_key = DeviceEvent::Key {
        code: u16::from(b'R'),
        pressed: true,
    };
    ok(
        runtime.queue_device_event(first, first_key),
        "queue first key",
    );
    ok(
        runtime.queue_device_event(second, second_key),
        "queue second key",
    );
    ok(
        runtime.grant_bridge(second, standard_grant(BridgeResource::Device)),
        "grant second device",
    );
    assert_eq!(
        ok(
            runtime.device_poll(first, DeviceClass::Keyboard),
            "first device poll",
        ),
        Some(first_key)
    );
    assert_eq!(
        ok(
            runtime.device_poll(second, DeviceClass::Keyboard),
            "second device poll",
        ),
        Some(second_key)
    );
    assert_eq!(
        ok(
            runtime.device_poll(first, DeviceClass::Keyboard),
            "first empty device poll",
        ),
        None
    );

    ok(
        runtime.grant_bridge(first, standard_grant(BridgeResource::Clipboard)),
        "grant first clipboard",
    );
    assert_err(
        runtime.clipboard_write(second, "ungranted"),
        CompatError::BridgeNotGranted,
        "second guest clipboard ungranted",
    );
    assert_eq!(runtime.clipboard_snapshot(), "");
    ok(
        runtime.clipboard_write(first, "from first"),
        "first clipboard write",
    );
    assert_eq!(runtime.clipboard_snapshot(), "from first");
    assert_err(
        runtime.clipboard_read(second),
        CompatError::BridgeNotGranted,
        "second clipboard read ungranted",
    );
    ok(
        runtime.grant_bridge(second, standard_grant(BridgeResource::Clipboard)),
        "grant second clipboard",
    );
    assert_eq!(
        ok(runtime.clipboard_read(second), "second clipboard read"),
        "from first"
    );

    assert_err(
        runtime.guest_info(GuestId::new(404)),
        CompatError::UnknownGuest,
        "unknown guest info",
    );
    assert_err(
        runtime.queue_device_event(GuestId::new(404), first_key),
        CompatError::UnknownGuest,
        "unknown guest device queue",
    );
    assert_eq!(ok(runtime.restart_guest(first), "restart first guest"), 2);
    assert_eq!(
        ok(
            runtime.storage_list(second),
            "second storage after first restart",
        ),
        vec![String::from("other.txt")]
    );
    ok(
        runtime.grant_bridge(first, standard_grant(BridgeResource::Storage)),
        "regrant first storage after restart",
    );
    assert_eq!(
        ok(
            runtime.storage_list(first),
            "first fresh storage after restart",
        ),
        Vec::<String>::new()
    );

    let mut full = CompatRuntime::new();
    let full_guest = ok(
        full.spawn_guest(GuestKind::Browser),
        "spawn full-audit guest",
    );
    ok(
        full.grant_bridge(full_guest, clipboard_grant()),
        "grant full-audit clipboard",
    );
    for _ in 0..MAX_AUDIT_EVENTS {
        let _ = ok(full.clipboard_read(full_guest), "fill audit log");
    }
    assert_eq!(full.audit_log().len(), MAX_AUDIT_EVENTS);
    assert_eq!(
        some(full.audit_log().first(), "first audit record").sequence,
        1
    );
    assert_eq!(
        some(full.audit_log().last(), "last audit record").sequence,
        MAX_AUDIT_EVENTS as u64
    );
    assert_err(
        full.clipboard_write(full_guest, "must not land"),
        CompatError::AuditFull,
        "full audit denies clipboard write",
    );
    assert_eq!(full.clipboard_snapshot(), "");
    assert_eq!(
        full.audit_log().len(),
        MAX_AUDIT_EVENTS,
        "full audit rejects without partial record"
    );
    assert_eq!(full.display_revision(), 0);

    let mut capped = CompatRuntime::new();
    for _ in 0..MAX_GUESTS {
        let _ = ok(capped.spawn_guest(GuestKind::Browser), "fill guest table");
    }
    assert_err(
        capped.spawn_guest(GuestKind::LegacyTool),
        CompatError::GuestCapacityReached,
        "guest capacity bound",
    );
}

#[test]
fn bridge_quota_boundaries_and_workspace_path_validation_fail_closed() {
    let mut runtime = CompatRuntime::new();
    let guest = ok(runtime.spawn_guest(GuestKind::Browser), "spawn guest");
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Clipboard(ok(
                ClipboardGrant::new(true, true, 16),
                "clipboard write grant",
            )),
        ),
        "grant clipboard write",
    );
    ok(
        runtime.clipboard_write(guest, "0123456789"),
        "write host clipboard",
    );
    ok(
        runtime.revoke_bridge(guest, BridgeResource::Clipboard),
        "revoke clipboard",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Clipboard(ok(
                ClipboardGrant::new(true, false, 4),
                "small clipboard read grant",
            )),
        ),
        "grant small clipboard read",
    );
    assert_err(
        runtime.clipboard_read(guest),
        CompatError::QuotaExceeded,
        "clipboard read honors max_bytes",
    );
    let denied_read = some(runtime.audit_log().last(), "clipboard read quota audit");
    assert_eq!(denied_read.decision, AuditDecision::DeniedQuota);
    assert_eq!(denied_read.operation, BridgeOperation::ClipboardRead);
    assert_eq!(denied_read.resource, BridgeResource::Clipboard);
    assert_eq!(denied_read.bytes, 0);
    assert_eq!(runtime.clipboard_snapshot(), "0123456789");

    ok(
        runtime.revoke_bridge(guest, BridgeResource::Clipboard),
        "revoke small clipboard",
    );
    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Clipboard(ok(
                ClipboardGrant::new(true, false, 10),
                "exact clipboard read grant",
            )),
        ),
        "grant exact clipboard read",
    );
    assert_eq!(
        ok(runtime.clipboard_read(guest), "exact clipboard read"),
        "0123456789"
    );
    let allowed_read = some(runtime.audit_log().last(), "clipboard read allowed audit");
    assert_eq!(allowed_read.decision, AuditDecision::Allowed);
    assert_eq!(allowed_read.bytes, 10);

    ok(
        runtime.grant_bridge(
            guest,
            BridgeGrant::Storage(ok(StorageGrant::new(true, 4, 16), "storage grant")),
        ),
        "grant storage",
    );
    assert_err(
        runtime.storage_write(guest, "..\\escape", b"x"),
        CompatError::InvalidRequest,
        "storage rejects backslash traversal",
    );
    assert_eq!(
        some(runtime.audit_log().last(), "storage traversal audit").decision,
        AuditDecision::DeniedInvalidRequest
    );
    assert_err(
        runtime.storage_write(guest, "dir\\..\\escape", b"x"),
        CompatError::InvalidRequest,
        "storage rejects nested backslash traversal",
    );
    ok(
        runtime.storage_write(guest, "dir/file.txt", b"ok"),
        "storage accepts clean relative path",
    );
    assert_eq!(
        ok(
            runtime.storage_read(guest, "dir/file.txt"),
            "clean storage read"
        ),
        b"ok".to_vec()
    );

    let workspace = ok(runtime.create_native_workspace("Notes"), "create workspace");
    assert_err(
        runtime.write_native_file(workspace, "..\\escape", b"x"),
        CompatError::InvalidRequest,
        "native write rejects backslash traversal",
    );
    ok(
        runtime.write_native_file(workspace, "notes/plan.txt", b"plan"),
        "native clean write",
    );
    assert_err(
        runtime.read_native_file(workspace, "../escape"),
        CompatError::InvalidRequest,
        "native read rejects slash traversal",
    );
    assert_err(
        runtime.read_native_file(workspace, "..\\escape"),
        CompatError::InvalidRequest,
        "native read rejects backslash traversal",
    );
    assert_eq!(
        ok(
            runtime.read_native_file(workspace, "notes/plan.txt"),
            "native clean read"
        ),
        b"plan".to_vec()
    );
    assert_err(
        runtime.read_native_file(workspace, "notes/missing.txt"),
        CompatError::NotFound,
        "native missing clean path",
    );
    for _ in 1..MAX_NATIVE_WORKSPACES {
        let _ = ok(
            runtime.create_native_workspace("W"),
            "fill workspace capacity",
        );
    }
    assert_err(
        runtime.create_native_workspace("ninth"),
        CompatError::WorkspaceCapacityReached,
        "workspace capacity bound",
    );
    assert_err(
        runtime.create_native_workspace(""),
        CompatError::InvalidRequest,
        "invalid workspace name checked before capacity",
    );
}
