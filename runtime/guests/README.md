# AuxOS Release 3 — Compatibility Guest Runtime (`runtime/guests`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, zero-dependency bounded
software runtime implementing task **COMPAT**: isolated browser and legacy-tool guest
environments with explicit per-resource bridges for display, clipboard, storage, device,
and network fixtures.

## Behavior

- **Guest isolation and lifecycle**: `CompatRuntime::spawn_guest(GuestKind)` registers an
  isolated guest (`Browser` or `LegacyTool`) with generation `1` and no bridge grants.
  `restart_guest` recreates the guest from its original image with generation `+1` and
  clears guest storage, device queues, grants, and revocation tombstones. Guest IDs are never
  reused; capacity is bounded by `MAX_GUESTS = 8`. Guest storage and device queues are
  per-guest, so one guest cannot read or consume another guest's state.
- **Explicit bridge grants**: `grant_bridge(guest, BridgeGrant)` installs one validated
  capability lease for a resource; duplicate active grants return `BridgeAlreadyGranted`.
  Each resource has its own typed grant and bounds:
  - `DisplayGrant::new(max_columns, max_rows, max_frames)` bounds frame geometry and
    meters presented frames; frames are printable-ASCII rows validated by `DisplayFrame`.
  - `ClipboardGrant::new(allow_read, allow_write, max_bytes)` gates direction and per-call
    text size against the host clipboard fixture.
  - `StorageGrant::new(allow_write, max_entries, max_value_bytes)` grants access to the
    guest-scoped storage volume; reads are permitted while the storage bridge is active and
    writes respect entry/value quotas, read-only mode, and clean relative path validation.
  - `DeviceGrant::new(DeviceMask)` allows `Keyboard`, `Pointer`, or both; the host injects
    events per guest through `queue_device_event` (up to `MAX_DEVICE_EVENTS = 32`), and
    `device_poll` drains only the granted class from the guest's own queue.
  - `NetworkGrant::new(allowed_hosts, max_requests, max_response_bytes)` enforces an explicit
    host allowlist, metered request count, and response body bound.
- **Deterministic bridge fixtures**:
  - Host display state records the revision and `PresentedFrame` of the last accepted frame.
  - Host clipboard state holds the last permitted write and is read through the bridge.
  - Network fixtures are seeded with `GET docs.auxos.test/index.html` (`200`, body
    `AuxOS guest network fixture: isolated bridge page.`), `GET docs.auxos.test/release`
    (`200`), and `POST api.auxos.test/notes` (`201`, body `note accepted`). Allowed hosts,
    requests, and response bytes are checked before a request consumes its lease.
  - Device events are injected by the host (`DeviceEvent::Key` or `DeviceEvent::Pointer`)
    and consumed from per-guest per-class queues.
- **Workflows**:
  - `run_browser_workflow(guest, BrowserRequest)` runs network GET → pointer device poll →
    storage write `cache/last_page` → clipboard write → display present, exercising all five
    bridges in a deterministic order.
  - `run_legacy_tool(guest, LegacyToolRequest)` runs keyboard device poll → clipboard read →
    append an optional pressed printable key to the document → storage write `draft.txt` →
    display present. It uses display, clipboard, storage, and device bridges; network stays
    denied unless explicitly granted.
- **Revocation fails closed**: `revoke_bridge(guest, resource)` removes the active lease
  and installs a revocation tombstone (idempotent, including when no grant existed). While
  audit capacity remains, every subsequent call on that resource returns `BridgeRevoked`
  with a `DeniedRevoked` audit record before changing host or guest state or consuming
  quota; once the audit log is full, all bridge calls fail with `AuditFull`. Only an
  explicit new `grant_bridge` restores access. Revoked probes cannot leak side effects to a
  later regrant.
- **Audit trace**: every bridge attempt by a registered guest appends one bounded
  `BridgeAuditEvent { sequence, guest, generation, resource, operation, decision, bytes }`.
  Sequences are monotonic from `1`; `bytes` records payload bytes for display, clipboard,
  storage, and network operations, `1` for a device poll that delivers an event, and `0`
  otherwise and for denials. At `MAX_AUDIT_EVENTS = 512`, further bridge access fails
  closed with `AuditFull` without side effects or partial records. Unknown guest IDs are
  rejected before audit. Audit records are host-owned and persist across guest restarts.
- **Host-owned native workspaces**: `create_native_workspace`, `write_native_file`,
  `read_native_file`, and `native_workspace_snapshot` manage bounded native workspaces that
  are not reachable from any guest bridge. Guest storage uses a separate map and namespace;
  guest path collisions cannot touch native files. Guest restart leaves native workspaces
  (and host clipboard/display/network fixtures and audit) intact while clearing guest-local
  state; no old grant is inherited after restart.

## Public API

- Runtime: `CompatRuntime::{new, spawn_guest, guest_info, bridge_state, grant_bridge,
  revoke_bridge, restart_guest, queue_device_event, create_native_workspace,
  write_native_file, read_native_file, native_workspace_snapshot, display_revision,
  last_presented_frame, clipboard_snapshot, audit_log, clipboard_read, clipboard_write,
  storage_write, storage_read, storage_list, device_poll, display_present, network_request,
  run_browser_workflow, run_legacy_tool}`.
- Grants and resources: `BridgeResource`, `BridgeState`, `BridgeGrant`, `DisplayGrant`,
  `ClipboardGrant`, `StorageGrant`, `DeviceGrant`, `DeviceMask`, `DeviceClass`,
  `NetworkGrant`, `HttpMethod`.
- Audit: `BridgeOperation`, `AuditDecision`, `BridgeAuditEvent`.
- Fixture payloads and results: `DisplayFrame`, `DisplayReceipt`, `PresentedFrame`,
  `DeviceEvent`, `NetworkRequest`, `NetworkResponse`, `BrowserRequest`, `BrowserOutcome`,
  `LegacyToolRequest`, `LegacyToolOutcome`, `GuestKind`, `GuestInfo`, `NativeFile`,
  `NativeWorkspaceSnapshot`, `GuestId`, `WorkspaceId`.
- Errors and bounds: `CompatError`, `FIXTURE_NETWORK_HOST`, `FIXTURE_NETWORK_PAGE_PATH`, and
  the public `MAX_*` limits in `src/lib.rs`.

## Invariants

1. Guests have default-deny bridge access; only validated explicit per-resource grants permit
   operations, and the grant must match the operation's resource.
2. A revoked bridge returns `BridgeRevoked` / `DeniedRevoked` until an explicit regrant, with
   zero side effects and zero quota consumption on the denied attempt.
3. Every allowed or denied bridge attempt by a registered guest produces exactly one audit
   event, unless the bounded audit log is full; then the attempt returns `AuditFull` and no
   effect occurs.
4. Quotas (display frames, clipboard bytes, storage entries/value bytes, device queue
   entries, network requests/response bytes) are checked before host state changes.
5. Guest storage, device queues, grants, and tombstones are isolated per guest and cleared
   by restart; the new guest generation is recorded in subsequent audit events.
6. No guest bridge, workflow, or restart mutates native workspaces; host clipboard, display,
   network fixtures, native workspaces, and audit survive guest restarts.
7. Guest IDs, workspace IDs, generations, and audit sequences advance monotonically within
   their bounds; capacity exhaustion returns an error rather than wrapping or panicking.
8. Production code contains no `unsafe`, external crates, `unwrap`/`expect`, or panic paths;
   fixed-capacity software tables make all behavior deterministic.

## Deterministic Software Scope

This crate is a real software state machine for bridge mediation, authorization, audit,
revocation, restart, and workflow behavior, not a browser engine, legacy binary loader,
compositor, filesystem, input driver, or TCP/IP stack. Fixtures are in-memory and
single-threaded behind `&mut CompatRuntime`; native workspaces exist only in this runtime
instance and are not persisted to disk. Presentation is printable-ASCII text frames, network
access is a fixed seeded route table, and clipboard/device/storage payloads are bounded
in-memory values. Caps are compile-time constants and no test-only behavior exists in
production paths.

## Verification

```sh
cargo +stable fmt -p auxos-guests-runtime -- --check
cargo +stable clippy -p auxos-guests-runtime --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-guests-runtime --offline --locked -- --nocapture
```

Prints:

```
COMPAT_DRILL status=pass web_workflow=1 legacy_tool=1 bridges=5 revocations=5 revoke_fail_closed=1 restart_native_intact=1 audit_events=38 isolated=1
```

Tests exercise the browser workflow across all five bridges, the legacy-tool workflow with a
keyboard event and clipboard handoff, per-resource revocation with no-side-effect probes and
explicit regrants, mid-workflow revocation stopping before display, guest storage/native
workspace isolation, restart preserving native workspaces and host fixtures while clearing
guest state/grants, malformed grants, permission and quota denials, cross-guest isolation,
audit saturation fail-closed behavior, and bounded guest/device capacity.

## Temporary Scaffolding / Removal Plan

The deterministic in-memory bridges and scripted workflows are bounded Release 3 scaffolding
for verifying the COMPAT capability contract without real hardware or network dependencies.
When compositor/display handoff, host clipboard, persistent storage, approved device/input,
and network services are pinned for integration, keep the public grant/revoke/audit/restart
contracts and replace only the fixture backends behind `CompatRuntime`:

- Route display presentation through the real compositor/surface handoff while retaining
  frame bounds, per-grant frame quotas, and denial-before-effect auditing.
- Route clipboard and native workspaces through host-owned services; never expose native
  workspace handles to guest bridges, and keep guest storage a separate restart-cleared
  sandbox until an explicit persistent-grant design is reviewed.
- Feed real device/input and network stack events into the per-guest device and network
  bridges behind explicit allowlists/leases; keep revocation immediate and fail-closed before
  any backend effect or quota charge.
- Add conformance tests for the real backends, while preserving deterministic contract tests
  for trace ordering, full-audit denial, restart isolation, and native workspace integrity.
