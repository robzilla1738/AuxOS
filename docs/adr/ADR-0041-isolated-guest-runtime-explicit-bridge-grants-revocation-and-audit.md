# ADR-0041: Compatibility Guest Runtime — Isolated Browser/Legacy Guests, Explicit Bridge Grants, Revocation, and Audit

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `COMPAT` (Release 3)
- **Owners**: Compatibility & Isolation Runtime

## Problem

COMPAT requires isolated browser and legacy-tool guest environments with explicit
per-resource bridges for display, clipboard, storage, device, and network, default-deny
access, bounded quotas, immediate fail-closed revocation, guest restart isolation, and a
host-owned audit trace. Real browser/legacy engines, GPU/display compositing, input
drivers, persistent storage, and TCP/IP networking are unavailable, so the bridge mediation
and lifecycle contract must be modeled deterministically in software.

## Decision

1. **Guest lifecycle and isolation (`runtime/guests`)**:
   - `CompatRuntime::spawn_guest` registers an isolated guest (`Browser` or `LegacyTool`)
     with generation 1 and no bridge grants. Bounds cover eight guests. `restart_guest`
     recreates from the original image at generation+1 and clears guest storage, device
     queues, grants, and revocation tombstones; guest ids are never reused.
   - Guest storage, device queues, and state are per-guest and isolated. Host-owned native
     workspaces (`create_native_workspace`, `write_native_file`, `read_native_file`,
     `native_workspace_snapshot`) are a separate namespace unreachable from any guest
     bridge; guest restarts leave native workspaces, host clipboard/display/network
     fixtures, and audit intact.
2. **Explicit typed bridge grants and deterministic fixtures**:
   - `grant_bridge` installs one validated capability lease per resource; duplicate active
     grants reject. Typed grants include: `DisplayGrant` (max columns/rows/frames,
     printable ASCII frames), `ClipboardGrant` (read/write directions, max bytes),
     `StorageGrant` (write permission, entry/value quotas, clean relative paths, guest-local
     volume), `DeviceGrant` (keyboard/pointer mask, bounded per-guest device queues), and
     `NetworkGrant` (explicit host allowlist, request count, response byte bound).
   - Host fixtures provide bounded display/clipboard state, seeded network routes
     (`GET docs.auxos.test/index.html`, `GET docs.auxos.test/release`, `POST
     api.auxos.test/notes`) with method/body/status checks, and host-injected device events
     drained per guest/class. Quotas and permissions are checked before host state changes.
   - `run_browser_workflow` exercises network GET -> pointer poll -> guest storage write ->
     clipboard write -> display present; `run_legacy_tool` exercises keyboard poll ->
     clipboard read -> append optional key -> guest storage write -> display present.
3. **Fail-closed revocation and bounded audit**:
   - `revoke_bridge` removes the active lease and installs an idempotent revocation
     tombstone; subsequent bridge calls return `BridgeRevoked` before changing host/guest
     state or consuming quota until an explicit new grant. Host-owned audit is bounded
     (`MAX_AUDIT_EVENTS = 512`); every bridge attempt by a registered guest appends one
     monotonic `BridgeAuditEvent` with generation, resource, operation, decision, and byte
     counts. Once full, bridge calls fail closed with `AuditFull` without side effects;
     unknown guests reject before audit.
   - Guest ids, workspace ids, generations, and audit sequences advance monotonically
     within bounds and capacity exhaustion returns errors rather than wrapping/panicking.
4. **Software scope**:
   - The crate is a bounded in-memory state machine for bridge mediation/authorization/
     audit/revocation/restart/workflows, not a browser engine, legacy binary loader,
     compositor, filesystem, input driver, or TCP/IP stack. Fixtures are deterministic
     in-memory values; native workspaces are runtime-instance-only, not persisted to disk.
     No test-only production behavior exists.

## Rejected Alternatives

- **Default-allow or implicitly shared guest/host resources**: Rejected; guests start with
  no grants and each resource requires explicit validated typed grants; guest storage is
  separate from native workspaces.
- **Revocation that merely removes the grant**: Rejected; persistent tombstone blocks
  subsequent calls fail-closed until explicit regrant, with zero side effects/quota use.
- **Unbounded or best-effort audit logging**: Rejected; one audit event per registered
  guest attempt within fixed 512 capacity, failing closed when full.
- **Restart that preserves guest grants/storage/tombstones or touches native workspace**:
  Rejected; restart clears guest-local state and tombstones while native workspaces/host
  fixtures/audit survive; grants are not inherited.
- **Treating fixture bridges as real browser/network/display support**: Rejected; scope
  explicitly bound to a deterministic software runtime.

## Invariant

- Guests have default-deny per-resource access; grants must match resources and quotas are
  enforced before host state changes.
- Revocation is fail-closed with zero side effects and quota consumption until explicit
  regrant; every allowed/denied bridge attempt by a registered guest yields exactly one
  audit event unless the log is full, in which case `AuditFull` denies without effect.
- Guest storage/queues/grants/tombstones are isolated per guest and cleared on restart;
  native workspaces, host fixtures, and audit are never mutated by guest bridges/restarts.
- Ids/generations/audit sequences advance monotonically within bounds; production has no
  `unsafe`, external crates, panics, or allocation-dependent behavior.

## Verification Method

- `cargo +stable fmt -p auxos-guests-runtime -- --check`,
  `cargo +stable clippy -p auxos-guests-runtime --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-guests-runtime --offline --locked -- --nocapture` exercise
  browser/legacy workflows across all five bridges, per-resource revocation/no-side-effect
  probes/regrant, mid-workflow revocation, guest/native isolation, restart preservation and
  clearing, malformed grants, quota/permission denials, cross-guest isolation, audit
  saturation, and capacity bounds, printing
  `COMPAT_DRILL status=pass web_workflow=1 legacy_tool=1 bridges=5 revocations=5 revoke_fail_closed=1 restart_native_intact=1 audit_events=38 isolated=1`.
- `./build/verify.py verify-compat --out-dir target/verify-out/COMPAT` runs the pin-gated
  COMPAT verification suite (integration wiring in the root verifier).

## Migration Trigger

When compositor/display handoff, host clipboard, persistent storage, approved device/input,
and network services are pinned for integration: retain public grant/revoke/audit/restart
contracts and replace fixture backends behind `CompatRuntime` — route display through real
compositor handoff, clipboard/native workspaces through host services (never exposing
native handles to guests), persistent guest storage through an explicitly reviewed sandbox,
and real device/network events behind explicit allowlists/leases while keeping revocation
immediate, fail-closed, and audited before any backend effect or quota charge. Keep
deterministic contract tests as regression coverage.
