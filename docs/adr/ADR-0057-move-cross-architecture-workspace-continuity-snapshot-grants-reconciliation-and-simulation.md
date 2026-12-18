# ADR-0057: MOVE Cross-Architecture Workspace Continuity — Snapshot Handoff, Fresh Grants, Reconciliation, and Simulation Scope

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `MOVE` (Release 5)
- **Owners**: Research & Workspace Continuity Engineering

## Problem

MOVE requires resuming typed workspaces across x86-64 and AArch64 with fresh grants,
compatible components, and conflict reconciliation, surviving a mid-handoff disconnect
without lost edits or duplicate external effects. No physical device pair, second
architecture machine, real network transport, durable storage, or external effect
service exists, so the protocol must be implemented as a bounded, deterministic
`no_std` Rust state model over explicitly simulated dual-architecture endpoints, with
physical acceptance blocked.

## Decision

1. **Standalone simulated protocol crate (`research/continuity/`)**:
   - `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, zero external
     crates, bounded tables, standalone nested `[workspace]` (excluded from root
     workspace), crate `auxos-continuity`.
   - `Workspace` carries bounded typed fields (`Text`/`Integer`/`Boolean`/`Bytes`),
     append-style audit `edit_log` keyed by `EditOpId { replica, seq }`, and declared
     external effects; `apply_edit` is atomic/idempotent with collision rejection and
     canonical SHA-256 digest. `WorkspaceSnapshot`/`HandoffPackage` bind source/target
     machine, architecture, generation, offered rights, schema/component compatibility,
     and SHA-256 snapshot/package digests.
   - `Endpoint` capabilities are simulation labels (`X86_64`/`Aarch64`,
     `Architecture::is_simulated() == true`); links toggle via `disconnect`/`connect`.
2. **Handoff, fresh attenuated grants, and old-token retirement**:
   - `export_handoff` requires `Rights::EXPORT`, connected link, non-empty offered rights
     containing `READ`, and `offered_rights ⊆ token.rights ∩ TRANSFERABLE`; packages
     carry **no grants/tokens**. `accept_handoff` requires destination local owner,
     verifies integrity/target/exact schema/component version ranges (inclusive
     `[min,max]`), and is idempotent. `resume_handoff` re-verifies, creates the local
     workspace at `source_generation + 1` with the handoff base snapshot, returns zero
     grants, and is idempotent without resetting destination edits/effects.
   - `issue_fresh_grant` requires local owner and attenates imported requests to the
     package's `offered_rights`; `attenuate_grant` requires a valid parent, owner-or-
     grantee actor, subset rights, bounded depth. Tokens bind machine, epoch, nonce,
     workspace generation, expiry, parent, and depth; wrong-machine/stale-epoch/
     expired/revoked/insufficient-rights use fails closed. `finalize_handoff_reconnect`
     revokes all old-workspace grants, marks the workspace moved out, is idempotent, and
     leaves fresh destination grants valid while old source tokens fail `GrantRevoked`.
3. **Explicit three-way reconciliation and fenced effect settlement**:
   - `three_way_reconcile(base, origin, destination)` never silently overwrites:
     one-sided changes apply against base, identical changes converge, and divergent/
     delete-modify conflicts return a sorted `ConflictReport` with no merged workspace.
     Explicit `ConflictReport::resolve` requires exactly one `KeepOrigin`/`KeepDestination`
     choice per conflict, is order-independent, and rejects missing/duplicate/non-
     conflicting keys. Edit logs and effects union by ID with collision/immutability/
     idempotency-key checks and monotonic effect state joins
     (`Pending < Dispatched < Committed`).
   - `EffectLedger` (simulated external service) executes at most one effect per
     idempotency key, returns existing receipts for duplicate keys
     (`duplicate_suppressed`), rejects key reuse for different requests, supports
     injected lost acknowledgements, and enforces per-key lease fences. `dispatch_effect`
     requires `READ`-independent `Rights::EFFECT`/connected link and current generation
     lease; `reconcile_effects` fences keys to the destination generation, queries the
     service before any retry, reconciles receipts without re-execution, performs at most
     one idempotent retry with the original key, and leaves lost retry acks explicitly
     `Dispatched`/`ack_unknown` for later query. Stale lease epochs are rejected
     (`StaleLease`); committed effects are never re-dispatched and repeat reconcile is a
     no-op.
   - Disconnecting the origin after package acceptance leaves local destination staging/
     resume/fresh authorization/editing/reconciliation available while origin offline
     edits accumulate for later explicit reconciliation; local operations work offline
     and network operations fail `LinkDown`.
4. **Explicit software/simulation/physical blockers**:
   - **Simulation**: both architecture directions (`x86_64 -> aarch64` and reverse) run
     over in-memory `Endpoint` instances, simulated disconnects, deterministic ticks,
     fixture components (`aurora.canvas`, `aurora.notes`), an in-memory `EffectLedger`,
     and digest-only integrity (not authentication/signatures). Drill reports
     `MOVE_DRILL status=pass_simulated mode=simulated_dual_architecture ...
     physical_devices=blocked cross_arch_hardware=blocked
     blocker=no_physical_devices_or_cross_arch_transport`.
   - **Physical**: no physical x86-64/AArch64 device pair, qualified AArch64 board,
     inter-device transport, real mid-handoff disconnect, real identity/registry/kernel
     capability integration, crash-persisted snapshots, or real external effect service
     exists; the roadmap's real-device acceptance remains **BLOCKED**.
   - The drill proves bounded deterministic protocol behavior only; no physical
     cross-architecture resume or production durability claim is made.

## Rejected Alternatives

- **Transferring tokens/grants inside the handoff package or reusing source tokens**:
  Rejected; packages/resume carry zero grants and fresh local tokens bound to the
  destination machine/generation are mandatory; old tokens are rejected and revoked.
- **Silently choosing a side in divergent three-way merges**: Rejected; conflicts are
  explicit/sorted and require complete explicit resolution; inputs are never mutated.
- **Dispatching retries without fencing/query or re-dispatching from unknown outcomes**:
  Rejected; keys are fenced, service queried first, retries reuse the idempotency key,
  stale leases fail, and duplicate deliveries return the existing receipt.
- **Treating a simulated disconnect/ledger as physical transport/network evidence**:
  Rejected; architecture labels are simulation-only and reports mark physical/cross-arch
  blockers explicitly.
- **Using unbounded/unsafe/allocating data structures or external runtime services**:
  Rejected; all tables are bounded, validation precedes mutation, and the crate stays
  dependency-free.

## Invariant

- Snapshot/package integrity, target machine, schema/component compatibility, and
  offered-rights policy are verified on every accept/resume; tampering stages nothing.
- Rights never escalate along grant derivation or fresh issuance; old source tokens
  cannot authorize destination operations; revocation and move-out are immediate.
- Edit logs preserve every accepted edit across handoff/reconciliation and conflicts
  require explicit deterministic resolution; effect idempotency guarantees at most one
  execution per key with zero duplicate external effects and stale-lease rejection.
- All reports honestly label simulation and blocked physical/cross-architecture
  hardware evidence.

## Verification Method

- From the repository root:
  - `cargo test --manifest-path research/continuity/Cargo.toml --offline -- --nocapture`
  - `cargo clippy --manifest-path research/continuity/Cargo.toml --offline --all-targets -- -D warnings`
  - `cargo run --manifest-path research/continuity/Cargo.toml --offline --bin move_drill`
- Nine contract tests cover the dual-direction drill, typed bounds/versions/invariants,
  component/schema/snapshot/package integrity, fresh attenuated grants/old-token
  revocation, clean/conflict/explicit three-way reconciliation, effect authorization/
  idempotency/fencing/ack-loss, disconnect behavior, and capacity/capability bounds.
  Deterministic marker:
  `MOVE_DRILL status=pass_simulated mode=simulated_dual_architecture origin_arch=x86_64 destination_arch=aarch64 reverse_direction=1 disconnect_point=after_accept_before_resume disconnect_mid_handoff=2 snapshot_integrity=2 edits_preserved=2 fresh_grants=2 fresh_grants_attenuated=2 old_tokens_rejected=6 rights_escalation_denied=2 component_compat=2 schema_compat=2 conflicts_detected=2 conflicts_reconciled=2 pending_effects_reconciled=4 duplicate_effects=0 duplicate_suppressed=2 stale_effects_fenced=2 ... physical_devices=blocked cross_arch_hardware=blocked blocker=no_physical_devices_or_cross_arch_transport`.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-move`.
- **Blocked**: physical x86_64/AArch64 device handoff with real disconnect/transport/
  identity/durable effect services is unverified; only simulation scope passes.

## Migration Trigger

When real cross-architecture transports, durable authenticated snapshot storage,
`services/identity`/capability grants, `sdk/registry` compatibility checks, and real
external effect executors with durable idempotency keys/fencing exist: replace in-memory
`Endpoint`/`EffectLedger` and fixture components, wire fresh grants to signed/attenuated
local credentials and snapshots to persisted storage, and run the real mid-handoff
disconnect drill on physical x86-64 and AArch64 devices verifying edit preservation,
fresh authorization, cancellation/revocation, and zero duplicate external effects on
real services. Keep typed workspace, digest/package integrity, compatibility gates,
attenuation, deterministic conflict resolution, and query-before-retry effect invariants
plus contract tests; delete simulation labels/`pass_simulated` fields once real-device
evidence is independently verified and recorded.
