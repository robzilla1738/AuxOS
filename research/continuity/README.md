# AuxOS Release 5 — Cross-Architecture Workspace Continuity (`MOVE`, `research/continuity`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` deterministic protocol crate
`auxos-continuity` implementing roadmap task **MOVE**:

> Resume typed workspaces across x86-64 and AArch64 with fresh grants, compatible components and
> conflict reconciliation.

The crate has zero external dependencies (only `core` and `alloc`), bounds every table, and ships a
standalone workspace manifest so it builds without touching shared repository files. It implements
the real deterministic handoff state model and protocol methods over **software-simulated x86-64
and AArch64 endpoints**.

## Simulation Scope and Hardware Blockers (read first)

**Physical-device and cross-architecture hardware acceptance is genuinely BLOCKED.**

- There are no two physical devices, no second physical x86-64 or AArch64 machine, no qualified
  AArch64 board, no real inter-device transport, and no real network disconnect in this
  environment. `Architecture::X86_64` and `Architecture::Aarch64` are **simulation labels** on
  in-memory `Endpoint` instances; `Architecture::is_simulated()` is always `true`.
- Disconnects, lost acknowledgements, and the external effect service (`EffectLedger`) are
  deterministic in-process simulation. The effect ledger models idempotency keys, lease fences,
  receipt lookup, and lost acknowledgements; it is not a real external service and proves nothing
  about a third-party service's idempotency implementation.
- No real identity, `services/identity`, `sdk/registry`, kernel capability, network, or durable
  storage stack is wired in. Grants and snapshots are in-memory typed protocol records, not signed
  credentials or crash-persisted files.
- Reports are always labelled `status=pass_simulated` (never `pass`) with
  `physical_devices=blocked cross_arch_hardware=blocked`. The real-device acceptance condition
  ("Disconnect the originating machine during handoff. Verify edit preservation, fresh
  authorization and no duplicate external effect on real devices.") remains **open** until the same
  drill runs on named physical x86-64 and AArch64 hardware with real transport and effect services.

What the simulated drill does prove is the deterministic protocol/state behavior on both simulated
architecture directions: typed snapshot export/import integrity, mid-handoff origin disconnect,
typed edit preservation through explicit three-way conflict resolution, fresh attenuated
authorization with old-token rejection/revocation, component/schema compatibility gates, and
pending-effect reconciliation/fencing with zero duplicate external executions.

## Protocol and State Model

### Typed workspaces (`src/workspace.rs`, `src/types.rs`)

- `Workspace` is a bounded typed object identified by `WorkspaceId`, `WorkspaceKind`, schema
  version, and sorted `ComponentRequirement` version ranges. Content is:
  - typed fields (`TypedValue::{Text, Integer, Boolean, Bytes}`) sorted by key;
  - an append-style audit `edit_log` of `EditRecord { id: EditOpId { replica, seq }, key, value }`
    sorted by id;
  - declared `ExternalEffect`s sorted by effect id.
- Typed values and keys are length/character validated; capacities are `MAX_WORKSPACE_FIELDS = 12`,
  `MAX_TEXT_BYTES = 128`, `MAX_BYTES_VALUE = 64`, `MAX_EDIT_LOG = 64`, `MAX_EFFECTS = 8`.
- `Workspace::apply_edit` is atomic and bounded: duplicate identical edit ids are idempotent
  (`Ok(false)`), reusing an edit id with different content returns `EditIdCollision`, overflow and
  invalid values fail with no mutation. `Workspace::digest()` is canonical FIPS 180-4 SHA-256 over
  domain-separated workspace content (`src/sha256.rs`, self-contained).
- Endpoints assign `EditOpId { replica: machine_id, seq: monotonic }`, so concurrent edits from
  different machines have distinct identities and any sequence reordering/duplication reconciles
  safely.

### Snapshot, export, and package integrity (`src/handoff.rs`)

- `WorkspaceSnapshot` captures a workspace plus source machine, source architecture,
  source generation, export tick, snapshot format version, and a SHA-256 digest binding all fields.
- `HandoffPackage` binds that snapshot to a target machine and `offered_rights` with a second
  SHA-256 `package_digest`. The package type **contains no grants or tokens**; authorization is
  never transferred as credential material.
- `Endpoint::export_handoff(token, workspace_id, target_machine, offered_rights, now)` requires a
  connected link, `Rights::EXPORT` on a valid local grant, non-empty offered rights containing
  `Rights::READ`, and `offered_rights ⊆ token.rights ∩ Rights::TRANSFERABLE` (otherwise
  `RightsEscalation`/`InvalidRights`). It returns a digest-bound package.
- `verify()` rejects unsupported format versions (`UnsupportedSnapshotVersion`), snapshot content
  or header tampering (`SnapshotIntegrity`), package tampering (`HandoffIntegrity`), and invalid
  offered-rights policy.

### Accept, resume, and compatibility gates

- `Endpoint::accept_handoff(owner, package, now)` requires the destination local authority
  (`Unauthorized` otherwise), verifies package integrity, checks the package targets this machine
  (`WrongTargetMachine`), enforces exact schema compatibility (`IncompatibleSchema`), and checks
  every required component has an advertised version inside its inclusive `[min, max]` range
  (`MissingComponent` / `IncompatibleComponentVersion`). Only the destination local owner can accept.
  Re-accepting the identical package is idempotent and returns the same `AcceptedHandoff`.
- `Endpoint::resume_handoff(owner, handoff_id, now)` requires the local owner, re-verifies the
  package, creates the local workspace under `generation = source_generation + 1`, records the
  handoff base snapshot for later three-way reconciliation, and returns a `ResumeReceipt` with
  pending/committed effect counts. It carries **zero grants** (`grant_count == 0`), so the resumed
  workspace cannot be operated until fresh local authorization is issued. Duplicate resume is
  idempotent and never resets destination edits or effect state.

### Fresh attenuated grants and old-token non-revival (`src/grants.rs`)

- Rights bits are `READ`, `EDIT`, `EXPORT`, `EFFECT`, `MANAGE`; `TRANSFERABLE = READ|EDIT|EXPORT|EFFECT`.
- Grants are local records with a structured `GrantToken { machine, epoch, nonce }` bound to the
  issuing machine and current workspace generation, plus grantee, rights, issuance/expiry ticks,
  parent id, and derivation depth (`MAX_GRANTS = 16`, `MAX_GRANT_DEPTH = 4`).
- `Endpoint::issue_fresh_grant(owner, workspace_id, GrantRequest)` issues a brand-new token for the
  current machine/epoch. For an imported workspace, requested rights must be attenuated to the
  package's `offered_rights`; any wider request fails `RightsEscalation`. Fresh issuance never
  consults or revives source tokens.
- `Endpoint::attenuate_grant(actor, parent_token, workspace_id, GrantRequest)` requires a current
  valid parent grant and `actor == parent.grantee || actor == owner`; child rights must be a subset
  of parent rights, child expiry cannot exceed parent expiry, and delegation depth is bounded.
  Revoking a grant token also revokes every grant derived from it transitively.
- `Endpoint::new` revalidates the endpoint capability descriptor (non-zero schema, bounded sorted
  unique component versions) even when constructed through public fields.
- `authorize_grant` rejects wrong-machine tokens (`WrongMachine`), unknown tokens, wrong-workspace
  scope, stale epochs, expired grants, insufficient rights, revoked grants, and moved-out
  workspaces. A source token presented to the destination is rejected as `WrongMachine` before and
  after fresh grants are issued; the destination grant table starts empty after resume.
- `Endpoint::finalize_handoff_reconnect(owner, workspace_id, resume_receipt, now)` verifies link and
  receipt provenance, revokes **all** grants for the old local workspace, marks it moved out, and
  returns the revoked count. Subsequent use of any old token fails `GrantRevoked`; fresh
  destination grants remain valid. Repeating finalize is idempotent (`retired=false`).

### Reconnect, explicit three-way merge, and conflicts (`src/reconcile.rs`)

- `Endpoint::export_state(token, workspace_id, now)` requires connected link and `Rights::READ` and
  returns a digest-verified `WorkspaceEnvelope`.
- `three_way_reconcile(base, origin, destination)` merges destructively never:
  - **Typed fields**: identical origin/destination values converge; a one-sided change against
    `base` applies (including deletion); divergent edits, double-add with different values, or
    delete/modify disagreements return `Reconciliation::Conflict(ConflictReport)` with per-key
    `{ base, origin, destination }` values sorted by key and **no merged workspace**.
  - **Edit log**: always unioned by `EditOpId`; duplicate identical ids are idempotent, same id
    with different content fails `EditIdCollision`; union overflow fails `EditLogFull`.
  - **Effects**: unioned by effect id; immutable request identity (idempotency key, service,
    payload) must match (`EffectIdCollision`), duplicate idempotency keys across ids fail
    (`IdempotencyConflict`), and states join monotonically
    `Pending < Dispatched < Committed` (conflicting committed receipt ids fail
    `EffectReceiptMismatch`).
- `ConflictReport::resolve(base, origin, destination, choices)` requires exactly one explicit
  `ConflictChoice { key, side: KeepOrigin | KeepDestination }` for every conflict and rejects
  missing, duplicate, or non-conflicting keys. Resolution is deterministic and independent of
  choice slice order, preserves the full unioned edit log/effects, and refuses mismatched workspace
  snapshots (`ConflictResolutionMismatch`).
- `Endpoint::preview_reconciliation` (READ) and `Endpoint::commit_reconciliation` (EDIT) perform the
  same deterministic three-way step against the stored handoff base and current destination state.
  Unresolved conflicts fail closed; clean or explicitly resolved state is committed and returns a
  `ReconcileReceipt` with merged digest and conflict/edit/effect counts. Original inputs are never
  mutated by reconciliation.

### Pending external effect reconciliation and fencing (`src/effects.rs`)

- `ExternalEffect` holds `{ effect_id, idempotency_key, service, payload, state }`; service and
  payload are validated and bounded (`MAX_EFFECTS = 8`, payload ≤ 64 bytes).
- `EffectLedger` is the simulated external service: it records at most one execution per
  idempotency key, returns the existing receipt for duplicate keys (`executed=false`,
  `duplicate_suppressed` incremented), rejects a key reused for a different request identity with
  `IdempotencyConflict`, supports injected lost acknowledgements (`AckLost` after execution is
  recorded), and tracks per-key lease fences.
- `Endpoint::dispatch_effect` requires `Rights::EFFECT`, a connected link, and dispatches with the
  workspace's current generation as lease epoch. Confirmed success marks `Committed { receipt_id }`;
  lost acknowledgement leaves `Dispatched` and returns `DispatchOutcome::UnknownAck`; stale lease
  and conflicts leave state unchanged. Dispatching an already committed effect returns
  `AlreadyCommitted` without calling the ledger.
- `Endpoint::reconcile_effects` requires `Rights::EFFECT` and, for every non-terminal effect in
  deterministic effect-id order: fences the idempotency key to the destination generation, queries
  the external service first, reconciles any existing receipt to `Committed` without re-execution
  (covering pre-snapshot lost acks and externally committed `Pending` effects), and otherwise
  performs at most one idempotent retry with the original idempotency key. Lost retry acks remain
  explicitly `Dispatched` (`ack_unknown`) and resolve on the next reconcile via query. Committed
  effects are skipped; a repeat reconcile is a no-op.
- Lease fencing (`StaleLease`) prevents a stale origin workspace generation from dispatching after
  the destination has reconciled/fenced the key, even while the origin's old token is still
  locally valid before reconnect finalization. Idempotency keys independently prevent duplicate
  execution on retries.

### Disconnect behavior

- `Endpoint::disconnect()` / `connect()` toggle a simulated link. Network operations
  (`export_handoff`, `export_state`, `dispatch_effect`, `reconcile_effects`,
  `finalize_handoff_reconnect`) fail `LinkDown` while disconnected.
- Local operations (`edit_workspace`, `issue_fresh_grant`, `attenuate_grant`, `revoke_grant`,
  `accept_handoff`, `resume_handoff`, `preview_reconciliation`, `commit_reconciliation`) remain
  available locally. Thus the origin can be disconnected after package acceptance and the
  destination can stage/resume/authorize/edit/reconcile without any response from the origin, while
  the origin can accumulate offline edits that later reconcile explicitly. Disconnecting before
  export fails safely (`LinkDown`) with origin workspace and grants intact; reconnecting and
  retrying exports the edits.

## Public API Summary

| Module | Key items |
| --- | --- |
| `types` | `Architecture`, `Version`, `ComponentRequirement`, `ComponentVersion`, `WorkspaceKind`, `TypedValue`, `TypedField`, ids |
| `workspace` | `Workspace`, `EditOpId`, `EditRecord`, canonical `digest()`, `apply_edit`, `check_invariants` |
| `grants` | `Rights`, `GrantToken`, `Grant`, `GrantRequest` (internal `GrantTable` with attenuation, expiry, revocation, scope/epoch binding) |
| `handoff` | `Endpoint`, `EndpointCapabilities`, `WorkspaceSnapshot`, `HandoffPackage`, `AcceptedHandoff`, `ResumeReceipt`, `WorkspaceEnvelope`, `ReconcileReceipt`, `RetireReceipt`, `LinkState` |
| `reconcile` | `Reconciliation`, `ConflictReport`, `FieldConflict`, `ConflictChoice`, `ConflictChoiceSide`, `three_way_reconcile` |
| `effects` | `ExternalEffect`, `EffectState`, `EffectDispatch`, `EffectReceipt`, `EffectLedger`, `DispatchOutcome`, `EffectReconciliationReport` |
| `drill` | `run_drill`, `DrillReport` (`status`, `render`, digests, blocked labels) |
| `sha256` | self-contained SHA-256 and lowercase `hex_encode` |

Constants exported at crate root: capacity bounds above, `MAX_COMPONENTS = 8`,
`MAX_NAME_BYTES = 32`, `MAX_GRANTS = 16`, `MAX_GRANT_DEPTH = 4`, `MAX_STAGED_HANDOFFS = 4`,
`SNAPSHOT_FORMAT_VERSION = 1`, `PHYSICAL_DEVICES_STATUS = "blocked"`,
`CROSS_ARCH_HARDWARE_STATUS = "blocked"`, `SIMULATION_MODE = "simulated_dual_architecture"`,
`PHYSICAL_BLOCKER_REASON = "no_physical_devices_or_cross_arch_transport"`.

## Invariants

1. **Bounded no_std protocol**: no unsafe code, no external crates, allocation only through bounded
   `alloc` vectors; every stored field/log/effect/component/grant/staged-table has an explicit cap;
   failure paths validate before mutating so limits fail closed.
2. **Snapshot/package integrity**: every accept and resume re-verifies format version, snapshot
   digest, package digest, target machine, and offered-rights policy. Tampering fails closed and
   stages nothing.
3. **No credential transfer**: packages contain no grants/tokens; resume creates zero grants;
   destination operations require newly issued local grants bound to the destination machine and
   new generation. Old source tokens are rejected on the destination and revoked on the origin
   after reconnect finalization.
4. **Fresh attenuation**: fresh imported grants cannot exceed offered rights; derived grants cannot
   exceed parent rights, delegation depth is bounded, expiry is enforced, and revocation is
   immediate. Rights never increase along a grant lineage.
5. **Compatibility gating**: incompatible schema, missing components, or versions outside required
   ranges are rejected before staging; compatible minor versions are accepted.
6. **Deterministic reconciliation**: three-way field merge never silently overwrites divergent
   edits; conflicts are explicit and sorted; resolution requires complete explicit choices and is
   deterministic/order-independent; edit logs and effects are unioned with collision detection.
7. **Edit preservation**: every accepted edit is retained in the snapshot/reconciled edit log; the
   simulated drill verifies pre-handoff edits, destination edits, and offline origin edits all
   survive handoff and conflict resolution.
8. **No duplicate external effect**: effects are keyed by durable idempotency key; reconcile queries
   before dispatch, retries reuse the key, committed effects are never re-dispatched, stale lease
   epochs are rejected by the ledger fence, and the drill verifies exactly one execution per
   effect with `duplicate_effects=0`.
9. **Idempotent recovery**: duplicate accept/resume/finalize/reconcile calls are idempotent and do
   not reset destination edits or duplicate effects. Mid-handoff origin disconnect does not block
   destination staging, resume, fresh authorization, reconciliation, or effect settlement.

## Verification and Drill Report

The crate is a standalone workspace (nested `[workspace]`) so this task commit changes nothing
outside `research/continuity/`:

```sh
cargo test --manifest-path research/continuity/Cargo.toml --offline -- --nocapture
cargo clippy --manifest-path research/continuity/Cargo.toml --offline --all-targets -- -D warnings
cargo run --manifest-path research/continuity/Cargo.toml --offline --bin move_drill
```

The 10 contract tests cover the deterministic drill, typed bounds/versions/edit invariants,
component/schema/snapshot/package integrity, fresh attenuated grants and old-token revocation,
grant expiry bounds and transitive revocation cascade, three-way clean/conflict/explicit
resolution, pending effect idempotency/fencing/ack-loss, effect authorization/limits, disconnect
transitions, and grant/staged/capability bounds.

The drill runs both `x86_64 -> aarch64` and `aarch64 -> x86_64` simulated directions, disconnecting
the origin after package acceptance and before destination resume. Counts in the report are
aggregated across both directions; `primary_*` digests are for the primary `x86_64 -> aarch64`
direction. Deterministic output:

```text
MOVE_DRILL status=pass_simulated mode=simulated_dual_architecture origin_arch=x86_64 destination_arch=aarch64 reverse_direction=1 disconnect_point=after_accept_before_resume disconnect_mid_handoff=2 snapshot_integrity=2 edits_preserved=2 fresh_grants=2 fresh_grants_attenuated=2 old_tokens_rejected=6 rights_escalation_denied=2 component_compat=2 schema_compat=2 conflicts_detected=2 conflicts_reconciled=2 pending_effects_reconciled=4 duplicate_effects=0 duplicate_suppressed=2 stale_effects_fenced=2 primary_snapshot_sha256=f890bca9bf23b313762712543ecd0ff899d9b1bc6633087f87c504b09d682cd4 primary_reconciled_sha256=c16645d8b425ed2a50bf47ae496e61bf05ce2bcdd5f4dccee3ac9a730a6eaf9c physical_devices=blocked cross_arch_hardware=blocked blocker=no_physical_devices_or_cross_arch_transport
```

### Limits of this evidence

- `status=pass_simulated` is a software-protocol result only. Physical-device and real
  cross-architecture hardware acceptance is blocked; no real-device pass is claimed or recorded.
- Transport, disconnects, acknowledgement loss, and external effect execution are simulated
  in-process; no real network, storage persistence, identity/attestation, component registry, or
  third-party service is exercised.
- Digests provide integrity checking, not authentication/signatures. Real deployment requires
  authenticated device identity and signed/attested snapshots.

## Temporary Scaffolding and Removal Plan

Temporary scaffolding (all clearly simulation-only; no bypasses in any production build):

1. In-memory `Endpoint` architecture labels and simulated disconnects.
2. In-memory `EffectLedger` external service with synthetic receipt ids and injected ack loss.
3. Drill constants/fixture components (`aurora.canvas`, `aurora.notes`) and deterministic tick
   values, plus the standalone nested workspace manifest.

Removal requires:

1. Real cross-architecture transports and durable snapshot storage (persisted, authenticated
   snapshots) replacing in-memory package handoff; integrate `services/identity`/capability grants
   and `sdk/registry` component compatibility checks.
2. Real external effect executors with durable idempotency-key storage and generation fencing
   replacing `EffectLedger`; keep query-before-retry, one-key-one-effect, and stale-lease rejection
   tests against the real service.
3. Physical x86-64 and AArch64 devices with a real mid-handoff disconnect drill: snapshot/export,
   disconnect the origin, resume on the destination with fresh grants, reconcile concurrent edits
   and pending external effects, and verify zero duplicates on the real external services.
4. Delete the simulated architecture labels, `EffectLedger`, injected faults, and
   `pass_simulated` report fields; retain the typed workspace, snapshot/digest, compatibility gate,
   fresh-attenuated-grant, deterministic conflict reconciliation, and pending-effect reconciliation
   invariants and contract tests.
