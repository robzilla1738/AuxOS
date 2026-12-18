# ADR-0033: Collaboration Service — CRDT Views, Three-Way Merges, Local Approvals, and External Commit Ownership

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `SHARE` (Release 3)
- **Owners**: Collaboration & Shared Workspace Services

## Problem

SHARE requires shared branches with personal per-person views, deterministic text
convergence under reordered/duplicated/partitioned delivery, explicit three-way merges with
conflicts surfaced rather than silently overwritten, branch authorization and fresh local
grants, local-only approvals with imported approvals rejected, a single designated external
commit owner, and reconciliation of pending external effects before ownership reassignment.
The workspace lacks live network transport, durable store integration, and hardware approval
surfaces, so the collaboration contract must be modeled deterministically offline.

## Decision

1. **Deterministic CRDT text and branch/view isolation (`services/collaboration`)**:
   - `CrdtText` models inserts as a tree keyed by left origin, ordering siblings by
     descending Lamport `OpId { counter, replica }`, and deletes as monotonic tombstones
     targeting insert ids. Operations validate non-zero counter/replica and origins/targets;
     duplicates are idempotent; same-id/different-payload returns `IdCollision`; other
     malformed operations return `InvalidOperation`.
   - `merge` atomically unions another replica's operations after full validation and
     capacity checks, retains pending operations until their origins arrive, and converges
     identically under reorder/duplicate/partition-heal delivery. Bounds cover 128 document
     ops and 512 rendered UTF-8 bytes. `with_replica` forks a fresh replica identity so
     branch views never share local replica ids.
   - `CollaborationService::create_branch`/`fork_branch` create isolated branches (creator
     starts as `Rights::ALL` owner; forked branches copy state, not membership, so peers
     need fresh grants). Membership add/revoke requires `Rights::MANAGE`, cannot revoke the
     commit owner, and takes effect immediately.
   - `open_view` creates an independent personal replica owned by its viewer; view
     read/edit/info check ownership and re-check current branch rights every call.
     `sync_view` atomically unions view and branch CRDT operations both ways when authorized
     with `Rights::EDIT`; duplicate sync adds zero ops.
2. **Explicit three-way merges**:
   - `BranchState` combines `CrdtText` with up to eight named bounded fields and exposes a
     canonical SHA-256 digest. `three_way_merge` unions text (always converging) and compares
     each field across base/ours/theirs: identical or one-sided changes apply cleanly;
     divergent changes and delete/modify disagreements return a `ConflictReport` with
     `FieldConflict { key, base, ours, theirs }` and no merged state.
   - `merge_branches` requires target `Rights::MERGE` and source `Rights::READ`; clean
     outcomes replace state and advance revision, while conflicts leave the target
     unchanged. Approvals are never part of `BranchState` and cannot merge as data.
3. **Local approvals, external commits, reconciliation, and ownership transfer**:
   - `grant_local_approval` requires an active member with `Rights::MANAGE`, future expiry,
     and binds branch, action digest, approver, expiry, and a one-use service-issued id.
     `import_approval`/`ApprovalOrigin::Imported` is always rejected
     (`ImportedApprovalRejected`) without storage or mutation; consumers validate issuance
     table, binding, expiry, current approver membership, and one-use consumption, leaving
     rejected attempts unconsumed.
   - Each branch has a designated `commit_owner`. `commit_external` requires the owner with
     `Rights::EDIT` plus a valid local approval bound to branch revision/effect digest,
     records a `CommitRecord`, and creates one pending `EffectRecord`. `reconcile_effect`
     requires explicit terminal resolution (`Committed`, `Failed`, or `Cancelled`) and
     rejects re-reconciliation. `transfer_commit_owner` requires the current owner, active
     member target with `Rights::EDIT`, valid local approval bound to current revision, and
     zero pending effects; success updates ownership, advances revision, consumes approval,
     and revokes old owner commit authority.
4. **Software scope**:
   - Bounded, allocation-free `no_std` model reusing `PrincipalId` and SHA-256. It includes
     no network transport, authenticated remote sync, durable STORE persistence, hardware
     approval surfaces, or cryptographic peer signatures; scenarios use fixed test principals
     and digests. Production has no test doubles or fault-injection hooks.

## Rejected Alternatives

- **Last-write-wins or silently choosing merge winners**: Rejected; CRDT text converges
  deterministically, and field merges return explicit conflicts without mutating target.
- **Implicit membership inheritance on fork**: Rejected; forked branches copy content only
  and require fresh explicit grants.
- **Accepting imported/wire approvals or merging approvals as document data**: Rejected;
  imported approvals are rejected before storage and approvals never live in branch state.
- **Multiple external commit writers or reassigning ownership with pending effects**:
  Rejected; only the designated owner commits externally, and ownership transfer requires
  all pending effects reconciled.
- **Retrying or re-reconciling effects implicitly**: Rejected; every external effect reaches
  an explicit terminal resolution and re-reconciliation errors.

## Invariant

- All replicas with the same operation set render identical text regardless of delivery
  order, duplicates, or partition healing; duplicates are idempotent and ID collisions fail
  without mutation.
- Only the viewer reads/edits a personal view, with current branch rights rechecked each
  call; revocation is immediate and fork grants are fresh.
- Three-way merges surface contested fields as base/ours/theirs conflicts and never mutate
  target on conflict; imported approvals never authorize or persist.
- Only the designated commit owner creates external commits; ownership transfer requires a
  fresh local approval and zero pending effects; every effect reaches explicit terminal
  reconciliation.
- Fixed-capacity mutation paths validate capacity/preconditions before mutation; rejected
  operations leave observable state unchanged.

## Verification Method

- `cargo +stable fmt -p auxos-collaboration-service --check`,
  `cargo +stable clippy -p auxos-collaboration-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-collaboration-service --offline --locked -- --nocapture`
  exercise CRDT reorder/duplicate/partition convergence, view isolation/revocation, merge
  clean/conflict, local approval binding/expiry/one-use, imported-approval rejection, commit
  ownership, pending-effect blocking/reconciliation, and transfer, printing
  `SHARE_DRILL status=pass reorder=1 duplicate=1 partition=1 convergence=1 views=1 authorization=1 fresh_grants=1 three_way_clean=1 three_way_conflict=1 commit_owner=1 imported_approval_rejected=1 pending_effect_reconciled=1 ownership_transfer=1`.
- `./build/verify.py verify-share --out-dir target/verify-out/SHARE` runs the pin-gated
  SHARE verification suite (integration wiring in the root verifier).

## Migration Trigger

When NET and STORE adapters are integrated: persist branches, fields, and commit/effect
history through encrypted storage branches while retaining CRDT operation format, canonical
state digests, and conflict semantics; replace in-memory membership/approval issuance with
authenticated IPC/NET delivery so peers get fresh local grants and imported approvals remain
rejected at the wire boundary; bind approval issuance/consumption to the protected approval
UI/input route and keep pending-effect reconciliation on all ownership transfers. Remove
in-memory tables only after the persistent STORE-backed path and authenticated sync pass the
same convergence, conflict, rejection, and reconciliation tests; retain CRDT/merge fixtures
as regressions.
