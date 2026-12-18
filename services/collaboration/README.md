# AuxOS Release 3 — Collaboration (`services/collaboration`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity collaboration
service implementing task **SHARE** (`auxos-collaboration-service`): per-person views,
shared branches, deterministic text convergence, explicit three-way merges, local
approvals, and designated external commit ownership with pending-effect reconciliation.

The crate has no external dependencies and reuses `auxos-identity-service::PrincipalId`
and `auxos-boot-handoff::sha256::Sha256`. All state is bounded and allocation-free in the
library.

## Behavior and API

### Text convergence (`CrdtText`, `TextOp`, `OpId`)

- `CrdtText::local_insert` and `local_delete` create and apply operations at visible
  character indices. Local operations use a Lamport `OpId { counter, replica }` with the
  document's own replica ID; replica `0` is reserved for branch storage and cannot edit.
- Inserts form a tree keyed by their left `origin` (`None` is the root). Children of one
  origin are ordered by descending `OpId`, and deletes are monotonic tombstones targeting
  an insert `OpId`. Visible text is the deterministic pre-order traversal excluding
  tombstoned inserts.
- `CrdtText::apply_op` validates IDs (`counter != 0`, `replica != 0`, non-self origin or
  target) and is idempotent for duplicate identical operations. Reusing an ID with a
  different payload returns `CollabError::IdCollision`; malformed operations return
  `CollabError::InvalidOperation`.
- `CrdtText::merge` atomically unions another replica's operation set after validating
  and capacity-checking every operation, returning `MergeStats { applied, duplicates }`
  or `DocumentFull`/`IdCollision` without partial mutation. Operations referencing a not
  yet received origin remain pending and surface once the origin arrives, so reordered,
  duplicated, and partition-healed delivery converge to identical text.
- `CrdtText::render(&mut [u8])` writes canonical UTF-8 text (up to `MAX_TEXT_BYTES=512`)
  or returns `BufferTooSmall`; `MAX_DOC_OPS=128` bounds stored inserts plus deletes.
- `CrdtText::with_replica` forks a replica identity; branch views never share local
  replica IDs, preventing same-ID split-brain across branches/views.

### Shared branches, personal views, and authorization

- `CollaborationService::create_branch(creator, initial_text)` creates a shared branch
  (IDs `1..=MAX_BRANCHES=4`) with the creator as `Rights::ALL` owner, revision `1`, and
  initial text encoded as CRDT inserts.
- `fork_branch(actor, source_id)` clones state into a new branch owned by `actor`. Only
  `actor` receives fresh membership; other source members must be granted access
  explicitly.
- `add_member` requires `Rights::MANAGE`; `revoke_member` requires `MANAGE`, rejects
  revoking the commit owner (`OwnerMustBeTransferred`), and takes effect immediately.
- `open_view(actor, branch_id)` requires `Rights::READ` and creates an independent
  personal replica (`MAX_VIEWS=8`) with its own replica ID and branch snapshot. Each view
  belongs to one viewer; `view_insert`, `view_delete`, `view_text`, and `view_info` check
  `viewer == actor` (`ViewNotOwned` otherwise) and re-check current branch rights on every
  call. Other branch members cannot read or edit someone else's view.
- `sync_view(actor, view_id)` requires `Rights::EDIT` and atomically unions view and
  branch CRDT operations in both directions, updates view fields/revision, and advances
  the branch revision only when new operations apply. Duplicate synchronization adds zero
  operations and is idempotent. Capacity/ID errors leave both sides unchanged.
- `read_branch_text`, `branch_snapshot`, `branch_field`, and `branch_info` require
  `Rights::READ`; `set_branch_field`/`remove_branch_field` require `Rights::EDIT`.
  `Rights` bits are `READ`, `EDIT`, `MERGE`, and `MANAGE` (`ALL` combines them).

### Explicit three-way merges (`three_way_merge`, `merge_branches`)

- `BranchState` combines a `CrdtText` and up to `MAX_FIELDS=8` named `DataField`s (keys up
  to 16 bytes, values up to 32 bytes). `BranchState::digest()` computes a canonical
  SHA-256 over rendered text and key-sorted fields.
- `three_way_merge(base, ours, theirs)` unions CRDT text (always converging) and compares
  each field key across all three states:
  - identical `ours`/`theirs` values apply cleanly;
  - a one-sided change against `base` applies cleanly (including deletion);
  - divergent changes or delete/modify disagreements return a `ConflictReport` with
    `FieldConflict { key, base, ours, theirs }` values and no merged state.
- `MergeOutcome` exposes `is_clean()`, `merged()`, `into_merged()`, and `conflicts()`.
- `CollaborationService::merge_branches(actor, target, source, base)` requires
  `Rights::MERGE` on the target and `Rights::READ` on the source. A clean outcome replaces
  target state and advances its revision by one; a conflict outcome leaves the target
  completely unchanged. Approvals are never part of `BranchState` and cannot be merged as
  document data.

### Approvals, external commit ownership, and pending effects

- `grant_local_approval(approver, branch, action_digest, expires_at, tick)` requires an
  active member with `Rights::MANAGE` and `expires_at > tick`. It returns an
  `Approval` with `ApprovalOrigin::Local`, bound to the branch, action digest, approver,
  expiry, and a service-issued one-use ID (`MAX_APPROVALS=8`).
- `Approval::imported(...)` constructs an `ApprovalOrigin::Imported` record for wire/untrusted
  input. Every approval consumer rejects imported origin with
  `CollabError::ImportedApprovalRejected` before other validation, and `import_approval`
  always rejects without storing or mutating anything. Local approvals are also checked
  against the service's issuance table, action digest (`commit_action_digest` /
  `transfer_action_digest`), expiry (`tick >= expires_at` rejected), current approver
  `MANAGE` membership, and one-use consumption. Rejected attempts leave approvals unconsumed.
- Each branch has a designated `commit_owner`. `commit_external(actor, branch,
  effect_digest, approval, tick)` requires the owner with `Rights::EDIT` and a valid
  local approval bound to the current branch revision and effect digest. It records a
  `CommitRecord` (`MAX_COMMITS=8`) and creates one pending `EffectRecord`
  (`MAX_EFFECTS=8`), returning a `CommitReceipt`. Non-owners fail with `NotCommitOwner`
  without creating effects or consuming approvals.
- `reconcile_effect(actor, branch, effect_id, resolution)` marks a pending effect with an
  explicit terminal `EffectResolution` (`Committed`, `Failed`, or `Cancelled`);
  re-reconciliation returns `EffectAlreadyReconciled`. `effect_record`, `commit_record`,
  and `pending_effect_count` expose retained state to authorized members.
- `transfer_commit_owner(actor, branch, new_owner, approval, tick)` requires the current
  owner, an active member `new_owner` with `Rights::EDIT`, a valid local transfer
  approval bound to the current revision, and zero pending effects
  (`PendingEffectsUnreconciled` otherwise). Failed transfers do not consume the approval.
  Success updates the owner, advances the branch revision, consumes the approval, and
  revokes the old owner's commit authority. The commit owner cannot be revoked until
  ownership is transferred.

## Invariants

1. **Convergence**: all replicas holding the same operation set render identical text
   regardless of delivery order, duplicate delivery, or partition healing.
2. **Idempotence and collision safety**: duplicate identical operations are no-ops;
   same-ID/different-payload operations and malformed operations fail closed without
   mutation.
3. **Personal view isolation**: only the viewer can read or edit a view, and every view
   operation re-checks current branch membership rights; revocation is immediate.
4. **Fresh local grants**: forking a branch copies state, not membership authority; peers
   must be explicitly granted rights on each branch.
5. **Explicit merge conflicts**: three-way merges never silently overwrite contested
   fields; conflicts are returned as base/ours/theirs comparisons and service merges do
   not mutate the target on conflict.
6. **No imported authority**: imported approvals never authorize commits or ownership
   transfers and are never stored; approvals do not travel inside document/branch state.
7. **Single external commit owner**: only the designated owner can create external
   commits, and ownership transfer moves that authority explicitly under a fresh local
   approval.
8. **Reconciliation before reassignment**: no pending external effect may remain when
   commit ownership changes; every external effect must reach an explicit terminal
   resolution first.
9. **Bounded/atomic state**: all tables are fixed-capacity; mutation paths validate
   capacity and preconditions before committing state changes, and rejected operations
   leave observable state unchanged.

## Verification

This crate reuses workspace lints and path dependencies; the integrator registers
`services/collaboration` in the root workspace (root `Cargo.toml`/`Cargo.lock` are not
owned by this task). With workspace registration present:

```sh
cargo +stable fmt -p auxos-collaboration-service --check
cargo +stable clippy -p auxos-collaboration-service --all-targets --offline -- -D warnings
cargo +stable test -p auxos-collaboration-service --offline -- --nocapture
```

Prints:

```
SHARE_DRILL status=pass reorder=1 duplicate=1 partition=1 convergence=1 views=1 authorization=1 fresh_grants=1 three_way_clean=1 three_way_conflict=1 commit_owner=1 imported_approval_rejected=1 pending_effect_reconciled=1 ownership_transfer=1
```

The drill covers reordered/duplicated/partitioned CRDT delivery (including insert/delete
out-of-order and local tombstone insertion), duplicate sync idempotence, per-person view
isolation and revocation, explicit clean/conflict three-way merges with delete/modify
conflicts, local approval binding/expiry/one-use behavior, imported approval rejection,
commit owner designation, pending-effect blocking, reconciliation, and reassignment.

## Software Scope

This is the Release 3 deterministic software model for SHARE. It runs as a `no_std`
fixed-capacity Rust service model on the host/VM test environment and does not include
network transport, authenticated remote sync, durable STORE persistence, hardware-backed
approval surfaces, or cryptographic peer signatures. `PrincipalId` and SHA-256 are reused
from existing platform crates; test scenarios use fixed test principals and digests only.
No test doubles or fault injection exist in the production library.

## Temporary Scaffolding / Removal Plan

The fixed-capacity arrays/tables and in-memory branch/view/approval/effect registries are
Release 3 service-model scaffolding. When `NET` and `STORE` adapters are integrated:

- persist shared branches and commit/effect history through `services/storage` branches,
  keeping CRDT operation format, canonical state digests, and conflict semantics intact;
- replace in-memory membership/approval issuance with authenticated IPC/NET delivery so
  remote peers receive fresh local grants and imported approvals remain rejected at the
  wire boundary;
- bind local approval issuance/consumption to the protected approval UI/input route and
  keep the pending-effect reconciliation gate on all commit-owner reassignment paths.

Remove the in-memory fixed tables and direct host-call adapters only after the persistent
STORE-backed path and authenticated NET sync pass the same convergence, conflict,
imported-approval rejection, and reconciliation tests. The CRDT and merge test fixtures
remain permanent regression tests.
