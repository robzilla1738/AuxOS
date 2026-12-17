# AuxOS Authority & Capability State-Machine Specification (`SPEC`)

Release 0 executable authority model for AuxOS (`spec/authority`).

- **Zero third-party dependencies** — builds completely offline.
- **`#![no_std]` core library** (`--no-default-features`, `core` + `alloc`) so future `kernel/ipc` and `kernel/caps` can share types and compare decisions directly against this reference model.
- **Zero fault-injection code in production builds** — deliberately invalid transitions for negative-fixture verification live exclusively in `src/faults.rs` behind `#[cfg(any(test, feature = "fault-injection"))]`.

---

## State Space

`AuthorityModel` is a deterministic, bounded state machine parameterized by explicit `Bounds` and an initial `root_budget` on `TaskId(0)`:

| Component | Representation | Key Rule |
| --- | --- | --- |
| **Tasks** | `Vec<Task>` (`TaskId(u16)`) with `parent: Option<TaskId>` and `TaskLifecycle::{Alive, Dying, Dead}` | Killing a task immediately bars all operations and rolls back in-flight IPC transfers; `ReclaimTask` frees slots and unspent budget reservations before transitioning to `Dead`. |
| **Capability Slots** | Per-task fixed-size `Vec<Slot>` (`SlotIndex(u16)`) with `SlotState::{Empty, Occupied, PendingMove, Reserved, Retired}` and `highest_issued: u16` | Generations start at `1` and increment monotonically on every free. Freeing a handle at `bounds.max_generation` permanently transitions the slot to `Retired` so stale handles can never alias. |
| **Objects & Rights** | `ObjectKind::{Memory, Endpoint, Notification, Task, Device, Budget}` and `Rights(u8)` bitflags (`READ`, `WRITE`, `EXECUTE`, `DERIVE`, `TRANSFER`, `REVOKE`, `SIGNAL`, `MANAGE`) | Root grants are created only by `IssueRoot`. |
| **Grant Lineage** | `Vec<Grant>` (`GrantId(u32)`) tracking `parent: Option<GrantId>`, `depth: u8`, `issued_at`, `revoked_at`, `last_admitted_at`, `last_delivered_at` | Every `Derive`, `Copy`, `CreateTask` bootstrap, and IPC `Copy` records its parent grant and enforces `depth <= max_delegation_depth`. |
| **IPC Endpoints** | `EndpointState { owner, queue }` bounded by `max_endpoint_queue` | `Send` atomically reserves a `Reserved` receiver slot (and marks sender's slot `PendingMove` on `Move`) before enqueuing. Failed sends leave state completely unchanged; `CancelSend` and `KillTask(receiver)` restore sender ownership. |
| **Revocation & Reclamation** | `Vec<RevocationReceipt>` recording `revoked_at: Epoch` and `reclaimed_at: Option<Epoch>` | `Revoke` immediately bars all admissions and queued deliveries across the entire revoked branch at one monotonic epoch while leaving unrelated sibling branches valid. `ReclaimRevoked` performs deferred slot/queue cleanup at a strictly later epoch. |
| **Hierarchical Budgets** | `BudgetAccount { limit, reserved_self, spent_self, reserved_subtree, spent_subtree }` | `ReserveBudget` and `Admit(cost > 0)` atomically check every ancestor in `[task, ..., root]` so concurrent siblings can never overspend their parent's quota. `ReclaimTask` releases unspent `reserved_self` up the ancestor chain. |

---

## State Transitions (`Operation`)

1. `CreateTask { parent, budget_limit, bootstrap }` — spawns a child task (`budget_limit <= parent.limit`) with optional attenuated bootstrap capability (`DERIVE | TRANSFER`).
2. `KillTask { task }` — transitions `Alive -> Dying`, bars all further operations, and rolls back queued transfers to/from `task`.
3. `ReclaimTask { task }` — transitions `Dying -> Dead`, frees/retires all slots, and returns unspent `reserved_self` up the ancestor chain.
4. `IssueRoot { target_task, kind, rights }` — kernel/root issuance creating a new kernel object and depth-0 root grant (`Endpoint` owner is `target_task`).
5. `Derive { task, source, new_rights }` — strict attenuation (`new_rights ⊆ parent_rights`, requires `DERIVE`).
6. `Copy { task, source }` — creates a child grant with identical rights in a free local slot (requires `TRANSFER`).
7. `Move { task, source }` — relocates an existing grant to a free local slot, freeing and bumping/retiring the source slot (requires `TRANSFER`).
8. `CloseHandle { task, handle }` — closes an occupied slot, bumping generation or retiring on `max_generation`.
9. `Send { sender, endpoint, payload, mode }` — reserves receiving slot & grant capacity (for `Copy`) and enqueues transfer (`WRITE` on endpoint, `TRANSFER` on payload).
10. `Receive { receiver, endpoint }` — commits the oldest unrevoked queued transfer or drops & reports `TransferRejectedRevoked` if payload or send-endpoint branch was revoked in flight (`READ` on endpoint owned by `receiver`).
11. `CancelSend { sender, message_id }` — cancels a queued transfer, releasing the receiver's reserved slot and restoring sender's `PendingMove` slot.
12. `Admit { task, handle, required, cost }` — validates alive task, live slot, matching generation, unrevoked lineage, non-empty `required` rights held, and ancestor budget availability; charges `cost` atomically.
13. `Revoke { task, handle }` — invalidates the entire branch rooted at `handle`'s grant at one monotonic epoch and records an unreclaimed `RevocationReceipt` (requires `REVOKE`).
14. `ReclaimRevoked` — deferred reclamation purging revoked queued transfers, freeing/retiring revoked slots, and stamping `reclaimed_at` on completed receipts.
15. `ReserveBudget { task, amount }` — atomically reserves `amount` along the task's ancestor chain.
16. `SpendBudget { task, amount }` — converts `amount` from `reserved` to `spent` along the ancestor chain.
17. `ReleaseBudget { task, amount }` — releases `amount` from `reserved` back to the ancestor chain.

Every `Err(ModelError)` transition is strictly side-effect-free (`after == before`).

---

## Checked Invariants (`I1`–`I8`)

Evaluated after every state transition via `check_invariants(before, op, result, after)`:

- **I1 (Monotonic Attenuation, Authorization & Lineage)**: Every non-root grant targets the same object as its parent, satisfies `rights(child) ⊆ rights(parent)`, and has `depth == parent.depth + 1`. Every accepted handle operation (`Admit`, `Derive`, `Copy`, `Move`, `Send`, `Receive`, `Revoke`, `CreateTask(bootstrap)`) held all required `Rights` (and endpoint ownership on `Receive`) pre-step, and every accepted delegation attaches `parent == Some(source_grant)` without lineage detachment.
- **I2 (Post-Revoke Non-Admission)**: No `Admit` or `Receive` delivery ever succeeds on a grant whose own node or any ancestor was revoked at or before the current epoch (`last_admitted_at < revoked_at`, `last_delivered_at < revoked_at`); reclaimed receipts have zero residual slots or queued messages.
- **I3 (Sibling Independence)**: Revoking a branch never invalidates any live grant outside that branch (including sibling grants to the same object).
- **I4 (Slot Generation Safety)**: `highest_issued` never regresses, live slots match `highest_issued`, accepted handle ops match pre-step generation, and `Retired` slots are never reused or resurrected.
- **I5 (Atomic Transfer Conservation)**: Failed operations never mutate state; `QueuedTransfer`, `SlotState::Reserved`, and `SlotState::PendingMove` remain in exact bijection; `CancelSend` and `KillTask(receiver)` restore sender's exact `(slot, generation, grant)`.
- **I6 (Budget Conservation)**: For every task, `reserved_subtree` and `spent_subtree` equal the exact recursive sums across descendants, `reserved_subtree + spent_subtree <= limit`, and child `limit <= parent.limit`.
- **I7 (Depth & Capacity Bounds)**: Task count, slot table lengths, object count, `grants + pending_copy_grants`, grant depth, and endpoint queue lengths never exceed `Bounds`.
- **I8 (Process Death Cleanup)**: Non-alive tasks never execute operations; `Dying` tasks hold zero `PendingMove`/`Reserved` slots; `Dead` tasks retain zero live slots and zero `reserved_self`.

---

## Published Bounds, Seeds & Negative Fixtures

- **`fixtures/bounds.json`**: Published exploration bounds, exact metrics for both bounded exhaustive BFS profiles (`cold_root` and `ipc_sibling`), and deterministic 10,000-history seeded verification (`seeds 1..=10000`, `64` steps/history = `640,000` transitions, SplitMix64 + Xoshiro256++ PRNG, FNV-1a64 corpus digest, and coverage counters).
- **`fixtures/negative/`**: Minimal BFS-discovered counterexamples proving the invariant checker deterministically catches deliberately invalid model transitions while the honest model preserves all invariants:
  - `attenuation_escalation.json` (`SkipAttenuationCheck` -> caught by `I1`, honest error `RightsEscalation`)
  - `unauthorized_rights_admission.json` (`SkipAdmitRightsCheck` -> caught by `I1`, honest error `MissingRights`)
  - `lineage_detached_copy.json` (`DetachCopyLineage` -> caught by `I1`, honest `Copy` keeps `parent: Some(0)`)
  - `post_revoke_admission.json` (`AllowPostRevokeAdmission` -> caught by `I2`, honest error `GrantRevoked`)
  - `stale_generation_reuse.json` (`SkipGenerationCheck` -> caught by `I4`, honest error `StaleGeneration`)
  - `budget_overspend.json` (`SkipParentBudgetCheck` -> caught by `I6`, honest error `InsufficientBudget`)

---

## Verification & Replay Protocol (for `IPC` and `CAPS`)

Run from the repository root (using an isolated `--target-dir` to avoid repo clutter):

```sh
# 1. Verify pure #![no_std] core library builds cleanly
cargo check --manifest-path spec/authority/Cargo.toml --no-default-features --target-dir /tmp/auxos-spec-target

# 2. Run full test suite (unit fault-injection tests, invariants I1-I8, exhaustive BFS, 10,000 seeded histories, fixture checks)
cargo test --manifest-path spec/authority/Cargo.toml --target-dir /tmp/auxos-spec-target

# 3. Independently verify committed bounds.json and negative fixtures (production mode — honest replay)
cargo run --manifest-path spec/authority/Cargo.toml --release --target-dir /tmp/auxos-spec-target --bin explore -- verify-fixtures

# 4. Independently verify fault-injection counterexample detection against committed negative fixtures
cargo run --manifest-path spec/authority/Cargo.toml --features fault-injection --release --target-dir /tmp/auxos-spec-target --bin explore -- verify-fixtures

# 5. Export any deterministic seeded trace JSON for kernel/ipc & kernel/caps replay comparison
cargo run --manifest-path spec/authority/Cargo.toml --release --target-dir /tmp/auxos-spec-target --bin explore -- trace --seed 1
```

### Trace Comparison Contract for `kernel/ipc` and `kernel/caps`

Downstream kernel crates compare against `spec/authority` by replaying seeds `1..=10000` under `PUBLISHED_SEEDED_CONFIG`:
1. Call `explore::record_seeded_trace(seed, bounds, root_budget, steps)` (or parse JSON from `explore trace --seed <N>` via `trace::trace_from_json`).
2. Feed each `Operation` in `trace.steps` to both `AuthorityModel::step` and the kernel implementation.
3. Require exact agreement on `Result<Outcome, ModelError>` at every step and zero disagreements across all 10,000 histories (640,000 transitions), matching `corpus_digest_fnv1a64` in `fixtures/bounds.json`.

---

## Scope & Modeling Assumptions

- Models single-core sequential interleavings with one ordered monotonic epoch counter (Release 0 `SPEC`, `IPC`, `CAPS`). Concurrent multicore quiescence and TLB shootdown ordering are explicitly deferred to Release 1 `SMP` and Release 4 `PROOF`.
- `Admit { cost }` charges unreserved ancestor budget directly into `spent` (respecting siblings' active reservations); explicit pre-reservation lifecycles use `ReserveBudget`, `SpendBudget`, and `ReleaseBudget`.
- Bounded exhaustive BFS reports `frontier_complete: false` honestly when hitting `max_states_explored`; exact bounds and counts are published in `fixtures/bounds.json`.
