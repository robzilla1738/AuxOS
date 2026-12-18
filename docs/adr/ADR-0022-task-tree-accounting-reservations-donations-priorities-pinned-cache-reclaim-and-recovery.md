# ADR-0022: Task-Tree Accounting, Reservations, CPU Donations, Pinned/Cache Accounting, and Recovery Preservation

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `BUDGET` (Release 2)
- **Owners**: Services & Resource Accounting

## Problem

BUDGET requires task-tree charging, reservations, CPU donations, priorities, pinned memory,
cache accounting, and reclaim under pressure. Concurrent children must not overspend the
parent, ledger totals must reconcile including shared pages and process failure, and recovery
resources must be preserved.

## Decision

1. **Fixed-capacity `no_std` accounting ledger (`services/accounting`)**:
   - Four resource classes (`Cpu`, `Memory`, `Pinned`, `Cache`) represented by `Amounts`;
     up to `MAX_TASKS = 16` task slots with parent links and per-task limits, self
     reservations/charges, and subtree rollups.
   - Every reserve/consume/release/charge validates and updates the complete ancestor chain;
     failures leave state unchanged. Root availability subtracts a protected recovery reserve
     from every check, so normal work cannot consume recovery resources.
2. **Sibling safety and reservations**:
   - `reserve`/`consume_reservation`/`release_reservation` implement atomic bounded
     reservations; concurrent child threads backing the same ledger cannot reserve beyond
     parent/root work budget (host test races 8 threads for the last 90 units of 100 with a
     10-unit recovery reserve and observes exactly 4 x 20 successes).
3. **CPU donations and priorities**:
   - Tasks carry `Priority` (`Background`, `Normal`, `Foreground`, `Recovery`). `donate_cpu`
     reserves donor CPU ticks, carries the donor's effective priority to a synchronous
     recipient call, and bounds chained donations to `MAX_DONATION_DEPTH = 2`.
   - `charge_cpu` consumes active donations first, converting donor reservation to donor
     spend (initiating task charged), then direct-charges the recipient for remainder;
     `finish_call`/`cancel_donation` return unused ticks. `pick_next_runnable` chooses the
     highest effective priority with deterministic round-robin tie breaking.
4. **Pinned memory, caches, and pressure reclaim**:
   - Pinned allocations are charged to a non-evictable bucket. Cache entries are charged to
     `Cache` with `last_used` timestamps; `reclaim_under_pressure` evicts rebuildable cache
     entries in `(task priority, last_used, id)` order, skipping `Recovery` tasks, never
     evicting pinned memory or recovery, and pausing `Background` tasks while an
     unsatisfied target remains (`resume_paused_tasks` resumes them).
5. **Shared memory charged once and process failure**:
   - `allocate_shared` charges `Memory` once to an owner and records explicit holders;
     `map_shared`/`unmap_shared` reference-count holders without double charging; the last
     holder refunds the single charge.
   - `fail_task` collects the full descendant subtree, cancels touching donations, releases
     reservations, reclaims private/pinned/cache and orphaned shared allocations, transfers
     surviving shared charges and non-recoverable CPU spend to the live parent, frees failed
     task slots, and reconciles root totals.
   - `reconcile` verifies subtree rollups, root totals = sum self charges/reservations,
     unique shared charges with live holders, cache entries matching cache charges, bounded
     backed donations, and recovery preservation.

## Rejected Alternatives

- **Single-counter child budgets without ancestor rollups**: Rejected; siblings could
  overspend the parent and failure accounting would leak subtree charges.
- **Immediate shared-memory double charging per mapper**: Rejected; roadmap requires shared
  allocations accounted once with an explicit sharing rule and reconciled totals.
- **Evicting pinned or recovery memory under pressure**: Rejected; pinned memory is
  non-evictable and recovery resources must remain preserved; pressure pauses background work
  and reports unfulfilled targets instead.
- **Untracked CPU borrowing**: Rejected; donations must carry priority, be bounded in depth,
  and charge the initiating donor so synchronous service work cannot escape accounting.
- **Dropping failed-task ledger rows without reconciliation**: Rejected; process failure
  transfers surviving shared charges and CPU spend to the parent and runs full reconciliation.

## Invariant

- Concurrent sibling reservations never exceed the parent/root available work budget
  (limits minus reserved/charged minus recovery); failed operations leave state unchanged.
- Every task's subtree reservation/charge equals the sum of its direct children totals; root
  totals equal the sum of all self charges/reservations.
- Shared objects are charged exactly once, bounded by holder slots, and refund exactly once
  only when the final holder unmaps; failed owner charges survive on the live parent while
  holders remain.
- Donations are backed by donor reservations, bounded to depth 2, boost recipient effective
  priority, and consume/charge the donor; unused donations return on call end/failure.
- Pressure reclaim only evicts eligible cache entries, pauses background work when needed,
  never evicts pinned memory, and always preserves the recovery reserve.
- Process failure reports and reconciles reservations, donations, private/pinned/cache/shared
  reclamation, and preserved CPU spend with zero accounting mismatch.

## Verification Method

- `./build/verify.py verify-budget --out-dir target/verify-out/BUDGET`:
  - `cargo fmt --check`, clippy `-D warnings` for `auxos-accounting-service`,
    `cargo test -p auxos-accounting-service --offline --locked -- --nocapture`.
  - `tests/accounting_contract.rs` covers 6 contract tests: atomic reservation/recovery,
    8-thread concurrent children last-unit race (4 successes, no overspend), donation
    priority/donor charging/depth bound/cancel, pinned preservation/cache victim order/
    pressure pause/resume/recovery, shared-once allocation and owner-failure transfer/refund,
    and full process-failure reconciliation with child/grandchild reservations, donation
    cancellation, disposable reclaim, transferred CPU spend, and marker
    `BUDGET_DRILL status=pass task_tree_charging=1 reservations_atomic=1
    concurrent_children_no_overspend=1 cpu_donations=1 priorities=1 pinned_preserved=1
    cache_reclaim=1 shared_charged_once=1 process_failure_reconciled=1 recovery_preserved=1`.
  - `verify-r0` includes BUDGET with the other verifiers.

## Migration Trigger

Revisit when kernel SMP task/budget syscalls and physical memory/device accounting are wired:
replace host test concurrency with per-CPU locked/atomic kernel ledger operations, attach
pinned/cache/device charges to real frame pools and device queues, extend accounting to GPU
and NPU device memory (`GPU`/`NPU`), and keep the reconciliation and recovery-reserve
contract as the enforcement oracle.
