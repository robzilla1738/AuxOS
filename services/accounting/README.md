# AuxOS Release 2 — Task-Tree Accounting and Resource Budgets (`services/accounting`)

`#![forbid(unsafe_code)]`, `no_std`, fixed-capacity crate implementing task **BUDGET**'s
accounting service: task-tree charging, atomic reservations, CPU donations, priorities,
pinned memory, cache accounting, reclaim under pressure, shared-memory uniqueness, process
failure reclamation, and recovery-resource preservation. No allocation or external crates.

## Model

- **Resources (`Resource`)**: `Cpu` ticks, private `Memory` bytes, `Pinned` bytes, and
  `Cache` bytes, tracked as `Amounts { cpu, memory, pinned, cache }`.
- **Task tree (`Ledger`)**: root task id `0` plus up to `MAX_TASKS = 16` bounded child slots.
  Each task stores per-resource limits, self reservations/charges, and rolled-up subtree
  reservations/charges. Every `reserve`, `consume_reservation`, `release_reservation`, and
  direct `charge` checks/updates the complete ancestor chain atomically. Child limits cannot
  exceed the parent's limits and concurrent sibling reservations cannot consume the parent's
  protected work budget.
- **Recovery reserve**: `Ledger::new(total_limits, recovery)` excludes the recovery amounts
  from every root availability check (`limit - reserved - charged - recovery`), so normal
  work, cache pressure, and process growth cannot consume recovery resources.
- **CPU donations and priorities**: tasks have `Priority` levels (`Background`, `Normal`,
  `Foreground`, `Recovery`). `donate_cpu(donor, recipient, ticks)` atomically reserves donor
  CPU ticks, carries the donor's effective priority to the recipient for scheduling, and
  records a bounded-depth donation chain (`MAX_DONATION_DEPTH = 2`). `charge_cpu` consumes
  active donations first and converts the donor's reservation into donor spend, then charges
  the recipient directly for any remainder; `finish_call`/`cancel_donation` return unused
  ticks to the donor. `pick_next_runnable` selects the highest effective priority with
  deterministic round-robin tie breaking.
- **Pinned memory and caches**: `allocate_pinned`/`free_pinned` charge the non-evictable
  `Pinned` bucket. `add_cache`/`touch_cache`/`free_cache` manage rebuildable cache entries
  charged to `Cache`; `reclaim_under_pressure(target_available, now)` evicts cache entries in
  `(task priority, last_used, id)` order while skipping `Recovery` tasks and never evicting
  pinned memory or the recovery reserve. When pressure remains it pauses `Background` tasks
  until `resume_paused_tasks`.
- **Shared pages charged once**: `allocate_shared(owner, bytes)` charges `Memory` once to the
  owner and records explicit holders (`MAX_SHARED_HOLDERS = 8`); `map_shared` adds borrowers
  without adding a charge; `unmap_shared` removes a holder and refunds the single charge only
  when the last holder leaves.
- **Process failure**: `fail_task` fails a complete subtree, cancels touching donations,
  returns reservations, reclaims private/pinned/cache and unheld shared memory, transfers
  surviving shared-object charges and non-recoverable CPU spend to the live parent (keeping
  root totals reconciled), frees failed task slots, and records failure totals.
- **Reconciliation**: `reconcile` verifies ancestor subtree rollups, root totals equal the sum
  of task self charges/reservations, shared objects are unique and charged once with live
  holders, cache entries match cache charges, donations are bounded/backed by donor
  reservations, and recovery reserves remain preserved.

## Verification

```sh
./build/verify.py verify-budget --out-dir target/verify-out/BUDGET
cargo +stable fmt --check
cargo +stable clippy --offline --locked -p auxos-accounting-service --all-targets -- -D warnings
cargo +stable test --offline --locked -p auxos-accounting-service -- --nocapture
```

Prints:

```
BUDGET_DRILL status=pass task_tree_charging=1 reservations_atomic=1 concurrent_children_no_overspend=1 cpu_donations=1 priorities=1 pinned_preserved=1 cache_reclaim=1 shared_charged_once=1 process_failure_reconciled=1 recovery_preserved=1
```

## Temporary Scaffolding / Removal Plan

This is a deterministic fixed-capacity accounting service model usable by the kernel, service
supervisor, and future scheduler. Once real kernel SMP accounting/quota syscalls and physical
memory/device charging exist, wire the `Ledger` policy to those enforcement points and keep
the reconciliation/reporting contract; the host contract tests remain the differential oracle
for event sequences and failure recovery.
