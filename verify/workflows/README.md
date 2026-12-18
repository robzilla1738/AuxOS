# AuxOS LIFE — Persistent Task Graphs & Effect Workflows (`verify/workflows`)

Stdlib-only deterministic harness implementing roadmap task **LIFE** (Release 4):
persistent task graphs with cancellation propagation, power interruption, service
replacement, partition, retry, and reboot.

**Scope label:** every power interruption, partition, response loss, duplicate
delivery, service replacement, and reboot in this harness is a **simulated
software** event. No physical hardware, power supply, network device, or
external service is exercised. The status line labels these paths
`physical_power=simulated_software` and `physical_network=simulated_software`.

## Layout

| Path | Role |
| --- | --- |
| `life_engine.py` | Persistent task/effect state machine, atomic JSON stores, local commit ledger, remote effect service, redaction allowlist, causal-history verifier. |
| `drill.py` | Full-lifecycle scenario controller, 42-transition baseline, exhaustive before/after fault seeding at every durable transition, acceptance checks and report. |
| `run_life_drill.py` | CLI entry point; prints `LIFE_DRILL status=pass ...`, optionally writes `report.json` under `--out-dir`. |
| `tests/test_life.py` | Unittest suite: idempotency, duplicate/conflict rejection, cancellation propagation, reboot persistence, partition/unknown/no-blind-resend, redaction and tamper negative controls, exhaustive transition fault coverage. |

## Durable Model

Three independent canonical-JSON documents are updated with atomic replace:

- `workflow.json` — task graph, effect states, service epoch/id, and redacted
  causal history.
- `local_commits.json` — idempotent local commit ledger keyed by `commit_id`.
  Re-applying the same id/digest returns the existing record; a different digest
  is a hard conflict.
- `remote_effects.json` — durable external-effect ledger keyed by
  `idempotency_key`. A duplicate delivery returns the same receipt and increments
  `duplicate_deliveries` without creating a second effect.

Task states: `PENDING -> READY -> RUNNING -> DONE`, with legal transitions to
`CANCELLED` from any non-terminal state. Cancelling a task propagates to every
transitive dependent; propagated cancellation events carry a `cause_id` pointing
at the dependency's cancellation event.

Local effect states: `QUEUED -> COMMITTING -> COMMITTED` (or `CANCELLED` before
commit). Recovery re-runs the idempotent ledger apply if a crash lands between
the ledger write and the engine acknowledgement, so there is exactly one local
commit record.

External effect states: `QUEUED/RETRY_READY -> DISPATCHING -> CONFIRMED` or
`UNKNOWN`; `UNKNOWN -> NOT_APPLIED` on an authoritative absent lookup, then
`NOT_APPLIED -> RETRY_READY` before any retry; cancellation of an unsent effect
goes to `CANCELLED`. **No transition dispatches from `UNKNOWN`**; a lost
response is reconciled by receipt lookup, and a partition leaves the result
explicitly `UNKNOWN` and blocked. A retry only follows an authoritative
`NOT_APPLIED` result, and duplicates are deduplicated by the remote ledger.

Payload inputs are hashed during graph seed; only SHA-256 digests are persisted.
Causal history events are a fixed schema with an allowlisted detail vocabulary,
previous-event hash chaining, causal `cause_id` links, and secret/payload
markers are rejected by the history verifier and by a full store scan. The
history verifier rejects phantom task/effect members, effect-kind/state
mismatches, duplicate `graph_seeded` events, genesis-cause misuse outside the
first event, and service-epoch drift from the replacement chain. Persisted
ledgers reject invalid JSON/schema and invalid duplicate-delivery counters.

## Scenario & Exhaustive Fault Seeding

The seven-task graph contains:

- `prepare -> record -> mirror` (external, response lost after remote apply)
- `record -> publish` (external, request dropped during simulated partition,
  then reconciled absent, retried, and duplicate-delivered)
- `record -> archive` (local commit)
- `prepare -> scratch -> scratch-child` (cancelled branch; must never commit)

The baseline runs with a software partition window, replaces the service
(`svc-1 -> svc-2`), explicitly reboots by reopening a fresh engine and service
wrapper from disk, heals the partition, reconciles the mirror receipt without
resend, retries publish after `NOT_APPLIED`, and deduplicates the duplicate
remote delivery. It completes with 3 local commits (one each), 2 remote effects
(one record each), one duplicate delivery deduplicated, and a redacted causal
history.

The drill records **every durable transition write** across the workflow
journal, local commit ledger, and remote effect ledger in the baseline
(42 writes), then re-runs the scenario with a one-shot software crash **before
and after each write** (84 fault seeds = 42 before + 42 after). Every seed must
recover through fresh engine/service instances from disk and still satisfy:
single local commit, reconciled or explicitly unknown external outcomes, no
blind resend, persisted cancellation/service replacement, and redacted causal
history. The drill also asserts the union of baseline + seeded runs covers every
legal task/effect/engine transition event kind, including recovery-only
`recovered_inflight` and local `deduplicated` commit recovery. `--out-dir` writes
the raw seed-by-seed report with no secret values.

## Reproduction

Run from the repository root:

```sh
python3 -B verify/workflows/run_life_drill.py
python3 -B -m unittest discover -s verify/workflows/tests -v
python3 -B verify/workflows/run_life_drill.py --out-dir target/verify-out/LIFE
```

Expected drill marker:

```
LIFE_DRILL status=pass transitions=42 fault_seeds=84 crash_before=42 crash_after=42 single_local_commit=1 local_commit_dedup_recovered=6 reconciled_or_unknown=1 no_blind_resend=1 duplicate_retry_deduped=1 partition=simulated_software service_replacement=1 reboot=simulated_software cancellation_propagated=1 history_redacted=1 physical_power=simulated_software physical_network=simulated_software failures=0
```

The unittest suite also prints that `LIFE_DRILL status=pass ...` marker and runs
negative controls for tampered history hashes, non-allowlisted secret details,
illegal dispatch-from-`UNKNOWN`, phantom history members, local/external effect
kind mismatches, service-epoch drift, local/remote conflict reuse, corrupt
persisted ledgers, and torn temp writes.

## Limits

- Software simulation only: actual hardware power loss, device cache flush
  behavior, and real network stacks are not tested. All simulated failures are
  labeled `simulated_software`.
- Single-writer model: duplicate delivery covers identical duplicate requests,
  not concurrent conflicting writers on one idempotency key.
- Payloads are represented by digests; no real secret, document body, signing
  key, deployment, or external publication is handled.
- This harness does not prove the rest of AuxOS is durable; it validates the
  LIFE workflow contract and fault-recovery invariants in isolation.

## Temporary Scaffolding / Removal Plan

This directory is a self-contained Release 4 verification harness. Removing
LIFE scaffolding is safe by deleting `verify/workflows/` (plus any generated
column under `target/verify-out/LIFE/`); it does not modify or depend on
existing crates, `build/verify.py`, planning ledgers, or root documentation. If
later AuxOS services own persistent task graphs, port the same transition
tables, idempotency ledgers, `UNKNOWN` reconciliation rule, and causal-history
redaction checks to that service and replace this simulator adapter while
preserving the drill marker and fault-seed coverage. Implementation does not
write `planning/state.json`; independent clean-revision verification must record
any ledger pass.
