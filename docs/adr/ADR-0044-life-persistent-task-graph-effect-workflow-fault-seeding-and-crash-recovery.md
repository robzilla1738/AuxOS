# ADR-0044: LIFE Persistent Task Graphs and Effect Workflows — Fault Seeding, Idempotency, and Crash Recovery

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `LIFE` (Release 4)
- **Owners**: Workflow & Verification Engineering

## Problem

LIFE requires persistent task graphs with cancellation propagation, power interruption,
service replacement, partition, retry, and reboot — while ensuring exactly one local
commit, safe external effect dispatch/reconciliation with no blind resend, duplicate
deduplication, and redacted causal history. No physical hardware or external service is
available for this harness, so the durable workflow contract must be exercised over
persistent local documents with explicitly labeled simulated software failures.

## Decision

1. **Persistent durable workflow model (`verify/workflows/`)**:
   - Three canonical JSON documents are updated via atomic replace with torn-temp-write
     checks: `workflow.json` (task graph, effect states, service epoch/id, redacted causal
     history), `local_commits.json` (idempotent commit ledger keyed by commit id/digest), and
     `remote_effects.json` (durable external-effect ledger keyed by idempotency key).
   - Task states transition `PENDING -> READY -> RUNNING -> DONE` with `CANCELLED` legal
     from any non-terminal state; cancelling a task propagates to transitive dependents with
     `cause_id` linking the dependency's cancellation event.
   - Local effect states progress `QUEUED -> COMMITTING -> COMMITTED` (or cancelled before
     commit); recovery re-applies the idempotent ledger if a crash lands between ledger
     write and engine acknowledgement, yielding one commit record.
   - External effects progress `QUEUED/RETRY_READY -> DISPATCHING -> CONFIRMED` or
     `UNKNOWN`; `UNKNOWN -> NOT_APPLIED` only on authoritative absent lookup, then
     `NOT_APPLIED -> RETRY_READY` before retry; unsent cancellation goes `CANCELLED`. There
     is **no transition dispatching from `UNKNOWN`**: lost responses are reconciled by
     receipt lookup, partitions remain explicitly `UNKNOWN`/blocked, retry follows only an
     authoritative `NOT_APPLIED`, and duplicates deduplicate in the remote ledger returning
     the same receipt while incrementing duplicate delivery counters.
2. **Redaction and causal history**:
   - Payload inputs are hashed during graph seed; only SHA-256 digests persist. Causal
     history events use a fixed schema with allowlisted detail vocabulary, previous-event
     hash chaining, and causal `cause_id` links. Secret/payload markers are rejected by the
     history verifier and full store scan; history remains redacted.
3. **Scenario, baseline, and exhaustive fault seeding**:
   - A seven-task graph exercises local commit (`archive`), external response lost after
     remote apply (`mirror`), external request dropped during simulated partition then
     reconciled absent/retried/duplicate-delivered (`publish`), and a cancelled branch
     (`scratch`/`scratch-child`) that must never commit.
   - The baseline runs with a software partition window, service replacement
     (`svc-1 -> svc-2`), explicit reboot by reopening a fresh engine/wrapper from disk,
     partition healing, mirror receipt reconciliation without resend, publish retry after
     `NOT_APPLIED`, and duplicate remote delivery deduplication. It completes with three
     local commits (one each), two external effects (one record each), one deduplicated
     duplicate delivery, and redacted causal history.
   - The drill records every durable transition write in the baseline (42 writes) and reruns
     with one-shot software crashes before and after each write (84 fault seeds = 42 before
     + 42 after). Every seed must recover fresh-from-disk, preserve single local commit,
     reconcile or explicitly leave external outcomes unknown, never blind-resend, preserve
     cancellation/service replacement, and keep history redacted. Assertions require the
     union of baseline and seeded runs to cover every legal task/effect/engine transition
     event kind, including recovery-only `recovered_inflight` and local dedup recovery.
4. **Explicit software-only limits**:
   - Every power interruption, partition, response loss, duplicate delivery, service
     replacement, and reboot is a simulated software event; reports label
     `physical_power=simulated_software physical_network=simulated_software` and never
     claim hardware/network qualification. The model is single-writer (duplicate delivery
     covers identical duplicate requests, not concurrent conflicting writers); payloads are
     digests only and no real secret/document/signing key/deployment is handled. The harness
     validates the LIFE contract in isolation and does not prove overall AuxOS durability.

## Rejected Alternatives

- **Dispatching retries from `UNKNOWN` or blindly resending after lost responses**:
  Rejected; `UNKNOWN` only reconciles via authoritative lookup/`NOT_APPLIED`, and duplicate
  remote deliveries deduplicate by idempotency key.
- **Non-atomic or multi-file unguarded writes**: Rejected; canonical JSON documents use
  atomic replace, and torn temp-write negative controls reject incomplete state.
- **Persisting raw payloads/secrets or free-form history details**: Rejected; only digests
  persist and causal history uses allowlisted details with hash chaining and marker
  rejection.
- **Testing only the happy path or faulting at operation boundaries**: Rejected; exhaustive
  before/after crashes at all 42 durable writes (84 seeds) plus negative controls for
  illegal dispatch-from-UNKNOWN, conflicts, tamper, and torn writes.
- **Presenting simulated crashes/partitions as physical evidence**: Rejected; labels and
  scope explicitly state simulated software only.

## Invariant

- Local commits are exactly-once per `commit_id`; duplicate same id+digest is idempotent and
  different digest is a hard conflict. External effects never dispatch from `UNKNOWN` and
  retry only after authoritative `NOT_APPLIED`; duplicate deliveries return the existing
  receipt exactly once.
- Cancellation propagates transitively with causal links and prevents cancelled branch
  commits. Fresh-from-disk recovery after before/after crashes at every durable write yields
  one commit record with reconciled or explicitly unknown effects and no blind resend.
- Causal history is hash-chained with allowlisted redacted details; payload digests only;
  all transition events are covered across baseline plus seeds.

## Verification Method

- `python3 -B verify/workflows/run_life_drill.py` (optionally
  `--out-dir target/verify-out/LIFE`) runs the baseline and 84 crash seeds, printing
  `LIFE_DRILL status=pass transitions=42 fault_seeds=84 crash_before=42 crash_after=42 single_local_commit=1 local_commit_dedup_recovered=6 reconciled_or_unknown=1 no_blind_resend=1 duplicate_retry_deduped=1 partition=simulated_software service_replacement=1 reboot=simulated_software cancellation_propagated=1 history_redacted=1 physical_power=simulated_software physical_network=simulated_software failures=0`.
- `python3 -B -m unittest discover -s verify/workflows/tests -v` runs the unittest suite
  including negative controls for tampered hashes, non-allowlisted secret details, illegal
  dispatch from `UNKNOWN`, local/remote conflicts, and torn temp writes.
- `./build/verify.py verify-life --out-dir target/verify-out/LIFE` runs the pin-gated LIFE
  verification suite (integration wiring in the root verifier).
- Physical power/network failure qualification remains explicitly unverified and simulated.

## Migration Trigger

If later AuxOS services own persistent task graphs/effect workflows: port the same
transition tables, idempotency ledgers, `UNKNOWN` reconciliation rule, atomic persistence,
causal-history redaction checks, and exhaustive fault-seed harness to the service, replace
the Python simulator adapter while preserving the drill marker and coverage, and retain the
harness as regression coverage. Independent clean-revision verification must record any
ledger pass; this harness does not alter `planning/`.
