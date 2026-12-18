# ADR-0059: FORK Counterfactual Snapshot Forking and Held-Out Prediction — Simulated Benchmark, Immutable Forks, and Scope Limits

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `FORK` (Release 5)
- **Owners**: Research & Experimental Systems Engineering

## Problem

FORK requires forking isolated workload snapshots to compare candidate scheduler, model,
and desktop revisions without external side effects, then testing whether a fitted
predictor can predict the direction of the primary metric change on 20 held-out
comparisons using uncertainty reporting. No production hardware traces, real workloads,
live external services, or withheld physical hardware exist, so the entire exercise must
be a deterministic Python micro-simulation over synthetic immutable snapshots with an
explicit `simulated_benchmark` scope and honest limits.

## Decision

1. **Immutable snapshot/fork harness (`research/prediction/fork_harness.py`)**:
   - Stdlib-only Python 3.10+ research prototype (no Rust changes, no shared build graph).
     `SnapshotStore.seal()` canonicalizes JSON (sorted keys, compact separators),
     computes snapshot IDs as SHA-256 of canonical bytes, freezes payloads recursively,
     and returns identical IDs for identical content; tampering or unregistered IDs fail.
   - `ForkManager.fork()` creates distinct baseline/candidate `ForkMachine` instances
     with unique fork IDs from the same sealed snapshot, independent replay counters,
     blocked-effect ledgers, and frozen revision declarations. `ForkMachine` replays
     only recorded external responses (`runtime.calibration`, once per fork); any
     unrecorded external call raises `UnrecordedExternalCall`. External side effects such
     as `telemetry.metrics.publish` are always suppressed and recorded (no network,
     filesystem-write, or process-spawn code); the drill records 40 blocked attempts
     (one effect attempt per fork, two per comparison) and verifies snapshot integrity
     after execution.
2. **Simulated benchmarks and fixed dataset split (`simulator.py`, `dataset.py`, `tools/`)**:
   - Deterministic micro-simulators cover three revision kinds and positive primary
     latency metrics: scheduler (`p50_scheduling_latency_ms`), model
     (`p50_request_latency_ms`), desktop (`p95_frame_latency_ms`), lower-is-better;
     direction is the sign of `log(candidate_metric / baseline_metric)`.
   - `tools/generate_dataset.py` reproduces the fixed split from seed `20261218`:
     72 training comparisons (24 per kind) and 20 held-out comparisons (7 scheduler,
     7 model, 6 desktop). Held-out inputs contain no observed outcomes; held-out IDs,
     snapshot IDs, revisions, and withheld simulated hardware profiles are disjoint from
     training. `datasets/manifest.json` pins protocol `fork-drill-v1`, scope
     `simulated_benchmark`, threshold 16, seed, counts, split contract, and SHA-256
     digests: train `8651360d32b8e4463aa4e1ebb3efb97bd8594cc9f0b73fa509b167cf16728791`,
     held-out `e086b8d417a375c4fcc4145bec691e6d224f9366cbcd626c071672941b2ebf0b`.
     `dataset.load_split()` refuses mismatched bytes and rejects held-out labels.
3. **Predictor, evaluation, and deterministic evidence (`model.py`, `evaluate.py`)**:
   - Cost-sensitivity features (11 per kind, derived only from comparison inputs and
     never observed outcomes) cover scheduler cache/quantum/balancing, model
     weight/decode/speculation/KV/fusion, and desktop damage/animation/present-lag/
     scanout terms. Per-kind ridge regression (`lambda = 1.0`) is fit on standardized
     training features; uncertainty combines 200 deterministic bootstrap refits with
     training residual standard deviation; 90% intervals use `point ± 1.64485 * sigma`
     and direction is the higher normal sign probability.
   - `evaluate.py` fits on training only and predicts all 20 held-out inputs **before**
     the held-out oracle runs; only then does it run the oracle through fresh isolated
     forks and compare directions, reporting all errors with predicted/actual
     directions, metric changes, sigma, intervals, and confidence, plus interval misses
     and coverage. Tests patch the oracle to fail if called during prediction.
   - Checked-in deterministic result:
     `FORK_DRILL status=pass_simulated prediction_scope=simulated_benchmark heldout=20 correct=18/20 threshold=16 errors=2 interval_coverage=19/20 interval_level=0.90`.
     Errors are near-zero-effect comparisons `heldout-scheduler-02` (predicted increase
     +0.354%, actual decrease -0.177%) and `heldout-scheduler-05` (predicted decrease
     -0.041%, actual increase +0.323%); one interval miss `heldout-desktop-03` (predicted
     -34.46%, actual -26.47%, just above upper bound). Mean sigma 0.0395, max 0.1200.
     Evidence is written under `research/prediction/evidence/`.
4. **Explicit software/simulation/physical blockers**:
   - **Simulation**: workloads, hardware profiles, revision parameters, latency metrics,
     and withheld profiles are deterministic micro-simulations, not measurements from
     production hardware, real workloads, or live services. `prediction_scope` is
     always `simulated_benchmark`; `pass_simulated` means only that the simulated
     protocol met its threshold and must not be quoted as production performance.
   - **Statistical/scope limits**: accuracy margin is small (18/20 vs 16 threshold) with
     ±0.4% simulator noise making tiny-effect comparisons hard; features are a
     mechanistic linear model that can miss nonlinear thresholds; bootstrap intervals
     assume approximate normality/residual variance from 24 training cases per kind;
     only direction of one latency metric is evaluated (quality/absolute accuracy/cross-
     device transfer out of scope).
   - **Replay/production limits**: snapshot replay contains only one recorded external
     operation and no rich corpus; no real network/filesystem effects occur by
     construction; no production service/build depends on this directory; there is no
     withheld physical hardware evidence.
   - **Acceptance**: physical/production FORK evidence remains **BLOCKED**; this is
     simulated research evidence only.

## Rejected Alternatives

- **Using real external services or allowing telemetry publication during forks**:
  Rejected; external reads replay only recorded responses and all effect attempts are
  suppressed/recorded; unrecorded calls fail closed.
- **Mutable snapshots, shared fork state, or fork IDs reused across comparisons**:
  Rejected; snapshots are content-addressed/frozen and baseline/candidate forks have
  unique IDs and independent replay/effect ledgers.
- **Fitting on held-out labels or leaking observed metrics into prediction inputs**:
  Rejected; held-out inputs carry no observed outcomes, loader rejects labels, and all
  20 predictions are computed before the oracle runs (verified by tests).
- **Hardcoding the pass/fail marker or hiding errors/interval misses**: Rejected; status
  is computed from correct count (≥16), and every error, interval miss, and coverage
  figure is reported; flipping truths yields `fail_simulated`.
- **Regenerating labels or silently editing the manifest when model/dataset changes**:
  Rejected; fixed manifest hashes are verified and any model/generator change requires
  documented regeneration/re-evaluation.
- **Presenting simulated benchmark accuracy as physical hardware evidence**: Rejected;
  scope labels/simulated caveats are explicit and no ledger pass is claimed.

## Invariant

- Snapshots are immutable/content-addressed with verified hashes; baseline/candidate
  forks are distinct and isolated; recorded external reads replay exactly and every
  unrecorded read/effect attempt fails closed or is suppressed and recorded.
- Dataset split/manifests verify byte-exactly; training and held-out comparisons/hardware
  profiles are disjoint; predictions are fixed before measured outcomes and use only
  inputs/training data; every error and interval miss is reported with uncertainty.
- Gate status is derived from measured correct count (pass only at ≥16/20) and labels
  remain `simulated_benchmark`; deterministic seeds/output produce stable evidence.

## Verification Method

- From the repository root:
  - `python3 -B research/prediction/tools/generate_dataset.py`
  - `python3 -B research/prediction/evaluate.py`
  - `python3 -B research/prediction/evaluate.py --write-evidence`
  - `python3 -B -m unittest discover -s research/prediction/tests -v`
- 21 unittest cases cover immutability, fork isolation, blocked effects, deterministic
  simulation, fixed dataset/manifest integrity, generator reproducibility, prediction
  determinism, held-out separation, uncertainty/reporting, and honest fail status.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-fork`.
- **Blocked**: real hardware/workload traces, withheld physical hardware, and production
  performance evidence are absent; only simulated benchmark protocol coverage passes.

## Migration Trigger

If FORK research is promoted beyond simulation: replace synthetic workloads/hardware
profiles and deterministic latency oracles with independently verified real workload
traces and withheld physical hardware measurements, retain/relabel the immutable
snapshot/fork isolation, effect suppression, pre-registered prediction, uncertainty/
interval and complete error-reporting protocol, regenerate and re-pin the fixed manifest
with a non-simulated scope, and require independent clean-revision evaluation before any
non-simulated pass or evidence-ledger entry. Otherwise delete the self-contained
`research/prediction/` directory and any documentation/protocol references; no schema,
service, build graph, or production migration is required because nothing depends on it.
