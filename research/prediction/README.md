# FORK — Counterfactual OS snapshot-forking drill

**Prediction scope: `prediction_scope=simulated_benchmark`.**

This directory implements roadmap task **FORK** (Release 5, suggested path
`research/prediction`): fork isolated workload snapshots to compare candidate
scheduler, model, and desktop revisions without real external effects, and test
whether a fitted predictor can predict the direction of the primary metric
change on 20 held-out comparisons.

> **Scope statement.** All metrics in this directory are produced by
> deterministic Python micro-simulations over synthetic workloads and simulated
> "withheld" hardware profiles. They are **not** measurements from production
> hardware, real devices, or real workloads. `pass_simulated` means only that
> the declared simulated-benchmark protocol met its threshold; it does not imply
> real production performance.

## Actual result

The fixed evaluation set was generated with seed `20261218` and evaluated with
the checked-in code (Python stdlib only):

```text
FORK_DRILL status=pass_simulated prediction_scope=simulated_benchmark heldout=20 correct=18/20 threshold=16 errors=2 interval_coverage=19/20 interval_level=0.90
```

- **Accuracy:** 18/20 correct directions (90.0%), meeting the required ≥16/20.
- **Uncertainty:** nominal 90% prediction intervals covered 19/20 actual log
  ratios (95.0% observed coverage); mean sigma 0.0395, max sigma 0.1200.
- **All direction errors (2):**
  - `heldout-scheduler-02`: predicted `increase` (+0.354%), actual `decrease`
    (-0.177%); predicted log ratio +0.00353 vs actual -0.00177; sigma 0.00527;
    90% interval [-0.00514, +0.01221].
  - `heldout-scheduler-05`: predicted `decrease` (-0.041%), actual `increase`
    (+0.323%); predicted log ratio -0.00041 vs actual +0.00323; sigma 0.00330;
    90% interval [-0.00584, +0.00501].
  Both errors are tiny near-zero-effect comparisons with low confidence
  (0.75 and 0.55 respectively). Both actual values were inside their 90%
  intervals.
- **Uncertainty interval miss (1):** `heldout-desktop-03` predicted a -34.46%
  change (log ratio -0.4226, sigma 0.0626, 90% interval
  [-0.5255, -0.3197]); measured change was -26.47% (log ratio -0.3075), just
  above the interval's upper bound. Direction was correctly predicted
  (`decrease`).
- **Harness checks in the report:** 20 distinct immutable snapshots verified,
  all baseline/candidate fork IDs distinct, 40 external effect attempts blocked
  (one per fork, two per comparison), only recorded external operation
  `runtime.calibration` replayed once per fork.
- **Evidence:** `evidence/fork_drill_report.json` (full per-comparison metrics,
  uncertainty, errors, interval misses) and `evidence/fork_drill.log`.

The summary line above is produced verbatim by `evaluate.py`; the status is
computed from the measured correct count, not hardcoded (a test verifies the
`fail_simulated` path when truth directions are flipped).

## What is implemented

| File | Purpose |
| --- | --- |
| `fork_harness.py` | Content-addressed immutable `SnapshotStore`, recursive frozen payload view, SHA-256 snapshot IDs, `ForkManager` with unique fork IDs, isolated `ForkMachine` replay logs and blocked-effect ledgers. External reads replay only recorded responses; unrecorded calls fail closed; effect attempts are always suppressed and recorded. No network, filesystem-write, or process-spawn code. |
| `simulator.py` | Deterministic simulated benchmarks for three revision kinds: scheduler (`p50_scheduling_latency_ms`), model (`p50_request_latency_ms`), desktop (`p95_frame_latency_ms`). Lower is better. Each run replays `runtime.calibration` and attempts one `telemetry.metrics.publish` effect that is blocked. |
| `model.py` | Per-kind cost-sensitivity feature extraction from comparison inputs, ridge regression, 200-resample deterministic bootstrap for parameter uncertainty plus training residual sigma, 90% prediction interval, direction probability/confidence. |
| `dataset.py` | Manifest SHA-256 verification, split loading/validation, held-out label rejection, split-separation checks (comparison IDs, snapshots, hardware profiles, revisions), input projection that removes any label fields. |
| `tools/generate_dataset.py` | Deterministically generates the fixed 72 train / 20 held-out comparisons from seed `20261218`; trains labels by running snapshots through the fork harness; writes held-out inputs with **no** observed outcomes. |
| `evaluate.py` | Fits on training only, predicts all 20 held-out inputs **before** running the held-out oracle, runs the oracle through fresh isolated forks, compares directions, reports uncertainty/errors/interval misses, and prints the `FORK_DRILL` line. |
| `datasets/` | Fixed `train_comparisons.json`, `heldout_comparisons.json`, `manifest.json` (seed, counts, threshold, SHA-256 digests, split contract). |
| `evidence/` | Raw deterministic report JSON and summary/error log from the checked-in evaluation. |
| `tests/` | 22 unittest cases covering immutability, payload/canonical-byte tamper rejection, fork isolation, effect blocking, deterministic simulation, fixed dataset/manifest integrity, generator reproducibility, prediction determinism, holdout separation, uncertainty/reporting, and honest fail status. |

No third-party packages are used; Python 3.10+ standard library only. Run tests
with `python3 -B` to avoid bytecode files.

## Protocol

1. **Snapshot.** Each comparison declares a snapshot containing a synthetic
   workload, simulated hardware profile, and recorded external responses.
   `SnapshotStore.seal()` canonicalizes JSON, computes the snapshot ID as
   SHA-256 of the canonical bytes, and stores a recursively frozen payload.
   Re-sealing identical content returns the same ID; any tampering or
   unregistered snapshot fails verification.
2. **Fork.** For each comparison, `ForkManager.fork()` creates separate
   baseline and candidate `ForkMachine` instances from the **same** snapshot,
   with distinct deterministic fork IDs and independent replay counters,
   blocked-effect ledgers, and frozen revision declarations.
3. **Run candidates without external effects.** `run_benchmark()` reads only the
   forked snapshot and revision. It replays recorded `runtime.calibration` from
   the snapshot; a missing record raises `UnrecordedExternalCall`. It attempts
   `telemetry.metrics.publish`, which is always suppressed and recorded
   (`attempt_effect()` returns `False` and never invokes external code). The
   snapshot is verified after execution.
4. **Candidate revision metrics.** The simulator evaluates declared scheduler,
   model, or desktop revision parameters against the snapshot's workload and
   simulated hardware and returns a positive primary latency metric. The
   direction of change is the sign of
   `log(candidate_metric / baseline_metric)` for lower-is-better metrics:
   `decrease` is an improvement, `increase` is a regression.
5. **Fixed split.** `tools/generate_dataset.py` creates 72 training comparisons
   (24 per kind) and 20 held-out comparisons (7 scheduler, 7 model, 6 desktop).
   Training comparisons include measured simulated outcomes. Held-out
   comparisons contain only inputs and no observed metrics. Held-out comparison
   IDs, snapshot IDs, revision IDs, and hardware profile IDs are disjoint from
   training, and each held-out profile is withheld from training.
6. **Predict before truth.** `evaluate.py` fits `ForkPredictor` on training
   comparisons only, projects held-out comparisons to inputs (dropping any
   `observed` key; the evaluator also rejects held-out entries that contain one),
   and computes all predictions before calling `measure_holdout()`. A test
   patches the oracle to fail if the prediction path calls it.
7. **Evaluate honestly.** Only after predictions are fixed does the oracle run
   the held-out snapshots through fresh forks. Every direction error is reported
   with predicted/actual directions, metric changes, sigma, interval, and
   confidence. Interval misses and coverage are reported separately. Status is
   `pass_simulated` only when `correct >= 16`; otherwise it is `fail_simulated`
   and the CLI exits non-zero.

### Fixed dataset manifest

`datasets/manifest.json` records protocol `fork-drill-v1`, scope
`simulated_benchmark`, seed `20261218`, threshold 16, and SHA-256 hashes:

- `train_comparisons.json`: `8651360d32b8e4463aa4e1ebb3efb97bd8594cc9f0b73fa509b167cf16728791`
- `heldout_comparisons.json`: `e086b8d417a375c4fcc4145bec691e6d224f9366cbcd626c071672941b2ebf0b`

`dataset.load_split()` refuses to load a split whose bytes do not match the
manifest. A test regenerates the dataset into a temporary directory and asserts
byte-for-byte equality with the checked-in files.

## Prediction model and uncertainty

Features are interpretable cost-sensitivity deltas computed **only** from the
comparison inputs (snapshot workload, simulated hardware profile, baseline and
candidate revision declarations). They are separate from the simulator and
never read observed outcomes or held-out metrics:

- **Scheduler (11 features):** cache-affinity benefit scaled by locality/cache
  and I/O mix; quantum log/response and switch-cost deltas; balance wait and
  overhead deltas; hardware core/clock context.
- **Model (11 features):** weight-bit deltas with memory-bandwidth and compute
  normalization and decode share; speculative speed/overhead deltas using
  output fraction; KV-retention memory/recompute deltas; fused-kernel deltas.
- **Desktop (11 features):** damage-tracking dirty-work deltas scaled by
  layers/animation/GPU/cache; animation-scale deltas; present-lag and direct
  scanout deltas with window/CPU context.

For each kind, a ridge regression (`lambda = 1.0`) is fit on standardized
training features and training `observed.log_ratio` outcomes. Uncertainty is
explicit: 200 deterministic bootstrap refits (seed-derived) give a bootstrap
standard deviation of the predicted log ratio; that is combined in quadrature
with the training residual standard deviation (with `max(1, n - p - 1)` degrees
of freedom). The reported 90% interval is `point ± 1.64485 * sigma`, and
`probability_decrease` is the normal sign probability; the direction with higher
probability is predicted. The evaluator reports every prediction's sigma,
interval, confidence, and coverage.

## Limits and honest caveats

- **Simulated benchmark only.** Workloads, hardware profiles, and latency
  metrics are deterministic simulations. No physical device, production trace,
  or real service was measured. The withheld hardware profiles are withheld
  *simulated* profiles, not physical hardware. The numbers must not be quoted as
  production performance.
- **Tiny accuracy margin context.** The pass threshold is 16/20 and this run got
  18/20. Both errors are sub-0.4% effect comparisons with near-zero predicted
  effect and low confidence; the simulator's deterministic noise amplitude is
  ±0.4%, so such tiny comparisons are inherently hard to classify. Changing the
  model, dataset generator, or simulator requires regenerating the fixed manifest
  and re-evaluating rather than editing labels.
- **Modeling assumptions.** The feature set encodes domain cost sensitivities
  related to the simulated benchmarks; this is a mechanistic-plus-statistical
  predictor, not an independent physical theory. Held-out generalization is
  across withheld simulated hardware profiles from the same synthetic ranges.
  Linear features can miss nonlinear thresholds and cross-term interactions, as
  seen in the `heldout-desktop-03` interval miss. The bootstrap intervals assume
  approximately normal errors and residual variance estimated from 24 training
  comparisons per kind.
- **Limited external replayed behavior.** The snapshot replay fixture contains
  only `runtime.calibration`; the protocol records a side-effect attempt per
  fork and blocks it, but it does not exercise a rich recorded-response corpus.
  No real network or filesystem side effects occur by construction.
- **Metric scope.** Only direction of the declared latency metric is evaluated;
  quality tradeoffs (for example quantization quality or animation fidelity), raw
  absolute accuracy, and cross-device transfer are out of scope for this drill.
- **No production integration.** This is research evidence under
  `research/prediction/`; no kernel, service, build graph, or shared repository
  file depends on it.

## Reproduction

From the repository root:

```sh
# Regenerate fixed dataset (should reproduce checked-in bytes and manifest)
python3 -B research/prediction/tools/generate_dataset.py

# Run held-out evaluation and print FORK_DRILL line (exit 0 on pass_simulated)
python3 -B research/prediction/evaluate.py

# Rewrite deterministic evidence files under research/prediction/evidence/
python3 -B research/prediction/evaluate.py --write-evidence

# Run all isolated tests
python3 -B -m unittest discover -s research/prediction/tests -v
```

Requirements: Python 3.10+ with standard library only; no Rust changes and no
external dependencies. The worktree commit contains only `research/prediction/`.

## Removal plan

This drill is self-contained research scaffolding with no production build
participation and no shared-file edits.

1. Delete the directory: `rm -rf research/prediction` (datasets, evidence,
   simulator harness, predictor, tests, and tools are all inside it).
2. Remove any external ledger, CI, or documentation reference to
   `FORK_DRILL`, `research/prediction`, or protocol `fork-drill-v1` (none are
   required by tracked code in this directory).
3. No schema, service, storage, kernel, or network migration is needed; there
   are no temporary files written outside `research/prediction/` (generated
   bytecode is prevented with `python3 -B` and ignored by `.gitignore`).
4. If the research is promoted later, replace the simulated oracle with
   independently verified hardware/workload traces, relabel the scope away from
   `simulated_benchmark`, regenerate the fixed manifest, and obtain independent
   evaluation before claiming any non-simulated pass.
