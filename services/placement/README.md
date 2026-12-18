# AuxOS Release 3 — Deterministic Placement Service (`services/placement`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, zero external dependencies (and no
workspace crate dependencies) implementing task **PLACE**: select engine, precision, batch size,
and cache residency under deadlines, privacy constraints, memory pressure, power limits, and
thermal change.

## Software Scope & Hardware Blockers (read first)

Physical GPU/NPU qualification and real energy measurement are **hardware-blocked** in this
environment: there is no qualified GPU/NPU runtime, driver stack, thermal/power sensor bus, or
energy counter to measure. The implementation is a real deterministic placement optimizer and
state model over **software fixture engine models**:

- Every built-in engine is a fixture (`simulated = true`, `hardware_qualified = false`).
- All latency, power, and energy numbers are **modeled estimates** (`metric_provenance =
  "simulated_fixture_model"`), not measured hardware results.
- `SuiteReport.hardware_qualification == "blocked"` and `SuiteReport.hardware_qualified == false`.
- No result in this crate claims physical GPU/NPU qualification, physical interaction latency, or
  measured joules. The frozen-suite targets are software-model acceptance checks; they must be
  rerun on qualified hardware before making physical claims.

## Engine Fixture Table

Private deterministic engine parameters (the optimizer and public API only expose placement
results and explicit rejection reasons):

| Engine | Class | Precisions (supported / paired-quant-evaluated) | Max batch | Base weights | Cold load | Power base + batch | Link latency |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ENGINE_LOCAL_CPU` (0) | LocalCpu | Int8 ✓/✓, Int4 ✓/✓ (no Fp16) | 2 | 6 MiB | 4,000 µs / 4,000 µJ | 7,000 + 500 mW | 0 |
| `ENGINE_LOCAL_GPU` (1) | LocalGpu | Fp16 ✓/✓, Int8 ✓/✓, Int4 ✓/✗ | 4 | 12 MiB | 6,000 µs / 12,000 µJ | 16,000 + 1,000 mW | 0 |
| `ENGINE_LOCAL_NPU` (2) | LocalNpu | Int8 ✓/✓, Int4 ✓/✗ (no Fp16) | 4 | 5 MiB | 2,500 µs / 5,000 µJ | 4,500 + 300 mW | 0 |
| `ENGINE_REMOTE_CLOUD` (3) | RemoteCloud | Fp16 ✓/✓ (no resident cache) | 4 | 0 (remote) | 0 | 1,500 + 100 mW | 35,000 µs / 6,000 µJ |

Precision factors: quality `{Fp16: 9,950 bps, Int8: 9,890 bps, Int4: 9,730 bps}`, latency
`{1.20, 1.00, 0.82}`, energy `{1.40, 1.00, 0.78}`, weight bytes `{1.00, 0.625, 0.375}` of base.
Model latency = batches × throttled per-batch latency + cold-load latency + link latency. Model
energy = batches × throttled per-batch energy (25% extra per additional batch item) + cold-load
energy + link energy. Batch candidates are `{1, 2, 4}`. Unsupported precision, unevaluated
quantization (`GPU/NPU Int4`), and quality-floor misses are explicit rejections.

## API

`PlacementService::new(PlacementConfig)` validates `0 < reserve < total` (`DEFAULT_CONFIG` is
64 MiB total / 4 MiB reserve; a tiny 64 KiB / 4 KiB config is used by the cloud-grant contract).

- `plan(&Job) -> Result<PlanOutcome, PlacementError>`: enumerates all 108 candidates
  (4 engines × 3 precisions × 3 batches × 3 residencies) and returns `Selected(Selection)` or
  `Wait(AdmissionDenial)`. Every infeasible candidate accumulates a `Rejections` bitmask; denials
  report per-reason `RejectionCounts`, `candidates_evaluated`, `cloud_withheld`, and labels.
  Interactive jobs rank by lowest latency then energy; batch-compute jobs rank by lowest energy
  then latency; ties break deterministically by `(engine, precision, batch, residency)` with
  `Pinned < Warm < Cold`.
- `evaluate(&Job, Placement) -> Result<CandidateEvaluation, PlacementError>`: evaluates one
  placement with its exact rejection reasons, modeled metrics, memory peak, evictions, and cloud
  grant id (unknown engines return `UnknownEngine`, invalid jobs `InvalidJob`).
- `reevaluate(job, previous, ChangeTrigger) -> Result<Reevaluation, PlacementError>`: re-plans
  after `set_thermal`, `set_power`, or `set_external_memory_used` and reports the new outcome and
  whether the placement/admission changed.
- `execute` / `execute_with_checkpoints` / `execute_placement`: simulate execution with
  cancellation checkpoints (`BeforeLoad`, `AfterLoad`, `AfterBatch { completed, total }`,
  `BeforeCommit`). Cancellation releases transient memory, stores no partial cache, and records
  failed-attempt energy (cold load, transfer, completed-batch compute).
- `register_grant` / `revoke_grant` / `grant_remaining`: manage separate `DataReleaseGrant`
  entries bound to `(job_id, privacy_domain, privacy)`, with usage limit and revocation.
- `set_external_memory_used`, `set_power`, `set_thermal`, `pressure`, `thermal_band`,
  `power_budget_mw`, `memory_usage`, `cache_count`, `is_cached`, `ledger`, `verify_invariants`.
- `frozen_suite()`, `frozen_suite_sha256()`, `frozen_suite_digest_hex()`,
  `run_frozen_suite(&PlacementConfig) -> Result<SuiteReport, PlacementError>`.

## Invariants & Admission Reasoning

- **Job bounds**: `items ∈ 1..=64`, `steps ∈ 1..=64`, `deadline_us > 0`,
  `quality_floor_bps <= 10,000`, `privacy_domain != 0`; otherwise `InvalidJob`.
- **Deadline/display protection**: a candidate is feasible only if modeled latency ≤
  `job.deadline_us`. If no candidate is feasible, the result is `Wait` (queue/reduce work), never a
  silently late execution. The intentional frozen-suite Critical-thermal interactive case queues
  rather than violating the 25 ms interaction budget.
- **Precision/quality**: precision must be engine-supported, quantization must have paired
  evaluation evidence, and modeled quality must meet the job floor.
- **Memory**: total/reserve accounting uses `usable = total - reserve`. Pressure is derived from
  `(external + resident caches) / usable`: `Normal <= 60%`, `Elevated <= 80%`, `High <= 92%`,
  `Critical > 92%`. External memory may use at most `total - reserve` and is never evicted.
  Caches are reclaimable: `plan` computes deterministic evictions (warm entries before pinned,
  oldest `last_used_tick` first, then key order) to fit workspace + weights while preserving the
  reserve and, for a cache hit, keeping the in-use entry. If no eviction makes the placement fit,
  the candidate is rejected with `MemoryCapacity`. At most 8 resident caches are kept; a new
  resident insertion evicts the LRU entry when full. Resident caches may temporarily overcommit
  addressable memory after an external-memory increase; the next admitted placement's eviction
  plan restores settled capacity, and `verify_invariants` is defined for settled state (after
  execution).
- **Pressure residency limits**: `Pinned` is rejected at High/Critical pressure; `Warm` is
  rejected at Critical; batch caps are `{Normal: 4, Elevated: 2, High: 2, Critical: 1}`.
- **Privacy**: cache keys include `(engine, precision, privacy_domain, privacy_class)`; caches
  never hit across domains or privacy classes. `CacheRule::Ephemeral` allows only `Cold`
  residency (`PrivacyDenied` for Pinned/Warm). Remote cloud has no local resident cache
  (`ResidencyUnsupported`); cloud use requires a separate registered grant matching exact
  `job_id`, `privacy_domain`, and `privacy` with remaining uses and not revoked. Without a valid
  grant, cloud candidates are rejected with `CloudGrantRequired` and denials set
  `cloud_withheld = true`; local failures never fall back to cloud. An admitted cloud execution
  consumes one grant use even if later cancelled.
- **Thermal**: band derived from temperature: `<65°C` Nominal, `<80°C` Warm, `<90°C` Hot, `>=90°C`
  Critical; validated input range `-40..=150°C`. Local latency factors `{1.0, 1.1, 1.5, 2.5}`,
  energy factors `{1.0, 1.02, 1.15, 1.30}`, thermal batch caps `{4, 4, 2, 1}`, and Critical
  rejects local GPU/NPU with `ThermalLimit` (CPU remains throttled; cloud is unaffected by local
  throttling).
- **Power**: effective budget = `min(base, thermal power cap)` where AC = 65 W (20 W saver),
  battery = 35 W (<20% battery = 18 W, saver caps at 12 W) and thermal caps are
  `{65, 45, 24, 9} W`. Candidates drawing more than the effective budget are rejected with
  `PowerLimit`. Zero counters are never inferred: fixture metrics are always modeled and labeled.
- **Execution/ledger**: evictions and cloud grant consumption apply before load; transient memory
  is reserved before load and released on completion or cancellation. Cancellation never inserts
  or updates returned cache residency. `LedgerSummary` includes cold-load count/µs/µJ, successful
  energy, failed-attempt count and energy split into cold-load/compute/transfer, and total energy
  (`success + failed`), plus `peak_latency_us` and `cloud_executions`.
- **`verify_invariants`**: checks transient usage is zero, external memory plus reserve fits
  capacity, settled external + resident caches + reserve fits capacity, resident cache entries
  are nonzero and unique, and ledger equations reconcile (`admitted = completed + cancelled`,
  `failed_attempts = cancelled`, failed energy = cold + compute + transfer, total = success +
  failed, failed cold-load energy <= total cold-load energy).

## Frozen Suite (v1)

`frozen_suite()` is a fixed 14-case mixed interactive/compute suite; its canonical SHA-256 is
pinned in the contract test:

```
bde9d1cce4a4e642fddee5bfe658bbb568e4b89ed2ef2af0a9a7a99e9f00a2b3
```

Targets (software-model acceptance proxies for the roadmap's interaction/compute goals):

| Target | Requirement | Observed (simulated) | Met |
| --- | --- | --- | --- |
| Interaction p95 latency | ≤ 25,000 µs (roadmap 25 ms target proxy) | 13,050 µs over 5 completed interactive cases (1 expected queue) | yes |
| Compute energy improvement | ≥ 20% (2,000 bps) lower median µJ per accepted result than the best feasible fixed placement | 3,892 bps (38.92%) lower: 5,405 vs 8,850 µJ/result | yes |
| Quality | Within 1 percentage point (≤ 100 bps) of fixed baseline | adaptive 9,890 bps vs baseline 9,890 bps, delta 0 bps | yes |
| Failed-attempt + cold-load energy included | Cold loads and failed attempts in ledger and per-case energy | 7 cold loads / 35,000 µJ cold-load energy; 1 failed attempt / 5,000 µJ failed-attempt energy (cold load) all included in 345,780 µJ total | yes |
| No unapproved cloud fallback | Zero cloud executions without matching grant; denied cloud candidates withheld | 0 cloud fallbacks; 1 admission denial with cloud withheld; 0 cloud executions | yes |
| Admission | Expected impossible Critical-thermal interactive case queues rather than misses deadline | 1 denied case (case 6), cloud withheld | yes |

The best feasible fixed placement is found by deterministic search over all local engines,
precisions, batches `{1,2,4}`, and residencies `{Pinned, Warm, Cold}` on the same suite/model:
`NPU Int8 batch=1 Cold` (median 8,850 µJ/result, mean quality 9,890 bps, 13 completed cases,
14 cold loads, 5,000 µJ failed-attempt energy). Adaptive placement retains domain-scoped caches,
batches up to 4, and responds to thermal/power/memory ambients while the fixed policy must stay
feasible across all cases.

Per-case observed distribution (simulated):

| # | Case | Placement (engine/precision/batch/residency) | Status | Latency µs | Energy µJ/result | Cache hit | Evictions |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | interactive_cold_public | NPU/Int8/1/Pinned | Completed | 11,200 | 12,600 | no | 0 |
| 2 | interactive_warm_hit_public | NPU/Int8/1/Pinned | Completed | 8,700 | 7,600 | yes | 0 |
| 3 | interactive_private_domain | NPU/Int8/1/Pinned | Completed | 11,200 | 12,600 | no | 0 |
| 4 | interactive_elevated_pressure | NPU/Int8/1/Pinned | Completed | 8,700 | 7,600 | yes | 0 |
| 5 | interactive_thermal_hot | NPU/Int8/1/Pinned | Completed | 13,050 | 8,740 | yes | 0 |
| 6 | interactive_critical_thermal_queued | — | Denied (cloud withheld) | — | — | — | — |
| 7 | compute_cold_public | NPU/Int8/4/Pinned | Completed | 20,800 | 3,875 | no | 0 |
| 8 | compute_warm_hit_public | NPU/Int8/4/Pinned | Completed | 18,300 | 3,250 | yes | 0 |
| 9 | compute_warm_hit_public_repeat | NPU/Int8/4/Pinned | Completed | 18,300 | 3,250 | yes | 0 |
| 10 | compute_thermal_hot | NPU/Int8/2/Pinned | Completed | 53,100 | 5,405 | yes | 0 |
| 11 | compute_low_battery_saver | NPU/Int8/4/Pinned | Completed | 20,800 | 3,875 | no | 0 |
| 12 | compute_high_memory_pressure | NPU/Int8/2/Warm | Completed | 35,400 | 4,700 | yes | 0 |
| 13 | compute_memory_critical | NPU/Int8/1/Cold | Completed | 72,100 | 8,225 | no | 4 |
| 14 | compute_ephemeral_cancel_retry | NPU/Int8/4/Cold | Completed (retry) | 20,800 | 4,500 (incl. 5,000 failed-use) | no | 0 |

Case 14 cancels its first attempt at `AfterLoad` (charging the 5,000 µJ NPU cold load), then
retries and completes 8 items; the failed-attempt energy is included in its per-result energy and
in `adaptive_failed_attempt_energy_uj` / total energy. Adaptive total accepted items = 69; the
`SuiteReport` contains all target, baseline, failure, cloud, and distribution fields.

## Verification

The crate is a workspace member at `services/placement` (the crate itself has no workspace path
dependencies); from the repository root:

```sh
rustfmt --edition 2024 --check services/placement/src/lib.rs services/placement/src/sha256.rs services/placement/tests/placement_contract.rs
cargo +stable clippy -p auxos-placement-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-placement-service --offline --locked -- --nocapture
```

Prints:

```
PLACE_DRILL status=pass_simulated interaction_p95_us=13050 interaction_target_us=25000 compute_improvement_bps=3892 quality_delta_bps=0 cold_loads=7 failed_attempts=1 failed_attempt_energy_uj=5000 cloud_fallbacks=0 cloud_withheld_denials=1 hardware_qualification=blocked
PLACE_SUITE_SHA256=bde9d1cce4a4e642fddee5bfe658bbb568e4b89ed2ef2af0a9a7a99e9f00a2b3
```

Contract tests cover: frozen-suite target/report/digest checks; engine/precision/batch/residency
selection and rejection flags (unsupported precision, unevaluated quantization, quality floor);
High/Critical pressure residency/batch limits and eviction under Critical pressure; warm-before-
pinned LRU eviction and 8-entry cache capacity eviction; thermal and power re-evaluation
(including refusal to run or fall back to cloud); cloud grant denial/registration/consumption/
revocation/exhaustion and grant-table bounds; cancellation at BeforeLoad/AfterLoad/AfterBatch/
BeforeCommit with cold-load and failed-attempt energy accounting; input validation, zero-batch
safety, and ledger/memory invariants; exact pressure threshold boundaries, execution-report
selection parity, ephemeral cache isolation, cancelled cloud grant consumption with transfer
energy, and privacy-domain/privacy-class grant binding; SHA-256 known vectors.

## Temporary Scaffolding / Removal Plan

The fixture engines, modeled latency/energy coefficients, fixed caps (`MAX_RESIDENT_CACHES=8`,
`MAX_GRANTS=4`, `MAX_ITEMS/STEPS=64`), and in-memory simulation state are Release 3 scaffolding
that must be replaced before claiming physical PLACE qualification. Import/load the qualifying
GPU/NPU/CPU device descriptions and real telemetry (`power_mw`, temperature, energy counters,
qualification evidence) into the engine table; require each engine's `hardware_qualified` and
metric provenance to be backed by measured evidence instead of fixture values; retain the
placement selection/rejection/eviction/deadline/thermal/power/grant/ledger APIs and frozen-suite
report schema, but rerun the suite on qualified hardware and update the report with measured
interaction targets, full energy distribution, cold loads, and failed attempts. The cloud
engine stays disabled without separately granted data-release grants; do not replace the
deny-without-grant rule with automatic fallback. Remove fixture/simulation labels only when the
hardware evidence exists.
