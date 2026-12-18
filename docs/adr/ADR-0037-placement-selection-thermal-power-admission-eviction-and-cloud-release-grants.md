# ADR-0037: Deterministic Placement Service — Selection, Thermal/Power Admission, Eviction, and Cloud Release Grants

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `PLACE` (Release 3)
- **Owners**: Adaptive Runtime & Resource Placement

## Problem

PLACE requires selecting engine, precision, batch size, and cache residency under
deadlines, privacy constraints, memory pressure, thermal change, and power limits, with
explicit cloud data-release grants, cancellation/failure energy accounting, and an
acceptance suite checking interaction latency, compute energy improvement, quality, and
admission behavior. No qualified GPU/NPU runtime, thermal/power sensor bus, or energy
counter is available here, so placement must run against clearly labeled fixture engine
models while marking hardware qualification blocked.

## Decision

1. **Fixture engine models and deterministic candidate search (`services/placement`)**:
   - Four fixture engines (`LocalCpu`, `LocalGpu`, `LocalNpu`, `RemoteCloud`) declare
     supported/quantization-evaluated precisions, max batch, weights, cold load, power/link
     coefficients, and `simulated = true` / `hardware_qualified = false`. All latency,
     power, and energy values are modeled estimates with provenance
     `simulated_fixture_model`; suites report `hardware_qualification = "blocked"` and
     `hardware_qualified = false`.
   - `PlacementService::plan` enumerates all 108 candidates (engine x precision x batch x
     residency), accumulates per-candidate rejection reasons, and returns `Selected` or
     explicit `Wait(AdmissionDenial)` (never a silently late execution). Interactive jobs
     rank by lowest latency then energy; batch jobs rank by lowest energy then latency; ties
     break deterministically by candidate tuple (`Pinned < Warm < Cold`).
   - Precision/quality rules reject unsupported precision, unevaluated quantization, and
     quality-floor misses. Deadline admission rejects candidates exceeding `deadline_us`.
2. **Memory pressure, eviction, cache privacy, and residency limits**:
   - Usable memory is total minus reserve; external plus resident usage derives
     `Normal`/`Elevated`/`High`/`Critical` pressure. Pinned is rejected at High/Critical and
     Warm at Critical; batch caps tighten with pressure (`4/2/2/1`).
   - Caches are reclaimable via deterministic eviction (warm before pinned, oldest
     `last_used_tick` then key order) while preserving the reserve and in-use hit; at most
     eight resident caches evict LRU on insertion. Cache keys include engine, precision,
     privacy domain, and privacy class so caches never cross domains/classes;
     `CacheRule::Ephemeral` permits only Cold residency. Remote cloud has no resident cache.
   - Admission requires a separate registered `DataReleaseGrant` matching exact
     `(job_id, privacy_domain, privacy)` with remaining uses and not revoked; without it
     cloud candidates fail `CloudGrantRequired` and denials report `cloud_withheld`. Local
     failures never fall back to cloud; an admitted cloud execution consumes one use even if
     later cancelled.
3. **Thermal/power re-evaluation, execution, cancellation, and ledger**:
   - `reevaluate` replans after thermal, power, or external-memory changes and reports
     selection/admission changes. Thermal bands (Nominal/Warm/Hot/Critical) throttle local
     latency/energy, tighten batch caps, and reject local GPU/NPU at Critical
     (`ThermalLimit`). Effective power budget is the minimum of base mode (AC/battery/saver)
     and thermal cap; candidates above it fail `PowerLimit`.
   - `execute*` simulates cancellation checkpoints (`BeforeLoad`, `AfterLoad`,
     `AfterBatch`, `BeforeCommit`). Eviction and grant consumption apply before load;
     transient memory is reserved then released on success/cancel; cancellation never
     stores or updates partial cache residency and records failed-attempt energy (cold load,
     transfer, completed-batch compute). Ledger summary includes cold loads, success/failed
     energy, total energy, peak latency, cloud executions, and reconciles
     admitted/completed/cancelled and energy equations in `verify_invariants`.
4. **Frozen suite and explicit hardware blockers**:
   - A fixed 14-case interactive/compute suite checks interaction p95 ≤ 25 ms modeled,
     compute energy improvement ≥ 20% versus best feasible fixed placement (observed
     38.92%), quality within 100 bps, inclusion of cold-load/failed-attempt energy, zero
     unapproved cloud fallback, and queuing of an impossible Critical-thermal case; the
     canonical suite SHA-256 is pinned to
     `bde9d1cce4a4e642fddee5bfe658bbb568e4b89ed2ef2af0a9a7a99e9f00a2b3`.
   - **Physical blockers**: no qualified GPU/NPU runtime or driver stack, no thermal/power
     sensor bus or energy counter, all engine/latency/power/energy numbers modeled. Frozen
     suite targets are software-model acceptance checks, not measured hardware results;
     physical placement/energy/thermal qualification remains blocked.

## Rejected Alternatives

- **Silently running past deadline or falling back to cloud when local fails**: Rejected;
  infeasible candidates return `Wait`, and cloud admission requires an exact unrevoked
  grant with remaining uses.
- **Cross-domain/class cache reuse or caching cancelled work**: Rejected; caches key on
  domain/privacy class, ephemeral allows only Cold, and cancellation never inserts partial
  cache entries.
- **Ignoring memory pressure/thermal/power ambients**: Rejected; pressure residency/batch
  limits, eviction, thermal throttling/rejections, and effective power budgets feed both
  initial admission and reevaluation.
- **Excluding failed attempts/cold loads from energy accounting**: Rejected; cancellation
  and cold-load energy are tracked in the ledger and frozen report totals.
- **Presenting modeled fixture metrics as hardware qualification**: Rejected; every fixture
  model and report labels simulated provenance and blocked hardware qualification.

## Invariant

- Candidate enumeration is deterministic and bounded; jobs stay within fixed item/step
  bounds; selection/admission never exceeds deadline, precision/quality, memory/reserve,
  pressure/residency, thermal, power, privacy/cache, or cloud-grant constraints.
- Memory arithmetic preserves reserve and external memory; settled external + resident
  caches + reserve fits capacity; evictions precede load and release transient memory on
  completion/cancellation.
- Ledger reconciles (`admitted = completed + cancelled`, `failed_attempts = cancelled`,
  failed energy = cold + compute + transfer, total = success + failed); cloud grants are
  consumed only for admitted cloud executions and never bypassed.

## Verification Method

- `cargo +stable fmt --check` (or `rustfmt --edition 2024 --check`),
  `cargo +stable clippy -p auxos-placement-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-placement-service --offline --locked -- --nocapture`
  exercise frozen-suite digest/targets, selection/rejections, pressure/eviction/LRU,
  thermal/power reevaluation, grant/revocation/exhaustion, cancellation energy, input/bounds,
  and ledger invariants, printing
  `PLACE_DRILL status=pass_simulated interaction_p95_us=13050 interaction_target_us=25000 compute_improvement_bps=3892 quality_delta_bps=0 cold_loads=7 failed_attempts=1 failed_attempt_energy_uj=5000 cloud_fallbacks=0 cloud_withheld_denials=1 hardware_qualification=blocked`
  and `PLACE_SUITE_SHA256=bde9d1cce4a4e642fddee5bfe658bbb568e4b89ed2ef2af0a9a7a99e9f00a2b3`.
- `./build/verify.py verify-place --out-dir target/verify-out/PLACE` runs the pin-gated
  PLACE verification suite (integration wiring in the root verifier).
- Physical GPU/NPU/energy/thermal qualification remains blocked and unverified.

## Migration Trigger

When qualified hardware and real telemetry are available: import measured engine
descriptions (`hardware_qualified`, `power_mw`, temperature, energy counters, evidence)
into the engine table; rerun the frozen suite and update reports with measured interaction
targets, energy distributions, cold loads, and failed attempts; preserve selection/
rejection/eviction/deadline/thermal/power/grant/ledger/API contracts and the deny-without-
grant cloud rule (never replace it with automatic fallback). Remove fixture/simulation
labels only when physical evidence exists.
