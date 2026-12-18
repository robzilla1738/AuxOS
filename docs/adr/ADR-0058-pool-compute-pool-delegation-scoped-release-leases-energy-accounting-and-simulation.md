# ADR-0058: POOL Compute Pool Delegation Research Prototype — Scoped Release, Bounded Leases, Modelled Energy, and Simulation Blockers

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `POOL` (Release 5)
- **Owners**: Research & Distributed Compute Engineering

## Problem

POOL must delegate work to authenticated, permitted remote machines with scoped inputs,
explicit data-release grants, bounded leases with heartbeats/expiry, cancellation and
revocation, result verification/quality checks, and both-end plus transfer energy
accounting that cuts median energy per accepted task by at least 25% versus local-only
execution while maintaining quality. No two physical machines, real network stack,
qualified remote worker runtime, signed hardware identity, or physical energy counters
exist in this environment, so the protocol and a deterministic simulated suite are built
with physical energy and deployment acceptance explicitly blocked.

## Decision

1. **Standalone research crate (`research/compute/`)**:
   - Zero-dependency, `#![forbid(unsafe_code)]`, standalone nested Rust workspace
     (excluded from root workspace; crate sources under `src/`, 20 contract tests)
     implementing a deterministic coordinator (`ComputePool`) and simulated worker
     (`SimulatedWorker`) with bounded tables, checked integer arithmetic, and redacted
     fixture keys (`AuthKey` Debug redaction; zero keys rejected).
   - Workloads declare kind (`BatchCompute`/`Inference`/`Render`/`LocalOnly`), model
     version, abstract work units, output bytes, quality floor bps, deadline, data class
     (`Public < Internal < Private`), and purpose. `scope_inputs` builds a canonical
     package from only explicitly selected, releasable item IDs (ordered, hard 16 MiB
     ceiling, digest bound into grants/requests); unselected items (including
     `LOCAL-ONLY-SECRET-DO-NOT-RELEASE`) never enter packages, signed requests, worker
     storage, or transfers.
2. **Authenticated delegation, explicit grants, leases, cancellation/revocation**:
   - `trust_worker` explicitly enrolls a descriptor with a non-zero pairwise HMAC-SHA256
     fixture key; no auto-discovery. Domain-separated tags
     `auxos.pool.{request,receipt,result,cancel}.v1` authenticate canons of all fields
     (including every scoped input byte) with constant-time comparison; the worker
     rejects replay, wrong domain/key/addressee, tampered MAC, time regression, expired
     lease, duplicate results, and active-job capacity (`MAX_ACTIVE_WORKER_JOBS = 8`).
   - `register_data_release` binds a grant to exact `(grant_id, job_id, worker_id,
     purpose, data_class, scope_digest, max_input_bytes, expires_at_tick, uses)`;
     missing/mismatched/expired/exhausted/revoked grants fail closed with distinct
     errors, and a use is consumed only after receipt verification and lease commit.
     Worker/data-release revocation affects only bound leases, is idempotent, cancels
     active leases with signed notices and failed-attempt energy, and blocks dispatch.
   - `plan_delegation` considers only trusted, permitted, grant-matched workers meeting
     quality/deadline/lease bounds with strictly lower estimated energy than local,
     breaking ties by `(worker_id, grant_id)`, else returns explicit local reasons
     (`NoMatchingGrant`, `NoPermittedWorker`, `DeadlineUnreachable`,
     `NotEnergyBeneficial`, `WorkTooLarge`). `execute_local` enforces the local quality
     floor and deadline and accounts local energy.
   - Leases use the half-open interval `[granted_at, expires_at)` with TTL bounded by
     config, hard cap, job deadline, and grant expiry; completion must be strictly before
     expiry and cover `setup + work_units * ticks_per_unit`. Heartbeats require
     monotonic ticks, non-zero bounded extensions, renewal count below max, and never
     extend the hard cap; expiry transitions once with a signed `LeaseExpired` notice
     and late results never revive. `cancel_lease` before expiry emits a signed cancel
     notice and accounts failed energy; at/after expiry transitions to `Expired`.
   - `complete_job` verifies MAC/binding before state checks; invalid MAC/cross-lease
     mismatch is non-terminal and cannot kill a live lease. Authenticated results require
     an active lease, timing bounds, expected deterministic output digest, quality
     meeting floor and not exceeding trusted worker capability; digest/quality/timing
     failures terminate the lease `Rejected` with failed energy including delivered
     download bytes; duplicates are rejected with no extra energy.
3. **Integer energy ledger and frozen 12-case suite (`suite.rs`)**:
   - All energy is integer microjoules modelled from fixture mW/nJ-per-byte/tick
     coefficients; transfer energy is rounded up independently per endpoint and WAN over
     `upload + download` bytes. Successful delegated energy sums remote compute,
     remote standby (`elapsed_ticks × standby_mw`), local delegation+verify overhead,
     local transfer, remote transfer, and WAN transfer; local-only uses local compute +
     execution overhead; failed attempts charge upload/local transfer/remote transfer/
     WAN plus partial/full worker progress and standby according to elapsed/required
     ticks (and verify+download when a result was delivered). `PoolLedger` reconciles
     accepted/failed attempts, failure causes, component totals, and total energy;
     `verify_invariants` re-derives ledger/grants/leases consistency and fails on any
     mismatch or arithmetic overflow.
   - Frozen declared suite `auxos-pool-frozen-suite-v1` (12 cases: 8 delegated, 4 local;
     case 7 simulates lease expiry/retry with local fallback and 7,918 µJ failed
     attempt) pins suite SHA-256
     `7c76714fd3924aad9e2a75397ddc84a525de6724c9b632eb97fe00863f07151d`.
     Modelled results: median local 32,700 µJ vs delegated 20,962 µJ (estimated 3,589
     bps ≈ 35.89% reduction, target 2,500 bps), transfer bytes 58,368 (37,888 up/20,480
     down), quality maintained (median 9,960 vs 9,920 bps, all floors met), one failed
     attempt accounted.
   - Marker:
     `POOL_DRILL status=pass_simulated estimated_energy_reduction_bps=3589 required_reduction_bps=2500 median_local_energy_uj=32700 median_delegated_energy_uj=20962 quality_maintained=true delegated_tasks=8 local_tasks=4 failed_attempts=1 transfer_bytes=58368 physical_energy=blocked physical_measurement=blocked qualification=simulated suite_sha256=7c76714fd3924aad9e2a75397ddc84a525de6724c9b632eb97fe00863f07151d`.
4. **Explicit software/simulation/physical blockers**:
   - **Simulation**: both workers are in-process `SimulatedWorker` fixtures; authentication
     is pairwise symmetric HMAC fixture keys (not TLS/mTLS/asymmetric hardware
     identity); work units/output digest/quality bps are deterministic fixtures; all
     microjoule values are modelled estimates from fixture coefficients, not sensor/
     RAPL/battery/NIC measurements. Reports always carry `qualification=simulated`,
     `physical_measurement=blocked`, `physical_energy_target_met = None`.
   - **Physical**: no second physical host/remote worker runtime/process isolation,
     real network stack, calibrated energy/power/thermal/NIC counters, real workload
     model execution or independent quality evaluation, or named-suite physical
     measurement exists.
   - **Acceptance**: the physical 25% energy-reduction target is **BLOCKED**; the
     simulated 3,589 bps estimate must never be reported as a physical POOL pass.

## Rejected Alternatives

- **Releasing unselected/local-only inputs or implicit cloud/grant fallback**: Rejected;
  only explicitly selected releasable items enter scoped packages, and missing/mismatched
  grants fail closed without consuming uses.
- **Consuming grant uses before receipt verification/lease commit or trusting worker
  self-reported energy/quality**: Rejected; commit occurs only after verified receipt,
  and energy/quality are independently modeled/checked against declared bounds.
- **Unbounded leases/retries or reviving expired/cancelled/revoked leases on late
  results**: Rejected; leases have hard caps/renewal limits, terminal transitions are
  single and signed, and late/duplicate results are rejected without double accounting.
- **Dropping failed-attempt energy, counting only local compute, or omitting transfer/
  standby/both endpoints**: Rejected; ledger must reconcile every attempt and both ends
  plus WAN transfer bytes.
- **Presenting simulated HMAC/estimate figures as physical deployment/energy evidence**:
  Rejected; reports keep `qualification=simulated` and physical measurement blocked/None.

## Invariant

- Only trusted, enrolled, permitted, non-revoked workers with exact valid grants receive
  scoped inputs; transcript MACs verify before state mutation; capture/replay/tamper/
  time-regression/expired/duplicate cases fail closed.
- Lease TTLs remain bounded by grant/deadline/hard cap with monotonic heartbeats; one
  terminal transition per lease; cancellation/revocation/expiry emit signed notices and
  account failed energy exactly once; accepted/rejected results preserve quality floors
  and output digests.
- Every attempt reconciles through the integer energy ledger with both-end + transfer
  accounting; arithmetic overflow and invariant violations fail closed; reports keep
  physical energy blocked and never claim a physical target.

## Verification Method

- From the repository root:
  - `cargo +stable fmt --manifest-path research/compute/Cargo.toml --all -- --check`
  - `cargo +stable clippy --manifest-path research/compute/Cargo.toml --all-targets --offline --locked -- -D warnings`
  - `cargo +stable test --manifest-path research/compute/Cargo.toml --offline --locked -- --nocapture`
- The 20 contract tests cover suite determinism/pinned SHA-256/medians/totals/drill
  labels, SHA-256/HMAC known vectors and constant-time/redacted keys, scoped input
  selection/digest/secret exclusion/cross-workload rejection, planning/local gates,
  request/receipt auth and grant consumption timing, every grant binding mismatch,
  permissions/capacity/config validation, lease TTL/deadline/heartbeat/expiry/sweep,
  cancellation/revocation isolation and notices, result digest/quality/timing/duplicate
  rejection, worker replay/tamper/wrong-scope tests, and ledger reconciliation.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-pool`.
- **Blocked**: no physical machines, real transport, measured energy, or real workload/
  quality evaluation; physical POOL acceptance is not claimed.

## Migration Trigger

When qualified two-machine hardware, real machine identity/authenticated transport,
sandboxed remote workers, real workloads/quality evaluation, and measured energy
telemetry exist: replace `AuthKey` pairwise fixtures and `SimulatedWorker` with the
supervised remote service using asymmetric/attested identity and authenticated
transport, preserving transcript bindings/constant-time checks/replay windows/redacted
debugging; replace abstract work units/output digest with real selected workloads and
independent quality evaluation; replace fixture energy coefficients with calibrated
measured counters on both endpoints and NIC/WAN transfers, labelling provenance and
keeping unavailable counters unknown/blocked. Rerun the pinned named suite on both arms
and only after independent clean-revision verification of measured median reduction and
quality may physical fields replace blocked placeholders and any ledger pass be
recorded; retain deterministic protocol/ledger tests as regression coverage.
