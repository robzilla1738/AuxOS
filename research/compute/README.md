# AuxOS Release 5 — Compute Pool Research Prototype (`research/compute`)

Deterministic software delegation protocol and state model implementing task **POOL**:
authenticated, permitted remote machines with scoped inputs, explicit data-release grants,
bounded leases with heartbeats and expiry, cancellation/revocation, result verification and
quality checks, and integer energy accounting for **both endpoints and transfers**.

> **Simulation / blocker labels (read first).**
> `physical_measurement=blocked` and `qualification=simulated` for every result in this crate.
> Remote machines are deterministic [`SimulatedWorker`] fixtures, authentication is a pairwise
> HMAC-SHA256 fixture (not TLS/mTLS), and every joule figure is a modeled estimate in
> microjoules (µJ), not a hardware measurement. Physical multi-machine execution and physical
> energy measurement are genuinely **BLOCKED** in this environment: there are no two physical
> machines, real network stack, qualified remote worker runtime, signed hardware identity, or
> energy counters on either end. The frozen suite reports a modeled energy reduction, sets
> `physical_energy_target_met = None`, and **never claims the physical 25% energy pass**. The
> physical POOL acceptance criterion remains unverified until rerun on qualified hardware with
> measured energy on both ends and transfer bytes.

The crate is a standalone, zero-dependency Rust workspace (`${workspace}` in
`research/compute/Cargo.toml`) with `#![forbid(unsafe_code)]`, so it can be verified with
`--manifest-path research/compute/Cargo.toml` without editing the root workspace. Root shared
files were not modified; `research/compute/` is the only owned path.

## API

All public items are re-exported from `src/lib.rs`.

### Types, workloads and scoped inputs (`model.rs`)

- `JobId`, `WorkerId`, `GrantId`, `LeaseId`, `TICK_MS = 1`.
- `DataClass` (`Public < Internal < Private`), `Purpose`, `WorkloadKind`
  (`BatchCompute`, `Inference`, `Render`, `LocalOnly`).
- `InputItem { id, releasable, bytes }`, `WorkloadSpec { kind, model_version, work_units,
  output_bytes, quality_floor_bps, deadline_tick, data_class, purpose }`, `Workload { job_id,
  spec, inputs }`, `validate_workload`.
- `scope_inputs(&Workload, &[u16]) -> Result<ScopedInput, PoolError>` builds a canonical
  selected package (ordered by item id) containing **only** explicitly selected, releasable
  items. It rejects `EmptyInputScope`, `DuplicateInputItem`, `UnknownInputItem`,
  `InputNotReleasable`, and `InputScopeTooLarge` (hard 16 MiB scope ceiling).
- `ScopedInput` exposes `job_id`, `item_ids`, `items`, `digest`, `total_bytes`;
  `compute_scope_digest(job_id, items)` is the canonical SHA-256 bound into grants and requests.
- `compute_workload_digest(job_id, &spec)` binds the declared contract into signed requests;
  `compute_output_digest(workload_digest, input_scope_digest, output_bytes)` is the deterministic
  simulated result-verification digest (fixture integrity oracle, not a real workload).
- `LocalProfile`, `WorkerProfile`, `WorkerPermissions`, `WorkerDescriptor`,
  `fixture_auth_key(label)`, `AuthKey` (debug-redacted pairwise fixture key; zero keys rejected).
- `EnergyBreakdown` (seven energy components + upload/download bytes + checked total),
  `EnergyTotals` (checked accumulator), `PoolConfig` (`fixture_default()` is the declared
  frozen-suite configuration; `validate()` enforces bounded limits).
- `LeaseStatus` (`Active`, `Completed`, `Cancelled`, `Expired`, `Revoked`, `Rejected`),
  `CancelReason`, `LocalReason`.

### Protocol and simulated worker (`protocol.rs`, `auth.rs`, `sha256.rs`)

- `DelegationRequest`, `SignedRequest`, `WorkerReceipt`, `SignedReceipt`, `DelegationResult`,
  `SignedResult`, `CancelNotice`, `SignedCancelNotice`.
- Domain-separated canonical HMAC-SHA256 tags: `request_mac`, `receipt_mac`, `result_mac`,
  `cancel_mac`, constant-time `constant_time_eq`, verified with `hmac_sha256`.
  `sign_result` is the server-side signing helper; tests use it to model a compromised
  authenticated worker and prove output/quality checks still reject it.
- `SimulatedWorker::new(descriptor, auth_key)`, `descriptor()`, `worker_id()`,
  `active_job_count()`, `received_items(lease_id)` (bounded retained job records),
  `receive(&SignedRequest, now_tick)`, `finish(lease_id, now_tick)`,
  `receive_cancel(&SignedCancelNotice)`.
  The worker locally checks MAC, addressee, replay, time ordering, lease bound, scope digest
  recomputation from received bytes, permissions, quality capability, active job capacity
  (`MAX_ACTIVE_WORKER_JOBS = 8`), required compute time before finishing, lease expiry,
  cancellation, and duplicate results.
- `sha256`, `sha256_digest`, `hex_encode` — self-contained SHA-256 and hex helpers.

### Coordinator (`pool.rs`)

- `ComputePool::new(PoolConfig)`
- Enrollment / grants:
  - `trust_worker(WorkerDescriptor, AuthKey)` — explicit enrollment; duplicate or capacity
    denied; no auto-discovery.
  - `register_data_release(DataReleaseGrant, now_tick)` — explicit grant bound to exact
    `(grant_id, job_id, worker_id, purpose, data_class, scope_digest, max_input_bytes,
    expires_at_tick, uses)`.
  - `revoke_worker(worker_id, now_tick) -> RevocationReport` (idempotent),
    `revoke_data_release(grant_id, now_tick) -> GrantRevocationReport` (idempotent).
- Planning / local execution:
  - `plan_delegation(&Workload, &ScopedInput, now_tick) -> DelegationDecision`: considers only
    trusted, non-revoked, permitted workers with a valid matching grant, quality capability,
    bounded lease completion before expiry, and strictly lower estimated delegated energy than
    local-only energy. Picks lowest estimated energy, tie-breaking by `(worker_id, grant_id)`.
    Otherwise returns `LocalOnly { local_energy, reason }` with `LocalReason`
    (`NoMatchingGrant`, `NoPermittedWorker`, `DeadlineUnreachable`, `NotEnergyBeneficial`,
    `WorkTooLarge`).
  - `execute_local(&Workload, now_tick) -> LocalExecution`: enforces local quality floor and
    local deadline; returns local energy, quality and required ticks.
- Delegation / leases:
  - `dispatch(&Workload, &ScopedInput, grant_id, &mut SimulatedWorker, lease_ttl_ticks,
    now_tick) -> DispatchReceipt`: validates workload, scope integrity against the workload
    (rejects forged/cross-workload scope), permissions, grant, capacity and lease bounds; signs
    the request, exchanges it with the worker, verifies the receipt MAC and fields, and only
    then consumes one grant use and commits the lease. Rejections leave grants and lease tables
    untouched (monotonic request/lease IDs are consumed on send attempts).
  - `heartbeat(lease_id, now_tick, extend_ticks) -> LeaseSnapshot`: bounded renewal up to the
    hard expiry cap and renewal limit; expired heartbeat transitions to `Expired` and accounts
    failure.
  - `sweep_expired(now_tick) -> SweepReport`: deterministic expiry sweep returning transitions
    with signed `LeaseExpired` cancel notices and failed energy.
  - `cancel_lease(lease_id, now_tick, CancelReason) -> LeaseTransition`: owner cancellation before
    expiry with signed cancel notice and failed-attempt energy; at/after expiry it transitions to
    `Expired` and returns `LeaseExpired`.
  - `complete_job(&SignedResult, now_tick) -> CompletionReceipt`: MAC, protocol version, lease
    binding, terminal state, timing, expiry, output digest and quality checks; accepted results
    account success energy, authenticated-but-invalid results terminally reject the lease and
    account failed energy (including download bytes when a result was delivered).
- Observability / invariants:
  - `ledger() -> PoolLedger`, `lease(lease_id) -> Option<LeaseSnapshot>`,
    `leases() -> Vec<LeaseSnapshot>`, `active_lease_count()`, `grant(grant_id)`,
    `worker_descriptor(worker_id)`, `is_worker_revoked(worker_id)`,
    `trusted_worker_count()`, `grant_count()`, `config()`.
  - `verify_invariants() -> Result<(), PoolError>` checks uniqueness, capacity, IDs, lease
    bounds, active lease trust/grant liveness, grant-use consumption equal to lease count,
    terminal energy presence/component sums, ledger counters and energy reconciliation.
- `PoolError::code()` gives stable lowercase identifiers; `Display` and `std::error::Error`
  are implemented.

### Frozen suite (`suite.rs`)

- `frozen_suite() -> SuiteDefinition`, `frozen_suite_sha256()`, `frozen_suite_workers()`,
  `frozen_scope_digest(&SuiteCase)`, `verify_scope_digest(&SuiteCase, &digest)`.
- `run_frozen_suite() -> Result<SuiteReport, PoolError>`.
- `SuiteReport { suite_name, suite_version, suite_digest, qualification,
  physical_measurement, physical_energy_target_met, required_energy_reduction_bps,
  estimated_energy_reduction_bps, estimated_energy_target_met, quality_maintained,
  estimated_pass, local_only, delegated, cases }`.
- `Qualification` only represents `Simulated`; `PhysicalMeasurement` only represents `Blocked`;
  `physical_energy_target_met` is always `None`; `drill_line()` prints the deterministic
  `POOL_DRILL status=pass_simulated ... physical_energy=blocked qualification=simulated ...`
  summary.

## Protocol Flow and Invariants

1. **Explicit trust and authentication.** Only workers enrolled with `trust_worker` and a
   non-zero pairwise `AuthKey` can be dispatched to. The coordinator checks its trusted
   descriptor equals the simulating endpoint's descriptor before sending. Request, receipt,
   result and cancel transcripts carry domain separators (`auxos.pool.{request,receipt,result,
   cancel}.v1`) and all fields (including every scoped input byte in requests) under
   HMAC-SHA256; comparisons are constant-time. Keys are redacted from `Debug`. The worker rejects
   replayed request IDs, wrong-domain/tampered MACs, misaddressed requests, and time regressions.
2. **Scoped inputs and explicit data release.** `scope_inputs` copies only selected items whose
   `releasable` flag is true; unselected items (including the suite's
   `LOCAL-ONLY-SECRET-DO-NOT-RELEASE` item) never appear in the package, signed request, worker
   storage or transfers. A grant must match exact job, worker, purpose, data class, canonical
   scope digest, byte ceiling, expiry and remaining uses. There is no implicit or cloud
   fallback release. Missing/mismatched/expired/exhausted/revoked grants fail closed with
   distinct errors. A grant use is consumed only after the worker receipt is verified and the
   lease is committed; failed pre-dispatch checks do not consume a use. Revoking a grant marks
   it revoked and revokes active leases bound to that grant.
3. **Bounded leases, heartbeats and expiry.** Lease TTL is checked (`1..=max_lease_ticks`) and
   effective expiry is bounded by `min(granted + ttl, granted + max_lease_ticks, job.deadline,
   grant.expires_at)`. Completion must be strictly before expiry; a lease that cannot cover
   `setup + work_units * ticks_per_unit` is rejected before input release. Heartbeats require
   monotonic ticks, non-zero extension, bounded extension, and renewal count below
   `max_renewals`; expiry can never be extended past the hard cap, and an extension that would
   not move expiry is rejected without consuming a renewal. Leases are valid on the half-open
   interval `[granted_at, expires_at)`. Expiry transitions once at `expires_at` with signed
   `LeaseExpired` notice; late results never revive a lease.
4. **Cancellation and revocation.** `cancel_lease`, `revoke_worker` and `revoke_data_release`
   transition only `Active` leases, record failed-attempt energy exactly once, and emit signed
   cancel notices the worker verifies before halting the job. Worker revocation affects only
   that worker's leases; data-release revocation affects only leases bound to that grant. Revoked
   workers cannot be dispatched to; results on terminal leases return `LeaseCancelled`,
   `LeaseExpired`, `LeaseRevoked` or `LeaseNotActive` without double-accounting. Time regression
   is rejected before mutation. Revocation operations are idempotent and report
   `already_revoked`.
5. **Result verification and quality.** `complete_job` verifies the MAC before inspecting or
   mutating lease state, then checks request/lease/job/worker/scope/work/output binding. An
   invalid MAC or cross-lease mismatch is non-terminal (a spoofed packet cannot kill a live
   lease). An authenticated result for the lease is checked for lease activity, `finished_at`
   within `[granted, now]` and at/after `granted + required_ticks`, expected deterministic output
   digest, `quality_bps >= quality_floor_bps`, and `quality_bps <=` the trusted worker profile's
   qualified quality. Digest/quality/timing failures terminate the lease as `Rejected` and
   account failed energy including delivered output bytes. Duplicate results are rejected as
   `LeaseNotActive` with no extra energy or acceptance.
6. **Energy accounting and ledger.** Every dispatch attempt is either accepted (`Completed`) or
   failed (`Cancelled`, `Expired`, `Revoked`, `Rejected`). Accepted and failed energy breakdowns
   include both endpoints and transfer bytes as defined below. `PoolLedger` reconciles
   `accepted_results`, `failed_attempts`, each failure cause, component totals, and
   `total_energy = accepted_energy + failed_energy`; `verify_invariants()` re-derives these from
   lease records and grant consumption. Failed attempts are never silently dropped, including
   the frozen suite's expiry/retry case.
7. **Bounded state and fail-closed behavior.** Workers, grants, active leases, total lease
   history, renewal counts, input/output/work limits, worker active jobs and worker job records
   are bounded. All arithmetic is checked and returns `PoolError::ArithmeticOverflow` instead of
   wrapping. Rejected operations do not partially mutate grants or leases (except deducing
   monotonic request/lease IDs on a send attempt so a replayed ID is never reused).

## Energy Accounting Model (Simulated Estimates)

All values are integer microjoules (µJ). One tick is declared to be 1 ms, so for standby draw
in mW:

```
standby_uj = elapsed_ticks × standby_mw      // 1 mW × 1 ms = 1 µJ
```

Transfer energy uses nJ/byte in the profile and rounds **up** independently per endpoint and
WAN component (`nj_to_uj_ceil(bytes, nj_per_byte) = ceil(bytes × nj_per_byte / 1000)`). Both
ends are charged: local endpoint transfer energy, remote worker transfer energy, and WAN transit
energy all apply to `upload_bytes + download_bytes`.

**Local-only attempt**

```
local_compute_uj = work_units × local.compute_uj_per_unit
local_overhead_uj = local.execution_overhead_uj
total_uj = local_compute_uj + local_overhead_uj
```

No transfer/standby/remote terms are charged for local-only execution.

**Successful delegated result** (elapsed = finish tick − grant tick; planning estimate uses
worker `required_ticks = setup_ticks + work_units × ticks_per_unit`)

```
remote_compute_uj  = work_units × worker.compute_uj_per_unit
remote_standby_uj  = elapsed_ticks × worker.standby_mw
local_overhead_uj  = local.delegation_overhead_uj + local.verify_uj
transfer_bytes     = upload_bytes (scoped input) + download_bytes (output)
local_transfer_uj  = ceil(transfer_bytes × local.transfer_nj_per_byte / 1000)
remote_transfer_uj = ceil(transfer_bytes × worker.transfer_nj_per_byte / 1000)
wan_transfer_uj    = ceil(transfer_bytes × wan_nj_per_byte / 1000)
total_uj           = sum of the seven energy components above
```

**Failed attempt** (`Cancelled`, `Expired`, `Revoked`; or delivered `Rejected` result):

```
elapsed_ticks  = end_tick − grant_tick, clamped to lease bounds
progress_units = min(work_units, floor(elapsed_ticks × work_units / required_ticks))
                 (full work_units when required_ticks == 0 or elapsed >= required_ticks)
remote_compute_uj = progress_units × worker.compute_uj_per_unit
remote_standby_uj = elapsed_ticks × worker.standby_mw
local_overhead_uj = local.delegation_overhead_uj
                    + (if result_delivered { local.verify_uj } else { 0 })
download_bytes    = if result_delivered { output_bytes } else { 0 }
upload_bytes      = scoped input bytes
```

Cancellation/expiry/revocation charge upload transfer bytes at both endpoints and WAN plus
partial/full worker progress and active-lease standby, with no download. A delivered but
rejected result charges both upload and download transfer bytes plus full verified compute when
the result was timely enough to have completed required work. All seven components are summed
into `total_uj`.

**Medians and reduction.** For an even number of accepted tasks the median is the floor of the
average of the two middle sorted energies (integer µJ). For an odd count it is the middle value.
Reduction is:

```
reduction_bps = floor((local_median − delegated_median) × 10_000 / local_median)
```

The reported target threshold is 2,500 bps (25%). Quality medians use the same deterministic
median rule over basis points. Per-task delegated energy for a retried task includes both the
failed attempt energy and the accepted retry energy; failed attempts are also included in the
delegated arm total and `PoolLedger`.

## Frozen Declared Suite (v1)

Name: `auxos-pool-frozen-suite-v1`, version `1`, 12 cases, 2 simulated authenticated permitted
workers, 1 local baseline. Canonical suite SHA-256 (over name/version/cases, workload specs,
selected IDs, flags and all input bytes, pinned in tests and README):

```
7c76714fd3924aad9e2a75397ddc84a525de6724c9b632eb97fe00863f07151d
```

Each case has a selected releasable item `id=1` (payload bytes) and an unselected local-only
item `id=2` (`LOCAL-ONLY-SECRET-DO-NOT-RELEASE...`, `releasable=false`). Only item 1 is ever
scoped or transmitted. Arrival ticks are `1000 + 1000 × index`; deadlines are offsets from
arrival. Fixture energy parameters (`PoolConfig::fixture_default()`):

| Component | Value |
| --- | --- |
| Local compute / execution overhead / delegation overhead / verify | 1,200 µJ/unit / 300 µJ / 200 µJ / 120 µJ |
| Local endpoint transfer | 18 nJ/byte |
| Local ticks | setup 1, 1 tick/unit; local quality 9,920 bps |
| WAN transit energy | 95 nJ/byte |
| Worker 1 (`PRIMARY_WORKER_ID=1`) | compute 240 µJ/unit, ticks setup 8 + 1/unit, standby 60 mW, endpoint transfer 14 nJ/byte, quality 9,960 bps |
| Worker 1 permissions | kinds BatchCompute/Inference/Render; max data Internal; 262,144 B input; 65,536 B output; 500 work units |
| Worker 2 (`ACCELERATED_WORKER_ID=2`) | compute 120 µJ/unit, ticks setup 12 + 1/unit, standby 120 mW, endpoint transfer 16 nJ/byte, quality 9,970 bps |
| Worker 2 permissions | kinds Inference/Render; max data Internal; 262,144 B input; 65,536 B output; 500 work units |
| Lease policy | max lease 500 ticks, max renewals 4, heartbeat interval 50 ticks, 16 active leases, 64 lease records, 32 grants, 8 workers |

Frozen cases and modeled outcomes:

| # | Job | Case | Kind | Work | Input B | Output B | Floor bps | Deadline offset | Data/Purpose | Mode | Worker | Local µJ | Delegated µJ | Quality bps | Up/Down B | Failed attempt |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 101 | batch_medium | BatchCompute | 32 | 4,096 | 2,048 | 9,850 | 300 | Internal/Batch | Delegated | 1 | 38,700 | 11,182 | 9,960 | 4,096/2,048 | 0 |
| 2 | 102 | batch_large | BatchCompute | 64 | 8,192 | 4,096 | 9,850 | 400 | Internal/Batch | Delegated | 1 | 77,100 | 21,563 | 9,960 | 8,192/4,096 | 0 |
| 3 | 103 | inference_small | Inference | 12 | 2,048 | 1,024 | 9,900 | 150 | Public/Inference | Delegated | 1 | 14,700 | 4,792 | 9,960 | 2,048/1,024 | 0 |
| 4 | 104 | inference_large | Inference | 80 | 8,192 | 4,096 | 9,900 | 300 | Internal/Inference | Delegated | 2 | 96,300 | 22,547 | 9,970 | 8,192/4,096 | 0 |
| 5 | 105 | render_medium | Render | 48 | 4,096 | 4,096 | 9,850 | 250 | Public/Render | Delegated | 2 | 57,900 | 14,339 | 9,970 | 4,096/4,096 | 0 |
| 6 | 106 | render_large | Render | 72 | 6,144 | 4,096 | 9,850 | 350 | Internal/Render | Delegated | 2 | 86,700 | 20,362 | 9,970 | 6,144/4,096 | 0 |
| 7 | 107 | inference_expiry_retry | Inference | 24 | 3,072 | 1,536 | 9,900 | 400 | Public/Inference | Expiry then local | 2 | 29,100 | 37,018 | 9,920 | 3,072/0 | 1 (7,918 µJ) |
| 8 | 108 | batch_small | BatchCompute | 18 | 2,048 | 1,024 | 9,850 | 180 | Public/Batch | Delegated | 1 | 21,900 | 6,592 | 9,960 | 2,048/1,024 | 0 |
| 9 | 109 | no_release_grant | Inference | 30 | 4,096 | 2,048 | 9,850 | 250 | Internal/Inference | Local (`NoMatchingGrant`) | — | 36,300 | 36,300 | 9,920 | 0/0 | 0 |
| 10 | 110 | tight_deadline | BatchCompute | 20 | 2,048 | 1,024 | 9,850 | 22 | Public/Batch | Local (`DeadlineUnreachable`) | — | 24,300 | 24,300 | 9,920 | 0/0 | 0 |
| 11 | 111 | transfer_heavy | BatchCompute | 6 | 204,800 | 32,768 | 9,850 | 300 | Public/Batch | Local (`NotEnergyBeneficial`) | — | 7,500 | 7,500 | 9,920 | 0/0 | 0 |
| 12 | 112 | local_only_kind | LocalOnly | 24 | 1,024 | 512 | 9,850 | 200 | Public/Analysis | Local (`NoPermittedWorker`) | — | 29,100 | 29,100 | 9,920 | 0/0 | 0 |

Case 7 deliberately simulates a missed result: the worker is granted a 37-tick lease
(required 36 + 1 grace), does not complete, the lease expires at arrival + 37, the coordinator
sweeps it (failed energy 7,918 µJ: 2,880 remote compute + 4,440 standby + 200 local overhead +
56 local transfer + 50 remote transfer + 292 WAN on the 3,072-byte upload), delivers the signed
`LeaseExpired` cancel notice to the worker, and falls back explicitly to local execution
(29,100 µJ). The accepted task energy 37,018 µJ includes both attempts; the failed attempt is
counted in the delegated arm total and ledger.

Reported frozen-suite results (**simulated estimates only**):

| Metric | Local-only | Delegated policy | Target | Result |
| --- | --- | --- | --- | --- |
| Accepted tasks | 12 | 12 | all accepted | yes |
| Median µJ per accepted task | 32,700 | 20,962 | ≥25% lower (2,500 bps) | estimated 3,589 bps (~35.89%) lower |
| Total energy µJ (all attempts) | 519,600 | 235,595 | reported, includes failed attempts | — |
| Transfer bytes | 0 | 58,368 (37,888 up / 20,480 down) | both ends + WAN charged | accounted |
| Failed attempts | 0 | 1 (7,918 µJ) | included in total | accounted |
| Min quality bps | 9,920 | 9,920 | meet every floor (9,850/9,900) | yes |
| Median quality bps | 9,920 | 9,960 | no quality degradation | yes (per-case ≥ local) |
| Estimated energy target | — | met | ≥2,500 bps | true (`estimated_energy_target_met`) |
| Quality maintained | — | yes | all floors + per-case ≥ local | true (`quality_maintained`) |
| Physical 25% energy pass | — | **not measured / blocked** | physical measurement required | `physical_energy_target_met = None` |

Declared labels in every report: `qualification = simulated`, `physical_measurement = blocked`,
`physical_energy_target_met = None`. The test suite pins the 3,589 bps value, medians, totals,
transfer bytes, case modes and suite SHA-256.

Drill output (`cargo test ... -- --nocapture`):

```
POOL_DRILL status=pass_simulated estimated_energy_reduction_bps=3589 required_reduction_bps=2500 median_local_energy_uj=32700 median_delegated_energy_uj=20962 quality_maintained=true delegated_tasks=8 local_tasks=4 failed_attempts=1 transfer_bytes=58368 physical_energy=blocked physical_measurement=blocked qualification=simulated suite_sha256=7c76714fd3924aad9e2a75397ddc84a525de6724c9b632eb97fe00863f07151d
```

`status=pass_simulated` means the deterministic software model and estimated-energy target
checks passed under simulation. It is not a physical deployment or physical energy result.

## Simulation Scope and Explicit Blockers

- **No physical remote machines:** both workers are in-process `SimulatedWorker` endpoints.
  There is no second host, native remote agent, process isolation, supervisor wiring, or
  kernel/network IPC in this crate.
- **No real network or transport:** no sockets, NIC, TLS/Noise, mTLS, certificate chain,
  revocation service, or live routing. Request/result/cancel exchange is in-memory and
  authenticated with per-worker symmetric HMAC-SHA256 fixture keys; in a real deployment this
  must use asymmetric machine identity and authenticated transport.
- **No measured energy or power:** microjoule values come from declared fixture coefficients
  and deterministic integer arithmetic. There are no power sensors, energy counters, RAPL,
  battery telemetry, NIC transfer energy counters, thermal effects, or calibration. Standby
  mW × tick scaling is a declared model convention, not a measurement.
- **No real workload execution or quality evaluation:** `work_units` are abstract fixture work
  and output verification compares a deterministic synthetic digest. Quality bps is attested by
  the simulated worker profile and validated against floor/profile bounds; it is not an
  evaluation of real model outputs. Physical quality floors on a declared real workload remain
  to be measured.
- **No physical quality/latency/thermal claims:** the frozen suite only verifies model behavior,
  protocol invariants, scoped release, lease bounds, cancellation/revocation, verification
  rejection paths and modeled energy accounting.
- **Physical POOL acceptance remains BLOCKED:** the roadmap requires cutting median energy per
  accepted task by 25% against local-only execution on a declared suite, accounting for both
  ends and transfers, while maintaining quality. That physical claim is **not** established.
  It requires qualified two-machine hardware, real authenticated remote execution, real
  workload/quality evaluation, and measured energy on both endpoints plus transfer accounting.

## Verification

Run from the repository root (or with `workdir=research/compute`):

```sh
cargo +stable fmt --manifest-path research/compute/Cargo.toml --all -- --check
cargo +stable clippy --manifest-path research/compute/Cargo.toml --all-targets --offline --locked -- -D warnings
cargo +stable test --manifest-path research/compute/Cargo.toml --offline --locked -- --nocapture
```

The deterministic contract test suite (`tests/pool_contract.rs`, 21 tests) covers:

- frozen suite determinism, pinned SHA-256, exact medians/totals/transfers/qualities/reasons,
  simulated/blocked labels, physical `None`, and exact drill line;
- planner config input/output limits returning explicit `WorkTooLarge` before offering delegation;
- SHA-256/HMAC known vectors (RFC 4231 case 1), constant-time comparison, redacted keys;
- scoped input selection/releasable enforcement, order-independent digest, secret exclusion,
  cross-workload scope rejection, workload validation;
- local execution deadline/quality gates, planning by eligibility/quality/deadline/energy,
  best-worker selection, deterministic tie-breaking inputs and local reasons;
- request/receipt authentication, wrong key/descriptor rejection without grant consumption,
  scoped bytes received by worker, grant use consumption only on committed lease;
- every grant binding mismatch (missing/job/worker/purpose/class/scope/size/expired/exhausted/
  revoked/invalid/duplicate/capacity) fails closed;
- worker permission limits (kind/data/input/output/work/quality), unknown/untrusted workers,
  duplicate trust, zero keys, capacity limits, invalid config;
- lease TTL bounds, deadline/grant hard caps, short lease rejection, heartbeat extension,
  monotonicity, renewal limit, hard-cap boundary, expiry transition, sweep ordering and notices;
- owner cancellation exhaustion/energy accounting, late/duplicate result rejection, signed
  notices, worker stop, time regression rejection;
- worker revocation isolating only its leases, idempotence, refusal of new dispatch, result
  rejection; data-release revocation isolating bound leases and new dispatch denial;
- result verification: exact energy breakdown, output digest binding, invalid MAC without
  lease mutation, mismatch without mutation, low/overstated quality rejection, early timing
  rejection, unknown worker, duplicate completion, late result expiry and failed accounting;
- direct worker protocol replay/tamper/wrong-scope/wrong-key/wrong-worker/expired/early/deadline
  requests, recomputed workload-digest and lease/deadline binding rejection, forged cancel MAC,
  cancel idempotence and unknown job cancellation;
- worker active job capacity (`WorkerBusy`) leaving grant unconsumed;
- mixed completed/cancelled/expired/rejected ledger reconciliation and `verify_invariants()`.

## Temporary Scaffolding / Removal Plan

Everything in this crate is Release 5 research scaffolding behind explicit simulation labels.
Before POOL can claim physical acceptance:

1. **Identity and transport migration.** Replace `AuthKey` pairwise HMAC fixtures and in-memory
   exchange with supervised machine identity from the identity/network services (asymmetric
   keys, certificates/attestation, authenticated transport). Retain domain-separated transcript
   bindings, canonical field ordering, constant-time checks, replay windows and redacted debug
   output. Remove `AuthKey::fixture` and fixture key derivation from production paths.
2. **Remote endpoint migration.** Replace `SimulatedWorker` with a sandboxed remote worker
   service that receives only the scoped package, enforces permissions/quality/lease/expiry/
   cancellation locally, signs receipts/results, and has bounded job capacity. Keep the
   coordinator's fail-closed checks; do not let the coordinator trust worker-reported energy or
   unverified quality without the verification policy.
3. **Workload and output verification migration.** Replace abstract `work_units` and
   `compute_output_digest` fixture oracle with real selected workloads, actual output
   transfer/hashing and independent quality evaluation against the declared quality floor. Use
   a named suite with recorded inputs, seeds and versions; keep the frozen digest/suite pinning
   pattern for reproducibility.
4. **Energy measurement migration.** Replace `LocalProfile`/`WorkerProfile` fixture
   coefficients and `TICK_MS` scaling with calibrated measured telemetry from both endpoints
   (CPU/GPU/NPu accelerators, real NIC/transfer energy, idle/standby draw, transfer byte
   counts, failed-attempt accounting). Label each metric's provenance (`measured`, `estimated`,
   `unavailable`), keep absent counters as unknown/blocked rather than zero, retain the ledger
   component schema and `verify_invariants`. Keep `EnergyBreakdown` both-ends + WAN accounting;
   add measured WAN/transfer observations.
5. **Physical qualification rerun.** Only after qualified two-machine hardware, real
   authentication, real workload execution and measured energy on both ends exist, run the
   declared suite against local-only and delegated arms, measure median energy per accepted task
   and quality, and replace the blocked physical fields with measured results. Do not map
   `estimated_pass = true` or the 3,589 bps simulated reduction to a physical 25% pass; the
   physical target remains unverified until that run is independently reviewed and recorded in
   the evidence ledger.
6. **Workspace integration.** This task owns only `research/compute/`; the root workspace
   `Cargo.toml`/`Cargo.lock` and evidence ledger are intentionally untouched. An integrator can
   register the crate and record independent evidence after review; delete fixture-only test
   helpers/scaffolding (`sign_result` misuse possibilities, simulated fault fixtures, synthetic
   secret marker payloads) or gate them to test builds as the real worker service lands.
