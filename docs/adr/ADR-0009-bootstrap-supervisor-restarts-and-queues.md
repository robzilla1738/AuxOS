# ADR-0009: Bootstrap Capability Distribution, Isolated Service Restarts, and Bounded Queues

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `SERV` (Release 0)
- **Owners**: Service Supervision & Reliability

## Problem

Independent system services must start with only attenuated capabilities derived from a
boot manifest, and the bootstrap supervisor must not retain surplus authority. When a
service dies, the supervisor must isolate its failure and restart it with fresh handles,
without restart storms, leaked handles, or silent reuse of pending privileged operations.
Supervision timers must be monotonic, and per-service request/operation storage must be
bounded with explicit backpressure.

## Decision

1. **Fixed-capacity supervisor core (`services/supervisor`)**:
   - `auxos-supervisor-service` is `#![forbid(unsafe_code)]` and
     `#![cfg_attr(not(test), no_std)]`, reusing `auxos-kernel-caps::Rights`.
   - Fixed capacities: 8 services, 16 boot capabilities, 4 capabilities per service, 4
     queue entries per service, 32 operation records. Service specs validate queue
     capacity range and restart window semantics before bootstrap.
2. **Boot capability distribution and authority reduction**:
   - `Supervisor::bootstrap` validates unique boot capability IDs, rights subsetting
     (`RightsEscalation` if a service requests more rights than a boot capability),
     missing capabilities (`MissingBootCapability`), duplicate requests
     (`DuplicateCapability`), duplicate service IDs, and limits.
   - Each service receives process-local `ServiceHandle { slot, generation }` entries
     with its attenuated rights. Boot root templates are discarded after distribution;
     unclaimed boot capabilities are counted in `dropped_boot_capabilities()`, and the
     supervisor retains `Rights::NONE` (live handle audit starts at the sum of service
     capability counts only).
3. **Monotonic clock and bounded restart isolation**:
   - All supervision time is `u64` monotonic ticks. `advance_clock` and
     `run_due_restarts` reject regression with `MonotonicRegression` without mutation.
   - `kill_service` requires a running service, frees all its handles, clears its queue,
     fails all its current-generation queued/in-flight operations with
     `OperationFailure::ServiceDied` (counting privileged ones), and schedules a restart
     with a bumped instance generation at `now + backoff_ticks` if the restart budget in
     the current monotonic window allows. Restart windows reset when the clock reaches
     `window_start + window_ticks`; exceeding `max_restarts` transitions to
     `Failed { RestartStorm }` and increments `storm_stops()`, preventing restart storms.
   - `run_due_restarts` restarts only due services and reissues fresh generation-tagged
     handles from the original attenuated capability definitions; it never restarts early.
4. **Operation and queue ownership**:
   - `submit_operation` assigns monotonically increasing stable `OpId`s (never reused),
     enforces per-service `queue_capacity` (`QueueFull`) and the global operation table
     limit (`OperationLimit`).
   - `begin_operation`/`complete_operation` require the service to be `Running` and the
     operation to belong to the current instance generation and be in the correct state.
     Pending operations are failed explicitly on death; after restart old IDs are
     permanently `StaleOperation`/terminated and old handles fail validation with
     `StaleOperation`, so privileged operations cannot be silently reused by a new
     instance. Terminal records are freed only by explicit `reap_operation`.
5. **Drill verification**:
   - `tests/supervisor_contract.rs` verifies boot distribution/attenuation/surplus/
     negative configs, bounded queue/table/lifecycle, killing each of three services in
     turn with in-flight privileged and queued operations, isolated generation-bumped
     restart, old-handle/old-operation refusal, monotonic clock regression rejection,
     restart-window reset, and restart-storm quarantine, printing
     `SERV_DRILL status=pass services_killed=3 restarts=3 storm_stops=2
     monotonic_clock=pass pending_ops_explicit=6 handle_audit=pass`.

## Rejected Alternatives

- **Supervisor retains root handles for unclaimed capabilities**: Rejected; authority
  reduction requires discarding surplus root templates. Only attenuated child handles are
  installed per service, and unclaimed boot capabilities are dropped/counted.
- **Immediate restart without backoff/window budget**: Rejected; a crash loop would storm
  restarts and exhaust resources. Monotonic window counters and backoff quarantine storm
  services permanently until owner intervention outside this bounded core.
- **Reusing pending OpIds or carrying handle generations across restarts**: Rejected;
  a restarted service must not inherit or silently resume privileged operations from its
  predecessor. Instance generations change, handles are reissued, and old ops fail
  explicitly as `ServiceDied` until reaped.
- **Unbounded queues or operation history**: Rejected; fixed queue/table capacities with
  `QueueFull`/`OperationLimit` and explicit reaping keep memory bounded and auditable.
- **Wall-clock timers**: Rejected; monotonic ticks make restart ordering deterministic
  and reject clock regression instead of allowing negative/past deadlines.

## Invariant

- Supervisor retained rights are `Rights::NONE` after bootstrap; every service handle's
  rights are a subset of its boot capability and every unclaimed boot capability is
  dropped; live handles equal the sum of live handles of running services.
- A service instance's handles and operations are bound to its generation; killing it
  invalidates all handles and fails all pending operations explicitly, and restarted
  instances receive new generations and never accept old handles or old OpIds.
- Restart counts within a monotonic window never exceed `max_restarts`; storm services
  never restart again and hold zero handles.
- Monotonic regression is rejected without state change; queue capacity and global
  operation capacity are never exceeded.

## Verification Method

- `./build/verify.py verify-serv --out-dir target/verify-out/SERV` runs `cargo fmt`,
  `cargo clippy -D warnings`, and `cargo test -p auxos-supervisor-service -- --nocapture`,
  asserting the `SERV_DRILL status=pass ...` marker in the test log.
- `./build/verify.py verify-r0` reruns SERV with the Release 0 gate set.

## Migration Trigger

Revisit this ADR when:
- `SERV` services become real isolated processes; replace in-process `ServiceHandle`
  simulation with kernel `CAPS` tasks/slots and IPC endpoint calls while retaining this
  restart/queue state machine.
- `SMP`/`BUDGET` add real time slices, CPU/memory charging, and cross-core restart
  coordination; monitor service health from kernel notifications rather than explicit
  `kill_service` calls.
- `STORE`/`UPDATE` require persistent service state and update rollback; checkpoint
  restart policy/window state through the storage service.
