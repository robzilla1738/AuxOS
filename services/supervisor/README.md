# AuxOS Release 0 — Bootstrap Service Supervisor (`services/supervisor`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity service
supervisor implementing task **SERV** (Release 0): distributed attenuated boot
capabilities, reduced supervisor authority, isolated service restarts, monotonic clock
discipline, bounded per-service queues, restart-storm quarantine, and explicit failure
of pending privileged operations.

## Contract

- **Boot capability distribution**: `Supervisor::bootstrap(boot_caps, service_specs,
  start_time)` validates unique boot capability IDs, service IDs, queue capacity (1..=4),
  capability count (<=4 per service), and rights subsetting. Each service receives fresh
  process-local `ServiceHandle { slot, generation }` handles with attenuated `Rights`.
  Unclaimed boot capabilities are reported via `dropped_boot_capabilities()`, boot root
  templates are discarded, and `supervisor_retained_rights()` is always `Rights::NONE`
  after distribution (no supervisor surplus handles).
- **Monotonic clock**: `advance_clock` and `run_due_restarts` reject any timestamp lower
  than `now_ticks()` with `MonotonicRegression` and leave state unchanged. Restart
  windows and backoffs are expressed in these monotonic ticks; no wall clock is used.
- **Isolated restart**: killing a running service releases all its handles, clears its
  queue, fails all its queued/in-flight operations with `OperationFailure::ServiceDied`
  (including counting privileged operations), and schedules `PendingRestart` with a
  bumped instance generation at `now + backoff_ticks` if within policy. `run_due_restarts`
  restarts only due services, reissuing fresh generation-tagged handles from the original
  attenuated request definitions; old handles and old operation IDs remain invalid
  (`StaleOperation`), so pending privileged work is never silently reused.
- **Restart storm control**: restart attempts are counted in a sliding monotonic window
  (`max_restarts` per `window_ticks`). Exceeding the budget transitions the service to
  `Failed { RestartStorm }`, releases its handles, and increments `storm_stops()`; further
  ticks never restart it. After the window elapses without a kill, the counter resets.
- **Bounded queues and operations**: each service has a bounded queue (capacity <=4) and
  a global bounded operation table (`MAX_OPERATIONS=32`). Full queues return `QueueFull`,
  exhausted tables return `OperationLimit`; stable `OpId`s are monotonically assigned and
  never reused, terminal records are reaped explicitly with `reap_operation`, and
  `begin_operation` / `complete_operation` require the current running generation.

## Verification

```sh
./build/verify.py verify-serv --out-dir target/verify-out/SERV
cargo +stable clippy -p auxos-supervisor-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-supervisor-service --offline --locked -- --nocapture
```

The contract drill test reports:

```
SERV_DRILL status=pass services_killed=3 restarts=3 storm_stops=2 monotonic_clock=pass pending_ops_explicit=6 handle_audit=pass
```

Coverage includes boot distribution attenuation/surplus/error validation, queue/table
backpressure and lifecycle, killing each of three supervised services in turn with
isolated restart and privilege-safe pending operation failure, monotonic regression
rejection, restart-window reset, and storm quarantine.

## Temporary Scaffolding / Removal Plan

The supervisor state machine is production code with no test-only hooks; tests exercise
it directly. When Release 1 native services run under the bootstrapped microkernel, wire
the service lifecycle to real kernel `CAPS` tasks/endpoints and kernel timer ticks instead
of in-process simulation, retaining this module as the policy/restart/bounded-queue core.
The contract drill remains as a host regression test.
