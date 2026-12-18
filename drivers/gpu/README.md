# AuxOS Release 2 — Simulated GPU Queue & Accounting Driver (`drivers/gpu`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, zero-dependency crate
implementing the **software protocol** for roadmap task **GPU**:

> Implement a bounded GPU queue, reset handling, charging counters, transfer accounting and
> memory clearing on qualified hardware. Run a real compute workload, reconcile against
> independent reference measurements and publish error bounds. Record unsafe-to-share
> devices as exclusive.

## Qualification status — simulation only, physical qualification BLOCKED

**This crate is a deterministic software simulation for development and protocol testing.
It is not a physical GPU driver and does not qualify the GPU roadmap task.**

- Every device is a `SimulatedGpu` opened from `DeviceProfile::simulated_exclusive_fixture()`
  or `DeviceProfile::simulated_shared_fixture()` (or an equivalent software profile).
- Reports always render `qualification=simulated_fixture physical_qualification=blocked
  reason=no_qualified_physical_gpu`; `ReferenceReport::physical_qualified()` and
  `SimulatedGpu::physical_qualified()` always return `false`, and succeeded simulated
  reports are labelled `status=pass_simulated`, never `pass`.
- Passing the simulated drill proves bounded-queue behavior, reset/quarantine cleanup,
  ledger conservation, transfer accounting, memory clearing, exclusive-device enforcement,
  and error-bound report math for the software model only. It proves **nothing** about a
  physical GPU.
- Planning/device-matrix status must keep the physical GPU requirement open until a real
  compute workload runs on named, qualified hardware and is reconciled against independent
  reference measurements.

### Physical hardware blockers (not satisfied here)

1. **No qualified physical GPU is attached** to this development environment/worktree;
   there is no PCIe device assignment, VFIO/IOMMU domain, BAR/MMIO mapping, interrupt
   routing, or firmware/VBIOS initialization path.
2. **No real command processor submission or firmware protocol**; the queue, engine and
   payload transform are software models.
3. **No hardware reset confirmation path** (FLR/bus reset/engine reset) or independent
   reset-completion signal; reset and quarantine outcomes are supplied to the simulator.
4. **No verified device-memory clearing** on real VRAM or BAR apertures; clearing is
   verified only on the simulated byte arena.
5. **No real GPU counters, clocks, energy telemetry, or thermal qualification**, and no
   independent physical measurement harness to validate a hardware error bound.
6. **No native DMA/IO/BUDGET integration**: `DMA`, `IO`, `BUDGET` services and the real GPU
   backend are not wired in this crate.

Until those blockers are resolved, `drivers/gpu` provides protocol coverage only and must
not be recorded as a physical GPU pass.

## Software API

| Item | Behavior |
| --- | --- |
| `Identity` | Bounded printable-ASCII device/principal identity (1..=32 bytes). |
| `DeviceProfile` | Device capabilities: `unsafe_to_share`, `dma_isolation`, `preemption_supported`, `reset_supported`, `memory_clear_supported`, counter sources. `safety_class()` derives `Exclusive` if any safety property is weak or `unsafe_to_share` is set. |
| `SimulatedGpu::open` | Rejects profiles without reset or memory-clear support (`UnsupportedDeviceProfile`). Starts in `Ready`, generation 1. |
| `bind_owner` / `release_owner` | Exclusive devices have one owner; another principal gets `DeviceExclusive`, and release requires an empty queue (`QueueNotEmpty`). Shared devices reject binding (`DeviceNotExclusive`). |
| `register_principal` | Registers up to `MAX_PRINCIPALS = 4` principals with cumulative `BudgetLimits`. Duplicate/full tables fail explicitly. |
| `submit` | Validates state, exclusive ownership, payload (`1..=64` bytes), rounds (`1..=8`), counter availability, queue capacity (`MAX_QUEUE_DEPTH = 4`) and principal budget. Reserves the job's complete bounded cost before enqueueing; returns monotonic `job_id`. |
| `execute_next` | Executes one FIFO job: allocates simulated device memory, uploads input, runs deterministic transform rounds, downloads output, clears device memory, settles reserved → charged, returns `JobReceipt` or `Ok(None)` if empty. |
| `begin_reset` | `Ready -> Resetting`, cancels every queued job, releases all reservations, clears ownership. Submissions and owner changes are refused while resetting. |
| `complete_reset` | `ConfirmedClean -> Ready` with generation increment and full memory clear; `UnconfirmedCompletion` or `ClearFailed -> Quarantined` (terminal for this driver instance, never reused). |
| `reconcile` | Verifies per-account `reserved == sum(queued job costs for principal)`, limits, total charged/reserved, exclusive owner consistency, and state/queue invariants. |
| `account_snapshot` / `stats` | Per-principal limits/reserved/charged view and driver counters (submitted, completed, canceled, resets, quarantines, cleared bytes, clock). |
| `simulated_device_memory` | Read-only diagnostic view of the simulated memory arena (development/test only). |
| `ReferenceReport::from_execution` | Validates that receipt counter provenance matches the profile, independently recomputes the workload and exact reference costs, compares output and every measured counter, computes absolute errors and checks published bounds plus cleared-bytes and measured-counter consistency. |
| `report.render` | Renders the versioned deterministic `GPU_REFERENCE_REPORT` key=value format into a caller buffer. |

## Invariants

- **Bounded work**: queue depth ≤ `MAX_QUEUE_DEPTH`, payload ≤ `MAX_JOB_BYTES`, rounds ≤
  `MAX_ROUNDS`, memory arena fixed at `DEVICE_MEMORY_BYTES`, principals ≤ `MAX_PRINCIPALS`.
  No allocation, no external crates, no unsafe code, no production `unwrap`/`expect`/`panic`.
- **Reservation conservation**: every accepted job reserves
  `{engine_cycles, queue_wait_cycles, residency_cycles, transfer_bytes}` atomically against
  its principal's limits; completion moves the exact reservation to charged; reset cancels
  queued jobs and releases all reservations without charging canceled work. `reconcile()`
  fails closed on any mismatch.
- **FIFO queue wait**: `residency_cycles = engine_cycles + transfer_bytes` (1 cycle per
  transferred byte each direction); a job's `queue_wait_cycles` equals the sum of residency
  of jobs queued ahead of it. `device_clock_cycles` advances only by completed residency.
- **Counter labels**: every counter carries a `CounterSource` of `Simulated`, `Measured`,
  `Estimated`, or `Unavailable`. The simulated device fixture defaults to `Simulated`
  (never `measured`); `Measured` is reserved for future hardware backends. If any required
  source is `Unavailable`, admission fails with `CounterUnavailable`; an absent counter is
  never recorded as zero. Receipts and reports preserve the label; the whole report remains
  labelled `simulated_fixture` with `physical_qualification=blocked`.
- **Reset/quarantine safety**: reset cancels queued work and clears ownership; only
  `ConfirmedClean` returns the device to `Ready`. Unconfirmed completion or failed memory
  clearing transitions to terminal `Quarantined`, rejecting submissions, binding, further
  resets and execution; existing charges remain reconciled and reservations are zero.
  Stale owner/leases require re-binding after every completed reset (generation increments).
- **Memory clearing**: a job's buffer is cleared and verified zero before release, and any
  reuse path defensively clears a dirty region first and counts it (`reuse_preclears` stays
  0 in normal operation). Confirmed reset clears the full arena and reports the bytes;
  unconfirmed/quarantined reset never claims memory clearing.
- **Exclusive unsafe-to-share**: `unsafe_to_share` or weak DMA isolation, preemption, reset,
  or memory-clear support forces `SafetyClass::Exclusive`. Only the bound owner may submit;
  another principal cannot bind, submit or release, and ownership cannot change while work
  is queued.
- **Reference error bounds**: independent reference implementation (separate scalar
  transform and exact cycle formula in `src/reference.rs`) computes exact engine cycles,
  transfer bytes, residency and output digest. Simulated engine counter quantizes up to a
  4-cycle quantum; the published conservative absolute engine/residency bound is
  `ENGINE_ERROR_BOUND_CYCLES = 4`, transfer-byte bound is `TRANSFER_ERROR_BOUND_BYTES = 0`.
  Output bytes and digest must match exactly for `result_match=1`.

## Reference report format (version 1)

`ReferenceReport::render` writes deterministic UTF-8 key=value lines (newline-terminated;
buffer smaller than output yields `BufferTooSmall`):

```text
GPU_REFERENCE_REPORT version=1 qualification=simulated_fixture physical_qualification=blocked reason=no_qualified_physical_gpu
device_id=<id> exclusive=<0|1> unsafe_to_share=<0|1> generation=<n> job_id=<n>
result_match=<0|1> output_digest=0x<16 hex digits> output_len=<n> memory_cleared_bytes=<n>
engine_measured_cycles=<n> engine_reference_cycles=<n> engine_abs_error_cycles=<n> engine_error_bound_cycles=4 engine_bound_ok=<0|1> engine_source=<simulated|measured|estimated|unavailable>
transfer_in_measured_bytes=<n> transfer_in_reference_bytes=<n> transfer_in_abs_error_bytes=<n> transfer_in_error_bound_bytes=0 transfer_in_bound_ok=<0|1> transfer_source=<source>
transfer_out_measured_bytes=<n> transfer_out_reference_bytes=<n> transfer_out_abs_error_bytes=<n> transfer_out_error_bound_bytes=0 transfer_out_bound_ok=<0|1> transfer_source=<source>
residency_measured_cycles=<n> residency_reference_cycles=<n> residency_abs_error_cycles=<n> residency_error_bound_cycles=4 residency_bound_ok=<0|1> residency_source=<source>
queue_wait_measured_cycles=<n> queue_wait_source=<source>
status=<pass_simulated|fail_simulated> physical_qualification=blocked
```

`max_report_bytes = 2048`. `status=pass_simulated` requires exact result match, all error
bounds satisfied, `memory_cleared_bytes == output_len`, internally consistent measured
`residency = engine + transfer_in + transfer_out`, receipt counters matching the device
profile counter sources, and no unavailable counter source. Qualification lines are always
`qualification=simulated_fixture` and `physical_qualification=blocked`.

## Verification commands

This crate is self-contained and has no dependencies. While not permanently listed in the
workspace members during isolated task development, temporarily add `"drivers/gpu"` to the
root `Cargo.toml` members and refresh `Cargo.lock`, run, then revert workspace metadata so
only `drivers/gpu/` is committed:

```sh
cargo +stable fmt -p auxos-gpu-driver -- --check
cargo +stable clippy --offline --locked -p auxos-gpu-driver --all-targets -- -D warnings
cargo +stable test --offline --locked -p auxos-gpu-driver -- --nocapture
```

The contract tests print:

```text
GPU_DRILL status=pass_simulated qualification=simulated_fixture physical_qualification=blocked queue_bound=1 reset_quarantine=1 charging_transfer_error_bounds=1 memory_clearing=1 exclusive_device=1 reference_report=1
```

Tests cover: bounded FIFO queue and queue-full rejection; reservation/charge conservation
and budget/counter-admission errors; reset cancellation, confirmed clean reset, and
unconfirmed/clear-failed quarantine cleanup; memory clearing before reuse and on reset;
exclusive unsafe-to-share and weak-isolation enforcement versus shared devices; and
independent reference measurement with rendered error-bound report plus tamper detection.

## Migration and removal plan

`SimulatedGpu`, `DeviceMemory`, the fixture profiles and the deterministic scalar reference
are temporary development scaffolding and are explicitly **not** production hardware
drivers. Migration path:

1. **Split hardware backend from safe protocol core.** Keep this crate's bounded queue,
   per-principal ledger, quota/admission logic, report schema, and reset/quarantine state
   machine. Add a lower native backend crate (with audited, documented `unsafe` confined to
   `platform`/`drivers` MMIO/DMA code) that maps PCIe BARs, programs an IOMMU domain,
   handles interrupts, submits real command buffers, confirms resets, and clears device
   memory.
2. **Bind to kernel services.** Route submissions through `DMA` buffer lifetimes/capability
   handles, `IO` IPC endpoints, and `BUDGET` task-tree reservations so the same accounting
   conservation and failure reclamation rules hold for real work. Publish real device
   identity, generation, reset and quarantine evidence to the supervisor/device matrix.
3. **Run physical qualification.** Attach a named qualified GPU, run a real compute
   workload through the bounded queue, reconcile against independent reference
   measurements, publish measured error bounds and thermal/clock conditions, and verify
   conflict/quarantine handling with a real reset. Only then may planning mark the physical
   GPU requirement passed.
4. **Retire simulation from production graph.** Remove `simulated_*_fixture` profiles and
   `SimulatedGpu` from production builds (keep a test-only software fixture and report
   tests for host regression coverage). Once the native driver and qualification evidence
   are accepted, delete `drivers/gpu`'s simulation/preclears/defensive paths or replace the
   crate contents with the safe protocol layer only; update the root workspace members,
   Cargo.lock, and verification entry point in the integration change, and remove the
   temporary fixture-only README status once physical qualification is recorded through
   independent verification.
