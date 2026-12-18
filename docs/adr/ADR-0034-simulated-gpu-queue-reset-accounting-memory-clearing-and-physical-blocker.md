# ADR-0034: Simulated GPU Queue, Reset Quarantine, Accounting, Memory Clearing, and Physical Qualification Blocker

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `GPU` (Release 2)
- **Owners**: Drivers & Device Safety

## Problem

GPU requires a bounded GPU queue, reset handling, charging/accounting counters, transfer
accounting, memory clearing, exclusive marking for unsafe-to-share devices, and a real
compute workload reconciled against independent reference measurements with published error
bounds. No qualified physical GPU, PCIe/IOMMU path, firmware initialization, or reset
confirmation exists in this environment. The crate must verify the protocol and accounting
model in software while explicitly refusing any physical qualification claim.

## Decision

1. **Bounded queue and device safety policy (`drivers/gpu`)**:
   - `DeviceProfile` declares unsafe-to-share, DMA isolation, preemption, reset, memory-clear
     support, and counter sources; any weak safety property or `unsafe_to_share` derives
     `SafetyClass::Exclusive`. `SimulatedGpu::open` rejects profiles without reset or
     memory-clear support and starts `Ready` at generation 1.
   - Exclusive devices allow one bound owner; foreign principals fail with
     `DeviceExclusive` and release requires an empty queue. Shared devices reject binding.
     Principals are bounded (`MAX_PRINCIPALS = 4`) with cumulative `BudgetLimits`.
   - `submit` validates state, ownership, payload (`1..=64` bytes), rounds (`1..=8`), counter
     availability, queue capacity (`MAX_QUEUE_DEPTH = 4`), and budgets, reserving the job's
     complete bounded cost before enqueue. `execute_next` runs one FIFO job
     (allocate/upload/transform rounds/download/clear), moves reserved cost to charged, and
     returns a receipt or `Ok(None)` when empty.
2. **Reset/quarantine, memory clearing, and reservation conservation**:
   - `begin_reset` enters `Resetting`, cancels queued jobs, releases all reservations, and
     clears ownership; submissions/owner changes are refused during reset. `complete_reset`
     returns to `Ready` with incremented generation and full arena clear only on
     `ConfirmedClean`; `UnconfirmedCompletion` or `ClearFailed` enters terminal
     `Quarantined` with no further submit/bind/reset/execute, while existing charges remain
     reconciled and reservations are zero.
   - Job buffers are cleared and verified zero before release; reuse defensively clears and
     counts dirty regions (no preclears in normal operation). Every reservation is
     `{engine_cycles, queue_wait_cycles, residency_cycles, transfer_bytes}` atomically
     reserved and settled; reset cancellation never charges canceled work; `reconcile`
     verifies per-account reservations equal queued job costs, limits, charged/reserved
     totals, exclusive ownership, and state/queue invariants.
   - Every counter carries `Measured`/`Estimated`/`Unavailable`; unavailable required
     counters fail admission rather than reporting zero.
3. **Independent reference report and error bounds**:
   - `ReferenceReport::from_execution` independently recomputes the workload, transfer
     bytes, residency/queue wait, and output digest in a separate scalar reference; simulates
     a 4-cycle engine counter quantum and publishes conservative absolute bounds
     (`ENGINE_ERROR_BOUND_CYCLES = 4`, `TRANSFER_ERROR_BOUND_BYTES = 0`). `render` emits the
     versioned deterministic `GPU_REFERENCE_REPORT version=1` with `status=pass_simulated`
     or `fail_simulated`, result match, counter sources, errors, and bounds.
   - Reports always carry `qualification=simulated_fixture physical_qualification=blocked
     reason=no_qualified_physical_gpu`; `physical_qualified()` always returns `false`, and
     simulated success is `pass_simulated`, never `pass`.
4. **Explicit physical hardware blockers**:
   - No qualified physical GPU attached; no PCIe assignment, VFIO/IOMMU domain, BAR/MMIO
     mapping, interrupt routing, or firmware/VBIOS initialization; no real command processor
     or firmware protocol; no hardware reset confirmation (FLR/bus/engine) signal; no real
     VRAM/BAR clearing verification; no real GPU counters/clocks/energy/thermal telemetry or
     independent physical measurement harness; no native DMA/IO/BUDGET driver integration.
     Passing the simulated drill proves software protocol only and must not record a
     physical GPU pass.

## Rejected Alternatives

- **Describing the simulated arena/workload as a GPU driver or physical pass**: Rejected;
  reports and types always label `simulated_fixture` / `physical_qualification=blocked` and
  never emit physical qualification.
- **Unreserved submission or charging canceled work**: Rejected; full cost is reserved
  before queueing and moved to charged only on completion; reset releases reservations.
- **Returning to service after unconfirmed reset or failed clear**: Rejected; such outcomes
  enter terminal quarantined state and refuse further work.
- **Recording missing counters as zero**: Rejected; counters carry explicit source labels
  and admission fails if required counters are unavailable.
- **Trusting driver self-reported measurements**: Rejected; an independent scalar reference
  computes workload/counters/output, with published conservative bounds.

## Invariant

- Bounded work (`MAX_QUEUE_DEPTH`, payload, rounds, arena, principals) with no allocation,
  unsafe code, or production panic paths.
- Reservations are conserved exactly: accepted jobs reserve atomic cost before enqueue;
  completion moves exact reservation to charged; reset cancels queued work and releases
  reservations; `reconcile` fails closed on mismatch.
- FIFO residency/wait accounting matches formula; missing required counters deny admission;
  reset returns to `Ready` only on confirmed clean completion, otherwise terminal quarantine.
- Memory is cleared and verified zero before release; unsafe-to-share/weak-isolation profiles
  enforce exclusive ownership; reference output/bytes/digests match within published error
  bounds; reports always mark physical qualification blocked.

## Verification Method

- `cargo +stable fmt -p auxos-gpu-driver --check`,
  `cargo +stable clippy -p auxos-gpu-driver --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-gpu-driver --offline --locked -- --nocapture` exercise
  queue bounds, reservation/charge conservation, reset/quarantine, memory clearing,
  exclusive/shared safety classes, and reference report/tamper bounds, printing
  `GPU_DRILL status=pass_simulated qualification=simulated_fixture physical_qualification=blocked queue_bound=1 reset_quarantine=1 charging_transfer_error_bounds=1 memory_clearing=1 exclusive_device=1 reference_report=1`.
- `./build/verify.py verify-gpu --out-dir target/verify-out/GPU` runs the pin-gated GPU
  verification suite (integration wiring in the root verifier).
- Physical GPU qualification remains blocked and unverified.

## Migration Trigger

When qualified physical GPU hardware exists: split a lower native backend crate (audited,
documented `unsafe` confined to platform/driver MMIO/DMA code) implementing PCIe BAR maps,
IOMMU domains, interrupts, command submission, hardware reset confirmation, VRAM clearing,
and real counters; bind it to DMA buffer lifetimes/capability handles, IO IPC endpoints, and
BUDGET reservations; run a real compute workload while retaining queue/accounting/quarantine/
report contracts and reconcile measured results against independent reference measurements
with thermal/clock conditions; publish device identity/generation/reset/quarantine evidence
and only then allow physical GPU qualification. Remove fixture profiles/simulation from
production builds, keeping a test-only software fixture and regression drill.
