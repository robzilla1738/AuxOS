# ADR-0047: IO Native Driver Supervision — Simulated NVMe, USB, Wired Network, Display, Power-Off, and Physical Blocker

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `IO` (Release 1)
- **Owners**: Driver & Platform Engineering

## Problem

IO requires supervised native drivers for NVMe, USB input, wired networking, display
scanout, and power-off, exercising each physical device, unplugging supported
peripherals, restarting drivers, and checking bounded failure and resource reclamation.
No native hardware drivers, physical devices, firmware/host controllers, or qualified
boards exist in this environment, so the supervisor protocol and a deterministic
simulated driver suite must be built with an explicit physical qualification blocker.

## Decision

1. **Bounded `no_std` supervision protocol (`drivers/native/`)**:
   - `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, zero external crates
     (`auxos-native-drivers`), now a root workspace member, owns all five driver domains
     with fixed-capacity tables, checked arithmetic, no allocation, and fail-closed
     errors.
   - `RestartPolicy { max_restarts <= 8, window_ticks, backoff_ticks }` bounds automatic
     restarts; `NativeSupervisor` starts all domains `Offline` with power `On`, issues
     generation-tagged `DriverHandle`s only when `Ready`, and refuses stale/wrong-kind/
     not-ready/quarantined/powered-off operations.
   - `advance_ticks(delta)` is the single deterministic timeline: completions and
     deadlines follow the exact `complete_tick`/`deadline_tick` rules (completion wins a
     tie); a timeout faults the whole driver domain, reclaims resources immediately, and
     schedules automatic restart/backoff within the rolling restart window; exhausting
     the budget or generation quarantines terminally.
2. **Simulated device fixtures behind the same contracts**:
   - `SimulatedNvme`: bounded 4-entry queue over a 16×512-byte backing namespace,
     validated read/write sector ranges, flush, monotonic request IDs, latency/timeout
     simulation, completed-entry charging until reaped, and backing persistence across
     driver restart.
   - `SimulatedUsbInput`: up to 2 simulated keyboard/mouse devices and 8 queued input
     events; attach/detach/input are explicit simulated events; unplug purges that
     device's queued events without faults; restart reclaims events and re-enumerates
     attached devices.
   - `SimulatedWiredNet`: fixed 64-byte MTU, 4-entry TX and RX queues, deterministic
     latency/timeout and FIFO receive; link loss drops/reclaims queued frames and fails
     with `NetLinkDown` while staying `Ready`; link state persists across restart.
   - `SimulatedDisplay`: 16×8 RGBA buffers (max 3), serialized scanout with explicit
     ownership transfer until fence completion, bounded 8-entry terminal fence history,
     deterministic frame digest/tick, and `DisplayBufferBusy` on write/release while
     owned; restart/fault cancels pending fences without false signaling.
   - `SimulatedPower`: orderly `power_off()` quiesces all domains, reports aggregate
     reclamation, stops drivers, records the power transition, and rejects later
     operations/restarts/ticks with `PoweredOff`/`AlreadyPoweredOff`.
   - `sim_*` controls and `simulated_fixture` statuses are the simulation-only boundary;
     resource accounting covers pending operations, queued items, owned buffers, and
     reserved bytes, and every fault/restart/power-off path reports zero live usage after
     reclamation.
3. **Explicit software/simulation/physical blockers**:
   - **Simulation**: all NVMe namespaces/queues, USB devices/events, network peers/link
     state, display buffers/fences, and power controller are in-memory fixtures; no PCIe
     config/MMIO/BAR, DMA/IOMMU mapping, interrupts, firmware, or hardware timing is
     touched. The drill always prints `IO_DRILL status=pass_simulated
     qualification=simulated_fixture physical_devices=blocked ... blocker=no_physical_devices_qualified`.
   - **Physical**: no physical NVMe controller, xHCI/HID peripheral, wired NIC/PHY/link,
     display controller/EDID/scanout/vblank, ACPI sleep/power-off path, real kernel DMA/
     IOMMU/capability enforcement, or bus-level fault-injection/restart timing exists.
   - **Acceptance**: physical IO qualification and each named-device acceptance remain
     **BLOCKED**; the simulation never emits `status=pass` and must not record an IO
     pass in `planning/state.json`.

## Rejected Alternatives

- **Presenting the simulated fixtures/drill as physical driver qualification**:
  Rejected; every report and handle boundary is labeled `simulated_fixture` with
  `physical_devices=blocked`, and `sim_*` controls are explicit test scaffolding.
- **Unbounded restarts, silent stale-handle reuse, or partial mutation on errors**:
  Rejected; restart budgets/windows, monotonic generations, terminal quarantine, and
  pre-validated transactional operations prevent loops and stale access.
- **Leaking queued work/buffers/fences on timeout/fault/restart/unplug/link loss**:
  Rejected; reclamation is deterministic, counted, and asserted to leave zero live
  usage; link loss/unplug stay non-fatal while timeouts fault the domain.
- **Signaling fences falsely or allowing writes to busy scanout buffers**: Rejected;
  buffer ownership returns only on fence completion, and cancellation never signals.
- **Using unsafe hardware codecs or vendor emulators as a shortcut**: Rejected; these
  are bounded deterministic protocol fixtures, not device emulators.

## Invariant

- Capacity/arithmetic/state errors are fail-closed and leave no partial mutation; no
  production `unsafe`, allocation, `unwrap`, `expect`, or `panic`.
- Generation-tagged handles are valid only for `Ready` current-generation domains;
  restart invalidates old handles, quarantine is terminal, and restart budgets bound
  failures within the rolling window.
- Every fault/restart/operator restart/unplug/link-loss/power-off reclaims all live
  resources for the affected domain(s) to exactly zero; backing devices and link/attach
  state persist across restart while queues/fences do not.
- Display ownership/fences serialize scanout and persist deterministic frame digests;
  power-off quiesces all domains and makes further operations fail closed.

## Verification Method

- From the repository root:
  - `cargo +stable fmt -p auxos-native-drivers -- --check`
  - `cargo +stable clippy -p auxos-native-drivers --all-targets --offline --locked -- -D warnings`
  - `cargo +stable test -p auxos-native-drivers --offline --locked -- --nocapture`
- Contract tests cover bounded NVMe queueing/ranges/timeouts/reaping/restart
  persistence, USB attach/detach/input/unplug/restart re-enumeration, net TX/RX ordering
  and link-down reclamation, display buffer ownership/serialized scanout/fences/fault
  reclamation, restart-window quarantine and stale handles, clock/ID overflow, orderly
  power-off quiescing, and the exact honest marker:
  `IO_DRILL status=pass_simulated qualification=simulated_fixture physical_devices=blocked nvme_block=1 usb_attach_detach_restart=1 wired_net_link_queue=1 display_scanout_fence=1 power_off=1 driver_restart=1 bounded_failure=1 resource_reclamation=1 task=IO blocker=no_physical_devices_qualified`.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-io`.
- **Blocked**: no physical device was exercised; physical IO acceptance is not claimed.

## Migration Trigger

When qualified hardware and native kernel/device contracts exist: split the safe
supervisor protocol core from audited hardware backends (documented `unsafe` confined to
MMIO/DMA/interrupt setup) for NVMe PCIe queues/IOMMU, xHCI rings/descriptors, wired NIC
descriptor rings/PHY, display modeset/scanout/vblank fences, and ACPI/firmware power-off.
Bind them to `DMA` device assignment/capability handles, constrained IPC/interrupt
endpoints, and kernel time, and replace `Simulated*` backends behind the same operation/
status contracts. Exercise named physical devices, unplug/hotplug, link loss, reset and
orderly power-off with measured timing and fault injection on a declared board, verify
bounded failure/reclamation, and complete independent clean-revision review before
recording IO acceptance. Keep deterministic fixtures only under test-only configuration
or a non-production test crate, remove `sim_*` controls/simulated statuses from release
graphs, and update workspace membership/README/entry points when the native backend
supersedes this scaffolding.
