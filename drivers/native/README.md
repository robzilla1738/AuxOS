# AuxOS Release 1 — Native Driver Supervision & Simulated Native Drivers (`drivers/native`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, zero-dependency crate implementing
the **software protocol and supervision model** for roadmap task **IO**:

> Bring up native NVMe, USB input, wired networking, display scanout and power-off under
> supervised drivers. Exercise each physical device, unplug supported peripherals and restart
> drivers. Check bounded failure and resource reclamation.

## Qualification status — simulation only, physical devices BLOCKED

**This crate is a deterministic software simulation for development and protocol testing. It is
not a physical driver stack and does not qualify the `IO` roadmap task.**

- Every backend lives inside `NativeSupervisor` as an explicitly labeled software fixture
  (`SimulatedNvme`, `SimulatedUsbInput`, `SimulatedWiredNet`, `SimulatedDisplay`,
  `SimulatedPower`). No PCIe configuration space, MMIO/BAR, DMA/IOMMU mapping, interrupt,
  firmware or platform access is performed.
- The drill always reports `status=pass_simulated qualification=simulated_fixture
  physical_devices=blocked ... blocker=no_physical_devices_qualified`. It never emits
  `status=pass` or claims physical qualification.
- Passing the simulated tests proves bounded queue/state behavior, generation invalidation,
  deadline/timeout handling, deterministic reclamation accounting, hotplug/link-loss cleanup,
  scanout ownership/fence rules, power-off quiescing and bounded restart/quarantine policy for
  the software model only. Planning/device-matrix status must keep the physical `IO` acceptance
  open until each named physical device is exercised on qualified hardware.

### Explicit physical blockers (not satisfied here)

1. **No physical NVMe controller**: no PCIe function/BAR mapping, admin/IO queue pair
   programming, MSI-X/interrupt routing, PRP/SGL DMA descriptors, controller reset/CC/CSTS
   handshake, namespace discovery or real persistence/durability path. The namespace is a
   fixed in-memory byte array.
2. **No physical USB host controller or input peripheral**: no xHCI/MMIO rings, port power/state
   machine, enumeration descriptors, interrupt transfers, HID report parsing or real hotplug
   timing. Attach/input/detach are explicit deterministic simulation events.
3. **No physical wired NIC**: no PCIe/MMIO/RX/TX descriptor rings, DMA ownership, PHY/MDIO link
   negotiation, MAC filtering, checksum offload, interrupt moderation or real cable/plug event.
   The link is a boolean simulation state and frames are fixed-size byte arrays.
4. **No physical display controller or scanout engine**: no modeset/EDID, framebuffer mapping,
   display engine programming, vblank/IRQ fence completion, damage/flip atomicity or hardware
   ownership handoff. Buffers are simulated heap-free byte arrays and fences complete on
   deterministic ticks.
5. **No physical power-off/ACPI path**: no ACPI tables, sleep/power-controller registers, SMI,
   firmware call, EC or board power rail sequencing. Power-off is an orderly simulation
   transition that quiesces the five simulated domains.
6. **No real kernel DMA/IOMMU, interrupt isolation, kernel scheduler or capability enforcement**
   from `DMA`/`SERV`. Generation-tagged handles and restart/quarantine policy model the
   supervisor protocol only; they are not hardware-enforced capabilities or verified reset
   isolation.
7. **No physical unplug/restart/reset timing or fault-injection hardware**: unplug, link loss,
   timeouts and device faults are deterministic model events, not measured hardware behavior.
   Physical qualification requires a named board, firmware, actual devices, bus-level fault
   injection and independent verification.

## Software API

All state is fixed-capacity, allocation-free and deterministic. `NativeSupervisor` owns all five
driver domains; every device operation takes a generation-tagged `DriverHandle` obtained from
`handle(kind)` or `bring_up(kind)`. Calls prefixed `sim_` are explicitly simulation-only controls
or external-fixture events.

| Item | Behavior |
| --- | --- |
| `RestartPolicy { max_restarts, window_ticks, backoff_ticks }` | Validated bounded fault policy. `max_restarts <= MAX_RESTART_BUDGET = 8`, `window_ticks > 0`. Default `{3, 100, 2}`. |
| `NativeSupervisor::new(policy)` | Creates all drivers `Offline`, power controller `On`, clock `0`; invalid policy returns `InvalidConfiguration`. |
| `bring_up(kind)` / `bring_up_all()` | Brings a domain to `Ready`, assigns generation `1`; rejects non-offline or powered-off states. |
| `handle(kind)` | Returns the current handle only when `Ready`; otherwise `DriverNotReady`, `DriverQuarantined` or `PoweredOff`. |
| `driver_status(kind)` / `resource_usage(kind)` / `total_resource_usage()` | State, generation, failures/timeouts/restarts, pending restart, quarantine reason and live `ResourceUsage`. |
| `stats()` / `policy()` / `now_ticks()` / `power_state()` / `power_status()` | Supervisor counters, policy, deterministic clock and simulated power fixture view. |
| `advance_ticks(delta)` | Advances monotonic time, completes due simulated device work, detects expired deadlines, faults and reclaims timed-out drivers, and executes due automatic restarts. Returns `TickReport { now_ticks, completed_operations, timed_out_operations, restarted, restart_count, reclaimed }`. Clock overflow returns `CounterExhausted` without changing state. |
| `restart_driver(kind)` | Operator restart for `Ready`/`PendingRestart` drivers: reclaims live resources, invalidates old handles, increments generation and returns `DriverRestartReport`; rejected while `Quarantined`/offline/stopped/powered-off. |
| `sim_inject_device_fault(handle)` | Simulation-only fatal controller fault through the same fault/reclaim/schedule-restart path; returns `FaultOutcome`. |
| `power_off()` | Orderly quiesce of all domains, aggregate reclamation, stops all drivers, completes simulated power-off (`PowerOffReport`); subsequent transitions return `PoweredOff`/`AlreadyPoweredOff`. |
| NVMe: `nvme_submit_read/write/flush`, `nvme_poll`, `nvme_status`, `sim_nvme_set_latency` | Bounded `NVME_QUEUE_DEPTH = 4` queue over a `NVME_BACKING_SECTORS = 16` × `SECTOR_SIZE = 512` namespace; transfers `1..=4` sectors (max 2048 bytes), sector-aligned writes, flush, monotonic request IDs (`NvmePoll::{Pending, Completed}`). Queue entries stay charged until reaped by `nvme_poll`. Backing data persists across driver restart. |
| USB: `sim_usb_attach`, `sim_usb_detach`, `sim_usb_input`, `usb_poll_input`, `usb_status` | Up to `MAX_USB_DEVICES = 2` simulated keyboard/mouse peripherals and `MAX_USB_INPUT_EVENTS = 8` queued events. Detach purges that device's queued events and reports `UsbDetachReport`; driver restart reclaims queued events while re-enumerating still-attached physical devices. |
| Wired net: `net_transmit`, `net_receive`, `net_status`, `sim_net_set_link`, `sim_net_receive`, `sim_net_set_tx_latency` | Fixed MAC/MTU (`NET_MAX_FRAME_BYTES = 64`), `NET_TX_DEPTH = 4` TX queue, `NET_RX_DEPTH = 4` RX queue, deterministic TX completion latency and timeout, FIFO RX delivery, link-down drops/reclaims all queued TX/RX frames and reports `NetLinkReport`. Link state persists across driver restart. |
| Display: `display_allocate_buffer`, `display_write_buffer`, `display_present`, `display_fence_status`, `display_release_buffer`, `display_status`, `sim_display_set_scanout_latency` | Fixed `16×8` RGBA (`DISPLAY_FRAME_BYTES = 512`), `DISPLAY_MAX_BUFFERS = 3`, `DISPLAY_MAX_PENDING_SCANOUTS = 2`, serialized scanout completions and monotonic fence IDs. Writing to or releasing a device-owned buffer fails with `DisplayBufferBusy`; bus ownership returns when the fence signals. Terminal fence history is bounded to `DISPLAY_FENCE_HISTORY = 8` entries. Restart cancels pending fences and reclaims all buffers. |
| `DisplayFenceStatus` | `Pending` or `Signaled { at_tick }`; unknown/cancelled fences return `DisplayInvalidFence`. |

`IoError` names every failure explicitly (`InvalidConfiguration`, `InvalidArgument`,
`BufferTooSmall`, `CounterExhausted`, `PoweredOff`, `AlreadyPoweredOff`, `DriverNotOffline`,
`DriverNotReady`, `DriverQuarantined`, `StaleHandle`, `HandleKindMismatch`, queue/length/bounds
and unplug/link errors). Failed calls leave state unchanged and return no partial mutation.

## Invariants

- **Bounded, fixed-capacity, panic-free core**: all queues, buffers, namespaces, device tables,
  fence history and restart history have fixed bounds; no allocation and no external crates.
  Production code has no `unsafe`, `unwrap`, `expect` or `panic`; every index/proof path uses
  checked arithmetic, `get`/`get_mut`, or saturating counters. Clock/deadline/ID arithmetic
  rejects overflow rather than wrapping. The workspace lints deny `unwrap_used`, `expect_used`,
  `panic`, `todo`, `unimplemented`, `dbg_macro`, undocumented unsafe and all Clippy warnings.
- **Generation-tagged handles**: handles are issued only for a `Ready` driver and embed its
  generation. An operation requires the expected driver kind and exact current generation.
  Every restart increments generation; old handles return `StaleHandle` (or `DriverNotReady`
  while a fault is pending a restart, then `StaleHandle` after the restart). Quarantine is
  terminal and refuses handles/operations/restarts with `DriverQuarantined`.
- **Deterministic clock and deadline rule**: `advance_ticks(delta)` is the only timeline
  advance. An async operation records `complete_tick = now + latency` and
  `deadline_tick = now + timeout`. It **completes** when `complete_tick <= deadline_tick` and
  `complete_tick <= now` (completion wins a tie at the deadline); it **times out** when
  `complete_tick > deadline_tick` and `deadline_tick <= now`. Any timeout faults the entire
  driver domain, immediately fails/reclaims all resources, and schedules an automatic restart.
  A restart executes during `advance_ticks` once `pending_restart_at <= now` (including a
  zero-backoff timeout in the same tick that detected it; an injected fault with zero backoff
  becomes due immediately on the next `advance_ticks`, even with `delta = 0`). A future-tick
  advance uses the new tick for completion/timeout decisions.
- **Bounded failure / quarantine**: a rolling window stores the ticks of automatic restarts.
  At fault time, entries older than `window_ticks` (`now - tick >= window_ticks`) are pruned.
  If the number of restarts remaining in the window is already `>= max_restarts`, the driver
  transitions to terminal `Quarantined` with `QuarantineReason::RestartBudgetExhausted`; no
  restart is scheduled and `advance_ticks` will not revive it. Operator restarts do not consume
  the automatic restart budget (but are counted in stats/status), and `sim_inject_device_fault`
  is not available for already faulted/stale/quarantined handles. Generation overflow also
  quarantines with `GenerationExhausted`; manual generation overflow returns `CounterExhausted`
  without mutating state.
- **Resource accounting and reclamation**: `ResourceUsage` tracks live accounted resources:
  `pending_operations` (NVMe queue entries, network TX frames, display pending scanouts),
  `queued_items` (USB input events, network RX frames), `owned_buffers` (display buffers) and
  `reserved_bytes` (NVMe read/write transfer buffers, network TX/RX frame lengths, display
  allocated buffers). Fault/restart/operator restart/power-off call the fixture reset path and
  report `ReclaimReport` (same buckets plus `fences_cancelled`); unplug reports purged USB
  events; link loss reports dropped TX/RX frames and bytes. After reclaim, live usage for the
  affected domain is exactly `ZERO` and stale in-flight operations can no longer complete,
  signal fences or leak slots. `power_off` aggregates reclamation across all domains and asserts
  zero live usage afterward.
- **Explicit display ownership and fences**: presenting a buffer transfers ownership to
  scanout until the fence signals; host writes and release fail with `DisplayBufferBusy` while
  owned. Scanout is serialized (a later present completes no earlier than the previous pending
  scanout plus latency). Completion releases ownership, records the deterministic frame digest
  and tick, signals the fence and counts the frame. Timeout/fault/restart cancels pending fences
  (never falsely signals them) and reclaims buffers.
- **Hotplug/link-loss behavior is non-fatal**: USB unplug is an expected peripheral event:
  queued events from that device are purged, stale event pollution is prevented, and the driver
  remains `Ready`. Link loss is an expected wired event: queued TX/RX frames are dropped and
  reclaimed, link-down operations fail with `NetLinkDown`, and the driver remains `Ready`.
  Driver restart preserves physical attachment/link state while resetting controller queues,
  buffers and fences, so a restarted driver re-enumerates attached USB devices and observes the
  existing cable state.
- **Orderly power-off**: `power_off` requires power on, counts previously active domains in
  `drivers_quiesced`, reclaims all live resources, marks all drivers `Stopped`, completes the
  simulated power controller transition (`PowerState::Off`, count and tick recorded), and makes
  all handles/operations/bring-up/restart/tick calls return `PoweredOff` with a repeat call
  returning `AlreadyPoweredOff`. Power-off is one-way in this model; power-on/reinitialize is
  outside scope.

## Simulation scope and limitations

- Fixtures are deterministic models, not emulators of vendor firmware. They intentionally omit
  device-specific registers, command opcodes, DMA descriptor formats, error status codes beyond
  the documented `IoError` set, interrupt coalescing, request reordering, cache/flush semantics
  and physical timing.
- NVMe reset clears all queue slots and reaps completed-unreaped entries, while the backing
  byte array deliberately persists across driver restart to model nonvolatile media. Data is
  not persisted across separate `NativeSupervisor` instances/process runs.
- USB device IDs are monotonic and never reused; restart preserves attached device records in
  their slots without simulating a full port reset/re-enumeration delay or descriptor change.
- Wired networking does not model a peer; TX completion only records deterministic digest/length
  metadata, while RX frames are injected explicitly.
- Display supports one fixed mode (`16×8` RGBA8888), no image import/vsync polarity/modeset,
  no partial updates/cursor plane and only a bounded 8-entry terminal fence history. A fence
  older than the last 8 terminal completions is reported as `DisplayInvalidFence`.
- Time is virtual and advances only through `advance_ticks`/method calls; there are no threads,
  timers, interrupts or asynchronous preemption.
- Tests use host `std` for assertions/output; the library itself is `no_std` outside `cfg(test)`.

## Verification commands

The crate is self-contained and has no dependencies. While not permanently listed in the
workspace members during isolated task development, temporarily add `"drivers/native"` to the
root `Cargo.toml` members and refresh `Cargo.lock`, run, then revert workspace metadata so only
`drivers/native/` is committed:

```sh
cargo +stable fmt -p auxos-native-drivers -- --check
cargo +stable clippy --offline -p auxos-native-drivers --all-targets -- -D warnings
cargo +stable test --offline -p auxos-native-drivers -- --nocapture
```

The contract drill prints:

```text
IO_DRILL status=pass_simulated qualification=simulated_fixture physical_devices=blocked nvme_block=1 usb_attach_detach_restart=1 wired_net_link_queue=1 display_scanout_fence=1 power_off=1 driver_restart=1 bounded_failure=1 resource_reclamation=1 task=IO blocker=no_physical_devices_qualified
```

Tests cover: bounded NVMe read/write/flush queueing, ranges, timeout, reaping, operator restart
reclamation and namespace persistence; USB attach/limit/input queue/unplug purge/driver restart
re-enumeration; wired net TX/RX ordering, queue bounds, link-down drops, link-state preservation
across restart and timeout fault; display buffer bounds, ownership transfer, serialized scanout,
fence signaling/digest history, release and timeout fault reclamation; bounded restart budget
with rolling-window expiry, quarantine, stale-handle rejection, clock overflow rejection; and
orderly power-off quiescing and post-off rejection across all five domains. It does **not**
exercise any physical device.

## Migration and removal plan

The simulated fixtures and `sim_*` event controls are temporary development scaffolding and are
explicitly **not** production hardware drivers. Planned migration:

1. **Split the safe protocol/supervisor core from native hardware backends.** Keep the
   fixed-capacity supervisor policy, generation-handle validation, deadline/fault/quarantine
   state machine and reclamation accounting. Add per-device native backend crates under the
   kernel/device boundary with audited, documented `unsafe` confined to MMIO/DMA/interrupt
   setup: NVMe PCIe admin/IO queues + IOMMU DMA; xHCI ports/rings/enumeration; wired NIC
   descriptor rings/PHY; display controller modeset/scanout/vblank fences; ACPI/firmware
   power-off. Replace each `Simulated*` fixture behind the same operation/status contracts and
   port the existing invariants to hardware-backed implementations.
2. **Bind to kernel and supervisor services.** Use `DMA` device assignment/IOMMU domains,
   capability handles, interrupt endpoints, bounded IPC and monotonic kernel time. Publish
   device identity, resets/quarantine and reclamation evidence to the supervisor/device matrix.
   Real handles must carry kernel-enforced generation/capability attenuation, not just the
   protocol's generation tag.
3. **Run physical qualification.** On a named board/device matrix, exercise each physical NVMe
   namespace, USB keyboard/mouse (attach, input, supported unplug, restart/re-enumerate), wired
   link up/down and queue traffic, display scanout with explicit ownership/fence completion,
   and orderly platform power-off. Inject real faults/timeouts, verify bounded failure and
   measured resource reclamation, and preserve independent verification evidence. Only then may
   planning record the `IO` physical acceptance.
4. **Retire simulation from production builds.** Keep deterministic fixture tests only under
   test-only configuration or a non-production test crate; remove `sim_*` controls, simulated
   fixtures and `simulated_fixture` status paths from release graphs. Once the native backends
   and physical qualification are accepted, either reduce this crate to the safe supervision
   protocol layer or replace it with the hardware-backed driver crate; update root workspace
   membership, `Cargo.lock`, `build/verify.py` inputs and the temporary README status in the
   integration change. Delete this fixture README section once physical qualification is
   recorded through independent verification.
