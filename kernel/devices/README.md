# AuxOS Release 1 — Simulated Kernel Device Isolation & DMA (`kernel/devices`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, zero-dependency fixed-capacity crate
implementing the **deterministic software protocol and state machine** for roadmap task **DMA**:

> Implement PCI discovery, interrupt isolation, IOMMU domains, device assignment, buffer
> lifetimes and reset quarantine.
>
> **Pass when:** Verify isolation and cleanup on physical hardware. A device with insufficient
> isolation remains unavailable to untrusted clients.

## Qualification status — simulation only, physical isolation BLOCKED

**Physical acceptance is NOT claimed.** This crate is a deterministic no_std state machine driven
by an explicitly labeled in-memory PCI/IOMMU/IRQ fixture. It never touches port I/O, ECAM, ACPI
tables, VT-d/AMD-Vi registers, MSI-X/remapping hardware, or PCIe reset controls.

- Every PCI function, vendor/device ID (`SIMULATED_VENDOR_ID = 0x5349`, ASCII "SI"), IOMMU
  group, interrupt capability, frame address, and reset outcome is synthetic fixture data from
  [`src/sim.rs`](src/sim.rs). The crate exports `sim::SIMULATION_LABEL = "simulated_fixture"` and
  `sim::PHYSICAL_ISOLATION_STATUS = "blocked"`.
- The drill test prints `DMA_DRILL status=pass_simulated ... physical_isolation=blocked ...`,
  never `status=pass`.
- Passing the tests proves bounded protocol behavior, fail-closed refusal of insufficiently
  isolated devices to untrusted clients, and zero-leak cleanup **in the software model only**. It
  proves nothing about a physical IOMMU, PCIe ACS topology, interrupt remapper, or device reset.
- The physical acceptance criterion "Verify isolation and cleanup on physical hardware" remains
  **BLOCKED** and this crate must not be recorded as passing physical DMA acceptance.

### Physical hardware blockers (not satisfied here)

1. **No physical PCI discovery transport**: no ECAM/MMCONFIG mapping, legacy config mechanism, or
   ACPI `MCFG`/bus-range parsing. `SimulatedPciFabric` serves config dwords from a bounded table.
2. **No firmware IOMMU/group capture**: no ACPI `DMAR`/`IVRS` parsing, no observed requester-ID
   scope mapping, and no measured PCIe ACS capability/group layout. Fixture groups are invented,
   including intentionally insufficient groups; `platform/boards` still marks physical `dma_iommu`
   identity probes as `pending_physical_probe`.
3. **No real IOMMU programming**: no VT-d/AMD-Vi root/context tables, second-level page tables,
   domain creation, IOTLB invalidation, or DMA fault reporting. Physical addresses returned by
   `translate` are arithmetic over simulated frame indices (`SIMULATED_PHYS_BASE + frame * 4096`).
4. **No real interrupt isolation**: no interrupt-remapping table installation, MSI/MSI-X
   programming, vector allocation in an APIC/ITS, or requester-ID validation by hardware.
   `simulate_interrupt` injects synthetic deliveries against the software route table only.
5. **No hardware reset completion path**: no PCIe FLR/bus reset, device-specific reset, or
   firmware confirmation. `complete_reset` accepts a caller-supplied simulated
   `ResetOutcome`; a physical backend must derive that outcome from hardware observation and must
   never let a client choose `ConfirmedClean`.
6. **No physical isolation/cleanup stress test**: no hostile DMA device, no PCIe peer-to-peer
   spoofing hardware, and no measured post-reset memory clearing or real driver teardown. The
   audit pass checks only internal table consistency and simulated frame accounting.
7. **No integration with `METAL`, `SMP`, `IO`, concrete `BOOT`/QEMU IOMMU setup, or physical
   board evidence**: this crate is a standalone protocol model in the host test environment.

### Unsupported qualification

- No physical device is qualified, detected, or identified by this crate. Every fixture PCI ID is
  synthetic and must not be matched against real hardware.
- A device or IOMMU group whose simulated capabilities lack DMA remapping, interrupt remapping,
  or peer isolation is classified as insufficient. It is **never assignable to an untrusted
  client**: both `assign_device` and `assign_group` return `InsufficientIsolation`, the device
  stays `Available`, and a denial counter increments.
- A trusted client may receive such a device only through an explicitly degraded assignment whose
  `Assignment::isolation_enforced()` is `false`; the model never advertises that path as isolated
  and still refuses to enable interrupts when interrupt remapping is absent. This permissive
  trusted-only path exists so a privileged bring-up owner can hold a non-isolatable device in the
  protocol model; it is **not** a physical isolation claim.
- Real hardware qualification requires named board evidence (VT-d/AMD-Vi + IR + ACS groups +
  FLR), physical tests of isolation and cleanup, and independent verification outside this crate.

## Layout

| Path | Role |
| --- | --- |
| `src/pci.rs` | Simulated PCI config-space fabric, deterministic bus/bridge/multifunction enumeration, decoded `DiscoveredFunction`, bounded `PciDiscovery`. |
| `src/types.rs` | Public IDs, handles, capabilities/snapshots, cleanup/reset/audit/stats reports, and fail-closed errors. |
| `src/manager.rs` | `DeviceManager`: binding, isolation policy, exclusive assignment, IOMMU domains/translations, buffer lifetimes, interrupt routes/deliveries, reset/quarantine, cleanup and audit. |
| `src/sim.rs` | Clearly labeled simulated PCI/IOMMU/IRQ fixture (`reference_fabric`, `REFERENCE_PROFILES`, BDF/group constants). |
| `tests/dma_contract.rs` | Contract/drill tests covering positive, negative, capacity, cleanup, and honesty paths. |

## Software API

### Construction and PCI discovery/binding (`pci`, `manager`)

- `SimulatedPciFabric::new()` / `insert(SimulatedPciFunction)` rejects invalid BDFs, duplicate
  functions, and table overflow. Config reads decode standard dwords at offsets `0x00`, `0x08`,
  `0x0c`, `0x18`, and `0x2c`; absent functions read vendor `0xffff`.
- `SimulatedPciFabric::enumerate() -> Result<PciDiscovery, PciError>` walks from bus 0, tests the
  function-0 multifunction bit before scanning functions 1..7, follows PCI-to-PCI bridges
  (`class 0x0604`) via their secondary bus dword, and fails closed on bridge bus zero, duplicate
  bridge buses/cycles, bus/table capacity, and empty root bus.
- `PciDiscovery::{len, is_empty, functions, endpoints, find, bridge_count, endpoint_count}`
  exposes deterministic discovery results.
- `DeviceManager::bind(&PciDiscovery, &[DeviceFirmwareProfile]) -> Result<Self, DeviceError>` binds
  every discovered non-bridge endpoint with its simulated firmware profile, skips bridges (counted
  in `ManagerStats::bridges_skipped`), and rejects invalid/duplicate/missing/unknown profiles,
  device-table overflow, and group-table overflow. Binding has no hardware side effects.
- Fixture: `sim::reference_fabric()` + `sim::reference_profiles()` yields 7 endpoints in 5 groups
  behind 1 bridge on bus 1: a fully isolated singleton (`00:03.0`, 8 sources, reset supported), a
  fully isolated multifunction group (`00:02.0/.1`), an isolated device without reset support
  (`01:01.0`), a device lacking DMA/interrupt remapping and peer isolation (`00:04.0`), and a
  multifunction group tainted by one peer-lacking-ACS member (`01:00.0/.1`).

### Isolation policy and assignment

- `register_client(ClientId, ClientTrust::{Trusted, Untrusted})` fixes trust once; duplicate IDs
  and table overflow fail. A registered untrusted client cannot re-register as trusted.
- `isolation_report(device) -> Result<IsolationReport, DeviceError>` reports per-device flags
  (`dma_remapping`, `interrupt_remapping`, `peer_isolated`, `reset_supported`,
  `interrupt_sources`) plus group-wide `group_size`, `untrusted_assignable` (all group members
  fully remappable and peer isolated), and `group_assignment_required`.
- `assign_device(device, client)` is the singleton-group entry point; for a multi-device group it
  returns `GroupAssignmentRequired` after isolation is checked. `assign_group(group, client)`
  atomically assigns all group members to one client/domain.
- Untrusted clients receive `InsufficientIsolation` for any group that is not fully isolated
  (including a tainted group's individually capable member), and the denial is counted. Trusted
  clients may receive an `isolation_enforced() == false` degraded token for such groups.
- Exclusive ownership is enforced: a device/group with an active assignment rejects every other
  client and duplicate assignment with `AlreadyAssigned`. Assignment IDs are monotonic and never
  reused; stale tokens fail with `StaleAssignment` (or the device state error).
- `release_assignment(&Assignment)` and `release_client(ClientId)` return `CleanupReport` counts
  and reclaim all attached resources.

### IOMMU domains, buffers, and translation

- One `DomainId` per active assignment/group. `Assignment::{id, client, domain, group,
  isolation_enforced}` exposes the opaque capability view; all operations validate the token and
  device membership.
- `allocate_buffer(&Assignment, DeviceId, pages) -> Result<BufferHandle, DeviceError>` allocates
  a contiguous simulated physical frame run (1..=`MAX_BUFFER_PAGES`), associated with the
  assignment/domain. `map_buffer(&Assignment, DeviceId, BufferHandle, iova, DmaPerms) ->
  Result<MappingHandle, DeviceError>` requires page-aligned IOVA under `IOMMU_IOVA_LIMIT`,
  non-empty permissions, an unmapped buffer, and no overlap inside that domain. Same IOVA in a
  different domain is independent and non-aliasing.
- `unmap_buffer(&Assignment, MappingHandle)` and `free_buffer(&Assignment, BufferHandle)` enforce
  lifetimes: `Allocated -> Mapped -> Allocated -> Freed`. Freeing a mapped buffer fails
  (`BufferStillMapped`); double unmap/free/remap-old-handle/double-map fail with stale/already
  errors; generations invalidate old handles; ownership mismatches do not consume state.
- `translate(device, iova, len, DmaAccess::{Read, Write}) -> Result<Translation, DeviceError>`
  enforces the device's domain, active mapping coverage, read/write permissions, and fail-closed
  errors for unmapped, unassigned, resetting, or quarantined devices.

### Interrupt isolation

- `route_interrupt(&Assignment, DeviceId, source, VectorId) -> Result<InterruptRoute,
  DeviceError>` requires an isolated-remapping-capable assigned device, in-range source, unique
  `(device, source)`, and a globally unique active vector across all routes. Devices without
  interrupt remapping fail with `InterruptIsolationUnavailable`.
- `simulate_interrupt(requester_bdf, source) -> Result<InterruptDelivery, DeviceError>` models the
  remapper lookup keyed by requester BDF + source. Unknown requester IDs, unassigned devices, and
  unrouted sources fail closed; deliveries are bounded and queued in a fixed pending table.
- `ack_interrupt(&Assignment, InterruptDelivery) -> Result<InterruptAck, DeviceError>` permits
  only the owning assignment to consume its token. Foreign acknowledgements leave the pending
  entry intact; double/stale acknowledgements fail. Disabling a route, releasing an assignment, or
  resetting the device invalidates every pending delivery from that route.

### Reset quarantine

- `begin_reset(DeviceId, ResetCause) -> Result<ResetTicket, DeviceError>` operates atomically on
  the device's whole IOMMU group. From `Assigned` it first tears down the assignment (domain,
  buffers, mappings, routes, pending interrupts) and reports the cleanup in `ResetTicket::cleanup`;
  from `Available` it starts a resource-free admin reset. All members enter `Resetting`; operations
  fail with `ResetInProgress` or stale handles.
- `complete_reset(ResetTicket, ResetOutcome::{ConfirmedClean, Unconfirmed, Failed})` accepts
  `ConfirmedClean` only if every member supports reset, returning the group to `Available`.
  `Unconfirmed`/`Failed`, or a clean completion on unsupported-reset hardware, transitions the
  whole group to terminal `Quarantined` (the unsupported case returns `ResetUnsupported` after
  quarantining fail-closed). Quarantined devices reject assignment (including all untrusted
  clients), translation, resets, and stale tokens with `DeviceQuarantined`.
- Reset tickets are scoped to one in-progress group reset; stale or reused tickets fail with
  `StaleResetTicket`.

### Cleanup, audit, and stats

- `stats() -> ManagerStats` reports bounded counters (`bridges_skipped`,
  `insufficient_isolation_denials`, assignments/domains/buffers/pages/mappings/routes
  created-vs-released, interrupt deliveries/acks/invalidations/drops, resets started/clean/
  quarantined, and devices quarantined).
- `audit() -> Result<AuditReport, DeviceError>` validates internal invariants: group member
  consistency, assignment/domain agreement, active domain uniqueness per group, buffer/mapping
  state and ownership, frame range and bitmap accounting, IOVA alignment/overlap, route
  assignment/vector/source uniqueness, and pending delivery/route agreement. `AuditReport::
  is_leak_free()` is true only with zero active assignments, resetting devices, domains, buffers,
  mappings, routes, pending interrupts, and allocated simulated frames.
- `pending_interrupt_count()` exposes the bounded pending queue depth.

## Published limits

Compile-time capacities (all failures are explicit errors, never allocation):

`MAX_DEVICES = 16`, `MAX_GROUPS = 8`, `MAX_CLIENTS = 16`, `MAX_DOMAINS = 4`,
`MAX_BUFFERS = 64`, `MAX_MAPPINGS = 16`, `MAX_ROUTES = 16`, `MAX_PENDING_INTERRUPTS = 8`,
`MAX_BUFFER_PAGES = 16`, `MAX_PHYS_FRAMES = 128`, `MAX_IRQ_SOURCES_PER_DEVICE = 8`,
`MAX_PCI_FUNCTIONS = 32`, `MAX_DISCOVERED_FUNCTIONS = 24`, `MAX_DISCOVERED_BUSES = 16`,
`PAGE_SIZE = 4096`, `IOMMU_IOVA_LIMIT = 1 << 48`, `SIMULATED_PHYS_BASE = 0x4000_0000`.

## Invariants

1. **No hardware qualification is representable.** The fixture is labeled `simulated_fixture`,
   all platform-facing status is `blocked`, PCI IDs are synthetic, and reports/tests never claim
   `status=pass` or physical isolation.
2. **Insufficient isolation stays unavailable to untrusted clients.** Untrusted assignment
   requires every member of the IOMMU group to have DMA remapping, interrupt remapping, and peer
   isolation. Refusals leave device state unchanged, increment the denial counter, and cover both
   singleton and group paths, including a group tainted by one weak peer.
3. **Exclusive, generation-safe ownership.** One active assignment per group/device; group
   members share one assignment/domain atomically; assignment IDs are unique and monotonic; old
   tokens cannot act after release, reset, reassignment, or quarantine.
4. **Domain isolation and fail-closed translation.** Each assignment has its own domain; same IOVA
   values in different domains map distinct buffers; permissions are enforced; unmapped, unassigned,
   resetting, and quarantined devices fault.
5. **Buffer lifetimes cannot leak or use-after-free.** Buffers move only through
   `Allocated -> Mapped -> Allocated -> Freed`; freeing mapped buffers fails; stale handles fail;
   teardown/reset frees every attached buffer, mapping, route, pending delivery, and frame.
6. **Interrupt isolation.** Routes are requester-ID/source qualified, vectors are unique, devices
   without interrupt remapping cannot route, pending deliveries are bounded and owner-acknowledged,
   and teardown/reset invalidates pending tokens.
7. **Reset quarantine is terminal and leak-free.** Reset is group-atomic; only confirmed clean
   reset with hardware reset support returns devices to `Available`; failure/unconfirmed/unsupported
   completion quarantines the group permanently for the manager with no residual resources.
8. **Transactional failures and auditable cleanup.** Capacity, ownership, state, and validation
   errors mutate nothing; `audit()` cross-checks all tables and simulated frame accounting, and
   `is_leak_free()` verifies zero residual resources after client/assignment/reset cleanup.
9. **No production `unsafe`, allocation, external crates, `unwrap`, `expect`, `panic`, `todo`,
   or placeholder returns.** The only fault-injection input is the simulated `ResetOutcome` passed
   to `complete_reset`, which is part of the software fixture boundary and must not exist as a
   client-controlled path in a physical backend.

## Simulation scope

Implemented and tested deterministically in software:

- PCI bus/bridge/multifunction enumeration against a synthetic config-space fixture (including
  malformed bus/cycle/multifunction/capacity negative cases) and firmware-table binding.
- Isolation classification, tainted-group propagation, untrusted refusal, trusted degraded labeling,
  exclusive assignment, stale-token rejection, and table capacity errors.
- Per-domain IOVA mapping/unmapping, overlap/alignment/range/permission enforcement, independent
  same-IOVA domains, buffer lifetimes, frame exhaustion, and audit leak checks.
- Interrupt requester-ID routing, vector/source uniqueness, bounded pending queue, ownership ack,
  stale/double ack rejection, and route/teardown/reset invalidation.
- Group reset cleanup, clean/unconfirmed/failed/unsupported quarantine, terminal refusal, and
  client/assignment cleanup conservation counters.
- Marker honesty and exact drill output.

The fixture is **not** a physical driver, hardware emulator, VT-d/AMD-Vi simulator, or board
qualification artifact. It models no device data path, actual memory contents/clearing, PCIe
transaction layer, or interrupt controller.

## Verification

The crate is delivered without modifying root workspace files. To run from the repository root,
temporarily add `"kernel/devices"` to root `Cargo.toml` `[workspace] members` (and restore the
root manifest/lock before committing), then run:

```sh
cargo +stable fmt -p auxos-kernel-devices -- --check
cargo +stable clippy -p auxos-kernel-devices --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-kernel-devices --offline --locked -- --nocapture
```

The contract suite prints:

```text
DMA_DRILL status=pass_simulated qualification=simulated_fixture physical_isolation=blocked pci_bound=7 bridges_skipped=1 groups=5 pci_discovery=1 pci_bind=1 iommu_domains=1 dma_buffers=1 buffer_lifetimes=1 permission_enforcement=1 irq_isolation=1 irq_ack=1 exclusive_assignment=1 reset_quarantine=1 insufficient_isolation_denied=3 cleanup_leaks=0 physical_hardware=absent
```

## Temporary scaffolding / removal plan

This crate is a deterministic software state machine/fixture for DMA. When the native kernel
device layer exists:

1. **Real discovery and firmware tables:** replace `SimulatedPciFabric`/profile fixtures with
   ECAM (or legacy config) PCI enumeration and ACPI `MCFG`/`DMAR`/`IVRS` + observed ACS parsing;
   keep the fail-closed missing-profile default (a discovered endpoint without measured isolation
   data stays unavailable to untrusted clients).
2. **Real IOMMU domains:** implement domain allocation and mapping over VT-d/AMD-Vi page tables,
   IOTLB/context invalidation, and DMA fault reporting behind the same mapping/permission/audit
   contract; replace simulated frame addresses and `translate` with hardware-enforced mappings.
3. **Real interrupt remapping:** install requester-ID-qualified interrupt-remap/MSI-X entries and
   wire route enable/disable/pending-ack to the platform interrupt controller; preserve vector
   uniqueness, ownership, bounded queues, and teardown invalidation.
4. **Real reset and quarantine:** replace the caller-supplied `ResetOutcome` with hardware
   reset-completion observation (FLR/bus/device reset with timeout); ensure only privileged kernel
   paths can trigger reset and that failures quarantine the whole group permanently. Move
   `ResetOutcome`/fixture-only paths behind test gating once a physical backend exists.
5. **Physical acceptance:** on the qualified reference board(s), capture named VT-d/AMD-Vi + IR +
   ACS group evidence, run hostile/insufficient-isolation devices against untrusted clients, verify
   reset cleanup and zero leaks on real memory, and complete independent `DMA` verification before
   recording physical acceptance. Retain these deterministic tests as a protocol conformance oracle
   and remove the fixture-only scaffolding once the native backend covers the same contract.
