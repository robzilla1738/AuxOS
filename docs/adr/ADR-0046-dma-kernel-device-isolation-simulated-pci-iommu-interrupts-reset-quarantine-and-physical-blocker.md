# ADR-0046: DMA Kernel Device Isolation — Simulated PCI Discovery, IOMMU Domains, Interrupt Remapping, Reset Quarantine, and Physical Blocker

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `DMA` (Release 1)
- **Owners**: Kernel & Device Safety Engineering

## Problem

DMA requires PCI discovery, interrupt isolation, IOMMU domains, exclusive device/group
assignment, buffer lifetimes, and reset quarantine, and is accepted only when isolation
and cleanup are verified on physical hardware, with insufficiently isolated devices kept
unavailable to untrusted clients. No ECAM transport, VT-d/AMD-Vi hardware, interrupt
remapper, PCIe reset controls, or physical board evidence exists in this environment, so
the protocol must be specified and exercised as a deterministic software state machine
with explicit hardware blockers.

## Decision

1. **Bounded `no_std` protocol crate (`kernel/devices/`)**:
   - `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, zero-dependency
     fixed-capacity crate (`auxos-kernel-devices`), now a root workspace member, uses
     checked arithmetic and explicit errors with no allocation, `unwrap`, `expect`,
     `panic`, or placeholder returns.
   - `SimulatedPciFabric` serves synthetic config-space dwords for a deterministic bus/
     bridge/multifunction fabric (`SIMULATED_VENDOR_ID = 0x5349`, synthetic BDFs/fields);
     enumeration walks bus 0 and PCI-to-PCI bridges with bridge-cycle/duplicate/capacity
     fail-closed checks. `DeviceManager::bind` binds every discovered non-bridge endpoint
     to a required firmware profile, skipping bridges and rejecting missing/duplicate/
     unknown profiles.
2. **Isolation policy, exclusive group assignment, and fail-closed refusal**:
   - Each `DeviceFirmwareProfile` declares DMA remapping, interrupt remapping, peer
     isolation, reset support, and interrupt sources; `IsolationReport` reports per-device
     capabilities and group-wide `untrusted_assignable` only when every group member has
     all three isolation properties.
   - `register_client` fixes trust (`Trusted`/`Untrusted`) once. Untrusted assignment of a
     group missing remapping/interrupt-isolation/peer-isolation returns
     `InsufficientIsolation` and leaves state unchanged with a denial counter; singleton
     groups use `assign_device`, multi-device groups require atomic `assign_group`.
     Trusted clients may receive only an explicitly degraded
     `Assignment::isolation_enforced() == false` token for non-isolatable groups; it is not
     an isolation claim and still refuses interrupt remapping when absent.
   - Assignment is exclusive per group, group members share one assignment/domain
     atomically, IDs/generations are monotonic and stale tokens fail closed.
3. **Domains, buffer lifetimes, translation, interrupts, and reset quarantine**:
   - One `DomainId` per active assignment; `allocate_buffer` reserves contiguous
     simulated physical frames, `map_buffer` requires aligned IOVA/permissions/non-overlap
     inside the domain, and lifetimes move only `Allocated -> Mapped -> Allocated -> Freed`
     with stale handles rejected. `translate` enforces ownership, active mapping bounds,
     read/write permissions, and fail-closed faults for unassigned/resetting/quarantined
     devices.
   - `route_interrupt` requires interrupt-remapping capability, unique `(device, source)`
     and globally unique active vectors; `simulate_interrupt` looks up requester BDF +
     source in a bounded pending queue; only the owning assignment can acknowledge, and
     route disable/assignment release/reset invalidate pending deliveries.
   - `begin_reset` operates atomically on the whole group, tears down assignment/domain/
     buffers/mappings/routes/pending interrupts, and enters `Resetting`. Only
     `ConfirmedClean` completion on reset-capable hardware returns to `Available`;
     `Unconfirmed`, `Failed`, or clean completion on unsupported reset enters terminal
     `Quarantined`, which rejects assignment (including untrusted), translation, resets,
     and stale tokens.
   - `stats()` and `audit()` validate internal table/ownership/frame invariants;
     `AuditReport::is_leak_free()` requires zero residual assignments, domains, buffers,
     mappings, routes, pending interrupts, and frames.
4. **Explicit software/simulation/physical blockers**:
   - **Simulation**: all PCI IDs, groups, capabilities, frames, interrupt deliveries,
     address translations (`SIMULATED_PHYS_BASE = 0x4000_0000`), and `ResetOutcome` values
     are synthetic fixture inputs; imports `SIMULATION_LABEL = "simulated_fixture"` and
     `PHYSICAL_ISOLATION_STATUS = "blocked"`; drill emits
     `DMA_DRILL status=pass_simulated ... physical_isolation=blocked`.
   - **Physical**: no PCIe ECAM/legacy config or ACPI `MCFG`/`DMAR`/`IVRS` capture, no
     real IOMMU page tables/IOTLB/context invalidation or DMA fault reporting, no real
     interrupt-remapping/MSI-X/vector hardware path, no PCIe FLR/bus reset confirmation,
     no hostile DMA/ACS peer-isolation hardware test, no measured cleanup, and no
     integration with kernel `SMP`/`BOOT`/`platform/boards` physical evidence.
   - **Acceptance**: the roadmap's physical isolation/cleanup acceptance is **BLOCKED**;
     tests prove protocol invariants only and must not record a DMA pass in
     `planning/state.json`.

## Rejected Alternatives

- **Allowing untrusted clients onto partially isolated groups or a group with one weak
  peer**: Rejected; refusal is group-wide, transactional, and counted, and trusted-only
  degraded tokens are explicitly non-isolated.
- **Treating freshly allocated or stale handles as valid after free/release/reset**:
  Rejected; monotonic generations invalidate old buffers/mappings/assignments/tickets.
- **Completing reset from address arithmetic or client-chosen `ConfirmedClean` as a
  physical claim**: Rejected; reset outcome is a clearly labeled simulated fixture input
  and physical reset verification remains blocked.
- **Returning failed/unconfirmed/unsupported reset devices to service**: Rejected;
  terminal whole-group quarantine prevents reuse and leaks.
- **Using real port I/O, MMIO, or unsafe hardware access for testability**: Rejected; the
  state machine is allocation-free safe Rust with no hardware side effects.

## Invariant

- Bounded fixed-capacity tables and leak-free cleanup: teardown/release/reset reclaims
  all buffers, mappings, routes, pending interrupts, and simulated frames; `audit()`
  fails on any inconsistency and `is_leak_free()` requires zero residual resources.
- Insufficient isolation is never assignable to untrusted clients; group memberships,
  exclusivity, vector/source uniqueness, and generation-tagged token validation hold
  across discovery, assignment, translation, interrupt delivery, and reset.
- Reset quarantine is terminal and group-atomic; only confirmed clean reset on supported
  hardware restores service; every state transition is checked-arithmetic/fail-closed.
- Reports always label simulation and blocked physical isolation.

## Verification Method

- From the repository root:
  - `cargo +stable fmt -p auxos-kernel-devices -- --check`
  - `cargo +stable clippy -p auxos-kernel-devices --all-targets --offline --locked -- -D warnings`
  - `cargo +stable test -p auxos-kernel-devices --offline --locked -- --nocapture`
- Contract tests cover simulated PCI/bridge/multifunction enumeration and malformed
  topology, binding capacity/profile failures, isolation classification and tainted-group
  refusal, trusted degraded labeling, exclusive/stale assignment handling, per-domain
  IOVA translation/permissions/overlap, buffer lifetime and frame exhaustion, interrupt
  routing/ack/invalidation, reset cleanup and quarantine outcomes, audit/leak-free
  accounting, and exact honest drill output:
  `DMA_DRILL status=pass_simulated qualification=simulated_fixture physical_isolation=blocked pci_bound=7 bridges_skipped=1 groups=5 ... cleanup_leaks=0 physical_hardware=absent`.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-dma`.
- **Blocked**: physical IOMMU/interrupt/reset isolation and hostile-DMA cleanup remain
  unverified on hardware; no physical DMA acceptance is claimed.

## Migration Trigger

When qualified physical board(s) with VT-d/AMD-Vi, interrupt remapping, and documented
ACS/IOMMU-group topology are attached: implement native kernel discovery and firmware
table parsing (ECAM/ACPI `MCFG`/`DMAR`/`IVRS`, observed ACS), real IOMMU domain/mapping/
IOTLB/fault paths, real interrupt-remapping/MSI-X programming, and hardware reset
completion with privileged reset control only. Keep the same fail-closed isolation,
exclusive assignment, lifetime, vector, reset-quarantine, and audit contracts; move
`ResetOutcome`/simulated fixtures behind test-only gating and run hostile isolation and
measured cleanup tests on the named board. Only after independent clean-revision
verification of physical isolation and zero-leak cleanup may `planning/state.json`
record DMA pass; remove simulation scaffolding from production builds while retaining
the deterministic protocol suite as conformance coverage.
