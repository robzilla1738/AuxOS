# AuxOS NPROBE/NPU Software Surface (`drivers/npu`)

`auxos-npu-probe` is the deterministic software surface for roadmap task **NPROBE**
("Bring up NPU discovery and inspect model loading, firmware, counter and reset support on
candidate hardware") and the protocol boundary for Release 3 **NPU**. Physical NPU
qualification is **blocked** in this environment: no NPU hardware is attached, candidate PCI
identities/firmware are `pending_physical_probe`, and Release 3 NPU requires real inference on
named hardware. This crate never claims hardware qualification.

The crate is `#![cfg_attr(not(test), no_std)]`, `#![forbid(unsafe_code)]`, uses only `core`,
and is built with the workspace lints (`clippy::unwrap_used`, `expect_used`, `panic`, `todo`,
`unimplemented`, `undocumented_unsafe_blocks` denied). Production code contains no `unsafe`,
`unwrap`, `expect`, or panic paths.

## Contents

- `Cargo.toml` — crate `auxos-npu-probe` with no external dependencies.
- `src/lib.rs` — common types: `Qualification`, `PhysicalQualification`, `Capability`,
  `CapabilityStatus`, `CapabilityEntry`, `Blocker`, `Diagnostic`.
- `src/matrix.rs` — candidate capability matrix derived from `platform/boards`, explicit
  unsupported board probes with diagnostics, and deterministic JSON rendering.
- `src/protocol.rs` — firmware/model/operation/memory/telemetry/teardown/reset state machine for
  the clearly labeled software fixture (`SimulatedNpu`), enforcing bounded protocol limits.
- `capability-matrix.json` — checked-in machine-readable matrix covering the primary, alternate,
  and emulated reference boards from `platform/boards/boards/*.json`.
- `tests/npu_contract.rs` — contract tests covering matrix/metrics, probes, unsupported results,
  firmware/model operations, memory isolation accounting, teardown/reset limits, and the drill
  marker.
- `tools/check_capability_matrix.py` — stdlib Python validator proving the matrix matches the
  `platform/boards` NPU entries and honesty rules.

## Public API

Common (crate root):

- `Qualification::{Unsupported, SimulationOnly, PendingPhysicalProbe}` — deliberately has **no**
  physically qualified variant.
- `PhysicalQualification::Blocked` — the only variant; every report carries
  `physical_qualification = blocked`.
- `Capability::ALL` — `discovery_identity`, `firmware_handshake`, `model_loading`,
  `supported_ops`, `memory_isolation`, `teardown`, `telemetry`, `reset`.
- `Diagnostic` / `DiagnosticSeverity` / `Blocker` — stable machine-readable codes and details.

Capability matrix (`matrix`):

- `CANDIDATES` — three candidate entries: `primary-x86_64:npu` (Intel AI Boost NPU, ivpu),
  `alternate-x86_64:npu` (AMD Ryzen AI XDNA 2 NPU, amdxdna), and `qemu-q35-reference:npu`
  (explicitly unsupported; QEMU Q35 has no physical NPU).
- `candidate(board_id) -> Option<&'static CandidateDevice>` — lookup by board id.
- `probe_board(board_id) -> Result<UnsupportedProbe, ProbeError>` — in this software-only
  environment every known board returns an explicit unsupported result with diagnostic evidence
  (`NoPhysicalNpuPresent` for QEMU Q35; `PhysicalHardwareUnavailable` for unattached physical
  candidates). Unknown boards fail with `ProbeError::UnknownBoard`.
- `write_capability_matrix_json(&mut impl core::fmt::Write)` — deterministic serializer;
  `CAPABILITY_MATRIX_JSON` is the checked-in canonical document and tests require byte equality.
- `PHYSICAL_BLOCKERS` — global physical blockers.

Protocol and simulation fixture (`protocol`):

- `SimulatedNpu::probe() -> SimulatedProbe` — labeled simulation-only report (`label =
  software_simulation_only`, `qualification = simulation_only`, `physical_qualification =
  blocked`) with all eight capabilities marked `simulated_supported`, firmware identity
  (`FirmwareIntegrity::SimulatedFixtureOnly`), supported opcodes, limits, diagnostics, and
  blockers.
- `initialize_firmware(host_major, host_minor) -> Result<FirmwareInfo, NpuError>` — simulated
  handshake; rejects phase re-entry and ABI version mismatches fail-closed.
- `load_model(&[u8]) -> Result<ModelInfo, NpuError>` / `unload_model() ->
  Result<UnloadReport, NpuError>` — bounded `AUXNPU01` fixture image loading (magic, version,
  9-byte minimum, 64 KiB maximum, device-memory budget), deterministic FNV-1a64 model digest,
  explicit unload release.
- `execute_op(opcode, &[u8]) -> Result<OpReceipt, NpuError>` — four supported protocol opcodes
  (`quantized_matmul`, `vector_add`, `relu`, `softmax`), bounded operand size and per-load
  quota, deterministic transcript receipts. Receipts are protocol transcript digests, **not**
  model inference output. Unsupported opcodes return `NpuError::UnsupportedOp` with diagnostic
  code `unsupported_opcode`.
- `map_buffer(len) -> Result<BufferHandle, NpuError>` / `unmap_buffer(handle)` — simulated
  device-memory arena accounting with per-buffer (64 KiB), slot (4), mapped-total (64 KiB), and
  combined device-memory (96 KiB) limits; invalid/reused handles are rejected.
- `telemetry() -> TelemetrySnapshot` — protocol counters are `CounterReading::Simulated`;
  unavailable hardware counters (`engine_cycles`, `energy_joules`, `queue_wait_ns`,
  `transfer_bytes`) are `CounterReading::Unavailable` with `value() == None`; unavailable is
  never coerced to zero. `Measured`/`Estimated` labels exist for future hardware backends.
- `teardown() -> TeardownReport` — releases model and mapped-buffer accounting, returns
  `leaked_bytes = 0`, clears firmware/model state, and returns the device to `Discovered`.
- `reset() -> Result<ResetReport, NpuError>` — allowed only when quiescent (no loaded model and
  no active buffers); active resources return `ResetBlockedActiveResources` with counts.
- `NpuError::code()`, `summary()`, `diagnostic()`, and `Display` — structured protocol failure
  evidence; all failures are fail-closed and leave accounting intact.

## Invariants

1. **No hardware qualification claim is representable.** `Qualification` omits a qualified
   variant, `PhysicalQualification` has only `Blocked`, `FirmwareIntegrity` has only
   `SimulatedFixtureOnly`, and `UnsupportedProbe::qualification` is always `Unsupported`.
2. **Simulation is labeled everywhere.** The fixture probe, operation receipts, unload report,
   teardown report, reset report, and telemetry all carry `Qualification::SimulationOnly`; the
   matrix `simulation_fixture` section has `qualifies_hardware: false`.
3. **Unavailable counters are unknown, never zero.** Hardware cycle/energy/queue/transfer
   counters have label `unavailable` and `value() == None`; fixture telemetry uses `simulated`.
4. **Protocol limits fail closed.** Firmware negotiation, image parsing, memory budgets, mapped
   buffers, operand size, op quota, reset quiescence, and invalid handles reject without
   corrupting state; teardown explicitly reports zero leaked bytes in the simulated account.
5. **Matrix provenance is checked.** `capability-matrix.json` is byte-identical to
   `write_capability_matrix_json` output (Rust test) and mirrors the candidate NPU fields from
   `platform/boards` (Python validator); physical blockers and pending identities stay visible.
6. **QEMU Q35 is never qualification-eligible.** It is represented as unsupported and its
   documentation gap preserving the roadmap honesty rule is copied into the matrix.

## Simulation Scope

The software fixture is intentionally **not** an NPU driver, simulator of NPU mathematics, or
qualification artifact:

- It does not enumerate PCI, touch MMIO/DMA, run IOMMU/VT-d/AMD-Vi, verify firmware signatures,
  load vendor blobs, measure cycles/energy, execute real neural-network graphs, or perform PCIe
  FLR/mailbox reset.
- `execute_op` produces deterministic FNV-1a64 transcript receipts and enforces bounded
  protocol state only; it is not inference output, quality measurement, or model evaluation.
- Memory isolation is bounded byte/handle accounting, not hardware memory zeroing or IOMMU
  isolation proof.
- Its test output is explicitly `status=pass_simulated`; it proves protocol coverage only. Per
  `platform/boards` gaps and Roadmap section 13, a simulated NPU cannot establish NPROBE or NPU
  qualification.

## Physical Blockers

Reported globally and per candidate in `capability-matrix.json`:

- **No physical NPU attached:** the offline build/test environment has only software simulation
  and QEMU Q35; no physical PCI probe backend exists.
- **Primary candidate (`primary-x86_64`, Intel AI Boost NPU / Arrow Lake-S, ivpu):** PCI
  `device_id`, `subsystem_id`, and silicon revision are `pending_physical_probe`; vendor is
  `0x8086`. Firmware `intel-fw-npu` (`linux-firmware/intel/vpu`) is a signed proprietary blob
  with a versioned IPC ABI. IOMMU-backed context isolation, group separation, memory clearing on
  teardown, hardware cycle/energy counters, and PCIe FLR/ivpu recovery from stalled graphs are
  unverified. 13 TOPS may also be insufficient for Release 3 PLACE targets.
- **Alternate candidate (`alternate-x86_64`, AMD Ryzen AI XDNA 2 NPU, amdxdna):** PCI
  `device_id`, `subsystem_id`, and AIE2P silicon revision are `pending_physical_probe`; vendor
  is `0x1022`. Firmware `amdnpu/npu.sbin` is a signed proprietary blob with strict protocol
  major-version coupling (`aie2_check_protocol`). IOMMU-backed hardware contexts, ATS/PRI
  isolation, memory zeroing on teardown, hardware counters, and NPU mailbox/PCIe reset recovery
  under hostile graphs are unverified.
- **Emulated reference (`qemu-q35-reference`):** QEMU Q35 exposes no physical NPU. It is
  `unsupported` and never eligible for NPROBE/NPU qualification.
- **Qualification gate:** only Release 3 `NPU` can establish qualification by running real
  inference on named hardware and verifying quality, transfer costs, resource accounting limits,
  memory clearing, thermal load, and recovery. A missing qualified NPU keeps the G3 device
  requirement open and remains visible in the device matrix; if the primary board fails, the
  alternate XDNA 2 board is the documented migration target.

## Verification

The crate lives under `drivers/npu` and is delivered without modifying root workspace files;
temporarily add `"drivers/npu"` to root `Cargo.toml` `[workspace] members` (then restore the root
manifest/lock in your workflow) or verify from an integrating workspace with the same member list:

```sh
python3 -B drivers/npu/tools/check_capability_matrix.py --check
cargo +stable fmt -p auxos-npu-probe -- --check
cargo +stable clippy -p auxos-npu-probe --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-npu-probe --offline --locked -- --nocapture
```

Tests cover the capability matrix/JSON sync, board probe unsupported results and diagnostics,
simulation probe labeling/declarations, firmware/model/operation limits and labels, operation
quota, memory isolation accounting, teardown zero-leak behavior, reset quiescence, and print:

```
NPU_DRILL status=pass_simulated mode=software_simulation_only qualification=simulation_only physical_qualification=blocked probe=1 unsupported=1 capability_matrix=1 model_ops=1 memory_isolation=1 teardown=1 telemetry=1 reset=1 protocol_limits=1
```

## Migration Plan

1. **Physical probe backend:** when a candidate board is attached with immutable evidence in
   `platform/boards/evidence/` and its NPU entry advances from `candidate` to
   `measured_hardware`, add a hardware probe transport/backend that enumerates the PCI function
   under the board IOMMU domain and records measured identity, firmware handshake, capabilities,
   counters, and reset observations. Replace the current explicit unsupported board probe result
   with measured entries only for fields backed by captured evidence.
2. **Firmware and signed blobs:** replace the simulated ABI handshake with vendor firmware
   loading and signature/version verification for the named device (`intel-fw-npu`/ivpu or
   `amdnpu/npu.sbin`/amdxdna), keeping the same version-mismatch fail-closed structure.
3. **Real model operations and accounting:** swap the fixture image format/transcript receipts
   for the real model loader and NPU operation set, wire transfer/residency/engine/queue/energy
   telemetry into `services/accounting` with `Measured`/`Estimated` labels, and prove memory
   clearing and IOMMU isolation on teardown.
4. **Reset/recovery and qualification:** exercise PCIe FLR, ivpu cold reset, or XDNA mailbox
   reset under stalled/hostile graphs, verify recovery and quarantine, then let independent
   Release 3 `NPU` verification (real inference quality, transfer costs, resource/accounting
   limits, thermal load) establish qualification. Only that independent NPU gate may extend the
   qualification types beyond `Blocked`; this crate must not self-qualify.
5. **Fixture disposition:** retain `SimulatedNpu` only as an explicitly labeled protocol
   regression fixture (or move it behind test-only gating if release policy requires excluding
   simulation paths); remove fixture-only scaffolding once the physical backend covers the same
   protocol tests. If the primary Intel NPU fails qualification, promote the alternate XDNA 2
   board using the same matrix mechanisms.
