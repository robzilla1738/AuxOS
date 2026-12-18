# ADR-0035: NPU Probe Protocol, Capability Matrix, and Simulation-Only Qualification Gate

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `NPROBE` / `NPU` (Release 1 probe surface / Release 3 qualification boundary)
- **Owners**: Drivers & Device Qualification

## Problem

NPROBE/NPU requires candidate NPU discovery, firmware/model loading, operation, memory
isolation, telemetry, teardown, and reset capability inspection with honest board
provenance, while keeping physical qualification strictly separate. No physical NPU is
attached in this environment; candidate PCI identities/firmware are unresolved pending
physical probing, and QEMU Q35 exposes no NPU. The workspace needs a deterministic capability
matrix and protocol fixture that cannot represent or claim hardware qualification.

## Decision

1. **No representable hardware-qualified state (`drivers/npu`)**:
   - `Qualification` has only `Unsupported`, `SimulationOnly`, and `PendingPhysicalProbe`
     variants; it deliberately has no physically qualified variant. `PhysicalQualification`
     has only `Blocked`, and every report carries `physical_qualification = blocked`.
   - `FirmwareIntegrity` has only `SimulatedFixtureOnly`; `UnsupportedProbe.qualification`
     is always `Unsupported`. `Diagnostic`, `DiagnosticSeverity`, and `Blocker` provide
     stable machine-readable evidence codes.
2. **Candidate capability matrix and board-aligned honesty checks**:
   - `CANDIDATES` covers `primary-x86_64:npu` (Intel AI Boost NPU / ivpu), `alternate-x86_64:npu`
     (AMD Ryzen AI XDNA 2 / amdxdna), and `qemu-q35-reference:npu` (QEMU Q35 with no NPU).
     Candidate PCI `device_id`/`subsystem_id`/silicon revision and firmware are
     `pending_physical_probe`; QEMU is `unsupported`.
   - `probe_board` returns explicit unsupported results with diagnostics
     (`NoPhysicalNpuPresent` for QEMU Q35; `PhysicalHardwareUnavailable` for unattached
     physical candidates); unknown boards error. `write_capability_matrix_json` serializes
     the checked-in `capability-matrix.json` canonically and byte-identically.
   - `tools/check_capability_matrix.py` validates the JSON matches the simulator serializer
     and mirrors NPU candidate fields/gaps from `platform/boards`, preserving honesty rules,
     pending identities, and physical blockers.
3. **Simulation-only protocol fixture (`SimulatedNpu`)**:
   - Fixture probe reports `label=software_simulation_only`,
     `qualification=simulation_only`, `physical_qualification=blocked` with all eight
     capabilities marked `simulated_supported`.
   - Protocol enforces fail-closed firmware handshake (phase/ABI version checks), bounded
     `AUXNPU01` fixture model load/unload (magic, version, size limits, device-memory
     budget, deterministic FNV-1a64 digest), four supported opcodes with bounded operand
     sizes/quotas and deterministic transcript receipts (not inference output), bounded
     simulated device-memory map/unmap handles and combined budget, telemetry with
     `Simulated` protocol counters and `Unavailable` hardware counters (never coerced to
     zero), quiescent-only reset, and teardown reporting zero leaked bytes in the simulated
     account. All failures leave state/accounting intact.
4. **Explicit physical blockers and qualification gate**:
   - No physical NPU attached; no PCI enumeration/MMIO/DMA/IOMMU/VT-d/AMD-Vi path; no vendor
     firmware loading/signature verification; no real inference or model evaluation; no
     hardware cycle/energy/queue/transfer counters; no hardware memory clearing; no PCIe
     FLR/ivpu/XDNA mailbox reset recovery.
   - Primary and alternate candidate `device_id`/`subsystem_id`/silicon revisions remain
     `pending_physical_probe`; firmware blobs are proprietary/signed with versioned ABI.
     QEMU Q35 is never qualification-eligible. Only independent Release 3 NPU verification
     on named hardware (real inference quality, transfer costs, resource/accounting limits,
     memory clearing, thermal load, recovery) may establish qualification; the crate never
     self-qualifies.

## Rejected Alternatives

- **Adding a qualified variant or hardware success marker to the simulation**: Rejected;
  the type system omits qualified states and every fixture report is labeled
  `simulation_only` / `blocked`.
- **Treating QEMU or absent hardware as evidence of support**: Rejected; QEMU is
  `unsupported` and unattached boards return explicit unsupported diagnostics.
- **Coercing unavailable hardware counters to zero or calling receipts inference output**:
  Rejected; unavailable counters have no value, and operation outputs are protocol
  transcript digests only.
- **Skipping matrix provenance checks**: Rejected; Rust tests enforce canonical byte
  equality and a Python validator aligns the matrix with `platform/boards`.
- **Using simulation to claim NPROBE/NPU roadmap completion**: Rejected; physical blockers
  and the independent qualification gate remain explicit.

## Invariant

- No hardware-qualified claim is representable; `PhysicalQualification::Blocked`,
  `FirmwareIntegrity::SimulatedFixtureOnly`, and unsupported probes are the only outcomes.
- Simulation labels appear on probe, receipts, unload/teardown/reset reports, and
  telemetry; hardware counters remain `Unavailable` with `value() == None`; matrix
  `qualifies_hardware` is false.
- Firmware negotiation, image parsing, memory budgets, buffer handles, operand sizes/quotas,
  reset quiescence, and invalid handles fail closed without corrupting state; teardown
  reports zero leaked simulated bytes; matrix JSON matches serializer and board fields.

## Verification Method

- `python3 -B drivers/npu/tools/check_capability_matrix.py --check` verifies the checked-in
  matrix matches serializer and `platform/boards` provenance.
- `cargo +stable fmt -p auxos-npu-probe --check`,
  `cargo +stable clippy -p auxos-npu-probe --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-npu-probe --offline --locked -- --nocapture` exercise
  matrix/probes, labels, firmware/model/ops/limits, memory accounting, teardown/reset, and
  telemetry, printing
  `NPU_DRILL status=pass_simulated mode=software_simulation_only qualification=simulation_only physical_qualification=blocked probe=1 unsupported=1 capability_matrix=1 model_ops=1 memory_isolation=1 teardown=1 telemetry=1 reset=1 protocol_limits=1`.
- `./build/verify.py verify-nprobe --out-dir target/verify-out/NPROBE` runs the pin-gated
  NPROBE/NPU verification suite (integration wiring in the root verifier; the orchestrator
  may reconcile `verify-npu` naming).
- Physical NPU qualification remains blocked and unverified.

## Migration Trigger

When a candidate board is attached with immutable evidence under
`platform/boards/evidence/` advancing its NPU entry from `candidate` to `measured_hardware`:
add a hardware probe backend that enumerates PCI under the board IOMMU domain and records
measured identity, firmware handshake, capabilities, counters, and reset observations;
replace the simulated handshake with vendor firmware loading and signature/version
verification; replace fixture image/transcripts with real model/inference loading wired to
accounting and measured telemetry; verify IOMMU isolation, memory clearing, and FLR/mailbox
reset recovery; then let independent Release 3 NPU verification establish qualification
(using alternate XDNA 2 if primary fails). Only after that may qualification types be
extended; retain or gate `SimulatedNpu` as a labeled protocol regression fixture.
