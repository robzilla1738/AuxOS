# AuxOS Reference Boards & Peripheral Qualification Matrices (`BOARD`)

This directory owns the Release 0 **`BOARD`** task: selecting the primary x86-64 reference workstation, identifying a silicon-diverse alternate x86-64 board, publishing machine-readable firmware and peripheral matrices, and enforcing honesty invariants on hardware qualification claims.

## Contents

- [SELECTION.md](SELECTION.md) — ADR-BOARD-001: Roadmap section 19 ranking rubric, scoring matrix, selected primary & alternate workstations, rejected alternatives, invariants, and migration triggers.
- [registry.json](registry.json) — Machine-readable index binding the primary physical board, alternate physical board, and non-qualifying QEMU Q35 virtual reference target.
- [boards/primary-x86_64.json](boards/primary-x86_64.json) — **Lenovo ThinkStation P3 Tiny Gen 2** (Intel Core Ultra 7 265 vPro / Q870, Intel VT-d, Xe-LPG, Intel I219-LM, rear RS-232 + AMT SOL, PCIe 4.0 slot, Intel AI Boost NPU). All devices start at `candidate`.
- [boards/alternate-x86_64.json](boards/alternate-x86_64.json) — **Framework Desktop Mainboard** (Mini-ITX, AMD Ryzen AI Max+ 395 / Strix Halo, AMD-Vi, RDNA 3.5 Radeon 8060S, XDNA 2 50-TOPS NPU, open Zephyr EC, PCIe 4.0 x4 slot). All devices start at `candidate`.
- [boards/qemu-q35-reference.json](boards/qemu-q35-reference.json) — **QEMU 10.2.1 x86-64 Q35 + EDK2 OVMF** virtual reference (`kind: "emulated_vm"`, `qualification_status: "emulated_only"`), aligned with `boot/qemu/machine.json` and `build/pins.lock.json`. Never eligible for physical qualification.
- [validate.py](validate.py) — Pure Python 3.10+ stdlib schema & honesty validator and deterministic Markdown/JSON documentation-gap report generator.
- [test_validate.py](test_validate.py) — Positive and negative `unittest` suite verifying schema checks, honesty invariants, path containment, emulated-VM exclusion, and report determinism.

## Reproduction & Validation Commands

Requires Python 3.10+ (zero third-party dependencies).

From the repository root (`/Users/robert/Desktop/AuxOS`):

```sh
# 1. Validate registry.json and all referenced board matrices
python3 platform/boards/validate.py

# 2. Generate deterministic documentation-gap reports (Markdown or JSON)
python3 platform/boards/validate.py --report markdown
python3 platform/boards/validate.py --report json

# 3. Write a gap report to an isolated output path
python3 platform/boards/validate.py --report json --output /tmp/board-gaps.json
```

Run the positive and negative unit test suite:

```sh
cd platform/boards && python3 -m unittest -v
```

## Enforced Honesty Invariants

`validate.py` fails closed (exit code `1`) on any of the following:

1. Any device marked `detected`, `functional`, or `qualified` without:
   - `identity.identity_status == "measured_hardware"`,
   - strictly formatted measured identity fields (`^0x[0-9a-f]{4}$` PCI vendor/device, `^0x[0-9a-f]{2}$` revision, `^0x[0-9a-f]{4}:0x[0-9a-f]{4}$` physical subsystem ID, or documented non-PCI ACPI/ISA formats for Intel VT-d `ACPI:DMAR` / `DRHD:0x...`, non-PCI serial `PNPxxxx`/`ACPI:SPCR`, and `ACPI:FADT` / `PM1A:0x...`),
   - a non-empty relative `evidence_ref` inside the dedicated `platform/boards/evidence/` directory (never a source file or directory ancestor), AND
   - a matching lowercase 64-character `evidence_sha256` digest verified against the file bytes.
2. Any `unsupported` device on a `physical_workstation` without diagnostic `evidence_ref` + matching `evidence_sha256` (or still marked `pending_physical_probe`).
3. Any `candidate` device claiming `measured_hardware` or attaching a non-null `evidence_ref` or `evidence_sha256`.
4. Any `emulated_vm` board claiming `qualification_status != "emulated_only"` or any emulated device claiming `status == "qualified"`.
5. Any `physical_workstation` board claiming `qualified_physical` while board-level firmware/revision/CPUID/IOMMU probes remain unmeasured or any core Release 0/1 subsystem (`serial_debug`, `dma_iommu`, `display`, `storage`, `input_usb`, `network_wired`, `power_reset`) is not `qualified`.
6. Any board missing one of the nine required subsystems (`dma_iommu`, `display`, `storage`, `input_usb`, `network_wired`, `power_reset`, `gpu`, `npu`, `serial_debug`), or a registry missing a silicon-diverse physical alternate board.

## `METAL` Physical Bring-Up Handoff Checklist

Before advancing any device in `boards/primary-x86_64.json` (or `boards/alternate-x86_64.json`) from `candidate` to `detected` during `METAL`:

1. **Confirm SKU & UEFI configuration**:
   - Verify Lenovo ThinkStation P3 Tiny Gen 2 is configured **without** a discrete NVIDIA GPU and **with** the rear RS-232 punch-out serial port FRU installed.
   - Apply all `firmware.required_uefi_settings` (VT-d + IR enabled, Intel VMD disabled, RS-232 + AMT SOL enabled, pure UEFI without CSM).
2. **Capture immutable physical probe artifacts** inside the dedicated `platform/boards/evidence/` directory (referenced relative to `platform/boards/evidence/`, with matching lowercase SHA-256 recorded in `evidence_sha256`):
   - Native serial boot trace (`115200 8N1`) from physical RS-232 (or AMT SOL) containing the reconciled UEFI memory map and boot measurement record.
   - Exact board revision, CPUID signature, UEFI firmware version string, and SHA-256 of the installed firmware capsule/image.
   - Raw ACPI tables (`SPCR`, `DMAR`/`IVRS`, `MCFG`, `FADT`) and full PCIe topology dump (`BDF`, `vendor_id`, `device_id`, `subsystem_id`, `revision`, capability list including ACS/FLR).
   - Observed IOMMU group layout per PCIe device.
3. **Update the matrix honestly**:
   - Replace `pending_physical_probe` values ONLY for fields actually measured in the captured artifact.
   - Set `identity.identity_status` to `"measured_hardware"`, update `status` to `"detected"` (or higher only once the corresponding `verification_criteria` are met), attach the relative `evidence_ref` path and its lowercase `evidence_sha256` digest, and remove only the closed items from `documentation_gaps`.
   - Re-run `python3 platform/boards/validate.py` and `python3 -m unittest -v` in `platform/boards/`.
4. **Evaluate migration triggers (`SELECTION.md` §8)**:
   - If serial output, memory map reconciliation, VT-d/ACS isolation, graphics reset, or NPU qualification fails on `primary-x86_64`, record the failing diagnostic evidence and execute the PCIe separation fallback or promote `alternate-x86_64`.
