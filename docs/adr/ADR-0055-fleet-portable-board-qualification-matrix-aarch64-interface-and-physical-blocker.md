# ADR-0055: FLEET Portable Board Qualification Matrix, AArch64 Interface, and Physical Blocker

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `FLEET` (Release 4)
- **Owners**: Platform Qualification Engineering

## Problem

FLEET must publish per-configuration qualification results, define portable board
interfaces for a second architecture (AArch64), and keep physical qualification distinct
from emulated evidence. No second physical board, physical AArch64 hardware, or
published physical evidence manifest exists in this environment, and `platform/boards`
contains no physical AArch64 candidate, so the qualification matrix and interface must
be specified and checked honestly as incomplete/blocked.

## Decision

1. **Portable interface contract and validators (`platform/qualification/`)**:
   - Python stdlib-only tooling with pinned JSON schemas
     (`portable-board-interface.schema.json`, `qualification-matrix.schema.json`,
     `evidence-record.schema.json`) and machine-readable
     `interfaces/portable_board_interface.json` (`interface_id:
     auxos-portable-board-interface-v1`).
   - Common evidence sections: `architecture`, `board`, `firmware`, `memory`, `serial`,
     `boot`, with fixed 115200 baud/8N1 framing, at least two cold boots, and
     `emulated_qualifies_physical = false`. Five contained raw artifacts (`board_probe`,
     `firmware_probe`, `memory_map`, `serial_boot_log`, `boot_trace`) are SHA-256
     verified and cross-bound into their evidence section digests.
   - **x86_64** profile `x86_64_uefi_pc_v1`: `uefi_x86_64` firmware, long-mode
     `uefi_x86_64_handoff` with accepted handoff status, transports `io_16550`,
     `mmio_16550`, `amt_sol` (forbids `mmio_pl011`), 4096-byte pages.
   - **AArch64** profile `aarch64_psci_board_v1`: `uefi_aarch64`/`device_tree_aarch64`
     firmware; `uefi_aarch64_handoff`/`device_tree_psci_handoff` requiring
     `exception_level` (`EL1`/`EL2`), `psci_conduit` (`smc`/`hvc`), `gic_version`
     (`gicv2`/`gicv3`/`gicv4`), positive `timer_frequency_hz`; MMIO-only UART transports
     `mmio_16550`/`mmio_pl011` with `0x...` bases and explicit rejection of x86 port-I/O
     transports `io_16550`/`amt_sol`; page sizes 4096/16384/65536.
   - `portable_board.py` rejects missing/duplicate profiles, malformed bases, non-power-
     of-two pages, wrong baud/framing, removed PSCI/GIC/timer fields, and edits removing
     forbidden transports; `project_board_candidate()` projects `platform/boards`
     candidates with `qualifies_physical = False`.
2. **Two-configuration matrix and evidence validation**:
   - `matrix.json` defines `config-1-x86_64-primary` (role `first`, bound to
     `platform/boards/boards/primary-x86_64.json`) and
     `config-2-aarch64-physical` (role `second`, currently unbound `board_id: null`
     because no physical AArch64 candidate exists), plus the explicitly labeled
     emulated reference `qemu-q35-reference` (`origin: emulated`,
     `qualifies_physical: false`, `eligible_for_fleet_physical_qualification: false`).
   - `qualification.py` validates per-config evidence manifests against architecture
     profiles and task thresholds: measured/redacted non-placeholder board identity
     matching the bound candidate, firmware model/version/build hash/measured flag,
     reconciled memory map/page size/region count, architecture-allowed serial transport
     at 115200 8N1 with zero dropped panic frames, allowed boot handoff/details, at
     least two cold boots reaching entry with serial reconciliation and `result: pass`,
     and contained existing non-empty artifacts with matching SHA-256 digests.
   - Results are `qualified_physical`, `emulated_only`, `blocked`, or `invalid`. Physical
     qualification requires valid physical evidence, bound `platform/boards` candidate
     `qualified_physical`, and all thresholds; emulated evidence never qualifies.
   - `run_fleet_drill.py` prints the deterministic marker and optional JSON report.
     Current default marker:
     `FLEET_DRILL status=incomplete first_config=config-1-x86_64-primary
     first_result=blocked second_config=config-2-aarch64-physical second_result=blocked
     second_physical=blocked aarch64_serial=blocked emulated_references=1
     emulated_paths=labeled emulated_qualifies_physical=0 failures=0`.
   - Exit 0 for honest `incomplete`/`pass`, `--require-qualified` returns 1 unless both
     physical configurations qualify, and malformed/dishonest data returns 1. No
     planning ledger update occurs.
3. **Explicit software/simulation/physical blockers**:
   - **Physical**: `second_physical=blocked` because no second physical board exists and
     `platform/boards` has no physical AArch64 candidate; `aarch64_serial=blocked`
     because no physical AArch64 hardware or MMIO UART serial boot capture exists; both
     evidence manifests are missing and the primary candidate remains
     `candidate`/`not_qualified_physical` pending physical METAL/DMA/IO evidence.
   - **AArch64 OS port**: this task defines the interface contract and qualification
     harness only; no AArch64 AuxOS kernel/loader is built or booted, and test fixtures
     are synthetic/temporary.
   - **Emulation**: `qemu-q35-reference` and any test-only QEMU fixtures are explicitly
     emulated and non-qualifying; they cannot clear either physical blocker.
   - **Independent review**: the harness verifies declared evidence/digests but does not
     certify the physical capture process or replace independent review.

## Rejected Alternatives

- **Using `qemu-q35-reference` or synthetic fixtures to qualify a physical
  configuration**: Rejected; emulation is labeled and never qualifies physical hardware,
  and dishonest origin/emulation metadata fails validation.
- **Treating port-I/O UART transports or missing handoff details as valid on AArch64**:
  Rejected; the validator requires MMIO transports and PSCI/GIC/timer handoff fields.
- **Publishing a pass from unbound boards or unqualified `platform/boards` candidates**:
  Rejected; physical qualification requires a registered bound candidate with
  `qualified_physical` status and validated evidence.
- **Running `--require-qualified` in default CI and pretending blocked is pass**:
  Rejected; default returns honest `incomplete`, strict mode fails until both physical
  configurations qualify, and failures/dishonest data return nonzero.
- **Claiming AArch64 support from the interface alone**: Rejected; the harness and docs
  scope it as contract/qualification scaffolding, not an OS port.

## Invariant

- The matrix always reports both physical configurations, labels every emulated
  reference, and cannot report `pass` or clear physical blockers without valid physical
  evidence for both configurations (including AArch64 serial boot) and qualified bound
  board candidates.
- Evidence manifests bind five contained SHA-256 artifacts to validated architecture,
  board, firmware, memory, serial, and boot sections; malformed, uncontained, empty,
  hash-mismatched, dishonest-emulated, or placeholder evidence fails closed.
- Reports and markers are deterministic and honest; no hardware qualification is
  claimed from simulation.

## Verification Method

- From the repository root:
  - `python3 -B platform/qualification/portable_board.py`
  - `python3 -B platform/qualification/run_fleet_drill.py`
  - `python3 -B platform/qualification/run_fleet_drill.py --output target/verify-out/FLEET/report.json`
  - `python3 -B platform/qualification/run_fleet_drill.py --require-qualified`
  - `python3 -B -m unittest discover -s platform/qualification/tests -v`
- Tests cover interface/schema/AArch64 binding rules, matrix/blocker report determinism,
  schema/role/path/emulated-label rejection, valid synthetic physical x86_64/AArch64
  evidence qualification in temp fixtures, AArch64 port-I/O and handoff failures,
  honesty controls, artifact containment/empty/hash checks, manifest parse failures,
  thresholds, and candidate/selection checks.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-fleet`.
- **Blocked**: no second physical board, no physical AArch64 hardware/serial boot, no
  physical evidence manifests, and no qualified primary candidate.

## Migration Trigger

When a real physical AArch64 board is available: add its measured candidate data to
`platform/boards`, bind `board_id`/`board_source` in `matrix.json`, implement/bring up
the AArch64 boot path for `uefi_aarch64` or `device_tree_aarch64` with the matching
handoff (PSCI conduit, GIC version, timer frequency) and MMIO UART serial, and capture at
least two cold boots with the five raw artifacts. Simultaneously promote
`config-1-x86_64-primary` through physical METAL/DMA/IO evidence and independent review,
write both per-config evidence manifests, rerun the drill and `--require-qualified`, and
only then allow `status=pass`/qualified rows. Report any serial/revision/memory-map
failure through the board selection fallback policy; once a native qualification
service exists, move interface profiles/schemas/validation into it and delete this
temporary scaffolding while keeping positive/negative tests.
