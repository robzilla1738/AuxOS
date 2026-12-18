# ADR-0045: METAL Bring-Up Evidence Verifier — Serial Capture, Boot Measurement, Memory Reconciliation, and Physical Blocker

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `METAL` (Release 0)
- **Owners**: Platform Bring-Up & Verification Engineering

## Problem

METAL requires capturing native serial output, boot measurement, firmware identity,
board revision, and memory discovery from a selected physical board, then reconciling the
recorded kernel memory map against the firmware map. No physical x86-64 board, firmware,
serial transport, or qualification rig is attached to this environment, so the bundle
contract and reconciliation checks must be executable deterministically over explicitly
synthetic evidence while refusing any physical qualification claim.

## Decision

1. **Standalone evidence verifier (`platform/bringup/`)**:
   - A zero-dependency, `#![forbid(unsafe_code)]`, `no_std`-compatible Rust crate
     (`auxos-metal-bringup`) with its own nested `[workspace]` manifest, excluded from the
     root workspace, consumes a sealed four-file bundle (`manifest.txt`, `serial.log`,
     `firmware.txt`, `firmware_map.txt`) under strict schema v1 key=value parsing.
   - `manifest.txt` binds lowercase SHA-256 digests of the raw serial, firmware metadata,
     and firmware-map bytes; any mismatch, malformed field, duplicate/unknown key, missing
     file, invalid UTF-8, or oversized input fails closed.
2. **Serial, measurement, and memory-map validation**:
   - Parses the existing AuxOS kernel serial record schema (`AUXOS_BOOT_RECORD`,
     `AUXOS_MACHINE`, `AUXOS_KERNEL_LAYOUT`, `AUXOS_HANDOFF`, `AUXOS_MEASUREMENT`,
     `AUXOS_MEMORY_SUMMARY`, `AUXOS_MEMORY_REGION`, `AUXOS_IDT_SELFTEST`,
     `AUXOS_BOOT_READY`), rejecting panic/handoff-rejection/VM-failure records.
   - Enforces page-aligned, ascending, non-overlapping contiguous kernel sections with
     stack guard and stack sizes, handoff kernel-physical/framebuffer/RSDP consistency,
     memory region ordering/alignment and summary count/byte agreement, canonical
     `<QQII` memory-map SHA-256, and recomputation of the versioned boot-measurement
     digest.
   - `firmware.txt` must carry measured non-placeholder board revision, firmware vendor,
     firmware version, firmware build SHA-256, documented serial transport (`rs232`/
     `amt_sol` for primary; `pcie_16550_uart`/`amd_fch_uart`/`ec_uart`/`usb_dbc` for
     alternate), `115200-8N1` settings, and matching manufacturer/model and CPUID vendor
     from `platform/boards`.
   - Firmware regions are validated page-aligned/ascending/non-overlapping, and the
     recorded kernel map must be a compatible bidirectional coalescing/refinement of the
     firmware map (`usable`↔`usable`, reclaimable/kernel variants, `framebuffer`↔
     `reserved`); mismatches fail `memory_map_mismatch`.
3. **Deterministic reporting and honest classification**:
   - Emits stable text and JSON reports with canonical digests, counts, error codes, and
     explicit classification. Checked-in `primary-x86_64`/`alternate-x86_64` fixtures are
     synthetic (`FIXTURE-*`) and report `status=pass_fixture`,
     `physical_evidence=missing`, `physical_qualification=blocked`.
   - `qemu-q35-reference` is rejected as `emulated_board_rejected`; unknown boards fail
     `unsupported_board`. A self-declared `bundle_kind=physical` bundle can at most report
     `validated_physical_bundle` with `physical_qualification=independent_review_required`;
     it never marks METAL complete or authenticates provenance.
4. **Explicit software/simulation/physical blockers**:
   - **Physical**: no physical board/firmware is attached (development host is Apple
     Silicon; only non-qualifying QEMU `qemu-q35-reference` emulation exists); no native
     serial capture at `115200 8N1`, measured UEFI/firmware memory map, board revision,
     firmware version/build hash, or verified VT-d/AMD-Vi/SPCR/ACPI prerequisite settings.
   - **Simulation/fixture scope**: all checked-in bundles are synthetic test vectors and
     must never be copied into `platform/boards/boards/*.json`,
     `platform/boards/evidence/`, `platform/qualification/evidence/`, or
     `planning/state.json`.
   - **Independent review**: no independent clean-revision review of physical collection
     exists; recording METAL evidence remains blocked.

## Rejected Alternatives

- **Treating the checked-in fixtures or QEMU output as physical serial evidence**:
  Rejected; fixtures are labeled synthetic, QEMU is rejected as emulated, and physical
  qualification stays blocked.
- **Hand-editing memory maps or accepting one-way interval coverage**: Rejected; the
  verifier enforces bidirectional compatible coverage plus canonical firmware/recorded
  map digests.
- **Trusting unsealed serial/firmware files or caller-supplied identities**: Rejected;
  manifest digests are recomputed, board identities are cross-checked against
  `platform/boards`, and placeholder values are refused.
- **Declaring physical provenance from the `bundle_kind=physical` label alone**: Rejected;
  a passing physical-declared bundle still requires independent provenance review.
- **Adding model logic or hardware probing to the kernel for verification**: Rejected;
  the verifier is standalone evidence tooling and never touches hardware or ships in a
  production build graph.

## Invariant

- A bundle passes only when all four files parse strictly, manifest digests match raw
  bytes, all required serial records appear once and sequentially, boot measurement and
  memory-map digests recompute exactly, recorded and firmware memory maps reconcile in
  both directions, and board/firmware identities are measured and compatible.
- Emulated boards and placeholder fields never pass; test fixtures are always classified
  `pass_fixture` with `physical_evidence=missing physical_qualification=blocked`; no
  output ever claims physical qualification without independent review.

## Verification Method

- From the repository root:
  - `cargo fmt --manifest-path platform/bringup/Cargo.toml -- --check`
  - `cargo clippy --manifest-path platform/bringup/Cargo.toml --all-targets --offline --locked -- -D warnings`
  - `cargo test --manifest-path platform/bringup/Cargo.toml --offline --locked -- --nocapture`
  - `cargo run --manifest-path platform/bringup/Cargo.toml --offline --locked -- verify platform/bringup/fixtures/primary-x86_64 --format json`
- Contract tests cover both synthetic board fixtures, report determinism, measurement/
  layout/memory reconciliation mismatches, overlapping/unsorted regions, corrupt bytes
  and manifest digest mismatch, malformed manifests, placeholder rejection, emulated/
  unknown board rejection, board/CPU/firmware digest mismatch, physical-declared review
  blocking, and CLI exit/output. The drill marker is
  `METAL_DRILL status=pass_fixture valid_fixtures=2 boot_measurement_verified=2 memory_map_reconciled=2 firmware_identity_verified=2 physical_evidence=missing physical_qualification=blocked`.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-metal`.
- **Blocked**: native physical serial/firmware capture and independent review remain
  unverified; no physical METAL qualification is claimed.

## Migration Trigger

When a selected physical board (for example `primary-x86_64`) is available with VT-d/
AMD-Vi, interrupt remapping, documented serial transport, and pure UEFI verified: collect
raw serial at `115200 8N1`, firmware memory map and identity fields, seal the bundle with
`bundle_kind=physical`, run the verifier for `validated_physical_bundle`, and complete
independent clean-revision review of provenance before recording evidence. Replace the
manual seal/collection steps with the native UEFI/serial/firmware capture harness, remove
the synthetic fixtures from circulation once real fixtures are established, and fold the
reconciliation/measurement checks into the permanent release gate. Only then may
`planning/state.json` or the G0 physical-serial gate record a pass; this harness does not
modify planning files.
