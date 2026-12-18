# AuxOS FLEET — Portable Board Qualification Matrix & AArch64 Interface (`platform/qualification`)

This directory owns the Release 4 **`FLEET`** task: publish per-configuration
qualification results, define portable board interfaces for an AArch64 target, and
keep the boundary between physical qualification and emulated evidence explicit.
It consumes the Release 0 `BOARD` candidate matrices under `platform/boards`.

**Current status: incomplete / physically blocked.** A second physical board and
physical AArch64 hardware are not available in this checkout or environment.
Nothing here demonstrates a physical second configuration or a physical serial
boot on AArch64; the deterministic drill reports:

```
FLEET_DRILL status=incomplete first_config=config-1-x86_64-primary first_result=blocked second_config=config-2-aarch64-physical second_result=blocked second_physical=blocked aarch64_serial=blocked emulated_references=1 emulated_paths=labeled emulated_qualifies_physical=0 failures=0
```

All QEMU/emulated paths are explicitly labeled as non-qualifying. Emulation can
never satisfy a physical configuration and does not change `second_physical=blocked`
or `aarch64_serial=blocked`.

## Contents

| Path | Role |
| --- | --- |
| `interfaces/portable_board_interface.json` | Machine-readable portable board contract: common evidence sections, x86_64 UEFI PC profile, and AArch64 PSCI/MMIO board profile. |
| `portable_board.py` | Strict loader/validator for the interface contract and architecture-aware validators for serial, firmware, memory, and boot handoff bindings. |
| `schema/portable-board-interface.schema.json` | JSON Schema (draft 2020-12) for the portable interface contract. |
| `schema/qualification-matrix.schema.json` | JSON Schema for the two-configuration qualification matrix and labeled emulated references. |
| `schema/evidence-record.schema.json` | JSON Schema for per-configuration evidence manifests. |
| `matrix.json` | Two physical configuration entries ordered `first` and `second`, plus the explicitly labeled `qemu-q35-reference` emulated reference. |
| `qualification.py` | Matrix/evidence validator, deterministic report builder, status-line formatter, and CLI entry point. |
| `run_fleet_drill.py` | Thin executable wrapper printing per-configuration lines and the `FLEET_DRILL ...` marker. |
| `evidence/README.md` | Evidence directory policy; no fabricated physical evidence is checked in. |
| `tests/test_qualification.py` | Positive and negative `unittest` suite for interface, matrix, evidence, report, and honesty validation. |

## Portable Board Interfaces

The portable interface contract (`interfaces/portable_board_interface.json`,
`interface_id: auxos-portable-board-interface-v1`) fixes the common evidence
sections that every configuration must publish:

```
architecture, board, firmware, memory, serial, boot
```

Common parameters are 115200 baud, `8N1` serial framing, a minimum of two cold
boots for qualification, and `emulated_qualifies_physical = false`. Evidence is
backed by five contained raw artifacts (`board_probe`, `firmware_probe`,
`memory_map`, `serial_boot_log`, `boot_trace`) whose SHA-256 digests are verified
and cross-bound into the corresponding evidence section (`probe_sha256`,
`map_sha256`, `boot_log_sha256`, `trace_sha256`).

### x86_64 profile — `x86_64_uefi_pc_v1`

- Firmware model: `uefi_x86_64`.
- Boot handoff: `uefi_x86_64_handoff` with `exit_mode = long_mode` and
  `uefi_handoff_status = accepted`.
- Serial transports: `io_16550`, `mmio_16550`, `amt_sol` (I/O port or MMIO base
  formats are validated per transport; `mmio_pl011` is forbidden).
- Memory page size: `4096` bytes.

### AArch64 profile — `aarch64_psci_board_v1`

- Firmware models: `uefi_aarch64` and `device_tree_aarch64`.
- Boot handoffs: `uefi_aarch64_handoff` and `device_tree_psci_handoff`. Both require
  the handoff detail fields `exception_level` (`EL1`/`EL2`), `psci_conduit`
  (`smc`/`hvc`), `gic_version` (`gicv2`/`gicv3`/`gicv4`), and a positive integer
  `timer_frequency_hz`.
- Serial transports: `mmio_16550` and `mmio_pl011` only. Every transport must use
  a `0x...` MMIO base (8–16 lowercase hex digits). x86 port-I/O transports
  `io_16550` and `amt_sol` are explicitly forbidden on AArch64.
- Memory page sizes: `4096`, `16384`, or `65536` bytes.

`portable_board.py` rejects missing architecture profiles, duplicate profile IDs,
non-MMIO AArch64 transports, cross-architecture firmware model/handoff bindings,
widened or missing PSCI/GIC/timer/x86 handoff field domains, missing forbidden-transport
entries, loose or non-canonical base patterns, non-power-of-two page sizes, wrong
baud/framing, and non-integer page sizes. `project_board_candidate()` projects
`platform/boards` candidate JSON into the portable board form while marking all
candidate data `qualifies_physical = False`.

`qualification.py` additionally requires the matrix `board_registry` to resolve under
`platform/boards`, validates candidate board `schema_version: 1` and role/kind
consistency (physical primary/alternate boards vs. emulated references), compares
physical evidence against measured candidate identity fields when present, and rejects
duplicate artifact paths across roles.

## Qualification Matrix and Per-Configuration Results

`matrix.json` is validated against `schema/qualification-matrix.schema.json` and
the stricter cross-checks in `qualification.py`:

1. **First configuration — `config-1-x86_64-primary` (`role: first`)**:
   architecture `x86_64`, profile `x86_64_uefi_pc_v1`, bound to
   `platform/boards/boards/primary-x86_64.json` (`primary-x86_64`, the Lenovo
   ThinkStation P3 Tiny Gen 2 candidate). The matrix must reference the
   `platform/boards` primary board and a registered candidate path.
2. **Second configuration — `config-2-aarch64-physical` (`role: second`)**:
   architecture `aarch64`, profile `aarch64_psci_board_v1`. The board is currently
   unselected (`board_id: null`, `board_source: null`) because `platform/boards`
   contains no physical AArch64 board candidate and no physical AArch64 hardware
   is attached.
3. **Emulated reference — `qemu-q35-reference`**: loaded from
   `platform/boards/boards/qemu-q35-reference.json`, labeled
   `emulated_only_qemu_q35_x86_64`, with `origin: emulated`,
   `qualifies_physical: false`, and
   `eligible_for_fleet_physical_qualification: false`. Every emulated reference
   registered in `platform/boards` must appear with an explicit `emulated` label.

Each evidence manifest is a JSON document under the dedicated evidence root with
top-level fields `schema_version`, `config_id`, `origin` (`physical` or
`emulated`), `emulation`, `architecture`, `interface_profile`, `board`,
`firmware`, `memory`, `serial`, `boot`, and `artifacts`. The validator checks:

- **architecture**: matches the configured architecture/profile and both
  architecture bindings validate.
- **board**: measured non-placeholder manufacturer/model/revision/redacted serial,
  board kind, probe artifact hash, and exact identity match against the bound
  `platform/boards` candidate for physical evidence.
- **firmware**: allowed model for the architecture, measured version, firmware
  build SHA-256, probe hash, and `measured: true`.
- **memory**: reconciled map flag, positive total bytes, allowed page size,
  positive region count, and map artifact hash.
- **serial**: allowed transport for the architecture (MMIO-only on AArch64),
  base format, 115200 baud, `8N1`, captured flag, boot-log artifact hash, and
  zero dropped panic frames at qualification.
- **boot**: allowed handoff for the architecture, architecture-specific handoff
  detail fields, entry reached, cold boot count at least the qualification
  minimum, serial reconciliation, `result: pass`, and trace artifact hash.
- **artifacts**: relative paths contained inside the evidence root, existing,
  non-empty files with matching lowercase SHA-256 digests, bound to each section.

Per-configuration results are `qualified_physical`, `emulated_only`, `blocked`, or
`invalid`. A physical configuration qualifies only when its evidence is valid,
its bound `platform/boards` candidate is `qualified_physical`, and the
qualification thresholds pass. Emulated evidence is always `emulated_only` and
never qualifies physical hardware. The overall drill status is `pass` only when
both physical configurations are `qualified_physical` and the second (AArch64)
configuration has qualified serial boot evidence; otherwise it is `incomplete`
(missing/blocked evidence) or `fail` (schema, integrity, or honesty violation).
The JSON report includes `configurations`, `first_configuration_id`,
`second_configuration_id`, `physical_qualification`, `blockers`,
`emulated_references`, `emulated_paths_labeled`, interface/profile summaries, and
`platform_boards` candidate projections.

## Blockers

The current checkout is honestly blocked on physical hardware and cannot claim a
second physical configuration or serial boot on the second architecture:

- `second_physical=blocked`: no second physical board/configuration is present.
  `platform/boards` has no physical `aarch64` candidate, and the matrix second
  configuration is unbound; `aarch64_physical_board_candidate_absent` and
  `physical_board_unselected` are reported.
- `aarch64_serial=blocked`: no physical AArch64 hardware is available for an
  MMIO UART serial boot capture, and there is no qualified AArch64 serial boot
  evidence; `aarch64_serial_boot_unavailable` is reported.
- `physical_evidence_missing`: neither configuration has a published evidence
  manifest under `platform/qualification/evidence/`.
- `board_candidate_not_qualified_physical`: the `platform/boards` primary
  candidate is still `candidate` with all nine subsystems `candidate`; physical
  `METAL`/`DMA`/`IO` evidence has not promoted it.
- Emulated references (`qemu-q35-reference`, and any test-only QEMU fixture) are
  labeled `emulated` and remain non-qualifying. They cannot clear either physical
  blocker.

Blocker codes are data-driven from the matrix, the `platform/boards` registry,
and the presence/validation of evidence manifests. There are no privileged mocks
or placeholder hardware results in the production path.

## Evidence Collection Procedure

No fabricated physical evidence is checked into this directory; the evidence
root (`platform/qualification/evidence/`) currently contains only policy. To
promote a real configuration:

1. **Prepare an isolated evidence directory** (for example a copy or an attached
   capture volume) and record the command, source revision, environment, and
   operator. Keep raw logs and hashes unchanged once captured.
2. **First configuration (`config-1-x86_64-primary`)**:
   - Bring up the physical `primary-x86_64` workstation and capture real board
     probe, firmware probe, reconciled UEFI memory map, physical serial boot log
     at 115200 8N1, and boot trace artifacts.
   - Update the `platform/boards` candidate matrix honestly with measured
     identities/evidence per `platform/boards/README.md` and its `METAL`
     checklist; this FLEET matrix expects the bound candidate to report
     `qualification_status: qualified_physical` before claiming FLEET
     qualification.
   - Write `evidence/config-1-x86_64-primary/evidence.json` per
     `schema/evidence-record.schema.json`: `origin: physical`, `emulation: null`,
     architecture `x86_64`, profile `x86_64_uefi_pc_v1`, measured board identity
     matching the candidate, firmware/memory/serial/boot fields, and five
     artifacts with lowercase SHA-256 digests matching
     `sha256sum <artifact>` (or Python `hashlib.sha256`).
3. **Second physical configuration (`config-2-aarch64-physical`)**:
   - Procure/select a real physical AArch64 board; add its honest candidate
     data to `platform/boards` and bind `board_id` / `board_source` in
     `matrix.json` (the harness rejects unregistered or emulated boards for a
     physical configuration).
   - Implement/bring up the AArch64 boot path for the portable interface
     (`uefi_aarch64` or `device_tree_aarch64`; `uefi_aarch64_handoff` or
     `device_tree_psci_handoff`) and capture a real MMIO UART serial boot
     (`mmio_16550` or `mmio_pl011`, 115200 8N1, at least two cold boots, zero
     dropped panic frames) with the AArch64 handoff detail fields.
   - Write `evidence/config-2-aarch64-physical/evidence.json` with `origin:
     physical`, `emulation: null`, measured board identity, firmware/memory/
     serial/boot fields, and the five verified artifacts.
4. **Emulated evidence (optional, always labeled)**:
   - Any QEMU/software-simulation evidence record must use `origin: emulated`,
     a non-null `emulation` object with a `label` containing `emulated`,
     `qualifies_physical: false`, and a `board.kind` of `emulated_vm`. It is
     reported only as `emulated_only`; claiming physical qualification or
     physical origin with emulation metadata fails validation.
5. **Run and publish**:
   - Run `python3 -B platform/qualification/run_fleet_drill.py` (optionally
     `--evidence-root <path>` and `--output target/verify-out/FLEET/report.json`
     under an isolated output directory).
   - Require `FLEET_DRILL status=pass ... second_physical=qualified
     aarch64_serial=qualified` before marking FLEET ready. Default exit code is
     `0` for honest `incomplete`/`pass`; `--require-qualified` returns `1` unless
     both physical configurations qualify. Malformed/dishonest data returns `1`.
   - Do not edit `planning/state.json` from this harness; independent clean-revision
     verification must record ledger passes.

## Reproduction & Validation Commands

Requires Python 3.10+ with zero third-party dependencies. From the repository
root (`/Users/robert/Desktop/AuxOS`):

```sh
# 1. Run the portable interface summary
python3 -B platform/qualification/portable_board.py

# 2. Run the deterministic qualification drill (expects status=incomplete here)
python3 -B platform/qualification/run_fleet_drill.py

# 3. Write an isolated deterministic JSON report
python3 -B platform/qualification/run_fleet_drill.py \
  --output target/verify-out/FLEET/report.json

# 4. Strict mode fails unless both physical configurations are qualified
python3 -B platform/qualification/run_fleet_drill.py --require-qualified

# 5. Run positive and negative matrix/report/evidence tests
python3 -B -m unittest discover -s platform/qualification/tests -v
```

The test suite covers portable interface schema/AArch64 binding rules, default
matrix and blocker report determinism, schema/role/path/emulated-label rejection,
valid physical x86_64 and AArch64 evidence qualification in temporary fixtures,
AArch64 port-I/O rejection and handoff-detail failures, emulated-label honesty
controls, artifact containment/empty/hash verification, manifest parse failures,
qualification thresholds, and candidate/board-selection checks. Test fixtures are
synthetic and temporary; they are never qualification evidence for real hardware.

## Limits

- **No physical hardware qualification**: no second physical board and no
  physical AArch64 machine were attached, booted, or measured. `second_physical`
  and `aarch64_serial` remain `blocked`.
- **No AArch64 OS port demonstrated**: this task implements the portable board
  interface contract, schema, matrix, and qualification harness. It does not
  build or boot an AArch64 AuxOS kernel/loader, and the test fixtures do not
  claim a real serial boot.
- **Emulation is non-qualifying**: `qemu-q35-reference` and any test-only QEMU
  records are explicitly labeled emulated; the harness rejects attempts to claim
  physical qualification from emulated evidence.
- **Board candidate independence**: FLEET requires the bound `platform/boards`
  candidate to be `qualified_physical`; promoting that candidate still requires
  independent physical `BOARD`/`METAL` evidence and review.
- The harness validates declared evidence and digest-integrity binding; it does
  not replace independent review of the physical capture process or planning
  ledger verification.

## Removal Plan

This directory is self-contained Release 4 qualification scaffolding with no
production-build dependencies, no privileged mocks, and no edits outside
`platform/qualification/`. Removing it is safe: delete `platform/qualification/`
and any generated `target/verify-out/FLEET/` output; existing crates,
`platform/boards/`, `build/verify.py`, planning handoff files, and the ledger are
unaffected. It is owned by Release 4 `FLEET` / Gate `G4` qualification and
expires when G4 reruns qualification on an independent clean machine or when a
native AuxOS qualification service replaces this harness. At migration, move the
portable interface profiles, schemas, per-config evidence rules, emulated-path
labeling, honesty fail-closed checks, and `FLEET_DRILL` markers into the owning
service, then delete this directory and the old drill invocation; keep the
positive/negative matrix validation tests in the replacement service.
