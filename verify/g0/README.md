# AuxOS Release 0 — Gate G0 Integration Harness (`verify/g0`)

Stdlib-only Python 3.10+ integration gate implementing roadmap task **G0** (Release 0,
*First light*): rerun Release 0 checks on the merged image, run consecutive cold QEMU VM
boots of the native interactive Rune grant demonstration, confirm the 10,000-history model
agreement, and report the exact Gate 0 pass/fail/blocked matrix.

## Honest Current Status

**Gate 0 is not passed in this environment.** Physical METAL serial evidence is genuinely
**BLOCKED**: there is no physical board attached, `platform/bringup/` provides only
synthetic fixture verification (`physical_evidence=missing`), and no physical METAL serial
evidence report is present. The harness therefore reports
`physical_serial=blocked` and never claims a physical pass.

- A cold-boot subset smaller than 100 is always `incomplete` and is never counted as a
  Gate 0 pass. Only actually executed boots are counted.
- By default the harness uses `--cold-boots 2` (matching the existing SURFACE harness
  determinism check) so a smoke run is fast; rerun with `--cold-boots 100` for the
  acceptance count.
- The marker never says `status=pass` unless all matrix rows pass, including 100 actually
  executed deterministic cold boots, the full Release 0 verifier rerun, and validated
  physical METAL serial evidence.
- This harness does not modify `planning/state.json` or `planning/evidence/`.

## Files

| Path | Role |
| --- | --- |
| `run_g0.py` | CLI orchestration: invokes existing `build/verify.py` verifiers, existing `boot/qemu` SURFACE harness/builds, existing CAPS/IPC `model_agreement` tests, physical evidence ingestion, report/marker output. |
| `gate.py` | Pure report/matrix logic, cold-boot status rules, SURFACE evidence validation, physical METAL evidence validation, published model bounds check, evidence-bundle check, subprocess logging. |
| `tests/test_g0.py` | Self-tests for report/matrix logic, partial-vs-full status semantics, physical evidence acceptance/rejection using temporary fixtures, SURFACE evidence mutations, model corpus metadata, and small real subprocess/git fixtures. Synthetic fixtures test logic only and are not gate evidence. |
| `README.md` | Reproduction, matrix, blockers, limits, and removal plan. |

## Check Matrix

Each row has status `pass`, `fail`, `blocked`, or `incomplete` in `report.json`.

| Check ID | What actually runs | Pass condition |
| --- | --- | --- |
| `release0_task_contract` | `build/verify.py verify-task` in targeted scope, or results from `verify-r0` in full scope | Existing verifier exits 0 and reports passed. |
| `release0_block_service` | `build/verify.py verify-block` in targeted scope, or results from `verify-r0` in full scope | Existing verifier exits 0, reports passed, and includes `BLOCK_RECOVERY_DRILL status=pass`. |
| `release0_full_suite` | In `--release0-scope full`: `build/verify.py verify-r0`; in targeted scope: explicitly `incomplete` | All Release 0 task verifier reports in `verify-r0` passed. |
| `surface_grant_demo` | Pinned SURFACE image built via existing `boot/qemu/run_surface_test.py` helpers; each boot verified by `verify_surface_boot` against the exported `ui/host` semantic fixture and keyboard script | 5 host snapshots + 9 keyboard steps match; keyboard changes native frames; revoked document read is denied while the unrelated counter stays responsive; peer continues after revoke; unprivileged runtime links no host drawing service; static ELF symbol audit passes. |
| `cold_vm_boots` | `--cold-boots` consecutive cold QEMU boots (fresh ESP + vars copy per boot) via `boot/qemu/run_boot_test.py::boot_qemu`; every boot exits 33, has validated SURFACE evidence, and matches boot 1 normalized `AUXOS_*` serial records (concurrent peer records grouped in observed order) | `tested == passed == requested >= 100` and deterministic outputs. Fewer than 100 passing boots is `incomplete`; any failed/non-deterministic boot is `fail`. |
| `model_histories_10000` | Existing `cargo test -p auxos-kernel-caps --test model_agreement` and `-p auxos-kernel-ipc --test model_agreement` offline/locked, plus validation of `spec/authority/fixtures/bounds.json` | Both expected 10,000-history tests pass with published 640,000 transitions/model and digest `469e542c9397061a`; otherwise `fail` with zero claimed histories. |
| `physical_metal_serial` | Validates optional `--physical-serial-evidence` JSON; missing evidence is `blocked`, invalid evidence is `fail` | Physical environment (not QEMU/emulated), board revision, firmware version, `memory_map_reconciled: true`, serial output containing `AUXOS_BOOT_RECORD`/`AUXOS_MEMORY_SUMMARY`, and matching `serial_sha256`. |
| `gate0_evidence_bundle` | Checks the report's published image hashes, build recipe/pins, model, seeds, host fixture hashes, and boot-trace files | All required fields and trace files are present and valid. |

Scope behavior:

- `--release0-scope targeted` (default) reruns the two G0 prerequisite verifiers
  (`verify-task`, `verify-block`) plus the SURFACE boot demonstration, cold boot subset,
  and CAPS/IPC 10,000-history model tests. The `release0_full_suite` row remains
  `incomplete` because the full `verify-r0` suite was not requested.
- `--release0-scope full` invokes `build/verify.py verify-r0`, which reruns all 64 task
  verifiers in dependency order, and marks `release0_full_suite` from its report.
  The harness still runs its own cold-boot loop/model checks for exact acceptance counts.

## Reproduction

Run from the repository root:

```sh
# 1. Self-tests (fast; no QEMU/Cargo builds; synthetic fixtures only for report logic)
python3 -B -m unittest discover -s verify/g0/tests -v

# 2. Smoke run (tested boot subset; expected status=incomplete physical_serial=blocked)
python3 -B verify/g0/run_g0.py --cold-boots 2 --out-dir target/verify-out/G0

# `--boots` is an alias for `--cold-boots`.
python3 -B verify/g0/run_g0.py --boots 2 --out-dir target/verify-out/G0

# 3. Authoritative Gate 0 attempt on a clean revision with physical board evidence present
python3 -B verify/g0/run_g0.py \
  --release0-scope full \
  --cold-boots 100 \
  --out-dir target/verify-out/G0 \
  --physical-serial-evidence /path/to/metal-serial-evidence.json
```

Exit codes: `0` only when `status=pass` (all matrix rows pass), `2` when `status=incomplete`
(no failures, but requirements such as physical serial evidence or 100 boots are missing),
`1` when `status=fail` (one or more checks failed or harness setup failed).

Outputs under `--out-dir`:

- `report.json`: deterministic matrix, counts, marker, blockers/failures, image hashes,
  build recipe/pins hash, model/seeds metadata, host fixture hashes, boot-trace metadata,
  log hashes, and limits.
- `logs/`: existing verifier logs, host export log, build logs, model test logs, per-boot
  raw QEMU serial logs, and `g0-*` subprocess logs.
- `boots/boot-NNN.auxos.log`: normalized deterministic `AUXOS_*` serial trace per boot.
  Unrelated concurrent `AUXOS_SURFACE_PEER` records are emitted at scheduler-dependent
  interleaving points, so each trace appends the peer records in their observed order after
  the inspector/VM/kernel records (matching the existing SURFACE harness comparison); raw
  unmodified QEMU serial output remains in `logs/boot-NNN-raw.log`.
- `checks/` and `release0/`: isolated sub-verifier outputs/reports when those checks run.

Example smoke marker (with `--cold-boots 2`, targeted scope, no physical evidence):

```text
G0_DRILL status=incomplete physical_serial=blocked cold_boots_tested=2 cold_boots_passed=2 cold_boots_required=100 deterministic_boots=1 surface_grant_demo=pass model_histories_10000=pass histories_tested=10000 histories_disagreements=0 histories_digest=469e542c9397061a release0_full_suite=incomplete matrix_pass=5 matrix_fail=0 matrix_blocked=1 matrix_incomplete=2
```

The matrix progress lines use `G0_MATRIX <check_id>=<status> <detail>` and are printed to
stderr; the final marker is printed to stdout.

## Physical METAL Serial Evidence Ingestion Contract

When a physical board is attached and METAL produces native serial evidence, pass a JSON
report to `--physical-serial-evidence` with this temporary gate contract (example shape,
not real evidence):

```json
{
  "task": "METAL",
  "status": "PASS",
  "environment": "physical-board",
  "board_revision": "rev-A",
  "firmware_version": "fw-1.2",
  "memory_map_reconciled": true,
  "serial_output": "AUXOS_BOOT_RECORD ...\nAUXOS_MEMORY_SUMMARY ...\nAUXOS_BOOT_READY status=ok\n",
  "serial_sha256": "<sha256 of UTF-8 serial_output or serial_output_path file>"
}
```

Alternatively use `"serial_output_path": "serial.log"` relative to the evidence JSON; the
gate hashes the file bytes. The validator rejects QEMU/emulated/simulated/virtual
environments, missing board/firmware revisions, unreconciled memory maps, missing boot/memory
records, and hash mismatches. Omitting `--physical-serial-evidence` (or physically having no
board) reports `physical_serial=blocked`, not a pass.

## Blockers

1. **Physical METAL serial evidence — BLOCKED.** No physical AuxOS board is attached in
   this environment; `platform/bringup/` exists as an evidence verifier with synthetic
   fixtures only (`physical_evidence=missing`) and no physical METAL serial/firmware/
   board-revision evidence exists. Gate 0 remains open.
2. **100 cold VM boots.** Default and smoke runs execute only the requested subset
   (`--cold-boots N`) and report `incomplete` unless `N >= 100` boots actually run and pass
   deterministically.
3. **Full Release 0 rerun.** The default targeted scope runs the G0 prerequisite verifiers
   (`verify-task`, `verify-block`) plus SURFACE/model acceptance checks. Exact full Release 0
   rerun requires `--release0-scope full` and reports `incomplete` otherwise.
4. **Environment dependency.** The cold-boot QEMU path requires the pinned QEMU binary,
   EDK2 firmware hashes, Rust toolchains, offline Rune/bytemuck sources (warm `CARGO_HOME` or
   `AUXOS_VENDOR_DIR` bundle), and Python 3.10+; missing prerequisites produce a failing
   matrix row rather than a pass.

## Limits / Non-Claims

- Cold VM boots are **QEMU-emulated x86-64** boots, not physical hardware.
- Unit/self-tests use synthetic report fixtures and temporary files; they validate logic only
  and do not claim any real boot count, physical serial capture, or Gate 0 pass.
- The model check runs the existing differential tests for the published 10,000-history
  corpus and reports the digest from `bounds.json`; it does not replace independent review of
  the model or kernel implementations.
- The harness records the current git revision and excludes only `verify/g0/` from dirty
  input detection; shared edits elsewhere are reported in `dirty_inputs`.
- No planning ledger/evidence file, production source, or release artifact is modified by
  this harness.

## Temporary Scaffolding / Removal Plan

This directory is Release 0 integration gate scaffolding and contains no production code.
When METAL bring-up and physical board qualification land:

1. Replace the temporary `--physical-serial-evidence` ingestion contract with the canonical
   METAL evidence report/fixture path (including firmware version, board revision, reconciled
   memory map, and raw serial hash) and wire it into the standard clean-revision gate command.
2. Run the full acceptance command (`--release0-scope full --cold-boots 100` with physical
   evidence) on a clean revision under independent verification; record the raw logs, image
   hashes, seeds, model digest, and boot trace in the planning evidence ledger through the
   normal review process.
3. Fold the reusable deterministic cold-boot loop and marker/matrix reporting into the
   release gate entry point; delete this temporary README/blocked-scope scaffolding and the
   standalone physical-evidence JSON validator once no longer needed. Keep the existing
   `boot/qemu` harnesses and `build/verify.py` verifiers as the permanent checked-in
   verification primitives.
