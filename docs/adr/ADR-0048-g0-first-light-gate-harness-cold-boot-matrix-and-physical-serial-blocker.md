# ADR-0048: G0 First-Light Integration Gate — Verifier Rerun, Cold-Boot Matrix, Physical Serial Blocker

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `G0` (Release 0)
- **Owners**: Release Gating & Verification Engineering

## Problem

Gate G0 ("First light") must rerun Release 0 verification on the merged image, execute
consecutive cold VM boots of the native interactive Rune grant demonstration, confirm the
10,000-history model agreement, and report an exact pass/fail/blocked matrix. The
environment has QEMU/OVMF emulation but no physical board or native physical METAL
serial evidence, so a deterministic harness is required that can drive the existing
software/QEMU checks while keeping the physical row genuinely blocked and never
claiming Gate 0 pass prematurely.

## Decision

1. **Standalone stdlib gate harness (`verify/g0/`)**:
   - Python 3.10+ standard-library-only harness (`run_g0.py`, `gate.py`, unittest suite)
     invokes existing `build/verify.py` verifiers, the pinned QEMU `boot/qemu` SURFACE
     boot path, and the existing CAPS/IPC 10,000-history differential tests. It never
     modifies `planning/state.json`, planning evidence, production source, or shared
     verifier files; isolated outputs/logs/boot traces go under `--out-dir` (default
     `target/verify-out/G0`).
   - Check matrix rows: `release0_task_contract` (`verify-task`), `release0_block_service`
     (`verify-block` with `BLOCK_RECOVERY_DRILL status=pass`),
     `release0_full_suite` (`verify-r0` only in `--release0-scope full`),
     `surface_grant_demo` (pinned SURFACE image, 5 host snapshots + 9 keyboard steps,
     revocation denial with responsive peer, no host drawing service for unprivileged
     runtime, static ELF symbol audit), `cold_vm_boots` (fresh ESP/vars copy per boot,
     exit 33, validated SURFACE evidence, normalized deterministic `AUXOS_*` records),
     `model_histories_10000` (both CAPS/IPC model-agreement tests and published bounds
     digest `469e542c9397061a`), `physical_metal_serial`, and `gate0_evidence_bundle`.
2. **Honest status, boot count, and physical evidence contract**:
   - `--cold-boots` (alias `--boots`) runs exactly that many consecutive cold boots;
     acceptance requires `tested == passed == requested >= 100` with deterministic
     traces. The default smoke value is 2; fewer than 100 passing boots is always
     `incomplete`, never a count-based pass.
   - `--release0-scope targeted` (default) runs the G0 prerequisite verifiers plus
     SURFACE/model checks and leaves `release0_full_suite=incomplete`;
     `--release0-scope full` invokes `verify-r0` and marks the row from its report.
   - Physical serial evidence is accepted only via the temporary JSON contract
     (`--physical-serial-evidence`) requiring physical environment, board revision,
     firmware version, reconciled memory map, `AUXOS_BOOT_RECORD`/`AUXOS_MEMORY_SUMMARY`
     records, and matching SHA-256; QEMU/emulated/simulated/virtual environments,
     placeholders, missing records, and hash mismatches are rejected. Omitting evidence
     reports `physical_serial=blocked`.
   - Status/exit semantics: `pass` (exit 0) only when every matrix row passes;
     `incomplete` (exit 2) when no failures exist but required boots/evidence/scope are
     missing; `fail` (exit 1) on any failed check or harness error. The matrix emits
     `G0_MATRIX` progress lines on stderr and the final `G0_DRILL` marker on stdout.
3. **Explicit software/simulation/physical blockers**:
   - **Physical**: no physical METAL serial/firmware/board-revision evidence exists and
     no qualified physical board is attached; `physical_serial=blocked` keeps G0
     incomplete even after QEMU checks pass.
   - **Emulation**: all cold VM boots are QEMU-emulated x86-64 boots, not physical
     hardware; self-tests use synthetic report fixtures and temporary files only.
   - **Prerequisites**: 100 actually executed deterministic boots and full Release 0
     scope are required for acceptance; pinned QEMU/EDK2/Rust/RUNE offline/vendor
     prerequisites and independent clean-revision verification are still needed.
   - **No acceptance claim**: the harness currently reports `status=incomplete`; it never
     records a G0 pass in `planning/state.json`.

## Rejected Alternatives

- **Counting a smoke subset (for example 2 boots) or cached prior reports as Gate 0
  pass**: Rejected; acceptance requires 100 actually executed deterministic boots and
  full-scope rerun.
- **Accepting QEMU/emulated serial output or a self-declared evidence label as physical
  serial evidence**: Rejected; validator rejects emulated environments, placeholders,
  missing records, and digest mismatches, and requires explicit physical evidence.
- **Hardcoding pass markers or editing the ledger from the harness**: Rejected; status
  is computed from executed checks and shared planning files remain untouched.
- **Duplicating existing verifier/QEMU implementations**: Rejected; G0 orchestrates the
  existing pinned harnesses and preserved SURFACE/boot/model primitives.
- **Silently treating missing prerequisites/large boot counts as skipped**: Rejected;
  missing scope/boots/evidence map to `incomplete` with explicit blockers.

## Invariant

- The matrix is derived solely from executed checks; any failed or non-deterministic
  check yields `fail`; missing required count/scope/physical evidence yields
  `incomplete`; only all-pass yields `pass`.
- QEMU boots are labeled emulated, physical serial validation fails closed, outputs are
  isolated under the selected out-dir, and no harness run mutates planning/production
  files.

## Verification Method

- From the repository root:
  - `python3 -B -m unittest discover -s verify/g0/tests -v`
  - `python3 -B verify/g0/run_g0.py --cold-boots 2 --out-dir target/verify-out/G0`
  - `python3 -B verify/g0/run_g0.py --release0-scope full --cold-boots 100 --out-dir target/verify-out/G0 --physical-serial-evidence <verified-physical-report.json>`
- Expected current smoke marker:
  `G0_DRILL status=incomplete physical_serial=blocked cold_boots_tested=2 cold_boots_passed=2 cold_boots_required=100 deterministic_boots=1 surface_grant_demo=pass model_histories_10000=pass histories_tested=10000 histories_disagreements=0 histories_digest=469e542c9397061a release0_full_suite=incomplete matrix_pass=5 matrix_fail=0 matrix_blocked=1 matrix_incomplete=2`.
- Self-tests cover matrix/status rules, partial-vs-full semantics, SURFACE/model checks,
  physical evidence acceptance/rejection via temporary fixtures, subprocess/git
  fixtures, and deterministic report shapes.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-g0`.
- **Blocked**: physical serial evidence and authoritative 100-boot/full-scope clean-run
  verification remain outstanding.

## Migration Trigger

When physical METAL bring-up produces a real board/firmware/serial report per the
sealed evidence contract and an independent clean revision is available: replace the
temporary JSON ingestion contract with the canonical METAL evidence report path, run the
full acceptance command (`--release0-scope full --cold-boots 100` with physical
evidence), and have an independent verifier review raw logs, image hashes, pins, model
digest, and boot traces before any ledger pass is recorded. Fold the deterministic
cold-boot loop and marker/matrix checks into the permanent release gate and delete the
temporary physical-evidence adapter/scaffolding and blocked warnings once no longer
needed, while retaining the existing boot/QEMU and verifier primitives.
