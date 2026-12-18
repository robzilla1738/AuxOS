# ADR-0056: DESK Daily-Driver Qualification Matrix — Software Probes, Blocked Physical Rows, and Honesty Rule

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `DESK` (Release 3)
- **Owners**: Desktop Qualification & Release Verification

## Problem

DESK requires qualifying AuxOS as a daily driver across eight workflows (browser,
conferencing, external display, removable media, multi-user switching, accessibility,
backup, offline recovery) on physical devices and published software evidence. No
physical target, radios, audio/camera, external display, removable media, or qualified
drivers exist in this environment, so a deterministic multiple-source matrix is needed
that executes all available software probes, publishes blocked physical rows, and
enforces a fail-closed honesty rule that rejects unsupported daily-driver claims.

## Decision

1. **Matrix and runner (`verify/desktop/`)**:
   - Stdlib-only Python `matrix.py`/`drill.py` defines reference configuration
     `auxos-daily-driver-ref-1`, eight required software probes, seven required
     physical device rows, and eight workflow rows. Cargo probes run offline/locked with
     `--nocapture` and an isolated `CARGO_TARGET_DIR` unless `--cargo-target-dir` is
     supplied; outputs (`report.json`, `marker.txt`, raw probe logs) go under
     `--out-dir`.
   - Software probes and accepted markers:
     - `SHELL` (`ui/shell`, `shell_contract`) `SHELL_DRILL status=pass`
     - `ACCESS` (`ui/accessibility`, `access_contract`) `ACCESS_DRILL status=pass`
     - `VIEWS` (`ui/generated`, `views_contract`) `VIEWS_DRILL status=pass`
     - `COMPAT` (`runtime/guests`, `compat_contract`) `COMPAT_DRILL status=pass`
     - `MEDIA` (`services/media`, `media_drill`) `MEDIA_DRILL status=pass_simulated` with
       `physical_media=blocked`
     - `POWER` (`platform/power`, `power_contract`) `POWER_DRILL status=pass_simulated`
       with `physical_suspend=blocked physical_hardware=absent`
     - `RECOVER` (`verify/recovery/drill.py`) `RECOVER_DRILL status=pass_seeded_software`
       with zero lost writes/partial roots/unbootable slot pairs and
       `physical_power_interruption=blocked`
     - `STORE` (`services/storage`, `storage_recovery`) `STORE_DRILL status=pass`
   - All seven physical device rows (`wifi`, `audio`, `camera`, `resume`,
     `display_reconnect`, `removable_media`, `restored_files`) are emitted `blocked`
     with `evidence_kind=none real_device=false` and specific blockers. All eight
     workflows (`browser`, `conferencing`, `external_display`, `removable_media`,
     `multi_user_switching`, `accessibility`, `backup`, `offline_recovery`) map to
     software probes and physical requirements; with software passing and physical rows
     blocked, every workflow is `blocked` with `software_status=pass
     physical_status=blocked`.
2. **Honesty rule and claim rejection**:
   - `verify_honesty(report)`/`require_honest_report` accept a daily-driver claim
     (`daily_driver.claimable=true`, `physical_daily_driver=supported`, `status=pass`,
     or a pass/supported marker) only when all seven physical rows are present with
     `status=pass`, `evidence_kind=physical`, `real_device=true`, non-empty `device_id`
     and `evidence_ref`; all eight workflows are `pass` with both `software_status=pass`
     and `physical_status=pass`; and no honesty mismatches exist.
   - Any row claiming `status=pass` with non-physical/missing evidence or without
     device id/evidence reference is downgraded to `blocked` with
     `evidence_problem`, and the claim is rejected with explicit reasons. There is no
     flag to fabricate physical passes; `--claim-daily-driver` prints
     `DESK_CLAIM status=rejected ...` and exits 2 in this environment.
   - Default run prints:
     `DESK_DRILL status=incomplete physical_daily_driver=blocked
     daily_driver_claim=rejected configuration=auxos-daily-driver-ref-1
     software_status=pass software_passes=8 software_failures=0 devices_pass=0
     devices_fail=0 devices_blocked=7 workflows_pass=0 workflows_fail=0
     workflows_blocked=8 physical_rows_required=7 physical_rows_passed=0
     physical_rows_blocked=7 ... daily_driver_supported=0 ... transcript_sha256=<digest>`.
   - Exit codes: 0 when software qualification completes and the report is honest
     (even if physical rows are blocked/incomplete), 1 on software probe failure,
     2 on rejected `--claim-daily-driver`, 3 on internal honesty failure.
3. **Explicit software/simulation/physical blockers**:
   - **Physical**: no physical AuxOS workstation/target, Wi-Fi/Bluetooth radio (and no
     `drivers/radio`), audio devices, camera, external display/GPU, removable media,
     physical storage, or suspend/resume/power-loss rig is attached; all seven device
     rows and eight workflows remain blocked.
   - **Simulation/software**: `MEDIA` and `POWER` probes are explicitly simulated;
     `RECOVER` is a seeded software drill whose physical power-interruption cases are
     blocked; `SHELL`, `ACCESS`, `VIEWS`, `COMPAT`, and `STORE` are headless contract
     tests; no live external network/browser session or real screen-reader audio is
     exercised.
   - **Evidence adapter**: no physical-evidence ingestion adapter exists yet; the CLI
     emits only blocked physical rows, so `daily_driver_supported=0`.
   - The harness never modifies planning files or existing crate sources and performs no
     ledger update.

## Rejected Alternatives

- **Claiming daily-driver support from passing software probes**: Rejected; the
  honesty rule rejects any claim while physical rows lack physical evidence.
- **Accepting self-declared pass rows without `evidence_kind=physical`, real device,
  device id, or evidence reference**: Rejected; rows are downgraded and claims rejected.
- **Treating `pass_simulated` MEDIA/POWER or seeded RECOVER as hardware evidence**:
  Rejected; their physical blockers are preserved and checked by tests.
- **Treating a workflow as pass when only software passes**: Rejected; workflow status
  is blocked whenever any required physical row is blocked/missing.
- **Adding a bypass flag or mock evidence path to make the matrix green**: Rejected;
  all validation is fail-closed and tests cover forged/missing evidence rejection.

## Invariant

- A daily-driver supported claim is impossible unless all seven physical device rows and
  all eight workflow rows are complete pass rows backed by physical evidence with
  required identifiers, and `verify_honesty` finds no mismatch.
- Software probe failures yield `status=fail`/exit 1; rejected claims exit 2; outputs are
  deterministic (`transcript_sha256` stable) and isolated; no planning ledger writes.

## Verification Method

- From the repository root:
  - `python3 -B verify/desktop/drill.py`
  - `python3 -B verify/desktop/drill.py --out-dir target/verify-out/DESK`
  - `python3 -B verify/desktop/drill.py --claim-daily-driver` (expected exit 2)
  - `python3 -B -m unittest discover -s verify/desktop/tests -v`
- Tests cover matrix coverage against roadmap workflow/device requirements, honesty
  positive/negative controls, forged/missing evidence rejection, parser validation,
  failure reporting, deterministic digest, and real-crate CLI integration with all
  eight markers.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-desk`.
- **Blocked**: all seven physical device rows and eight workflows lack physical
  evidence; daily-driver support is not claimed.

## Migration Trigger

When physical qualification hardware and a real per-device evidence adapter exist:
replace the blocked physical-row source with real evidence ingestion from the device
qualification/evidence pipeline, retaining physical-evidence validation
(`evidence_kind=physical`, real device, device id, evidence reference), workflow
completeness, and rejection behavior. Add the evidence-backed rows and rerun the matrix
on a clean revision with independent review before allowing `daily_driver_supported=1`
or any `status=pass` marker. Keep the software probes as permanent regression coverage,
remove the `--claim-daily-driver` rejection scaffolding/warnings once physical evidence
flows normally, and fold the honesty rule into the native qualification service if one
replaces this harness.
