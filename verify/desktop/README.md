# AuxOS Release 3 — DESK Daily-Driver Qualification (`verify/desktop`)

Deterministic, offline, Python 3 stdlib qualification harness implementing roadmap task
**DESK** (Release 3). It runs the available software evidence crates for
SHELL, ACCESS, VIEWS, COMPAT, MEDIA, POWER, RECOVER, and STORE, publishes pass/fail/blocked
rows for every device and daily-driver workflow, and enforces the honesty rule that a
daily-driver support claim is impossible while any physical row lacks real-device evidence.

**Current result:** `DESK_DRILL status=incomplete physical_daily_driver=blocked ...`.
All eight software probes pass in this environment, all seven physical device rows are
explicitly **BLOCKED** (no physical hardware attached), all eight workflows are **BLOCKED**
with `software_status=pass physical_status=blocked`, and `daily_driver_claim=rejected`.
This is not a daily-driver support claim.

## Layout

| Path | Role |
| --- | --- |
| `matrix.py` | Reference configuration `auxos-daily-driver-ref-1`, software probe definitions, physical device rows, workflow matrix, report builder, deterministic digest/marker, physical-evidence validator, honesty rule (`verify_honesty`, `require_honest_report`, `claim_daily_driver_support`). |
| `drill.py` | CLI/runner: executes the eight software probes (Cargo tests offline/locked and the RECOVER seeded drill), parses their markers, writes deterministic `report.json`/`marker.txt` plus raw probe logs under `--out-dir`, and prints `DESK_DRILL ...`. |
| `tests/test_desktop.py` | Matrix coverage, honesty negative/positive controls, forged/missing evidence rejection, parser validation, failure reporting, deterministic digest, and end-to-end CLI integration against the real software crates. |
| `README.md` | This matrix, reproduction, blockers, limits, and removal plan. |

## Software Evidence Matrix

Every probe requires a zero exit code and an accepted marker with the listed acceptance
fields (checked in `drill.validate_marker`). Cargo commands run with `--offline --locked`,
`--nocapture`, in an isolated temporary `CARGO_TARGET_DIR` unless `--cargo-target-dir` is
given.

| Probe | Task / path | Evidence command | Marker accepted | Scope |
| --- | --- | --- | --- | --- |
| `SHELL` | SHELL · `ui/shell` | `cargo +stable test --offline --locked -p auxos-shell --test shell_contract -- --nocapture` | `SHELL_DRILL status=pass` | headless software |
| `ACCESS` | ACCESS · `ui/accessibility` | `cargo +stable test --offline --locked -p auxos-accessibility --test access_contract -- --nocapture` | `ACCESS_DRILL status=pass` | headless software |
| `VIEWS` | VIEWS · `ui/generated` | `cargo +stable test --offline --locked -p auxos-generated-ui --test views_contract -- --nocapture` | `VIEWS_DRILL status=pass` | headless software |
| `COMPAT` | COMPAT · `runtime/guests` | `cargo +stable test --offline --locked -p auxos-guests-runtime --test compat_contract -- --nocapture` | `COMPAT_DRILL status=pass` | headless software |
| `MEDIA` | MEDIA · `services/media` | `cargo +stable test --offline --locked -p auxos-media-service --test media_drill -- --nocapture` | `MEDIA_DRILL status=pass_simulated` with `physical_media=blocked` | simulated software |
| `POWER` | POWER · `platform/power` | `cargo +stable test --offline --locked -p auxos-power-service --test power_contract -- --nocapture` | `POWER_DRILL status=pass_simulated` with `physical_suspend=blocked physical_hardware=absent` | simulated software |
| `RECOVER` | RECOVER · `verify/recovery` | `python3 -B verify/recovery/drill.py` | `RECOVER_DRILL status=pass_seeded_software` with zero lost writes/partial roots/unbootable slot pairs and `physical_power_interruption=blocked` | seeded software |
| `STORE` | STORE · `services/storage` | `cargo +stable test --offline --locked -p auxos-storage-service --test storage_recovery -- --nocapture` | `STORE_DRILL status=pass` | headless software |

## Physical Device Matrix (All Blocked)

These seven rows are required physical qualifications. This environment has no physical
AuxOS target, peripherals, radio, or storage, so every row is emitted as
`status=blocked evidence_kind=none real_device=false` with the blocker below. No
software probe can satisfy a physical row.

| Device row | Required | Covered by workflows | Blocker | Current status |
| --- | --- | --- | --- | --- |
| `wifi` | yes | browser, conferencing, multi-user switching | No physical Wi-Fi/Bluetooth radio hardware; `drivers/radio` is a simulated-only software protocol fixture with `physical_radios=blocked`; RADIO physical qualification is blocked. | **blocked** |
| `audio` | yes | conferencing, multi-user switching, accessibility | No physical audio devices; MEDIA evidence is simulated with `physical_media=blocked`. | **blocked** |
| `camera` | yes | conferencing | No physical camera device; MEDIA evidence is simulated with `physical_media=blocked`. | **blocked** |
| `resume` | yes | conferencing, external display, multi-user switching, offline recovery | No physical AuxOS target; POWER evidence is simulated with `physical_suspend=blocked physical_hardware=absent`. | **blocked** |
| `display_reconnect` | yes | browser, conferencing, external display | No physical external display or qualified GPU driver; physical display reconnect/rendering is unqualified. | **blocked** |
| `removable_media` | yes | removable media | No physical removable media device or block driver attached. | **blocked** |
| `restored_files` | yes | removable media, backup, offline recovery | No physical storage target; RECOVER/STORE evidence is seeded software simulation only. | **blocked** |

## Workflow Qualification Matrix

Per-workflow status is derived from the listed software probes and physical requirements:
`fail` if any required software probe fails or a physical row explicitly fails; `blocked` if
any required physical row is blocked or missing; `pass` only when every listed software
probe and every listed physical requirement pass with valid physical evidence.

| Workflow | Software probes | Physical requirements | Acceptance | Current software / physical / workflow |
| --- | --- | --- | --- | --- |
| `browser` | SHELL, ACCESS, VIEWS, COMPAT, STORE | wifi, display_reconnect | Isolated browser guest web workflow, shell navigation, accessible generated view, and stored profile on real Wi-Fi and display. | pass / blocked / **blocked** |
| `conferencing` | MEDIA, ACCESS, SHELL, COMPAT | wifi, audio, camera, resume, display_reconnect | Test call under inference load with muted input, capture denial, recording indicator, revocation stop, and real A/V devices. | pass / blocked / **blocked** |
| `external_display` | SHELL, VIEWS, ACCESS | display_reconnect, resume | External display hotplug, reconnect, layout/focus preservation, and resume on physical hardware. | pass / blocked / **blocked** |
| `removable_media` | STORE, RECOVER, SHELL | removable_media, restored_files | Attach, browse, export/restore, and safely remove real removable media without torn roots or lost files. | pass / blocked / **blocked** |
| `multi_user_switching` | SHELL, ACCESS, POWER, STORE | resume, audio | Switch accounts with locked session restore, per-user store and audio isolation across real suspend/wake. | pass / blocked / **blocked** |
| `accessibility` | ACCESS, SHELL, VIEWS, MEDIA | audio | Keyboard/spoken workflow at variable scale, RTL, reduced motion, and screen-reader spoken output on real audio. | pass / blocked / **blocked** |
| `backup` | STORE, RECOVER | restored_files | Export backup and restore verified file contents on real storage after interrupted writes. | pass / blocked / **blocked** |
| `offline_recovery` | RECOVER, STORE, POWER, SHELL | restored_files, resume | Offline boot/recovery after interruption restores files and shell workspaces on physical hardware. | pass / blocked / **blocked** |

## Honesty Rule

A daily-driver support claim (`daily_driver.claimable=true`,
`physical_daily_driver=supported`, `status=pass`, or marker `status=pass` /
`physical_daily_driver=supported` / `daily_driver_supported=1`) is accepted only when:

1. All seven required physical rows are present with `status=pass`, `evidence_kind=physical`,
   `real_device=true`, a non-empty `device_id`, and a non-empty `evidence_ref`.
2. All eight required workflows have `status=pass` with `software_status=pass` and
   `physical_status=pass`.
3. `verify_honesty(report)` finds no mismatches or unsupported claims; `format_marker` and
   `require_honest_report` raise `HonestyError` otherwise.

A row claiming `status=pass` with software/none evidence, a non-real device, missing device
id/evidence reference, or missing row is downgraded to `blocked` with `evidence_problem`
recorded and produces a rejection reason (`physical_evidence_rejected:<id>:<problem>` or
`missing_physical_row:<id>`). Workflows treat such rows as blocked. `verify_honesty`
also fails closed on malformed report sections/rows, missing or duplicate required rows,
tampered summary counts or daily-driver counters/reasons, stale or missing
`transcript_sha256`, and contradictory or incomplete `DESK_DRILL` marker tokens; marker
parsing rejects duplicate `key=` fields. In this hardware-free
run all physical rows are blocked, so `claim_daily_driver_support(report)` returns
`accepted=false decision=rejected` with `physical_blocked:<id>` and
`workflow_not_pass:<id>:blocked` reasons. The CLI flag `--claim-daily-driver` attempts the
claim and exits `2` with `DESK_CLAIM status=rejected ...`.

## Reproduction

Run from the repository root:

```sh
# Authoritative software probes + blocked physical report (exit 0 = drill ran honestly;
# daily-driver support is NOT claimed).
python3 -B verify/desktop/drill.py

# Write isolated report.json, marker.txt, and per-probe logs.
python3 -B verify/desktop/drill.py --out-dir target/verify-out/DESK

# Optional reusable Cargo target directory for repeated local runs.
python3 -B verify/desktop/drill.py --cargo-target-dir target/verify-out/DESK/cargo-target

# Demonstrate honesty rejection of a daily-driver claim (expected exit code 2).
python3 -B verify/desktop/drill.py --claim-daily-driver

# Unit, honesty, parser, and real-crate CLI integration tests.
python3 -B -m unittest discover -s verify/desktop/tests -v
```

The default run takes roughly 40–50 seconds because it executes the RECOVER seeded drill
(10,000 scenarios, including its Rust regression checks) in addition to the six other Cargo
test binaries. The deterministic report marker is printed on stdout; reruns produce the
same `transcript_sha256`:

```
DESK_DRILL status=incomplete physical_daily_driver=blocked daily_driver_claim=rejected configuration=auxos-daily-driver-ref-1 software_status=pass software_passes=8 software_failures=0 devices_pass=0 devices_fail=0 devices_blocked=7 workflows_pass=0 workflows_fail=0 workflows_blocked=8 physical_rows_required=7 physical_rows_passed=0 physical_rows_blocked=7 physical_rows_missing=0 physical_rows_invalid_evidence=0 daily_driver_supported=0 software_SHELL=pass software_ACCESS=pass software_VIEWS=pass software_COMPAT=pass software_MEDIA=pass software_POWER=pass software_RECOVER=pass software_STORE=pass device_wifi=blocked device_audio=blocked device_camera=blocked device_resume=blocked device_display_reconnect=blocked device_removable_media=blocked device_restored_files=blocked workflow_browser=blocked workflow_conferencing=blocked workflow_external_display=blocked workflow_removable_media=blocked workflow_multi_user_switching=blocked workflow_accessibility=blocked workflow_backup=blocked workflow_offline_recovery=blocked transcript_sha256=1505500021f3cbdf6140f1403a12d14adfe3ac7bc47519a6ca1e7a0356360dbb
```

Exit codes: `0` = software qualification completed and the report is honest (daily-driver
may still be incomplete/blocked); `1` = at least one software probe failed and the report
has `status=fail`; `2` = `--claim-daily-driver` rejected the support claim; `3` = honesty
check failure.

The integration test runs the real probe commands and checks all eight markers (including
`MEDIA`/`POWER` `pass_simulated` physical blockers and `RECOVER` `physical_power_interruption=blocked`),
plus that all physical devices/workflows stay blocked and `claim_daily_driver_support` and
`verify_honesty` reject unsupported support.

## Blockers

- No physical AuxOS workstation/target hardware is present in this environment.
- No physical Wi-Fi/Bluetooth radio, audio input/output, camera, external display/GPU,
  removable media, or physical storage device is attached; `drivers/radio` covers only the
  simulated software protocol with `physical_radios=blocked`.
- Real suspend/resume and power-loss behavior cannot be tested; POWER is `pass_simulated`
  with `physical_suspend=blocked physical_hardware=absent`, and RECOVER explicitly reports
  `physical_power_interruption=blocked physical_critical_cases_passed=0`.
- Real audio/camera capture and recording indicators cannot be tested; MEDIA is
  `pass_simulated` with `physical_media=blocked`.
- External display reconnect, real removable-media lifecycle, multi-user hardware audio/session
  handoff, and physical restored-file verification remain blocked by the rows above.
- No physical-evidence ingestion adapter exists yet; the CLI deliberately emits only
  blocked physical rows and has no flag to fabricate physical passes.

## Limits

- Software-only qualification: the harness validates crate/recovery contracts and the
  honesty rule, not real hardware, firmware, peripherals, drivers, or battery/radio
  behavior.
- Browser and legacy-workflow evidence comes from the headless `COMPAT` guest contract and
  `SHELL`/`VIEWS`/`ACCESS` component tests; no live external network or physical browser
  session is exercised.
- MEDIA and POWER evidence is explicitly simulated; RECOVER uses seeded software crash
  simulation with explicit physical blockers. STORE/VIEWS/SHELL/ACCESS/COMPAT evidence is
  headless software contract testing.
- The harness cannot prove the rest of AuxOS is daily-driver ready; it only publishes the
  current pass/fail/blocked matrix and refuses unsupported claims.

## Temporary Scaffolding / Removal Plan

This directory is a self-contained Release 3 verification harness. Removal is safe by
deleting `verify/desktop/` (plus any generated column under `target/verify-out/DESK/`). It
does not modify or depend on existing crate sources, `build/verify.py`, root workspace
manifests, `planning/` handoff files, or root documentation, and it never writes
`planning/state.json`; independent clean-revision verification must record any ledger pass.
When physical qualification hardware and a device-evidence adapter exist, replace the
blocked physical row source with real per-device evidence ingestion, keep the
`evidence_kind=physical`/`real_device=true`/`device_id`/`evidence_ref` validation and
workflow completeness rules, and preserve the `DESK_DRILL` marker, per-device/per-workflow
report, and rejection behavior for incomplete configurations.
