# ADR-0049: G1 Living Desktop Integration Gate — Clean, Upgraded, and Recovered Workflow Matrix, Physical and VM Blockers

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `G1` (Release 1)
- **Owners**: Release Gating & Desktop Verification Engineering

## Problem

Gate G1 must integrate the "Living desktop" with reference drivers, the signed updater,
and native display across clean, upgraded, and recovered workflows. The environment
lacks physical hardware, native display/NIC/storage/input drivers, an end-to-end QEMU
desktop device harness, and G0/physical evidence, so an offline deterministic matrix
runner is needed that exercises the available software fixtures and real-crate workflows
while keeping all physical and VM rows explicitly blocked or missing.

## Decision

1. **Offline matrix runner (`verify/g1/`)**:
   - Python stdlib-only `drill.py` runs the required Release 1 software fixtures with
     pinned toolchains/offline Cargo: `SHELL` (`SHELL_DRILL status=pass`), `DIRECT`
     (`DIRECT_DRILL status=pass`), `KEYS` plus fixture check (`KEYS_DRILL`,
     `KEYS_FIXTURE_CHECK`), `STORE` (`STORE_DRILL`), `NET` (`NET_DRILL`), `UPDATE` plus
     fixture check (`UPDATE_DRILL`, `UPDATE_FIXTURE_CHECK`), and `RECOVER` seeded
     software drill. Non-required matrix fillers (`COMP`, `SERV`, `SMP`) also run.
   - Compiles `workflow_drill.rs` on demand in a temporary offline Cargo package against
     the real workspace crates (`SHELL`, `STORE`, `DIRECT`, `UPDATE`, etc.) over
     deterministic `SimDisk` block fixtures, and exercises three end-to-end workflows:
     - **Clean**: fresh signed v1 stage/activate/verified boot; keyboard editor edit,
       IME commit, save, scale/reduced-motion persisted through encrypted STORE and
       restored after service restart; structured+restricted direct routes producing
       identical approved branch diffs/draft bytes offline (`model_required=false`).
     - **Upgraded**: signed v2 staged/activated (slot B active, slot A previous);
       verified boot returns v2 and reads verified component; pre-upgrade edits
       restored; new post-upgrade edit persisted to a fresh branch and survives restart.
     - **Recovered**: active v2 component corruption triggers `BootFallback` to v1 slot A
       and offline `FellBack`; pre/post-upgrade edits remain intact and export/restore
       to a clean target; signed v3 later stages/activates/boots; unactivated staged v4
       is discarded by offline recovery and does not reappear.
   - Emits a deterministic JSON report (with `transcript_sha256`) covering fixture
     results, workflow software/VM/physical statuses, full 13-task Release 1 matrix
     checked against `planning/auxos.graph.json`, prerequisites, 8 explicit physical
     cases, 3 VM workflow entries, counts, and failures. No repository artifacts or
     planning files are written.
2. **Honest status and blocked/missing rows**:
   - Default marker is `G1_DRILL status=incomplete physical_target=blocked ...` with all
     software fixture/workflow checks passing when only physical/VM/implementation
     blockers remain; a software check failure yields `status=fail` and exit 1.
   - Physical matrix cases (`PHYS-TARGET-01`, `PHYS-DISPLAY-01`, `PHYS-NIC-01`,
     `PHYS-STORAGE-01`, `PHYS-INPUT-01`, `PHYS-IOMMU-01`, `PHYS-UPDATE-01`,
     `PHYS-RECOVER-01`) are always `blocked`/`implementation=missing`/`passed=false`.
   - VM matrix entries (clean/upgraded/recovered) are `missing`/`passed=false`; no
     end-to-end QEMU desktop workflow binds `SHELL`+`STORE`+`DIRECT`+`UPDATE` to
     emulated display/input/NVMe/NIC devices.
   - The Release 1 matrix runs simulated-only `DMA` (`auxos-kernel-devices`) and `IO`
     (`auxos-native-drivers`) protocol fixtures and requires their honest
     `qualification=simulated_fixture` plus `physical_isolation=blocked` /
     `physical_devices=blocked` markers; they never clear any physical/VM row.
3. **Explicit software/simulation/physical blockers**:
   - **Physical**: no physical reference workstation (primary or alternate), display,
     NIC, NVMe/storage, input, IOMMU, ACPI/power-cut, or verified A/B firmware/TPM/
     production asymmetric signing root exists; all 8 physical cases remain blocked.
   - **VM**: no end-to-end QEMU desktop workflow path; individual per-task QEMU fixtures
     are not a G1 VM pass.
   - **Simulation/software**: `SimDisk` and the Rust workflow drill are deterministic
     software crash models, not physical power loss or torn NVMe caches; `UPDATE` and
     `KEYS` test keys are explicitly `*_ONLY_NOT_FOR_PRODUCTION`; `NET` is an offline
     software fixture; `SHELL`/`COMP` are state models.
   - **Gate status**: G1 is not passed; no ledger update is performed.

## Rejected Alternatives

- **Claiming a G1 pass from passing host software fixtures**: Rejected; physical and VM
  requirements remain explicit `blocked`/`missing` rows and keep the gate incomplete.
- **Treating per-task QEMU smoke tests as an end-to-end desktop VM workflow**: Rejected;
  no combined display/input/storage/network/update VM path is exercised.
- **Using `SimDisk` or test-signing keys as hardware power-cut/signing evidence**:
  Rejected; scope labels and `*_ONLY_NOT_FOR_PRODUCTION` markers are preserved.
- **Hardcoding matrix rows instead of checking the roadmap graph**: Rejected; tests
  validate all 13 Release 1 task rows against `planning/auxos.graph.json`.
- **Mutating workspace/planning files during verification**: Rejected; temporary Cargo
  packages/targets live outside the repo and planning remains untouched.

## Invariant

- All required software fixtures and the three real-crate workflows must pass for
  `incomplete`; any fixture/workflow failure yields `fail`. Physical cases stay blocked
  and VM entries stay missing, so no G0/G1 pass can be inferred from software alone.
- Report content is deterministic (`transcript_sha256` stable for identical inputs),
  test keys remain test-only, and no repository/planning modification occurs.

## Verification Method

- From the repository root:
  - `python3 -B verify/g1/drill.py --report target/verify-out/G1/report.json`
  - `python3 -B verify/g1/drill.py --recovery-scenarios 100 --seed 0x1234 --report /tmp/auxos-g1-report.json`
  - `python3 -B -m unittest discover -s verify/g1/tests -v`
- Default marker:
  `G1_DRILL status=incomplete physical_target=blocked clean_software=pass clean_physical=blocked clean_vm=missing upgraded_software=pass upgraded_physical=blocked upgraded_vm=missing recovered_software=pass recovered_physical=blocked recovered_vm=missing fixtures_required_passed=7/7 fixtures_passed=12/12 matrix_tasks=13 matrix_software_passed=12 matrix_software_missing=0 physical_cases=8 physical_cases_blocked=8 physical_cases_passed=0 vm_workflows_missing=3 failures=0 transcript_sha256=<digest>`.
- Tests validate parser/report honesty, roadmap matrix completeness, physical/VM
  blockers, deterministic transcript hashing, failure handling, and a focused workflow
  harness integration.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-g1`.
- **Blocked**: physical target/devices and end-to-end VM desktop workflow are
  unverified; G1 is not passed.

## Migration Trigger

When qualified physical hardware, native DMA/IO/display/NIC/storage/input drivers, and
G0 physical evidence exist: implement an end-to-end QEMU Q35 desktop workflow over
emulated display/input/NVMe/NIC devices and replace `vm_matrix` missing entries with
measured clean/upgraded/recovered results; replace host `SimDisk`/test-key fixtures and
the temporary `workflow_drill.rs` package with supervised OS-image service paths,
reviewed asymmetric offline signing roots, and real fault injection. Preserve the
clean/upgraded/recovered invariants (zero lost acknowledged edits, signed A/B fallback/
recovery, direct-action branch equality, clean-target restore) and per-workflow honesty
fields. Only after independent clean-revision physical and VM evidence may all rows pass
and `planning/state.json` record G1; then delete the temporary scaffolding/blocker
warnings while keeping the permanent regression checks.
