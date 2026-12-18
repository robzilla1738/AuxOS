# AuxOS Release 1 Integration Gate G1 (`verify/g1`)

Deterministic, offline, Python 3 stdlib integration matrix runner for roadmap gate
**G1** (Release 1): integrate the Living desktop with the reference drivers, signed
updater, and native display across clean, upgraded, and recovered workflows.

## Status and Honest Scope

This harness **does not claim a G1 pass**. Its default successful marker is:

```text
G1_DRILL status=incomplete physical_target=blocked ...
```

The runner combines the existing host-side software fixtures for `SHELL`, `DIRECT`,
`KEYS`, `STORE`, `NET`, `UPDATE`, and `RECOVER` (plus matrix coverage fixtures for
`COMP`, `SERV`, `SMP`, and simulated-only `DMA`/`IO`) with a real-crate Rust workflow
drill covering clean, upgraded, and recovered desktop workflows. All software fixtures
and workflows pass deterministically, while physical and VM desktop acceptance remain
blocked or missing:

- **Physical target: blocked/missing.** No physical AuxOS reference workstation
  (Lenovo ThinkStation P3 Tiny Gen 2) or physical serial evidence is attached; the
  `verify/g0` harness exists but has no physical `METAL` evidence or accepted G0 report.
- **Native display driver: blocked/missing.** `drivers/native` exists only as a
  simulated supervision protocol fixture with `physical_devices=blocked`; no physical
  display/EDID/scanout hardware or native display driver integration exists. Only the
  software shell/compositor models and an emulated QEMU `SURFACE` fixture exist.
- **Native NIC driver: blocked/missing.** `drivers/native` and `kernel/devices` exist
  as simulated protocol fixtures only (`physical_devices=blocked`,
  `physical_isolation=blocked`), not integrated G1 hardware drivers; no physical wired
  NIC, DMA/IOMMU mapping, or interrupt routing is available. `NET` is an offline
  software fixture only.
- **Other physical drivers and hardware: blocked/missing.** No native NVMe, xHCI/HID
  input, power-off, or IOMMU driver; no physical power-cut/media-fault rig; no
  verified-boot A/B firmware, hardware TPM/freshness counter, or production
  asymmetric signing root. `UPDATE` uses software `SimDisk` and test-only HMAC keys.
- **QEMU VM desktop workflow path: missing.** The pinned `qemu-q35-reference` board
  is `emulated_only`; per-task `BOOT`/`SMP`/`SURFACE` QEMU fixtures exist, but no
  end-to-end QEMU harness binds `SHELL` + `STORE` + `DIRECT` + `UPDATE` to emulated
  display/input/NVMe/NIC devices. G1 does not claim a VM desktop workflow pass.
- **Release 1 matrix software coverage.** `SMP`, `SERV`, `KEYS`, `STORE`, `NET`,
  `UPDATE`, `COMP`, `SHELL`, `DIRECT`, and `RECOVER` have passing software fixtures;
  `DMA` (`kernel/devices`) and `IO` (`drivers/native`) also run as simulated-only
  protocol fixtures in the Release 1 matrix. Their physical qualification remains
  blocked and they never claim hardware isolation or native driver support.
- **Test fixtures are not production material.** `KEYS` and `UPDATE` fixture checks
  classify their test keys as `*_ONLY_NOT_FOR_PRODUCTION`.

## Layout

| Path | Role |
| --- | --- |
| `drill.py` | CLI entry point; runs the required and matrix software fixtures, invokes the Rust workflow drill, assembles the Release 1/physical/VM matrices, prints `G1_DRILL`, and writes an optional JSON report. |
| `workflow_drill.rs` | Rust integration drill compiled on demand in a temporary offline Cargo package with path dependencies to real workspace crates; exercises clean, upgraded, and recovered desktop workflows over `SHELL`, `STORE`, `DIRECT`, and `UPDATE`. |
| `tests/test_g1.py` | Unittest suite covering parser/report honesty, graph-matching Release 1 matrix completeness, physical/VM blocked/missing entries, deterministic transcript hashing, failure handling, and a focused workflow-harness integration test. |

## What Runs

### Existing software fixtures (required by G1)

| Fixture | Command | Required marker | Coverage |
| --- | --- | --- | --- |
| `SHELL` | `cargo +stable test -p auxos-shell --offline --locked -- --nocapture` | `SHELL_DRILL status=pass` | Keyboard desktop workflow, windows/editor/search/workspaces, scaling/bidi/IME/accessibility/motion, STORE-backed persistence/restart. |
| `DIRECT` | `cargo +stable test -p auxos-actions-service --offline --locked -- --nocapture` | `DIRECT_DRILL status=pass` | Structured and restricted-direct notes-to-draft routes, approval binding, stale-source invalidation, local STORE transaction. |
| `KEYS` | `cargo +stable test -p auxos-identity-service --offline --locked -- --nocapture` plus `python3 -B services/identity/verify_fixtures.py` | `KEYS_DRILL status=pass`, `KEYS_FIXTURE_CHECK status=pass` | Fail-closed entropy, sessions, scoped credentials, encrypted key storage, rotation, owner recovery, VM test-key fixture check. |
| `STORE` | `cargo +stable test -p auxos-storage-service --offline --locked -- --nocapture` | `STORE_DRILL status=pass` | Encrypted domain-local chunks, branches/clone/rename/snapshot/restore, interrupted-merge roots, export/restore, schema checks. |
| `NET` | `cargo +stable test -p auxos-network-service --offline --locked -- --nocapture` | `NET_DRILL status=pass` | Authorized fixture exchange, undeclared destination denial, bad certificate, clock uncertainty/regression, missing grant. |
| `UPDATE` | `cargo +stable test -p auxos-update-service --offline --locked -- --nocapture` plus `python3 -B services/update/verify_fixtures.py` | `UPDATE_DRILL status=pass`, `UPDATE_FIXTURE_CHECK status=pass` | Signed metadata, A/B stage/activate interruption matrix, stale/corrupt rejection, offline recovery, key rotation/revocation, schema rollback, test-key fixture check. |
| `RECOVER` | `python3 -B verify/recovery/drill.py --scenarios <N> --seed <seed> --report <temp>` | `RECOVER_DRILL status=pass_seeded_software` | Seeded software persistence/merge/update crash simulations against real Rust services, corrupt-media/rejection suites, explicit 8 physical cases blocked. Default `N=10000`, `seed=0x5245434F56455231`. |

The cargo fixtures share one temporary target directory outside the repository.
No fixture source, root workspace file, or planning ledger is modified.

### Release 1 matrix coverage fixtures (non-G1-required)

`COMP` (`auxos-compositor`), `SERV` (`auxos-supervisor-service`), `SMP`
(`auxos-kernel-smp` host model agreement), `DMA` (`auxos-kernel-devices` simulated
protocol fixture, `DMA_DRILL status=pass_simulated`), and `IO` (`auxos-native-drivers`
simulated protocol fixture, `IO_DRILL status=pass_simulated`) also run and populate the
complete Release 1 matrix. `DMA` and `IO` software passes never imply physical
qualification; their physical blockers remain explicit. The report's
`release1_matrix` always contains all 13 graph tasks (`SMP`, `DMA`, `IO`, `SERV`,
`KEYS`, `STORE`, `NET`, `UPDATE`, `COMP`, `SHELL`, `DIRECT`, `RECOVER`, `G1`) and is
checked against `planning/auxos.graph.json` by the unit tests.

### Clean / upgraded / recovered workflow drill

`workflow_drill.rs` compiles on demand against the real crates and uses deterministic
`SimDisk` block-device fixtures:

- **Clean:** fresh signed v1 release staged/activated and verified boot; first desktop
  edit (keyboard Editor, IME commit, save, scale, reduced motion) persisted through
  encrypted STORE and restored after service restart; structured intent and restricted
  direct-control routes produce identical approved branch diffs/draft bytes offline
  with `model_required=false`.
- **Upgraded:** signed v2 staged/activated (slot B active, slot A previous); verified
  boot returns v2 and reads the verified component; pre-upgrade desktop edits restored
  from STORE; a new post-upgrade edit persists to a fresh branch and survives restart.
- **Recovered:** active v2 component corruption triggers verified-boot `BootFallback`
  to slot A v1 and `offline_recover` `FellBack`; desktop edits from before/after the
  upgrade remain intact and a follow-up edit persists across restart and export/restore
  to a clean target; a subsequent signed v3 stages/activates/boots; an unactivated
  staged v4 is discarded by offline recovery and does not reappear after restart.

Each workflow reports `software_fixture` status, `checks`, `physical_target: blocked`,
and `vm_path: missing` separately. `G1_DRILL status=incomplete` results when all
software fixtures/workflows pass and only physical/VM/implementation blockers remain;
a real fixture/workflow/parse failure yields `G1_DRILL status=fail` and exit code 1.

## Report and Marker

`--report PATH` writes a deterministic JSON report containing:

- `status` (`incomplete`/`fail`), `physical_target` (`blocked`), `seed`,
  `recovery_scenarios`, `source_revision`;
- `fixtures`: per-fixture status, required marker, test count, logical command, and
  fixture-check/result fields;
- `workflows`: `clean`, `upgraded`, `recovered` with separate software/VM/physical
  results and check booleans;
- `release1_matrix`: all Release 1 task rows with `software_status`, `status`,
  physical/vm blockers, and missing-path information;
- `prerequisites`: `G0` missing plus `NET`/`SHELL`/`DIRECT`/`RECOVER` software results;
- `physical_matrix`: 8 explicit physical cases (`PHYS-TARGET-01`, `PHYS-DISPLAY-01`,
  `PHYS-NIC-01`, `PHYS-STORAGE-01`, `PHYS-INPUT-01`, `PHYS-IOMMU-01`, `PHYS-UPDATE-01`,
  `PHYS-RECOVER-01`) marked `status=blocked`, `implementation=missing`, `passed=false`;
- `vm_matrix`: 3 VM workflow entries marked `status=missing`, `passed=false`;
- `counts`, `failures`, and `transcript_sha256` (deterministic hash of semantic report
  payload).

Example final marker (default run):

```text
G1_DRILL status=incomplete physical_target=blocked clean_software=pass clean_physical=blocked clean_vm=missing upgraded_software=pass upgraded_physical=blocked upgraded_vm=missing recovered_software=pass recovered_physical=blocked recovered_vm=missing fixtures_required_passed=7/7 fixtures_passed=12/12 matrix_tasks=13 matrix_software_passed=12 matrix_software_missing=0 physical_cases=8 physical_cases_blocked=8 physical_cases_passed=0 vm_workflows_missing=3 failures=0 transcript_sha256=<deterministic sha256>
```

## Reproduction

Run from the repository root (Python 3.10+ stdlib, pinned Rust stable toolchain,
offline Cargo cache):

```sh
# Authoritative matrix run (10,000 recovery scenarios, deterministic seed)
python3 -B verify/g1/drill.py --report target/verify-out/G1/report.json

# Smaller/deterministic verification run with a temp report
python3 -B verify/g1/drill.py --recovery-scenarios 100 --seed 0x1234 \
  --report /tmp/auxos-g1-report.json

# Unit and focused workflow-harness tests
python3 -B -m unittest discover -s verify/g1/tests -v

# Direct workflow harness run (via temporary package created by the runner)
python3 -B verify/g1/drill.py --recovery-scenarios 10 --seed 1
```

Generated reports/logs belong under `target/verify-out/G1/` or a temp directory.
The runner writes no repository artifacts; the default cargo test target and the
on-demand Rust workflow/recovery packages live in system temp directories.

## Explicit Blockers and Non-Claims

1. **No physical target, display, NIC, storage, input, IOMMU, or power-cut rig.**
   `physical_matrix` cases stay `blocked` with `implementation=missing`; all physical
   workflow statuses stay `blocked`. Passing host fixtures cannot change this.
2. **No QEMU end-to-end desktop workflow.** `vm_matrix` and each workflow's
   `vm_path` stay `missing`; only per-task QEMU fixtures exist outside this harness.
3. **DMA/IO software fixtures are simulated-only.** `kernel/devices` and
   `drivers/native` run in the Release 1 matrix, but only as simulated protocol
   fixtures (`physical_isolation=blocked`, `physical_devices=blocked`); no DMA
   isolation or native driver claim is made.
4. **No G0 gate evidence.** `verify/g0` harness exists but no accepted G0 report or
   physical serial evidence is present; `prerequisites.G0` is `missing`.
5. **Software models are not hardware/security qualification.** `SimDisk` and
   in-memory corruption model the crash/fallback contracts of the real crates, not
   physical power loss, torn NVMe caches, TPM freshness, or production signing keys.
   `UPDATE` test keys are `TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION`, and `KEYS`
   test keys are `TEST_KEYS_ONLY_NOT_FOR_PRODUCTION`.
6. **No UI pixel/physical input/native display or live network claim.** `SHELL` and
   `COMP` are deterministic state models; `NET` is an offline DNS/certificate/fixture
   transport.
7. **No planning ledger update.** This harness does not write `planning/state.json`;
   independent clean-revision verification must record evidence separately.

## Temporary Scaffolding / Removal Plan

This directory is a self-contained Release 1 verification harness and contains no
production code. When the missing hardware/firmware and integration paths land:

1. **Physical matrix:** attach a named physical workstation (for example the primary
   Lenovo ThinkStation P3 Tiny Gen 2), implement `DMA`/`IO` drivers, capture physical
   serial/display/NIC/NVMe/input/power evidence, and replace each `blocked`/`missing`
   physical case with measured evidence only after independent review. Keep the
   fail-closed rule that any missing physical prerequisite keeps G1 incomplete/failed.
2. **VM matrix:** add a QEMU Q35 end-to-end workflow runner over emulated
   display/input/NVMe/NIC devices using the pinned machine profile, and replace the
   `missing` VM workflow entries with its measured clean/upgraded/recovered results
   while retaining the software matrix as fast host regression coverage.
3. **Native workflow path:** replace host `SimDisk` fixtures and the temporary
   `workflow_drill.rs` package with the supervised storage/update/display/IPC service
   paths on the operating system image, preserving the clean/upgraded/recovered
   checks (zero lost acknowledged edits, signed A/B fallback/recovery, direct-action
   branch equality, clean-target restore) and the per-workflow honesty fields.
4. **Fixture hygiene:** keep test-key fixtures and `SimDisk` crash models test-only;
   remove them from any shipped image and replace HMAC test-key update signing with a
   reviewed asymmetric offline root trust chain.
5. **Scaffolding removal:** once physical/VM gate runners cover the same invariants,
   delete `verify/g1/workflow_drill.rs` and the duplicate cargo invocation adapters
   (or keep this directory as a thin gate aggregator), and remove the blocked-scope
   warnings from this README only after independent evidence is recorded.
