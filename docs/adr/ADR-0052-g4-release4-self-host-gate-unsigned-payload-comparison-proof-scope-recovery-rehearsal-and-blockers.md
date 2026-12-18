# ADR-0052: G4 Release 4 Self-Host Integration Gate — Unsigned Payload Comparison, Proof Scope, Recovery Rehearsal, and Blockers

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `G4` (Release 4)
- **Owners**: Release Engineering & Verification

## Problem

Gate G4 must self-host the next release on AuxOS, repeat the build on an independent
clean machine, rerun prior gates on declared configurations, compare byte-identical
declared unsigned payloads, boot the result, interrupt activation and restore the
previous release with acknowledged data intact, and publish the proof scope. No
AuxOS-native compiler/toolchain, bootable next-release image, second clean machine, or
attached declared physical board exists in this environment, so a deterministic harness
must validate what can be checked in software while keeping all environment-dependent
requirements genuinely blocked.

## Decision

1. **Declared configurations and manifest checks (`verify/g4/`)**:
   - Python stdlib-only `run_g4.py`/`gate.py` loads `declared_configs.json` and
     cross-checks declared configuration IDs against `platform/boards/registry.json` and
     the pinned host target in `build/pins.lock.json`. Declared entries distinguish the
     development/verification host (`host-aarch64-apple-darwin`), blocked self-host
     (`self-host-auxos`) and clean-machine configurations, emulated-only
     `qemu-q35-reference` (`emulated_declared`, not booted here), and blocked physical
     `primary-x86_64`/`alternate-x86_64`.
   - `manifest_digests` verifies `build/pins.lock.json` declares matching SHA-256 digests
     for `planning/auxos.graph.json`, `planning/AuxOS-Roadmap.md`, `Cargo.lock`, and
     `proofs/authority/definitions.json`, checks zero external crates/offline Cargo
     configuration, and computes a deterministic declared manifest digest.
   - `unsigned_payloads` optionally accepts two isolated build directories
     (`--build-a`/`--build-b`), walks both rejecting signature sidecars/symlinks, and
     compares every file byte-for-byte with canonical unsigned payload manifests;
     without both directories it honestly records `manifest_digests_only` and
     `unsigned_build_compare=unavailable`.
2. **Published proof scope and recovery rehearsal**:
   - `proof_scope` re-verifies all four PROOF artifacts, ten pinned definition hashes,
     31 obligations/`check-sat` counts, assumptions/unsupported cases, empty
     `machine_features`, the recorded `planning/evidence/PROOF` recheck, and publishes
     `proof-scope.md` plus report publication including the still-open claim
     `concurrent_transfer_weak_memory_refinement`.
   - `activation_rehearsal` runs the deterministic software A/B update model from
     `verify/recovery/model.py` (SimDisk flush boundaries + UpdateMachine) over 24
     scenarios: 18 forward activation crash plans (3 flush boundaries × 3 crash modes ×
     torn/no-torn) and 6 rollback crash plans, requiring complete previous-or-next root,
     acknowledged user data intact, explicit previous-version restore, follow-up update
     retaining new data, and 4 rejected updates never becoming active. It validates
     `services/update/fixtures/test_update_keys.json` remains labeled
     `TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION`.
   - `prior_gates` loads `planning/state.json` and `planning/auxos.graph.json`, checks
     ledger artifact hashes/report status/clean inputs, reports missing prior gates or
     stale pins, and records that prior gates were **not rerun** here.
3. **Honest gate status and blockers**:
   - `run_g4.py --out-dir DIR` writes deterministic `report.json` (with transcript
     digest) and `proof-scope.md`; marker:
     `G4_DRILL status=incomplete self_host=blocked auxos_native_rebuild=blocked
     clean_machine=blocked physical_machine=blocked prior_gates=blocked
     unsigned_payloads=manifest_digests_match unsigned_build_compare=unavailable
     boot_result=software_rehearsed activation_interruption=software_rehearsed_ok
     acknowledged_data_intact=1 proof_scope=published proof_artifacts=4
     obligations_checked=31 open_claims=1 ... activation_scenarios=24 rejections=4
     failures=0 transcript_sha256=<digest>`.
   - Exit 0 only for `status=pass`; while blockers remain the harness reports
     `incomplete` and exits 1 (or `fail` on software check failure). It never claims G4
     pass and does not modify `planning/state.json`.
4. **Explicit software/simulation/physical blockers**:
   - **Self-host/toolchain**: no AuxOS-native compiler/toolchain or bootable next-release
     AuxOS image exists; no AuxOS-native build ran (`self_host=blocked`,
     `auxos_native_rebuild=blocked`).
   - **Independent machine**: no second clean machine is attached, so independent rebuild
     and byte-identical cross-machine payload comparison are blocked; without supplied
     build directories only manifest digest checks run.
   - **Physical**: declared physical boards are not attached; physical boot, serial,
     firmware A/B selection, activation interruption, and restore are unverified; QEMU is
     emulated-only and not booted here.
   - **Simulation**: proof publication is symbolic model scope (open weak-memory
     refinement claim remains unproven); activation rehearsal is a SimDisk/software model
     using test-only signing keys; prior-gate reports are aggregated, not rerun.

## Rejected Alternatives

- **Claiming G4 pass from manifest digest checks or the software activation rehearsal**:
  Rejected; self-host, clean-machine, physical, prior-gate rerun, and boot blockers keep
  status `incomplete` and exit nonzero.
- **Treating QEMU or the development host as an AuxOS self-host/clean-machine target**:
  Rejected; configurations are explicitly blocked/emulated and not counted as
  independent hardware.
- **Skipping signature-absence checks or accepting mismatched build trees**: Rejected;
  both build directories must be symlink/signature-free and byte-identical with
  canonical manifests, or comparison fails.
- **Claiming production signing/hardware recovery from test-key SimDisk rehearsal**:
  Rejected; rehearsal is labeled software and verifies test-key labels stay test-only.
- **Omitting the open weak-memory proof claim or hiding missing prior gates**: Rejected;
  proof scope publishes open claims and prior gates missing reports remain blockers.

## Invariant

- G4 status is `pass` only when self-host rebuild, second clean machine, declared
  physical boot, prior-gate reruns, unsigned payload byte identity, booted result,
  interrupted activation/restore with acknowledged data intact, and published proof
  scope all succeed with independent evidence.
- Unsigned payload comparison fails closed on signature sidecars, symlinks, missing
  files, or any byte mismatch; proof scope preserves assumptions/unsupported cases/open
  claims; activation rehearsal preserves acknowledged data and rejects invalid updates.

## Verification Method

- From the repository root:
  - `python3 -B verify/g4/run_g4.py --out-dir target/verify-out/G4`
  - `python3 -B verify/g4/run_g4.py --build-a /path/isolated-build-a --build-b /path/isolated-build-b --out-dir target/verify-out/G4`
  - `python3 -B -m unittest discover -s verify/g4/tests -v`
- Tests cover byte-identical build comparison plus signature/mismatch/missing negatives,
  manifest digest mismatch, proof artifact tamper, activation/restore determinism,
  fixture mislabeling, ledger tamper, CLI output, and determinism.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-g4`.
- **Blocked**: no self-host toolchain/image, second clean machine, physical board,
  prior-gate rerun, or next-release boot occurred; G4 is not passed.

## Migration Trigger

When an AuxOS-native toolchain and bootable next-release image land: run self-host and
independent-clean-machine builds, pass their outputs via `--build-a`/`--build-b` (or a
native builder wrapper), demonstrate byte-identical unsigned declared payloads, boot the
built image, replace the software A/B model rehearsal with real `services/update` +
firmware activation on declared physical/emulated configurations with interruption at
real flush boundaries, and rerun G0–G3/prior gates on each declared configuration.
Remove blockers only with independent clean-revision evidence, update the marker to
`status=pass` only when all are cleared, retain manifest/proof/activation checks, and
delete the temporary `verify/g4` scaffolding/outputs once folded into the release gate.
