# AuxOS Honesty / Claims Audit — Wave 1 and Wave 2 Surfaces

- **Revision audited:** `0872e8089425ee56f5e050d3999a49a81777b27f` (isolated worktree `goal-review-honesty`)
- **Method:** Static inspection of READMEs, ADR-0025 through ADR-0044, marker-string production, verifier/report status logic, checked-in fixtures, `planning/state.json`, and `planning/evidence/` (read-only). No full test-suite rerun.
- **Scope:** Newly added wave 1/wave 2 hardware-facing and software-only surfaces: METAL, DMA, IO, GPU, NPROBE/NPU, RENDER, PLACE, POWER, MEDIA, RADIO, FLEET, DESK, COMPILER, MOVE/POOL/FORK/MIGRATE, and G0–G5.
- **Overall result:** **No High-severity physical-qualification overclaims found.** No simulation/fixture run is presented as a qualified physical pass. One **Medium** gate-ingestion weakness exists (G3 can emit a full pass from caller-supplied synthetic evidence strings), plus Low-severity label/doc/report-accuracy issues.

## Findings

### F1 — Medium — G3 accepts synthetic/self-declared "physical" evidence and emits a full pass

`verify/g3/run_g3.py::evaluate_physical` accepts any required row whose `status` is
`pass`/`passed` and whose `evidence` is merely a non-empty string
(`verify/g3/run_g3.py:130-176`). It does not reject `simulated`/`emulated`/`qemu`/`synthetic`
evidence text and does not verify an artifact, board identity, or digest. When all 14 rows
are supplied, `run_g3` sets `status = "pass"` and `full_g3_claimed = true`
(`verify/g3/run_g3.py:453-470`).

The harness's own test locks this behavior:
`verify/g3/tests/test_g3.py:481-504` supplies 14 rows with
`"evidence": "synthetic unit fixture evidence for ..."` and asserts `status == "pass"` and
`full_g3_claimed == true`. `verify/g3/README.md:114-119` documents the non-empty-evidence
rule and warns the harness does not provide such evidence, but the ingestion path does not
enforce the same non-simulation controls used by FLEET (`platform/qualification/qualification.py:1355-1362`),
G0 (`verify/g0/gate.py:518-583`, keyword rejection at 525-527), or METAL/FLEET artifact
checks.

Related lower-risk gate seams (currently documented scaffolding):
- G0 `--physical-serial-evidence` validates caller-declared `status`, environment keyword
  blacklist, board/firmware strings, `memory_map_reconciled`, serial markers, and hash
  (`verify/g0/gate.py:518-583`); README labels the contract "example shape, not real
  evidence" (`verify/g0/README.md:108-131`).
- G5 explicitly states it cannot prove reported hardware observations occurred and relies
  on evidence-class labels plus independent validation of raw artifacts
  (`verify/g5/README.md:245-254`).

**Recommendation:** Make G3 reject evidence/origin tokens indicating simulated, emulated,
QEMU, synthetic, or fixture data, and require machine-checkable evidence provenance (board
ID, artifact path/hash, or an accepted external evidence record). Split "caller-attested"
rows from "physical-qualified" rows so only validated evidence can set
`full_g3_claimed=true`; add negative tests for synthetic/emulated input. Keep G0/G5 seams
explicitly test-only until similar binding exists.

### F2 — Low — METAL reports `physical_evidence=present` solely from a self-declared `bundle_kind=physical`

`platform/bringup/src/bundle.rs:1808-1822` derives `PhysicalEvidence::Present` and
`status=validated_physical_bundle` only from the manifest field `bundle_kind`.
`platform/bringup/tests/metal_contract.rs:451-474` demonstrates this by changing only
`bundle_kind` on a synthetic fixture bundle, yielding `physical_evidence=present` with
`physical_qualification=independent_review_required`. The README discloses that the
verifier does not authenticate physical provenance and cannot mark METAL complete
(`platform/bringup/README.md:157-162, 222-240`). This does not claim qualification or
`status=pass`, but "physical_evidence=present" overstates unauthenticated fixture bytes.

**Recommendation:** Keep the review-required qualification blocker, but rename the
pre-review evidence field (for example `declared_physical_unverified`) or retain an
explicit fixture/origin marker until independent physical review authenticates the bundle.

### F3 — Low — Stale "absent" claims in verification docs and report strings

Several harnesses/docs still say implementations are absent even though they now exist in
this revision:

- `verify/g0/README.md:11,136` says `platform/bringup/` is absent. The directory exists and
  `verify/g0/gate.py:476-484` dynamically detects it as present. (The physical-serial
  blocker itself remains honest.)
- `verify/g1/README.md:24-29,41-42,75-76,162-165` and `verify/g1/drill.py:169-188,373-378,821-826`
  say `drivers/native`, `kernel/devices`, and `verify/g0` are absent and emit
  `implementation is absent` / `verify/g0 is absent`. All three exist. G1's physical
  blockers remain valid because `kernel/devices` and `drivers/native` are simulated-only
  software fixtures, but the status text is factually stale.
- `verify/recovery/README.md:18-21,91,98,103,116-120`, `verify/recovery/drill.py:9-11,94,837,916,925`,
  `verify/recovery/model.py:14,821`, and
  `docs/adr/ADR-0027-recovery-power-loss-drill-suite-and-explicit-physical-blockers.md:34` state
  `services/update` is absent and emit `services_update=absent`. `services/update` exists
  (`Cargo.toml:35`, `services/update/README.md`). The drill simply has not integrated the
  Rust UPDATE suite; relabel to `services_update=not_integrated` or
  `update_model=software_only` without the false absence claim.
- `verify/g5/README.md:34,264` and `verify/g5/frozen/environment.json:29` say `verify/g4`
  is absent / not present. `verify/g4` exists; G5 correctly marks `G4:missing` because no
  G4 report exists at the candidate paths, not because the harness is absent.
- `verify/g0/README.md:55-56` says `verify-r0` reruns "all 26 Release 0 task verifiers";
  `build/verify.py:5585-5633` `R0_TASK_ORDER` currently contains 47 entries including the
  wave 1 verifiers. Root `README.md:67` lists 46 names (omits the `NPU` alias).

**Recommendation:** Correct these absence strings to reflect the current tree and separate
"harness/crate exists but not integrated" from "physical evidence missing" and "test
suite missing". Update the G0 task count and root README aggregate list.

### F4 — Low — Workspace/documentation drift and one present-tense media wording

- Root `README.md:11` lists workspace members but omits `drivers/native`, `kernel/devices`,
  `ui/theme`, and `ui/desktop`, all present in `Cargo.toml:7,10,41,46`. The root layout
  table (`README.md:15-60`) also omits wave-2/gate surfaces (`platform/bringup`,
  `platform/qualification`, `toolchain/bootstrap`, `research/*`, `verify/desktop`,
  `verify/g0`–`verify/g5`, `ui/theme`, `ui/desktop`, `drivers/native`, `kernel/devices`)
  and their blocked/simulated status labels.
- `ui/desktop/README.md:171-174` says "The task commit intentionally does not modify shared
  root files" and instructs temporarily adding/reverting `ui/desktop`; `ui/theme/README.md:138-142,354,411`
  says workspace membership must still be added. Both crates are already listed in root
  `Cargo.toml:41,46` and `Cargo.lock`.
- `services/media/README.md:30-31` says `CaptureBackend` "is the production boundary
  implemented by native camera/screen drivers", present tense; `services/media/README.md:104-106`
  correctly says native driver integration behind `CaptureBackend` is not claimed. Use
  "intended boundary for future native camera/screen drivers".

**Recommendation:** Refresh root README workspace/layout entries with wave-2 surfaces and
their status labels, remove stale temporary workspace-membership instructions, and fix the
MEDIA sentence to future/intended tense.

### F5 — Low — Marker provenance label hardening

- `NET_DRILL status=pass ...` (`services/network/README.md:119-121`,
  `services/network/tests/net_drill.rs:461-465`,
  `docs/adr/ADR-0025-scoped-network-service-dns-authenticated-fixture-transport-and-endpoint-restrictions.md:90`)
  and `UPDATE_DRILL status=pass ...` (`services/update/README.md:136`,
  `services/update/tests/update_drill.rs:953-958`,
  `docs/adr/ADR-0026-verified-update-ab-activation-schema-checkpoints-and-offline-recovery.md:103`)
  do not carry software-fixture/blocked tokens in the raw marker. `build/verify.py:4835-4860`
  adds `physical_status=blocked`, `hardware_status=blocked`, and software-fixture
  qualification in the wrapper report (`build/verify.py:5273-5281`), and ADRs/READMEs
  clearly state physical networking/update qualification is blocked. Add scope/blocker
  tokens to the markers themselves so logs cannot be excerpted out of context.
- `MIGRATE_PROOF status=pass ... gaps=2` (`research/upgrades/proofs/recheck.py:544-575`,
  `research/upgrades/README.md:186-193`) lacks the `scope=software_model` /
  `hardware=not_tested` tokens carried by `MIGRATE_DRILL` (README line 186); its JSON has
  `scope_label: software_model` but uppercase `"status": "PASS"`. Include scope/hardware
  qualifiers in the marker/JSON status or use `status=pass_model` consistently.
- GPU `CounterSource::Measured` is used for simulated fixture counters
  (`drivers/gpu/src/types.rs:127-145,220,233`), and the rendered reference report emits
  `engine_source=measured` / `transfer_source=measured` alongside
  `qualification=simulated_fixture physical_qualification=blocked`
  (`drivers/gpu/src/reference.rs:207-255`; disclosed at `drivers/gpu/README.md:81-85`).
  The report-level label prevents a physical claim, but a distinct `Simulated` counter
  source would avoid excerpted "measured" fields being misread.

## Verified Honest Surfaces (No Finding)

- **Planning ledger:** `planning/state.json` contains only 26 historical passed entries;
  `planning/evidence/` has no wave 1/wave 2 task reports. No new task is recorded as passed.
- **METAL / DMA / IO:** METAL checked-in fixtures are explicitly synthetic and report
  `status=pass_fixture ... physical_evidence=missing physical_qualification=blocked`
  (`platform/bringup/README.md:17-21`, `platform/bringup/tests/metal_contract.rs:238-268`).
  DMA reports `DMA_DRILL status=pass_simulated qualification=simulated_fixture
  physical_isolation=blocked ... physical_hardware=absent`
  (`kernel/devices/README.md:12-28,263`, `kernel/devices/tests/dma_contract.rs:2023-2031`).
  IO reports `IO_DRILL status=pass_simulated qualification=simulated_fixture
  physical_devices=blocked ... blocker=no_physical_devices_qualified`
  (`drivers/native/README.md:10-26,184`, `drivers/native/tests/io_drill.rs:1045-1047,1120-1121`).
- **GPU / NPROBE / NPU:** GPU reports always carry `qualification=simulated_fixture
  physical_qualification=blocked` and `physical_qualified()` returns false
  (`drivers/gpu/README.md:11-21,112-125,143`, `drivers/gpu/src/device.rs:317-320`,
  `drivers/gpu/src/reference.rs:158-167,251-255`). NPU capability matrix marks
  `physical_qualification: blocked` and `qualifies_hardware: false`
  (`drivers/npu/capability-matrix.json:5,19-20`), with
  `NPU_DRILL status=pass_simulated ... physical_qualification=blocked`
  (`drivers/npu/README.md:5-8,169`, `drivers/npu/tests/npu_contract.rs:628-631`).
- **RENDER / PLACE / POWER / MEDIA:** RENDER emits `status=pass_software_fallback ...
  backend=software_simulated_accelerated_fixture ... physical_acceleration=blocked`
  (`ui/graphics/README.md:10-22,104`, `ui/graphics/src/lib.rs:50-55`). PLACE reports
  `status=pass_simulated ... hardware_qualification=blocked` and keeps
  `hardware_qualified=false` (`services/placement/README.md:10-21,187`,
  `services/placement/src/lib.rs:2938-2948`). POWER reports `status=pass_simulated ...
  physical_suspend=blocked physical_hardware=absent`
  (`platform/power/README.md:9-12,132`, `platform/power/tests/power_contract.rs:1461`).
  MEDIA reports `status=pass_simulated physical_media=blocked` and documents all physical
  media blockers (`services/media/README.md:82,95-106`,
  `services/media/tests/media_drill.rs:986`).
- **FLEET / DESK / RADIO:** FLEET's default is `status=incomplete` with
  `second_physical=blocked aarch64_serial=blocked` and explicitly non-qualifying emulated
  references (`platform/qualification/README.md:8-19,141-157`,
  `platform/qualification/qualification.py:1355-1362,1666-1738`). DESK's default is
  `status=incomplete physical_daily_driver=blocked` with all 7 physical rows blocked and
  an honesty validator that rejects physical claims without `evidence_kind=physical`,
  `real_device=true`, device id, and evidence reference (`verify/desktop/README.md:9-12,70-80,127`,
  `verify/desktop/matrix.py:430-449,810-880`; CLI exposes no row-input override,
  `verify/desktop/drill.py:215-250`). RADIO has no driver crate; DESK and G3 keep its row
  blocked (`verify/desktop/README.md:51,144`, `verify/g3/run_g3.py:34-99`).
- **COMPILER / MOVE / POOL / FORK / MIGRATE:** COMPILER always reports
  `COMPILER_DRILL status=partial ... successor_self_host=blocked
  auxos_rebuild_by_successor=blocked` (`toolchain/bootstrap/README.md:6-13,178`,
  `toolchain/bootstrap/BLOCKERS.md:9-17`, `toolchain/bootstrap/drill.py:101-109,662-706`).
  MOVE emits `status=pass_simulated ... physical_devices=blocked
  cross_arch_hardware=blocked` (`research/continuity/README.md:16-33,251-257`). POOL emits
  `status=pass_simulated ... physical_energy=blocked physical_measurement=blocked
  qualification=simulated` (`research/compute/README.md:10-20,339-343`). FORK emits
  `status=pass_simulated prediction_scope=simulated_benchmark` and its checked-in evidence
  JSON carries `status: pass_simulated` plus scope note
  (`research/prediction/README.md:3-25`, `research/prediction/evidence/fork_drill_report.json:659-682`).
  MIGRATE emits `status=pass_model scope=software_model hardware=not_tested` with explicit
  gaps (`research/upgrades/README.md:8-13,186-202`).
- **Gates:** G0 default `status=incomplete physical_serial=blocked`
  (`verify/g0/README.md:10-13,81-102`); G1 default `status=incomplete
  physical_target=blocked` (`verify/g1/README.md:12,101,128`); G2 reports
  `status=pass_lifecycle_software` but always `g2_passed=0`,
  `gate_status=blocked_missing_hardware_evidence`, `physical_gpu=blocked`,
  `physical_npu=blocked` (`verify/g2/README.md:12-20,152-157`); G4 always exits non-zero
  `status=incomplete self_host=blocked ... physical_machine=blocked`
  (`verify/g4/README.md:26-34,84`); G5 default `status=incomplete` and exits non-zero
  unless `status=pass` (`verify/g5/README.md:18-25`).

## Recommended Priority Order

1. **Fix G3 physical-evidence ingestion (Medium):** reject synthetic/emulated/simulated
   evidence and require verifiable artifact/board provenance before `status=pass` or
   `full_g3_claimed=true`; add negative tests.
2. **Correct stale absence/status strings (Low):** G0/G1/G5/RECOVER docs, G1/G5/RECOVER
   code markers, ADR-0027, and G0's "26 task verifiers" count.
3. **Refresh docs/workspace drift (Low):** root README workspace/layout coverage,
   `ui/theme`/`ui/desktop` workspace-membership instructions, and MEDIA wording.
4. **Harden standalone marker labels (Low):** NET/UPDATE scope tokens, MIGRATE_PROOF
   scope/hardware tokens, and GPU simulated counter-source naming; consider narrowing
   METAL's pre-review `physical_evidence=present` label (F2).

## Post-Audit Remediation (post-wave-3 working tree)

This audit is preserved as a historical snapshot of revision `0872e80`. Subsequent
integration addressed each finding without converting any blocked physical task into a
ledger pass:

- **F1 (G3 evidence ingress):** `verify/g3/run_g3.py` now requires a claimed physical pass
  row to carry `evidence_kind=physical_measurement`, a canonical non-placeholder
  `board_id`, a relative contained `artifact_path` to an existing file under the results
  directory, and a matching `artifact_sha256`. Simulation/emulation/QEMU/synthetic/fixture/
  mock tokens in evidence, board IDs, or paths are rejected; invalid rows downgrade to
  `blocked` with `invalid_evidence_provenance:<reason>`. Regression tests cover synthetic/
  emulated input, tampered/missing artifacts, path traversal, and valid-provenance full
  status.
- **F2 (METAL pre-review label):** `PhysicalEvidence::Present` was renamed to
  `DeclaredUnverified` and now renders `physical_evidence=declared_unverified` (JSON and
  text) with `physical_qualification=independent_review_required` and the independent-review
  blocker intact.
- **F3 (stale absence claims):** `verify/g0`, `verify/g1`, `verify/g5`, `verify/recovery`,
  and ADR-0027 now describe the existing harnesses/crates accurately; RECOVER reports
  `services_update=not_integrated` with `update=not_integrated` in its regression marker,
  G1 documents `kernel/devices`/`drivers/native` as simulated-only crates not integrated
  into its matrix, G5 notes `verify/g4` exists but no G4 report is present, and G0/README
  task-verifier counts were updated to 64 (including the NPU/RADIO aliases).
- **F4 (workspace/docs drift):** root `README.md` covers `drivers/radio`, wave-2/3
  surfaces, all 64 aggregate verifiers, `verify-visual`, and ADR-0063; `ui/theme` and
  `ui/desktop` READMEs now state current root-workspace membership and locked verification
  commands; `services/media` marks `CaptureBackend` as an intended future native-driver
  boundary.
- **F5 (marker provenance labels):** `NET_DRILL` adds
  `qualification=software_fixture physical_network=blocked`; `UPDATE_DRILL` adds
  `qualification=software_fixture physical_update=blocked`; `MIGRATE_PROOF` marker and JSON
  report use `status=pass_model scope=software_model hardware=not_tested`; the GPU driver
  adds `CounterSource::Simulated`, defaults simulated device fixtures to `simulated`, and
  reserves `measured` for future hardware backends. The `services/update` review change
  refreshed the MIGRATE pinned definition hash and proof recheck passed with pinned Z3.
- **Post-audit RADIO implementation:** `drivers/radio` now provides a deterministic
  simulated Wi-Fi/Bluetooth protocol with `RADIO_DRILL status=pass_simulated ...
  physical_radios=blocked`; no native controller, firmware, credential hardware, or
  physical qualification is claimed, and `RADIO` remains outside `planning/state.json` as
  not passed until real hardware evidence is independently verified.

Ledger status remains 26/64 clean-clone verified tasks; all physical blockers remain
explicit and unpassed.
