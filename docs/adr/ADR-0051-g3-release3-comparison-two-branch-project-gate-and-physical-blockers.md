# ADR-0051: G3 Release 3 Integration Gate — Independent CORPUS Comparison, Two-Branch Project Scenario, and Physical/Desktop Blockers

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `G3` (Release 3)
- **Owners**: Release Gating & Collaboration Verification Engineering

## Problem

Gate G3 must run the Release 3 outcome comparisons and the two-branch project scenario
with interrupted publication and stale approval, independently verify at least 90 tasks,
meet Utility R3 scorecard thresholds, test manual completion without inference, and
explicitly report physical/desktop prerequisites. No physical daily-driver hardware,
display/GPU/NPU energy rig, or power-cut rig exists and no live model/UI/network
publication service is wired, so a deterministic stdlib harness is needed that verifies
the frozen artifacts and software workflow contracts while keeping physical rows
blocked.

## Decision

1. **Independent frozen CORPUS verifier (`verify/g3/corpus_compare.py`)**:
   - Reimplements manifest/file/script/artifact hash checking, canonical encoding,
     paired direct-script replay, and rubric validation independently of the CORPUS
     generator/executors/graders while still checking pinned source-file digests in the
     manifest. It verifies all 1,100 artifacts and the ≥9/10 withheld-variant task rule:
     100/100 tasks verified (threshold ≥90), 100/100 assisted passes.
   - Computes paired intervention baseline vs assisted explicit interventions:
     baseline median 5.0 (min 4, max 7), assisted median 1.0, median reduction 80.0%
     (threshold ≥30%) with deterministic bootstrap 95% CI `[80.0, 81.8182]` and
     per-category reductions all above 30%; reports completion rates, Wilson intervals,
     retries/failures/abandoned accounting, per-group results, and `unauthorized_effects=0`.
     Negative controls reject tampered digests, rubric mutations, malformed JSON, injected
     unauthorized plan effects, stale/imported approvals, non-owner commits, pending
     transfers, and unauthorized view edits.
   - Manual completion without inference is verified through the direct corpus route
     (`models_available=false`, `inference_calls=0`) and the two-branch manual route.
2. **Two-branch project software model (`verify/g3/project_scenario.py`)**:
   - Models two shared branches with fresh member grants, personal CRDT views,
     partitioned sync, clean three-way merge, local-only approval bound to branch
     revision/effect digest, stale and imported approval rejection, designated commit
     ownership, interrupted external publication applied once remotely and reconciled
     from persisted pending state via receipt lookup with no blind resend/duplicate,
     pending-effect transfer blocking, ownership transfer after reconciliation, and a
     manual completion route with inference disabled. Interruption is explicitly labeled
     `interruption_model=simulated_software`.
3. **Scorecard, CLI, and honest blocked rows (`verify/g3/run_g3.py`)**:
   - Emits deterministic JSON/report (bootstrap seed `0x4733_2026`, 2,000 iterations)
     and `G3_DRILL status=incomplete tasks_verified=100 tasks_required=90
     baseline_median_interventions=5.0 assisted_median_interventions=1.0
     median_intervention_reduction=80.0 unauthorized_effects=0 manual_completion=pass
     two_branch=pass stale_approval=rejected
     interrupted_publication=reconciled scorecard_software=pass
     physical_desktop=blocked physical_rows_blocked=14 failures=0`.
   - 14 physical/desktop rows are reported individually as `blocked` with specific
     blockers: `desk.real_wifi`, `desk.real_audio`, `desk.real_camera`,
     `desk.external_display_reconnect`, `desk.suspend_resume`,
     `desk.removable_media`, `desk.multi_user_switch`,
     `desk.accessibility_screen_reader`, `desk.browser_conferencing`,
     `desk.backup_offline_restore_files`, `desk.complete_daily_driver_configuration`,
     `scorecard.interaction_r3_120hz_display`, `scorecard.compute_r3_gpu_npu_energy`,
     and `scorecard.recovery_r1_physical_power_cut`.
   - Exit 0 when software checks pass (including `incomplete` due to blocked rows) or
     when all rows pass; exit 1 on software failure, malformed corpus, or failed physical
     row. `--physical-results` can supply future evidence rows requiring non-empty
     evidence, but this environment provides none and `status=pass`/`full_g3_claimed=true`
     is never emitted here.
4. **Explicit software/simulation/physical blockers**:
   - **Physical/desktop**: no qualified physical display (120 Hz 2560×1440 latency/
     frames), GPU/NPU energy-measurement rig, power-cut rig, Wi-Fi/audio/camera/
     suspend-resume/removable-media/accessibility/conferencing desktop target, or
     complete daily-driver configuration; all 14 physical rows stay blocked.
   - **Simulation/software**: corpus comparison replays frozen deterministic artifacts
     and a deterministic assisted-plan adapter (not live model inference); publication
     interruption and collaboration are Python models of SHARE/DIRECT semantics, not
     live services or hardware crashes; no real crypto peer signatures/network.
   - **Gate status**: G3 is not passed (`status=incomplete`), and the harness does not
     update `planning/state.json`.

## Rejected Alternatives

- **Reusing CORPUS generator/executor/graders as the independent verifier**: Rejected;
  G3 reimplements verification locally and pins upstream source digests to detect corpus
  modification.
- **Reporting G3 pass from software rows alone**: Rejected; required physical/desktop
  rows are individually blocked and only explicit evidence can clear them.
- **Counting abstract plan steps as interventions**: Rejected; assisted accounting
  counts only explicit user choices/corrections/approvals (1 choice + 1 approval for
  administration tasks).
- **Treating a modeled interrupted publication as a physical/network crash**: Rejected;
  it is labeled `simulated_software` and persisted deterministically in-process.
- **Bypassing thresholds or hiding failed/unauthorized effect controls**: Rejected;
  tests enforce threshold, negative-control, and deterministic-report requirements.

## Invariant

- Independent verification succeeds only if all manifest/file/script/artifact hashes
  and rubrics validate, at least 90/100 tasks meet the ≥9/10 withheld rule, intervention
  reduction is ≥30%, `unauthorized_effects=0`, and manual completion works with zero
  inference calls.
- Two-branch invariants hold: stale/imported approvals reject with no effects or
  consumption, interrupted publication executes once and reconciles without resend,
  ownership transfer blocks while effects are pending, and manual route content matches
  the assisted digest.
- Reports are deterministic, thresholds are enforced mechanically, and any missing or
  failed physical row prevents a G3 pass.

## Verification Method

- From the repository root:
  - `python3 -B verify/g3/run_g3.py`
  - `python3 -B verify/g3/run_g3.py --out-dir target/verify-out/G3`
  - `python3 -B verify/g3/run_g3.py --report /path/to/report.json`
  - `python3 -B -m unittest discover -s verify/g3/tests -v`
- Expected default marker:
  `G3_DRILL status=incomplete tasks_verified=100 tasks_required=90 baseline_median_interventions=5.0 assisted_median_interventions=1.0 median_intervention_reduction=80.0 unauthorized_effects=0 manual_completion=pass two_branch=pass stale_approval=rejected interrupted_publication=reconciled scorecard_software=pass physical_desktop=blocked physical_rows_blocked=14 failures=0`.
- Tests cover acceptance thresholds, negative controls, tampered frozen corpus,
  approval/effect/CRDT invariants, persistence round trip, CLI markers, failure exits,
  and blocked/partial physical rows.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-g3`.
- **Blocked**: all 14 physical/desktop rows and live model/service/UI execution remain
  unverified.

## Migration Trigger

When live G2/G3 services, protected UI/approval surfaces, real DESK hardware, display/
energy/power-cut rigs, and live model/desktop workflows exist: replace the deterministic
assisted-plan adapter in `corpus_compare.py` with a live intent/plan adapter while
keeping independent frozen manifest/hash/rubric verification, withheld-task rule,
intervention accounting, uncertainty/retry/per-group reporting, and unauthorized-effect
rejection; replace `project_scenario.py` with live SHARE/TASK/DIRECT services and
persisted STORE branches while keeping stale/imported approval, pending-transfer,
no-blind-resend, and manual-without-inference assertions. Supply measured physical rows
via the release process/`--physical-results`, require independent clean-revision review
before `status=pass`/`full_g3_claimed=true`, and only then record G3 in the ledger and
delete the blocked-scope scaffolding/README warnings.
