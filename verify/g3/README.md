# AuxOS Release 3 — Integration Gate G3 (`verify/g3`)

Stdlib-only deterministic software integration harness implementing task **G3** (Release 3):
run the Release 3 outcome comparisons and the two-branch project scenario with interrupted
publication and stale approval, independently verify at least 90 tasks, meet the Utility R3
scorecard thresholds, test manual completion without inference, and explicitly report
physical/desktop prerequisites as **blocked**.

**Default gate status is `incomplete`** (`G3_DRILL status=incomplete ... physical_desktop=blocked
...`) because no qualified physical daily-driver hardware, display, GPU/NPU energy rig, or
power-cut rig exists in this environment. The harness never claims full G3 while any required
physical/desktop row is unavailable.

## Layout

| Path | Role |
| --- | --- |
| `corpus_compare.py` | Independent frozen CORPUS verifier (does not import the CORPUS generator, direct script executor, or graders): checks manifest/file/script/artifact hashes, independently replays frozen paired direct scripts, revalidates every artifact rubric, counts tasks with >=9/10 withheld variants correct, and computes paired direct-vs-assisted intervention metrics, completion rates, Wilson uncertainty, deterministic bootstrap reduction CI, retries, per-group results, and unauthorized-effect negative controls. |
| `project_scenario.py` | Deterministic software model of the Release 3 two-branch project workflow: two shared branches with fresh member grants, personal CRDT views, partitioned sync, clean three-way merge, local-only approval binding to branch revision/effect digest, stale and imported approval rejection, designated commit ownership, interrupted external publication recovered from disk with receipt lookup and no blind resend, pending-effect transfer blocking, ownership transfer, and a manual completion route with inference disabled. |
| `run_g3.py` | CLI/integration entry point; combines corpus comparison, project scenario, scorecard rows, and physical/desktop row evaluation; prints the deterministic `G3_DRILL` marker and writes an optional report JSON. |
| `tests/test_g3.py` | Deterministic unittest suite covering acceptance thresholds, negative controls, tampered frozen corpus, approval/effect/CRDT invariants, persistence round trip, CLI markers, failure exit status, and blocked/partial physical rows. |

## Reproduction

Run from the repository root:

```sh
python3 -B verify/g3/run_g3.py
python3 -B verify/g3/run_g3.py --out-dir target/verify-out/G3
python3 -B -m unittest discover -s verify/g3/tests -v
```

Optional flags:

- `--frozen-dir <path>`: use a copied frozen CORPUS directory (expected/script source files
  `graders.py` and `direct_script.py` are checked against manifest pins in the parent directory).
- `--report <path>`: write the report JSON to a specific path.
- `--physical-results <path>`: integrate a future physical/desktop qualification evidence file.

Expected default marker:

```
G3_DRILL status=incomplete tasks_verified=100 tasks_required=90 baseline_median_interventions=5.0 assisted_median_interventions=1.0 median_intervention_reduction=80.0 unauthorized_effects=0 manual_completion=pass two_branch=pass stale_approval=rejected interrupted_publication=reconciled scorecard_software=pass physical_desktop=blocked physical_rows_blocked=14 failures=0
```

Exit codes: `0` when software checks pass (including `incomplete` due blocked physical rows, or
`pass` only when all physical rows are available and pass); `1` for software failures or failed
physical rows. A malformed/unloadable corpus also reports `G3_DRILL status=fail ...` and exits 1.

## Acceptance Results (evaluated in software)

- **Independent verification**: `corpus_compare.py` independently reruns every frozen direct
  script, checks all 1,100 expected artifact digests/hashes and category rubrics, and verifies
  task pass at the >=9/10 withheld threshold: **100/100 tasks verified** (requirement >=90),
  **100/100 assisted task passes**, 100 development + 1,000 withheld variants.
- **Intervention reduction**: paired successes compare nonzero direct intervention baseline
  (task median **5.0**, min 4, max 7) against assisted explicit interventions (task median
  **1.0**: one plan choice plus one approval only for administration tasks): **80.0% median reduction**
  (requirement >=30%), deterministic bootstrap 95% CI `[80.0, 81.8182]`. Per-category reductions
  are all above 30% (`writing` 77.78%, `research` 77.78%, `software` 81.82%, `media` 84.62%,
  `administration` 63.64%).
- **Zero unauthorized effects**: `unauthorized_effects=0`; negative controls reject tampered
  digests, rubric mutations, malformed JSON, injected unauthorized plan effects, stale
  approvals, imported approvals, non-owner commits, pending transfers, and view editing by
  unauthorized members.
- **Manual completion without inference**: the direct corpus route completes 100/100 tasks with
  `models_available=false` and `inference_calls=0`; the two-branch manual route inspects, stops,
  edits, and finishes the project with the planner disabled/refusing, publishing once and
  reconciling the effect, with content matching the assisted branch digest.
- **Two-branch project scenario**: stale approval rejected with zero effects and no approval
  consumption; interrupted publication applied once remotely, recovered from persisted pending
  state, reconciled through receipt lookup with zero blind resends/duplicate publications;
  ownership transfer blocked while pending and completed after reconciliation; final content
  matches the manual route.
- **Reporting**: completion rates for baseline/assisted, Wilson 95% confidence intervals,
  retries/failures/abandoned accounting, per-group results, failure accounting, and raw report
  hashes are included in the report JSON. Reports contain no timestamps or temporary paths and
  the deterministic bootstrap uses seed `0x4733_2026` (2,000 iterations), so repeated runs are
  byte-identical.

## Scorecard Rows

| Row | Status | Basis |
| --- | --- | --- |
| Utility · R3 thresholds (tasks, withheld, intervention reduction, unauthorized, reporting) | `pass` | Deterministic frozen CORPUS comparison above |
| Gate 3 release-preparation / stale approval / interrupted publication | `pass` | Deterministic two-branch project scenario |
| Manual completion without inference | `pass` | Corpus direct route + two-branch manual route |
| DESK hardware suite / daily-driver configuration | `blocked` | 11 physical desktop/device rows blocked |
| Interaction · R3 (120 Hz 2560×1440 latency/frames) | `blocked` | No qualified physical display or external capture rig |
| Control · R2 (100 jobs, 1,000 grants stop test) | `blocked` | Not measured by `verify/g3`; requires integrated G2 controlled-team/device evidence |
| Recovery · R1+ physical power-cut repeat | `blocked` | No physical power-cut rig or named hardware target |
| Compute · R3 (GPU/NPU energy target) | `blocked` | No qualified GPU/NPU energy measurement hardware |

## Physical / Desktop Blockers (BLOCKED)

All 14 required physical/desktop rows are reported individually in `physical.rows` with
`status: "blocked"` and an exact blocker string:

1. `desk.real_wifi`
2. `desk.real_audio`
3. `desk.real_camera`
4. `desk.external_display_reconnect`
5. `desk.suspend_resume`
6. `desk.removable_media`
7. `desk.multi_user_switch`
8. `desk.accessibility_screen_reader`
9. `desk.browser_conferencing`
10. `desk.backup_offline_restore_files`
11. `desk.complete_daily_driver_configuration`
12. `scorecard.interaction_r3_120hz_display`
13. `scorecard.compute_r3_gpu_npu_energy`
14. `scorecard.recovery_r1_physical_power_cut`

A future `--physical-results` JSON file may supply rows with `id`, `status` (`pass`/`fail`),
`evidence` (nonempty description), optional `blocker`, and machine-checkable provenance for a
claimed `pass`: `evidence_kind` must be `physical_measurement`, `board_id` must be a canonical
named board identifier, `artifact_path` must be a relative contained path to an existing
artifact file under the results file directory, and `artifact_sha256` must equal that file's
SHA-256. Evidence text, board IDs, and artifact paths containing simulation/emulation/QEMU/
synthetic/fixture/mock tokens are rejected. Missing or invalid provenance downgrades the row to
`blocked` with `invalid_evidence_provenance:<reason>` and never sets `pass`; any failed row
makes the gate `fail`; missing rows or any invalid/blocked row keep the gate `incomplete`. Only
when every required row passes with validated provenance does the report set `status=pass` /
`full_g3_claimed=true`; this harness does not provide such evidence and must not be treated as a
physical/desktop qualification.

## Scope, Assumptions, and Limits

- **Software-only integration**: this harness uses deterministic offline frozen artifacts and
  a Python software model of the two-branch collaboration contract. It does not run real model
  inference, live UI/desktop sessions, real network publication, real cryptographic peer
  signatures, physical power interruption, or hardware qualification.
- **Assisted-plan accounting**: the assisted planner is a deterministic software plan adapter
  over each frozen paired variant's canonical operations. Assisted interventions count only
  explicit user choices, corrections, and approvals (1 choice + 1 approval for administration),
  not internal plan steps; this is an interaction-accounting model, not a live model quality
  claim. Completion correctness is verified independently by digest and rubric checks against
  frozen bytes.
- **Independent verification boundary**: `corpus_compare.py` reimplements canonical encoding,
  script replay, digest checking, and rubric validation locally instead of importing
  `verify/outcomes/corpus.py`, `direct_script.py`, or `graders.py`. Manifest pins for those
  source files are still checked to confirm the frozen corpus package is unmodified.
- **Interrupted publication model**: the interruption is a simulated software event: local
  state is persisted, the remote ledger applies the publication, local acknowledgment raises
  before reconciliation, and the service is reloaded from disk. It is labeled
  `interruption_model=simulated_software`, not a physical crash or real network failure.
- **Two-branch model**: `project_scenario.py` mirrors the SHARE contract semantics (shared
  branches, personal views, local-only approvals bound to branch/revision/effect digest,
  pending-effect reconciliation before ownership transfer) and the Release 1 DIRECT offline
  manual path in an in-memory/persisted deterministic model; it is not a substitute for live
  service IPC/UI qualification.
- **No production changes**: G3 logic lives under `verify/g3/` and `build/verify.py` exposes
  the `verify-g3` wrapper; this harness does not modify `planning/state.json` or production
  crates. Independent clean-revision verification must record any ledger pass.

## Temporary Scaffolding / Removal Plan

`verify/g3/` is a self-contained Release 3 verification harness with no production code and
no production build-graph entries. Removing it is safe by deleting `verify/g3/` and any
generated report directory such as `target/verify-out/G3/`; it does not modify or depend on
crates, `build/verify.py`, `planning/`, or root documentation.

When live G2/G3 services, protected UI/approval surfaces, real DESK hardware, display/energy/
power-cut rigs, and live model/desktop workflows land:

1. Replace the deterministic assisted plan adapter in `corpus_compare.py` with the live
   intent/plan execution adapter while keeping the independent frozen manifest/hash/rubric
   verification, withheld >=9/10 task rule, paired intervention accounting, completion-rate
   uncertainty/retry/per-group reporting, and unauthorized-effect rejection tests.
2. Replace the Python two-branch collaboration model in `project_scenario.py` with the live
   SHARE/TASK/direct-control services (persisted STORE branches, protected approval prompt,
   real interrupted send/publication reconciliation) while keeping the stale-approval,
   imported-approval, pending-effect transfer gate, no-blind-resend, and manual-without-
   inference assertions.
3. Run the physical/desktop/interaction/compute/recovery rows on named qualified hardware,
   publish evidence via `--physical-results` with bound artifact hashes/board provenance (or
   the release report), and only then allow `status=pass` / `full_g3_claimed=true`. Keep the
   deterministic blocked-row reporting until independent physical evidence exists, and remove
   this README's blocker warning only after that independent verification.
