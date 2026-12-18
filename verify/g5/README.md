# AuxOS Release 5 — Gate G5 Final Integration Coordinator (`verify/g5`)

Stdlib-only deterministic coordinator implementing roadmap task **G5** (Release 5):
integrate cross-device continuity (`MOVE`), delegated compute (`POOL`), comparative
testing (`FORK`), verified migration (`MIGRATE`), and the Gate 4 prerequisite (`G4`)
on an independently rebuilt release.

This directory is a **validator and final gate harness**, not an implementation of the
four research components. It loads frozen protocols, collects structured reports from
`research/continuity`, `research/compute`, `research/prediction`, `research/upgrades`,
and the `verify/g4` report paths (or marks missing reports as `missing`), checks protocol IDs/digests and acceptance
thresholds, reruns or collects prior regressions, preserves open failed claims with
reproducible counterexamples, and emits an honest incomplete/pass/fail report.

## Current Honest Status

No MOVE/POOL/FORK/MIGRATE/G4 reports or prior regression reports exist in this
worktree, and the environment has genuine blocked prerequisites. The default run is
therefore:

```text
G5_DRILL status=incomplete evaluations=MOVE:missing,POOL:missing,FORK:missing,MIGRATE:missing,G4:missing prior_regressions=CORPUS:missing,LIFE:missing,RECOVER:missing open_claims=0 prerequisites=independent_self_host:blocked,native_storage_evidence:available,physical_cross_device:blocked,physical_delegated_compute:blocked,withheld_hardware:blocked blockers=missing_regression:CORPUS,missing_regression:LIFE,missing_regression:RECOVER,missing_report:FORK,missing_report:G4,missing_report:MIGRATE,missing_report:MOVE,missing_report:POOL,prerequisite_blocked:independent_self_host,prerequisite_blocked:physical_cross_device,prerequisite_blocked:physical_delegated_compute,prerequisite_blocked:withheld_hardware
```

The harness exits non-zero unless `status=pass`.

### Genuinely Blocked Prerequisites (`frozen/environment.json`)

| Prerequisite | Evaluation | Status | Exact blocker |
| --- | --- | --- | --- |
| `physical_cross_device` | `MOVE` | `blocked` | No physical x86_64 + aarch64 device pair with disconnect-mid-handoff path |
| `physical_delegated_compute` | `POOL` | `blocked` | No authenticated permitted physical worker machines or both-ends/transfer/standby energy fixture |
| `withheld_hardware` | `FORK` | `blocked` | No withheld physical hardware for held-out predictions |
| `independent_self_host` | `G4` | `blocked` | No independently rebuilt self-hosted release plus second clean machine; `verify/g4` harness exists but no G4 report is present |
| `native_storage_evidence` | `MIGRATE` | `available` | Local native storage service and proof tooling exist; a MIGRATE report is still required |

A component report claiming `status=pass` is downgraded to `status=blocked` when its
environment evidence class is simulated/insufficient or its prerequisite is blocked.
Even perfect synthetic component reports cannot make the default environment pass.

## Layout

| Path | Role |
| --- | --- |
| `g5_gate.py` | Coordinator/CLI: frozen protocol loader, report/claim/metric/regression validation, counterexample preservation, status-line emitter. |
| `frozen/protocols.json` | Frozen protocol IDs, specs, thresholds, expected metrics, regression commands, and protocol digest inputs. |
| `frozen/environment.json` | Frozen environment prerequisite snapshot; currently blocks all physical/cross-device/self-host prerequisites. |
| `tests/test_g5.py` | Honesty tests: missing/failed/blocked rows, protocol mismatches, threshold violations, hidden failed claims, missing/placeholder counterexamples, prerequisite overrides, regression failures, deterministic CLI. |
| `README.md` | Scope, schema, blockers, reproduction, limits, and removal plan. |

## Frozen Protocols

Protocol IDs are checked from `frozen/protocols.json` and never inferred from reports:

| Task | Frozen protocol ID |
| --- | --- |
| `MOVE` | `auxos.g5.move.frozen.v1` |
| `POOL` | `auxos.g5.pool.frozen.v1` |
| `FORK` | `auxos.g5.fork.frozen.v1` |
| `MIGRATE` | `auxos.g5.migrate.frozen.v1` |
| `G4` | `auxos.g5.g4.frozen.v1` |
| `CORPUS` | `auxos.g5.regression.corpus.frozen.v1` |
| `LIFE` | `auxos.g5.regression.life.frozen.v1` |
| `RECOVER` | `auxos.g5.regression.recover.frozen.v1` |

Each report must include `protocol_id` and `protocol_sha256`. The digest is
`sha256(canonical_json(payload))` with sorted keys, `(",", ":")` separators, ASCII
escaping, where payload is:

- Evaluation protocol: `{protocol_id, environment_requirement, spec, required_metrics}`.
- Prior regression protocol: `{protocol_id, script, args, marker_prefix, spec}`.

Frozen acceptance thresholds match the roadmap/scorecard:

- **MOVE**: x86_64 and aarch64 real-device handoff; origin disconnected during handoff;
  edit preservation; fresh authorization; no duplicate external effect; pending effects
  reconciled; zero unauthorized effects.
- **POOL**: named suite; median energy per accepted task cut at least **25%** versus
  local-only, with both-ends, transfer and standby energy accounted; quality drop at
  most **1 percentage point**; authenticated workers, scoped inputs, cancellation and
  bounded leases; zero unauthorized data releases.
- **FORK**: **20** held-out comparisons, at least **16** correct direction predictions;
  uncertainty and all errors reported; isolated snapshots; zero real external effects.
- **MIGRATE**: selected property, checked proof artifacts with SHA-256, model coverage,
  implementation-gap report, at least one interrupted migration and native transition
  comparison, zero acknowledged objects lost.
- **G4**: independent rebuild, byte-identical declared unsigned payloads across at least
  two independent machines, booted result, interrupted activation restored with zero
  acknowledged data lost, proof scope published, zero guest native builds, and all four
  permanent separation boundaries recorded true.

## Component Report Schema

Default report locations (or pass `--reports-dir DIR` with `<TASK>.json`,
`<TASK>/report.json`, or `<task>.json`):

| Task | Candidate paths |
| --- | --- |
| `MOVE` | `research/continuity/report.json`, `research/continuity/g5_report.json`, `target/verify-out/MOVE/report.json` |
| `POOL` | `research/compute/report.json`, `research/compute/g5_report.json`, `target/verify-out/POOL/report.json` |
| `FORK` | `research/prediction/report.json`, `research/prediction/g5_report.json`, `target/verify-out/FORK/report.json` |
| `MIGRATE` | `research/upgrades/report.json`, `research/upgrades/g5_report.json`, `target/verify-out/MIGRATE/report.json` |
| `G4` | `verify/g4/report.json`, `verify/g4/g5_report.json`, `target/verify-out/G4/report.json` |

Required envelope:

```json
{
  "schema_version": 1,
  "task": "MOVE",
  "protocol_id": "auxos.g5.move.frozen.v1",
  "protocol_sha256": "<sha256 of canonical frozen protocol payload>",
  "status": "pass | fail | blocked | incomplete",
  "environment": {
    "evidence_class": "physical_cross_device",
    "hardware": ["x86_64-device-a", "aarch64-device-b"]
  },
  "metrics": {"...": "required metrics for the task, see frozen required_metrics"},
  "claims": [
    {
      "claim_id": "MOVE-C1",
      "statement": "claim text",
      "status": "pass | fail | open | blocked",
      "counterexample": null
    }
  ],
  "blockers": [],
  "evidence": {
    "harness_revision": "commit-or-harness-id",
    "redacted": true,
    "artifacts": ["<64-hex sha256>"]
  }
}
```

Task-specific environment classes and required metrics:

- `MOVE`: `physical_cross_device`, at least 2 distinct hardware entries covering both
  `x86_64` and `aarch64`; metrics `origin_arch`, `target_arch`,
  `disconnect_origin_during_handoff`, `edit_preservation`, `fresh_authorization`,
  `no_duplicate_external_effect`, `pending_effects_reconciled`,
  `unauthorized_effects`.
- `POOL`: `physical_delegated_compute`, at least 2 distinct hardware entries; metrics
  `declared_suite`, `local_median_joules_per_accepted_task`,
  `delegated_median_joules_per_accepted_task`, `median_energy_reduction_percent`,
  `quality_local_percent`, `quality_delegated_percent`, `energy_accounting`
  (`both_ends`, `transfer`, `standby`), `authenticated_workers`, `scoped_inputs`,
  `cancellation_supported`, `bounded_leases`, `unauthorized_data_releases`.
- `FORK`: `withheld_hardware`, at least 1 hardware entry; metrics `held_out_total`,
  `correct_directions`, `uncertainty_reported`, `all_errors_reported`, `errors`
  (list of objects with `comparison_id`), `isolated_snapshots`, `real_external_effects`.
- `MIGRATE`: `native_storage_evidence`, at least 1 hardware entry; metrics
  `selected_property`, `proof_artifacts_checked`, `proof_artifacts` (objects with
  `path` and 64-hex `sha256`), `model_coverage`, `implementation_gaps_reported`,
  `implementation_gaps`, `interrupted_migrations_tested`,
  `acknowledged_objects_lost`, `native_transitions_compared`.
- `G4`: `independent_self_host`, at least 2 distinct hardware entries; metrics
  `independent_rebuild`, `payload_sha256s` (>= 2 identical 64-hex digests),
  `unsigned_payloads_byte_identical`, `booted_result`, `activation_interrupted`,
  `restored_with_acknowledged_data_intact`, `acknowledged_data_lost`,
  `proof_scope_published`, `guest_native_builds`, `separation_boundaries` (all four
  frozen keys true), `independent_machines`.

Reports with `status=pass` must have empty `blockers`, all claims `pass`, valid
metrics, matching environment evidence class/hardware, and non-empty redacted
artifacts. Non-pass reports may omit metrics contents but still need the envelope and
valid claims. A failed report (`status=fail`) must include at least one `fail` or `open`
claim with a reproducible counterexample.

### Counterexamples and Open Failed Claims

Every claim with `status` `fail` or `open` must include:

```json
{
  "reproduction": "command or exact reproduction steps",
  "expected": "expected observation",
  "observed": "observed failure",
  "artifact_sha256": "optional 64-hex digest"
}
```

Placeholder values (`todo`, `tbd`, `n/a`, `none`, `unknown`) are rejected. The gate
copies every open/failed claim into `open_failed_claims` in its JSON report with the
original counterexample and deterministic `counterexample_sha256`. A report cannot
claim `status=pass` while carrying an open/failed/blocked claim; that is a
`claim_conflict`. Failed reports without a valid reproducible counterexample are
rejected (`missing_counterexample` / `invalid_claim`).

## Prior Regression Reports and Runner

Prior regression suites are `CORPUS` (`verify/outcomes`), `LIFE` (`verify/workflows`),
and `RECOVER` (`verify/recovery`). The coordinator accepts normalized regression reports
via `--regressions-dir DIR` (or candidate paths like
`target/verify-out/G5/regressions/CORPUS.json`); report schema:

```json
{
  "schema_version": 1,
  "task": "CORPUS",
  "protocol_id": "auxos.g5.regression.corpus.frozen.v1",
  "protocol_sha256": "<sha256 of canonical frozen regression payload>",
  "status": "pass | fail | blocked | incomplete",
  "marker": "CORPUS_DRILL status=pass tasks=100 ...",
  "blockers": []
}
```

`--run-regressions` executes the frozen scripts from `frozen/protocols.json`
(CORPUS, LIFE, and the full RECOVER drill) from the repository root, parses their
drill markers, and writes normalized per-regression reports plus raw outputs under
`<out-dir>/regressions/<TASK>/`. Missing report rows stay missing; non-pass regression
rows block a G5 pass. The full RECOVER drill remains honestly labeled with its
physical power-interruption cases blocked inside that harness.

## Reproduction

```sh
# Default honest incomplete gate (no reports in the worktree; blocked prerequisites)
python3 -B verify/g5/g5_gate.py

# Write full JSON report and raw evidence to an isolated output directory
python3 -B verify/g5/g5_gate.py --out-dir target/verify-out/G5

# Collect component reports from a directory of <TASK>.json files
python3 -B verify/g5/g5_gate.py --reports-dir <reports-dir> \
  --regressions-dir <regressions-dir> --out-dir target/verify-out/G5

# Rerun prior regressions and collect their markers
python3 -B verify/g5/g5_gate.py --run-regressions --out-dir target/verify-out/G5

# Honesty and protocol unit tests
python3 -B -m unittest discover -s verify/g5/tests -v
```

The JSON report contains `schema_version`, `gate`, `release`, `status`,
`status_line`, `frozen_protocols_sha256`, `environment_sha256`, per-evaluation rows
with `status`/`blockers`/`metrics`/`open_claim_ids`, per-regression rows,
`open_failed_claims`, `prerequisites`, `blocked_prerequisites`, aggregate `blockers`,
and explicit `honesty` booleans. Output is deterministic for identical inputs (no
timestamps).

## Limits and Non-Claims

- This coordinator does **not** implement or execute MOVE, POOL, FORK, MIGRATE, or G4;
  it validates their structured reports. Missing components are marked `missing`.
- Physical cross-device continuity, physical delegated-compute energy measurement,
  withheld-hardware prediction, and independent clean-machine self-host remain
  genuinely **blocked** in the default frozen environment. Alternate `--environment`
  files are for fixture/testing or future verified environment updates, not a claim
  that this worktree has hardware.
- The coordinator cannot cryptographically prove that a reported hardware observation
  occurred; it enforces honest evidence class labeling, thresholds, and protocol pins,
  and independent verification must still validate raw artifacts/evidence.
- `--run-regressions` invokes existing suites as subprocesses with a timeout; prior
  regression results are only as honest as those suites, including RECOVER's blocked
  physical cases.
- G5 logic lives under `verify/g5/` and `build/verify.py` exposes the `verify-g5` wrapper;
  this harness does not modify crates or `planning/state.json`, and independent verification
  records any ledger pass.

## Temporary Scaffolding / Removal Plan

This directory is a Release 5 verification coordinator and contains no production
code. When authoritative reports for the four research components and `verify/g4` exist and
physical cross-device, delegated-compute, withheld-hardware, and independent clean-machine
self-host environments exist:

1. Replace `frozen/environment.json` with independently captured prerequisite
   evidence on the named physical hardware/self-host configuration.
2. Point `--reports-dir` / `--regressions-dir` at the authoritative component reports
   and rerun the frozen protocols unchanged; keep the protocol ID/digest pins.
3. Preserve any failed research claim as an open item with its reproducible
   counterexample; do not lower thresholds or hide failed claims to pass G5.
4. Once G5 has independent clean-revision evidence, fold the coordinator into the
   release verification entry point and remove the scaffolding under `verify/g5/`
   (including generated `target/verify-out/G5/` evidence) while retaining the frozen
   protocol definitions and honesty tests in the permanent release test suite.
