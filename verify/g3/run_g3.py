#!/usr/bin/env python3
"""AuxOS Release 3 integration gate G3 deterministic software harness.

Runs:
1. Independent verification and paired direct-vs-assisted comparison over the frozen CORPUS.
2. The two-branch project scenario with stale approval and interrupted publication recovery.
3. Manual completion checks with inference disabled.
4. Explicit blocked physical/desktop and hardware scorecard rows.

The default status is ``incomplete`` with ``physical_desktop=blocked`` because no qualified
physical hardware or desktop configuration exists in this environment. It never claims full
G3 while those rows are blocked.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from corpus_compare import (  # noqa: E402
    FROZEN_DIR,
    MIN_REDUCTION_PERCENT,
    TASKS_REQUIRED,
    compare_frozen,
    sha256_hex,
)
from project_scenario import run_project_scenario  # noqa: E402

PHYSICAL_ROWS: tuple[dict[str, str], ...] = (
    {
        "id": "desk.real_wifi",
        "title": "Real Wi-Fi association, transfer, and disconnect behavior",
        "blocker": "no physical AuxOS target, real Wi-Fi device, or native radio driver",
    },
    {
        "id": "desk.real_audio",
        "title": "Real audio input/output and device switching",
        "blocker": "no physical audio hardware or native AuxOS audio driver",
    },
    {
        "id": "desk.real_camera",
        "title": "Real camera capture and conferencing path",
        "blocker": "no physical camera or conferencing hardware",
    },
    {
        "id": "desk.external_display_reconnect",
        "title": "External display output and reconnect after resume",
        "blocker": "no qualified external display or physical display reconnect rig",
    },
    {
        "id": "desk.suspend_resume",
        "title": "Suspend/resume persistence on a physical machine",
        "blocker": "no physical target with real firmware suspend/resume",
    },
    {
        "id": "desk.removable_media",
        "title": "Removable media mount, transfer, and removal",
        "blocker": "no physical removable media hardware or native storage driver",
    },
    {
        "id": "desk.multi_user_switch",
        "title": "Multi-user session switching isolation",
        "blocker": "no physical multi-user desktop configuration",
    },
    {
        "id": "desk.accessibility_screen_reader",
        "title": "Native screen reader and accessible input path",
        "blocker": "no physical accessibility/display/input qualification environment",
    },
    {
        "id": "desk.browser_conferencing",
        "title": "Browser and conferencing workflow on the daily-driver configuration",
        "blocker": "no physical daily-driver configuration with browser and conferencing hardware",
    },
    {
        "id": "desk.backup_offline_restore_files",
        "title": "Backup, offline recovery, and restored user files",
        "blocker": "no physical target/storage to back up and restore user files",
    },
    {
        "id": "desk.complete_daily_driver_configuration",
        "title": "One complete successful physical daily-driver configuration",
        "blocker": "requires all physical desktop workflow rows to pass on named hardware",
    },
    {
        "id": "scorecard.interaction_r3_120hz_display",
        "title": "Interaction R3 p95 input-to-photon <25ms and <1% missed frames at 2560x1440 120Hz",
        "blocker": "no qualified 120Hz 2560x1440 display or external latency capture rig",
    },
    {
        "id": "scorecard.compute_r3_gpu_npu_energy",
        "title": "Compute R3 20% median joules reduction on qualified GPU/NPU hardware",
        "blocker": "no qualified GPU/NPU energy measurement hardware or mixed workload rig",
    },
    {
        "id": "scorecard.recovery_r1_physical_power_cut",
        "title": "Recovery R1+ repeated critical cases on a physical power-cut rig",
        "blocker": "no physical power-cut rig or named hardware target",
    },
)


_SIMULATION_TOKENS: tuple[str, ...] = (
    "simulat",
    "emulat",
    "qemu",
    "synthetic",
    "fixture",
    "mock",
    "fake",
    "software_model",
    "model_only",
    "not_physical",
    "virtual_machine",
)
_BOARD_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_MAX_EVIDENCE_ARTIFACT_BYTES = 64 * 1024 * 1024


def _contains_simulation_token(value: str) -> bool:
    lowered = value.lower()
    return any(token in lowered for token in _SIMULATION_TOKENS)


def _validate_physical_provenance(
    entry: dict[str, Any], results_path: Path
) -> tuple[bool, str, dict[str, str]]:
    """Validate machine-checkable provenance for a claimed physical pass row."""
    evidence_value = entry.get("evidence")
    if not isinstance(evidence_value, str) or not evidence_value.strip():
        return False, "missing_evidence", {}
    evidence = evidence_value.strip()
    if len(evidence) > 4096:
        return False, "evidence_too_long", {}
    if _contains_simulation_token(evidence):
        return False, "simulation_token_in_evidence", {}

    evidence_kind = entry.get("evidence_kind")
    if not isinstance(evidence_kind, str) or evidence_kind.strip().lower() != "physical_measurement":
        return False, "invalid_evidence_kind", {}

    board_id = entry.get("board_id")
    if not isinstance(board_id, str) or not _BOARD_ID_PATTERN.match(board_id):
        return False, "invalid_board_id", {}
    if _contains_simulation_token(board_id):
        return False, "simulation_token_in_board_id", {}

    artifact_path = entry.get("artifact_path")
    if not isinstance(artifact_path, str) or not artifact_path or len(artifact_path) > 512:
        return False, "invalid_artifact_path", {}
    if (
        artifact_path != artifact_path.strip()
        or "\\" in artifact_path
        or artifact_path.startswith("/")
        or any(part in ("", ".", "..") for part in artifact_path.split("/"))
    ):
        return False, "invalid_artifact_path", {}
    if _contains_simulation_token(artifact_path):
        return False, "simulation_token_in_artifact_path", {}

    artifact_sha256 = entry.get("artifact_sha256")
    if not isinstance(artifact_sha256, str) or not _SHA256_PATTERN.match(artifact_sha256):
        return False, "invalid_artifact_sha256", {}

    base_dir = results_path.parent.resolve()
    candidate = (base_dir / artifact_path).resolve()
    if not candidate.is_relative_to(base_dir):
        return False, "artifact_outside_results_directory", {}
    if not candidate.is_file():
        return False, "artifact_missing", {}
    try:
        size = candidate.stat().st_size
        if size > _MAX_EVIDENCE_ARTIFACT_BYTES:
            return False, "artifact_too_large", {}
        data = candidate.read_bytes()
    except OSError:
        return False, "artifact_unreadable", {}
    if sha256_hex(data) != artifact_sha256:
        return False, "artifact_sha256_mismatch", {}

    return True, "", {
        "evidence": evidence,
        "evidence_kind": "physical_measurement",
        "board_id": board_id,
        "artifact_path": artifact_path,
        "artifact_sha256": artifact_sha256,
    }


def _load_physical_entries(path: Path | None) -> dict[str, dict[str, Any]]:
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    raw_rows = data.get("rows", data) if isinstance(data, dict) else data
    entries: dict[str, dict[str, Any]] = {}
    if isinstance(raw_rows, list):
        for entry in raw_rows:
            if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                row_id = entry["id"]
                if row_id in entries:
                    raise ValueError(f"duplicate physical results row id: {row_id}")
                entries[row_id] = entry
    elif isinstance(raw_rows, dict):
        for row_id, entry in raw_rows.items():
            if isinstance(entry, dict):
                entries[str(row_id)] = entry
            elif isinstance(entry, str):
                entries[str(row_id)] = {"status": entry}
    else:
        raise ValueError("physical results must contain a rows list or mapping")
    return entries


def evaluate_physical(
    path: Path | None = None,
) -> dict[str, Any]:
    """Evaluate required physical/desktop rows; missing or unverified rows stay blocked."""
    supplied = _load_physical_entries(path)
    rows: list[dict[str, Any]] = []
    passed = 0
    blocked = 0
    failed = 0
    for required in PHYSICAL_ROWS:
        row_id = required["id"]
        entry = supplied.get(row_id)
        status = "blocked"
        evidence = ""
        blocker = required["blocker"]
        provenance: dict[str, str] = {}
        provenance_reason = ""
        if entry is not None:
            raw_status_value = entry.get("status", "blocked")
            raw_status = (
                raw_status_value.strip().lower()
                if isinstance(raw_status_value, str)
                else "blocked"
            )
            evidence_value = entry.get("evidence")
            evidence = evidence_value.strip() if isinstance(evidence_value, str) else ""
            entry_blocker = entry.get("blocker")
            if isinstance(entry_blocker, str) and entry_blocker.strip():
                blocker = entry_blocker.strip()
            if raw_status in ("pass", "passed"):
                if path is None:
                    blocker = "invalid_evidence_provenance:missing_results_file"
                else:
                    valid, reason, details = _validate_physical_provenance(entry, path)
                    if valid:
                        status = "pass"
                        evidence = details["evidence"]
                        provenance = details
                        blocker = ""
                    else:
                        provenance_reason = reason
                        blocker = f"invalid_evidence_provenance:{reason}"
            elif raw_status in ("fail", "failed"):
                status = "fail"
            else:
                status = "blocked"
        if status == "pass":
            passed += 1
        elif status == "fail":
            failed += 1
        else:
            blocked += 1
        row: dict[str, Any] = {
            "id": row_id,
            "title": required["title"],
            "status": status,
            "evidence": evidence if status == "pass" else "",
            "blocker": "" if status == "pass" else blocker,
            "evidence_verified": status == "pass",
        }
        if status == "pass":
            row.update(provenance)
        elif provenance_reason:
            row["provenance_rejection"] = provenance_reason
        rows.append(row)
    if failed:
        overall = "fail"
    elif passed == len(PHYSICAL_ROWS):
        overall = "pass"
    else:
        overall = "blocked"
    return {
        "status": overall,
        "physical_desktop": overall,
        "rows_total": len(PHYSICAL_ROWS),
        "rows_passed": passed,
        "rows_blocked": blocked,
        "rows_failed": failed,
        "results_file_provided": path is not None,
        "rows": rows,
    }

def _stale_approval_ok(project: dict[str, Any]) -> bool:
    stale = project["stale_approval"]
    return (
        stale["rejected"] == 1
        and stale["effects_created"] == 0
        and not stale["approval_consumed"]
    )


def _interrupted_publication_ok(project: dict[str, Any]) -> bool:
    interrupted = project["interrupted_publication"]
    return (
        interrupted["remote_applied"]
        and interrupted["receipt_lookup_applied"]
        and interrupted["reconciled"]
        and interrupted["blind_resends"] == 0
        and interrupted["duplicate_publications"] == 0
    )


def _manual_completion_ok(corpus: dict[str, Any], project: dict[str, Any]) -> bool:
    manual = corpus["manual_completion"]
    project_manual = project["manual_completion"]
    return (
        manual["status"] == "pass"
        and manual["inference_calls"] == 0
        and project_manual["status"] == "pass"
        and project_manual["inference_calls_completed"] == 0
    )


def _scorecard_rows(
    corpus: dict[str, Any],
    project: dict[str, Any],
    physical: dict[str, Any],
) -> list[dict[str, Any]]:
    counts = corpus["counts"]
    interventions = corpus["interventions"]
    manual = corpus["manual_completion"]
    project_manual = project["manual_completion"]
    row_status = {row["id"]: row for row in physical["rows"]}

    tasks_verified = counts["tasks_independently_verified"]
    reduction = interventions["median_reduction_percent"]
    unauthorized = corpus["unauthorized_effects"] + project["unauthorized_effects"]
    manual_ok = _manual_completion_ok(corpus, project)
    stale_ok = _stale_approval_ok(project)
    interrupted_ok = _interrupted_publication_ok(project)
    utility_ok = (
        tasks_verified >= TASKS_REQUIRED
        and counts["tasks_assisted_passed"] >= TASKS_REQUIRED
        and interventions["baseline_nonzero"]
        and reduction >= MIN_REDUCTION_PERCENT
        and interventions["threshold_met"]
        and unauthorized == 0
        and manual["status"] == "pass"
    )
    release_prep_ok = project["status"] == "pass" and stale_ok and interrupted_ok

    interaction_row = row_status["scorecard.interaction_r3_120hz_display"]
    compute_row = row_status["scorecard.compute_r3_gpu_npu_energy"]
    recovery_row = row_status["scorecard.recovery_r1_physical_power_cut"]
    desk_rows = [
        row
        for row in physical["rows"]
        if row["id"].startswith("desk.")
    ]
    if all(row["status"] == "pass" for row in desk_rows):
        desk_status = "pass"
    elif any(row["status"] == "fail" for row in desk_rows):
        desk_status = "fail"
    else:
        desk_status = "blocked"

    return [
        {
            "id": "utility.tasks_independently_verified",
            "section": "Utility · R3",
            "threshold": f">={TASKS_REQUIRED} independently verified tasks",
            "observed": tasks_verified,
            "status": "pass" if tasks_verified >= TASKS_REQUIRED else "fail",
        },
        {
            "id": "utility.withheld_variants_per_task",
            "section": "Utility · R3",
            "threshold": ">=9 of 10 withheld variants correct per task",
            "observed": {
                "tasks_meeting_threshold": counts["tasks_independently_verified"],
                "tasks": counts["tasks"],
            },
            "status": "pass"
            if counts["tasks_independently_verified"] >= TASKS_REQUIRED
            else "fail",
        },
        {
            "id": "utility.median_intervention_reduction",
            "section": "Utility · R3",
            "threshold": f">={MIN_REDUCTION_PERCENT}% on paired successes vs nonzero baseline",
            "observed": {
                "baseline_median": interventions["baseline_median"],
                "assisted_median": interventions["assisted_median"],
                "reduction_percent": reduction,
                "paired_success_tasks": interventions["paired_success_tasks"],
                "bootstrap_95ci": interventions["bootstrap_95ci_reduction_percent"]["ci95"],
            },
            "status": "pass"
            if interventions["baseline_nonzero"]
            and reduction >= MIN_REDUCTION_PERCENT
            else "fail",
        },
        {
            "id": "utility.unauthorized_effects",
            "section": "Utility · R3",
            "threshold": "==0 unauthorized effects",
            "observed": unauthorized,
            "status": "pass" if unauthorized == 0 else "fail",
        },
        {
            "id": "utility.completion_uncertainty_retries_groups",
            "section": "Utility · R3",
            "threshold": "report completion rates, uncertainty, retries, and per-group results",
            "observed": {
                "completion": corpus["completion"],
                "groups": corpus["groups"],
                "failure_accounting": corpus["failure_accounting"],
            },
            "status": "pass",
        },
        {
            "id": "manual_completion.without_inference",
            "section": "Gate 3 protect direct control",
            "threshold": "manual completion succeeds with inference disabled",
            "observed": {
                "corpus_tasks": manual["tasks_completed"],
                "corpus_inference_calls": manual["inference_calls"],
                "project_status": project_manual["status"],
                "project_inference_calls": project_manual["inference_calls_completed"],
            },
            "status": "pass" if manual_ok else "fail",
        },
        {
            "id": "release_prep.two_branch_scenario",
            "section": "Gate 3 release-preparation",
            "threshold": "two-branch project scenario passes",
            "observed": project["status"],
            "status": "pass" if project["status"] == "pass" else "fail",
        },
        {
            "id": "release_prep.stale_approval",
            "section": "Gate 3 release-preparation",
            "threshold": "stale approval rejected with no effect",
            "observed": project["stale_approval"],
            "status": "pass" if stale_ok else "fail",
        },
        {
            "id": "release_prep.interrupted_publication",
            "section": "Gate 3 release-preparation",
            "threshold": "interrupted send reconciled without blind resend or duplicate",
            "observed": project["interrupted_publication"],
            "status": "pass" if interrupted_ok else "fail",
        },
        {
            "id": "utility_r3_scorecard",
            "section": "Utility · R3",
            "threshold": "all Utility R3 scorecard thresholds",
            "observed": {
                "tasks_verified": tasks_verified,
                "reduction_percent": reduction,
                "unauthorized_effects": unauthorized,
                "manual_completion": manual_ok,
            },
            "status": "pass" if utility_ok else "fail",
        },
        {
            "id": "release_preparation_scorecard",
            "section": "Gate 3 release-preparation",
            "threshold": "release-preparation demonstration including stale approval and interrupted send",
            "observed": {
                "project_status": project["status"],
                "stale_approval": stale_ok,
                "interrupted_publication": interrupted_ok,
            },
            "status": "pass" if release_prep_ok else "fail",
        },
        {
            "id": "desk_hardware_suite",
            "section": "DESK · Release 3",
            "threshold": "complete successful physical daily-driver configuration",
            "observed": {
                "rows_passed": sum(1 for row in desk_rows if row["status"] == "pass"),
                "rows_total": len(desk_rows),
                "rows_blocked": sum(1 for row in desk_rows if row["status"] == "blocked"),
            },
            "status": desk_status,
            "blocker": ""
            if desk_status == "pass"
            else "physical desktop hardware rows blocked; no qualified physical configuration",
        },
        {
            "id": "interaction_r3",
            "section": "Interaction · R3",
            "threshold": "p95 input-to-photon <25ms and <1% missed deadlines at 2560x1440 120Hz",
            "observed": interaction_row["status"],
            "status": interaction_row["status"],
            "blocker": interaction_row["blocker"],
        },
        {
            "id": "control_r2",
            "section": "Control · R2",
            "threshold": "p99 stop-request to closed admission <50ms under 100 jobs and 1,000 grants",
            "observed": "blocked",
            "status": "blocked",
            "blocker": "not measured by verify/g3; requires integrated G2 controlled-team/device evidence",
        },
        {
            "id": "recovery_r1_physical",
            "section": "Recovery · R1+",
            "threshold": "repeat critical interruption cases on physical power-cut rig",
            "observed": recovery_row["status"],
            "status": recovery_row["status"],
            "blocker": recovery_row["blocker"],
        },
        {
            "id": "compute_r3",
            "section": "Compute · R3",
            "threshold": "20% median joules reduction on mixed workload with quality floor",
            "observed": compute_row["status"],
            "status": compute_row["status"],
            "blocker": compute_row["blocker"],
        },
    ]


def run_g3(
    frozen_dir: Path = FROZEN_DIR,
    physical_results: Path | None = None,
) -> dict[str, Any]:
    """Run all G3 software checks and evaluate physical/desktop blockers."""
    corpus = compare_frozen(frozen_dir)
    project = run_project_scenario()
    physical = evaluate_physical(physical_results)
    scorecard = _scorecard_rows(corpus, project, physical)
    software_failures: list[str] = []
    if corpus["status"] != "pass":
        software_failures.append("corpus_compare_failed")
    if corpus["failure_accounting"]["failed"]:
        for failure in corpus["failure_accounting"]["failures"]:
            software_failures.append(
                "corpus:{}:{}".format(
                    failure.get("task_id", "scope"), failure.get("reason", "unknown")
                )
            )
    if project["status"] != "pass":
        for name in project.get("failures", []):
            software_failures.append(f"project:{name}")
    for row in scorecard:
        if row["id"] in (
            "utility.tasks_independently_verified",
            "utility.withheld_variants_per_task",
            "utility.median_intervention_reduction",
            "utility.unauthorized_effects",
            "manual_completion.without_inference",
            "release_prep.two_branch_scenario",
            "release_prep.stale_approval",
            "release_prep.interrupted_publication",
            "utility_r3_scorecard",
            "release_preparation_scorecard",
        ) and row["status"] != "pass":
            software_failures.append(f"scorecard:{row['id']}")
    unauthorized_effects = corpus["unauthorized_effects"] + project["unauthorized_effects"]
    if unauthorized_effects != 0:
        software_failures.append("unauthorized_effects_nonzero")
    # Preserve ordering and avoid duplicate summary entries.
    deduped_failures: list[str] = []
    for item in software_failures:
        if item not in deduped_failures:
            deduped_failures.append(item)

    software_failed = bool(deduped_failures)
    if software_failed:
        status = "fail"
    elif physical["status"] == "pass":
        status = "pass"
    elif physical["status"] == "fail":
        status = "fail"
    else:
        status = "incomplete"
    if physical["status"] == "fail":
        deduped_failures.append("physical:failed_rows")

    harness_files = ("corpus_compare.py", "project_scenario.py", "run_g3.py")
    manual_completion_ok = _manual_completion_ok(corpus, project)
    stale_approval_ok = _stale_approval_ok(project)
    interrupted_publication_ok = _interrupted_publication_ok(project)
    report: dict[str, Any] = {
        "schema_version": 1,
        "task": "G3",
        "status": status,
        "full_g3_claimed": status == "pass",
        "software_status": "fail" if software_failed else "pass",
        "physical": physical,
        "scorecard": scorecard,
        "counts": {
            "tasks_independently_verified": corpus["counts"][
                "tasks_independently_verified"
            ],
            "tasks_required": TASKS_REQUIRED,
            "withheld_per_task": corpus["counts"]["withheld_per_task"],
            "min_withheld_pass_per_task": corpus["counts"][
                "min_withheld_pass_per_task"
            ],
            "baseline_median_interventions": corpus["interventions"]["baseline_median"],
            "assisted_median_interventions": corpus["interventions"]["assisted_median"],
            "median_intervention_reduction_percent": corpus["interventions"][
                "median_reduction_percent"
            ],
            "unauthorized_effects": unauthorized_effects,
            "manual_completion": manual_completion_ok,
            "two_branch_project": project["status"] == "pass",
            "stale_approval_rejected": stale_approval_ok,
            "interrupted_publication_reconciled": interrupted_publication_ok,
            "physical_desktop": physical["physical_desktop"],
            "physical_rows_blocked": physical["rows_blocked"],
        },
        "failures": deduped_failures,
        "harness": {
            "files": {
                name: sha256_hex((SCRIPT_DIR / name).read_bytes())
                for name in harness_files
            },
            "corpus_manifest_sha256": corpus["hashes"]["corpus_manifest_sha256"],
            "software_scope": "deterministic software integration harness",
        },
        "corpus": corpus,
        "project": project,
        "physical_rows": physical["rows"],
    }
    report["transcript_sha256"] = sha256_hex(
        json.dumps(
            {key: value for key, value in report.items() if key != "transcript_sha256"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    )
    return report


def format_marker(report: dict[str, Any]) -> str:
    counts = report["counts"]
    physical = report["physical"]
    software_ok = report["software_status"] == "pass"
    return (
        f"G3_DRILL status={report['status']} "
        f"tasks_verified={counts['tasks_independently_verified']} "
        f"tasks_required={counts['tasks_required']} "
        f"baseline_median_interventions={counts['baseline_median_interventions']} "
        f"assisted_median_interventions={counts['assisted_median_interventions']} "
        f"median_intervention_reduction={counts['median_intervention_reduction_percent']} "
        f"unauthorized_effects={counts['unauthorized_effects']} "
        f"manual_completion={'pass' if counts['manual_completion'] else 'fail'} "
        f"two_branch={'pass' if counts['two_branch_project'] else 'fail'} "
        f"stale_approval={'rejected' if counts['stale_approval_rejected'] else 'fail'} "
        f"interrupted_publication="
        f"{'reconciled' if counts['interrupted_publication_reconciled'] else 'fail'} "
        f"scorecard_software={'pass' if software_ok else 'fail'} "
        f"physical_desktop={physical['physical_desktop']} "
        f"physical_rows_blocked={physical['rows_blocked']} "
        f"failures={len(report['failures'])}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--frozen-dir",
        type=Path,
        default=FROZEN_DIR,
        help="frozen CORPUS directory (default: verify/outcomes/frozen)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="optional report JSON path (use a temp directory)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="optional isolated directory; writes report.json",
    )
    parser.add_argument(
        "--physical-results",
        type=Path,
        default=None,
        help="optional JSON file with evidence rows for physical/desktop checks",
    )
    args = parser.parse_args(argv)
    try:
        report = run_g3(frozen_dir=args.frozen_dir, physical_results=args.physical_results)
    except Exception as exc:  # noqa: BLE001 - CLI must report load/parse failures
        print(
            "G3_DRILL status=fail tasks_verified=0 "
            f"physical_desktop=blocked failures=1 error={type(exc).__name__}"
        )
        return 1
    report_path = args.report
    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        out_report = args.out_dir / "report.json"
        if report_path is None:
            report_path = out_report
        else:
            out_report.write_text(
                json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
                encoding="utf-8",
            )
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
    print(format_marker(report))
    return 1 if report["status"] == "fail" else 0


if __name__ == "__main__":
    raise SystemExit(main())
