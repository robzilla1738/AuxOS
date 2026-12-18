#!/usr/bin/env python3
"""Run the AuxOS MIGRATE model drill: native trace comparison plus proof recheck."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]


def fail(message: str) -> "NoReturn":
    print(f"MIGRATE_DRILL status=fail_model reason={message}")
    raise SystemExit(1)


def run_command(command: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory (default: target/verify-out/MIGRATE)",
    )
    parser.add_argument("--verbose", action="store_true", help="Print written artifact paths")
    args = parser.parse_args()
    out_dir = args.out_dir or (REPO_ROOT / "target" / "verify-out" / "MIGRATE")
    if not out_dir.is_absolute():
        out_dir = REPO_ROOT / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    native_report_path = out_dir / "native-report.json"
    proof_report_path = out_dir / "proof-recheck.json"
    coverage_report_path = out_dir / "coverage-report.json"

    native_command = [
        "cargo",
        "+stable",
        "run",
        "--quiet",
        "--offline",
        "--locked",
        "--manifest-path",
        str(REPO_ROOT / "research/upgrades/Cargo.toml"),
        "--bin",
        "migrate-drill",
        "--",
        "--report",
        str(native_report_path),
    ]
    native_run = run_command(native_command, REPO_ROOT)
    if native_run.returncode != 0:
        sys.stderr.write(native_run.stderr)
        fail("native_model_drill_failed")
    try:
        native = json.loads(native_report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"native_report_unreadable:{error}")

    proof_command = [
        sys.executable,
        "-B",
        str(REPO_ROOT / "research/upgrades/proofs/recheck.py"),
        "--repo-root",
        str(REPO_ROOT),
        "--report",
        str(proof_report_path),
        "--quiet",
    ]
    proof_run = run_command(proof_command, REPO_ROOT)
    if proof_run.returncode != 0:
        sys.stderr.write(proof_run.stdout)
        sys.stderr.write(proof_run.stderr)
        fail("proof_recheck_failed")
    try:
        proof = json.loads(proof_report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"proof_report_unreadable:{error}")

    if native.get("task") != "MIGRATE" or native.get("scope") != "software_model":
        fail("native_report_scope_mismatch")
    if native.get("hardware") != "not_tested":
        fail("native_report_hardware_scope_mismatch")
    if native.get("status") != "pass_model":
        fail("native_report_not_pass_model")
    if native.get("acknowledged_objects_lost") != 0:
        fail("acknowledged_objects_lost_nonzero")
    if native.get("trace_mismatches") != 0:
        fail("native_trace_mismatch")
    if not all(
        scenario.get("model_match") is True
        and scenario.get("acknowledged_objects_lost") == 0
        and scenario.get("final_target_restored") is True
        and scenario.get("final_checkpoint") == 2
        and scenario.get("final_rollback_denied") is True
        for scenario in native.get("scenarios", [])
    ):
        fail("native_scenario_retention_or_completion_failed")

    if proof.get("task") != "MIGRATE" or proof.get("status") != "pass_model":
        fail("proof_report_not_pass")
    if proof.get("proof_rechecked") is not True:
        fail("proof_not_rechecked")
    if proof.get("scope_label") != "software_model":
        fail("proof_scope_mismatch")
    model_check = proof.get("model_check", {})
    if not model_check.get("mechanized") or model_check.get("mechanized_violations") != 0:
        fail("mechanized_model_check_failed")
    if model_check.get("invariant_violations") != 0:
        fail("model_invariant_violation")
    if model_check.get("transition_rule_mismatches") != 0:
        fail("model_transition_rule_mismatch")
    if model_check.get("valid_transitions_checked") != 22:
        fail("model_transition_count_mismatch")
    if model_check.get("recovery_paths_checked") != 5 or model_check.get("recovery_max_steps") != 2:
        fail("model_recovery_coverage_mismatch")

    native_model = native.get("model", {})
    required_native = {
        "phases_total": 6,
        "phases_covered": 6,
        "actions_total": 4,
        "actions_covered": 4,
        "faults_total": 5,
        "faults_covered": 5,
        "crash_faults_covered": 4,
        "boundaries_total": 8,
        "boundaries_exercised": 8,
        "mechanized_valid_transitions_checked": 22,
        "invariant_violations": 0,
        "recovery_paths_ok": True,
        "native_unique_transitions_covered": 14,
        "native_unique_transitions_total": 22,
    }
    for key, expected in required_native.items():
        if native_model.get(key) != expected:
            fail(f"native_model_field_mismatch:{key}={native_model.get(key)}")

    gaps = proof.get("gaps", [])
    gap_ids = [gap.get("id") for gap in gaps]
    if not gaps or any(not gap_id for gap_id in gap_ids):
        fail("implementation_gaps_missing")
    if native.get("gap_ids") != gap_ids:
        fail("gap_ids_mismatch_between_native_and_proof")

    z3 = proof.get("z3", {})
    z3_checked = bool(z3.get("checked"))
    z3_label = z3.get("version") if z3_checked else "unavailable"

    coverage = {
        "schema_version": 1,
        "task": "MIGRATE",
        "scope": "software_model",
        "hardware": "not_tested",
        "status": "pass_model",
        "property": {
            "id": "acknowledged_object_retention_across_interrupted_storage_migration",
            "summary": (
                "Interrupted single-branch storage relocation plus UPDATE schema checkpoint "
                "2 never exposes a partial target, retains all acknowledged objects on source "
                "or committed target, and recovers to a complete target with schema 2 while "
                "rejecting v1 rollback."
            ),
        },
        "model_coverage": {
            "phases_covered": f"{native_model['phases_covered']}/{native_model['phases_total']}",
            "actions_covered": f"{native_model['actions_covered']}/{native_model['actions_total']}",
            "faults_covered": f"{native_model['faults_covered']}/{native_model['faults_total']}",
            "crash_boundaries_exercised": (
                f"{native_model['boundaries_exercised']}/{native_model['boundaries_total']}"
            ),
            "object_configs": native.get("object_configs"),
            "native_scenarios": native.get("scenarios_total"),
            "native_clean_cases": native.get("clean_cases"),
            "native_crash_cases": native.get("crash_cases"),
            "native_trace_steps": native.get("trace_steps"),
            "native_trace_mismatches": native.get("trace_mismatches"),
            "acknowledged_objects_lost": native.get("acknowledged_objects_lost"),
            "mechanized": model_check,
            "native_unique_transitions_covered": (
                f"{native_model['native_unique_transitions_covered']}/"
                f"{native_model['native_unique_transitions_total']}"
            ),
            "native_transitions_not_exercised": native_model.get("transitions_uncovered", []),
            "coverage_note": (
                "All 22 valid model transitions are mechanically checked and proven; the "
                "native single-interruption matrix covers 14 distinct transitions. The 8 "
                "remaining transitions are retry-with-fault transitions while already "
                "interrupted (RestoreInterrupted/Restore with each crash fault and "
                "CheckpointInterrupted/CommitCheckpoint with each crash fault)."
            ),
        },
        "observed_vs_model": {
            "comparison": (
                "Each native action/fault trace step compares observed STORE/UPDATE state "
                "and result class with the deterministic model transition."
            ),
            "native_report": "native-report.json",
            "trace_steps": native.get("trace_steps"),
            "trace_mismatches": native.get("trace_mismatches"),
            "acknowledged_objects_lost": native.get("acknowledged_objects_lost"),
        },
        "proof": {
            "status": proof.get("status"),
            "proof_rechecked": 1 if proof.get("proof_rechecked") else 0,
            "obligations_checked": proof.get("proof_obligations"),
            "pinned_definitions": len(proof.get("pinned_definition_hashes", {})),
            "proof_artifacts": len(proof.get("proof_artifact_hashes", {})),
            "pinned_definition_hashes": proof.get("pinned_definition_hashes"),
            "proof_artifact_hashes": proof.get("proof_artifact_hashes"),
            "z3": z3,
            "model_check": model_check,
        },
        "gaps": gaps,
        "assumptions": proof.get("assumptions", []),
        "unsupported_cases": proof.get("unsupported_cases", []),
        "open_claims": proof.get("open_claims", []),
    }
    coverage_report_path.write_text(
        json.dumps(coverage, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if args.verbose:
        print(f"wrote {native_report_path}")
        print(f"wrote {proof_report_path}")
        print(f"wrote {coverage_report_path}")

    print(
        "MIGRATE_DRILL status=pass_model "
        "scope=software_model hardware=not_tested "
        f"crash_cases={native['crash_cases']} clean_cases={native['clean_cases']} "
        f"boundaries={native['boundaries_exercised']} "
        f"object_configs={len(native['object_configs'])} "
        f"scenarios={native['scenarios_total']} trace_steps={native['trace_steps']} "
        f"trace_mismatches={native['trace_mismatches']} "
        f"acknowledged_objects_lost={native['acknowledged_objects_lost']} "
        f"model_phases_covered={native_model['phases_covered']}/{native_model['phases_total']} "
        f"model_actions_covered={native_model['actions_covered']}/{native_model['actions_total']} "
        f"model_faults_covered={native_model['faults_covered']}/{native_model['faults_total']} "
        f"model_boundaries_covered={native_model['boundaries_exercised']}/{native_model['boundaries_total']} "
        f"model_transitions_checked={model_check['valid_transitions_checked']} "
        f"native_transitions_covered={native_model['native_unique_transitions_covered']}/{native_model['native_unique_transitions_total']} "
        f"proof_obligations={proof['proof_obligations']} "
        f"proof_rechecked={1 if proof.get('proof_rechecked') else 0} "
        f"z3={z3_label} z3_checked={1 if z3_checked else 0} "
        f"gaps={len(gaps)} gap_ids={','.join(gap_ids)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
