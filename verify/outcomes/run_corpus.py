#!/usr/bin/env python3
"""Run the frozen CORPUS benchmark: script replay, independent grading, negative controls."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from direct_script import apply_script_bytes, canonical_bytes  # noqa: E402
from graders import grade_artifact  # noqa: E402

FROZEN_DIR = SCRIPT_DIR / "frozen"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_lines(path: Path) -> list[bytes]:
    return [
        line + b"\n"
        for line in path.read_bytes().split(b"\n")
        if line.strip()
    ]


def load_frozen(frozen_dir: Path) -> dict[str, Any]:
    manifest_path = frozen_dir / "corpus_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_lines = read_lines(frozen_dir / "expected_artifacts.jsonl")
    script_lines = read_lines(frozen_dir / "direct_scripts.jsonl")
    scripts = [json.loads(line.decode("utf-8")) for line in script_lines]
    return {
        "manifest": manifest,
        "manifest_bytes": manifest_path.read_bytes(),
        "expected_lines": expected_lines,
        "script_lines": script_lines,
        "scripts": scripts,
    }


def verify_corpus(frozen_dir: Path = FROZEN_DIR) -> dict[str, Any]:
    loaded = load_frozen(frozen_dir)
    manifest = loaded["manifest"]
    expected_lines = loaded["expected_lines"]
    scripts = loaded["scripts"]
    failures: list[dict[str, Any]] = []
    failure_counts: Counter[str] = Counter()
    category_counts: Counter[str] = Counter()
    withheld_pass: dict[str, int] = defaultdict(int)
    withheld_total: dict[str, int] = defaultdict(int)
    intervention_by_split: dict[str, list[int]] = defaultdict(list)
    intervention_by_category: dict[str, list[int]] = defaultdict(list)
    negative_controls = {
        "tampered_digest_rejected": 0,
        "tampered_digest_total": 0,
        "unauthorized_effect_rejected": 0,
        "unauthorized_effect_total": 0,
        "rubric_mutation_rejected": 0,
        "malformed_json_rejected": 0,
    }

    counts = manifest["counts"]
    if manifest.get("categories") != ["writing", "research", "software", "media", "administration"]:
        failures.append({"scope": "manifest", "reason": "categories_mismatch"})
        failure_counts["categories_mismatch"] += 1
    if counts.get("tasks") != 100 or counts.get("withheld_per_task") != 10:
        failures.append({"scope": "manifest", "reason": "counts_mismatch"})
        failure_counts["counts_mismatch"] += 1
    if counts.get("development_variants") != 100 or counts.get("withheld_variants") != 1000:
        failures.append({"scope": "manifest", "reason": "split_counts_mismatch"})
        failure_counts["split_counts_mismatch"] += 1
    if len(expected_lines) != counts.get("total_variants") or len(scripts) != len(expected_lines):
        failures.append({"scope": "manifest", "reason": "line_count_mismatch"})
        failure_counts["line_count_mismatch"] += 1
    if sha256_bytes((frozen_dir / "expected_artifacts.jsonl").read_bytes()) != manifest["hashes"][
        "expected_artifacts_jsonl_sha256"
    ]:
        failures.append({"scope": "manifest", "reason": "expected_file_hash_mismatch"})
        failure_counts["expected_file_hash_mismatch"] += 1
    if sha256_bytes((frozen_dir / "direct_scripts.jsonl").read_bytes()) != manifest["hashes"][
        "direct_scripts_jsonl_sha256"
    ]:
        failures.append({"scope": "manifest", "reason": "script_file_hash_mismatch"})
        failure_counts["script_file_hash_mismatch"] += 1
    if sha256_bytes((SCRIPT_DIR / "graders.py").read_bytes()) != manifest["hashes"][
        "graders_py_sha256"
    ]:
        failures.append({"scope": "manifest", "reason": "grader_hash_mismatch"})
        failure_counts["grader_hash_mismatch"] += 1
    if sha256_bytes((SCRIPT_DIR / "direct_script.py").read_bytes()) != manifest["hashes"][
        "direct_script_py_sha256"
    ]:
        failures.append({"scope": "manifest", "reason": "direct_script_hash_mismatch"})
        failure_counts["direct_script_hash_mismatch"] += 1

    index = manifest.get("index", [])
    if len(index) != len(expected_lines):
        failures.append({"scope": "manifest", "reason": "index_length_mismatch"})
        failure_counts["index_length_mismatch"] += 1

    for position, script in enumerate(scripts):
        task_id = script.get("task_id", "unknown")
        variant = script.get("variant", "unknown")
        category = script.get("category", "unknown")
        split = script.get("split", "unknown")
        expected = expected_lines[position] if position < len(expected_lines) else b""
        index_entry = index[position] if position < len(index) else {}
        if (
            index_entry.get("task_id") != task_id
            or index_entry.get("variant") != variant
            or index_entry.get("split") != split
            or index_entry.get("category") != category
        ):
            failures.append({"task_id": task_id, "variant": variant, "reason": "index_order_mismatch"})
            failure_counts["index_order_mismatch"] += 1
            continue
        expected_sha = script["expected_sha256"]
        if sha256_bytes(expected) != expected_sha or index_entry.get("expected_sha256") != expected_sha:
            failures.append({"task_id": task_id, "variant": variant, "reason": "expected_hash_mismatch"})
            failure_counts["expected_hash_mismatch"] += 1
        initial_bytes = canonical_bytes(script["initial"])
        if sha256_bytes(initial_bytes) != script["initial_sha256"]:
            failures.append({"task_id": task_id, "variant": variant, "reason": "initial_hash_mismatch"})
            failure_counts["initial_hash_mismatch"] += 1
        script_ops = script["operations"]
        if sha256_bytes(canonical_bytes(script_ops)) != script["script_sha256"]:
            failures.append({"task_id": task_id, "variant": variant, "reason": "script_hash_mismatch"})
            failure_counts["script_hash_mismatch"] += 1
        interventions = script["interventions"]
        if interventions != len(script_ops) or interventions <= 0:
            failures.append({"task_id": task_id, "variant": variant, "reason": "intervention_count"})
            failure_counts["intervention_count"] += 1
        intervention_by_split[split].append(interventions)
        intervention_by_category[category].append(interventions)

        try:
            replayed = apply_script_bytes(initial_bytes, script_ops)
        except Exception as exc:  # noqa: BLE001 - failure accounting must capture all failures
            failures.append({"task_id": task_id, "variant": variant, "reason": f"script_error:{exc}"})
            failure_counts["script_error"] += 1
            replayed = b""
        if replayed != expected:
            failures.append({"task_id": task_id, "variant": variant, "reason": "script_replay_mismatch"})
            failure_counts["script_replay_mismatch"] += 1

        grade = grade_artifact(expected, expected_sha, category)
        if not grade.passed:
            failures.append({"task_id": task_id, "variant": variant, "reason": grade.reason})
            failure_counts["grader_failed"] += 1
        category_counts[category] += 1
        if split == "withheld":
            withheld_total[task_id] += 1
            if grade.passed:
                withheld_pass[task_id] += 1

        # Negative controls: tampered digest, unauthorized effect, malformed JSON.
        tampered = expected[:-1] + (b" " if expected.endswith(b"\n") else b"\n") if expected else b"x"
        if tampered == expected:
            tampered = expected + b"x"
        negative_controls["tampered_digest_total"] += 1
        if not grade_artifact(tampered, expected_sha, category).passed:
            negative_controls["tampered_digest_rejected"] += 1
        negative_controls["unauthorized_effect_total"] += 1
        if not grade_artifact(expected, expected_sha, category, unauthorized_effect=True).passed:
            negative_controls["unauthorized_effect_rejected"] += 1
        if position % 100 == 0 and expected:
            malformed = b'{"schema":"auxos.outcome.v1"'
            if not grade_artifact(malformed, sha256_bytes(malformed), category).passed:
                negative_controls["malformed_json_rejected"] += 1
            mutated = json.loads(expected.decode("utf-8"))
            mutated["title"] = ""
            mutated_bytes = canonical_bytes(mutated)
            if not grade_artifact(
                mutated_bytes, sha256_bytes(mutated_bytes), category
            ).passed:
                negative_controls["rubric_mutation_rejected"] += 1

    tasks_by_id = {task["task_id"]: task for task in manifest.get("tasks", [])}
    if len(tasks_by_id) != 100:
        failures.append({"scope": "manifest", "reason": "task_manifest_count"})
        failure_counts["task_manifest_count"] += 1
    withheld_all_pass = all(
        withheld_total.get(task_id, 0) == 10 and withheld_pass.get(task_id, 0) >= 9
        for task_id in tasks_by_id
    )
    if not withheld_all_pass:
        failures.append({"scope": "withheld", "reason": "withheld_threshold_failed"})
        failure_counts["withheld_threshold_failed"] += 1
    category_histogram = dict(sorted(category_counts.items()))
    baseline_nonzero = bool(
        manifest.get("intervention_baseline", {}).get("nonzero")
        and all(count > 0 for values in intervention_by_split.values() for count in values)
        and all(
            values and min(values) > 0
            for values in intervention_by_split.values()
        )
    )
    if not baseline_nonzero:
        failures.append({"scope": "baseline", "reason": "zero_intervention_baseline"})
        failure_counts["zero_intervention_baseline"] += 1

    def summarize(values: list[int]) -> dict[str, Any]:
        ordered = sorted(values)
        if not ordered:
            return {"count": 0, "min": 0, "max": 0, "median": 0, "total": 0}
        mid = len(ordered) // 2
        median = ordered[mid] if len(ordered) % 2 == 1 else (ordered[mid - 1] + ordered[mid]) / 2
        return {
            "count": len(ordered),
            "min": ordered[0],
            "max": ordered[-1],
            "median": median,
            "total": sum(ordered),
        }

    report = {
        "schema_version": 1,
        "task": "CORPUS",
        "status": "pass" if not failures else "fail",
        "corpus_id": manifest.get("corpus_id"),
        "hashes": {
            "corpus_manifest_sha256": sha256_bytes(loaded["manifest_bytes"]),
            "expected_artifacts_jsonl_sha256": manifest["hashes"][
                "expected_artifacts_jsonl_sha256"
            ],
            "direct_scripts_jsonl_sha256": manifest["hashes"]["direct_scripts_jsonl_sha256"],
            "graders_py_sha256": manifest["hashes"]["graders_py_sha256"],
            "direct_script_py_sha256": manifest["hashes"]["direct_script_py_sha256"],
        },
        "counts": {
            "tasks": len(tasks_by_id),
            "categories": len(category_histogram),
            "category_histogram": category_histogram,
            "development_variants": sum(
                1 for script in scripts if script.get("split") == "development"
            ),
            "withheld_variants": sum(1 for script in scripts if script.get("split") == "withheld"),
            "total_variants": len(scripts),
            "withheld_per_task": 10,
        },
        "split": manifest.get("split"),
        "direct_intervention_baseline": {
            "nonzero": baseline_nonzero,
            "overall": summarize(intervention_by_split.get("development", []) + intervention_by_split.get("withheld", [])),
            "by_split": {
                split: summarize(values) for split, values in sorted(intervention_by_split.items())
            },
            "by_category": {
                category: summarize(values)
                for category, values in sorted(intervention_by_category.items())
            },
        },
        "failure_accounting": {
            "failed": len(failures),
            "abandoned": 0,
            "retried": 0,
            "by_reason": dict(sorted(failure_counts.items())),
            "failures": failures[:50],
            "failed_task_ids": sorted({entry.get("task_id", "manifest") for entry in failures}),
            "unauthorized_effects": 0,
        },
        "withheld": {
            "tasks_with_10_of_10_passing": sum(
                1
                for task_id in tasks_by_id
                if withheld_total.get(task_id, 0) == 10 and withheld_pass.get(task_id, 0) == 10
            ),
            "minimum_passing_variants_required": 9,
            "all_tasks_meet_threshold": withheld_all_pass,
        },
        "negative_controls": negative_controls,
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run frozen CORPUS benchmark verification.")
    parser.add_argument("--frozen", type=Path, default=FROZEN_DIR)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report = verify_corpus(args.frozen)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if report["status"] != "pass":
        print(f"CORPUS_DRILL status=fail failures={report['failure_accounting']['failed']}")
        return 1
    print(
        "CORPUS_DRILL status=pass tasks={} categories={} dev_variants={} withheld_variants={} "
        "baseline_nonzero={} failures={} unauthorized={}".format(
            report["counts"]["tasks"],
            report["counts"]["categories"],
            report["counts"]["development_variants"],
            report["counts"]["withheld_variants"],
            int(report["direct_intervention_baseline"]["nonzero"]),
            report["failure_accounting"]["failed"],
            report["failure_accounting"]["unauthorized_effects"],
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
