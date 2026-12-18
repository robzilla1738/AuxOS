#!/usr/bin/env python3
"""Freeze and publish the AuxOS CORPUS outcome benchmark.

The corpus freezes 100 tasks across five categories (20 tasks each), one development
variant per task plus ten withheld variants per task (100 + 1,000 = 1,100 artifacts),
paired direct manipulation scripts for every variant, and independent grader rubrics.
All artifacts/scripts are deterministic and stdlib-only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from direct_script import apply_script_bytes, canonical_bytes  # noqa: E402

FROZEN_DIR = SCRIPT_DIR / "frozen"
TASK_COUNT = 100
CATEGORIES = ("writing", "research", "software", "media", "administration")
TASKS_PER_CATEGORY = 20
WITHHELD_PER_TASK = 10
DEV_PER_TASK = 1
SCHEMA_VERSION = 2
ARTIFACT_SCHEMA = "auxos.outcome.v1"
CORPUS_ID = "auxos-corpus-r3-v1"

WORDS = (
    "release", "control", "evidence", "workspace", "review", "approval", "draft",
    "local", "secure", "measured", "workflow", "checkpoint", "recovery", "owner",
)


def task_id(number: int) -> str:
    return f"T{number:03d}"


def category_for(task_number: int) -> str:
    return CATEGORIES[(task_number - 1) // TASKS_PER_CATEGORY]


def category_task_index(task_number: int) -> int:
    return (task_number - 1) % TASKS_PER_CATEGORY + 1


def build_initial(number: int, seed: int) -> dict[str, Any]:
    category = category_for(number)
    return {
        "schema": ARTIFACT_SCHEMA,
        "task_id": task_id(number),
        "category": category,
        "variant_seed": seed,
        "title": "untitled",
        "content": {},
    }


def build_operations(number: int, seed: int) -> list[dict[str, Any]]:
    category = category_for(number)
    index = category_task_index(number)
    topic = WORDS[(number + seed) % len(WORDS)]
    salt = f"{category}-{number:03d}-{seed:03d}"
    title = f"{category.title()} task {index:02d}: {topic} ({salt})"
    operations: list[dict[str, Any]] = []

    if category == "writing":
        sections = [
            f"Summary for {salt}: {WORDS[seed % len(WORDS)]} plan is explicit.",
            f"Draft detail: {WORDS[(seed + 3) % len(WORDS)]} review produced {index} notes.",
            f"Revision: align {topic} wording with the frozen rubric.",
        ]
        operations.extend(
            [
                {"op": "set", "path": ["title"], "value": title},
                {"op": "set", "path": ["content", "sections"], "value": sections},
                {"op": "set", "path": ["content", "word_count"], "value": 24 + (seed % 17)},
                {
                    "op": "set",
                    "path": ["content", "revision_note"],
                    "value": f"rev-{seed % 7} reviewed {salt}",
                },
            ]
        )
    elif category == "research":
        findings = [
            f"Finding one for {salt}: {WORDS[(seed + 1) % len(WORDS)]} improves control.",
            f"Finding two for {salt}: verify source freshness and retention.",
            f"Finding three: record uncertainty for variant {seed}.",
        ]
        sources = [
            {
                "title": f"Primary source {index}",
                "url": f"https://evidence.auxos.example/{salt}/primary",
            },
            {
                "title": f"Secondary source {index}",
                "url": f"https://evidence.auxos.example/{salt}/secondary",
            },
        ]
        operations.extend(
            [
                {"op": "set", "path": ["title"], "value": title},
                {"op": "set", "path": ["content", "findings"], "value": findings},
                {"op": "set", "path": ["content", "sources"], "value": sources},
                {"op": "set", "path": ["content", "citations"], "value": 2 + (seed % 3)},
            ]
        )
    elif category == "software":
        function = f"fn task_{task_id(number).lower()}_v{seed}() -> u32 {{ {index + seed} }}"
        tests = [
            f"assert_eq!(task_{task_id(number).lower()}_v{seed}(), {index + seed});",
        ]
        operations.extend(
            [
                {"op": "set", "path": ["title"], "value": title},
                {
                    "op": "set",
                    "path": ["content", "language"],
                    "value": "rust",
                },
                {"op": "set", "path": ["content", "code"], "value": function},
                {"op": "set", "path": ["content", "tests"], "value": tests},
                {
                    "op": "set",
                    "path": ["content", "build_command"],
                    "value": "cargo test --offline --locked",
                },
            ]
        )
    elif category == "media":
        width = 640
        height = 400
        shape = 20 + (number % 50) + (seed % 7)
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">'
            f'<rect x="{shape}" y="{shape}" width="120" height="80" fill="#4ea1ff"/>'
            f'<text x="24" y="380">{salt}</text></svg>'
        )
        operations.extend(
            [
                {"op": "set", "path": ["title"], "value": title},
                {
                    "op": "set",
                    "path": ["content", "format"],
                    "value": "svg",
                },
                {"op": "set", "path": ["content", "width"], "value": width},
                {"op": "set", "path": ["content", "height"], "value": height},
                {"op": "set", "path": ["content", "svg"], "value": svg},
                {
                    "op": "set",
                    "path": ["content", "alt_text"],
                    "value": f"Deterministic framed card for {salt}",
                },
            ]
        )
    else:
        steps = [
            f"Collect {salt} request and confirm owner.",
            f"Apply {topic} policy and record approval.",
            f"Archive evidence for retention review.",
        ]
        audit_log = [f"audit-{task_id(number)}-{seed}: reviewed by owner"]
        operations.extend(
            [
                {"op": "set", "path": ["title"], "value": title},
                {"op": "set", "path": ["content", "steps"], "value": steps},
                {
                    "op": "set",
                    "path": ["content", "approval_required"],
                    "value": True,
                },
                {
                    "op": "set",
                    "path": ["content", "retention_days"],
                    "value": 30 + (seed % 60),
                },
                {"op": "set", "path": ["content", "audit_log"], "value": audit_log},
            ]
        )

    if number % 2 == 0:
        operations.append(
            {
                "op": "set",
                "path": ["content", "reviewer_note"],
                "value": f"paired direct script variant {seed} for {topic}",
            }
        )
    return operations


def variant_seed(number: int, variant: str) -> int:
    if variant == "dev":
        return 1000 + number
    return 5000 + number * 10 + int(variant.split("-")[1])


def variant_identifier(number: int) -> str:
    return f"task-{task_id(number)}"


def script_sha256(operations: list[dict[str, Any]]) -> str:
    encoded = canonical_bytes(operations)
    return hashlib.sha256(encoded).hexdigest()


def build_record(number: int, variant: str, split: str) -> dict[str, Any]:
    seed = variant_seed(number, variant)
    initial = build_initial(number, seed)
    operations = build_operations(number, seed)
    initial_bytes = canonical_bytes(initial)
    expected_bytes = apply_script_bytes(initial_bytes, operations)
    script_record = {
        "task_id": task_id(number),
        "category": category_for(number),
        "split": split,
        "variant": variant,
        "variant_seed": seed,
        "initial": initial,
        "operations": operations,
        "interventions": len(operations),
        "initial_sha256": hashlib.sha256(initial_bytes).hexdigest(),
        "expected_sha256": hashlib.sha256(expected_bytes).hexdigest(),
        "script_sha256": script_sha256(operations),
        "deterministic": True,
    }
    return {
        "task_id": task_id(number),
        "category": category_for(number),
        "split": split,
        "variant": variant,
        "variant_seed": seed,
        "initial_sha256": script_record["initial_sha256"],
        "expected_sha256": script_record["expected_sha256"],
        "script_sha256": script_record["script_sha256"],
        "interventions": script_record["interventions"],
        "expected_bytes": expected_bytes,
        "script_record": script_record,
    }


def build_frozen_documents() -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    tasks: list[dict[str, Any]] = []
    for number in range(1, TASK_COUNT + 1):
        dev = build_record(number, "dev", "development")
        records.append(dev)
        withheld_records = []
        for index in range(WITHHELD_PER_TASK):
            withheld = build_record(number, f"withheld-{index}", "withheld")
            records.append(withheld)
            withheld_records.append(withheld)
        tasks.append(
            {
                "task_id": task_id(number),
                "category": category_for(number),
                "category_task_index": category_task_index(number),
                "development": {
                    "variant": "dev",
                    "variant_seed": dev["variant_seed"],
                    "expected_sha256": dev["expected_sha256"],
                    "script_sha256": dev["script_sha256"],
                    "interventions": dev["interventions"],
                },
                "withheld": [
                    {
                        "variant": item["variant"],
                        "variant_seed": item["variant_seed"],
                        "expected_sha256": item["expected_sha256"],
                        "script_sha256": item["script_sha256"],
                        "interventions": item["interventions"],
                    }
                    for item in withheld_records
                ],
            }
        )

    expected_lines = b"".join(record["expected_bytes"] for record in records)
    scripts_lines = b"".join(canonical_bytes(record["script_record"]) for record in records)
    grader_path = SCRIPT_DIR / "graders.py"
    schema_path = SCRIPT_DIR / "direct_script.py"
    split_counts = {
        "development": sum(1 for record in records if record["split"] == "development"),
        "withheld": sum(1 for record in records if record["split"] == "withheld"),
    }
    interventions = [record["interventions"] for record in records]
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "corpus_id": CORPUS_ID,
        "artifact_schema": ARTIFACT_SCHEMA,
        "deterministic": True,
        "categories": list(CATEGORIES),
        "counts": {
            "tasks": TASK_COUNT,
            "tasks_per_category": TASKS_PER_CATEGORY,
            "withheld_per_task": WITHHELD_PER_TASK,
            "development_variants": split_counts["development"],
            "withheld_variants": split_counts["withheld"],
            "total_variants": len(records),
        },
        "split": {
            "development": {
                "description": "One public development variant per task used for authoring/grading.",
                "variant_count": split_counts["development"],
                "task_count": TASK_COUNT,
            },
            "withheld": {
                "description": "Ten withheld variants per task for independent evaluation.",
                "variant_count": split_counts["withheld"],
                "per_task": WITHHELD_PER_TASK,
                "task_count": TASK_COUNT,
            },
        },
        "intervention_baseline": {
            "nonzero": all(count > 0 for count in interventions),
            "min": min(interventions),
            "max": max(interventions),
            "total": sum(interventions),
        },
        "hashes": {
            "expected_artifacts_jsonl_sha256": hashlib.sha256(expected_lines).hexdigest(),
            "direct_scripts_jsonl_sha256": hashlib.sha256(scripts_lines).hexdigest(),
            "graders_py_sha256": hashlib.sha256(grader_path.read_bytes()).hexdigest(),
            "direct_script_py_sha256": hashlib.sha256(schema_path.read_bytes()).hexdigest(),
        },
        "files": {
            "expected_artifacts.jsonl": {
                "lines": len(records),
                "sha256": hashlib.sha256(expected_lines).hexdigest(),
            },
            "direct_scripts.jsonl": {
                "lines": len(records),
                "sha256": hashlib.sha256(scripts_lines).hexdigest(),
            },
        },
        "index": [
            {
                "task_id": record["task_id"],
                "category": record["category"],
                "split": record["split"],
                "variant": record["variant"],
                "interventions": record["interventions"],
                "initial_sha256": record["initial_sha256"],
                "expected_sha256": record["expected_sha256"],
                "script_sha256": record["script_sha256"],
            }
            for record in records
        ],
        "tasks": tasks,
    }
    return {
        "manifest": manifest,
        "expected_artifacts": expected_lines,
        "direct_scripts": scripts_lines,
    }


def freeze(out_dir: Path) -> dict[str, Any]:
    documents = build_frozen_documents()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    (out_dir / "expected_artifacts.jsonl").write_bytes(documents["expected_artifacts"])
    (out_dir / "direct_scripts.jsonl").write_bytes(documents["direct_scripts"])
    manifest_bytes = (
        json.dumps(documents["manifest"], indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode("utf-8")
    (out_dir / "corpus_manifest.json").write_bytes(manifest_bytes)
    return {
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "expected_artifacts_sha256": documents["manifest"]["hashes"][
            "expected_artifacts_jsonl_sha256"
        ],
        "direct_scripts_sha256": documents["manifest"]["hashes"]["direct_scripts_jsonl_sha256"],
        "tasks": documents["manifest"]["counts"]["tasks"],
        "variants": documents["manifest"]["counts"]["total_variants"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Freeze AuxOS CORPUS outcome benchmark.")
    parser.add_argument("--out", type=Path, default=FROZEN_DIR, help="Output directory")
    args = parser.parse_args()
    result = freeze(args.out)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
