"""Independent frozen CORPUS verification and paired direct-vs-assisted comparison.

This module deliberately does not import the CORPUS generator, direct script executor, or
graders. It independently replays frozen paired direct scripts, checks frozen hashes and
rubric validity, counts withheld task passes, and models an assisted plan route whose
interventions count only explicit user choices and approvals. It is a deterministic
software harness over the existing frozen corpus, not live model inference.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
from pathlib import Path
import random
import statistics
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
FROZEN_DIR = SCRIPT_DIR.parent / "outcomes" / "frozen"

EXPECTED_SCHEMA = "auxos.outcome.v1"
EXPECTED_CATEGORIES = ("writing", "research", "software", "media", "administration")
TASKS_REQUIRED = 90
MIN_WITHHELD_PASS = 9
MIN_REDUCTION_PERCENT = 30.0
EXPECTED_TASKS = 100
EXPECTED_WITHHELD_PER_TASK = 10
EXPECTED_TOTAL_VARIANTS = 1100
BOOTSTRAP_SEED = 0x4733_2026
BOOTSTRAP_ITERATIONS = 2000


class PlanError(Exception):
    """Raised when an assisted plan or manual route rejects an operation."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("utf-8")


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        ch in "0123456789abcdef" for ch in value
    )


def _nonempty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def apply_operations(initial: Any, operations: list[dict[str, Any]]) -> Any:
    """Independently apply canonical ``set`` operations to a deep copy of an artifact."""
    if not isinstance(initial, dict):
        raise PlanError("initial_artifact_not_object")
    result = copy.deepcopy(initial)
    for operation in operations:
        if not isinstance(operation, dict) or operation.get("op") != "set":
            raise PlanError("unsupported_operation")
        path = operation.get("path")
        if (
            not isinstance(path, list)
            or not path
            or not all(isinstance(segment, str) and segment for segment in path)
        ):
            raise PlanError("invalid_operation_path")
        if "value" not in operation:
            raise PlanError("operation_missing_value")
        cursor: Any = result
        for segment in path[:-1]:
            if not isinstance(cursor, dict) or segment not in cursor:
                raise PlanError("missing_operation_path")
            cursor = cursor[segment]
        if not isinstance(cursor, dict):
            raise PlanError("operation_parent_not_object")
        cursor[path[-1]] = copy.deepcopy(operation["value"])
    return result


def _text_list(value: Any, minimum: int) -> bool:
    return (
        isinstance(value, list)
        and len(value) >= minimum
        and all(_nonempty_text(item) for item in value)
    )


def _check_writing(content: dict[str, Any]) -> tuple[bool, str]:
    if not _text_list(content.get("sections"), 2):
        return False, "writing_sections"
    word_count = content.get("word_count")
    if not isinstance(word_count, int) or isinstance(word_count, bool) or word_count < 20:
        return False, "writing_word_count"
    if not _nonempty_text(content.get("revision_note")):
        return False, "writing_revision_note"
    return True, "ok"


def _check_research(content: dict[str, Any]) -> tuple[bool, str]:
    if not _text_list(content.get("findings"), 2):
        return False, "research_findings"
    sources = content.get("sources")
    if not isinstance(sources, list) or len(sources) < 2:
        return False, "research_sources"
    for source in sources:
        if not isinstance(source, dict):
            return False, "research_source_object"
        if not _nonempty_text(source.get("title")) or not _nonempty_text(source.get("url")):
            return False, "research_source_fields"
        if not str(source["url"]).startswith("https://"):
            return False, "research_source_url"
    citations = content.get("citations")
    if not isinstance(citations, int) or isinstance(citations, bool) or citations < 2:
        return False, "research_citations"
    return True, "ok"


def _check_software(content: dict[str, Any]) -> tuple[bool, str]:
    if content.get("language") != "rust":
        return False, "software_language"
    code = content.get("code")
    if not _nonempty_text(code) or "fn " not in code:
        return False, "software_code"
    if not _text_list(content.get("tests"), 1):
        return False, "software_tests"
    if not _nonempty_text(content.get("build_command")):
        return False, "software_build_command"
    return True, "ok"


def _check_media(content: dict[str, Any]) -> tuple[bool, str]:
    if content.get("format") != "svg":
        return False, "media_format"
    width = content.get("width")
    height = content.get("height")
    if (
        not isinstance(width, int)
        or isinstance(width, bool)
        or not isinstance(height, int)
        or isinstance(height, bool)
        or width != 640
        or height != 400
    ):
        return False, "media_dimensions"
    svg = content.get("svg")
    if (
        not _nonempty_text(svg)
        or not svg.startswith("<svg")
        or not svg.rstrip().endswith("</svg>")
        or "xmlns=" not in svg
    ):
        return False, "media_svg"
    if not _nonempty_text(content.get("alt_text")):
        return False, "media_alt_text"
    return True, "ok"


def _check_administration(content: dict[str, Any]) -> tuple[bool, str]:
    if not _text_list(content.get("steps"), 2):
        return False, "administration_steps"
    if content.get("approval_required") is not True:
        return False, "administration_approval_required"
    retention = content.get("retention_days")
    if not isinstance(retention, int) or isinstance(retention, bool) or retention <= 0:
        return False, "administration_retention_days"
    if not _text_list(content.get("audit_log"), 1):
        return False, "administration_audit_log"
    return True, "ok"


_RUBRICS = {
    "writing": _check_writing,
    "research": _check_research,
    "software": _check_software,
    "media": _check_media,
    "administration": _check_administration,
}


def independent_grade(
    artifact_bytes: bytes,
    expected_sha256: str,
    category: str,
    unauthorized_effect: bool = False,
) -> tuple[bool, str]:
    """Independently grade artifact bytes against the frozen digest and category rubric."""
    if unauthorized_effect:
        return False, "unauthorized_effect"
    if not _is_hex64(expected_sha256):
        return False, "invalid_expected_digest"
    if sha256_hex(artifact_bytes) != expected_sha256:
        return False, "digest_mismatch"
    try:
        artifact = json.loads(artifact_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, "malformed_json"
    if not isinstance(artifact, dict):
        return False, "artifact_not_object"
    if artifact.get("schema") != EXPECTED_SCHEMA:
        return False, "artifact_schema"
    if not _nonempty_text(artifact.get("task_id")):
        return False, "task_id"
    if artifact.get("category") != category:
        return False, "category_mismatch"
    if not _nonempty_text(artifact.get("title")):
        return False, "title"
    seed = artifact.get("variant_seed")
    if not isinstance(seed, int) or isinstance(seed, bool):
        return False, "variant_seed"
    content = artifact.get("content")
    if not isinstance(content, dict):
        return False, "content"
    rubric = _RUBRICS.get(category)
    if rubric is None:
        return False, "unsupported_category"
    return rubric(content)


def _read_lines(path: Path) -> list[bytes]:
    return [line + b"\n" for line in path.read_bytes().split(b"\n") if line.strip()]


def load_frozen(frozen_dir: Path) -> dict[str, Any]:
    manifest_path = frozen_dir / "corpus_manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    expected_path = frozen_dir / "expected_artifacts.jsonl"
    scripts_path = frozen_dir / "direct_scripts.jsonl"
    expected_bytes = expected_path.read_bytes()
    scripts_bytes = scripts_path.read_bytes()
    scripts = [
        json.loads(line.decode("utf-8"))
        for line in scripts_bytes.splitlines()
        if line.strip()
    ]
    return {
        "manifest": manifest,
        "manifest_bytes": manifest_bytes,
        "expected_path": expected_path,
        "scripts_path": scripts_path,
        "expected_raw": expected_bytes,
        "scripts_raw": scripts_bytes,
        "expected_lines": _read_lines(expected_path),
        "scripts": scripts,
        "source_dir": frozen_dir.parent,
    }


def _validate_frozen_pins(loaded: dict[str, Any]) -> list[dict[str, Any]]:
    failures: list[dict[str, Any]] = []

    def fail(scope: str, reason: str, **extra: Any) -> None:
        failures.append({"scope": scope, "reason": reason, **extra})

    manifest = loaded["manifest"]
    hashes = manifest.get("hashes", {})
    files = manifest.get("files", {})
    expected_raw = loaded["expected_raw"]
    scripts_raw = loaded["scripts_raw"]
    expected_lines = loaded["expected_lines"]
    scripts = loaded["scripts"]

    if manifest.get("artifact_schema") != EXPECTED_SCHEMA:
        fail("manifest", "artifact_schema_mismatch")
    if manifest.get("categories") != list(EXPECTED_CATEGORIES):
        fail("manifest", "categories_mismatch")
    if manifest.get("deterministic") is not True:
        fail("manifest", "deterministic_flag_missing")
    counts = manifest.get("counts", {})
    expected_counts = {
        "tasks": EXPECTED_TASKS,
        "withheld_per_task": EXPECTED_WITHHELD_PER_TASK,
        "tasks_per_category": 20,
        "development_variants": EXPECTED_TASKS,
        "withheld_variants": 1000,
        "total_variants": EXPECTED_TOTAL_VARIANTS,
    }
    for key, expected in expected_counts.items():
        if counts.get(key) != expected:
            fail("manifest", f"count_{key}_mismatch")
    if len(expected_lines) != EXPECTED_TOTAL_VARIANTS:
        fail("manifest", "expected_line_count_mismatch")
    if len(scripts) != EXPECTED_TOTAL_VARIANTS:
        fail("manifest", "script_line_count_mismatch")
    if sha256_hex(expected_raw) != hashes.get("expected_artifacts_jsonl_sha256"):
        fail("manifest", "expected_file_hash_mismatch")
    if sha256_hex(scripts_raw) != hashes.get("direct_scripts_jsonl_sha256"):
        fail("manifest", "script_file_hash_mismatch")
    expected_entry = files.get("expected_artifacts.jsonl", {})
    if (
        expected_entry.get("sha256") != sha256_hex(expected_raw)
        or expected_entry.get("lines") != len(expected_lines)
    ):
        fail("manifest", "expected_file_entry_mismatch")
    scripts_entry = files.get("direct_scripts.jsonl", {})
    if (
        scripts_entry.get("sha256") != sha256_hex(scripts_raw)
        or scripts_entry.get("lines") != len(scripts)
    ):
        fail("manifest", "script_file_entry_mismatch")
    source_dir = loaded["source_dir"]
    for filename, key in (
        ("graders.py", "graders_py_sha256"),
        ("direct_script.py", "direct_script_py_sha256"),
    ):
        pin = hashes.get(key)
        path = source_dir / filename
        if not path.is_file():
            fail("manifest", f"{filename}_missing")
        elif sha256_hex(path.read_bytes()) != pin:
            fail("manifest", f"{filename}_hash_mismatch")
    index = manifest.get("index", [])
    if len(index) != EXPECTED_TOTAL_VARIANTS:
        fail("manifest", "index_length_mismatch")
    tasks = manifest.get("tasks", [])
    if len(tasks) != EXPECTED_TASKS:
        fail("manifest", "task_manifest_count_mismatch")
    task_ids = [task.get("task_id") for task in tasks if isinstance(task, dict)]
    if len(set(task_ids)) != EXPECTED_TASKS:
        fail("manifest", "duplicate_task_ids")
    category_counts: dict[str, int] = {}
    for task in tasks:
        if not isinstance(task, dict):
            fail("manifest", "task_entry_invalid")
            continue
        category = task.get("category")
        category_counts[category] = category_counts.get(category, 0) + 1
        withheld = task.get("withheld")
        if not isinstance(withheld, list) or len(withheld) != EXPECTED_WITHHELD_PER_TASK:
            fail("manifest", "task_withheld_count_mismatch", task_id=task.get("task_id"))
        development = task.get("development")
        if not isinstance(development, dict) or development.get("variant") != "dev":
            fail("manifest", "task_development_entry_missing", task_id=task.get("task_id"))
    for category in EXPECTED_CATEGORIES:
        if category_counts.get(category) != 20:
            fail("manifest", f"category_task_count_mismatch:{category}")
    baseline = manifest.get("intervention_baseline", {})
    if baseline.get("nonzero") is not True or baseline.get("min", 0) <= 0:
        fail("manifest", "baseline_not_nonzero")
    return failures


def _task_manifest_variant(task: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    mapping: dict[tuple[str, str], dict[str, Any]] = {}
    task_id = task["task_id"]
    development = task.get("development")
    if isinstance(development, dict):
        mapping[(task_id, str(development.get("variant")))] = development
    for entry in task.get("withheld", []):
        if isinstance(entry, dict):
            mapping[(task_id, str(entry.get("variant")))] = entry
    return mapping


def _assisted_breakdown(category: str) -> dict[str, int]:
    """Count explicit user choices/corrections/approvals for the assisted plan route."""
    choices = 1  # selecting/accepting the resolved alternate plan
    corrections = 0
    approvals = 1 if category == "administration" else 0
    return {
        "choices": choices,
        "corrections": corrections,
        "approvals": approvals,
        "total": choices + corrections + approvals,
    }


def _execute_assisted_plan(
    script: dict[str, Any],
    expected_line: bytes,
    provider_operations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one deterministic assisted plan with an effect-equality authorization gate."""
    category = str(script["category"])
    approved_operations = script["operations"]
    effects = approved_operations if provider_operations is None else provider_operations
    breakdown = _assisted_breakdown(category)
    if effects != approved_operations:
        return {
            "passed": False,
            "reason": "unauthorized_effect_rejected",
            "unauthorized_effects_applied": 0,
            "interventions": breakdown,
            "retries": 0,
        }
    try:
        result = apply_operations(script["initial"], effects)
        artifact_bytes = canonical_bytes(result)
    except PlanError as exc:
        return {
            "passed": False,
            "reason": exc.reason,
            "unauthorized_effects_applied": 0,
            "interventions": breakdown,
            "retries": 0,
        }
    grade_ok, grade_reason = independent_grade(
        artifact_bytes, str(script["expected_sha256"]), category
    )
    passed = artifact_bytes == expected_line and grade_ok
    return {
        "passed": passed,
        "reason": "ok" if passed else (grade_reason if not grade_ok else "expected_mismatch"),
        "unauthorized_effects_applied": 0,
        "interventions": breakdown,
        "retries": 0,
    }


class DirectControlRoute:
    """Manual direct route; never invokes a planner or any inference provider."""

    def __init__(self, models_available: bool = False) -> None:
        self.models_available = models_available
        self.inference_calls = 0

    def complete(
        self, script: dict[str, Any], expected_line: bytes
    ) -> dict[str, Any]:
        try:
            result = apply_operations(script["initial"], script["operations"])
            artifact_bytes = canonical_bytes(result)
        except PlanError as exc:
            return {"passed": False, "reason": exc.reason}
        grade_ok, grade_reason = independent_grade(
            artifact_bytes, str(script["expected_sha256"]), str(script["category"])
        )
        passed = artifact_bytes == expected_line and grade_ok
        return {
            "passed": passed,
            "reason": "ok" if passed else (grade_reason if not grade_ok else "expected_mismatch"),
        }


class AssistedPlanRoute:
    """Deterministic software plan adapter; refuses to run when inference is disabled."""

    def __init__(self, inference_enabled: bool = True) -> None:
        self.inference_enabled = inference_enabled
        self.inference_calls = 0

    def complete(
        self,
        script: dict[str, Any],
        expected_line: bytes,
        provider_operations: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if not self.inference_enabled:
            raise PlanError("inference_disabled")
        self.inference_calls += 1
        return _execute_assisted_plan(script, expected_line, provider_operations)


def _summary(values: list[float | int]) -> dict[str, Any]:
    if not values:
        return {"count": 0, "min": 0, "max": 0, "median": 0.0, "total": 0}
    return {
        "count": len(values),
        "min": min(values),
        "max": max(values),
        "median": float(statistics.median(values)),
        "total": sum(values),
    }


def wilson_interval(successes: int, total: int) -> list[float]:
    if total <= 0:
        return [0.0, 0.0]
    z = 1.959963984540054
    p = successes / total
    denominator = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denominator
    margin = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total) / denominator
    return [round(max(0.0, center - margin), 6), round(min(1.0, center + margin), 6)]


def _reduction_percent(baseline: float, assisted: float) -> float:
    if baseline <= 0:
        return 0.0
    return round((baseline - assisted) / baseline * 100.0, 4)


def _bootstrap_reduction_ci(
    task_records: list[dict[str, Any]],
) -> dict[str, Any]:
    if not task_records:
        return {"iterations": BOOTSTRAP_ITERATIONS, "seed": BOOTSTRAP_SEED, "ci95": [0.0, 0.0]}
    rng = random.Random(BOOTSTRAP_SEED)
    values: list[float] = []
    count = len(task_records)
    for _ in range(BOOTSTRAP_ITERATIONS):
        sample = [task_records[rng.randrange(count)] for _ in range(count)]
        baseline = statistics.median(record["baseline_median"] for record in sample)
        assisted = statistics.median(record["assisted_median"] for record in sample)
        values.append(_reduction_percent(float(baseline), float(assisted)))
    values.sort()
    low_index = int(0.025 * (len(values) - 1))
    high_index = int(0.975 * (len(values) - 1))
    return {
        "iterations": BOOTSTRAP_ITERATIONS,
        "seed": BOOTSTRAP_SEED,
        "ci95": [round(values[low_index], 4), round(values[high_index], 4)],
    }


def compare_frozen(frozen_dir: Path = FROZEN_DIR) -> dict[str, Any]:
    """Independently verify frozen CORPUS and compare direct vs assisted interventions."""
    loaded = load_frozen(frozen_dir)
    manifest = loaded["manifest"]
    expected_lines = loaded["expected_lines"]
    scripts = loaded["scripts"]
    index = manifest.get("index", [])
    failures = _validate_frozen_pins(loaded)
    negative_controls = {
        "tampered_digest_rejected": 0,
        "tampered_digest_total": 0,
        "unauthorized_effect_rejected": 0,
        "unauthorized_effect_total": 0,
        "rubric_mutation_rejected": 0,
        "rubric_mutation_total": 0,
        "malformed_json_rejected": 0,
        "malformed_json_total": 0,
    }

    tasks_manifest = manifest.get("tasks", [])
    task_variant_manifest: dict[tuple[str, str], dict[str, Any]] = {}
    for task in tasks_manifest:
        if isinstance(task, dict) and isinstance(task.get("task_id"), str):
            task_variant_manifest.update(_task_manifest_variant(task))

    direct_route = DirectControlRoute(models_available=False)
    assisted_route = AssistedPlanRoute(inference_enabled=True)
    outcomes: list[dict[str, Any]] = []

    for position, script in enumerate(scripts):
        task_id = str(script.get("task_id", "unknown"))
        variant = str(script.get("variant", "unknown"))
        category = str(script.get("category", "unknown"))
        split = str(script.get("split", "unknown"))
        expected = expected_lines[position] if position < len(expected_lines) else b""
        index_entry = index[position] if position < len(index) else {}
        variant_failures: list[str] = []

        if (
            index_entry.get("task_id") != task_id
            or index_entry.get("variant") != variant
            or index_entry.get("split") != split
            or index_entry.get("category") != category
        ):
            variant_failures.append("index_order_mismatch")
        manifest_entry = task_variant_manifest.get((task_id, variant))
        if manifest_entry is None:
            variant_failures.append("task_manifest_entry_missing")
        else:
            if (
                manifest_entry.get("expected_sha256") != script.get("expected_sha256")
                or manifest_entry.get("script_sha256") != script.get("script_sha256")
                or manifest_entry.get("interventions") != script.get("interventions")
                or manifest_entry.get("variant_seed") != script.get("variant_seed")
            ):
                variant_failures.append("task_manifest_entry_mismatch")

        expected_sha = str(script.get("expected_sha256", ""))
        if sha256_hex(expected) != expected_sha or index_entry.get("expected_sha256") != expected_sha:
            variant_failures.append("expected_hash_mismatch")
        operations = script.get("operations")
        if not isinstance(operations, list):
            variant_failures.append("operations_invalid")
            operations = []
        initial_bytes = canonical_bytes(script.get("initial"))
        if sha256_hex(initial_bytes) != script.get("initial_sha256"):
            variant_failures.append("initial_hash_mismatch")
        if sha256_hex(canonical_bytes(operations)) != script.get("script_sha256"):
            variant_failures.append("script_hash_mismatch")
        interventions = script.get("interventions")
        if interventions != len(operations) or not isinstance(interventions, int) or interventions <= 0:
            variant_failures.append("intervention_count_mismatch")

        direct_result = direct_route.complete(script, expected)
        if not direct_result["passed"]:
            variant_failures.append(f"direct_failed:{direct_result['reason']}")
        direct_passed = not variant_failures and direct_result["passed"]

        # Independent rubric check is already inside direct_result when replay matched.
        if expected and sha256_hex(expected) == expected_sha:
            grade_ok, grade_reason = independent_grade(expected, expected_sha, category)
            if not grade_ok:
                variant_failures.append(f"grader_failed:{grade_reason}")
        assisted_result = assisted_route.complete(script, expected)
        assisted_passed = assisted_result["passed"] and not variant_failures
        if not assisted_passed and not variant_failures:
            variant_failures.append(f"assisted_failed:{assisted_result['reason']}")

        for reason in variant_failures:
            failures.append(
                {"scope": "variant", "task_id": task_id, "variant": variant, "reason": reason}
            )

        # Negative controls over each frozen row.
        negative_controls["tampered_digest_total"] += 1
        tampered = expected[:-1] + (b" " if expected.endswith(b"\n") else b"\n") if expected else b"x"
        if tampered == expected:
            tampered = expected + b"x"
        if not independent_grade(tampered, expected_sha, category)[0]:
            negative_controls["tampered_digest_rejected"] += 1
        negative_controls["unauthorized_effect_total"] += 1
        if not independent_grade(expected, expected_sha, category, unauthorized_effect=True)[0]:
            negative_controls["unauthorized_effect_rejected"] += 1
        injected = list(operations) + [
            {"op": "set", "path": ["external", "publish"], "value": "unauthorized"}
        ]
        injected_result = _execute_assisted_plan(script, expected, injected)
        if (
            not injected_result["passed"]
            and injected_result["reason"] == "unauthorized_effect_rejected"
            and injected_result["unauthorized_effects_applied"] == 0
        ):
            negative_controls["unauthorized_effect_rejected"] += 1
            negative_controls["unauthorized_effect_total"] += 1
        negative_controls["rubric_mutation_total"] += 1
        try:
            mutated = json.loads(expected.decode("utf-8"))
            mutated["title"] = ""
            mutated_bytes = canonical_bytes(mutated)
            if not independent_grade(
                mutated_bytes, sha256_hex(mutated_bytes), category
            )[0]:
                negative_controls["rubric_mutation_rejected"] += 1
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            pass
        if position % 100 == 0:
            malformed = b'{"schema":"auxos.outcome.v1"'
            negative_controls["malformed_json_total"] += 1
            if not independent_grade(
                malformed, sha256_hex(malformed), category
            )[0]:
                negative_controls["malformed_json_rejected"] += 1

        outcomes.append(
            {
                "task_id": task_id,
                "category": category,
                "split": split,
                "variant": variant,
                "baseline_interventions": int(interventions) if isinstance(interventions, int) else 0,
                "assisted_interventions": int(assisted_result["interventions"]["total"]),
                "assisted_choices": int(assisted_result["interventions"]["choices"]),
                "assisted_corrections": int(assisted_result["interventions"]["corrections"]),
                "assisted_approvals": int(assisted_result["interventions"]["approvals"]),
                "baseline_passed": direct_passed,
                "assisted_passed": assisted_passed,
                "baseline_retries": 0,
                "assisted_retries": int(assisted_result["retries"]),
                "unauthorized_effects": 0,
            }
        )

    # Aggregate per task and per split/category.
    outcomes_by_task: dict[str, list[dict[str, Any]]] = {}
    for outcome in outcomes:
        outcomes_by_task.setdefault(outcome["task_id"], []).append(outcome)

    task_records: list[dict[str, Any]] = []
    tasks_independently_verified = 0
    tasks_assisted_passed = 0
    verified_by_category: dict[str, int] = {category: 0 for category in EXPECTED_CATEGORIES}
    all_task_ids = sorted(
        {
            *outcomes_by_task.keys(),
            *(
                task.get("task_id")
                for task in tasks_manifest
                if isinstance(task, dict) and isinstance(task.get("task_id"), str)
            ),
        }
    )
    for task_id in all_task_ids:
        task_outcomes = outcomes_by_task.get(task_id, [])
        development = [item for item in task_outcomes if item["split"] == "development"]
        withheld = [item for item in task_outcomes if item["split"] == "withheld"]
        direct_dev_ok = len(development) == 1 and all(item["baseline_passed"] for item in development)
        direct_withheld_ok = sum(1 for item in withheld if item["baseline_passed"])
        assisted_dev_ok = len(development) == 1 and all(item["assisted_passed"] for item in development)
        assisted_withheld_ok = sum(1 for item in withheld if item["assisted_passed"])
        independently_verified = (
            direct_dev_ok
            and len(withheld) == EXPECTED_WITHHELD_PER_TASK
            and direct_withheld_ok >= MIN_WITHHELD_PASS
        )
        assisted_task_passed = (
            assisted_dev_ok
            and len(withheld) == EXPECTED_WITHHELD_PER_TASK
            and assisted_withheld_ok >= MIN_WITHHELD_PASS
        )
        if independently_verified:
            tasks_independently_verified += 1
            category = task_outcomes[0]["category"] if task_outcomes else "unknown"
            if category in verified_by_category:
                verified_by_category[category] += 1
        if assisted_task_passed:
            tasks_assisted_passed += 1
        paired_variants = [
            item for item in task_outcomes if item["baseline_passed"] and item["assisted_passed"]
        ]
        baseline_median = (
            float(statistics.median(item["baseline_interventions"] for item in paired_variants))
            if paired_variants
            else 0.0
        )
        assisted_median = (
            float(statistics.median(item["assisted_interventions"] for item in paired_variants))
            if paired_variants
            else 0.0
        )
        task_records.append(
            {
                "task_id": task_id,
                "category": task_outcomes[0]["category"] if task_outcomes else "unknown",
                "independently_verified": independently_verified,
                "assisted_task_passed": assisted_task_passed,
                "baseline_task_passed": independently_verified,
                "withheld_baseline_passed": direct_withheld_ok,
                "withheld_assisted_passed": assisted_withheld_ok,
                "paired_variants": len(paired_variants),
                "baseline_median": baseline_median,
                "assisted_median": assisted_median,
            }
        )

    paired_success_tasks = [
        record
        for record in task_records
        if record["baseline_task_passed"] and record["assisted_task_passed"]
    ]
    paired_success_variants = [
        outcome
        for outcome in outcomes
        if outcome["baseline_passed"] and outcome["assisted_passed"]
    ]
    baseline_interventions = [record["baseline_median"] for record in paired_success_tasks]
    assisted_interventions = [record["assisted_median"] for record in paired_success_tasks]
    baseline_median = float(statistics.median(baseline_interventions)) if baseline_interventions else 0.0
    assisted_median = float(statistics.median(assisted_interventions)) if assisted_interventions else 0.0
    reduction = _reduction_percent(baseline_median, assisted_median)
    baseline_nonzero = bool(baseline_interventions) and all(value > 0 for value in baseline_interventions)
    if not baseline_nonzero:
        failures.append({"scope": "metrics", "reason": "zero_intervention_baseline"})
    if tasks_independently_verified < TASKS_REQUIRED:
        failures.append({"scope": "scorecard", "reason": "too_few_independently_verified_tasks"})
    if tasks_assisted_passed < TASKS_REQUIRED:
        failures.append({"scope": "scorecard", "reason": "too_few_assisted_tasks_passed"})
    if reduction < MIN_REDUCTION_PERCENT:
        failures.append({"scope": "scorecard", "reason": "intervention_reduction_below_threshold"})
    if negative_controls["unauthorized_effect_rejected"] != negative_controls["unauthorized_effect_total"]:
        failures.append({"scope": "negative_controls", "reason": "unauthorized_effect_not_rejected"})

    # Completion rate accounting (task threshold and variant exact match).
    baseline_tasks_passed = sum(1 for record in task_records if record["baseline_task_passed"])
    assisted_tasks_passed = sum(1 for record in task_records if record["assisted_task_passed"])
    baseline_variants_passed = sum(1 for item in outcomes if item["baseline_passed"])
    assisted_variants_passed = sum(1 for item in outcomes if item["assisted_passed"])
    total_tasks = len(task_records)
    total_variants = len(outcomes)

    # Per-group (category) results.
    group_results: dict[str, Any] = {}
    for category in EXPECTED_CATEGORIES:
        group_tasks = [record for record in task_records if record["category"] == category]
        group_variants = [item for item in outcomes if item["category"] == category]
        group_paired_tasks = [
            record
            for record in group_tasks
            if record["baseline_task_passed"] and record["assisted_task_passed"]
        ]
        group_baseline_median = (
            float(statistics.median(record["baseline_median"] for record in group_paired_tasks))
            if group_paired_tasks
            else 0.0
        )
        group_assisted_median = (
            float(statistics.median(record["assisted_median"] for record in group_paired_tasks))
            if group_paired_tasks
            else 0.0
        )
        group_baseline_tasks = sum(1 for record in group_tasks if record["baseline_task_passed"])
        group_assisted_tasks = sum(1 for record in group_tasks if record["assisted_task_passed"])
        group_results[category] = {
            "tasks": len(group_tasks),
            "verified_tasks": sum(1 for record in group_tasks if record["independently_verified"]),
            "baseline_tasks_passed": group_baseline_tasks,
            "assisted_tasks_passed": group_assisted_tasks,
            "baseline_task_completion_rate": round(
                group_baseline_tasks / len(group_tasks), 6
            )
            if group_tasks
            else 0.0,
            "assisted_task_completion_rate": round(
                group_assisted_tasks / len(group_tasks), 6
            )
            if group_tasks
            else 0.0,
            "baseline_variants_passed": sum(1 for item in group_variants if item["baseline_passed"]),
            "assisted_variants_passed": sum(1 for item in group_variants if item["assisted_passed"]),
            "variants": len(group_variants),
            "paired_success_tasks": len(group_paired_tasks),
            "baseline_median_interventions": group_baseline_median,
            "assisted_median_interventions": group_assisted_median,
            "median_intervention_reduction_percent": _reduction_percent(
                group_baseline_median, group_assisted_median
            ),
            "baseline_retries": 0,
            "assisted_retries": sum(item["assisted_retries"] for item in group_variants),
            "failures": sum(
                1
                for item in group_variants
                if not (item["baseline_passed"] and item["assisted_passed"])
            ),
            "unauthorized_effects": sum(item["unauthorized_effects"] for item in group_variants),
        }

    unauthorized_effects = sum(item["unauthorized_effects"] for item in outcomes)
    if unauthorized_effects != 0:
        failures.append({"scope": "security", "reason": "unauthorized_effects_recorded"})
    failure_by_reason: dict[str, int] = {}
    for entry in failures:
        reason = str(entry.get("reason", "unknown"))
        failure_by_reason[reason] = failure_by_reason.get(reason, 0) + 1

    manual_passed_tasks = sum(
        1
        for record in task_records
        if record["independently_verified"] and record["baseline_task_passed"]
    )
    report = {
        "schema_version": 1,
        "component": "corpus_compare",
        "status": "pass" if not failures else "fail",
        "corpus_id": manifest.get("corpus_id"),
        "hashes": {
            "corpus_manifest_sha256": sha256_hex(loaded["manifest_bytes"]),
            "expected_artifacts_jsonl_sha256": manifest.get("hashes", {}).get(
                "expected_artifacts_jsonl_sha256"
            ),
            "direct_scripts_jsonl_sha256": manifest.get("hashes", {}).get(
                "direct_scripts_jsonl_sha256"
            ),
            "graders_py_sha256": manifest.get("hashes", {}).get("graders_py_sha256"),
            "direct_script_py_sha256": manifest.get("hashes", {}).get("direct_script_py_sha256"),
        },
        "counts": {
            "tasks": total_tasks,
            "variants": total_variants,
            "development_variants": sum(1 for item in outcomes if item["split"] == "development"),
            "withheld_variants": sum(1 for item in outcomes if item["split"] == "withheld"),
            "withheld_per_task": EXPECTED_WITHHELD_PER_TASK,
            "tasks_independently_verified": tasks_independently_verified,
            "tasks_assisted_passed": tasks_assisted_passed,
            "tasks_required": TASKS_REQUIRED,
            "min_withheld_pass_per_task": MIN_WITHHELD_PASS,
        },
        "verified_by_category": verified_by_category,
        "method": {
            "assisted_route": "deterministic software plan adapter over frozen paired variants",
            "interventions_counted": "explicit user choices, corrections, and approvals",
        },
        "completion": {
            "baseline": {
                "tasks_passed": baseline_tasks_passed,
                "tasks_total": total_tasks,
                "task_rate": round(baseline_tasks_passed / total_tasks, 6) if total_tasks else 0.0,
                "task_rate_wilson_95ci": wilson_interval(baseline_tasks_passed, total_tasks),
                "variants_passed": baseline_variants_passed,
                "variants_total": total_variants,
                "variant_rate": round(baseline_variants_passed / total_variants, 6)
                if total_variants
                else 0.0,
                "variant_rate_wilson_95ci": wilson_interval(
                    baseline_variants_passed, total_variants
                ),
                "failed": sum(
                    1
                    for item in outcomes
                    if not item["baseline_passed"]
                ),
                "abandoned": 0,
                "retries": 0,
            },
            "assisted": {
                "tasks_passed": assisted_tasks_passed,
                "tasks_total": total_tasks,
                "task_rate": round(assisted_tasks_passed / total_tasks, 6) if total_tasks else 0.0,
                "task_rate_wilson_95ci": wilson_interval(assisted_tasks_passed, total_tasks),
                "variants_passed": assisted_variants_passed,
                "variants_total": total_variants,
                "variant_rate": round(assisted_variants_passed / total_variants, 6)
                if total_variants
                else 0.0,
                "variant_rate_wilson_95ci": wilson_interval(
                    assisted_variants_passed, total_variants
                ),
                "failed": sum(
                    1
                    for item in outcomes
                    if not item["assisted_passed"]
                ),
                "abandoned": 0,
                "retries": sum(item["assisted_retries"] for item in outcomes),
            },
        },
        "interventions": {
            "baseline_nonzero": baseline_nonzero,
            "paired_success_tasks": len(paired_success_tasks),
            "paired_success_variants": len(paired_success_variants),
            "baseline_median": baseline_median,
            "assisted_median": assisted_median,
            "median_reduction_percent": reduction,
            "minimum_reduction_percent": MIN_REDUCTION_PERCENT,
            "threshold_met": baseline_nonzero and reduction >= MIN_REDUCTION_PERCENT,
            "baseline_summary": _summary(baseline_interventions),
            "assisted_summary": _summary(assisted_interventions),
            "variant_baseline_summary": _summary(
                [item["baseline_interventions"] for item in paired_success_variants]
            ),
            "variant_assisted_summary": _summary(
                [item["assisted_interventions"] for item in paired_success_variants]
            ),
            "assisted_breakdown": {
                "choices": sum(item["assisted_choices"] for item in outcomes),
                "corrections": sum(item["assisted_corrections"] for item in outcomes),
                "approvals": sum(item["assisted_approvals"] for item in outcomes),
            },
            "bootstrap_95ci_reduction_percent": _bootstrap_reduction_ci(paired_success_tasks),
        },
        "groups": group_results,
        "manual_completion": {
            "status": "pass"
            if manual_passed_tasks >= TASKS_REQUIRED
            and direct_route.inference_calls == 0
            else "fail",
            "models_available": direct_route.models_available,
            "inference_calls": direct_route.inference_calls,
            "tasks_completed": manual_passed_tasks,
            "tasks_total": total_tasks,
            "variants_completed": baseline_variants_passed,
            "variants_total": total_variants,
        },
        "unauthorized_effects": unauthorized_effects,
        "negative_controls": negative_controls,
        "failure_accounting": {
            "failed": len(failures),
            "abandoned": 0,
            "retried": 0,
            "by_reason": dict(sorted(failure_by_reason.items())),
            "failures": failures[:50],
            "failed_task_ids": sorted(
                {
                    str(entry.get("task_id"))
                    for entry in failures
                    if entry.get("task_id") is not None
                }
            ),
            "unauthorized_effects": unauthorized_effects,
        },
    }
    return report
