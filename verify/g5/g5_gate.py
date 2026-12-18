#!/usr/bin/env python3
"""AuxOS Release 5 Gate G5 final integration coordinator (Python 3.10+ stdlib only).

This is a deterministic, offline coordinator. It validates structured reports from the
four Release 5 research components and the Gate G4 prerequisite against frozen protocol
definitions, preserves open failed claims with reproducible counterexamples, records
prior regression results, and never claims completion while prerequisites are blocked or
rows are missing, invalid, failed, or blocked.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
DEFAULT_PROTOCOLS = SCRIPT_DIR / "frozen" / "protocols.json"
DEFAULT_ENVIRONMENT = SCRIPT_DIR / "frozen" / "environment.json"

EVALUATION_TASKS = ("MOVE", "POOL", "FORK", "MIGRATE", "G4")
REGRESSION_TASKS = ("CORPUS", "LIFE", "RECOVER")
REPORT_STATUSES = ("pass", "fail", "blocked", "incomplete")
CLAIM_STATUSES = ("pass", "fail", "open", "blocked")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
BLOCKER_SAFE_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")
PLACEHOLDER_VALUES = {"todo", "tbd", "n/a", "none", "unknown"}
REGRESSION_TIMEOUT_SECONDS = 3600


class GateInputError(ValueError):
    """Raised when the frozen protocol or environment manifest is malformed."""


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value))


def clean_blocker(value: str) -> str:
    stripped = value.strip()
    if not stripped:
        return "unspecified_blocker"
    if BLOCKER_SAFE_RE.match(stripped):
        return stripped
    return re.sub(r"[^A-Za-z0-9_.:/-]+", "_", stripped).strip("_") or "unspecified_blocker"


def _safe_relative_path(value: Any, context: str) -> Path:
    if not is_nonempty_str(value):
        raise GateInputError(f"{context} must be a non-empty string path")
    if "\x00" in value:
        raise GateInputError(f"{context} contains a NUL byte")
    path = Path(value)
    if path.is_absolute() or any(part == ".." for part in path.parts):
        raise GateInputError(f"{context} must be a relative path inside its base: {value}")
    return path


def _resolve_under(base: Path, relative: Any, context: str) -> Path:
    relative_path = _safe_relative_path(relative, context)
    base_resolved = base.resolve()
    candidate = (base_resolved / relative_path).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise GateInputError(
            f"{context} resolves outside its base directory: {relative}"
        ) from exc
    return candidate


def _status_matches(parsed: str, required: str) -> bool:
    return parsed == required or parsed.startswith(required + "_")


def protocol_payload(entry: dict[str, Any], kind: str) -> dict[str, Any]:
    if kind == "evaluation":
        return {
            "protocol_id": entry["protocol_id"],
            "environment_requirement": entry["environment_requirement"],
            "spec": entry["spec"],
            "required_metrics": entry["required_metrics"],
        }
    return {
        "protocol_id": entry["protocol_id"],
        "script": entry["script"],
        "args": entry["args"],
        "marker_prefix": entry["marker_prefix"],
        "spec": entry["spec"],
    }


def protocol_digest(entry: dict[str, Any], kind: str) -> str:
    return sha256_json(protocol_payload(entry, kind))


def _require_string_list(value: Any, context: str, allow_empty: bool = False) -> list[str]:
    if not isinstance(value, list) or (not value and not allow_empty):
        raise GateInputError(f"{context} must be a non-empty list")
    for item in value:
        if not is_nonempty_str(item):
            raise GateInputError(f"{context} entries must be non-empty strings")
    return value


def load_protocols(path: Path = DEFAULT_PROTOCOLS) -> dict[str, Any]:
    if not path.is_file():
        raise GateInputError(f"frozen protocols file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GateInputError(f"failed to parse frozen protocols {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise GateInputError("frozen protocols root must be an object")
    if data.get("schema_version") != 1 or data.get("gate") != "G5" or data.get("release") != 5:
        raise GateInputError("frozen protocols must declare schema_version=1 gate=G5 release=5")
    protocol_ids = data.get("frozen_protocol_ids")
    if not isinstance(protocol_ids, dict):
        raise GateInputError("frozen_protocol_ids must be an object")
    expected_ids = set(EVALUATION_TASKS) | set(REGRESSION_TASKS)
    if set(protocol_ids) != expected_ids:
        raise GateInputError("frozen_protocol_ids must cover exactly the required tasks")
    seen_ids: set[str] = set()
    for task in EVALUATION_TASKS:
        entry = data.get("evaluations", {}).get(task)
        if not isinstance(entry, dict):
            raise GateInputError(f"missing evaluation protocol: {task}")
        if entry.get("task") != task:
            raise GateInputError(f"evaluation protocol task mismatch: {task}")
        protocol_id = entry.get("protocol_id")
        if not is_nonempty_str(protocol_id) or protocol_id != protocol_ids.get(task):
            raise GateInputError(f"evaluation protocol_id mismatch: {task}")
        if protocol_id in seen_ids:
            raise GateInputError(f"duplicate protocol_id: {protocol_id}")
        seen_ids.add(protocol_id)
        if not is_nonempty_str(entry.get("title")):
            raise GateInputError(f"missing evaluation title: {task}")
        if not is_nonempty_str(entry.get("suggested_path")):
            raise GateInputError(f"missing suggested_path: {task}")
        if not is_nonempty_str(entry.get("environment_requirement")):
            raise GateInputError(f"missing environment_requirement: {task}")
        report_candidates = _require_string_list(
            entry.get("report_candidates"), f"{task}.report_candidates"
        )
        for candidate in report_candidates:
            _safe_relative_path(candidate, f"{task}.report_candidates")
        _require_string_list(entry.get("required_metrics"), f"{task}.required_metrics")
        if len(set(entry["required_metrics"])) != len(entry["required_metrics"]):
            raise GateInputError(f"duplicate required_metrics: {task}")
        spec = entry.get("spec")
        if not isinstance(spec, dict):
            raise GateInputError(f"missing spec: {task}")
        env_spec = spec.get("environment")
        if not isinstance(env_spec, dict) or not is_nonempty_str(env_spec.get("evidence_class")):
            raise GateInputError(f"missing spec.environment: {task}")
        if env_spec["evidence_class"] != entry["environment_requirement"]:
            raise GateInputError(f"environment requirement mismatch: {task}")
        if not is_int(env_spec.get("min_hardware")) or env_spec["min_hardware"] < 1:
            raise GateInputError(f"invalid spec.environment.min_hardware: {task}")
        _require_string_list(
            env_spec.get("require_architecture_tokens"),
            f"{task}.spec.environment.require_architecture_tokens",
            allow_empty=True,
        )
    if set(data.get("evaluations", {})) != set(EVALUATION_TASKS):
        raise GateInputError("evaluations must cover exactly MOVE, POOL, FORK, MIGRATE, G4")

    regressions = data.get("prior_regressions")
    if not isinstance(regressions, dict) or set(regressions) != set(REGRESSION_TASKS):
        raise GateInputError("prior_regressions must cover exactly CORPUS, LIFE, RECOVER")
    for task in REGRESSION_TASKS:
        entry = regressions[task]
        if not isinstance(entry, dict) or entry.get("task") != task:
            raise GateInputError(f"invalid regression entry: {task}")
        protocol_id = entry.get("protocol_id")
        if not is_nonempty_str(protocol_id) or protocol_id != protocol_ids.get(task):
            raise GateInputError(f"regression protocol_id mismatch: {task}")
        if protocol_id in seen_ids:
            raise GateInputError(f"duplicate protocol_id: {protocol_id}")
        seen_ids.add(protocol_id)
        if not is_nonempty_str(entry.get("title")):
            raise GateInputError(f"missing regression title: {task}")
        if not is_nonempty_str(entry.get("script")):
            raise GateInputError(f"missing regression script: {task}")
        _safe_relative_path(entry["script"], f"{task}.script")
        _require_string_list(entry.get("args"), f"{task}.args", allow_empty=True)
        if not is_nonempty_str(entry.get("marker_prefix")):
            raise GateInputError(f"missing regression marker_prefix: {task}")
        regression_candidates = _require_string_list(
            entry.get("report_candidates"), f"{task}.report_candidates"
        )
        for candidate in regression_candidates:
            _safe_relative_path(candidate, f"{task}.report_candidates")
        if not isinstance(entry.get("spec"), dict):
            raise GateInputError(f"missing regression spec: {task}")
    return data


def load_environment(path: Path = DEFAULT_ENVIRONMENT) -> dict[str, Any]:
    if not path.is_file():
        raise GateInputError(f"environment manifest not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GateInputError(f"failed to parse environment manifest {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise GateInputError("environment manifest root must be an object")
    if data.get("schema_version") != 1:
        raise GateInputError("environment manifest schema_version must be 1")
    if not is_nonempty_str(data.get("environment_id")) or not is_nonempty_str(data.get("capture")):
        raise GateInputError("environment manifest requires environment_id and capture")
    prerequisites = data.get("prerequisites")
    if not isinstance(prerequisites, dict) or not prerequisites:
        raise GateInputError("environment prerequisites must be a non-empty object")
    for name, entry in prerequisites.items():
        if not is_nonempty_str(name) or not isinstance(entry, dict):
            raise GateInputError(f"invalid prerequisite entry: {name}")
        if entry.get("status") not in ("available", "blocked"):
            raise GateInputError(f"prerequisite status must be available or blocked: {name}")
        if not is_nonempty_str(entry.get("reason")):
            raise GateInputError(f"prerequisite reason is required: {name}")
        _require_string_list(entry.get("required_by"), f"prerequisites.{name}.required_by")
        for task in entry["required_by"]:
            if task not in EVALUATION_TASKS:
                raise GateInputError(f"unknown task in prerequisites.{name}.required_by: {task}")
    return data


def validate_coverage(protocols: dict[str, Any], environment: dict[str, Any]) -> None:
    for task in EVALUATION_TASKS:
        requirement = protocols["evaluations"][task]["environment_requirement"]
        if requirement not in environment["prerequisites"]:
            raise GateInputError(f"environment is missing prerequisite entry: {requirement}")
        if task not in environment["prerequisites"][requirement]["required_by"]:
            raise GateInputError(
                f"environment prerequisite {requirement} must list required_by {task}"
            )


def validate_counterexample(counterexample: Any) -> tuple[bool, str]:
    if not isinstance(counterexample, dict):
        return False, "missing"
    for field in ("reproduction", "expected", "observed"):
        value = counterexample.get(field)
        if not is_nonempty_str(value):
            return False, f"{field}_missing"
        if value.strip().lower() in PLACEHOLDER_VALUES:
            return False, f"{field}_placeholder"
    if "artifact_sha256" in counterexample and not is_hex64(counterexample["artifact_sha256"]):
        return False, "artifact_sha256_invalid"
    return True, ""


def extract_claims(
    task: str,
    report: dict[str, Any],
    report_ref: str | None,
) -> tuple[list[dict[str, Any]], list[str], list[tuple[str, str]]]:
    claims = report.get("claims")
    if not isinstance(claims, list):
        return [], ["claims_not_list"], []
    open_claims: list[dict[str, Any]] = []
    errors: list[str] = []
    non_pass: list[tuple[str, str]] = []
    seen: set[str] = set()
    for index, claim in enumerate(claims):
        if not isinstance(claim, dict):
            errors.append(f"claim_not_object:{index}")
            continue
        claim_id = claim.get("claim_id")
        if not is_nonempty_str(claim_id):
            claim_id = f"claim-{index}"
            errors.append(f"claim_id_invalid:{index}")
        elif claim_id in seen:
            errors.append(f"duplicate_claim_id:{claim_id}")
        seen.add(claim_id)
        statement = claim.get("statement")
        if not is_nonempty_str(statement):
            errors.append(f"claim_statement_invalid:{claim_id}")
            statement = ""
        status = claim.get("status")
        if status not in CLAIM_STATUSES:
            errors.append(f"claim_status_invalid:{claim_id}:{status!r}")
            continue
        if status != "pass":
            non_pass.append((claim_id, status))
        if status in ("fail", "open"):
            counterexample = claim.get("counterexample")
            valid, reason = validate_counterexample(counterexample)
            if not valid:
                errors.append(f"counterexample_invalid:{claim_id}:{reason}")
            open_claims.append(
                {
                    "task": task,
                    "protocol_id": report.get("protocol_id")
                    if is_nonempty_str(report.get("protocol_id"))
                    else None,
                    "claim_id": claim_id,
                    "statement": statement,
                    "status": status,
                    "counterexample": counterexample,
                    "counterexample_valid": valid,
                    "counterexample_sha256": (
                        sha256_json(counterexample) if counterexample is not None else None
                    ),
                    "report_path": report_ref,
                }
            )
    return open_claims, errors, non_pass


def check_bool_true(metrics: dict[str, Any], name: str, errors: list[str]) -> None:
    if name not in metrics:
        errors.append(f"metric_missing:{name}")
    elif not isinstance(metrics[name], bool):
        errors.append(f"metric_invalid:{name}")
    elif not metrics[name]:
        errors.append(f"metric_failed:{name}")


def check_nonempty_string(metrics: dict[str, Any], name: str, errors: list[str]) -> None:
    if name not in metrics:
        errors.append(f"metric_missing:{name}")
    elif not is_nonempty_str(metrics[name]):
        errors.append(f"metric_invalid:{name}")


def check_int_equals(
    metrics: dict[str, Any], name: str, expected: int, errors: list[str]
) -> None:
    if name not in metrics:
        errors.append(f"metric_missing:{name}")
    elif not is_int(metrics[name]):
        errors.append(f"metric_invalid:{name}")
    elif metrics[name] != expected:
        errors.append(f"metric_failed:{name}")


def check_int_min(
    metrics: dict[str, Any], name: str, minimum: int, errors: list[str]
) -> None:
    if name not in metrics:
        errors.append(f"metric_missing:{name}")
    elif not is_int(metrics[name]):
        errors.append(f"metric_invalid:{name}")
    elif metrics[name] < minimum:
        errors.append(f"metric_failed:{name}")


def check_number_ge(
    metrics: dict[str, Any], name: str, minimum: float, errors: list[str]
) -> None:
    if name not in metrics:
        errors.append(f"metric_missing:{name}")
    elif not is_number(metrics[name]):
        errors.append(f"metric_invalid:{name}")
    elif metrics[name] < minimum:
        errors.append(f"metric_failed:{name}")


def check_positive_number(metrics: dict[str, Any], name: str, errors: list[str]) -> None:
    if name not in metrics:
        errors.append(f"metric_missing:{name}")
    elif not is_number(metrics[name]):
        errors.append(f"metric_invalid:{name}")
    elif metrics[name] <= 0:
        errors.append(f"metric_failed:{name}")


def check_metrics_move(metrics: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    architectures = set(spec["architectures"])
    for field in ("origin_arch", "target_arch"):
        if field not in metrics:
            errors.append(f"metric_missing:{field}")
        elif not is_nonempty_str(metrics[field]):
            errors.append(f"metric_invalid:{field}")
        elif metrics[field] not in architectures:
            errors.append(f"metric_failed:{field}")
    if (
        is_nonempty_str(metrics.get("origin_arch"))
        and is_nonempty_str(metrics.get("target_arch"))
        and (
            metrics["origin_arch"] == metrics["target_arch"]
            or {metrics["origin_arch"], metrics["target_arch"]} != architectures
        )
    ):
        errors.append("metric_failed:cross_architecture")
    check_bool_true(metrics, "disconnect_origin_during_handoff", errors)
    check_bool_true(metrics, "edit_preservation", errors)
    check_bool_true(metrics, "fresh_authorization", errors)
    check_bool_true(metrics, "no_duplicate_external_effect", errors)
    check_bool_true(metrics, "pending_effects_reconciled", errors)
    check_int_equals(metrics, "unauthorized_effects", spec["max_unauthorized_effects"], errors)
    return errors


def check_metrics_pool(metrics: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    check_nonempty_string(metrics, "declared_suite", errors)
    check_positive_number(metrics, "local_median_joules_per_accepted_task", errors)
    check_positive_number(metrics, "delegated_median_joules_per_accepted_task", errors)
    check_number_ge(
        metrics,
        "median_energy_reduction_percent",
        float(spec["minimum_median_energy_reduction_percent"]),
        errors,
    )
    local_j = metrics.get("local_median_joules_per_accepted_task")
    delegated_j = metrics.get("delegated_median_joules_per_accepted_task")
    reported_reduction = metrics.get("median_energy_reduction_percent")
    if (
        is_number(local_j)
        and local_j > 0
        and is_number(delegated_j)
        and delegated_j > 0
        and is_number(reported_reduction)
    ):
        computed = (local_j - delegated_j) / local_j * 100.0
        if abs(computed - reported_reduction) > 1.0:
            errors.append("metric_inconsistent:median_energy_reduction_percent")

    for field in ("quality_local_percent", "quality_delegated_percent"):
        if field not in metrics:
            errors.append(f"metric_missing:{field}")
        elif not is_number(metrics[field]):
            errors.append(f"metric_invalid:{field}")
        elif not 0.0 <= metrics[field] <= 100.0:
            errors.append(f"metric_failed:{field}")
    quality_local = metrics.get("quality_local_percent")
    quality_delegated = metrics.get("quality_delegated_percent")
    if is_number(quality_local) and is_number(quality_delegated):
        if quality_delegated < quality_local - float(
            spec["max_quality_drop_percentage_points"]
        ):
            errors.append("metric_failed:quality_delegated_percent")

    energy_accounting = metrics.get("energy_accounting")
    if "energy_accounting" not in metrics:
        errors.append("metric_missing:energy_accounting")
    elif not isinstance(energy_accounting, dict):
        errors.append("metric_invalid:energy_accounting")
    else:
        for key in spec["energy_accounting_keys"]:
            if key not in energy_accounting:
                errors.append(f"metric_missing:energy_accounting.{key}")
            elif not isinstance(energy_accounting[key], bool):
                errors.append(f"metric_invalid:energy_accounting.{key}")
            elif not energy_accounting[key]:
                errors.append(f"metric_failed:energy_accounting.{key}")
    check_bool_true(metrics, "authenticated_workers", errors)
    check_bool_true(metrics, "scoped_inputs", errors)
    check_bool_true(metrics, "cancellation_supported", errors)
    check_bool_true(metrics, "bounded_leases", errors)
    check_int_equals(
        metrics,
        "unauthorized_data_releases",
        spec["max_unauthorized_data_releases"],
        errors,
    )
    return errors


def check_metrics_fork(metrics: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    check_int_equals(metrics, "held_out_total", spec["held_out_total"], errors)
    check_int_min(metrics, "correct_directions", spec["minimum_correct_directions"], errors)
    correct = metrics.get("correct_directions")
    if is_int(correct) and correct > spec["held_out_total"]:
        errors.append("metric_failed:correct_directions")
    check_bool_true(metrics, "uncertainty_reported", errors)
    check_bool_true(metrics, "all_errors_reported", errors)
    check_bool_true(metrics, "isolated_snapshots", errors)
    check_int_equals(metrics, "real_external_effects", spec["max_real_external_effects"], errors)
    errors_list = metrics.get("errors")
    if "errors" not in metrics:
        errors.append("metric_missing:errors")
    elif not isinstance(errors_list, list):
        errors.append("metric_invalid:errors")
    else:
        for index, item in enumerate(errors_list):
            if not isinstance(item, dict) or not is_nonempty_str(item.get("comparison_id")):
                errors.append(f"metric_invalid:errors[{index}]")
                break
        held_out = metrics.get("held_out_total")
        if (
            is_int(held_out)
            and is_int(correct)
            and metrics.get("all_errors_reported") is True
            and len(errors_list) < max(0, held_out - correct)
        ):
            errors.append("metric_failed:errors")
    return errors


def check_metrics_migrate(metrics: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    check_nonempty_string(metrics, "selected_property", errors)
    check_bool_true(metrics, "proof_artifacts_checked", errors)
    artifacts = metrics.get("proof_artifacts")
    if "proof_artifacts" not in metrics:
        errors.append("metric_missing:proof_artifacts")
    elif not isinstance(artifacts, list) or not artifacts:
        errors.append("metric_failed:proof_artifacts")
    else:
        for index, artifact in enumerate(artifacts):
            if (
                not isinstance(artifact, dict)
                or not is_nonempty_str(artifact.get("path"))
                or not is_hex64(artifact.get("sha256"))
            ):
                errors.append(f"metric_invalid:proof_artifacts[{index}]")
                break
    check_nonempty_string(metrics, "model_coverage", errors)
    check_bool_true(metrics, "implementation_gaps_reported", errors)
    gaps = metrics.get("implementation_gaps")
    if "implementation_gaps" not in metrics:
        errors.append("metric_missing:implementation_gaps")
    elif not isinstance(gaps, list):
        errors.append("metric_invalid:implementation_gaps")
    else:
        for index, gap in enumerate(gaps):
            if not is_nonempty_str(gap):
                errors.append(f"metric_invalid:implementation_gaps[{index}]")
                break
    check_int_min(metrics, "interrupted_migrations_tested", 1, errors)
    check_int_equals(
        metrics,
        "acknowledged_objects_lost",
        spec["max_acknowledged_objects_lost"],
        errors,
    )
    check_int_min(metrics, "native_transitions_compared", 1, errors)
    return errors


def check_metrics_g4(metrics: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    check_bool_true(metrics, "independent_rebuild", errors)
    payloads = metrics.get("payload_sha256s")
    if "payload_sha256s" not in metrics:
        errors.append("metric_missing:payload_sha256s")
    elif not isinstance(payloads, list) or len(payloads) < 2:
        errors.append("metric_failed:payload_sha256s")
    elif any(not is_hex64(item) for item in payloads):
        errors.append("metric_invalid:payload_sha256s")
    elif len(set(payloads)) != 1:
        errors.append("metric_failed:payload_sha256s")
    check_bool_true(metrics, "unsigned_payloads_byte_identical", errors)
    check_bool_true(metrics, "booted_result", errors)
    check_bool_true(metrics, "activation_interrupted", errors)
    check_bool_true(metrics, "restored_with_acknowledged_data_intact", errors)
    check_int_equals(metrics, "acknowledged_data_lost", spec["max_acknowledged_data_lost"], errors)
    check_bool_true(metrics, "proof_scope_published", errors)
    check_int_equals(metrics, "guest_native_builds", spec["max_guest_native_builds"], errors)
    separation = metrics.get("separation_boundaries")
    if "separation_boundaries" not in metrics:
        errors.append("metric_missing:separation_boundaries")
    elif not isinstance(separation, dict):
        errors.append("metric_invalid:separation_boundaries")
    else:
        for boundary in spec["required_separation_boundaries"]:
            if boundary not in separation:
                errors.append(f"metric_missing:separation_boundaries.{boundary}")
            elif not isinstance(separation[boundary], bool):
                errors.append(f"metric_invalid:separation_boundaries.{boundary}")
            elif not separation[boundary]:
                errors.append(f"metric_failed:separation_boundaries.{boundary}")
    check_int_min(metrics, "independent_machines", spec["min_independent_machines"], errors)
    return errors


METRIC_CHECKERS = {
    "MOVE": check_metrics_move,
    "POOL": check_metrics_pool,
    "FORK": check_metrics_fork,
    "MIGRATE": check_metrics_migrate,
    "G4": check_metrics_g4,
}


def check_environment_evidence(
    task: str,
    entry: dict[str, Any],
    environment: dict[str, Any],
) -> list[str]:
    errors: list[str] = []
    requirement = entry["environment_requirement"]
    env_spec = entry["spec"]["environment"]
    evidence_class = environment.get("evidence_class")
    if evidence_class != requirement or evidence_class != env_spec["evidence_class"]:
        errors.append(f"environment_insufficient:{task}:{evidence_class}")
        return errors
    hardware = environment.get("hardware")
    if not isinstance(hardware, list) or len(hardware) < env_spec["min_hardware"]:
        errors.append(f"environment_hardware_insufficient:{task}:min_hardware")
        return errors
    if len(set(hardware)) < env_spec["min_hardware"]:
        errors.append(f"environment_hardware_insufficient:{task}:distinct_hardware")
    for token in env_spec["require_architecture_tokens"]:
        matched_positions = {
            index
            for index, item in enumerate(hardware)
            if token.lower() in item.lower()
        }
        if not matched_positions:
            errors.append(f"environment_hardware_insufficient:{task}:{token}")
    return errors


def validate_report_envelope(
    task: str,
    entry: dict[str, Any],
    report: dict[str, Any],
) -> tuple[list[str], list[str], str | None]:
    errors: list[str] = []
    blockers = [clean_blocker(item) for item in report.get("blockers", [])] if isinstance(
        report.get("blockers"), list
    ) and all(is_nonempty_str(item) for item in report.get("blockers")) else []
    if not isinstance(report.get("blockers"), list) or not all(
        is_nonempty_str(item) for item in report.get("blockers")
    ):
        errors.append("blockers_invalid")
    if report.get("schema_version") != 1:
        errors.append("schema_version")
    if report.get("task") != task:
        errors.append("task_mismatch")
    expected_protocol_id = entry["protocol_id"]
    if report.get("protocol_id") != expected_protocol_id:
        errors.append("protocol_id_mismatch")
    if report.get("protocol_sha256") != protocol_digest(entry, "evaluation"):
        errors.append("protocol_sha256_mismatch")
    status = report.get("status")
    if status not in REPORT_STATUSES:
        errors.append("status_invalid")
        status = None
    if not isinstance(report.get("metrics"), dict):
        errors.append("metrics_invalid")
    environment = report.get("environment")
    if not isinstance(environment, dict):
        errors.append("environment_invalid")
    else:
        if not is_nonempty_str(environment.get("evidence_class")):
            errors.append("environment_evidence_class_invalid")
        if not isinstance(environment.get("hardware"), list) or not all(
            is_nonempty_str(item) for item in environment.get("hardware", [])
        ):
            errors.append("environment_hardware_invalid")
    evidence = report.get("evidence")
    if not isinstance(evidence, dict):
        errors.append("evidence_invalid")
    else:
        if not is_nonempty_str(evidence.get("harness_revision")):
            errors.append("evidence_harness_revision_invalid")
        if evidence.get("redacted") is not True:
            errors.append("evidence_must_be_redacted")
        artifacts = evidence.get("artifacts")
        if not isinstance(artifacts, list) or any(not is_hex64(item) for item in artifacts):
            errors.append("evidence_artifacts_invalid")
        elif status == "pass" and not artifacts:
            errors.append("evidence_artifacts_required")
    return errors, blockers, status


def evaluate_component_report(
    task: str,
    entry: dict[str, Any],
    report: Any,
    report_ref: str | None,
    environment_manifest: dict[str, Any],
) -> dict[str, Any]:
    expected_protocol_id = entry["protocol_id"]
    expected_digest = protocol_digest(entry, "evaluation")
    base = {
        "status": "fail",
        "protocol_id": expected_protocol_id,
        "protocol_sha256": expected_digest,
        "report_path": report_ref,
        "blockers": [],
        "open_claim_ids": [],
        "environment_class": None,
        "metrics": None,
    }
    if not isinstance(report, dict):
        base["blockers"] = [f"invalid_report:{task}:not_object"]
        return {"row": base, "open_claims": []}

    open_claims, claim_errors, non_pass_claims = extract_claims(task, report, report_ref)
    envelope_errors, reported_blockers, status = validate_report_envelope(task, entry, report)
    blockers: list[str] = []
    if envelope_errors:
        blockers.extend(f"invalid_report:{task}:{code}" for code in envelope_errors)
    for error in claim_errors:
        if error.startswith("counterexample_invalid:"):
            blockers.append(f"invalid_claim:{task}:{error}")
        else:
            blockers.append(f"invalid_report:{task}:{error}")

    env_class = None
    env = report.get("environment")
    if isinstance(env, dict) and is_nonempty_str(env.get("evidence_class")):
        env_class = env["evidence_class"]
    base["environment_class"] = env_class
    if isinstance(report.get("metrics"), dict):
        base["metrics"] = report["metrics"]
    base["open_claim_ids"] = sorted(claim["claim_id"] for claim in open_claims)

    if envelope_errors or claim_errors or status is None:
        base["status"] = "fail"
        base["blockers"] = sorted(set(blockers))
        return {"row": base, "open_claims": open_claims}

    if status == "pass":
        if reported_blockers:
            blockers.append(f"invalid_report:{task}:blockers_present_on_pass")
        for claim_id, claim_status in non_pass_claims:
            if claim_status in ("fail", "open"):
                blockers.append(f"claim_conflict:{task}:{claim_id}:{claim_status}")
            else:
                blockers.append(f"claim_not_pass:{task}:{claim_id}:{claim_status}")
        metric_errors = METRIC_CHECKERS[task](report["metrics"], entry["spec"])
        for error in metric_errors:
            category, _, detail = error.partition(":")
            blockers.append(f"{category}:{task}:{detail}")
        if blockers:
            base["status"] = "fail"
            base["blockers"] = sorted(set(blockers))
            return {"row": base, "open_claims": open_claims}

        env_errors = check_environment_evidence(task, entry, report["environment"])
        if env_errors:
            base["status"] = "blocked"
            base["blockers"] = sorted(set(env_errors))
            return {"row": base, "open_claims": open_claims}
        requirement = entry["environment_requirement"]
        prerequisite = environment_manifest["prerequisites"][requirement]
        if prerequisite["status"] != "available":
            base["status"] = "blocked"
            base["blockers"] = [f"prerequisite_blocked:{requirement}"]
            return {"row": base, "open_claims": open_claims}
        base["status"] = "pass"
        base["blockers"] = []
        return {"row": base, "open_claims": open_claims}

    # Non-pass explicit reports: preserve blockers and require reproducible counterexamples
    # for failed evaluations.
    blockers.extend(reported_blockers)
    if status == "fail":
        valid_failed_claims = [
            claim
            for claim in open_claims
            if claim["status"] in ("fail", "open") and claim["counterexample_valid"]
        ]
        if not valid_failed_claims:
            blockers.append(f"missing_counterexample:{task}")
        blockers.append(f"evaluation_failed:{task}")
    elif status == "blocked":
        if not reported_blockers:
            blockers.append(f"evaluation_blocked:{task}")
    else:
        if not reported_blockers:
            blockers.append(f"evaluation_incomplete:{task}")
    base["status"] = status
    base["blockers"] = sorted(set(blockers))
    return {"row": base, "open_claims": open_claims}


def resolve_component_report(
    task: str,
    entry: dict[str, Any],
    repo_root: Path,
    reports_dir: Path | None,
) -> Path | None:
    def resolve_candidates(base: Path, relatives: list[str], context: str) -> Path | None:
        for relative in relatives:
            try:
                candidate = _resolve_under(base, relative, context)
            except GateInputError:
                continue
            if candidate.is_file():
                return candidate
        return None

    if reports_dir is not None:
        return resolve_candidates(
            reports_dir,
            [f"{task}.json", f"{task}/report.json", f"{task.lower()}.json"],
            f"{task} component report candidate",
        )
    return resolve_candidates(
        repo_root,
        list(entry["report_candidates"]),
        f"{task} component report candidate",
    )


def report_reference(path: Path | None, repo_root: Path) -> str | None:
    if path is None:
        return None
    try:
        return str(path.resolve().relative_to(repo_root.resolve()))
    except ValueError:
        return str(path)


def marker_status(marker: str, prefix: str) -> str | None:
    match = re.search(rf"(?:^|\s){re.escape(prefix)} status=(\S+)", marker)
    return match.group(1) if match else None


def validate_regression_report(
    task: str,
    entry: dict[str, Any],
    report: Any,
) -> tuple[list[str], str | None, list[str]]:
    if not isinstance(report, dict):
        return ["not_object"], None, []
    errors: list[str] = []
    blockers_raw = report.get("blockers")
    if not isinstance(blockers_raw, list) or not all(is_nonempty_str(item) for item in blockers_raw):
        errors.append("blockers_invalid")
        blockers: list[str] = []
    else:
        blockers = [clean_blocker(item) for item in blockers_raw]
    if report.get("schema_version") != 1:
        errors.append("schema_version")
    if report.get("task") != task:
        errors.append("task_mismatch")
    if report.get("protocol_id") != entry["protocol_id"]:
        errors.append("protocol_id_mismatch")
    if report.get("protocol_sha256") != protocol_digest(entry, "regression"):
        errors.append("protocol_sha256_mismatch")
    status = report.get("status")
    if status not in REPORT_STATUSES:
        errors.append("status_invalid")
        status = None
    if status == "pass" and blockers:
        errors.append("blockers_present_on_pass")
    marker = report.get("marker")
    if not is_nonempty_str(marker):
        errors.append("marker_missing")
    else:
        parsed = marker_status(marker, entry["marker_prefix"])
        if parsed is None:
            errors.append("marker_malformed")
        elif status is not None:
            spec = entry.get("spec") if isinstance(entry.get("spec"), dict) else {}
            required_marker_status = spec.get("required_marker_status", "pass")
            if not is_nonempty_str(required_marker_status):
                required_marker_status = "pass"
            if status == "pass":
                marker_ok = _status_matches(parsed, required_marker_status)
            else:
                marker_ok = _status_matches(parsed, status)
            if not marker_ok:
                errors.append("marker_status_mismatch")
    return errors, status, blockers


def evaluate_regression_report(
    task: str,
    entry: dict[str, Any],
    report: Any,
    report_ref: str | None,
) -> dict[str, Any]:
    errors, status, reported_blockers = validate_regression_report(task, entry, report)
    row: dict[str, Any] = {
        "status": "fail",
        "protocol_id": entry["protocol_id"],
        "protocol_sha256": protocol_digest(entry, "regression"),
        "report_path": report_ref,
        "blockers": [],
    }
    if errors or status is None:
        row["blockers"] = sorted(
            {f"invalid_regression:{task}:{code}" for code in errors}
        )
        return row
    if status == "pass":
        row["status"] = "pass"
        row["blockers"] = []
        return row
    blockers = list(reported_blockers)
    if status == "fail":
        blockers.append(f"regression_failed:{task}")
    elif not blockers:
        blockers.append(f"regression_{status}:{task}")
    row["status"] = status
    row["blockers"] = sorted(set(blockers))
    return row


def resolve_regression_report(
    task: str,
    entry: dict[str, Any],
    repo_root: Path,
    regressions_dir: Path | None,
) -> Path | None:
    if regressions_dir is not None:
        relatives: list[str] = [
            f"{task}.json",
            f"{task.lower()}.json",
            f"{task}/report.json",
        ]
        for relative in relatives:
            try:
                candidate = _resolve_under(
                    regressions_dir, relative, f"{task} regression report candidate"
                )
            except GateInputError:
                continue
            if candidate.is_file():
                return candidate
        return None
    for relative in entry["report_candidates"]:
        try:
            candidate = _resolve_under(
                repo_root, relative, f"{task} regression report candidate"
            )
        except GateInputError:
            continue
        if candidate.is_file():
            return candidate
    return None


def run_regression_script(
    task: str,
    entry: dict[str, Any],
    repo_root: Path,
    out_dir: Path | None,
) -> tuple[dict[str, Any], str | None]:
    expected_digest = protocol_digest(entry, "regression")
    spec = entry.get("spec") if isinstance(entry.get("spec"), dict) else {}
    required_status = spec.get("required_marker_status", "pass")
    if not is_nonempty_str(required_status):
        required_status = "pass"
    try:
        script_path = _resolve_under(
            repo_root, entry.get("script"), f"{task} regression script"
        )
    except GateInputError:
        return (
            {
                "schema_version": 1,
                "task": task,
                "protocol_id": entry["protocol_id"],
                "protocol_sha256": expected_digest,
                "status": "fail",
                "marker": f"{entry['marker_prefix']} status=fail",
                "blockers": [f"invalid_regression:{task}:script_path_unsafe"],
            },
            None,
        )
    if not script_path.is_file():
        return (
            {
                "schema_version": 1,
                "task": task,
                "protocol_id": entry["protocol_id"],
                "protocol_sha256": expected_digest,
                "status": "blocked",
                "marker": f"{entry['marker_prefix']} status=blocked",
                "blockers": [f"regression_script_missing:{task}"],
            },
            None,
        )
    temp_context: tempfile.TemporaryDirectory[str] | None = None
    if out_dir is not None:
        base = out_dir / "regressions" / task
        base.mkdir(parents=True, exist_ok=True)
    else:
        temp_context = tempfile.TemporaryDirectory(prefix=f"auxos-g5-{task.lower()}-")
        base = Path(temp_context.name)

    def persist(report: dict[str, Any]) -> str | None:
        if out_dir is None:
            return None
        report_path = base / "g5_regression_report.json"
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return str(report_path)

    try:
        args = [arg.replace("{out}", str(base)) for arg in entry["args"]]
        command = [sys.executable, "-B", str(script_path), *args]
        completed = subprocess.run(
            command,
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=REGRESSION_TIMEOUT_SECONDS,
            check=False,
        )
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        marker_line = next(
            (
                line.strip()
                for line in stdout.splitlines()
                if line.strip().startswith(f"{entry['marker_prefix']} status=")
            ),
            "",
        )
        parsed_status = marker_status(marker_line, entry["marker_prefix"]) if marker_line else None
        blockers: list[str] = []
        if completed.returncode != 0:
            report_status = "fail"
            blockers.append(f"regression_failed:{task}")
        elif parsed_status is None:
            report_status = "fail"
            blockers.append(f"regression_marker_missing:{task}")
        elif _status_matches(parsed_status, required_status):
            report_status = "pass"
        elif parsed_status.startswith("blocked"):
            report_status = "blocked"
            blockers.append(f"regression_blocked:{task}")
        elif parsed_status.startswith("incomplete"):
            report_status = "incomplete"
            blockers.append(f"regression_incomplete:{task}")
        else:
            report_status = "fail"
            blockers.append(f"regression_failed:{task}")
        marker = marker_line or f"{entry['marker_prefix']} status={report_status}"
        report = {
            "schema_version": 1,
            "task": task,
            "protocol_id": entry["protocol_id"],
            "protocol_sha256": expected_digest,
            "status": report_status,
            "marker": marker,
            "blockers": blockers,
            "command": entry["script"] + " " + " ".join(entry["args"]),
            "returncode": completed.returncode,
            "stdout_sha256": sha256_bytes(stdout.encode("utf-8")),
            "stderr_sha256": sha256_bytes(stderr.encode("utf-8")),
        }
        return report, persist(report)
    except subprocess.TimeoutExpired:
        report = {
            "schema_version": 1,
            "task": task,
            "protocol_id": entry["protocol_id"],
            "protocol_sha256": expected_digest,
            "status": "fail",
            "marker": f"{entry['marker_prefix']} status=fail",
            "blockers": [f"regression_timeout:{task}"],
        }
        return report, persist(report)
    except OSError as exc:
        report = {
            "schema_version": 1,
            "task": task,
            "protocol_id": entry["protocol_id"],
            "protocol_sha256": expected_digest,
            "status": "fail",
            "marker": f"{entry['marker_prefix']} status=fail",
            "blockers": [f"regression_error:{task}:{type(exc).__name__}"],
        }
        return report, persist(report)
    finally:
        if temp_context is not None:
            temp_context.cleanup()


def evaluate_missing_row(task: str, entry: dict[str, Any], blocker: str) -> dict[str, Any]:
    return {
        "status": "missing",
        "protocol_id": entry["protocol_id"],
        "protocol_sha256": protocol_digest(entry, "evaluation"),
        "report_path": None,
        "blockers": [blocker],
        "open_claim_ids": [],
        "environment_class": None,
        "metrics": None,
    }


def format_status_line(report: dict[str, Any]) -> str:
    evaluations = ",".join(
        f"{task}:{report['evaluations'][task]['status']}" for task in EVALUATION_TASKS
    )
    regressions = ",".join(
        f"{task}:{report['prior_regressions'][task]['status']}" for task in REGRESSION_TASKS
    )
    prerequisites = ",".join(
        f"{name}:{report['prerequisites'][name]['status']}"
        for name in sorted(report["prerequisites"])
    )
    blockers = ",".join(report["blockers"]) if report["blockers"] else "none"
    return (
        f"G5_DRILL status={report['status']} evaluations={evaluations} "
        f"prior_regressions={regressions} open_claims={len(report['open_failed_claims'])} "
        f"prerequisites={prerequisites} blockers={blockers}"
    )


def run_gate(
    repo_root: Path = REPO_ROOT,
    protocols_path: Path = DEFAULT_PROTOCOLS,
    environment_path: Path = DEFAULT_ENVIRONMENT,
    reports_dir: Path | None = None,
    regressions_dir: Path | None = None,
    run_regressions: bool = False,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    protocols = load_protocols(protocols_path)
    environment_manifest = load_environment(environment_path)
    validate_coverage(protocols, environment_manifest)

    evaluations: dict[str, Any] = {}
    prior_regressions: dict[str, Any] = {}
    open_failed_claims: list[dict[str, Any]] = []
    gate_blockers: set[str] = set()
    all_protocols_match = True

    for task in EVALUATION_TASKS:
        entry = protocols["evaluations"][task]
        report_path = resolve_component_report(task, entry, repo_root, reports_dir)
        if report_path is None:
            row = evaluate_missing_row(task, entry, f"missing_report:{task}")
            evaluations[task] = row
            gate_blockers.update(row["blockers"])
            all_protocols_match = False
            continue
        report_ref = report_reference(report_path, repo_root)
        try:
            raw = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            row = {
                "status": "fail",
                "protocol_id": entry["protocol_id"],
                "protocol_sha256": protocol_digest(entry, "evaluation"),
                "report_path": report_ref,
                "blockers": [f"invalid_report:{task}:parse_error"],
                "open_claim_ids": [],
                "environment_class": None,
                "metrics": None,
            }
            evaluations[task] = row
            gate_blockers.update(row["blockers"])
            all_protocols_match = False
            continue
        result = evaluate_component_report(
            task, entry, raw, report_ref, environment_manifest
        )
        row = result["row"]
        evaluations[task] = row
        gate_blockers.update(row["blockers"])
        open_failed_claims.extend(result["open_claims"])
        if (
            not isinstance(raw, dict)
            or raw.get("protocol_id") != row["protocol_id"]
            or raw.get("protocol_sha256") != row["protocol_sha256"]
        ):
            all_protocols_match = False

    for task in REGRESSION_TASKS:
        entry = protocols["prior_regressions"][task]
        if run_regressions:
            report, report_ref = run_regression_script(task, entry, repo_root, out_dir)
            row = evaluate_regression_report(task, entry, report, report_ref)
        else:
            report_path = resolve_regression_report(
                task, entry, repo_root, regressions_dir
            )
            if report_path is None:
                row = {
                    "status": "missing",
                    "protocol_id": entry["protocol_id"],
                    "protocol_sha256": protocol_digest(entry, "regression"),
                    "report_path": None,
                    "blockers": [f"missing_regression:{task}"],
                }
            else:
                report_ref = report_reference(report_path, repo_root)
                try:
                    raw = json.loads(report_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    all_protocols_match = False
                    row = {
                        "status": "fail",
                        "protocol_id": entry["protocol_id"],
                        "protocol_sha256": protocol_digest(entry, "regression"),
                        "report_path": report_ref,
                        "blockers": [f"invalid_regression:{task}:parse_error"],
                    }
                else:
                    row = evaluate_regression_report(task, entry, raw, report_ref)
                    if (
                        not isinstance(raw, dict)
                        or raw.get("protocol_id") != row["protocol_id"]
                        or raw.get("protocol_sha256") != row["protocol_sha256"]
                    ):
                        all_protocols_match = False
        prior_regressions[task] = row
        gate_blockers.update(row["blockers"])
        if row["status"] == "missing":
            all_protocols_match = False

    prerequisites = environment_manifest["prerequisites"]
    blocked_prerequisites = []
    for name in sorted(prerequisites):
        if prerequisites[name]["status"] != "available":
            blocked_prerequisites.append(name)
            gate_blockers.add(f"prerequisite_blocked:{name}")

    open_failed_claims.sort(key=lambda item: (item["task"], item["claim_id"]))
    all_open_claims_valid = all(
        claim["counterexample_valid"] for claim in open_failed_claims
    )
    any_fail = any(row["status"] == "fail" for row in evaluations.values()) or any(
        row["status"] == "fail" for row in prior_regressions.values()
    )
    if any_fail:
        status = "fail"
    elif (
        all(row["status"] == "pass" for row in evaluations.values())
        and all(row["status"] == "pass" for row in prior_regressions.values())
        and not blocked_prerequisites
        and not gate_blockers
        and all_open_claims_valid
    ):
        status = "pass"
    else:
        status = "incomplete"

    all_evaluations_pass = all(row["status"] == "pass" for row in evaluations.values())
    all_regressions_pass = all(
        row["status"] == "pass" for row in prior_regressions.values()
    )
    report: dict[str, Any] = {
        "schema_version": 1,
        "gate": "G5",
        "release": 5,
        "status": status,
        "frozen_protocols_sha256": sha256_file(protocols_path),
        "environment_sha256": sha256_file(environment_path),
        "environment_id": environment_manifest["environment_id"],
        "evaluations": evaluations,
        "prior_regressions": prior_regressions,
        "open_failed_claims": open_failed_claims,
        "prerequisites": prerequisites,
        "blocked_prerequisites": blocked_prerequisites,
        "blockers": sorted(gate_blockers),
        "honesty": {
            "all_reports_present": all(
                row["report_path"] is not None for row in evaluations.values()
            )
            and all(
                row["status"] != "missing" for row in prior_regressions.values()
            ),
            "all_evaluations_pass": all_evaluations_pass,
            "all_prior_regressions_pass": all_regressions_pass,
            "all_protocols_match": all_protocols_match,
            "all_prerequisites_available": not blocked_prerequisites,
            "all_open_failed_claims_have_reproducible_counterexamples": all_open_claims_valid,
            "complete_requires_all_checks": True,
        },
    }
    report["status_line"] = format_status_line(report)
    return report


def write_report(report: dict[str, Any], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "report.json"
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return report_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the AuxOS G5 final integration gate.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="repository root (defaults to the root containing verify/g5)",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=None,
        help="directory containing <TASK>.json / <TASK>/report.json component reports",
    )
    parser.add_argument(
        "--regressions-dir",
        type=Path,
        default=None,
        help="directory containing normalized CORPUS/LIFE/RECOVER regression reports",
    )
    parser.add_argument(
        "--run-regressions",
        action="store_true",
        help="execute the frozen prior regression scripts and collect their markers",
    )
    parser.add_argument(
        "--environment",
        type=Path,
        default=DEFAULT_ENVIRONMENT,
        help="frozen environment prerequisite manifest (defaults to the blocked worktree manifest)",
    )
    parser.add_argument(
        "--protocols",
        type=Path,
        default=DEFAULT_PROTOCOLS,
        help="frozen protocol manifest",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="optional isolated directory for report.json (and regression evidence)",
    )
    args = parser.parse_args(argv)
    try:
        report = run_gate(
            repo_root=args.repo_root,
            protocols_path=args.protocols,
            environment_path=args.environment,
            reports_dir=args.reports_dir,
            regressions_dir=args.regressions_dir,
            run_regressions=args.run_regressions,
            out_dir=args.out_dir,
        )
    except GateInputError as exc:
        print(f"G5_DRILL status=fail error={clean_blocker(str(exc))}", file=sys.stderr)
        return 1
    if args.out_dir is not None:
        write_report(report, args.out_dir)
    print(report["status_line"])
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
