#!/usr/bin/env python3
"""Independent Python 3.10+ stdlib consumer for AuxOS `auxos.task.v1` schemas.

Provides strict JSON parsing, deterministic canonical JSON serialization,
domain-tagged SHA-256 stable IDs, validation for all seven v1 schemas,
DAG cycle detection, approval binding verification, and a CLI matching
`auxos-task-cli`.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

SCHEMA_VERSION = "auxos.task.v1"

MAX_JSON_DEPTH = 64
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1

MAX_BUDGET_CPU_MS = 86_400_000
MAX_BUDGET_MEMORY_BYTES = 1_099_511_627_776
MAX_BUDGET_STORAGE_BYTES = 1_099_511_627_776
MAX_BUDGET_DEVICE_UNITS = 1_000_000_000
MAX_BUDGET_EXTERNAL_CALLS = 10_000
MAX_DELEGATION_DEPTH = 8
MAX_DEADLINE_MS = 86_400_000
MAX_GRACE_WINDOW_MS = 300_000
MAX_LOOP_ITERATIONS = 64

ALIAS_PREFIXES = ("alias:", "latest:", "recent:", "pick:", "unpinned:", "@", "~")
BARE_ALIASES = frozenset({"latest", "current", "default", "auto", "any", "all", "unresolved"})

VALID_SENSITIVITIES = frozenset({"public", "workspace", "private", "restricted"})
VALID_DEDUP_MODES = frozenset(
    {"idempotency_key", "provider_status_query", "none_require_human_reconcile"}
)
VALID_CANCEL_TRIGGERS = frozenset(
    {
        "user_stop",
        "grant_revoked",
        "deadline_exceeded",
        "budget_exceeded",
        "parent_cancelled",
        "policy_changed",
    }
)
VALID_DRAIN_MODES = frozenset({"immediate_abort", "drain_inflight", "checkpoint_and_stop"})
VALID_STOP_KINDS = frozenset(
    {"predicate_match", "convergence_threshold", "artifact_verified", "explicit_signal"}
)
VALID_DECISIONS = frozenset(
    {"admitted", "denied", "approved", "dispatched", "completed", "failed", "cancelled", "reconciled"}
)
VALID_EFFECT_STATUSES = frozenset(
    {"none", "pending_dispatch", "confirmed", "outcome_unknown", "denied", "compensated"}
)
VALID_ACCOUNTING_QUALITIES = frozenset({"measured", "estimated", "unavailable"})

DOMAIN_TAGS = {
    "task_contract": "auxos.task.v1.task_contract",
    "action_node": "auxos.task.v1.action_node",
    "budget": "auxos.task.v1.budget",
    "error_record": "auxos.task.v1.error_record",
    "cancellation_policy": "auxos.task.v1.cancellation_policy",
    "evidence_record": "auxos.task.v1.evidence_record",
    "approval_binding": "auxos.task.v1.approval_binding",
}


class ErrorCode(str, Enum):
    INVALID_SCHEMA = "InvalidSchema"
    AMBIGUOUS_TARGET = "AmbiguousTarget"
    UNKNOWN_REQUIRED_FIELD = "UnknownRequiredField"
    UNBOUNDED_CYCLE = "UnboundedCycle"
    INSUFFICIENT_AUTHORITY = "InsufficientAuthority"
    STALE_APPROVAL = "StaleApproval"
    BUDGET_EXCEEDED = "BudgetExceeded"
    OUTCOME_UNKNOWN = "OutcomeUnknown"
    CANCELLED = "Cancelled"


VALID_ERROR_CODES = frozenset(code.value for code in ErrorCode)


class TaskError(Exception):
    def __init__(self, code: ErrorCode, field_path: str | None, message: str) -> None:
        super().__init__(f"{code.value}: {message}")
        self.code = code
        self.field_path = field_path
        self.message = message

    def to_error_record_dict(self, recorded_epoch_ms: int = 0) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "error_record",
            "code": self.code.value,
            "message": self.message,
            "field_path": self.field_path,
            "task_id": None,
            "node_id": None,
            "retryable": self.code == ErrorCode.OUTCOME_UNKNOWN,
            "recorded_epoch_ms": recorded_epoch_ms,
        }


# --- Strict JSON parsing, canonical encoding, and domain-tagged SHA-256 ---


def domain_sha256_hex(domain_tag: str, canonical_bytes: bytes) -> str:
    return hashlib.sha256(domain_tag.encode("utf-8") + b"\x00" + canonical_bytes).hexdigest()


def to_canonical_json(value: Any) -> str:
    parts: list[str] = []
    _write_canonical(value, parts)
    return "".join(parts)


def _write_canonical(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif type(value) is bool:
        out.append("true" if value else "false")
    elif type(value) is int:
        out.append(str(value))
    elif type(value) is str:
        out.append(_escape_canonical_string(value))
    elif isinstance(value, list):
        out.append("[")
        for idx, item in enumerate(value):
            if idx > 0:
                out.append(",")
            _write_canonical(item, out)
        out.append("]")
    elif isinstance(value, dict):
        out.append("{")
        for idx, (key, val) in enumerate(sorted(value.items(), key=lambda kv: kv[0])):
            if idx > 0:
                out.append(",")
            out.append(_escape_canonical_string(key))
            out.append(":")
            _write_canonical(val, out)
        out.append("}")
    else:
        raise TaskError(ErrorCode.INVALID_SCHEMA, None, f"unsupported canonical value type: {type(value)}")


def _escape_canonical_string(text: str) -> str:
    chars = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            chars.append('\\"')
        elif ch == "\\":
            chars.append("\\\\")
        elif code == 0x08:
            chars.append("\\b")
        elif code == 0x0C:
            chars.append("\\f")
        elif ch == "\n":
            chars.append("\\n")
        elif ch == "\r":
            chars.append("\\r")
        elif ch == "\t":
            chars.append("\\t")
        elif code < 0x20:
            chars.append(f"\\u{code:04x}")
        else:
            chars.append(ch)
    chars.append('"')
    return "".join(chars)


def parse_strict_json(raw_bytes: bytes) -> Any:
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise TaskError(ErrorCode.INVALID_SCHEMA, None, f"input is not valid UTF-8: {exc}") from exc

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, val in pairs:
            if key in obj:
                raise TaskError(ErrorCode.INVALID_SCHEMA, None, f"duplicate JSON object key '{key}'")
            obj[key] = val
        return obj

    def reject_float(raw: str) -> Any:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            None,
            f"floating-point or scientific notation numbers are forbidden: {raw}",
        )

    def reject_constant(raw: str) -> Any:
        raise TaskError(ErrorCode.INVALID_SCHEMA, None, f"non-finite JSON constant forbidden: {raw}")

    def parse_strict_int(raw: str) -> int:
        if raw == "-0":
            raise TaskError(ErrorCode.INVALID_SCHEMA, None, "negative zero is forbidden")
        if len(raw) > 20:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, None, "integer out of 64-bit signed range"
            )
        val = int(raw)
        if val < I64_MIN or val > I64_MAX:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, None, f"integer out of 64-bit signed range: {raw}"
            )
        return val

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=reject_duplicate_keys,
            parse_float=reject_float,
            parse_int=parse_strict_int,
            parse_constant=reject_constant,
        )
    except TaskError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise TaskError(ErrorCode.INVALID_SCHEMA, None, f"malformed JSON: {exc}") from exc

    _check_depth_and_surrogates(parsed, 0)
    return parsed


def _check_depth_and_surrogates(value: Any, depth: int) -> None:
    if depth > MAX_JSON_DEPTH:
        raise TaskError(ErrorCode.INVALID_SCHEMA, None, "JSON nesting exceeds maximum depth")
    if type(value) is str:
        for ch in value:
            if 0xD800 <= ord(ch) <= 0xDFFF:
                raise TaskError(
                    ErrorCode.INVALID_SCHEMA, None, "unpaired UTF-16 surrogate in string"
                )
    elif isinstance(value, list):
        for item in value:
            _check_depth_and_surrogates(item, depth + 1)
    elif isinstance(value, dict):
        for key, val in value.items():
            for ch in key:
                if 0xD800 <= ord(ch) <= 0xDFFF:
                    raise TaskError(
                        ErrorCode.INVALID_SCHEMA, None, "unpaired UTF-16 surrogate in object key"
                    )
            _check_depth_and_surrogates(val, depth + 1)


# --- Domain models ---


@dataclass(frozen=True)
class Budget:
    cpu_ms: int
    memory_bytes: int
    storage_bytes: int
    device_units: int
    external_calls: int
    max_delegation_depth: int

    def to_body_dict(self) -> dict[str, Any]:
        return {
            "cpu_ms": self.cpu_ms,
            "memory_bytes": self.memory_bytes,
            "storage_bytes": self.storage_bytes,
            "device_units": self.device_units,
            "external_calls": self.external_calls,
            "max_delegation_depth": self.max_delegation_depth,
        }

    def to_document_dict(self) -> dict[str, Any]:
        return {"schema_version": SCHEMA_VERSION, "kind": "budget", **self.to_body_dict()}


@dataclass(frozen=True)
class CancellationPolicy:
    triggers: list[str]
    grace_window_ms: int
    drain_mode: str
    compensation_task_ref: str | None

    def to_body_dict(self) -> dict[str, Any]:
        return {
            "triggers": list(self.triggers),
            "grace_window_ms": self.grace_window_ms,
            "drain_mode": self.drain_mode,
            "compensation_task_ref": self.compensation_task_ref,
        }

    def to_document_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "cancellation_policy",
            **self.to_body_dict(),
        }


@dataclass(frozen=True)
class TypedInput:
    name: str
    value_type: str
    source: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "value_type": self.value_type, "source": self.source}


@dataclass(frozen=True)
class TypedOutput:
    name: str
    value_type: str
    sensitivity: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "value_type": self.value_type,
            "sensitivity": self.sensitivity,
        }


@dataclass(frozen=True)
class ActionNode:
    node_id: str
    operation: str
    inputs: list[TypedInput]
    outputs: list[TypedOutput]
    side_effects: list[dict[str, Any]]
    deadline_ms: int
    max_spend: Budget
    cancellation_rule: CancellationPolicy
    depends_on: list[str]

    def to_body_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "operation": self.operation,
            "inputs": [inp.to_dict() for inp in self.inputs],
            "outputs": [out.to_dict() for out in self.outputs],
            "side_effects": [dict(effect) for effect in self.side_effects],
            "deadline_ms": self.deadline_ms,
            "max_spend": self.max_spend.to_body_dict(),
            "cancellation_rule": self.cancellation_rule.to_body_dict(),
            "depends_on": list(self.depends_on),
        }

    def to_document_dict(self) -> dict[str, Any]:
        return {"schema_version": SCHEMA_VERSION, "kind": "action_node", **self.to_body_dict()}


@dataclass(frozen=True)
class StopCondition:
    kind: str
    expression: str
    target_output: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "expression": self.expression,
            "target_output": self.target_output,
        }


@dataclass(frozen=True)
class SupervisedLoop:
    loop_id: str
    body_nodes: list[ActionNode]
    depends_on: list[str]
    max_iterations: int
    stop_condition: StopCondition
    per_iteration_budget: Budget

    def to_dict(self) -> dict[str, Any]:
        return {
            "loop_id": self.loop_id,
            "body_nodes": [node.to_body_dict() for node in self.body_nodes],
            "depends_on": list(self.depends_on),
            "max_iterations": self.max_iterations,
            "stop_condition": self.stop_condition.to_dict(),
            "per_iteration_budget": self.per_iteration_budget.to_body_dict(),
        }


@dataclass(frozen=True)
class TaskPlan:
    nodes: list[ActionNode]
    supervised_loops: list[SupervisedLoop]

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [node.to_body_dict() for node in self.nodes],
            "supervised_loops": [lp.to_dict() for lp in self.supervised_loops],
        }

    def canonical_digest(self) -> str:
        return domain_sha256_hex("auxos.task.v1.plan", to_canonical_json(self.to_dict()).encode("utf-8"))


@dataclass(frozen=True)
class PinnedInput:
    binding_name: str
    object_id: str
    content_digest: str
    allowed_readers: list[str]
    sensitivity: str
    origin: str
    resolution: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "binding_name": self.binding_name,
            "object_id": self.object_id,
            "content_digest": self.content_digest,
            "allowed_readers": list(self.allowed_readers),
            "sensitivity": self.sensitivity,
            "origin": self.origin,
            "resolution": self.resolution,
        }


@dataclass(frozen=True)
class TaskContract:
    task_id: str
    principal: str
    session_id: str
    purpose: str
    pinned_inputs: list[PinnedInput]
    plan: TaskPlan
    budget: Budget
    cancellation: CancellationPolicy
    created_epoch_ms: int

    def _without_id_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "task_contract",
            "principal": self.principal,
            "session_id": self.session_id,
            "purpose": self.purpose,
            "pinned_inputs": [inp.to_dict() for inp in self.pinned_inputs],
            "plan": self.plan.to_dict(),
            "budget": self.budget.to_body_dict(),
            "cancellation": self.cancellation.to_body_dict(),
            "created_epoch_ms": self.created_epoch_ms,
        }

    def derive_task_id(self) -> str:
        canonical = to_canonical_json(self._without_id_dict()).encode("utf-8")
        return domain_sha256_hex("auxos.task.v1.task_id", canonical)

    def to_document_dict(self) -> dict[str, Any]:
        return {**self._without_id_dict(), "task_id": self.task_id}


@dataclass(frozen=True)
class ErrorRecord:
    code: ErrorCode
    message: str
    field_path: str | None
    task_id: str | None
    node_id: str | None
    retryable: bool
    recorded_epoch_ms: int

    def to_document_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "error_record",
            "code": self.code.value,
            "message": self.message,
            "field_path": self.field_path,
            "task_id": self.task_id,
            "node_id": self.node_id,
            "retryable": self.retryable,
            "recorded_epoch_ms": self.recorded_epoch_ms,
        }


@dataclass(frozen=True)
class EvidenceRecord:
    event_id: str
    prev_event_digest: str | None
    task_id: str
    node_id: str | None
    principal: str
    decision: str
    effect_status: str
    measured_costs: dict[str, Any]
    input_digests: list[str]
    output_digests: list[str]
    component_versions: list[dict[str, str]]
    redaction: dict[str, Any]
    recorded_epoch_ms: int

    def _without_id_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "evidence_record",
            "prev_event_digest": self.prev_event_digest,
            "task_id": self.task_id,
            "node_id": self.node_id,
            "principal": self.principal,
            "decision": self.decision,
            "effect_status": self.effect_status,
            "measured_costs": dict(self.measured_costs),
            "input_digests": list(self.input_digests),
            "output_digests": list(self.output_digests),
            "component_versions": [dict(cv) for cv in self.component_versions],
            "redaction": dict(self.redaction),
            "recorded_epoch_ms": self.recorded_epoch_ms,
        }

    def derive_event_id(self) -> str:
        canonical = to_canonical_json(self._without_id_dict()).encode("utf-8")
        return domain_sha256_hex("auxos.task.v1.event_id", canonical)

    def to_document_dict(self) -> dict[str, Any]:
        return {**self._without_id_dict(), "event_id": self.event_id}


@dataclass(frozen=True)
class PinnedInputVersion:
    object_id: str
    content_digest: str

    def to_dict(self) -> dict[str, str]:
        return {"object_id": self.object_id, "content_digest": self.content_digest}


@dataclass(frozen=True)
class ApprovalBinding:
    approval_id: str
    approver_principal: str
    canonical_plan_digest: str
    payload_digest: str
    destination_identity: str
    pinned_input_versions: list[PinnedInputVersion]
    expiry_epoch_ms: int
    policy_version: str

    def _without_id_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "approval_binding",
            "approver_principal": self.approver_principal,
            "canonical_plan_digest": self.canonical_plan_digest,
            "payload_digest": self.payload_digest,
            "destination_identity": self.destination_identity,
            "pinned_input_versions": [v.to_dict() for v in self.pinned_input_versions],
            "expiry_epoch_ms": self.expiry_epoch_ms,
            "policy_version": self.policy_version,
        }

    def derive_approval_id(self) -> str:
        canonical = to_canonical_json(self._without_id_dict()).encode("utf-8")
        return domain_sha256_hex("auxos.task.v1.approval_id", canonical)

    def to_document_dict(self) -> dict[str, Any]:
        return {**self._without_id_dict(), "approval_id": self.approval_id}


@dataclass(frozen=True)
class ApprovalDispatchContext:
    canonical_plan_digest: str
    payload_digest: str
    destination_identity: str
    pinned_input_versions: list[PinnedInputVersion]
    current_epoch_ms: int
    policy_version: str


@dataclass(frozen=True)
class ValidatedDocument:
    kind: str
    value: (
        TaskContract
        | ActionNode
        | Budget
        | ErrorRecord
        | CancellationPolicy
        | EvidenceRecord
        | ApprovalBinding
    )

    def canonical_json(self) -> str:
        return to_canonical_json(self.value.to_document_dict())

    def stable_id(self) -> str:
        return domain_sha256_hex(DOMAIN_TAGS[self.kind], self.canonical_json().encode("utf-8"))


# --- Validation helpers ---


def _join_path(prefix: str | None, field: str) -> str:
    return f"{prefix}.{field}" if prefix else field


def _reject_unknown_fields(obj: dict[str, Any], allowed: frozenset[str], prefix: str | None) -> None:
    for key in sorted(obj.keys()):
        if key not in allowed:
            raise TaskError(
                ErrorCode.UNKNOWN_REQUIRED_FIELD,
                _join_path(prefix, key),
                f"unknown field '{key}' is forbidden in strict schema",
            )


def _validate_envelope_version(obj: dict[str, Any], prefix: str | None) -> None:
    path = _join_path(prefix, "schema_version")
    version = _require_str(obj, "schema_version", path)
    if version != SCHEMA_VERSION:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            path,
            f"unsupported schema_version '{version}'; expected '{SCHEMA_VERSION}'",
        )


def _check_must_understand(obj: dict[str, Any], prefix: str | None) -> None:
    if "must_understand" not in obj:
        return
    path = _join_path(prefix, "must_understand")
    items = obj["must_understand"]
    if not isinstance(items, list):
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, "must_understand must be an array of strings")
    if items:
        item = items[0]
        if type(item) is not str:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{path}[0]", "must_understand entries must be strings"
            )
        raise TaskError(
            ErrorCode.UNKNOWN_REQUIRED_FIELD,
            f"{path}[0]",
            f"unrecognized must_understand extension '{item}'",
        )


def _require_field(obj: dict[str, Any], key: str, path: str) -> Any:
    if key not in obj:
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"missing required field '{key}'")
    return obj[key]


def _require_str(obj: dict[str, Any], key: str, path: str) -> str:
    val = _require_field(obj, key, path)
    if type(val) is not str:
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"field '{key}' must be a string")
    return val


_WHITESPACE_CPS = frozenset(
    {
        *range(0x0009, 0x000E),
        *range(0x001C, 0x0021),
        0x0085,
        0x00A0,
        0x1680,
        *range(0x2000, 0x200B),
        0x2028,
        0x2029,
        0x202F,
        0x205F,
        0x3000,
    }
)


def _is_whitespace_char(ch: str) -> bool:
    return ord(ch) in _WHITESPACE_CPS


def _is_control_char(ch: str) -> bool:
    cp = ord(ch)
    return cp < 0x20 or 0x7F <= cp <= 0x9F


def _is_blank_str(value: str) -> bool:
    return not value or all(_is_whitespace_char(ch) for ch in value)


def _ascii_lower(value: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in value)


def _require_non_empty_str(obj: dict[str, Any], key: str, path: str) -> str:
    val = _require_str(obj, key, path)
    if _is_blank_str(val):
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, "string value must not be empty")
    return val


def _require_opt_str(obj: dict[str, Any], key: str, path: str) -> str | None:
    val = _require_field(obj, key, path)
    if val is None:
        return None
    if type(val) is not str:
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"field '{key}' must be a string or null")
    if _is_blank_str(val):
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, "string value must not be empty")
    return val


def _require_bool(obj: dict[str, Any], key: str, path: str) -> bool:
    val = _require_field(obj, key, path)
    if type(val) is not bool:
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"field '{key}' must be a boolean")
    return val


def _require_u64(obj: dict[str, Any], key: str, path: str) -> int:
    val = _require_field(obj, key, path)
    if type(val) is not int:
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"field '{key}' must be an integer")
    if val < 0:
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"field '{key}' must be non-negative")
    return val


def _require_opt_u64(obj: dict[str, Any], key: str, path: str) -> int | None:
    val = _require_field(obj, key, path)
    if val is None:
        return None
    if type(val) is not int:
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"field '{key}' must be an integer or null")
    if val < 0:
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"field '{key}' must be non-negative")
    return val


def _require_dict(obj: dict[str, Any], key: str, path: str) -> dict[str, Any]:
    val = _require_field(obj, key, path)
    if not isinstance(val, dict):
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"field '{key}' must be an object")
    return val


def _require_list(obj: dict[str, Any], key: str, path: str) -> list[Any]:
    val = _require_field(obj, key, path)
    if not isinstance(val, list):
        raise TaskError(ErrorCode.INVALID_SCHEMA, path, f"field '{key}' must be an array")
    return val


def _validate_sha256_hex(value: str, path: str) -> None:
    if len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            path,
            "expected 64 lowercase hexadecimal SHA-256 characters",
        )


def validate_concrete_target(value: str, path: str) -> None:
    if not value or any(_is_whitespace_char(ch) or _is_control_char(ch) for ch in value):
        raise TaskError(
            ErrorCode.AMBIGUOUS_TARGET,
            path,
            "target must be a non-empty concrete identifier without whitespace or control chars",
        )
    if any(ch in value for ch in ("*", "?", "[", "]")):
        raise TaskError(
            ErrorCode.AMBIGUOUS_TARGET,
            path,
            f"wildcard or glob target '{value}' is forbidden",
        )
    if "${" in value or "{{" in value or "}}" in value:
        raise TaskError(
            ErrorCode.AMBIGUOUS_TARGET,
            path,
            f"unresolved template target '{value}' is forbidden",
        )
    if ".." in value:
        raise TaskError(
            ErrorCode.AMBIGUOUS_TARGET,
            path,
            f"relative path traversal target '{value}' is forbidden",
        )
    lower = _ascii_lower(value)
    if any(lower.startswith(prefix) for prefix in ALIAS_PREFIXES):
        raise TaskError(
            ErrorCode.AMBIGUOUS_TARGET,
            path,
            f"unresolved alias target '{value}' is forbidden",
        )
    if lower in BARE_ALIASES:
        raise TaskError(
            ErrorCode.AMBIGUOUS_TARGET,
            path,
            f"unresolved bare alias target '{value}' is forbidden",
        )


def _validate_destination_identity(value: str, path: str) -> None:
    validate_concrete_target(value, path)
    if "://" not in value:
        raise TaskError(
            ErrorCode.AMBIGUOUS_TARGET,
            path,
            f"destination_identity '{value}' must include an explicit '<scheme>://<authority>'",
        )
    scheme, rest = value.split("://", 1)
    valid_scheme = (
        bool(scheme)
        and "a" <= scheme[0] <= "z"
        and all("a" <= c <= "z" or "0" <= c <= "9" or c in "+-." for c in scheme)
    )
    authority = rest.split("/", 1)[0]
    if not valid_scheme or not authority:
        raise TaskError(
            ErrorCode.AMBIGUOUS_TARGET,
            path,
            f"destination_identity '{value}' must have a valid scheme and concrete authority",
        )


def _validate_identifier(value: str, path: str) -> None:
    validate_concrete_target(value, path)
    if "." in value or ":" in value:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            path,
            f"identifier '{value}' must not contain '.' or ':'",
        )


# --- Schema validators ---


def parse_and_validate(raw_bytes: bytes) -> ValidatedDocument:
    root = parse_strict_json(raw_bytes)
    if not isinstance(root, dict):
        raise TaskError(ErrorCode.INVALID_SCHEMA, None, "document root must be a JSON object")
    _validate_envelope_version(root, None)
    kind = _require_str(root, "kind", "kind")
    if kind not in DOMAIN_TAGS:
        raise TaskError(ErrorCode.INVALID_SCHEMA, "kind", f"unsupported document kind '{kind}'")
    _check_must_understand(root, None)

    if kind == "task_contract":
        return ValidatedDocument(kind, _parse_task_contract(root))
    if kind == "action_node":
        return ValidatedDocument(kind, _parse_standalone_action_node(root))
    if kind == "budget":
        return ValidatedDocument(kind, _parse_standalone_budget(root))
    if kind == "error_record":
        return ValidatedDocument(kind, _parse_error_record(root))
    if kind == "cancellation_policy":
        return ValidatedDocument(kind, _parse_standalone_cancellation(root))
    if kind == "evidence_record":
        return ValidatedDocument(kind, _parse_evidence_record(root))
    return ValidatedDocument(kind, _parse_approval_binding(root, None))


def _parse_standalone_budget(obj: dict[str, Any]) -> Budget:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "schema_version",
                "kind",
                "must_understand",
                "cpu_ms",
                "memory_bytes",
                "storage_bytes",
                "device_units",
                "external_calls",
                "max_delegation_depth",
            }
        ),
        None,
    )
    return _parse_budget_fields(obj, None)


def _parse_budget_body(obj: dict[str, Any], prefix: str) -> Budget:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "cpu_ms",
                "memory_bytes",
                "storage_bytes",
                "device_units",
                "external_calls",
                "max_delegation_depth",
            }
        ),
        prefix,
    )
    return _parse_budget_fields(obj, prefix)


def _parse_budget_fields(obj: dict[str, Any], prefix: str | None) -> Budget:
    cpu_path = _join_path(prefix, "cpu_ms")
    mem_path = _join_path(prefix, "memory_bytes")
    sto_path = _join_path(prefix, "storage_bytes")
    dev_path = _join_path(prefix, "device_units")
    ext_path = _join_path(prefix, "external_calls")
    depth_path = _join_path(prefix, "max_delegation_depth")

    cpu_ms = _require_u64(obj, "cpu_ms", cpu_path)
    memory_bytes = _require_u64(obj, "memory_bytes", mem_path)
    storage_bytes = _require_u64(obj, "storage_bytes", sto_path)
    device_units = _require_u64(obj, "device_units", dev_path)
    external_calls = _require_u64(obj, "external_calls", ext_path)
    max_delegation_depth = _require_u64(obj, "max_delegation_depth", depth_path)

    if cpu_ms == 0:
        raise TaskError(ErrorCode.INVALID_SCHEMA, cpu_path, "cpu_ms must be >= 1")
    if memory_bytes == 0:
        raise TaskError(ErrorCode.INVALID_SCHEMA, mem_path, "memory_bytes must be >= 1")
    if cpu_ms > MAX_BUDGET_CPU_MS:
        raise TaskError(
            ErrorCode.BUDGET_EXCEEDED, cpu_path, f"cpu_ms {cpu_ms} exceeds hard cap {MAX_BUDGET_CPU_MS}"
        )
    if memory_bytes > MAX_BUDGET_MEMORY_BYTES:
        raise TaskError(
            ErrorCode.BUDGET_EXCEEDED,
            mem_path,
            f"memory_bytes {memory_bytes} exceeds hard cap {MAX_BUDGET_MEMORY_BYTES}",
        )
    if storage_bytes > MAX_BUDGET_STORAGE_BYTES:
        raise TaskError(
            ErrorCode.BUDGET_EXCEEDED,
            sto_path,
            f"storage_bytes {storage_bytes} exceeds hard cap {MAX_BUDGET_STORAGE_BYTES}",
        )
    if device_units > MAX_BUDGET_DEVICE_UNITS:
        raise TaskError(
            ErrorCode.BUDGET_EXCEEDED,
            dev_path,
            f"device_units {device_units} exceeds hard cap {MAX_BUDGET_DEVICE_UNITS}",
        )
    if external_calls > MAX_BUDGET_EXTERNAL_CALLS:
        raise TaskError(
            ErrorCode.BUDGET_EXCEEDED,
            ext_path,
            f"external_calls {external_calls} exceeds hard cap {MAX_BUDGET_EXTERNAL_CALLS}",
        )
    if max_delegation_depth > MAX_DELEGATION_DEPTH:
        raise TaskError(
            ErrorCode.BUDGET_EXCEEDED,
            depth_path,
            f"max_delegation_depth {max_delegation_depth} exceeds hard cap {MAX_DELEGATION_DEPTH}",
        )
    return Budget(
        cpu_ms=cpu_ms,
        memory_bytes=memory_bytes,
        storage_bytes=storage_bytes,
        device_units=device_units,
        external_calls=external_calls,
        max_delegation_depth=max_delegation_depth,
    )


def _check_budget_within(child: Budget, parent: Budget, path: str) -> None:
    for field_name in (
        "cpu_ms",
        "memory_bytes",
        "storage_bytes",
        "device_units",
        "external_calls",
        "max_delegation_depth",
    ):
        if getattr(child, field_name) > getattr(parent, field_name):
            raise TaskError(
                ErrorCode.BUDGET_EXCEEDED,
                f"{path}.{field_name}",
                f"child {field_name} exceeds task budget",
            )


def _parse_standalone_cancellation(obj: dict[str, Any]) -> CancellationPolicy:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "schema_version",
                "kind",
                "must_understand",
                "triggers",
                "grace_window_ms",
                "drain_mode",
                "compensation_task_ref",
            }
        ),
        None,
    )
    return _parse_cancellation_fields(obj, None)


def _parse_cancellation_body(obj: dict[str, Any], prefix: str) -> CancellationPolicy:
    _reject_unknown_fields(
        obj,
        frozenset({"triggers", "grace_window_ms", "drain_mode", "compensation_task_ref"}),
        prefix,
    )
    return _parse_cancellation_fields(obj, prefix)


def _parse_cancellation_fields(obj: dict[str, Any], prefix: str | None) -> CancellationPolicy:
    trig_path = _join_path(prefix, "triggers")
    raw_triggers = _require_list(obj, "triggers", trig_path)
    if not raw_triggers:
        raise TaskError(ErrorCode.INVALID_SCHEMA, trig_path, "triggers must not be empty")
    triggers: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(raw_triggers):
        if type(item) is not str:
            raise TaskError(ErrorCode.INVALID_SCHEMA, f"{trig_path}[{idx}]", "trigger must be a string")
        if item not in VALID_CANCEL_TRIGGERS:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{trig_path}[{idx}]", f"unknown cancellation trigger '{item}'"
            )
        if item in seen:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{trig_path}[{idx}]", f"duplicate cancellation trigger '{item}'"
            )
        seen.add(item)
        triggers.append(item)

    grace_path = _join_path(prefix, "grace_window_ms")
    grace_window_ms = _require_u64(obj, "grace_window_ms", grace_path)
    if grace_window_ms > MAX_GRACE_WINDOW_MS:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            grace_path,
            f"grace_window_ms {grace_window_ms} exceeds cap {MAX_GRACE_WINDOW_MS}",
        )

    drain_path = _join_path(prefix, "drain_mode")
    drain_mode = _require_str(obj, "drain_mode", drain_path)
    if drain_mode not in VALID_DRAIN_MODES:
        raise TaskError(ErrorCode.INVALID_SCHEMA, drain_path, f"unknown drain_mode '{drain_mode}'")

    comp_path = _join_path(prefix, "compensation_task_ref")
    comp_raw = _require_field(obj, "compensation_task_ref", comp_path)
    if comp_raw is None:
        compensation_task_ref = None
    elif type(comp_raw) is str:
        validate_concrete_target(comp_raw, comp_path)
        compensation_task_ref = comp_raw
    else:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA, comp_path, "compensation_task_ref must be a string or null"
        )

    return CancellationPolicy(
        triggers=triggers,
        grace_window_ms=grace_window_ms,
        drain_mode=drain_mode,
        compensation_task_ref=compensation_task_ref,
    )


def _parse_standalone_action_node(obj: dict[str, Any]) -> ActionNode:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "schema_version",
                "kind",
                "must_understand",
                "node_id",
                "operation",
                "inputs",
                "outputs",
                "side_effects",
                "deadline_ms",
                "max_spend",
                "cancellation_rule",
                "depends_on",
            }
        ),
        None,
    )
    return _parse_action_node_fields(obj, None)


def _parse_action_node_body(obj: dict[str, Any], prefix: str) -> ActionNode:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "node_id",
                "operation",
                "inputs",
                "outputs",
                "side_effects",
                "deadline_ms",
                "max_spend",
                "cancellation_rule",
                "depends_on",
            }
        ),
        prefix,
    )
    return _parse_action_node_fields(obj, prefix)


def _validate_input_source_syntax(source: str, path: str) -> None:
    validate_concrete_target(source, path)
    if source.startswith("pinned:"):
        validate_concrete_target(source[len("pinned:") :], path)
        return
    if source.startswith("node:"):
        node_ref = source[len("node:") :]
        parts = node_ref.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA,
                path,
                "node input source must have format 'node:<node_id>.<output_name>'",
            )
        validate_concrete_target(parts[0], path)
        validate_concrete_target(parts[1], path)
        return
    if source.startswith("literal_digest:"):
        _validate_sha256_hex(source[len("literal_digest:") :], path)
        return
    raise TaskError(
        ErrorCode.INVALID_SCHEMA,
        path,
        f"input source '{source}' must start with 'pinned:', 'node:', or 'literal_digest:'",
    )


def _parse_effect(obj: dict[str, Any], path: str) -> dict[str, Any]:
    kind_path = f"{path}.kind"
    kind = _require_str(obj, "kind", kind_path)
    if kind == "pure":
        _reject_unknown_fields(obj, frozenset({"kind"}), path)
        return {"kind": "pure"}
    if kind == "local_branch_write":
        _reject_unknown_fields(obj, frozenset({"kind", "branch_id", "target_object_id"}), path)
        branch_id = _require_str(obj, "branch_id", f"{path}.branch_id")
        validate_concrete_target(branch_id, f"{path}.branch_id")
        target_object_id = _require_str(obj, "target_object_id", f"{path}.target_object_id")
        validate_concrete_target(target_object_id, f"{path}.target_object_id")
        return {
            "kind": "local_branch_write",
            "branch_id": branch_id,
            "target_object_id": target_object_id,
        }
    if kind == "external_dispatch":
        _reject_unknown_fields(
            obj,
            frozenset({"kind", "destination_identity", "deduplication_mode", "requires_approval"}),
            path,
        )
        destination_identity = _require_str(
            obj, "destination_identity", f"{path}.destination_identity"
        )
        _validate_destination_identity(destination_identity, f"{path}.destination_identity")
        dedup = _require_str(obj, "deduplication_mode", f"{path}.deduplication_mode")
        if dedup not in VALID_DEDUP_MODES:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA,
                f"{path}.deduplication_mode",
                f"unknown deduplication_mode '{dedup}'",
            )
        requires_approval = _require_bool(obj, "requires_approval", f"{path}.requires_approval")
        if not requires_approval:
            raise TaskError(
                ErrorCode.INSUFFICIENT_AUTHORITY,
                f"{path}.requires_approval",
                "external_dispatch must declare requires_approval=true",
            )
        return {
            "kind": "external_dispatch",
            "destination_identity": destination_identity,
            "deduplication_mode": dedup,
            "requires_approval": True,
        }
    raise TaskError(ErrorCode.INVALID_SCHEMA, kind_path, f"unknown side_effect kind '{kind}'")


def _parse_action_node_fields(obj: dict[str, Any], prefix: str | None) -> ActionNode:
    node_id_path = _join_path(prefix, "node_id")
    node_id = _require_str(obj, "node_id", node_id_path)
    _validate_identifier(node_id, node_id_path)

    operation = _require_non_empty_str(obj, "operation", _join_path(prefix, "operation"))

    inputs_path = _join_path(prefix, "inputs")
    raw_inputs = _require_list(obj, "inputs", inputs_path)
    inputs: list[TypedInput] = []
    seen_inputs: set[str] = set()
    for idx, item in enumerate(raw_inputs):
        item_path = f"{inputs_path}[{idx}]"
        if not isinstance(item, dict):
            raise TaskError(ErrorCode.INVALID_SCHEMA, item_path, "input binding must be an object")
        _reject_unknown_fields(item, frozenset({"name", "value_type", "source"}), item_path)
        name = _require_non_empty_str(item, "name", f"{item_path}.name")
        if name in seen_inputs:
            raise TaskError(
                ErrorCode.AMBIGUOUS_TARGET, f"{item_path}.name", f"duplicate input binding name '{name}'"
            )
        seen_inputs.add(name)
        value_type = _require_non_empty_str(item, "value_type", f"{item_path}.value_type")
        source = _require_str(item, "source", f"{item_path}.source")
        _validate_input_source_syntax(source, f"{item_path}.source")
        inputs.append(TypedInput(name=name, value_type=value_type, source=source))

    outputs_path = _join_path(prefix, "outputs")
    raw_outputs = _require_list(obj, "outputs", outputs_path)
    if not raw_outputs:
        raise TaskError(ErrorCode.INVALID_SCHEMA, outputs_path, "outputs must not be empty")
    outputs: list[TypedOutput] = []
    seen_outputs: set[str] = set()
    for idx, item in enumerate(raw_outputs):
        item_path = f"{outputs_path}[{idx}]"
        if not isinstance(item, dict):
            raise TaskError(ErrorCode.INVALID_SCHEMA, item_path, "output must be an object")
        _reject_unknown_fields(item, frozenset({"name", "value_type", "sensitivity"}), item_path)
        name = _require_str(item, "name", f"{item_path}.name")
        _validate_identifier(name, f"{item_path}.name")
        if name in seen_outputs:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{item_path}.name", f"duplicate output name '{name}'"
            )
        seen_outputs.add(name)
        value_type = _require_non_empty_str(item, "value_type", f"{item_path}.value_type")
        sensitivity = _require_str(item, "sensitivity", f"{item_path}.sensitivity")
        if sensitivity not in VALID_SENSITIVITIES:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA,
                f"{item_path}.sensitivity",
                f"unknown sensitivity '{sensitivity}'",
            )
        outputs.append(TypedOutput(name=name, value_type=value_type, sensitivity=sensitivity))

    effects_path = _join_path(prefix, "side_effects")
    raw_effects = _require_list(obj, "side_effects", effects_path)
    if not raw_effects:
        raise TaskError(ErrorCode.INVALID_SCHEMA, effects_path, "side_effects must not be empty")
    side_effects: list[dict[str, Any]] = []
    has_pure = False
    for idx, item in enumerate(raw_effects):
        item_path = f"{effects_path}[{idx}]"
        if not isinstance(item, dict):
            raise TaskError(ErrorCode.INVALID_SCHEMA, item_path, "side_effect must be an object")
        effect = _parse_effect(item, item_path)
        if effect["kind"] == "pure":
            has_pure = True
        side_effects.append(effect)
    if has_pure and len(side_effects) > 1:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            effects_path,
            "'pure' side_effect cannot be combined with other side effects",
        )

    deadline_path = _join_path(prefix, "deadline_ms")
    deadline_ms = _require_u64(obj, "deadline_ms", deadline_path)
    if deadline_ms == 0 or deadline_ms > MAX_DEADLINE_MS:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA, deadline_path, f"deadline_ms must be in 1..={MAX_DEADLINE_MS}"
        )

    spend_path = _join_path(prefix, "max_spend")
    max_spend = _parse_budget_body(_require_dict(obj, "max_spend", spend_path), spend_path)

    cancel_path = _join_path(prefix, "cancellation_rule")
    cancellation_rule = _parse_cancellation_body(
        _require_dict(obj, "cancellation_rule", cancel_path), cancel_path
    )

    deps_path = _join_path(prefix, "depends_on")
    raw_deps = _require_list(obj, "depends_on", deps_path)
    depends_on: list[str] = []
    seen_deps: set[str] = set()
    for idx, item in enumerate(raw_deps):
        if type(item) is not str:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{deps_path}[{idx}]", "depends_on entries must be strings"
            )
        validate_concrete_target(item, f"{deps_path}[{idx}]")
        if item == node_id:
            raise TaskError(
                ErrorCode.UNBOUNDED_CYCLE,
                f"{deps_path}[{idx}]",
                f"node '{node_id}' cannot depend on itself",
            )
        if item in seen_deps:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{deps_path}[{idx}]", f"duplicate dependency '{item}'"
            )
        seen_deps.add(item)
        depends_on.append(item)

    return ActionNode(
        node_id=node_id,
        operation=operation,
        inputs=inputs,
        outputs=outputs,
        side_effects=side_effects,
        deadline_ms=deadline_ms,
        max_spend=max_spend,
        cancellation_rule=cancellation_rule,
        depends_on=depends_on,
    )


def _parse_task_contract(obj: dict[str, Any]) -> TaskContract:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "schema_version",
                "kind",
                "must_understand",
                "task_id",
                "principal",
                "session_id",
                "purpose",
                "pinned_inputs",
                "plan",
                "budget",
                "cancellation",
                "created_epoch_ms",
            }
        ),
        None,
    )

    raw_inputs = _require_list(obj, "pinned_inputs", "pinned_inputs")
    pinned_inputs: list[PinnedInput] = []
    seen_bindings: set[str] = set()
    seen_object_digests: dict[str, str] = {}
    for idx, item in enumerate(raw_inputs):
        item_path = f"pinned_inputs[{idx}]"
        if not isinstance(item, dict):
            raise TaskError(ErrorCode.INVALID_SCHEMA, item_path, "pinned_input must be an object")
        _reject_unknown_fields(
            item,
            frozenset(
                {
                    "binding_name",
                    "object_id",
                    "content_digest",
                    "allowed_readers",
                    "sensitivity",
                    "origin",
                    "resolution",
                }
            ),
            item_path,
        )
        binding_name = _require_str(item, "binding_name", f"{item_path}.binding_name")
        _validate_identifier(binding_name, f"{item_path}.binding_name")
        if binding_name in seen_bindings:
            raise TaskError(
                ErrorCode.AMBIGUOUS_TARGET,
                f"{item_path}.binding_name",
                f"duplicate conflicting pinned_input binding_name '{binding_name}'",
            )
        seen_bindings.add(binding_name)

        object_id = _require_str(item, "object_id", f"{item_path}.object_id")
        validate_concrete_target(object_id, f"{item_path}.object_id")

        content_digest = _require_str(item, "content_digest", f"{item_path}.content_digest")
        validate_concrete_target(content_digest, f"{item_path}.content_digest")
        _validate_sha256_hex(content_digest, f"{item_path}.content_digest")

        if object_id in seen_object_digests:
            if seen_object_digests[object_id] != content_digest:
                raise TaskError(
                    ErrorCode.AMBIGUOUS_TARGET,
                    f"{item_path}.object_id",
                    f"conflicting content_digest bindings for object_id '{object_id}' without picker resolution",
                )
        else:
            seen_object_digests[object_id] = content_digest

        readers_path = f"{item_path}.allowed_readers"
        raw_readers = _require_list(item, "allowed_readers", readers_path)
        if not raw_readers:
            raise TaskError(ErrorCode.AMBIGUOUS_TARGET, readers_path, "allowed_readers must not be empty")
        allowed_readers: list[str] = []
        seen_readers: set[str] = set()
        for ridx, rval in enumerate(raw_readers):
            rpath = f"{readers_path}[{ridx}]"
            if type(rval) is not str:
                raise TaskError(ErrorCode.INVALID_SCHEMA, rpath, "allowed_readers entries must be strings")
            validate_concrete_target(rval, rpath)
            if rval in seen_readers:
                raise TaskError(ErrorCode.INVALID_SCHEMA, rpath, f"duplicate reader '{rval}'")
            seen_readers.add(rval)
            allowed_readers.append(rval)

        sensitivity = _require_str(item, "sensitivity", f"{item_path}.sensitivity")
        if sensitivity not in VALID_SENSITIVITIES:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA,
                f"{item_path}.sensitivity",
                f"unknown sensitivity '{sensitivity}'",
            )

        origin = _require_non_empty_str(item, "origin", f"{item_path}.origin")

        res_path = f"{item_path}.resolution"
        resolution = _require_str(item, "resolution", res_path)
        if resolution == "unresolved":
            raise TaskError(
                ErrorCode.AMBIGUOUS_TARGET,
                res_path,
                "pinned input resolution is unresolved; picker resolution required",
            )
        if resolution not in ("explicit", "picker_resolved"):
            raise TaskError(ErrorCode.INVALID_SCHEMA, res_path, f"unknown resolution '{resolution}'")

        pinned_inputs.append(
            PinnedInput(
                binding_name=binding_name,
                object_id=object_id,
                content_digest=content_digest,
                allowed_readers=allowed_readers,
                sensitivity=sensitivity,
                origin=origin,
                resolution=resolution,
            )
        )

    plan = _parse_task_plan(_require_dict(obj, "plan", "plan"), seen_bindings)
    budget = _parse_budget_body(_require_dict(obj, "budget", "budget"), "budget")

    for idx, node in enumerate(plan.nodes):
        _check_budget_within(node.max_spend, budget, f"plan.nodes[{idx}].max_spend")
    for lidx, lp in enumerate(plan.supervised_loops):
        lp_path = f"plan.supervised_loops[{lidx}]"
        for bidx, bnode in enumerate(lp.body_nodes):
            _check_budget_within(
                bnode.max_spend, lp.per_iteration_budget, f"{lp_path}.body_nodes[{bidx}].max_spend"
            )
        total_budget = Budget(
            cpu_ms=lp.per_iteration_budget.cpu_ms * lp.max_iterations,
            memory_bytes=lp.per_iteration_budget.memory_bytes,
            storage_bytes=lp.per_iteration_budget.storage_bytes * lp.max_iterations,
            device_units=lp.per_iteration_budget.device_units * lp.max_iterations,
            external_calls=lp.per_iteration_budget.external_calls * lp.max_iterations,
            max_delegation_depth=lp.per_iteration_budget.max_delegation_depth,
        )
        _check_budget_within(total_budget, budget, f"{lp_path}.per_iteration_budget")

    cancellation = _parse_cancellation_body(
        _require_dict(obj, "cancellation", "cancellation"), "cancellation"
    )
    principal = _require_str(obj, "principal", "principal")
    validate_concrete_target(principal, "principal")
    session_id = _require_non_empty_str(obj, "session_id", "session_id")
    purpose = _require_non_empty_str(obj, "purpose", "purpose")
    created_epoch_ms = _require_u64(obj, "created_epoch_ms", "created_epoch_ms")

    task_id = _require_str(obj, "task_id", "task_id")
    _validate_sha256_hex(task_id, "task_id")

    contract = TaskContract(
        task_id=task_id,
        principal=principal,
        session_id=session_id,
        purpose=purpose,
        pinned_inputs=pinned_inputs,
        plan=plan,
        budget=budget,
        cancellation=cancellation,
        created_epoch_ms=created_epoch_ms,
    )
    expected = contract.derive_task_id()
    if contract.task_id != expected:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            "task_id",
            f"task_id '{contract.task_id}' does not match derived canonical digest '{expected}'",
        )
    return contract


def _parse_task_plan(obj: dict[str, Any], pinned_bindings: set[str]) -> TaskPlan:
    _reject_unknown_fields(obj, frozenset({"nodes", "supervised_loops"}), "plan")

    raw_nodes = _require_list(obj, "nodes", "plan.nodes")
    if not raw_nodes:
        raise TaskError(ErrorCode.INVALID_SCHEMA, "plan.nodes", "plan.nodes must not be empty")
    nodes: list[ActionNode] = []
    all_ids: set[str] = set()
    outer_ids: set[str] = set()
    for idx, item in enumerate(raw_nodes):
        path = f"plan.nodes[{idx}]"
        if not isinstance(item, dict):
            raise TaskError(ErrorCode.INVALID_SCHEMA, path, "action node must be an object")
        node = _parse_action_node_body(item, path)
        if node.node_id in all_ids:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{path}.node_id", f"duplicate node_id '{node.node_id}'"
            )
        all_ids.add(node.node_id)
        outer_ids.add(node.node_id)
        nodes.append(node)

    raw_loops = _require_list(obj, "supervised_loops", "plan.supervised_loops")
    supervised_loops: list[SupervisedLoop] = []
    for idx, item in enumerate(raw_loops):
        path = f"plan.supervised_loops[{idx}]"
        if not isinstance(item, dict):
            raise TaskError(ErrorCode.INVALID_SCHEMA, path, "supervised loop must be an object")
        lp = _parse_supervised_loop(item, path, all_ids)
        outer_ids.add(lp.loop_id)
        supervised_loops.append(lp)

    outer_deps: dict[str, list[str]] = {}
    for idx, node in enumerate(nodes):
        for dep in node.depends_on:
            if dep not in outer_ids:
                raise TaskError(
                    ErrorCode.INVALID_SCHEMA,
                    f"plan.nodes[{idx}].depends_on",
                    f"unknown dependency '{dep}'",
                )
        outer_deps[node.node_id] = node.depends_on
    for idx, lp in enumerate(supervised_loops):
        for dep in lp.depends_on:
            if dep not in outer_ids:
                raise TaskError(
                    ErrorCode.INVALID_SCHEMA,
                    f"plan.supervised_loops[{idx}].depends_on",
                    f"unknown dependency '{dep}'",
                )
        outer_deps[lp.loop_id] = lp.depends_on

    _verify_acyclic(outer_deps, "plan")

    outer_outputs: dict[str, set[tuple[str, str]]] = {}
    for node in nodes:
        outer_outputs[node.node_id] = {(node.node_id, out.name) for out in node.outputs}
    for lp in supervised_loops:
        outer_outputs[lp.loop_id] = {
            (bnode.node_id, out.name) for bnode in lp.body_nodes for out in bnode.outputs
        }

    outer_ancestors = _compute_ancestors(outer_deps)
    for idx, node in enumerate(nodes):
        avail = _collect_ancestor_outputs(outer_ancestors[node.node_id], outer_outputs)
        _validate_node_inputs_in_plan(node, pinned_bindings, avail, f"plan.nodes[{idx}]")

    for lidx, lp in enumerate(supervised_loops):
        outer_avail = _collect_ancestor_outputs(outer_ancestors[lp.loop_id], outer_outputs)
        body_deps = {bnode.node_id: bnode.depends_on for bnode in lp.body_nodes}
        body_outputs = {
            bnode.node_id: {(bnode.node_id, out.name) for out in bnode.outputs}
            for bnode in lp.body_nodes
        }
        body_ancestors = _compute_ancestors(body_deps)
        for bidx, bnode in enumerate(lp.body_nodes):
            avail = outer_avail | _collect_ancestor_outputs(body_ancestors[bnode.node_id], body_outputs)
            _validate_node_inputs_in_plan(
                bnode,
                pinned_bindings,
                avail,
                f"plan.supervised_loops[{lidx}].body_nodes[{bidx}]",
            )

    return TaskPlan(nodes=nodes, supervised_loops=supervised_loops)


def _parse_supervised_loop(
    obj: dict[str, Any], path: str, all_ids: set[str]
) -> SupervisedLoop:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "loop_id",
                "body_nodes",
                "depends_on",
                "max_iterations",
                "stop_condition",
                "per_iteration_budget",
            }
        ),
        path,
    )

    loop_id_path = f"{path}.loop_id"
    loop_id = _require_str(obj, "loop_id", loop_id_path)
    _validate_identifier(loop_id, loop_id_path)
    if loop_id in all_ids:
        raise TaskError(ErrorCode.INVALID_SCHEMA, loop_id_path, f"duplicate loop_id '{loop_id}'")
    all_ids.add(loop_id)

    max_iter_path = f"{path}.max_iterations"
    raw_max_iter = obj.get("max_iterations")
    if raw_max_iter is None:
        raise TaskError(
            ErrorCode.UNBOUNDED_CYCLE, max_iter_path, "supervised_loop requires finite max_iterations"
        )
    if type(raw_max_iter) is not int:
        raise TaskError(ErrorCode.INVALID_SCHEMA, max_iter_path, "max_iterations must be an integer")
    if raw_max_iter < 1 or raw_max_iter > MAX_LOOP_ITERATIONS:
        raise TaskError(
            ErrorCode.UNBOUNDED_CYCLE,
            max_iter_path,
            f"supervised_loop max_iterations {raw_max_iter} must be in 1..={MAX_LOOP_ITERATIONS}",
        )
    max_iterations = raw_max_iter

    stop_path = f"{path}.stop_condition"
    raw_stop = obj.get("stop_condition")
    if raw_stop is None:
        raise TaskError(
            ErrorCode.UNBOUNDED_CYCLE,
            stop_path,
            "supervised_loop requires a non-empty typed stop_condition",
        )
    if not isinstance(raw_stop, dict):
        raise TaskError(ErrorCode.INVALID_SCHEMA, stop_path, "stop_condition must be an object")
    _reject_unknown_fields(raw_stop, frozenset({"kind", "expression", "target_output"}), stop_path)
    stop_kind = _require_str(raw_stop, "kind", f"{stop_path}.kind")
    if stop_kind not in VALID_STOP_KINDS:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA, f"{stop_path}.kind", f"unknown stop_condition kind '{stop_kind}'"
        )
    expression = _require_str(raw_stop, "expression", f"{stop_path}.expression")
    if _is_blank_str(expression):
        raise TaskError(
            ErrorCode.UNBOUNDED_CYCLE,
            f"{stop_path}.expression",
            "stop_condition.expression must not be empty",
        )
    target_output = _require_str(raw_stop, "target_output", f"{stop_path}.target_output")
    if _is_blank_str(target_output):
        raise TaskError(
            ErrorCode.UNBOUNDED_CYCLE,
            f"{stop_path}.target_output",
            "stop_condition.target_output must not be empty",
        )

    budget_path = f"{path}.per_iteration_budget"
    raw_budget = obj.get("per_iteration_budget")
    if raw_budget is None:
        raise TaskError(
            ErrorCode.UNBOUNDED_CYCLE,
            budget_path,
            "supervised_loop requires a finite per_iteration_budget",
        )
    if not isinstance(raw_budget, dict):
        raise TaskError(ErrorCode.INVALID_SCHEMA, budget_path, "per_iteration_budget must be an object")
    per_iteration_budget = _parse_budget_body(raw_budget, budget_path)

    body_path = f"{path}.body_nodes"
    raw_body = _require_list(obj, "body_nodes", body_path)
    if not raw_body:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA, body_path, "supervised_loop.body_nodes must not be empty"
        )
    body_nodes: list[ActionNode] = []
    body_ids: set[str] = set()
    declared_body_outputs: set[str] = set()
    for idx, item in enumerate(raw_body):
        item_path = f"{body_path}[{idx}]"
        if not isinstance(item, dict):
            raise TaskError(ErrorCode.INVALID_SCHEMA, item_path, "body node must be an object")
        node = _parse_action_node_body(item, item_path)
        if node.node_id in all_ids:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{item_path}.node_id", f"duplicate node_id '{node.node_id}'"
            )
        all_ids.add(node.node_id)
        body_ids.add(node.node_id)
        for out in node.outputs:
            declared_body_outputs.add(f"{node.node_id}.{out.name}")
        body_nodes.append(node)

    body_deps: dict[str, list[str]] = {}
    for idx, bnode in enumerate(body_nodes):
        for dep in bnode.depends_on:
            if dep not in body_ids:
                raise TaskError(
                    ErrorCode.INVALID_SCHEMA,
                    f"{body_path}[{idx}].depends_on",
                    f"body node dependency '{dep}' must reference a node in the same loop body",
                )
        body_deps[bnode.node_id] = bnode.depends_on
    _verify_acyclic(body_deps, body_path)

    if target_output not in declared_body_outputs:
        raise TaskError(
            ErrorCode.UNBOUNDED_CYCLE,
            f"{stop_path}.target_output",
            f"stop_condition.target_output '{target_output}' does not match any declared body node output",
        )

    deps_path = f"{path}.depends_on"
    raw_deps = _require_list(obj, "depends_on", deps_path)
    depends_on: list[str] = []
    seen_deps: set[str] = set()
    for idx, item in enumerate(raw_deps):
        if type(item) is not str:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{deps_path}[{idx}]", "depends_on entries must be strings"
            )
        validate_concrete_target(item, f"{deps_path}[{idx}]")
        if item == loop_id:
            raise TaskError(
                ErrorCode.UNBOUNDED_CYCLE,
                f"{deps_path}[{idx}]",
                f"supervised_loop '{loop_id}' cannot depend on itself",
            )
        if item in seen_deps:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, f"{deps_path}[{idx}]", f"duplicate dependency '{item}'"
            )
        seen_deps.add(item)
        depends_on.append(item)

    return SupervisedLoop(
        loop_id=loop_id,
        body_nodes=body_nodes,
        depends_on=depends_on,
        max_iterations=max_iterations,
        stop_condition=StopCondition(
            kind=stop_kind, expression=expression, target_output=target_output
        ),
        per_iteration_budget=per_iteration_budget,
    )


def _verify_acyclic(deps: dict[str, list[str]], path: str) -> None:
    in_degree: dict[str, int] = {node: len(node_deps) for node, node_deps in deps.items()}
    dependents: dict[str, list[str]] = {node: [] for node in deps}
    for node, node_deps in deps.items():
        for dep in node_deps:
            dependents[dep].append(node)

    queue = deque(sorted(node for node, deg in in_degree.items() if deg == 0))
    visited = 0
    while queue:
        curr = queue.popleft()
        visited += 1
        for child in dependents[curr]:
            in_degree[child] -= 1
            if in_degree[child] == 0:
                queue.append(child)

    if visited != len(deps):
        cycle_members = sorted(node for node, deg in in_degree.items() if deg > 0)
        raise TaskError(
            ErrorCode.UNBOUNDED_CYCLE,
            path,
            f"unbounded cycle detected involving: {', '.join(cycle_members)}",
        )


def _compute_ancestors(deps: dict[str, list[str]]) -> dict[str, set[str]]:
    ancestors: dict[str, set[str]] = {}
    for node in deps:
        seen: set[str] = set()
        stack = list(deps[node])
        while stack:
            curr = stack.pop()
            if curr not in seen:
                seen.add(curr)
                stack.extend(deps.get(curr, ()))
        ancestors[node] = seen
    return ancestors


def _collect_ancestor_outputs(
    ancestors: set[str], outputs_by_owner: dict[str, set[tuple[str, str]]]
) -> set[tuple[str, str]]:
    available: set[tuple[str, str]] = set()
    for anc in ancestors:
        available.update(outputs_by_owner.get(anc, ()))
    return available


def _validate_node_inputs_in_plan(
    node: ActionNode,
    pinned_bindings: set[str],
    available_outputs: set[tuple[str, str]],
    path: str,
) -> None:
    for idx, inp in enumerate(node.inputs):
        src_path = f"{path}.inputs[{idx}].source"
        if inp.source.startswith("pinned:"):
            binding = inp.source[len("pinned:") :]
            if binding not in pinned_bindings:
                raise TaskError(
                    ErrorCode.AMBIGUOUS_TARGET,
                    src_path,
                    f"pinned input binding '{binding}' is not declared in pinned_inputs",
                )
        elif inp.source.startswith("node:"):
            src_node, src_out = inp.source[len("node:") :].split(".", 1)
            if (src_node, src_out) not in available_outputs:
                raise TaskError(
                    ErrorCode.INVALID_SCHEMA,
                    src_path,
                    f"input source '{inp.source}' is not produced by any upstream dependency",
                )


def _parse_error_record(obj: dict[str, Any]) -> ErrorRecord:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "schema_version",
                "kind",
                "must_understand",
                "code",
                "message",
                "field_path",
                "task_id",
                "node_id",
                "retryable",
                "recorded_epoch_ms",
            }
        ),
        None,
    )
    code_str = _require_str(obj, "code", "code")
    if code_str not in VALID_ERROR_CODES:
        raise TaskError(ErrorCode.INVALID_SCHEMA, "code", f"unknown error code '{code_str}'")
    message = _require_non_empty_str(obj, "message", "message")
    raw_fp = _require_field(obj, "field_path", "field_path")
    if raw_fp is not None and type(raw_fp) is not str:
        raise TaskError(ErrorCode.INVALID_SCHEMA, "field_path", "field_path must be a string or null")
    raw_tid = _require_field(obj, "task_id", "task_id")
    if raw_tid is not None:
        if type(raw_tid) is not str:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, "task_id", "task_id must be a 64-hex string or null"
            )
        _validate_sha256_hex(raw_tid, "task_id")
    node_id = _require_opt_str(obj, "node_id", "node_id")
    retryable = _require_bool(obj, "retryable", "retryable")
    recorded_epoch_ms = _require_u64(obj, "recorded_epoch_ms", "recorded_epoch_ms")
    return ErrorRecord(
        code=ErrorCode(code_str),
        message=message,
        field_path=raw_fp,
        task_id=raw_tid,
        node_id=node_id,
        retryable=retryable,
        recorded_epoch_ms=recorded_epoch_ms,
    )


def _parse_evidence_record(obj: dict[str, Any]) -> EvidenceRecord:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "schema_version",
                "kind",
                "must_understand",
                "event_id",
                "prev_event_digest",
                "task_id",
                "node_id",
                "principal",
                "decision",
                "effect_status",
                "measured_costs",
                "input_digests",
                "output_digests",
                "component_versions",
                "redaction",
                "recorded_epoch_ms",
            }
        ),
        None,
    )
    raw_prev = _require_field(obj, "prev_event_digest", "prev_event_digest")
    if raw_prev is not None:
        if type(raw_prev) is not str:
            raise TaskError(
                ErrorCode.INVALID_SCHEMA,
                "prev_event_digest",
                "prev_event_digest must be a 64-hex string or null",
            )
        _validate_sha256_hex(raw_prev, "prev_event_digest")

    task_id = _require_str(obj, "task_id", "task_id")
    _validate_sha256_hex(task_id, "task_id")
    node_id = _require_opt_str(obj, "node_id", "node_id")
    principal = _require_str(obj, "principal", "principal")
    validate_concrete_target(principal, "principal")

    decision = _require_str(obj, "decision", "decision")
    if decision not in VALID_DECISIONS:
        raise TaskError(ErrorCode.INVALID_SCHEMA, "decision", f"unknown decision '{decision}'")

    effect_status = _require_str(obj, "effect_status", "effect_status")
    if effect_status not in VALID_EFFECT_STATUSES:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA, "effect_status", f"unknown effect_status '{effect_status}'"
        )

    costs_obj = _require_dict(obj, "measured_costs", "measured_costs")
    _reject_unknown_fields(
        costs_obj,
        frozenset(
            {
                "cpu_ms",
                "memory_peak_bytes",
                "storage_bytes_written",
                "device_units",
                "external_calls",
                "accounting_quality",
            }
        ),
        "measured_costs",
    )
    quality = _require_str(costs_obj, "accounting_quality", "measured_costs.accounting_quality")
    if quality not in VALID_ACCOUNTING_QUALITIES:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            "measured_costs.accounting_quality",
            f"unknown accounting_quality '{quality}'",
        )
    measured_costs = {
        "cpu_ms": _require_opt_u64(costs_obj, "cpu_ms", "measured_costs.cpu_ms"),
        "memory_peak_bytes": _require_opt_u64(
            costs_obj, "memory_peak_bytes", "measured_costs.memory_peak_bytes"
        ),
        "storage_bytes_written": _require_opt_u64(
            costs_obj, "storage_bytes_written", "measured_costs.storage_bytes_written"
        ),
        "device_units": _require_opt_u64(costs_obj, "device_units", "measured_costs.device_units"),
        "external_calls": _require_u64(costs_obj, "external_calls", "measured_costs.external_calls"),
        "accounting_quality": quality,
    }

    input_digests = _parse_digest_list(obj, "input_digests")
    output_digests = _parse_digest_list(obj, "output_digests")

    raw_versions = _require_list(obj, "component_versions", "component_versions")
    component_versions: list[dict[str, str]] = []
    for idx, item in enumerate(raw_versions):
        item_path = f"component_versions[{idx}]"
        if not isinstance(item, dict):
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, item_path, "component_version must be an object"
            )
        _reject_unknown_fields(item, frozenset({"name", "version", "digest"}), item_path)
        name = _require_non_empty_str(item, "name", f"{item_path}.name")
        version = _require_non_empty_str(item, "version", f"{item_path}.version")
        digest = _require_str(item, "digest", f"{item_path}.digest")
        _validate_sha256_hex(digest, f"{item_path}.digest")
        component_versions.append({"name": name, "version": version, "digest": digest})

    redaction_obj = _require_dict(obj, "redaction", "redaction")
    _reject_unknown_fields(
        redaction_obj,
        frozenset(
            {
                "raw_prompts_excluded",
                "credentials_excluded",
                "document_contents_excluded",
                "policy",
            }
        ),
        "redaction",
    )
    raw_prompts_excluded = _require_bool(
        redaction_obj, "raw_prompts_excluded", "redaction.raw_prompts_excluded"
    )
    credentials_excluded = _require_bool(
        redaction_obj, "credentials_excluded", "redaction.credentials_excluded"
    )
    document_contents_excluded = _require_bool(
        redaction_obj, "document_contents_excluded", "redaction.document_contents_excluded"
    )
    policy = _require_str(redaction_obj, "policy", "redaction.policy")
    if (
        not raw_prompts_excluded
        or not credentials_excluded
        or not document_contents_excluded
        or policy != "default_redacted"
    ):
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            "redaction",
            "evidence records must exclude raw prompts, credentials, and document contents under 'default_redacted' policy",
        )

    recorded_epoch_ms = _require_u64(obj, "recorded_epoch_ms", "recorded_epoch_ms")
    event_id = _require_str(obj, "event_id", "event_id")
    _validate_sha256_hex(event_id, "event_id")

    record = EvidenceRecord(
        event_id=event_id,
        prev_event_digest=raw_prev,
        task_id=task_id,
        node_id=node_id,
        principal=principal,
        decision=decision,
        effect_status=effect_status,
        measured_costs=measured_costs,
        input_digests=input_digests,
        output_digests=output_digests,
        component_versions=component_versions,
        redaction={
            "raw_prompts_excluded": True,
            "credentials_excluded": True,
            "document_contents_excluded": True,
            "policy": policy,
        },
        recorded_epoch_ms=recorded_epoch_ms,
    )
    expected = record.derive_event_id()
    if record.event_id != expected:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            "event_id",
            f"event_id '{record.event_id}' does not match derived canonical digest '{expected}'",
        )
    return record


def _parse_digest_list(obj: dict[str, Any], key: str) -> list[str]:
    raw = _require_list(obj, key, key)
    out: list[str] = []
    for idx, item in enumerate(raw):
        path = f"{key}[{idx}]"
        if type(item) is not str:
            raise TaskError(ErrorCode.INVALID_SCHEMA, path, "digest entry must be a string")
        _validate_sha256_hex(item, path)
        out.append(item)
    return out


def _parse_pinned_input_versions(
    obj: dict[str, Any], prefix: str | None
) -> list[PinnedInputVersion]:
    path = _join_path(prefix, "pinned_input_versions")
    raw = _require_list(obj, "pinned_input_versions", path)
    if not raw:
        raise TaskError(ErrorCode.AMBIGUOUS_TARGET, path, "pinned_input_versions must not be empty")
    versions: list[PinnedInputVersion] = []
    seen: set[str] = set()
    for idx, item in enumerate(raw):
        item_path = f"{path}[{idx}]"
        if not isinstance(item, dict):
            raise TaskError(
                ErrorCode.INVALID_SCHEMA, item_path, "pinned_input_version must be an object"
            )
        _reject_unknown_fields(item, frozenset({"object_id", "content_digest"}), item_path)
        object_id = _require_str(item, "object_id", f"{item_path}.object_id")
        validate_concrete_target(object_id, f"{item_path}.object_id")
        if object_id in seen:
            raise TaskError(
                ErrorCode.AMBIGUOUS_TARGET,
                f"{item_path}.object_id",
                f"duplicate object_id '{object_id}' in pinned_input_versions",
            )
        seen.add(object_id)
        content_digest = _require_str(item, "content_digest", f"{item_path}.content_digest")
        validate_concrete_target(content_digest, f"{item_path}.content_digest")
        _validate_sha256_hex(content_digest, f"{item_path}.content_digest")
        versions.append(PinnedInputVersion(object_id=object_id, content_digest=content_digest))
    return versions


def _parse_approval_binding(obj: dict[str, Any], prefix: str | None) -> ApprovalBinding:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "schema_version",
                "kind",
                "must_understand",
                "approval_id",
                "approver_principal",
                "canonical_plan_digest",
                "payload_digest",
                "destination_identity",
                "pinned_input_versions",
                "expiry_epoch_ms",
                "policy_version",
            }
        ),
        prefix,
    )
    approver = _require_str(obj, "approver_principal", _join_path(prefix, "approver_principal"))
    validate_concrete_target(approver, _join_path(prefix, "approver_principal"))

    plan_digest = _require_str(
        obj, "canonical_plan_digest", _join_path(prefix, "canonical_plan_digest")
    )
    _validate_sha256_hex(plan_digest, _join_path(prefix, "canonical_plan_digest"))

    payload_digest = _require_str(obj, "payload_digest", _join_path(prefix, "payload_digest"))
    _validate_sha256_hex(payload_digest, _join_path(prefix, "payload_digest"))

    destination = _require_str(
        obj, "destination_identity", _join_path(prefix, "destination_identity")
    )
    _validate_destination_identity(destination, _join_path(prefix, "destination_identity"))

    pinned_input_versions = _parse_pinned_input_versions(obj, prefix)

    exp_path = _join_path(prefix, "expiry_epoch_ms")
    expiry_epoch_ms = _require_u64(obj, "expiry_epoch_ms", exp_path)
    if expiry_epoch_ms == 0:
        raise TaskError(ErrorCode.INVALID_SCHEMA, exp_path, "expiry_epoch_ms must be >= 1")

    policy_version = _require_non_empty_str(
        obj, "policy_version", _join_path(prefix, "policy_version")
    )
    id_path = _join_path(prefix, "approval_id")
    approval_id = _require_str(obj, "approval_id", id_path)
    _validate_sha256_hex(approval_id, id_path)

    binding = ApprovalBinding(
        approval_id=approval_id,
        approver_principal=approver,
        canonical_plan_digest=plan_digest,
        payload_digest=payload_digest,
        destination_identity=destination,
        pinned_input_versions=pinned_input_versions,
        expiry_epoch_ms=expiry_epoch_ms,
        policy_version=policy_version,
    )
    expected = binding.derive_approval_id()
    if binding.approval_id != expected:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            id_path,
            f"approval_id '{binding.approval_id}' does not match derived canonical digest '{expected}'",
        )
    return binding


def _parse_approval_context_dict(
    obj: dict[str, Any], prefix: str | None
) -> ApprovalDispatchContext:
    _reject_unknown_fields(
        obj,
        frozenset(
            {
                "canonical_plan_digest",
                "payload_digest",
                "destination_identity",
                "pinned_input_versions",
                "current_epoch_ms",
                "policy_version",
            }
        ),
        prefix,
    )
    plan_digest = _require_str(
        obj, "canonical_plan_digest", _join_path(prefix, "canonical_plan_digest")
    )
    _validate_sha256_hex(plan_digest, _join_path(prefix, "canonical_plan_digest"))

    payload_digest = _require_str(obj, "payload_digest", _join_path(prefix, "payload_digest"))
    _validate_sha256_hex(payload_digest, _join_path(prefix, "payload_digest"))

    destination = _require_str(
        obj, "destination_identity", _join_path(prefix, "destination_identity")
    )
    _validate_destination_identity(destination, _join_path(prefix, "destination_identity"))

    pinned_input_versions = _parse_pinned_input_versions(obj, prefix)
    current_epoch_ms = _require_u64(obj, "current_epoch_ms", _join_path(prefix, "current_epoch_ms"))
    policy_version = _require_non_empty_str(
        obj, "policy_version", _join_path(prefix, "policy_version")
    )
    return ApprovalDispatchContext(
        canonical_plan_digest=plan_digest,
        payload_digest=payload_digest,
        destination_identity=destination,
        pinned_input_versions=pinned_input_versions,
        current_epoch_ms=current_epoch_ms,
        policy_version=policy_version,
    )


def verify_approval_binding(
    binding: ApprovalBinding, context: ApprovalDispatchContext
) -> None:
    if binding.approval_id != binding.derive_approval_id():
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            "approval_id",
            "approval_id does not match derived canonical digest",
        )
    if binding.canonical_plan_digest != context.canonical_plan_digest:
        raise TaskError(
            ErrorCode.STALE_APPROVAL,
            "canonical_plan_digest",
            "canonical_plan_digest does not match approved plan",
        )
    if binding.payload_digest != context.payload_digest:
        raise TaskError(
            ErrorCode.STALE_APPROVAL,
            "payload_digest",
            "payload_digest does not match approved payload",
        )
    if binding.destination_identity != context.destination_identity:
        raise TaskError(
            ErrorCode.STALE_APPROVAL,
            "destination_identity",
            "destination_identity does not match approved destination",
        )
    expected_inputs = {v.object_id: v.content_digest for v in binding.pinned_input_versions}
    actual_inputs = {v.object_id: v.content_digest for v in context.pinned_input_versions}
    if expected_inputs != actual_inputs:
        raise TaskError(
            ErrorCode.STALE_APPROVAL,
            "pinned_input_versions",
            "pinned_input_versions drifted from approved snapshot",
        )
    if context.current_epoch_ms >= binding.expiry_epoch_ms:
        raise TaskError(
            ErrorCode.STALE_APPROVAL,
            "expiry_epoch_ms",
            "approval expired at or before dispatch time",
        )
    if binding.policy_version != context.policy_version:
        raise TaskError(
            ErrorCode.STALE_APPROVAL,
            "policy_version",
            "policy_version does not match approved policy",
        )


def parse_and_verify_approval_bundle(raw_bytes: bytes) -> None:
    root = parse_strict_json(raw_bytes)
    if not isinstance(root, dict):
        raise TaskError(
            ErrorCode.INVALID_SCHEMA, None, "approval verification bundle root must be a JSON object"
        )
    _validate_envelope_version(root, None)
    _check_must_understand(root, None)
    _reject_unknown_fields(
        root, frozenset({"schema_version", "must_understand", "binding", "context"}), None
    )
    binding_obj = _require_dict(root, "binding", "binding")
    _validate_envelope_version(binding_obj, "binding")
    if _require_str(binding_obj, "kind", "binding.kind") != "approval_binding":
        raise TaskError(
            ErrorCode.INVALID_SCHEMA, "binding.kind", "binding.kind must be 'approval_binding'"
        )
    _check_must_understand(binding_obj, "binding")
    binding = _parse_approval_binding(binding_obj, "binding")

    context_obj = _require_dict(root, "context", "context")
    context = _parse_approval_context_dict(context_obj, "context")
    verify_approval_binding(binding, context)


def parse_approval_context(raw_bytes: bytes) -> ApprovalDispatchContext:
    root = parse_strict_json(raw_bytes)
    if not isinstance(root, dict):
        raise TaskError(
            ErrorCode.INVALID_SCHEMA, None, "approval context root must be a JSON object"
        )
    return _parse_approval_context_dict(root, None)


def approval_context_from_contract(
    contract: TaskContract,
    action_node_id: str,
    payload_digest: str,
    current_epoch_ms: int,
    policy_version: str,
) -> ApprovalDispatchContext:
    _validate_sha256_hex(payload_digest, "payload_digest")
    if _is_blank_str(policy_version):
        raise TaskError(ErrorCode.INVALID_SCHEMA, "policy_version", "string value must not be empty")
    all_nodes = list(contract.plan.nodes)
    for lp in contract.plan.supervised_loops:
        all_nodes.extend(lp.body_nodes)
    target_node = next((node for node in all_nodes if node.node_id == action_node_id), None)
    if target_node is None:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA,
            "action_node_id",
            f"action node '{action_node_id}' not found in task contract",
        )
    destinations = [
        eff["destination_identity"]
        for eff in target_node.side_effects
        if eff["kind"] == "external_dispatch"
    ]
    if len(destinations) != 1:
        raise TaskError(
            ErrorCode.AMBIGUOUS_TARGET,
            "side_effects",
            f"action node '{action_node_id}' must declare exactly one external_dispatch destination",
        )
    seen_objects: set[str] = set()
    pinned_input_versions: list[PinnedInputVersion] = []
    for inp in contract.pinned_inputs:
        if inp.object_id not in seen_objects:
            seen_objects.add(inp.object_id)
            pinned_input_versions.append(
                PinnedInputVersion(object_id=inp.object_id, content_digest=inp.content_digest)
            )
    return ApprovalDispatchContext(
        canonical_plan_digest=contract.plan.canonical_digest(),
        payload_digest=payload_digest,
        destination_identity=destinations[0],
        pinned_input_versions=pinned_input_versions,
        current_epoch_ms=current_epoch_ms,
        policy_version=policy_version,
    )


# --- CLI ---


def _read_input(path_arg: str) -> bytes:
    if path_arg == "-":
        return sys.stdin.buffer.read()
    try:
        return Path(path_arg).read_bytes()
    except OSError as exc:
        raise TaskError(
            ErrorCode.INVALID_SCHEMA, None, f"failed to read '{path_arg}': {exc}"
        ) from exc


def _print_usage() -> None:
    sys.stderr.write(
        "usage: auxos_tasks.py <validate|canonicalize|stable-id|plan-digest> <path|->\n"
        "       auxos_tasks.py verify-approval <bundle.json|->\n"
        "       auxos_tasks.py verify-approval <binding.json> <context.json>\n"
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        _print_usage()
        return 2

    cmd = args[0]
    try:
        if cmd == "validate" and len(args) == 2:
            doc = parse_and_validate(_read_input(args[1]))
            sys.stdout.write(
                f'{{"kind":"{doc.kind}","ok":true,"stable_id":"{doc.stable_id()}"}}\n'
            )
            return 0
        if cmd == "canonicalize" and len(args) == 2:
            doc = parse_and_validate(_read_input(args[1]))
            sys.stdout.buffer.write(doc.canonical_json().encode("utf-8"))
            return 0
        if cmd == "stable-id" and len(args) == 2:
            doc = parse_and_validate(_read_input(args[1]))
            sys.stdout.write(f"{doc.stable_id()}\n")
            return 0
        if cmd == "plan-digest" and len(args) == 2:
            doc = parse_and_validate(_read_input(args[1]))
            if not isinstance(doc.value, TaskContract):
                raise TaskError(
                    ErrorCode.INVALID_SCHEMA,
                    "kind",
                    "plan-digest requires a task_contract document",
                )
            sys.stdout.write(f"{doc.value.plan.canonical_digest()}\n")
            return 0
        if cmd == "verify-approval" and len(args) == 2:
            parse_and_verify_approval_bundle(_read_input(args[1]))
            sys.stdout.write('{"ok":true}\n')
            return 0
        if cmd == "verify-approval" and len(args) == 3:
            doc = parse_and_validate(_read_input(args[1]))
            if not isinstance(doc.value, ApprovalBinding):
                raise TaskError(
                    ErrorCode.INVALID_SCHEMA,
                    "kind",
                    "first argument must be an approval_binding document",
                )
            ctx = parse_approval_context(_read_input(args[2]))
            verify_approval_binding(doc.value, ctx)
            sys.stdout.write('{"ok":true}\n')
            return 0
        _print_usage()
        return 2
    except TaskError as err:
        sys.stderr.write(to_canonical_json(err.to_error_record_dict(0)) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
