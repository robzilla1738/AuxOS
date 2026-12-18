"""Deterministic persistent task-graph and effect state machine for AuxOS LIFE.

This harness models durable workflow state, local commits, remote effects, and a
redacted causal history.  Power interruption and network faults are simulated in
software; no physical hardware or real network is involved.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

WORKFLOW_SCHEMA = "auxos.life.workflow.v1"
LOCAL_SCHEMA = "auxos.life.local.v1"
REMOTE_SCHEMA = "auxos.life.remote.v1"
EVENT_SCHEMA = "auxos.life.event.v1"

ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
RECEIPT_RE = re.compile(r"^rcpt-[0-9a-f]{16}$")
SERVICE_RE = re.compile(r"^svc-[1-9][0-9]*$")
SECRET_PATTERNS = (
    re.compile(r"sk-live-[A-Za-z0-9_-]+"),
    re.compile(r"(?i)begin [a-z ]*private key"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]+"),
)

EVENT_KEYS = {
    "schema",
    "seq",
    "event_id",
    "prev_event_id",
    "cause_id",
    "kind",
    "scope",
    "task_id",
    "effect_id",
    "from_state",
    "to_state",
    "reason",
    "service_epoch",
    "details",
}

TASK_TRANSITIONS: dict[str, set[tuple[str, str]]] = {
    "task_ready": {("PENDING", "READY")},
    "task_start": {("READY", "RUNNING")},
    "task_complete": {("RUNNING", "DONE")},
    "task_cancelled": {
        ("PENDING", "CANCELLED"),
        ("READY", "CANCELLED"),
        ("RUNNING", "CANCELLED"),
    },
}

EFFECT_TRANSITIONS: dict[str, set[tuple[str, str]]] = {
    "local_commit_begin": {("QUEUED", "COMMITTING")},
    "local_commit_complete": {("COMMITTING", "COMMITTED")},
    "dispatch_begin": {("QUEUED", "DISPATCHING"), ("RETRY_READY", "DISPATCHING")},
    "dispatch_failed": {("DISPATCHING", "UNKNOWN")},
    "recovered_inflight": {("DISPATCHING", "UNKNOWN")},
    "dispatch_confirmed": {("DISPATCHING", "CONFIRMED")},
    "reconcile_confirmed": {("UNKNOWN", "CONFIRMED")},
    "reconcile_absent": {("UNKNOWN", "NOT_APPLIED")},
    "retry_ready": {("NOT_APPLIED", "RETRY_READY")},
    "effect_cancelled": {
        ("QUEUED", "CANCELLED"),
        ("COMMITTING", "CANCELLED"),
        ("RETRY_READY", "CANCELLED"),
        ("NOT_APPLIED", "CANCELLED"),
    },
}

ENGINE_EVENT_KINDS = {"graph_seeded", "service_replaced"}
ALL_EVENT_KINDS = set(TASK_TRANSITIONS) | set(EFFECT_TRANSITIONS) | ENGINE_EVENT_KINDS

LOCAL_EFFECT_KINDS = {"local_commit_begin", "local_commit_complete", "effect_cancelled"}
EXTERNAL_EFFECT_KINDS = {
    "dispatch_begin",
    "dispatch_failed",
    "recovered_inflight",
    "dispatch_confirmed",
    "reconcile_confirmed",
    "reconcile_absent",
    "retry_ready",
    "effect_cancelled",
}
LOCAL_EFFECT_STATES = {"QUEUED", "COMMITTING", "COMMITTED", "CANCELLED"}
EXTERNAL_EFFECT_STATES = {
    "QUEUED",
    "RETRY_READY",
    "DISPATCHING",
    "CONFIRMED",
    "UNKNOWN",
    "NOT_APPLIED",
    "CANCELLED",
}

# Details are a strict allowlist: arbitrary values, including secrets or
# payload bytes, are dropped and counted as redacted_fields.
_DETAIL_TOKENS: dict[str, str] = {
    "tasks": "int",
    "effects": "int",
    "attempt": "int",
    "reconcile_attempt": "int",
    "deduplicated": "bool",
    "receipt_id": "receipt",
    "commit_id": "id",
    "old_epoch": "int",
    "new_epoch": "int",
    "redacted_fields": "int",
}


class LifeError(Exception):
    """Base error for the LIFE workflow harness."""


class LifeConflict(LifeError):
    """A durable identity was reused with different content."""


class LifeCorruption(LifeError):
    """A persisted document failed validation or decoding."""


class SimulatedCrash(LifeError):
    """Software-simulated power interruption at a durable write boundary."""


def canonical_bytes(document: Any) -> bytes:
    return (
        json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        + "\n"
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def _valid_receipt(value: Any) -> bool:
    return isinstance(value, str) and RECEIPT_RE.fullmatch(value) is not None


def _valid_service(value: Any) -> bool:
    return isinstance(value, str) and SERVICE_RE.fullmatch(value) is not None


def _valid_detail(key: str, value: Any) -> bool:
    token = _DETAIL_TOKENS.get(key)
    if token == "int":
        return isinstance(value, int) and not isinstance(value, bool) and value >= 0
    if token == "bool":
        return isinstance(value, bool)
    if token == "receipt":
        return _valid_receipt(value)
    if token == "id":
        return _valid_id(value)
    return False


def redact_details(details: dict[str, Any]) -> dict[str, Any]:
    """Return only allowlisted causal metadata; drop everything else."""

    clean: dict[str, Any] = {}
    dropped = 0
    for key in sorted(details, key=str):
        value = details[key]
        if isinstance(key, str) and key in _DETAIL_TOKENS and _valid_detail(key, value):
            clean[key] = value
        else:
            dropped += 1
    if dropped:
        clean["redacted_fields"] = dropped
    return clean


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LifeCorruption(f"cannot decode {path.name}: {exc}") from exc
    if not isinstance(document, dict):
        raise LifeCorruption(f"{path.name} is not a JSON object")
    return document


class FaultInjector:
    """Count durable writes, optionally trace them, and crash once at a seed."""

    def __init__(
        self,
        *,
        crash_at: int | None = None,
        crash_phase: str | None = None,
        trace: bool = False,
    ) -> None:
        if (crash_at is None) != (crash_phase is None):
            raise ValueError("crash_at and crash_phase must be supplied together")
        if crash_phase not in (None, "before", "after"):
            raise ValueError("crash_phase must be 'before' or 'after'")
        if crash_at is not None and crash_at < 1:
            raise ValueError("crash_at must be positive")
        self.crash_at = crash_at
        self.crash_phase = crash_phase
        self.trace = trace
        self.write_count = 0
        self.writes: list[dict[str, Any]] = []
        self.fired = False

    def record(self, domain: str, label: str) -> int:
        self.write_count += 1
        ordinal = self.write_count
        if self.trace:
            self.writes.append(
                {"write": ordinal, "domain": domain, "label": label}
            )
        return ordinal

    def should_crash(self, ordinal: int, phase: str) -> bool:
        if (
            not self.fired
            and self.crash_at == ordinal
            and self.crash_phase == phase
        ):
            self.fired = True
            return True
        return False


def atomic_write_json(
    path: Path,
    document: dict[str, Any],
    injector: FaultInjector,
    *,
    domain: str,
    label: str,
) -> None:
    """Write canonical JSON with atomic replace and fault injection."""

    ordinal = injector.record(domain, label)
    data = canonical_bytes(document)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    if injector.should_crash(ordinal, "before"):
        with temporary.open("wb") as handle:
            handle.write(data[: max(1, len(data) // 3)])
        raise SimulatedCrash(
            f"simulated power loss before commit at write={ordinal} {domain}:{label}"
        )
    with temporary.open("wb") as handle:
        handle.write(data)
    os.replace(temporary, path)
    if injector.should_crash(ordinal, "after"):
        raise SimulatedCrash(
            f"simulated power loss after commit at write={ordinal} {domain}:{label}"
        )


def normalize_graph(spec: dict[str, Any]) -> dict[str, Any]:
    """Validate a graph spec, hash payloads, and return a durable description."""

    if not isinstance(spec, dict) or set(spec) != {"graph_id", "tasks"}:
        raise LifeError("graph spec must contain exactly graph_id and tasks")
    graph_id = spec["graph_id"]
    if not _valid_id(graph_id):
        raise LifeError("invalid graph_id")
    raw_tasks = spec["tasks"]
    if not isinstance(raw_tasks, list) or not raw_tasks or len(raw_tasks) > 64:
        raise LifeError("tasks must be a non-empty list of at most 64 entries")

    task_ids: set[str] = set()
    effect_ids: set[str] = set()
    commit_ids: set[str] = set()
    idempotency_keys: set[str] = set()
    for raw in raw_tasks:
        if not isinstance(raw, dict):
            raise LifeError("task entry must be an object")
        kind = raw.get("kind")
        required = {"id", "kind", "depends_on", "effect_id", "payload"}
        if kind == "local":
            required.add("commit_id")
        elif kind == "external":
            required.add("idempotency_key")
        else:
            raise LifeError("task kind must be local or external")
        if set(raw) != required:
            raise LifeError(f"task entry has unexpected fields: {sorted(raw)}")
        task_id = raw["id"]
        if not _valid_id(task_id) or task_id in task_ids:
            raise LifeError(f"invalid or duplicate task id: {task_id!r}")
        task_ids.add(task_id)
        effect_id = raw["effect_id"]
        if not _valid_id(effect_id) or effect_id in effect_ids:
            raise LifeError(f"invalid or duplicate effect id: {effect_id!r}")
        effect_ids.add(effect_id)
        depends_on = raw["depends_on"]
        if (
            not isinstance(depends_on, list)
            or any(not _valid_id(dep) for dep in depends_on)
            or len(set(depends_on)) != len(depends_on)
        ):
            raise LifeError(f"invalid depends_on for task {task_id}")
        if kind == "local":
            commit_id = raw["commit_id"]
            if not _valid_id(commit_id) or commit_id in commit_ids:
                raise LifeError(f"invalid or duplicate commit_id: {commit_id!r}")
            commit_ids.add(commit_id)
        else:
            key = raw["idempotency_key"]
            if not _valid_id(key) or key in idempotency_keys:
                raise LifeError(f"invalid or duplicate idempotency_key: {key!r}")
            idempotency_keys.add(key)

    for raw in raw_tasks:
        for dep in raw["depends_on"]:
            if dep not in task_ids:
                raise LifeError(f"task {raw['id']} depends on unknown task {dep}")
            if dep == raw["id"]:
                raise LifeError(f"task {raw['id']} depends on itself")

    original_order = [raw["id"] for raw in raw_tasks]
    position = {task_id: index for index, task_id in enumerate(original_order)}
    by_id = {raw["id"]: raw for raw in raw_tasks}
    indegree = {task_id: len(by_id[task_id]["depends_on"]) for task_id in task_ids}
    dependents: dict[str, list[str]] = {task_id: [] for task_id in task_ids}
    for raw in raw_tasks:
        for dep in raw["depends_on"]:
            dependents[dep].append(raw["id"])
    available = sorted(
        (task_id for task_id in task_ids if indegree[task_id] == 0),
        key=position.__getitem__,
    )
    order: list[str] = []
    while available:
        task_id = available.pop(0)
        order.append(task_id)
        for child in dependents[task_id]:
            indegree[child] -= 1
            if indegree[child] == 0:
                available.append(child)
                available.sort(key=position.__getitem__)
    if len(order) != len(raw_tasks):
        raise LifeError("task graph contains a dependency cycle")

    normalized_tasks: list[dict[str, Any]] = []
    for task_id in order:
        raw = by_id[task_id]
        payload = raw["payload"]
        if isinstance(payload, str):
            payload_bytes = payload.encode("utf-8")
        elif isinstance(payload, bytes):
            payload_bytes = payload
        else:
            raise LifeError(f"payload for task {task_id} must be str or bytes")
        payload_digest = sha256_hex(payload_bytes)
        entry: dict[str, Any] = {
            "id": task_id,
            "kind": raw["kind"],
            "depends_on": list(raw["depends_on"]),
            "effect_id": raw["effect_id"],
            "payload_digest": payload_digest,
        }
        if raw["kind"] == "local":
            entry["commit_id"] = raw["commit_id"]
        else:
            entry["idempotency_key"] = raw["idempotency_key"]
        normalized_tasks.append(entry)

    fingerprint_document = {"graph_id": graph_id, "tasks": normalized_tasks}
    return {
        "graph_id": graph_id,
        "tasks": normalized_tasks,
        "task_order": order,
        "fingerprint": sha256_hex(canonical_bytes(fingerprint_document)),
    }


class LocalCommitLedger:
    """Durable idempotent local commit log."""

    def __init__(self, root: Path) -> None:
        self.path = Path(root) / "local_commits.json"

    def load(self) -> dict[str, Any]:
        document = _read_json(self.path)
        if document is None:
            return {"schema": LOCAL_SCHEMA, "commits": {}}
        if (
            document.get("schema") != LOCAL_SCHEMA
            or not isinstance(document.get("commits"), dict)
        ):
            raise LifeCorruption("invalid local commit ledger")
        return document

    def lookup(self, commit_id: str) -> dict[str, Any] | None:
        record = self.load()["commits"].get(commit_id)
        return copy.deepcopy(record) if record is not None else None

    def apply(
        self,
        commit_id: str,
        effect_id: str,
        payload_digest: str,
        injector: FaultInjector,
    ) -> tuple[dict[str, Any], bool]:
        ledger = self.load()
        commits = ledger["commits"]
        existing = commits.get(commit_id)
        if existing is not None:
            if (
                existing.get("effect_id") != effect_id
                or existing.get("payload_digest") != payload_digest
            ):
                raise LifeConflict(
                    f"local commit {commit_id} reused with different content"
                )
            return copy.deepcopy(existing), True
        record = {
            "commit_id": commit_id,
            "effect_id": effect_id,
            "payload_digest": payload_digest,
            "sequence": len(commits) + 1,
        }
        updated = {
            "schema": LOCAL_SCHEMA,
            "commits": {**commits, commit_id: record},
        }
        atomic_write_json(
            self.path,
            updated,
            injector,
            domain="local",
            label=f"local_commit:{commit_id}",
        )
        return dict(record), False


def _receipt_id(idempotency_key: str, payload_digest: str) -> str:
    digest = sha256_hex(f"{idempotency_key}:{payload_digest}".encode("utf-8"))
    return "rcpt-" + digest[:16]


class ExternalEffectService:
    """Durable idempotent external-effect ledger behind a simulated network."""

    def __init__(self, root: Path) -> None:
        self.path = Path(root) / "remote_effects.json"

    def load(self) -> dict[str, Any]:
        document = _read_json(self.path)
        if document is None:
            return {
                "schema": REMOTE_SCHEMA,
                "records": {},
                "duplicate_deliveries": 0,
            }
        duplicate_deliveries = document.get("duplicate_deliveries")
        if (
            document.get("schema") != REMOTE_SCHEMA
            or not isinstance(document.get("records"), dict)
            or not isinstance(duplicate_deliveries, int)
            or isinstance(duplicate_deliveries, bool)
            or duplicate_deliveries < 0
        ):
            raise LifeCorruption("invalid remote effect ledger")
        return document

    def lookup(self, idempotency_key: str) -> dict[str, Any] | None:
        record = self.load()["records"].get(idempotency_key)
        return copy.deepcopy(record) if record is not None else None

    def apply(
        self,
        idempotency_key: str,
        payload_digest: str,
        effect_id: str,
        service_id: str,
        injector: FaultInjector,
    ) -> tuple[dict[str, Any], bool]:
        if not _valid_service(service_id):
            raise LifeError(f"invalid service id: {service_id!r}")
        ledger = self.load()
        records = ledger["records"]
        existing = records.get(idempotency_key)
        if existing is not None:
            if (
                existing.get("effect_id") != effect_id
                or existing.get("payload_digest") != payload_digest
            ):
                raise LifeConflict(
                    f"external effect {idempotency_key} reused with different content"
                )
            updated = copy.deepcopy(ledger)
            updated["duplicate_deliveries"] += 1
            atomic_write_json(
                self.path,
                updated,
                injector,
                domain="remote",
                label=f"remote_duplicate:{idempotency_key}",
            )
            return copy.deepcopy(existing), True
        record = {
            "idempotency_key": idempotency_key,
            "effect_id": effect_id,
            "payload_digest": payload_digest,
            "receipt_id": _receipt_id(idempotency_key, payload_digest),
            "applied_by_service": service_id,
        }
        updated = {
            "schema": REMOTE_SCHEMA,
            "records": {**records, idempotency_key: record},
            "duplicate_deliveries": ledger["duplicate_deliveries"],
        }
        atomic_write_json(
            self.path,
            updated,
            injector,
            domain="remote",
            label=f"remote_apply:{idempotency_key}",
        )
        return dict(record), False


class SimulatedNetwork:
    """Software-simulated network partition and per-call fault scripts."""

    def __init__(self, dispatch_scripts: dict[str, list[str]] | None = None) -> None:
        self.partitioned = False
        self._scripts = {
            key: list(script) for key, script in (dispatch_scripts or {}).items()
        }
        self.dispatch_counts: dict[str, int] = {}
        self.lookup_calls = 0
        self.lookup_blocked = 0
        self.behavior_counts: dict[str, int] = {}

    def _count_behavior(self, behavior: str) -> None:
        self.behavior_counts[behavior] = self.behavior_counts.get(behavior, 0) + 1

    def dispatch(
        self,
        service: ExternalEffectService,
        service_id: str,
        effect: dict[str, Any],
        injector: FaultInjector,
    ) -> dict[str, Any]:
        key = effect["idempotency_key"]
        self.dispatch_counts[key] = self.dispatch_counts.get(key, 0) + 1
        if self.partitioned:
            self._count_behavior("partition_drop")
            return {"ok": False, "reason": "partition"}
        script = self._scripts.get(key)
        if script:
            behavior = script.pop(0)
        else:
            behavior = "apply"
        self._count_behavior(behavior)
        if behavior == "drop_request":
            return {"ok": False, "reason": "transport_failure"}
        if behavior == "apply":
            receipt, duplicate = service.apply(
                key,
                effect["payload_digest"],
                effect["id"],
                service_id,
                injector,
            )
            return {
                "ok": True,
                "receipt_id": receipt["receipt_id"],
                "duplicate": duplicate,
            }
        if behavior == "response_lost":
            service.apply(
                key,
                effect["payload_digest"],
                effect["id"],
                service_id,
                injector,
            )
            return {"ok": False, "reason": "transport_failure"}
        if behavior == "duplicate_retry":
            first, _ = service.apply(
                key,
                effect["payload_digest"],
                effect["id"],
                service_id,
                injector,
            )
            second, duplicate = service.apply(
                key,
                effect["payload_digest"],
                effect["id"],
                service_id,
                injector,
            )
            if first["receipt_id"] != second["receipt_id"]:
                raise LifeError("duplicate external delivery returned a new receipt")
            return {
                "ok": True,
                "receipt_id": second["receipt_id"],
                "duplicate": duplicate,
            }
        raise LifeError(f"unknown simulated network behavior: {behavior}")

    def lookup(
        self,
        service: ExternalEffectService,
        idempotency_key: str,
    ) -> dict[str, Any]:
        self.lookup_calls += 1
        if self.partitioned:
            self.lookup_blocked += 1
            return {"available": False, "reason": "partition"}
        record = service.lookup(idempotency_key)
        return {
            "available": True,
            "record": copy.deepcopy(record) if record is not None else None,
        }

    def stats(self) -> dict[str, Any]:
        return {
            "partitioned": self.partitioned,
            "dispatch_counts": dict(self.dispatch_counts),
            "lookup_calls": self.lookup_calls,
            "lookup_blocked": self.lookup_blocked,
            "behavior_counts": dict(self.behavior_counts),
        }


class LifeEngine:
    """Durable task graph and effect state machine."""

    def __init__(self, root: Path, injector: FaultInjector) -> None:
        self.root = Path(root)
        self.path = self.root / "workflow.json"
        self.injector = injector
        self.local_ledger = LocalCommitLedger(self.root)
        self.state: dict[str, Any] | None = _read_json(self.path)

    def _copy_state(self) -> dict[str, Any]:
        if self.state is None:
            raise LifeError("workflow is not seeded")
        return copy.deepcopy(self.state)

    def ensure_seeded(self, spec: dict[str, Any]) -> bool:
        normalized = normalize_graph(spec)
        if self.state is not None:
            if (
                self.state.get("schema") != WORKFLOW_SCHEMA
                or self.state.get("graph_id") != normalized["graph_id"]
                or self.state.get("graph_fingerprint") != normalized["fingerprint"]
            ):
                raise LifeConflict("persisted workflow does not match graph spec")
            return False
        tasks: dict[str, dict[str, Any]] = {}
        effects: dict[str, dict[str, Any]] = {}
        for entry in normalized["tasks"]:
            task_id = entry["id"]
            effect_id = entry["effect_id"]
            tasks[task_id] = {
                "id": task_id,
                "kind": entry["kind"],
                "depends_on": list(entry["depends_on"]),
                "state": "PENDING",
                "effect_id": effect_id,
            }
            effect: dict[str, Any] = {
                "id": effect_id,
                "task_id": task_id,
                "kind": entry["kind"],
                "state": "QUEUED",
                "payload_digest": entry["payload_digest"],
                "attempts": 0,
                "reconcile_attempts": 0,
                "receipt_id": None,
            }
            if entry["kind"] == "local":
                effect["commit_id"] = entry["commit_id"]
                effect["idempotency_key"] = None
            else:
                effect["commit_id"] = None
                effect["idempotency_key"] = entry["idempotency_key"]
            effects[effect_id] = effect
        initial = {
            "schema": WORKFLOW_SCHEMA,
            "graph_id": normalized["graph_id"],
            "graph_fingerprint": normalized["fingerprint"],
            "task_order": list(normalized["task_order"]),
            "tasks": tasks,
            "effects": effects,
            "service_epoch": 1,
            "service_id": "svc-1",
            "history": [],
        }
        self._commit(
            initial,
            "graph_seeded",
            scope="engine",
            from_state="absent",
            to_state="seeded",
            reason="seed",
            details={"tasks": len(tasks), "effects": len(effects)},
        )
        return True

    def _commit(
        self,
        new_state: dict[str, Any],
        kind: str,
        *,
        scope: str,
        task_id: str | None = None,
        effect_id: str | None = None,
        from_state: str,
        to_state: str,
        reason: str | None,
        details: dict[str, Any] | None = None,
        cause_id: str | None = None,
    ) -> dict[str, Any]:
        history = new_state["history"]
        previous = history[-1]["event_id"] if history else "genesis"
        cause = cause_id if cause_id is not None else previous
        if cause != "genesis" and not any(
            event["event_id"] == cause for event in history
        ):
            raise LifeError(f"unknown causal reference: {cause}")
        core = {
            "schema": EVENT_SCHEMA,
            "seq": len(history) + 1,
            "prev_event_id": previous,
            "cause_id": cause,
            "kind": kind,
            "scope": scope,
            "task_id": task_id,
            "effect_id": effect_id,
            "from_state": from_state,
            "to_state": to_state,
            "reason": reason,
            "service_epoch": new_state["service_epoch"],
            "details": redact_details(details or {}),
        }
        event_id = sha256_hex(canonical_bytes(core))[:24]
        event = {**core, "event_id": event_id}
        history.append(event)
        atomic_write_json(
            self.path,
            new_state,
            self.injector,
            domain="engine",
            label=f"engine:{kind}",
        )
        self.state = new_state
        return event

    def task_state(self, task_id: str) -> str:
        if self.state is None or task_id not in self.state["tasks"]:
            raise LifeError(f"unknown task: {task_id}")
        return self.state["tasks"][task_id]["state"]

    def effect_state(self, effect_id: str) -> str:
        if self.state is None or effect_id not in self.state["effects"]:
            raise LifeError(f"unknown effect: {effect_id}")
        return self.state["effects"][effect_id]["state"]

    def is_complete(self) -> bool:
        if self.state is None:
            return False
        for task in self.state["tasks"].values():
            if task["state"] not in ("DONE", "CANCELLED"):
                return False
        for effect in self.state["effects"].values():
            if effect["kind"] == "local":
                terminal = effect["state"] in ("COMMITTED", "CANCELLED")
            else:
                terminal = effect["state"] in ("CONFIRMED", "CANCELLED")
            if not terminal:
                return False
        return True

    def request_cancel(self, task_id: str) -> int:
        if self.state is None:
            raise LifeError("workflow is not seeded")
        tasks = self.state["tasks"]
        if task_id not in tasks:
            raise LifeError(f"unknown task: {task_id}")
        affected = {task_id}
        changed = True
        while changed:
            changed = False
            for candidate in self.state["task_order"]:
                if candidate in affected:
                    continue
                if any(dep in affected for dep in tasks[candidate]["depends_on"]):
                    affected.add(candidate)
                    changed = True

        last_cancel: dict[str, dict[str, Any]] = {}
        for event in self.state["history"]:
            if event["kind"] == "task_cancelled":
                last_cancel[event["task_id"]] = event

        transitions = 0
        for candidate in self.state["task_order"]:
            if candidate not in affected:
                continue
            current = self.state["tasks"][candidate]["state"]
            if current in ("DONE", "CANCELLED"):
                continue
            dependency_events = [
                last_cancel[dep]["event_id"]
                for dep in tasks[candidate]["depends_on"]
                if dep in affected and dep in last_cancel
            ]
            if candidate == task_id:
                reason = "cancellation_requested"
                cause_id = None
            else:
                reason = "cancellation_propagated"
                cause_id = dependency_events[0] if dependency_events else None
            new_state = self._copy_state()
            new_state["tasks"][candidate]["state"] = "CANCELLED"
            event = self._commit(
                new_state,
                "task_cancelled",
                scope="task",
                task_id=candidate,
                from_state=current,
                to_state="CANCELLED",
                reason=reason,
                cause_id=cause_id,
            )
            last_cancel[candidate] = event
            transitions += 1
        return transitions

    def replace_service(self) -> str:
        if self.state is None:
            raise LifeError("workflow is not seeded")
        new_state = self._copy_state()
        old_epoch = new_state["service_epoch"]
        old_service = new_state["service_id"]
        new_epoch = old_epoch + 1
        new_service = f"svc-{new_epoch}"
        new_state["service_epoch"] = new_epoch
        new_state["service_id"] = new_service
        self._commit(
            new_state,
            "service_replaced",
            scope="engine",
            from_state=old_service,
            to_state=new_service,
            reason="operator_replace",
            details={"old_epoch": old_epoch, "new_epoch": new_epoch},
        )
        return new_service

    def _effect_transition(
        self,
        effect_id: str,
        kind: str,
        to_state: str,
        *,
        reason: str | None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        new_state = self._copy_state()
        effect = new_state["effects"][effect_id]
        old_state = effect["state"]
        effect["state"] = to_state
        return self._commit(
            new_state,
            kind,
            scope="effect",
            task_id=effect["task_id"],
            effect_id=effect_id,
            from_state=old_state,
            to_state=to_state,
            reason=reason,
            details=details,
        )

    def _task_complete(self, task_id: str, effect_id: str, reason: str) -> None:
        new_state = self._copy_state()
        task = new_state["tasks"][task_id]
        old_state = task["state"]
        task["state"] = "DONE"
        self._commit(
            new_state,
            "task_complete",
            scope="task",
            task_id=task_id,
            effect_id=effect_id,
            from_state=old_state,
            to_state="DONE",
            reason=reason,
        )

    def _reconcile_effect(
        self,
        effect_id: str,
        service: ExternalEffectService,
        network: SimulatedNetwork,
    ) -> bool:
        effect = self.state["effects"][effect_id] if self.state is not None else None
        if effect is None:
            raise LifeError("workflow is not seeded")
        outcome = network.lookup(service, effect["idempotency_key"])
        if not outcome["available"]:
            return False
        record = outcome["record"]
        if record is None:
            new_state = self._copy_state()
            current = new_state["effects"][effect_id]
            current["state"] = "NOT_APPLIED"
            current["reconcile_attempts"] += 1
            self._commit(
                new_state,
                "reconcile_absent",
                scope="effect",
                task_id=current["task_id"],
                effect_id=effect_id,
                from_state="UNKNOWN",
                to_state="NOT_APPLIED",
                reason="ledger_absent",
                details={"reconcile_attempt": current["reconcile_attempts"]},
            )
            return True
        if (
            record.get("payload_digest") != effect["payload_digest"]
            or record.get("effect_id") != effect["id"]
        ):
            raise LifeConflict("remote receipt does not match queued effect")
        new_state = self._copy_state()
        current = new_state["effects"][effect_id]
        current["state"] = "CONFIRMED"
        current["reconcile_attempts"] += 1
        current["receipt_id"] = record["receipt_id"]
        self._commit(
            new_state,
            "reconcile_confirmed",
            scope="effect",
            task_id=current["task_id"],
            effect_id=effect_id,
            from_state="UNKNOWN",
            to_state="CONFIRMED",
            reason="receipt_found",
            details={
                "reconcile_attempt": current["reconcile_attempts"],
                "receipt_id": record["receipt_id"],
            },
        )
        return True

    def _step_cancelled_effect(
        self,
        effect_id: str,
        service: ExternalEffectService,
        network: SimulatedNetwork,
    ) -> bool:
        effect = self.state["effects"][effect_id] if self.state is not None else None
        if effect is None:
            raise LifeError("workflow is not seeded")
        state = effect["state"]
        if effect["kind"] == "local":
            if state == "QUEUED":
                self._effect_transition(
                    effect_id,
                    "effect_cancelled",
                    "CANCELLED",
                    reason="task_cancelled",
                )
                return True
            if state == "COMMITTING":
                record = self.local_ledger.lookup(effect["commit_id"])
                if record is None:
                    self._effect_transition(
                        effect_id,
                        "effect_cancelled",
                        "CANCELLED",
                        reason="cancelled_before_commit",
                    )
                    return True
                if (
                    record.get("payload_digest") != effect["payload_digest"]
                    or record.get("effect_id") != effect["id"]
                ):
                    raise LifeConflict("local commit record does not match effect")
                self._effect_transition(
                    effect_id,
                    "local_commit_complete",
                    "COMMITTED",
                    reason="recovered_commit_present",
                    details={
                        "commit_id": effect["commit_id"],
                        "deduplicated": True,
                    },
                )
                return True
            if state in ("COMMITTED", "CANCELLED"):
                return False
            raise LifeError(f"illegal cancelled local effect state: {state}")
        if state in ("QUEUED", "RETRY_READY", "NOT_APPLIED"):
            self._effect_transition(
                effect_id,
                "effect_cancelled",
                "CANCELLED",
                reason="task_cancelled",
            )
            return True
        if state == "DISPATCHING":
            self._effect_transition(
                effect_id,
                "recovered_inflight",
                "UNKNOWN",
                reason="recovered_inflight",
            )
            return True
        if state == "UNKNOWN":
            return self._reconcile_effect(effect_id, service, network)
        if state in ("CONFIRMED", "CANCELLED"):
            return False
        raise LifeError(f"illegal cancelled external effect state: {state}")

    def _advance_local_effect(self, effect_id: str) -> bool:
        effect = self.state["effects"][effect_id] if self.state is not None else None
        if effect is None:
            raise LifeError("workflow is not seeded")
        state = effect["state"]
        if state == "QUEUED":
            self._effect_transition(
                effect_id,
                "local_commit_begin",
                "COMMITTING",
                reason="task_started",
            )
            return True
        if state == "COMMITTING":
            record, deduplicated = self.local_ledger.apply(
                effect["commit_id"],
                effect["id"],
                effect["payload_digest"],
                self.injector,
            )
            if record["payload_digest"] != effect["payload_digest"]:
                raise LifeConflict("local commit digest mismatch")
            self._effect_transition(
                effect_id,
                "local_commit_complete",
                "COMMITTED",
                reason="duplicate_detected" if deduplicated else "committed",
                details={
                    "commit_id": effect["commit_id"],
                    "deduplicated": deduplicated,
                },
            )
            return True
        if state == "COMMITTED":
            task_id = effect["task_id"]
            self._task_complete(task_id, effect_id, "local_commit_done")
            return True
        raise LifeError(f"illegal running local effect state: {state}")

    def _advance_external_effect(
        self,
        effect_id: str,
        service: ExternalEffectService,
        network: SimulatedNetwork,
    ) -> bool:
        effect = self.state["effects"][effect_id] if self.state is not None else None
        if effect is None:
            raise LifeError("workflow is not seeded")
        state = effect["state"]
        if state in ("QUEUED", "RETRY_READY"):
            new_state = self._copy_state()
            current = new_state["effects"][effect_id]
            current["state"] = "DISPATCHING"
            current["attempts"] += 1
            attempt = current["attempts"]
            self._commit(
                new_state,
                "dispatch_begin",
                scope="effect",
                task_id=current["task_id"],
                effect_id=effect_id,
                from_state=state,
                to_state="DISPATCHING",
                reason="initial" if state == "QUEUED" else "retry",
                details={"attempt": attempt},
            )
            live_effect = self.state["effects"][effect_id]
            outcome = network.dispatch(
                service,
                self.state["service_id"],
                live_effect,
                self.injector,
            )
            if outcome["ok"]:
                receipt_id = outcome["receipt_id"]
                new_state = self._copy_state()
                current = new_state["effects"][effect_id]
                current["state"] = "CONFIRMED"
                current["receipt_id"] = receipt_id
                self._commit(
                    new_state,
                    "dispatch_confirmed",
                    scope="effect",
                    task_id=current["task_id"],
                    effect_id=effect_id,
                    from_state="DISPATCHING",
                    to_state="CONFIRMED",
                    reason="receipt",
                    details={
                        "attempt": current["attempts"],
                        "receipt_id": receipt_id,
                    },
                )
            else:
                new_state = self._copy_state()
                current = new_state["effects"][effect_id]
                current["state"] = "UNKNOWN"
                current["receipt_id"] = None
                self._commit(
                    new_state,
                    "dispatch_failed",
                    scope="effect",
                    task_id=current["task_id"],
                    effect_id=effect_id,
                    from_state="DISPATCHING",
                    to_state="UNKNOWN",
                    reason=outcome["reason"],
                    details={"attempt": current["attempts"]},
                )
            return True
        if state == "UNKNOWN":
            return self._reconcile_effect(effect_id, service, network)
        if state == "NOT_APPLIED":
            self._effect_transition(
                effect_id,
                "retry_ready",
                "RETRY_READY",
                reason="reconciled_absent",
            )
            return True
        if state == "CONFIRMED":
            task_id = effect["task_id"]
            self._task_complete(task_id, effect_id, "effect_confirmed")
            return True
        raise LifeError(f"illegal running external effect state: {state}")

    def step(
        self,
        service: ExternalEffectService,
        network: SimulatedNetwork,
    ) -> bool:
        """Advance one legal durable transition; return False when quiescent."""

        if self.state is None:
            raise LifeError("workflow is not seeded")
        for task_id in self.state["task_order"]:
            task = self.state["tasks"][task_id]
            effect = self.state["effects"][task["effect_id"]]
            if effect["state"] == "DISPATCHING":
                self._effect_transition(
                    effect["id"],
                    "recovered_inflight",
                    "UNKNOWN",
                    reason="recovered_inflight",
                )
                return True

        for task_id in self.state["task_order"]:
            task = self.state["tasks"][task_id]
            effect_id = task["effect_id"]
            effect = self.state["effects"][effect_id]
            task_state = task["state"]
            if task_state == "CANCELLED":
                if self._step_cancelled_effect(effect_id, service, network):
                    return True
                continue
            if task_state == "DONE":
                continue
            if task_state == "PENDING":
                if all(
                    self.state["tasks"][dep]["state"] == "DONE"
                    for dep in task["depends_on"]
                ):
                    new_state = self._copy_state()
                    new_state["tasks"][task_id]["state"] = "READY"
                    self._commit(
                        new_state,
                        "task_ready",
                        scope="task",
                        task_id=task_id,
                        effect_id=effect_id,
                        from_state="PENDING",
                        to_state="READY",
                        reason="dependencies_done",
                    )
                    return True
                continue
            if task_state == "READY":
                new_state = self._copy_state()
                new_state["tasks"][task_id]["state"] = "RUNNING"
                self._commit(
                    new_state,
                    "task_start",
                    scope="task",
                    task_id=task_id,
                    effect_id=effect_id,
                    from_state="READY",
                    to_state="RUNNING",
                    reason="scheduled",
                )
                return True
            if task_state == "RUNNING":
                if effect["kind"] == "local":
                    return self._advance_local_effect(effect_id)
                if self._advance_external_effect(effect_id, service, network):
                    return True
                continue
            raise LifeError(f"illegal task state: {task_state}")
        return False


def verify_causal_history(
    history: list[dict[str, Any]],
    *,
    final_state: dict[str, Any] | None = None,
    forbidden_markers: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Verify hash chain, causal references, legal transitions, and redaction."""

    errors: list[str] = []
    seen_ids: set[str] = set()
    task_states: dict[str, str] = {}
    effect_states: dict[str, str] = {}
    last_cancel_event: dict[str, tuple[int, str]] = {}
    previous_id = "genesis"
    current_epoch = 1
    current_service = "svc-1"
    final_tasks: dict[str, Any] | None = None
    final_effects: dict[str, Any] | None = None
    task_owner_checked: dict[str, str] = {}
    if final_state is not None:
        final_tasks = final_state.get("tasks", {})
        final_effects = final_state.get("effects", {})
        for effect_id, effect in final_effects.items():
            task_owner_checked[effect_id] = effect["task_id"]
    if not history:
        errors.append("history is empty")

    for position, event in enumerate(history, start=1):
        prefix = f"event[{position}]"
        if not isinstance(event, dict):
            errors.append(f"{prefix}: not an object")
            continue
        keys = set(event)
        if keys != EVENT_KEYS:
            errors.append(f"{prefix}: unexpected keys {sorted(keys - EVENT_KEYS)}")
            continue
        if event.get("schema") != EVENT_SCHEMA:
            errors.append(f"{prefix}: wrong schema")
        if event.get("seq") != position:
            errors.append(f"{prefix}: non-sequential seq")
        if event.get("prev_event_id") != previous_id:
            errors.append(f"{prefix}: prev_event_id chain mismatch")
        core = {key: value for key, value in event.items() if key != "event_id"}
        expected_event_id = sha256_hex(canonical_bytes(core))[:24]
        event_id = event.get("event_id")
        if event_id != expected_event_id:
            errors.append(f"{prefix}: event_id hash mismatch")
        if not isinstance(event_id, str) or event_id in seen_ids:
            errors.append(f"{prefix}: invalid or duplicate event_id")
        cause = event.get("cause_id")
        if not isinstance(cause, str) or (
            cause != "genesis" and cause not in seen_ids
        ):
            errors.append(f"{prefix}: unknown cause_id")
        if position == 1:
            if event.get("kind") != "graph_seeded":
                errors.append(f"{prefix}: first event must be graph_seeded")
            if cause != "genesis" or event.get("prev_event_id") != "genesis":
                errors.append(f"{prefix}: genesis causality invalid")
        elif cause == "genesis":
            errors.append(f"{prefix}: genesis cause is only valid for the first event")
        epoch = event.get("service_epoch")
        epoch_valid = (
            isinstance(epoch, int) and not isinstance(epoch, bool) and epoch >= 1
        )
        if not epoch_valid:
            errors.append(f"{prefix}: invalid service_epoch")

        kind = event.get("kind")
        scope = event.get("scope")
        task_id = event.get("task_id")
        effect_id = event.get("effect_id")
        from_state = event.get("from_state")
        to_state = event.get("to_state")
        reason = event.get("reason")
        details = event.get("details")
        if task_id is not None and not _valid_id(task_id):
            errors.append(f"{prefix}: invalid task_id")
        if effect_id is not None and not _valid_id(effect_id):
            errors.append(f"{prefix}: invalid effect_id")
        if reason is not None and not _valid_id(reason):
            errors.append(f"{prefix}: invalid reason")
        if not isinstance(details, dict):
            errors.append(f"{prefix}: details must be an object")
        else:
            for key, value in details.items():
                if not isinstance(key, str) or not _valid_detail(key, value):
                    errors.append(f"{prefix}: invalid detail {key!r}")

        is_replacement = scope == "engine" and kind == "service_replaced"
        if scope == "engine":
            if kind not in ENGINE_EVENT_KINDS:
                errors.append(f"{prefix}: unknown engine event {kind!r}")
            if task_id is not None or effect_id is not None:
                errors.append(f"{prefix}: engine event cannot name task/effect")
            if kind == "graph_seeded":
                if position != 1:
                    errors.append(f"{prefix}: graph_seeded must be the first event")
                if from_state != "absent" or to_state != "seeded":
                    errors.append(f"{prefix}: bad graph_seeded states")
            elif kind == "service_replaced":
                if not _valid_service(from_state) or not _valid_service(to_state):
                    errors.append(f"{prefix}: bad service_replaced states")
                else:
                    if from_state != current_service:
                        errors.append(f"{prefix}: service replacement chain mismatch")
                    old_number = int(from_state.split("-")[1])
                    new_number = int(to_state.split("-")[1])
                    if from_state == to_state or new_number != old_number + 1:
                        errors.append(f"{prefix}: service replacement did not advance")
                    if epoch_valid and epoch != new_number:
                        errors.append(f"{prefix}: service epoch does not match replacement")
                    elif epoch_valid:
                        current_epoch = new_number
                    current_service = to_state
        elif scope == "task":
            if kind not in TASK_TRANSITIONS:
                errors.append(f"{prefix}: unknown task event {kind!r}")
            if task_id is None:
                errors.append(f"{prefix}: task event missing task_id")
            else:
                if (
                    final_tasks is not None
                    and _valid_id(task_id)
                    and task_id not in final_tasks
                ):
                    errors.append(f"{prefix}: unknown task {task_id!r}")
                current = task_states.get(task_id, "PENDING")
                if from_state != current:
                    errors.append(
                        f"{prefix}: task {task_id} from {from_state} != {current}"
                    )
                if kind in TASK_TRANSITIONS and (
                    (from_state, to_state) not in TASK_TRANSITIONS[kind]
                ):
                    errors.append(f"{prefix}: illegal task transition {kind}")
                if not isinstance(to_state, str):
                    errors.append(f"{prefix}: bad task to_state")
                else:
                    task_states[task_id] = to_state
                if kind == "task_cancelled" and isinstance(to_state, str):
                    last_cancel_event[task_id] = (position, str(event_id))
        elif scope == "effect":
            if kind not in EFFECT_TRANSITIONS:
                errors.append(f"{prefix}: unknown effect event {kind!r}")
            if task_id is None:
                errors.append(f"{prefix}: effect event missing task_id")
            elif (
                final_tasks is not None
                and _valid_id(task_id)
                and task_id not in final_tasks
            ):
                errors.append(f"{prefix}: unknown task {task_id!r}")
            if effect_id is None:
                errors.append(f"{prefix}: effect event missing effect_id")
            else:
                if final_effects is not None:
                    if _valid_id(effect_id) and effect_id not in final_effects:
                        errors.append(f"{prefix}: unknown effect {effect_id!r}")
                    else:
                        effect_record = final_effects.get(effect_id)
                        if isinstance(effect_record, dict):
                            effect_kind = effect_record.get("kind")
                            if effect_kind == "local":
                                if kind not in LOCAL_EFFECT_KINDS:
                                    errors.append(
                                        f"{prefix}: local effect cannot emit {kind!r}"
                                    )
                            elif effect_kind == "external":
                                if kind not in EXTERNAL_EFFECT_KINDS:
                                    errors.append(
                                        f"{prefix}: external effect cannot emit {kind!r}"
                                    )
                            else:
                                errors.append(
                                    f"{prefix}: unknown effect kind {effect_kind!r}"
                                )
                    owner = task_owner_checked.get(effect_id)
                    if owner is not None and task_id != owner:
                        errors.append(f"{prefix}: effect task owner mismatch")
                current = effect_states.get(effect_id, "QUEUED")
                if from_state != current:
                    errors.append(
                        f"{prefix}: effect {effect_id} from {from_state} != {current}"
                    )
                if kind in EFFECT_TRANSITIONS and (
                    (from_state, to_state) not in EFFECT_TRANSITIONS[kind]
                ):
                    errors.append(f"{prefix}: illegal effect transition {kind}")
                if not isinstance(to_state, str):
                    errors.append(f"{prefix}: bad effect to_state")
                else:
                    effect_states[effect_id] = to_state
        else:
            errors.append(f"{prefix}: invalid scope")
        if epoch_valid and not is_replacement and epoch != current_epoch:
            errors.append(
                f"{prefix}: service_epoch {epoch} != current {current_epoch}"
            )

        serialized = canonical_bytes(event).decode("utf-8")
        for marker in forbidden_markers:
            if marker and marker in serialized:
                errors.append(f"{prefix}: forbidden marker leaked into history")
        for pattern in SECRET_PATTERNS:
            if pattern.search(serialized):
                errors.append(f"{prefix}: secret-like value leaked into history")

        if (
            kind == "task_cancelled"
            and reason == "cancellation_propagated"
            and final_state is not None
            and isinstance(task_id, str)
            and task_id in final_state.get("tasks", {})
        ):
            dep_events = [
                last_cancel_event[dep][1]
                for dep in final_state["tasks"][task_id]["depends_on"]
                if dep in last_cancel_event
                and last_cancel_event[dep][0] < position
            ]
            if dep_events and cause not in dep_events:
                errors.append(
                    f"{prefix}: propagated cancellation cause is not a dependency cancellation"
                )

        if isinstance(event_id, str):
            seen_ids.add(event_id)
        previous_id = str(event_id)

    if final_state is not None:
        for task_id, task in final_state.get("tasks", {}).items():
            tracked = task_states.get(task_id, "PENDING")
            if tracked != task["state"]:
                errors.append(
                    f"task {task_id} final state {task['state']} != history {tracked}"
                )
        for effect_id, effect in final_state.get("effects", {}).items():
            tracked = effect_states.get(effect_id, "QUEUED")
            if tracked != effect["state"]:
                errors.append(
                    f"effect {effect_id} final state {effect['state']} != history {tracked}"
                )
            effect_kind = effect.get("kind")
            effect_state = effect["state"]
            if effect_kind == "local":
                if effect_state not in LOCAL_EFFECT_STATES:
                    errors.append(
                        f"effect {effect_id} has invalid local state {effect_state!r}"
                    )
            elif effect_kind == "external":
                if effect_state not in EXTERNAL_EFFECT_STATES:
                    errors.append(
                        f"effect {effect_id} has invalid external state {effect_state!r}"
                    )
            else:
                errors.append(f"effect {effect_id} has invalid kind {effect_kind!r}")
        if final_state.get("service_epoch") != current_epoch:
            errors.append("final service epoch does not match last event epoch")
        if final_state.get("service_id") != current_service:
            errors.append("final service id does not match replacement history")

    return {
        "ok": not errors,
        "events": len(history),
        "errors": errors,
        "event_kinds": sorted(
            {event.get("kind") for event in history if isinstance(event, dict)}
        ),
    }
