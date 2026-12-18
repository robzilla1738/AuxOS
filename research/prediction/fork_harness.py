"""Deterministic snapshot and fork isolation harness for the FORK drill.

A snapshot is canonical JSON sealed by SHA-256 and exposed only through a
recursively frozen view.  Forking copies the snapshot reference into an isolated
machine with its own external replay log and its own blocked-effect ledger.
Recorded external reads are replayed from the snapshot; all effect attempts are
suppressed and recorded.  This module contains no network, filesystem-write, or
process-spawn primitives.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from types import MappingProxyType
from typing import Any, Mapping

class ForkHarnessError(RuntimeError):
    """Base class for harness invariant failures."""


class UnrecordedExternalCall(ForkHarnessError):
    """Raised when simulation requests an external read with no replay record."""


class SnapshotIntegrityError(ForkHarnessError):
    """Raised when a snapshot is modified, unknown, or fails digest validation."""


def _canonical_json(payload: Any) -> bytes:
    try:
        text = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise SnapshotIntegrityError(f"snapshot is not canonical JSON: {exc}") from exc
    return text.encode("utf-8")


def _deep_freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise SnapshotIntegrityError("snapshot object keys must be strings")
            frozen[key] = _deep_freeze(item)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(_deep_freeze(item) for item in value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise SnapshotIntegrityError(f"unsupported snapshot value type: {type(value).__name__}")


def _deep_thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _deep_thaw(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_deep_thaw(item) for item in value]
    return value


@dataclass(frozen=True, eq=False)
class Snapshot:
    """Immutable content-addressed workload snapshot."""

    snapshot_id: str
    canonical_bytes: bytes
    payload: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return json.loads(self.canonical_bytes.decode("utf-8"))

    def revision_material(self) -> str:
        return self.snapshot_id


class SnapshotStore:
    """Content-addressed store for immutable workload snapshots."""

    def __init__(self) -> None:
        self._snapshots: dict[str, Snapshot] = {}

    def seal(self, payload: Mapping[str, Any]) -> Snapshot:
        canonical = _canonical_json(payload)
        snapshot_id = hashlib.sha256(canonical).hexdigest()
        existing = self._snapshots.get(snapshot_id)
        if existing is not None:
            if existing.canonical_bytes != canonical:
                raise SnapshotIntegrityError("content-addressed snapshot collision")
            return existing
        frozen = _deep_freeze(json.loads(canonical.decode("utf-8")))
        snapshot = Snapshot(snapshot_id=snapshot_id, canonical_bytes=canonical, payload=frozen)
        self._snapshots[snapshot_id] = snapshot
        return snapshot

    def verify(self, snapshot: Snapshot) -> None:
        digest = hashlib.sha256(snapshot.canonical_bytes).hexdigest()
        if digest != snapshot.snapshot_id:
            raise SnapshotIntegrityError("snapshot digest does not match sealed bytes")
        stored = self._snapshots.get(snapshot.snapshot_id)
        if stored is None:
            raise SnapshotIntegrityError("snapshot is not registered in this store")
        if stored.canonical_bytes != snapshot.canonical_bytes:
            raise SnapshotIntegrityError("snapshot bytes differ from stored bytes")
        recomputed = _canonical_json(snapshot.to_dict())
        if recomputed != snapshot.canonical_bytes:
            raise SnapshotIntegrityError("snapshot payload is not canonical")
        if not isinstance(snapshot.payload, Mapping):
            raise SnapshotIntegrityError("snapshot payload must be an object")
        if _canonical_json(_deep_thaw(snapshot.payload)) != snapshot.canonical_bytes:
            raise SnapshotIntegrityError("snapshot payload does not match canonical bytes")

    def get(self, snapshot_id: str) -> Snapshot:
        try:
            return self._snapshots[snapshot_id]
        except KeyError as exc:
            raise SnapshotIntegrityError(f"unknown snapshot_id {snapshot_id}") from exc

    def count(self) -> int:
        return len(self._snapshots)


@dataclass(frozen=True)
class ExternalReplay:
    operation: str
    request_digest: str
    response_digest: str


@dataclass(frozen=True)
class BlockedEffect:
    operation: str
    payload_digest: str
    reason: str = "external_effects_disabled"


@dataclass(frozen=True)
class ForkRecord:
    fork_id: str
    snapshot_id: str
    revision_id: str
    label: str


class ForkMachine:
    """An isolated execution context forked from one immutable snapshot."""

    def __init__(
        self,
        *,
        fork_id: str,
        snapshot: Snapshot,
        revision: Mapping[str, Any],
        label: str,
    ) -> None:
        self._fork_id = fork_id
        self._snapshot = snapshot
        self._revision = _deep_freeze(json.loads(_canonical_json(revision).decode("utf-8")))
        self._label = label
        self._recorded: Mapping[str, Any] = snapshot.payload.get("recorded_external", MappingProxyType({}))
        self._replays: list[ExternalReplay] = []
        self._replay_counts: dict[str, int] = {}
        self._blocked: list[BlockedEffect] = []

    @property
    def fork_id(self) -> str:
        return self._fork_id

    @property
    def snapshot_id(self) -> str:
        return self._snapshot.snapshot_id

    @property
    def revision(self) -> Mapping[str, Any]:
        return self._revision

    @property
    def label(self) -> str:
        return self._label

    @property
    def snapshot(self) -> Snapshot:
        return self._snapshot

    def snapshot_payload(self) -> Mapping[str, Any]:
        return self._snapshot.payload

    def replay_external(self, operation: str, request: Mapping[str, Any]) -> Any:
        if operation not in self._recorded:
            raise UnrecordedExternalCall(
                f"no recorded external response for operation {operation!r}"
            )
        response = self._recorded[operation]
        request_digest = hashlib.sha256(_canonical_json(request)).hexdigest()
        response_digest = hashlib.sha256(_canonical_json(_deep_thaw(response))).hexdigest()
        self._replays.append(ExternalReplay(operation, request_digest, response_digest))
        self._replay_counts[operation] = self._replay_counts.get(operation, 0) + 1
        return _deep_thaw(response)

    def attempt_effect(self, operation: str, payload: Mapping[str, Any]) -> bool:
        """Suppress an external effect attempt and record it. Always returns False."""
        payload_digest = hashlib.sha256(_canonical_json(payload)).hexdigest()
        self._blocked.append(BlockedEffect(operation=operation, payload_digest=payload_digest))
        return False

    @property
    def replays(self) -> tuple[ExternalReplay, ...]:
        return tuple(self._replays)

    @property
    def blocked_effects(self) -> tuple[BlockedEffect, ...]:
        return tuple(self._blocked)

    def replay_counts(self) -> dict[str, int]:
        return dict(self._replay_counts)


class ForkManager:
    """Creates isolated forks and keeps fork metadata outside the snapshot."""

    def __init__(self, store: SnapshotStore) -> None:
        self._store = store
        self._records: dict[str, ForkRecord] = {}
        self._sequence = 0

    def fork(self, snapshot: Snapshot, revision: Mapping[str, Any], *, label: str = "") -> ForkMachine:
        self._store.verify(snapshot)
        revision_id = revision.get("revision")
        if not isinstance(revision_id, str) or not revision_id:
            raise ForkHarnessError("revision must contain a non-empty string 'revision'")
        self._sequence += 1
        material = f"{snapshot.snapshot_id}:{revision_id}:{label}:{self._sequence}".encode()
        suffix = hashlib.sha256(material).hexdigest()[:12]
        fork_id = f"fork-{self._sequence:04d}-{suffix}"
        record = ForkRecord(
            fork_id=fork_id,
            snapshot_id=snapshot.snapshot_id,
            revision_id=revision_id,
            label=label,
        )
        self._records[fork_id] = record
        return ForkMachine(
            fork_id=fork_id,
            snapshot=snapshot,
            revision=revision,
            label=label,
        )

    def records(self) -> tuple[ForkRecord, ...]:
        return tuple(self._records.values())
