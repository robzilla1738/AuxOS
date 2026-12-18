#!/usr/bin/env python3
"""Validate REGISTRY test-key fixture labels, key lengths, and WASM authority artifact binding."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "test_keys.json"
NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]*")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
MAX_ARTIFACT_BYTES = 65_536


def is_name(value: object, max_len: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= max_len
        and NAME_RE.fullmatch(value) is not None
    )


def decode_hex32(value: object, field: str) -> bytes:
    if not isinstance(value, str) or HEX64_RE.fullmatch(value) is None:
        raise SystemExit(f"fixture field {field} must be 64 lowercase hex characters")
    return bytes.fromhex(value)


def main() -> int:
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if payload.get("schema_version") != 1:
        raise SystemExit("unexpected fixture schema_version")
    if payload.get("classification") != "TEST_KEYS_ONLY_NOT_FOR_PRODUCTION":
        raise SystemExit("fixture must be labeled TEST_KEYS_ONLY_NOT_FOR_PRODUCTION")
    if "TEST KEYS ONLY" not in payload.get("warning", ""):
        raise SystemExit("fixture warning must clearly label test keys")
    if payload.get("fixture") != "auxos_registry_test_keys_v1":
        raise SystemExit("unexpected fixture name")
    publishers = payload.get("publishers")
    if not isinstance(publishers, list) or len(publishers) < 2:
        raise SystemExit("fixture must contain at least two test publishers")
    publisher_names = set()
    seen_keys = set()
    for entry in publishers:
        name = entry.get("publisher")
        if not is_name(name, 32) or name in publisher_names:
            raise SystemExit(f"invalid or duplicate publisher: {name!r}")
        publisher_names.add(name)
        raw = decode_hex32(entry.get("signing_key_hex"), f"publishers[{name}].signing_key_hex")
        if raw in seen_keys:
            raise SystemExit("test publisher signing keys must be distinct")
        seen_keys.add(raw)
    consumers = payload.get("consumers")
    if not isinstance(consumers, list) or len(consumers) != 2:
        raise SystemExit("fixture must contain exactly two independent consumers")
    if len(set(consumers)) != len(consumers):
        raise SystemExit("consumer ids must be distinct")
    for consumer in consumers:
        if not is_name(consumer, 32):
            raise SystemExit(f"invalid consumer id: {consumer!r}")
    for field in ("package", "skill"):
        value = payload.get(field)
        if not is_name(value, 48):
            raise SystemExit(f"invalid fixture {field}: {value!r}")
    if payload["package"] == payload["skill"]:
        raise SystemExit("package and skill fixture names must differ")
    artifact_rel = payload.get("artifact_fixture")
    if not isinstance(artifact_rel, str) or artifact_rel.startswith("/") or ".." in Path(artifact_rel).parts:
        raise SystemExit("artifact_fixture must be a repo-relative path")
    artifact_path = REPO_ROOT / artifact_rel
    if not artifact_path.is_file():
        raise SystemExit(f"artifact fixture not found: {artifact_path}")
    artifact_bytes = artifact_path.read_bytes()
    if not (1 <= len(artifact_bytes) <= MAX_ARTIFACT_BYTES):
        raise SystemExit("artifact fixture size must be within 1..=65536 bytes")
    if len(artifact_bytes) < 8 or artifact_bytes[:4] != b"\x00asm":
        raise SystemExit("artifact fixture must be a Wasm binary")
    expected = decode_hex32(payload.get("artifact_sha256"), "artifact_sha256").hex()
    actual = hashlib.sha256(artifact_bytes).hexdigest()
    if actual != expected:
        raise SystemExit(f"artifact fixture sha256 mismatch: expected {expected}, got {actual}")
    print(
        f"REGISTRY_FIXTURE_CHECK status=pass classification={payload['classification']} "
        f"publishers={len(publishers)} consumers={len(consumers)} artifact_sha256={actual}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
