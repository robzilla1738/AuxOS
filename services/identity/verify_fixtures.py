#!/usr/bin/env python3
"""Validate the KEYS VM test-key fixture labels and key/secret lengths."""

from __future__ import annotations

import json
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "test_keys.json"


def decode_hex(value: str, bytes_len: int, field: str) -> bytes:
    if not isinstance(value, str):
        raise SystemExit(f"fixture field {field} must be a string")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise SystemExit(f"fixture field {field} is not hex: {exc}") from exc
    if len(raw) != bytes_len:
        raise SystemExit(f"fixture field {field} must be {bytes_len} bytes, got {len(raw)}")
    return raw


def main() -> int:
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if payload.get("schema_version") != 1:
        raise SystemExit("unexpected fixture schema_version")
    if payload.get("classification") != "TEST_KEYS_ONLY_NOT_FOR_PRODUCTION":
        raise SystemExit("fixture must be labeled TEST_KEYS_ONLY_NOT_FOR_PRODUCTION")
    if "TEST" not in payload.get("warning", ""):
        raise SystemExit("fixture warning must clearly label test keys")
    decode_hex(payload["entropy_seed_hex"], 48, "entropy_seed_hex")
    decode_hex(payload["rotated_recovery_key_hex"], 32, "rotated_recovery_key_hex")
    users = payload.get("users")
    if not isinstance(users, list) or len(users) < 2:
        raise SystemExit("fixture must contain at least two test identities")
    principals = set()
    recovery_keys = set()
    key_ids = set()
    for user in users:
        principal = user.get("principal")
        if not isinstance(principal, int) or principal in principals:
            raise SystemExit(f"invalid or duplicate principal: {principal!r}")
        principals.add(principal)
        recovery = decode_hex(
            user.get("recovery_key_hex", ""), 32, f"users[{principal}].recovery_key_hex"
        )
        if recovery in recovery_keys:
            raise SystemExit("test recovery keys must be distinct")
        recovery_keys.add(recovery)
        decode_hex(
            user.get("stored_secret_hex", ""), 32, f"users[{principal}].stored_secret_hex"
        )
        key_id = user.get("stored_key_id")
        if not isinstance(key_id, int) or key_id in key_ids:
            raise SystemExit("stored key ids must be unique integers")
        key_ids.add(key_id)
        if not isinstance(user.get("password"), str) or not user["password"]:
            raise SystemExit("test password must be a non-empty string")
    print(
        f"KEYS_FIXTURE_CHECK status=pass classification={payload['classification']} "
        f"users={len(users)} entropy_bytes=48"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
