#!/usr/bin/env python3
"""Validate the UPDATE test-only signing key fixture without external packages."""

import json
import pathlib
import string
import sys

EXPECTED_CLASSIFICATION = "TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION"
FIXTURE = pathlib.Path(__file__).resolve().parent / "fixtures" / "test_update_keys.json"


def fail(message: str) -> None:
    print(f"UPDATE_FIXTURE_CHECK status=fail reason={message}")
    raise SystemExit(1)


def main() -> None:
    try:
        document = json.loads(FIXTURE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"unreadable:{error}")

    if not isinstance(document, dict):
        fail("root_not_object")
    if document.get("classification") != EXPECTED_CLASSIFICATION:
        fail("wrong_classification")
    purpose = document.get("purpose")
    if not isinstance(purpose, str) or "test" not in purpose.lower() or "never" not in purpose.lower():
        fail("missing_test_only_purpose")

    keys = document.get("keys")
    if not isinstance(keys, list) or len(keys) != 3:
        fail("unexpected_key_count")

    seen_ids: set[int] = set()
    seen_secrets: set[str] = set()
    for entry in keys:
        if not isinstance(entry, dict):
            fail("key_not_object")
        key_id = entry.get("id")
        if (
            isinstance(key_id, bool)
            or not isinstance(key_id, int)
            or key_id <= 0
            or key_id in seen_ids
        ):
            fail("invalid_or_duplicate_id")
        seen_ids.add(key_id)
        secret = entry.get("secret_hex")
        if not isinstance(secret, str) or len(secret) != 64:
            fail("bad_secret_length")
        if any(character not in string.hexdigits.lower() for character in secret):
            fail("non_hex_secret")
        if set(secret) == {"0"}:
            fail("all_zero_secret")
        if secret in seen_secrets:
            fail("duplicate_secret")
        seen_secrets.add(secret)
        role = entry.get("role")
        if not isinstance(role, str) or "test" not in role.lower():
            fail("role_missing_test_label")

    if seen_ids != {1, 2, 3}:
        fail("unexpected_key_ids")

    print(
        "UPDATE_FIXTURE_CHECK status=pass "
        f"classification={EXPECTED_CLASSIFICATION} keys={len(keys)}"
    )


if __name__ == "__main__":
    main()
