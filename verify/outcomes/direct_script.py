"""Deterministic paired direct manipulation script executor for the CORPUS benchmark."""

from __future__ import annotations

import copy
import json
from typing import Any


def canonical_bytes(value: Any) -> bytes:
    """Canonical UTF-8 JSON bytes used for every outcome artifact and script hash."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode(
        "utf-8"
    )


def apply_script(initial: Any, operations: list[dict[str, Any]]) -> Any:
    """Apply paired direct manipulation operations to a deep copy of the initial artifact.

    Supported operation: {"op": "set", "path": [key, ...], "value": ...}.
    Paths traverse dict keys; nested dicts are created only when their parent exists.
    """
    if not isinstance(initial, dict):
        raise ValueError("initial artifact must be a JSON object")
    result = copy.deepcopy(initial)
    for operation in operations:
        if not isinstance(operation, dict) or operation.get("op") != "set":
            raise ValueError("unsupported direct script operation")
        path = operation.get("path")
        if not isinstance(path, list) or not path or not all(isinstance(key, str) for key in path):
            raise ValueError("direct script path must be a non-empty list of strings")
        if "value" not in operation:
            raise ValueError("set operation missing value")
        cursor: Any = result
        for key in path[:-1]:
            if not isinstance(cursor, dict) or key not in cursor:
                raise ValueError(f"missing path segment: {key}")
            cursor = cursor[key]
        if not isinstance(cursor, dict):
            raise ValueError("direct script path parent must be an object")
        cursor[path[-1]] = copy.deepcopy(operation["value"])
    return result


def apply_script_bytes(initial_bytes: bytes, operations: list[dict[str, Any]]) -> bytes:
    """Parse an initial artifact, apply operations, and return canonical artifact bytes."""
    initial = json.loads(initial_bytes.decode("utf-8"))
    return canonical_bytes(apply_script(initial, operations))
