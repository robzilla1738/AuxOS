#!/usr/bin/env python3
"""FLEET qualification matrix validation and per-configuration evidence drill.

This harness consumes platform/boards candidate data plus explicit per-config
evidence manifests and produces a deterministic per-configuration report. It
fails closed on malformed data or dishonest claims and reports honest physical
qualification blockers (``second_physical=blocked`` and ``aarch64_serial=blocked``)
when physical hardware and evidence are absent. Emulated paths are explicitly
labeled and can never qualify a physical configuration.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any

from portable_board import (
    InterfaceContractError,
    PortableBoardInterface,
    VALID_ARCHITECTURES,
    load_interface,
    project_board_candidate,
)

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_MATRIX_PATH = SCRIPT_DIR / "matrix.json"
DEFAULT_INTERFACE_PATH = SCRIPT_DIR / "interfaces" / "portable_board_interface.json"
DEFAULT_EVIDENCE_ROOT = SCRIPT_DIR / "evidence"

VALID_ORIGINS = ("physical", "emulated")
VALID_ROLES = ("first", "second")
VALID_BOARD_KINDS = ("physical_workstation", "emulated_vm")
REQUIRED_CONFIG_KEYS = (
    "config_id",
    "role",
    "display_name",
    "architecture",
    "interface_profile",
    "expected_origin",
    "board_id",
    "board_source",
    "evidence_manifest",
)
REQUIRED_MATRIX_KEYS = (
    "schema_version",
    "task_id",
    "matrix_id",
    "interface_id",
    "board_registry",
    "configurations",
    "emulated_references",
)
REQUIRED_EMULATED_REF_KEYS = (
    "ref_id",
    "label",
    "origin",
    "architecture",
    "board_id",
    "board_source",
    "qualifies_physical",
    "eligible_for_fleet_physical_qualification",
)
REQUIRED_ARTIFACT_ROLES = (
    "board_probe",
    "firmware_probe",
    "memory_map",
    "serial_boot_log",
    "boot_trace",
)
ARTIFACT_SECTIONS = {
    "board_probe": "board",
    "firmware_probe": "firmware",
    "memory_map": "memory",
    "serial_boot_log": "serial",
    "boot_trace": "boot",
}
HASH_BINDINGS = (
    ("board", "probe_sha256", "board_probe"),
    ("firmware", "probe_sha256", "firmware_probe"),
    ("memory", "map_sha256", "memory_map"),
    ("serial", "boot_log_sha256", "serial_boot_log"),
    ("boot", "trace_sha256", "boot_trace"),
)
REQUIRED_BOARD_KINDS = frozenset(VALID_BOARD_KINDS)
VALID_ROLES_BOARD = frozenset({"primary", "alternate", "emulated_reference"})
RE_SHA256 = re.compile(r"^[0-9a-f]{64}$")
RE_CONFIG_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
RE_REF_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
RE_MEASURED_TEXT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+ -]{1,127}$")
PLACEHOLDER_SUBSTRINGS = ("pending", "tbd", "todo", "unknown", "unverified", "n/a")
REQUIRED_EVIDENCE_TOP_KEYS = (
    "schema_version",
    "config_id",
    "origin",
    "emulation",
    "architecture",
    "interface_profile",
    "board",
    "firmware",
    "memory",
    "serial",
    "boot",
    "artifacts",
)


@dataclass(frozen=True)
class LoadedBoardRegistry:
    registry_path: Path
    raw: dict[str, Any]
    primary_board: str
    alternate_boards: tuple[str, ...]
    emulated_reference_boards: tuple[str, ...]
    boards: dict[str, dict[str, Any]]


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_schema_v1(value: Any) -> bool:
    return not isinstance(value, bool) and value == 1


def _is_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int)


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and bool(pattern.match(value))


def _is_measured_text(value: Any) -> bool:
    if not _is_non_empty_str(value):
        return False
    text = value.strip()
    lower = text.lower()
    if any(token in lower for token in PLACEHOLDER_SUBSTRINGS):
        return False
    return bool(RE_MEASURED_TEXT.match(text))


def _safe_relative_path(value: Any, label: str) -> tuple[Path | None, list[str]]:
    if not _is_non_empty_str(value):
        return None, [f"{label}: must be a non-empty relative path"]
    if "\\" in value:
        return None, [f"{label}: must use '/' separators"]
    rel = Path(value)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        return None, [
            f"{label}: '{value}' must be a safe relative path without '..' traversal"
        ]
    return rel, []


def _contained_path(
    root: Path, rel: Path, label: str, raw: str
) -> tuple[Path | None, list[str]]:
    resolved_root = root.resolve()
    resolved = (resolved_root / rel).resolve()
    if not resolved.is_relative_to(resolved_root):
        return None, [f"{label}: path '{raw}' escapes root {resolved_root}"]
    return resolved, []


def _sha256_file(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_json_object(
    path: Path, label: str
) -> tuple[dict[str, Any] | None, list[str]]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, [f"{label}: failed to read file: {exc}"]
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, [f"{label}: invalid JSON: {exc}"]
    if not isinstance(data, dict):
        return None, [f"{label}: top-level JSON value must be an object"]
    return data, []


def load_board_registry(
    registry_path: Path,
) -> tuple[LoadedBoardRegistry | None, list[str]]:
    registry, errors = _read_json_object(registry_path, "board-registry")
    if errors or registry is None:
        return None, errors

    prefix = "board-registry"
    for key in ("schema_version", "task_id", "primary_board", "boards"):
        if key not in registry:
            errors.append(f"{prefix}: missing required field '{key}'")
    if not _is_schema_v1(registry.get("schema_version")):
        errors.append(f"{prefix}: schema_version must be 1")
    if registry.get("task_id") != "BOARD":
        errors.append(f"{prefix}: task_id must be 'BOARD'")
    primary = registry.get("primary_board")
    if not _is_non_empty_str(primary):
        errors.append(f"{prefix}: primary_board must be a non-empty string")
        primary = None
    alternate = registry.get("alternate_boards", [])
    if not isinstance(alternate, list) or not all(
        _is_non_empty_str(x) for x in alternate
    ):
        errors.append(f"{prefix}: alternate_boards must be a list of board IDs")
        alternate = []
    emulated = registry.get("emulated_reference_boards", [])
    if not isinstance(emulated, list) or not all(
        _is_non_empty_str(x) for x in emulated
    ):
        errors.append(
            f"{prefix}: emulated_reference_boards must be a list of board IDs"
        )
        emulated = []

    entries = registry.get("boards")
    if not isinstance(entries, list) or not entries:
        errors.append(f"{prefix}: boards must be a non-empty list")
        return None, errors

    base_dir = registry_path.resolve().parent
    boards: dict[str, dict[str, Any]] = {}
    roles_by_id: dict[str, str] = {}
    seen_paths: set[Path] = set()
    for index, entry in enumerate(entries):
        entry_label = f"{prefix}.boards[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{entry_label}: entry must be an object")
            continue
        entry_id = entry.get("id")
        role = entry.get("role")
        rel_raw = entry.get("path")
        if not _is_non_empty_str(entry_id):
            errors.append(f"{entry_label}: id must be a non-empty string")
            continue
        if entry_id in boards:
            errors.append(f"{entry_label}: duplicate board id '{entry_id}'")
            continue
        if role not in VALID_ROLES_BOARD:
            errors.append(f"{entry_label}: invalid role {role!r}")
        else:
            roles_by_id[entry_id] = role
        rel, rel_errors = _safe_relative_path(rel_raw, f"{entry_label}.path")
        if rel_errors or rel is None:
            errors.extend(rel_errors)
            continue
        full_path, path_errors = _contained_path(
            base_dir, rel, f"{entry_label}.path", str(rel_raw)
        )
        if path_errors or full_path is None:
            errors.extend(path_errors)
            continue
        if full_path in seen_paths:
            errors.append(f"{entry_label}: duplicate board path '{rel_raw}'")
            continue
        seen_paths.add(full_path)
        board, board_errors = _read_json_object(full_path, f"board:{entry_id}")
        if board_errors or board is None:
            errors.extend(board_errors)
            continue
        if not _is_schema_v1(board.get("schema_version")):
            errors.append(f"board:{entry_id}: schema_version must be 1")
        if board.get("board_id") != entry_id:
            errors.append(
                f"board:{entry_id}: board_id '{board.get('board_id')}' does not match registry id"
            )
        if board.get("architecture") not in VALID_ARCHITECTURES:
            errors.append(
                f"board:{entry_id}: invalid architecture {board.get('architecture')!r}"
            )
        kind = board.get("kind")
        if kind not in REQUIRED_BOARD_KINDS:
            errors.append(f"board:{entry_id}: invalid kind {kind!r}")
        elif role in ("primary", "alternate") and kind != "physical_workstation":
            errors.append(
                f"board:{entry_id}: role {role!r} requires kind 'physical_workstation'"
            )
        elif role == "emulated_reference" and kind != "emulated_vm":
            errors.append(
                f"board:{entry_id}: role 'emulated_reference' requires kind 'emulated_vm'"
            )
        if (
            role == "emulated_reference"
            and isinstance(entry_id, str)
            and entry_id not in emulated
        ):
            errors.append(
                f"board:{entry_id}: emulated_reference role must be listed in "
                f"emulated_reference_boards"
            )
        if not _is_non_empty_str(board.get("qualification_status")):
            errors.append(
                f"board:{entry_id}: qualification_status must be a non-empty string"
            )
        if not isinstance(board.get("peripherals"), list):
            errors.append(f"board:{entry_id}: peripherals must be a list")
        try:
            projection = project_board_candidate(board)
        except InterfaceContractError as exc:
            errors.append(f"board:{entry_id}: {exc}")
            continue
        boards[entry_id] = {
            "path": full_path,
            "rel_path": rel_raw,
            "data": board,
            "projection": projection,
            "role": role if isinstance(role, str) else "",
        }

    if isinstance(primary, str) and primary:
        if primary not in boards:
            errors.append(f"{prefix}: primary_board '{primary}' is not loaded")
        elif roles_by_id.get(primary) != "primary":
            errors.append(
                f"{prefix}: primary_board '{primary}' must have role 'primary'"
            )
    for alt_id in alternate:
        if alt_id not in boards:
            errors.append(f"{prefix}: alternate board '{alt_id}' is not loaded")
        elif roles_by_id.get(alt_id) != "alternate":
            errors.append(
                f"{prefix}: alternate board '{alt_id}' must have role 'alternate'"
            )
    for emu_id in emulated:
        if emu_id not in boards:
            errors.append(
                f"{prefix}: emulated_reference board '{emu_id}' is not loaded"
            )
        elif roles_by_id.get(emu_id) != "emulated_reference":
            errors.append(
                f"{prefix}: emulated_reference board '{emu_id}' must have role 'emulated_reference'"
            )
        elif boards[emu_id]["data"].get("kind") != "emulated_vm":
            errors.append(
                f"{prefix}: emulated_reference board '{emu_id}' must have kind 'emulated_vm'"
            )
    if errors:
        return None, errors
    assert isinstance(primary, str)
    return (
        LoadedBoardRegistry(
            registry_path=registry_path,
            raw=registry,
            primary_board=primary,
            alternate_boards=tuple(sorted(alternate)),
            emulated_reference_boards=tuple(sorted(emulated)),
            boards=boards,
        ),
        [],
    )


def _validate_matrix(
    matrix: dict[str, Any],
    repo_root: Path,
    interface: PortableBoardInterface,
) -> tuple[
    list[str],
    LoadedBoardRegistry | None,
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
]:
    """Validate matrix schema, configuration bindings, and emulated references."""

    errors: list[str] = []
    prefix = "matrix"
    for key in sorted(set(matrix) - set(REQUIRED_MATRIX_KEYS)):
        errors.append(f"{prefix}: unknown top-level field '{key}'")
    for key in REQUIRED_MATRIX_KEYS:
        if key not in matrix:
            errors.append(f"{prefix}: missing required field '{key}'")
    if not _is_schema_v1(matrix.get("schema_version")):
        errors.append(f"{prefix}: schema_version must be 1")
    if matrix.get("task_id") != "FLEET":
        errors.append(f"{prefix}: task_id must be 'FLEET'")
    for field in ("matrix_id", "interface_id"):
        if not _is_non_empty_str(matrix.get(field)):
            errors.append(f"{prefix}: '{field}' must be a non-empty string")
    if matrix.get("interface_id") != interface.interface_id:
        errors.append(
            f"{prefix}: interface_id {matrix.get('interface_id')!r} does not match "
            f"loaded interface '{interface.interface_id}'"
        )

    registry_rel, rel_errors = _safe_relative_path(
        matrix.get("board_registry"), f"{prefix}.board_registry"
    )
    if rel_errors or registry_rel is None:
        errors.extend(rel_errors)
        registry = None
        registry_path = None
    else:
        registry_path, path_errors = _contained_path(
            repo_root,
            registry_rel,
            f"{prefix}.board_registry",
            str(matrix.get("board_registry")),
        )
        if path_errors or registry_path is None:
            errors.extend(path_errors)
            registry = None
        else:
            boards_root = (repo_root / "platform" / "boards").resolve()
            if not registry_path.is_relative_to(boards_root):
                errors.append(
                    f"{prefix}.board_registry: '{matrix.get('board_registry')}' "
                    f"must resolve under platform/boards"
                )
                registry = None
            elif not registry_path.is_file():
                errors.append(
                    f"{prefix}.board_registry: path '{matrix.get('board_registry')}' does not exist"
                )
                registry = None
            else:
                registry, registry_errors = load_board_registry(registry_path)
                errors.extend(registry_errors)

    configurations_raw = matrix.get("configurations")
    config_map: dict[str, dict[str, Any]] = {}
    config_states: dict[str, dict[str, Any]] = {}
    if not isinstance(configurations_raw, list) or len(configurations_raw) != 2:
        errors.append(f"{prefix}: configurations must be a list of exactly two entries")
        configurations_raw = []
    seen_manifest_paths: set[str] = set()
    roles_seen: list[str] = []
    for index, raw in enumerate(configurations_raw):
        cprefix = f"{prefix}.configurations[{index}]"
        if not isinstance(raw, dict):
            errors.append(f"{cprefix}: entry must be an object")
            continue
        for key in sorted(set(raw) - set(REQUIRED_CONFIG_KEYS)):
            errors.append(f"{cprefix}: unknown field '{key}'")
        missing = [key for key in REQUIRED_CONFIG_KEYS if key not in raw]
        for key in missing:
            errors.append(f"{cprefix}: missing required field '{key}'")
        if missing:
            continue
        config_id = raw.get("config_id")
        if not _matches(RE_CONFIG_ID, config_id):
            errors.append(f"{cprefix}: config_id must match {RE_CONFIG_ID.pattern}")
            continue
        if config_id in config_map:
            errors.append(f"{cprefix}: duplicate config_id '{config_id}'")
            continue
        role = raw.get("role")
        if role not in VALID_ROLES:
            errors.append(f"{cprefix}: role must be 'first' or 'second'")
            continue
        roles_seen.append(role)
        display_name = raw.get("display_name")
        if not _is_non_empty_str(display_name):
            errors.append(f"{cprefix}: display_name must be a non-empty string")
        arch = raw.get("architecture")
        if arch not in VALID_ARCHITECTURES:
            errors.append(f"{cprefix}: invalid architecture {arch!r}")
            continue
        profile = interface.profile(arch)
        if profile is None:
            errors.append(f"{cprefix}: no profile for architecture '{arch}'")
            continue
        if raw.get("interface_profile") != profile.profile_id:
            errors.append(
                f"{cprefix}: interface_profile {raw.get('interface_profile')!r} must be "
                f"'{profile.profile_id}' for architecture '{arch}'"
            )
        if raw.get("expected_origin") != "physical":
            errors.append(f"{cprefix}: expected_origin must be 'physical'")
        if role == "first" and arch != "x86_64":
            errors.append(f"{cprefix}: first configuration must target x86_64")
        if role == "second" and arch != "aarch64":
            errors.append(f"{cprefix}: second configuration must target aarch64")

        manifest_raw = raw.get("evidence_manifest")
        manifest_rel, manifest_errors = _safe_relative_path(
            manifest_raw, f"{cprefix}.evidence_manifest"
        )
        if manifest_errors or manifest_rel is None:
            errors.extend(manifest_errors)
        else:
            if str(manifest_raw) in seen_manifest_paths:
                errors.append(
                    f"{cprefix}: evidence_manifest '{manifest_raw}' is not unique"
                )
            seen_manifest_paths.add(str(manifest_raw))

        board_id = raw.get("board_id")
        board_source = raw.get("board_source")
        board_entry: dict[str, Any] | None = None
        if (board_id is None) != (board_source is None):
            errors.append(
                f"{cprefix}: board_id and board_source must both be null or both be set"
            )
        elif board_id is not None:
            if not _is_non_empty_str(board_id):
                errors.append(f"{cprefix}: board_id must be a non-empty string or null")
            if not _is_non_empty_str(board_source):
                errors.append(
                    f"{cprefix}: board_source must be a non-empty string or null"
                )
            if _is_non_empty_str(board_id) and _is_non_empty_str(board_source):
                source_rel, source_errors = _safe_relative_path(
                    board_source, f"{cprefix}.board_source"
                )
                if source_errors or source_rel is None:
                    errors.extend(source_errors)
                else:
                    source_path, source_path_errors = _contained_path(
                        repo_root,
                        source_rel,
                        f"{cprefix}.board_source",
                        str(board_source),
                    )
                    if source_path_errors or source_path is None:
                        errors.extend(source_path_errors)
                    else:
                        boards_root = (repo_root / "platform" / "boards").resolve()
                        if not source_path.is_relative_to(boards_root):
                            errors.append(
                                f"{cprefix}: board_source '{board_source}' must resolve "
                                f"under platform/boards"
                            )
                        elif not source_path.is_file():
                            errors.append(
                                f"{cprefix}: board_source '{board_source}' does not exist"
                            )
                        elif registry is not None:
                            registry_entry = registry.boards.get(str(board_id))
                            if registry_entry is None:
                                errors.append(
                                    f"{cprefix}: board_id '{board_id}' is not registered in "
                                    f"platform/boards registry"
                                )
                            else:
                                if registry_entry["path"].resolve() != source_path:
                                    errors.append(
                                        f"{cprefix}: board_source '{board_source}' does not "
                                        f"match registered path for '{board_id}'"
                                    )
                                board_data = registry_entry["data"]
                                if board_data.get("architecture") != arch:
                                    errors.append(
                                        f"{cprefix}: board '{board_id}' architecture "
                                        f"{board_data.get('architecture')!r} does not match "
                                        f"configuration architecture '{arch}'"
                                    )
                                if board_data.get("kind") != "physical_workstation":
                                    errors.append(
                                        f"{cprefix}: board '{board_id}' must have kind "
                                        f"'physical_workstation'"
                                    )
                                if (
                                    role == "first"
                                    and board_id != registry.primary_board
                                ):
                                    errors.append(
                                        f"{cprefix}: first configuration must reference "
                                        f"platform/boards primary_board "
                                        f"'{registry.primary_board}'"
                                    )
                                board_entry = registry_entry
        elif role == "first":
            errors.append(
                f"{cprefix}: first configuration must bind a platform/boards physical candidate"
            )

        config_map[config_id] = raw
        config_states[config_id] = {
            "raw": raw,
            "role": role,
            "architecture": arch,
            "profile": profile,
            "manifest_rel": manifest_rel,
            "board_entry": board_entry,
        }
    if sorted(roles_seen) != ["first", "second"]:
        errors.append(
            f"{prefix}: configurations must contain exactly one 'first' and one 'second' role"
        )
    if len(config_states) == 2 and sorted(roles_seen) == ["first", "second"]:

        def config_for(role: str) -> dict[str, Any]:
            for state in config_states.values():
                if state["role"] == role:
                    return state["raw"]
            raise AssertionError("role missing")

        if config_for("first")["architecture"] != "x86_64":
            errors.append(f"{prefix}: first configuration must target x86_64")
        if config_for("second")["architecture"] != "aarch64":
            errors.append(f"{prefix}: second configuration must target aarch64")

    emulated_raw = matrix.get("emulated_references")
    if not isinstance(emulated_raw, list):
        errors.append(f"{prefix}: emulated_references must be a list")
        emulated_raw = []
    emulated_states: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(emulated_raw):
        eprefix = f"{prefix}.emulated_references[{index}]"
        if not isinstance(raw, dict):
            errors.append(f"{eprefix}: entry must be an object")
            continue
        for key in sorted(set(raw) - set(REQUIRED_EMULATED_REF_KEYS)):
            errors.append(f"{eprefix}: unknown field '{key}'")
        missing = [key for key in REQUIRED_EMULATED_REF_KEYS if key not in raw]
        for key in missing:
            errors.append(f"{eprefix}: missing required field '{key}'")
        if missing:
            continue
        ref_id = raw.get("ref_id")
        if not _matches(RE_REF_ID, ref_id):
            errors.append(f"{eprefix}: ref_id must match {RE_REF_ID.pattern}")
            continue
        if ref_id in emulated_states:
            errors.append(f"{eprefix}: duplicate ref_id '{ref_id}'")
            continue
        label = raw.get("label")
        if not _is_non_empty_str(label) or "emulated" not in label.lower():
            errors.append(f"{eprefix}: label must explicitly contain 'emulated'")
        if raw.get("origin") != "emulated":
            errors.append(f"{eprefix}: origin must be 'emulated'")
        arch = raw.get("architecture")
        if arch not in VALID_ARCHITECTURES:
            errors.append(f"{eprefix}: invalid architecture {arch!r}")
        if raw.get("qualifies_physical") is not False:
            errors.append(f"{eprefix}: qualifies_physical must be false")
        if raw.get("eligible_for_fleet_physical_qualification") is not False:
            errors.append(
                f"{eprefix}: eligible_for_fleet_physical_qualification must be false"
            )
        board_id = raw.get("board_id")
        board_source = raw.get("board_source")
        if not _is_non_empty_str(board_id):
            errors.append(f"{eprefix}: board_id must be a non-empty string")
        if not _is_non_empty_str(board_source):
            errors.append(f"{eprefix}: board_source must be a non-empty string")
        board_entry = None
        if _is_non_empty_str(board_id) and _is_non_empty_str(board_source):
            source_rel, source_errors = _safe_relative_path(
                board_source, f"{eprefix}.board_source"
            )
            if source_errors or source_rel is None:
                errors.extend(source_errors)
            else:
                source_path, path_errors = _contained_path(
                    repo_root, source_rel, f"{eprefix}.board_source", str(board_source)
                )
                if path_errors or source_path is None:
                    errors.extend(path_errors)
                elif registry is not None:
                    boards_root = (repo_root / "platform" / "boards").resolve()
                    if not source_path.is_relative_to(boards_root):
                        errors.append(
                            f"{eprefix}: board_source '{board_source}' must resolve under "
                            f"platform/boards"
                        )
                    elif not source_path.is_file():
                        errors.append(
                            f"{eprefix}: board_source '{board_source}' does not exist"
                        )
                    else:
                        registry_entry = registry.boards.get(str(board_id))
                        if registry_entry is None:
                            errors.append(
                                f"{eprefix}: board_id '{board_id}' is not registered"
                            )
                        else:
                            if registry_entry["path"].resolve() != source_path:
                                errors.append(
                                    f"{eprefix}: board_source '{board_source}' does not match "
                                    f"registered path for '{board_id}'"
                                )
                            if registry_entry.get("role") != "emulated_reference":
                                errors.append(
                                    f"{eprefix}: board '{board_id}' must be registered with "
                                    f"role 'emulated_reference'"
                                )
                            board_data = registry_entry["data"]
                            if board_data.get("kind") != "emulated_vm":
                                errors.append(
                                    f"{eprefix}: emulated reference board '{board_id}' must "
                                    f"have kind 'emulated_vm'"
                                )
                            if board_data.get("architecture") != arch:
                                errors.append(
                                    f"{eprefix}: emulated reference board '{board_id}' "
                                    f"architecture does not match '{arch}'"
                                )
                            if (
                                board_data.get("qualification_status")
                                != "emulated_only"
                            ):
                                errors.append(
                                    f"{eprefix}: emulated reference board '{board_id}' must "
                                    f"have qualification_status 'emulated_only'"
                                )
                            board_entry = registry_entry
        emulated_states[str(ref_id)] = {
            "raw": raw,
            "board_entry": board_entry,
        }

    if registry is not None:
        ref_board_ids = {
            raw.get("board_id") for raw in emulated_raw if isinstance(raw, dict)
        }
        for emu_id in registry.emulated_reference_boards:
            if emu_id not in ref_board_ids:
                errors.append(
                    f"{prefix}: platform/boards emulated reference '{emu_id}' must be listed "
                    f"and labeled in emulated_references"
                )
    if errors:
        return sorted(errors), registry, config_states, emulated_states
    return [], registry, config_states, emulated_states


def _validate_artifact(
    role: str,
    artifact: Any,
    evidence_root: Path,
    add_error: Any,
) -> tuple[str | None, str | None]:
    """Validate one artifact entry; return `(declared_sha256, error_message)`."""

    if not isinstance(artifact, dict):
        add_error(f"artifacts.{role} must be an object with path and sha256")
        return None, "must be an object"
    if set(artifact) != {"path", "sha256"}:
        add_error(f"artifacts.{role} must contain exactly path and sha256")
        if "sha256" not in artifact:
            return None, "missing sha256"
    declared = artifact.get("sha256")
    if not _matches(RE_SHA256, declared):
        add_error(f"artifacts.{role}.sha256 must be 64-char lowercase hex SHA-256")
        declared = None
    rel_path, rel_errors = _safe_relative_path(
        artifact.get("path"), f"artifacts.{role}.path"
    )
    if rel_errors or rel_path is None:
        add_error(rel_errors[0].split(": ", 1)[-1])
        return declared, "invalid path"
    resolved, path_errors = _contained_path(
        evidence_root, rel_path, f"artifacts.{role}.path", str(artifact.get("path"))
    )
    if path_errors or resolved is None:
        add_error(path_errors[0].split(": ", 1)[-1])
        return declared, "path escapes evidence root"
    if not resolved.is_file():
        add_error(
            f"artifacts.{role} path '{artifact.get('path')}' does not exist under evidence root"
        )
        return declared, "missing artifact"
    if resolved.stat().st_size == 0:
        add_error(f"artifacts.{role} path '{artifact.get('path')}' must not be empty")
        return declared, "empty artifact"
    actual = _sha256_file(resolved)
    if declared is not None and actual != declared:
        add_error(
            f"artifacts.{role} sha256 mismatch for '{artifact.get('path')}' "
            f"(expected {declared}, actual {actual})"
        )
        return declared, "hash mismatch"
    return declared, None


def _validate_evidence_record(
    record: Any,
    config_state: dict[str, Any],
    interface: PortableBoardInterface,
    evidence_root: Path,
) -> dict[str, Any]:
    """Validate one per-config evidence record against the portable interface."""

    config_id = config_state["raw"]["config_id"]
    config_arch = config_state["architecture"]
    profile = config_state["profile"]
    sections = interface.evidence_sections
    section_errors: dict[str, list[str]] = {section: [] for section in sections}
    top_errors: list[str] = []

    def add_section(section: str, message: str) -> None:
        section_errors[section].append(f"{config_id}: {message}")

    def add_top(message: str) -> None:
        top_errors.append(f"{config_id}: {message}")

    if not isinstance(record, dict):
        add_top("evidence record must be a JSON object")
        return {
            "top_errors": top_errors,
            "section_errors": section_errors,
            "origin": None,
            "emulation": None,
            "summary": None,
        }

    for key in sorted(set(record) - set(REQUIRED_EVIDENCE_TOP_KEYS)):
        add_top(f"unknown top-level field '{key}'")
    for key in REQUIRED_EVIDENCE_TOP_KEYS:
        if key not in record:
            if key in section_errors:
                add_section(key, f"missing required section '{key}'")
            else:
                add_top(f"missing required field '{key}'")
    if "schema_version" in record and not _is_schema_v1(record.get("schema_version")):
        add_top("schema_version must be 1")
    if "config_id" in record and record.get("config_id") != config_id:
        add_top(
            f"config_id {record.get('config_id')!r} does not match matrix configuration "
            f"'{config_id}'"
        )
    if "interface_profile" in record and record.get(
        "interface_profile"
    ) != config_state["raw"].get("interface_profile"):
        add_top(
            f"interface_profile {record.get('interface_profile')!r} does not match "
            f"configured profile '{config_state['raw'].get('interface_profile')}'"
        )
    if "architecture" in record:
        arch_value = record.get("architecture")
        if arch_value != config_arch:
            add_section(
                "architecture",
                f"architecture {arch_value!r} does not match configured '{config_arch}'",
            )

    origin = record.get("origin") if record.get("origin") in VALID_ORIGINS else None
    if "origin" in record and origin is None:
        add_top(f"origin must be one of {list(VALID_ORIGINS)}")

    emulation_summary: dict[str, Any] | None = None
    emulation = record.get("emulation") if "emulation" in record else None
    if origin == "physical":
        if emulation is not None:
            add_top("physical evidence must have emulation set to null")
    elif origin == "emulated":
        if not isinstance(emulation, dict):
            add_top(
                "emulated evidence requires emulation metadata with kind, label, and "
                "qualifies_physical=false"
            )
        else:
            for key in sorted(set(emulation) - {"kind", "label", "qualifies_physical"}):
                add_top(f"emulation has unknown field '{key}'")
            kind = emulation.get("kind")
            label = emulation.get("label")
            if not _is_non_empty_str(kind):
                add_top("emulation.kind must be a non-empty string")
            if not _is_non_empty_str(label) or "emulated" not in str(label).lower():
                add_top("emulation.label must explicitly contain 'emulated'")
            if emulation.get("qualifies_physical") is not False:
                add_top("emulation.qualifies_physical must be false")
            emulation_summary = {
                "kind": kind if isinstance(kind, str) else None,
                "label": label if isinstance(label, str) else None,
                "qualifies_physical": False,
            }

    board = record.get("board")
    if "board" in record:
        if not isinstance(board, dict):
            add_section("board", "board must be an object")
        else:
            for key in sorted(set(board) - set(interface.required_board_fields)):
                add_section("board", f"unknown field 'board.{key}'")
            for field in interface.required_board_fields:
                if field not in board:
                    add_section("board", f"missing required field 'board.{field}'")
            board_id = board.get("board_id")
            if not _is_non_empty_str(board_id):
                add_section("board", "board.board_id must be a non-empty string")
            kind = board.get("kind")
            if kind not in VALID_BOARD_KINDS:
                add_section("board", f"invalid board.kind {kind!r}")
            for field in ("manufacturer", "model", "revision", "serial_redacted"):
                if not _is_measured_text(board.get(field)):
                    add_section(
                        "board",
                        f"board.{field} must be measured non-placeholder text "
                        f"(got {board.get(field)!r})",
                    )
            if not _matches(RE_SHA256, board.get("probe_sha256")):
                add_section(
                    "board", "board.probe_sha256 must be 64-char lowercase hex SHA-256"
                )
            if origin == "physical":
                if kind != "physical_workstation":
                    add_section(
                        "board",
                        "physical evidence requires board.kind 'physical_workstation'",
                    )
                if config_state["raw"].get("board_id") is None:
                    add_section(
                        "board",
                        "physical evidence requires the matrix configuration to bind a "
                        "platform/boards physical candidate",
                    )
                elif isinstance(board_id, str) and board_id != config_state["raw"].get(
                    "board_id"
                ):
                    add_section(
                        "board",
                        f"board.board_id {board_id!r} does not match configured board "
                        f"'{config_state['raw'].get('board_id')}'",
                    )
                candidate = config_state["board_entry"]
                if candidate is not None and isinstance(board, dict):
                    candidate_data = candidate["data"]
                    candidate_identity = candidate_data.get("board_identity", {})
                    if kind != candidate_data.get("kind"):
                        add_section(
                            "board",
                            f"board.kind {kind!r} does not match candidate board kind "
                            f"'{candidate_data.get('kind')}'",
                        )
                    if isinstance(candidate_identity, dict):
                        for field in ("manufacturer", "model"):
                            if board.get(field) != candidate_identity.get(field):
                                add_section(
                                    "board",
                                    f"board.{field} {board.get(field)!r} does not match "
                                    f"platform/boards candidate "
                                    f"{candidate_identity.get(field)!r}",
                                )
                        for field, candidate_field in (
                            ("revision", "board_revision"),
                            ("serial_redacted", "serial_number_redacted"),
                        ):
                            candidate_value = candidate_identity.get(candidate_field)
                            if (
                                _is_measured_text(candidate_value)
                                and board.get(field) != candidate_value
                            ):
                                add_section(
                                    "board",
                                    f"board.{field} {board.get(field)!r} does not match "
                                    f"platform/boards candidate measured "
                                    f"{candidate_field} {candidate_value!r}",
                                )
            elif origin == "emulated":
                if kind != "emulated_vm":
                    add_section(
                        "board", "emulated evidence requires board.kind 'emulated_vm'"
                    )

    # Required evidence section shape checks for all top-level sections.
    for section_name in ("firmware", "memory", "serial", "boot"):
        value = record.get(section_name)
        if section_name in record and not isinstance(value, dict):
            add_section(section_name, f"{section_name} must be an object")

    firmware = record.get("firmware")
    if isinstance(firmware, dict):
        for key in sorted(set(firmware) - set(interface.required_firmware_fields)):
            add_section("firmware", f"unknown field 'firmware.{key}'")
        for field in interface.required_firmware_fields:
            if field not in firmware:
                add_section("firmware", f"missing required field 'firmware.{field}'")
        if firmware:
            for message in profile.validate_firmware_model(firmware, config_id):
                add_section("firmware", message.split(": ", 1)[-1])
        if not _is_measured_text(firmware.get("version")):
            add_section(
                "firmware",
                f"firmware.version must be measured non-placeholder text "
                f"(got {firmware.get('version')!r})",
            )
        for field in ("build_sha256", "probe_sha256"):
            if not _matches(RE_SHA256, firmware.get(field)):
                add_section(
                    "firmware",
                    f"firmware.{field} must be 64-char lowercase hex SHA-256",
                )
        if firmware.get("measured") is not True:
            add_section("firmware", "firmware.measured must be true")

    memory = record.get("memory")
    if isinstance(memory, dict):
        for key in sorted(set(memory) - set(interface.required_memory_fields)):
            add_section("memory", f"unknown field 'memory.{key}'")
        for field in interface.required_memory_fields:
            if field not in memory:
                add_section("memory", f"missing required field 'memory.{field}'")
        if memory.get("map_reconciled") is not True:
            add_section("memory", "memory.map_reconciled must be true")
        total_bytes = memory.get("total_bytes")
        if not _is_int(total_bytes) or total_bytes <= 0:
            add_section("memory", "memory.total_bytes must be a positive integer")
        region_count = memory.get("region_count")
        if not _is_int(region_count) or region_count <= 0:
            add_section("memory", "memory.region_count must be a positive integer")
        for message in profile.validate_memory_page_size(memory, config_id):
            add_section("memory", message.split(": ", 1)[-1])
        if not _matches(RE_SHA256, memory.get("map_sha256")):
            add_section(
                "memory", "memory.map_sha256 must be 64-char lowercase hex SHA-256"
            )

    serial = record.get("serial")
    if isinstance(serial, dict):
        for key in sorted(set(serial) - set(interface.required_serial_fields)):
            add_section("serial", f"unknown field 'serial.{key}'")
        for field in interface.required_serial_fields:
            if field not in serial:
                add_section("serial", f"missing required field 'serial.{field}'")
        for message in profile.validate_serial_binding(serial, config_id):
            add_section("serial", message.split(": ", 1)[-1])
        if not _is_int(serial.get("baud_rate")) or serial.get("baud_rate") != (
            interface.serial_baud_rate
        ):
            add_section(
                "serial",
                f"serial.baud_rate must be {interface.serial_baud_rate}",
            )
        if serial.get("framing") != interface.serial_framing:
            add_section(
                "serial",
                f"serial.framing must be '{interface.serial_framing}'",
            )
        if serial.get("captured") is not True:
            add_section("serial", "serial.captured must be true")
        if not _matches(RE_SHA256, serial.get("boot_log_sha256")):
            add_section(
                "serial",
                "serial.boot_log_sha256 must be 64-char lowercase hex SHA-256",
            )
        dropped = serial.get("panic_frames_dropped")
        if not _is_int(dropped) or dropped < 0:
            add_section(
                "serial", "serial.panic_frames_dropped must be a non-negative integer"
            )

    boot = record.get("boot")
    if isinstance(boot, dict):
        for key in sorted(set(boot) - set(interface.required_boot_fields)):
            add_section("boot", f"unknown field 'boot.{key}'")
        for field in interface.required_boot_fields:
            if field not in boot:
                add_section("boot", f"missing required field 'boot.{field}'")
        for message in profile.validate_boot_handoff(boot, config_id):
            add_section("boot", message.split(": ", 1)[-1])
        if boot.get("entry_reached") is not True:
            add_section("boot", "boot.entry_reached must be true")
        cold_boots = boot.get("cold_boot_count")
        if not _is_int(cold_boots) or cold_boots < 1:
            add_section("boot", "boot.cold_boot_count must be a positive integer")
        if boot.get("serial_reconciled") is not True:
            add_section("boot", "boot.serial_reconciled must be true")
        if boot.get("result") != "pass":
            add_section("boot", "boot.result must be 'pass'")
        if not _matches(RE_SHA256, boot.get("trace_sha256")):
            add_section(
                "boot", "boot.trace_sha256 must be 64-char lowercase hex SHA-256"
            )

    artifacts = record.get("artifacts")
    artifact_hashes: dict[str, str | None] = {
        role: None for role in interface.required_artifacts
    }
    seen_artifact_paths: dict[Path, str] = {}
    if "artifacts" in record:
        if not isinstance(artifacts, dict):
            add_top("artifacts must be an object")
            for role in interface.required_artifacts:
                section = ARTIFACT_SECTIONS[role]
                add_section(section, f"artifacts.{role} is required")
        else:
            required_set = set(interface.required_artifacts)
            for key in sorted(set(artifacts) - required_set):
                add_top(f"artifacts has unknown role '{key}'")
            for role in interface.required_artifacts:
                section = ARTIFACT_SECTIONS[role]
                if role not in artifacts:
                    add_section(section, f"artifacts.{role} is required")
                    continue

                def role_error(message: str, sec: str = section) -> None:
                    add_section(sec, message)

                declared, _ = _validate_artifact(
                    role, artifacts[role], evidence_root, role_error
                )
                artifact_hashes[role] = declared
                artifact_value = artifacts[role]
                if isinstance(artifact_value, dict) and _is_non_empty_str(
                    artifact_value.get("path")
                ):
                    rel_value, rel_value_errors = _safe_relative_path(
                        artifact_value.get("path"), f"artifacts.{role}.path"
                    )
                    if not rel_value_errors and rel_value is not None:
                        resolved_value, resolved_errors = _contained_path(
                            evidence_root,
                            rel_value,
                            f"artifacts.{role}.path",
                            str(artifact_value.get("path")),
                        )
                        if not resolved_errors and resolved_value is not None:
                            previous_role = seen_artifact_paths.get(resolved_value)
                            if previous_role is not None:
                                add_section(
                                    section,
                                    f"artifacts.{role}.path duplicates "
                                    f"artifacts.{previous_role}.path",
                                )
                            else:
                                seen_artifact_paths[resolved_value] = role
    else:
        for role in interface.required_artifacts:
            add_section(ARTIFACT_SECTIONS[role], f"artifacts.{role} is required")

    for section, hash_field, role in HASH_BINDINGS:
        section_value = record.get(section)
        if not isinstance(section_value, dict):
            continue
        declared = section_value.get(hash_field)
        artifact_declared = artifact_hashes.get(role)
        if (
            _matches(RE_SHA256, declared)
            and isinstance(artifact_declared, str)
            and declared != artifact_declared
        ):
            add_section(
                section,
                f"{section}.{hash_field} does not match artifacts.{role}.sha256",
            )

    all_errors = sorted(
        top_errors + [err for errs in section_errors.values() for err in errs]
    )
    summary: dict[str, Any] | None = None
    if not all_errors:
        assert isinstance(board, dict) and isinstance(firmware, dict)
        assert (
            isinstance(memory, dict)
            and isinstance(serial, dict)
            and isinstance(boot, dict)
        )
        summary = {
            "origin": origin,
            "architecture": record["architecture"],
            "board": {
                "board_id": board["board_id"],
                "kind": board["kind"],
                "manufacturer": board["manufacturer"],
                "model": board["model"],
                "revision": board["revision"],
            },
            "firmware": {
                "model": firmware["model"],
                "version": firmware["version"],
                "build_sha256": firmware["build_sha256"],
                "measured": True,
            },
            "memory": {
                "map_reconciled": True,
                "total_bytes": memory["total_bytes"],
                "page_size_bytes": memory["page_size_bytes"],
                "region_count": memory["region_count"],
                "map_sha256": memory["map_sha256"],
            },
            "serial": {
                "transport": serial["transport"],
                "base": serial["base"],
                "baud_rate": serial["baud_rate"],
                "framing": serial["framing"],
                "captured": True,
                "boot_log_sha256": serial["boot_log_sha256"],
                "panic_frames_dropped": serial["panic_frames_dropped"],
            },
            "boot": {
                "handoff": boot["handoff"],
                "entry_reached": True,
                "cold_boot_count": boot["cold_boot_count"],
                "serial_reconciled": True,
                "result": boot["result"],
                "trace_sha256": boot["trace_sha256"],
                "handoff_detail": boot["handoff_detail"],
            },
            "artifacts": {
                role: {
                    "path": artifacts[role]["path"],
                    "sha256": artifacts[role]["sha256"],
                }
                for role in sorted(artifacts)
            },
        }
    return {
        "top_errors": sorted(top_errors),
        "section_errors": {k: sorted(v) for k, v in section_errors.items()},
        "origin": origin,
        "emulation": emulation_summary,
        "summary": summary,
    }


def _blocker(code: str, summary: str) -> dict[str, str]:
    return {"code": code, "summary": summary}


def _dedupe_blockers(blockers: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[str] = set()
    result: list[dict[str, str]] = []
    for blocker in sorted(blockers, key=lambda item: item["code"]):
        if blocker["code"] in seen:
            continue
        seen.add(blocker["code"])
        result.append(blocker)
    return result


def _evaluate_configuration(
    config_state: dict[str, Any],
    registry: LoadedBoardRegistry,
    interface: PortableBoardInterface,
    evidence_root: Path,
) -> tuple[dict[str, Any], list[str]]:
    raw = config_state["raw"]
    config_id = raw["config_id"]
    role = config_state["role"]
    arch = config_state["architecture"]
    manifest_rel: Path = config_state["manifest_rel"]
    board_entry = config_state["board_entry"]
    candidate_summary = board_entry["projection"] if board_entry is not None else None
    candidate_qualification_status = (
        board_entry["data"].get("qualification_status")
        if board_entry is not None
        else None
    )
    physical_candidates = sorted(
        board_id
        for board_id, entry in registry.boards.items()
        if entry["data"].get("kind") == "physical_workstation"
        and entry["data"].get("architecture") == arch
    )

    blockers: list[dict[str, str]] = []
    if board_entry is None:
        blockers.append(
            _blocker(
                "physical_board_unselected",
                f"configuration '{config_id}' has no selected platform/boards physical "
                f"candidate for architecture '{arch}'",
            )
        )
        if not physical_candidates:
            blockers.append(
                _blocker(
                    f"{arch}_physical_board_candidate_absent",
                    f"platform/boards registry has no physical_workstation candidate "
                    f"with architecture '{arch}'",
                )
            )
    elif candidate_qualification_status != "qualified_physical":
        blockers.append(
            _blocker(
                "board_candidate_not_qualified_physical",
                f"platform/boards candidate '{raw['board_id']}' has qualification_status "
                f"'{candidate_qualification_status}'",
            )
        )

    def config_result(
        *,
        evidence_present: bool,
        evidence_fields: dict[str, str],
        evidence_origin: str | None,
        evidence_summary: dict[str, Any] | None,
        outcome: str,
        serial_boot: str,
        result_blockers: list[dict[str, str]],
        result_errors: list[str],
    ) -> dict[str, Any]:
        return {
            "config_id": config_id,
            "role": role,
            "display_name": raw["display_name"],
            "architecture": arch,
            "interface_profile": raw["interface_profile"],
            "expected_origin": "physical",
            "board": {
                "board_id": raw["board_id"],
                "board_source": raw["board_source"],
                "candidate": candidate_summary,
                "physical_candidates_for_architecture": physical_candidates,
            },
            "evidence_manifest": raw["evidence_manifest"],
            "evidence_present": evidence_present,
            "evidence_origin": evidence_origin,
            "evidence_fields": evidence_fields,
            "evidence_summary": evidence_summary,
            "result": outcome,
            "serial_boot": serial_boot,
            "blockers": _dedupe_blockers(result_blockers),
            "errors": result_errors,
        }

    manifest_path, manifest_path_errors = _contained_path(
        evidence_root,
        manifest_rel,
        f"{config_id}.evidence_manifest",
        str(raw["evidence_manifest"]),
    )
    if manifest_path_errors or manifest_path is None:
        errors = sorted(manifest_path_errors)
        result = config_result(
            evidence_present=False,
            evidence_fields={
                section: "invalid_path" for section in interface.evidence_sections
            },
            evidence_origin=None,
            evidence_summary=None,
            outcome="invalid",
            serial_boot="blocked",
            result_blockers=blockers,
            result_errors=errors,
        )
        return result, errors

    base_fields = {
        section: "missing_evidence" for section in interface.evidence_sections
    }
    base_blockers = list(blockers)
    if not manifest_path.exists():
        base_blockers.append(
            _blocker(
                "physical_evidence_missing",
                f"evidence manifest '{raw['evidence_manifest']}' is not present under the "
                f"evidence root; no physical capture has been published for '{config_id}'",
            )
        )
        if role == "second" and arch == "aarch64":
            base_blockers.append(
                _blocker(
                    "aarch64_serial_boot_unavailable",
                    "no physical AArch64 serial boot evidence is available for the second "
                    "configuration",
                )
            )
        base_blockers.append(
            _blocker(
                "second_physical_configuration_unavailable",
                f"second physical configuration '{config_id}' is not qualified",
            )
            if role == "second"
            else _blocker(
                "physical_configuration_unavailable",
                f"physical configuration '{config_id}' is not qualified",
            )
        )
        result = config_result(
            evidence_present=False,
            evidence_fields=base_fields,
            evidence_origin=None,
            evidence_summary=None,
            outcome="blocked",
            serial_boot="blocked",
            result_blockers=base_blockers,
            result_errors=[],
        )
        return result, []

    record, read_errors = _read_json_object(manifest_path, f"{config_id}.evidence")
    if read_errors or record is None:
        errors = sorted(read_errors)
        result = config_result(
            evidence_present=True,
            evidence_fields={
                section: "invalid" for section in interface.evidence_sections
            },
            evidence_origin=None,
            evidence_summary=None,
            outcome="invalid",
            serial_boot="blocked",
            result_blockers=base_blockers,
            result_errors=errors,
        )
        return result, errors

    validation = _validate_evidence_record(
        record, config_state, interface, evidence_root
    )
    field_results: dict[str, str] = {}
    for section in interface.evidence_sections:
        section_errs = validation["section_errors"].get(section, [])
        field_results[section] = "invalid" if section_errs else "ok"
    all_errors = sorted(
        validation["top_errors"]
        + [
            message
            for section in interface.evidence_sections
            for message in validation["section_errors"].get(section, [])
        ]
    )
    origin = validation["origin"]
    emulation = validation["emulation"]

    if all_errors:
        result = config_result(
            evidence_present=True,
            evidence_fields=field_results,
            evidence_origin=origin,
            evidence_summary=None,
            outcome="invalid",
            serial_boot="blocked",
            result_blockers=base_blockers,
            result_errors=all_errors,
        )
        return result, all_errors

    summary = validation["summary"]
    assert summary is not None
    if origin == "emulated":
        base_blockers.append(
            _blocker(
                "emulated_evidence_cannot_qualify_physical",
                f"emulated evidence labeled '{emulation['label'] if emulation else 'emulated'}' "
                f"is explicitly non-qualifying and cannot satisfy physical configuration "
                f"'{config_id}'",
            )
        )
        if role == "second" and arch == "aarch64":
            base_blockers.append(
                _blocker(
                    "aarch64_serial_boot_unavailable",
                    "no physical AArch64 serial boot evidence is available for the second "
                    "configuration; emulated evidence is labeled and non-qualifying",
                )
            )
        if role == "second":
            base_blockers.append(
                _blocker(
                    "second_physical_configuration_unavailable",
                    f"second physical configuration '{config_id}' is not qualified",
                )
            )
        else:
            base_blockers.append(
                _blocker(
                    "physical_configuration_unavailable",
                    f"physical configuration '{config_id}' is not qualified",
                )
            )
        result = config_result(
            evidence_present=True,
            evidence_fields=field_results,
            evidence_origin="emulated",
            evidence_summary=summary,
            outcome="emulated_only",
            serial_boot="emulated_only",
            result_blockers=base_blockers,
            result_errors=[],
        )
        return result, []

    # Valid physical evidence: enforce qualification thresholds and candidate status.
    qualification_blockers = list(base_blockers)
    cold_boots = summary["boot"]["cold_boot_count"]
    if cold_boots < interface.minimum_cold_boots_for_qualification:
        qualification_blockers.append(
            _blocker(
                "insufficient_cold_boots",
                f"boot.cold_boot_count {cold_boots} is below the qualification minimum "
                f"{interface.minimum_cold_boots_for_qualification}",
            )
        )
    panic_dropped = summary["serial"]["panic_frames_dropped"]
    if panic_dropped != 0:
        qualification_blockers.append(
            _blocker(
                "serial_panic_frames_dropped",
                f"serial.panic_frames_dropped must be 0 for qualification (got {panic_dropped})",
            )
        )
    qualified = not qualification_blockers
    result_name = "qualified_physical" if qualified else "blocked"
    serial_boot = "qualified" if qualified else "blocked"
    if not qualified:
        if role == "second":
            qualification_blockers.append(
                _blocker(
                    "second_physical_configuration_unavailable",
                    f"second physical configuration '{config_id}' is not qualified",
                )
            )
            if arch == "aarch64":
                qualification_blockers.append(
                    _blocker(
                        "aarch64_serial_boot_unavailable",
                        "no qualified physical AArch64 serial boot evidence is available "
                        "for the second configuration",
                    )
                )
        else:
            qualification_blockers.append(
                _blocker(
                    "physical_configuration_unavailable",
                    f"physical configuration '{config_id}' is not qualified",
                )
            )
    result = config_result(
        evidence_present=True,
        evidence_fields=field_results,
        evidence_origin="physical",
        evidence_summary=summary,
        outcome=result_name,
        serial_boot=serial_boot,
        result_blockers=qualification_blockers,
        result_errors=[],
    )
    return result, []


def _emulated_reference_report(
    ref_state: dict[str, Any],
) -> dict[str, Any]:
    raw = ref_state["raw"]
    entry = ref_state["board_entry"]
    return {
        "ref_id": raw["ref_id"],
        "label": raw["label"],
        "origin": "emulated",
        "architecture": raw["architecture"],
        "board_id": raw["board_id"],
        "board_source": raw["board_source"],
        "candidate": entry["projection"] if entry is not None else None,
        "qualifies_physical": False,
        "eligible_for_fleet_physical_qualification": False,
        "qualification": "emulated_only",
        "notes": (
            "Emulated path explicitly labeled; software/QEMU evidence is non-qualifying "
            "for physical configurations."
        ),
    }


def _status_line(
    *,
    status: str,
    configurations: list[dict[str, Any]],
    second_physical: str,
    aarch64_serial: str,
    emulated_count: int,
    failures: int,
) -> str:
    fields = [f"FLEET_DRILL status={status}"]
    if configurations:
        by_role = {config["role"]: config for config in configurations}
        first = by_role.get("first")
        second = by_role.get("second")
        if first is not None:
            fields.append(f"first_config={first['config_id']}")
            fields.append(f"first_result={first['result']}")
        if second is not None:
            fields.append(f"second_config={second['config_id']}")
            fields.append(f"second_result={second['result']}")
    fields.append(f"second_physical={second_physical}")
    fields.append(f"aarch64_serial={aarch64_serial}")
    fields.append(f"emulated_references={emulated_count}")
    fields.append("emulated_paths=labeled")
    fields.append("emulated_qualifies_physical=0")
    fields.append(f"failures={failures}")
    return " ".join(fields)


def _failure_report(
    errors: list[str],
    *,
    matrix_id: Any = None,
    interface: PortableBoardInterface | None = None,
    registry: LoadedBoardRegistry | None = None,
    registry_label: str | None = None,
) -> dict[str, Any]:
    sorted_errors = sorted(errors)
    status_line = _status_line(
        status="fail",
        configurations=[],
        second_physical="blocked",
        aarch64_serial="blocked",
        emulated_count=0,
        failures=len(sorted_errors),
    )
    return {
        "schema_version": 1,
        "task_id": "FLEET",
        "matrix_id": matrix_id if isinstance(matrix_id, str) else None,
        "status": "fail",
        "status_line": status_line,
        "failures": len(sorted_errors),
        "errors": sorted_errors,
        "portable_board_interface": interface.summary() if interface else None,
        "platform_boards": (
            {
                "registry": registry_label or "platform/boards/registry.json",
                "primary_board": registry.primary_board,
                "alternate_boards": list(registry.alternate_boards),
                "emulated_reference_boards": list(registry.emulated_reference_boards),
                "candidate_boards": [
                    registry.boards[board_id]["projection"]
                    for board_id in sorted(registry.boards)
                ],
                "physical_aarch64_candidate_ids": sorted(
                    board_id
                    for board_id, entry in registry.boards.items()
                    if entry["data"].get("kind") == "physical_workstation"
                    and entry["data"].get("architecture") == "aarch64"
                ),
            }
            if registry is not None
            else None
        ),
        "configurations": [],
        "first_configuration_id": None,
        "second_configuration_id": None,
        "physical_qualification": {
            "qualified": False,
            "first_configuration": "invalid",
            "second_configuration": "invalid",
            "second_physical": "blocked",
            "aarch64_serial": "blocked",
        },
        "blockers": [],
        "emulated_references": [],
        "emulated_paths_labeled": True,
    }


def build_report(
    matrix_path: Path | None = None,
    *,
    repo_root: Path | None = None,
    evidence_root: Path | None = None,
    interface_path: Path | None = None,
) -> dict[str, Any]:
    matrix_file = Path(matrix_path) if matrix_path is not None else DEFAULT_MATRIX_PATH
    root = Path(repo_root).resolve() if repo_root is not None else SCRIPT_DIR.parents[1]
    evidence_dir = (
        Path(evidence_root).resolve()
        if evidence_root is not None
        else DEFAULT_EVIDENCE_ROOT.resolve()
    )
    interface_file = (
        Path(interface_path) if interface_path is not None else DEFAULT_INTERFACE_PATH
    )

    interface, interface_errors = load_interface(interface_file)
    if interface_errors or interface is None:
        return _failure_report(interface_errors)
    matrix, matrix_read_errors = _read_json_object(matrix_file, "matrix")
    if matrix_read_errors or matrix is None:
        return _failure_report(matrix_read_errors, interface=interface)

    matrix_errors, registry, config_states, emulated_states = _validate_matrix(
        matrix, root, interface
    )
    if matrix_errors or registry is None:
        # Load registry for candidate reporting if matrix board_registry was readable.
        registry_for_report = registry
        if registry_for_report is None:
            rel, rel_errors = _safe_relative_path(
                matrix.get("board_registry"), "matrix.board_registry"
            )
            if not rel_errors and rel is not None:
                reg_path, path_errors = _contained_path(
                    root,
                    rel,
                    "matrix.board_registry",
                    str(matrix.get("board_registry")),
                )
                if not path_errors and reg_path is not None and reg_path.is_file():
                    loaded, _ = load_board_registry(reg_path)
                    registry_for_report = loaded
        registry_label = (
            matrix.get("board_registry")
            if isinstance(matrix.get("board_registry"), str)
            else None
        )
        return _failure_report(
            matrix_errors,
            matrix_id=matrix.get("matrix_id"),
            interface=interface,
            registry=registry_for_report,
            registry_label=registry_label,
        )

    registry_summary = {
        "registry": str(matrix["board_registry"]),
        "primary_board": registry.primary_board,
        "alternate_boards": list(registry.alternate_boards),
        "emulated_reference_boards": list(registry.emulated_reference_boards),
        "candidate_boards": [
            registry.boards[board_id]["projection"]
            for board_id in sorted(registry.boards)
        ],
        "physical_aarch64_candidate_ids": sorted(
            board_id
            for board_id, entry in registry.boards.items()
            if entry["data"].get("kind") == "physical_workstation"
            and entry["data"].get("architecture") == "aarch64"
        ),
    }

    ordered_configs: list[dict[str, Any]] = []
    all_errors: list[str] = []
    for role in VALID_ROLES:
        state = next(
            (item for item in config_states.values() if item["role"] == role), None
        )
        if state is None:
            all_errors.append(f"matrix: missing configuration for role '{role}'")
            continue
        config_report, config_errors = _evaluate_configuration(
            state, registry, interface, evidence_dir
        )
        ordered_configs.append(config_report)
        all_errors.extend(config_errors)

    emulated_reports = [
        _emulated_reference_report(emulated_states[ref_id])
        for ref_id in sorted(emulated_states)
    ]

    invalid_configs = [c for c in ordered_configs if c["result"] == "invalid"]
    status = (
        "fail"
        if all_errors or invalid_configs
        else (
            "pass"
            if len(ordered_configs) == 2
            and all(c["result"] == "qualified_physical" for c in ordered_configs)
            else "incomplete"
        )
    )
    all_errors = sorted(all_errors)
    failures = len(all_errors)

    by_role = {config["role"]: config for config in ordered_configs}
    first = by_role.get("first")
    second = by_role.get("second")
    second_qualified = second is not None and second["result"] == "qualified_physical"
    second_architecture = second["architecture"] if second is not None else None
    second_physical = "qualified" if second_qualified else "blocked"
    aarch64_serial = (
        "qualified"
        if second_qualified
        and second_architecture == "aarch64"
        and second["serial_boot"] == "qualified"
        else "blocked"
    )

    physical_blockers: list[dict[str, Any]] = []
    for config in ordered_configs:
        for blocker in config["blockers"]:
            physical_blockers.append(
                {
                    "config_id": config["config_id"],
                    "code": blocker["code"],
                    "summary": blocker["summary"],
                }
            )
    physical_blockers.sort(key=lambda item: (item["config_id"], item["code"]))

    first_result = first["result"] if first is not None else "invalid"
    second_result = second["result"] if second is not None else "invalid"
    status_line = _status_line(
        status=status,
        configurations=ordered_configs,
        second_physical=second_physical,
        aarch64_serial=aarch64_serial,
        emulated_count=len(emulated_reports),
        failures=failures,
    )

    return {
        "schema_version": 1,
        "task_id": "FLEET",
        "matrix_id": str(matrix["matrix_id"]),
        "status": status,
        "status_line": status_line,
        "failures": failures,
        "errors": all_errors,
        "portable_board_interface": interface.summary(),
        "platform_boards": registry_summary,
        "configurations": ordered_configs,
        "first_configuration_id": first["config_id"] if first is not None else None,
        "second_configuration_id": second["config_id"] if second is not None else None,
        "physical_qualification": {
            "qualified": status == "pass",
            "first_configuration": first_result,
            "second_configuration": second_result,
            "second_physical": second_physical,
            "aarch64_serial": aarch64_serial,
        },
        "blockers": physical_blockers,
        "emulated_references": emulated_reports,
        "emulated_paths_labeled": True,
    }


def run_fleet_drill(
    matrix_path: Path | None = None,
    *,
    repo_root: Path | None = None,
    evidence_root: Path | None = None,
    interface_path: Path | None = None,
) -> dict[str, Any]:
    return build_report(
        matrix_path,
        repo_root=repo_root,
        evidence_root=evidence_root,
        interface_path=interface_path,
    )


def format_configuration_lines(report: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for config in report.get("configurations", []):
        board_id = config["board"]["board_id"] or "unselected"
        lines.append(
            "FLEET_CONFIG "
            f"role={config['role']} id={config['config_id']} "
            f"architecture={config['architecture']} board={board_id} "
            f"origin={config['evidence_origin'] or 'none'} "
            f"result={config['result']} serial_boot={config['serial_boot']}"
        )
    for ref in report.get("emulated_references", []):
        lines.append(
            "FLEET_EMULATED_REF "
            f"id={ref['ref_id']} label={ref['label']} architecture={ref['architecture']} "
            f"qualifies_physical={int(bool(ref['qualifies_physical']))}"
        )
    return lines


def write_report_json(report: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--matrix",
        type=Path,
        default=DEFAULT_MATRIX_PATH,
        help="Path to the FLEET qualification matrix JSON.",
    )
    parser.add_argument(
        "--interface",
        type=Path,
        default=DEFAULT_INTERFACE_PATH,
        help="Path to the portable board interface contract JSON.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root for platform/boards paths (defaults to this checkout).",
    )
    parser.add_argument(
        "--evidence-root",
        type=Path,
        default=None,
        help="Dedicated evidence root containing per-config manifests and artifacts.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional isolated path to write the deterministic JSON report.",
    )
    parser.add_argument(
        "--require-qualified",
        action="store_true",
        help="Return exit code 1 unless both physical configurations are qualified.",
    )
    args = parser.parse_args(argv)

    report = run_fleet_drill(
        args.matrix,
        repo_root=args.repo_root,
        evidence_root=args.evidence_root,
        interface_path=args.interface,
    )
    if args.output is not None:
        write_report_json(report, args.output)
    for line in format_configuration_lines(report):
        print(line)
    print(report["status_line"])
    if report["status"] == "fail":
        return 1
    if args.require_qualified and report["status"] != "pass":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
