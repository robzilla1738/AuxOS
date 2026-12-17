#!/usr/bin/env python3
"""Validate AuxOS BOARD matrices and generate deterministic documentation-gap reports."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from typing import Any

REQUIRED_SUBSYSTEMS = frozenset(
    {
        "dma_iommu",
        "display",
        "storage",
        "input_usb",
        "network_wired",
        "power_reset",
        "gpu",
        "npu",
        "serial_debug",
    }
)

PHYSICAL_CORE_SUBSYSTEMS = frozenset(
    {
        "serial_debug",
        "dma_iommu",
        "display",
        "storage",
        "input_usb",
        "network_wired",
        "power_reset",
    }
)

VALID_STATUSES = frozenset(
    {"candidate", "detected", "functional", "qualified", "unsupported"}
)
PROVEN_STATUSES = frozenset({"detected", "functional", "qualified"})
VALID_IDENTITY_STATUSES = frozenset(
    {"documented_spec", "pending_physical_probe", "measured_hardware"}
)
VALID_BOARD_KINDS = frozenset({"physical_workstation", "emulated_vm"})
VALID_QUALIFICATION_STATUSES = frozenset(
    {"candidate", "bringup_in_progress", "qualified_physical", "emulated_only"}
)
VALID_ARCHITECTURES = frozenset({"x86_64", "aarch64"})
VALID_ROLES = frozenset({"primary", "alternate", "emulated_reference"})
VALID_DRIVER_TASKS = frozenset(
    {
        "BOOT",
        "SURFACE",
        "BLOCK",
        "METAL",
        "DMA",
        "IO",
        "NET",
        "GPU",
        "NPROBE",
        "NPU",
        "RENDER",
        "POWER",
        "RADIO",
        "MEDIA",
    }
)
REQUIRED_PERIPHERAL_FIELDS = (
    "subsystem",
    "name",
    "device_class",
    "identity",
    "status",
    "isolation_model",
    "reset_capability",
    "driver_target_task",
    "documentation_gaps",
    "verification_criteria",
    "evidence_ref",
    "evidence_sha256",
)
REQUIRED_BOARD_SECTIONS = (
    "board_identity",
    "cpu_chipset",
    "firmware",
    "debug_interfaces",
    "iommu",
    "expansion_fallback",
)

# Strict format patterns for measured hardware IDs (no weak placeholder denylists).
RE_SHA256 = re.compile(r"^[0-9a-f]{64}$")
RE_PCI_HEX4 = re.compile(r"^0x[0-9a-f]{4}$")
RE_PCI_HEX2 = re.compile(r"^0x[0-9a-f]{2}$")
RE_PCI_SUBSYS = re.compile(r"^0x[0-9a-f]{4}:0x[0-9a-f]{4}$")
RE_CPUID_SIG = re.compile(r"^0x[0-9a-f]{6,8}$")
RE_VTD_VENDOR = re.compile(r"^ACPI:DMAR$")
RE_VTD_DEVICE = re.compile(r"^DRHD:0x[0-9a-f]{8,16}$")
RE_VTD_SUBSYS = re.compile(r"^ACPI:DMAR:REV[0-9]+$")
RE_SERIAL_ACPI_VENDOR = re.compile(r"^(PNP[0-9A-F]{4}|ACPI:SPCR)$")
RE_SERIAL_ACPI_DEVICE = re.compile(r"^(IO:0x[0-9a-f]{3,4}|MMIO:0x[0-9a-f]{8,16})$")
RE_SERIAL_ACPI_REV = re.compile(r"^(16550A|0x[0-9a-f]{2})$")
RE_SERIAL_ACPI_SUBSYS = re.compile(r"^ACPI:SPCR:REV[0-9]+$")
RE_FADT_VENDOR = re.compile(r"^ACPI:FADT$")
RE_FADT_DEVICE = re.compile(r"^PM1A:0x[0-9a-f]{4,8}$")
RE_FADT_SUBSYS = re.compile(r"^OEM:[A-Za-z0-9_-]{1,16}$")
RE_MEASURED_TEXT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/ -]{1,127}$")
PLACEHOLDER_SUBSTRINGS = ("pending", "tbd", "todo", "unknown", "unverified", "n/a")


def _is_schema_v1(value: Any) -> bool:
    return not isinstance(value, bool) and value == 1


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_measured_text(value: Any) -> bool:
    if not _is_non_empty_str(value):
        return False
    text = value.strip()
    lower = text.lower()
    if any(token in lower for token in PLACEHOLDER_SUBSTRINGS):
        return False
    return bool(RE_MEASURED_TEXT.match(text))


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and bool(pattern.match(value))


def _load_json_object(path: Path, label: str) -> tuple[dict[str, Any] | None, list[str]]:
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


def _validate_evidence(
    ref: Any,
    digest: Any,
    prefix: str,
    evidence_root: Path,
) -> list[str]:
    errors: list[str] = []
    if not _is_non_empty_str(ref):
        errors.append(f"{prefix}: evidence_ref must be a non-empty relative artifact path")
    if not _matches(RE_SHA256, digest):
        errors.append(
            f"{prefix}: evidence_sha256 must be a 64-char lowercase hex SHA-256 digest"
        )
    if errors:
        return errors

    rel_path = Path(ref)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        return [
            f"{prefix}: evidence_ref '{ref}' must be a relative path without '..' traversal"
        ]

    root = evidence_root.resolve()
    resolved = (root / rel_path).resolve()
    if not resolved.is_relative_to(root):
        return [f"{prefix}: evidence_ref '{ref}' escapes evidence root {root}"]
    if not resolved.is_file():
        return [f"{prefix}: evidence_ref '{ref}' does not exist under evidence root {root}"]
    if resolved.stat().st_size == 0:
        return [f"{prefix}: evidence_ref '{ref}' must not be an empty file"]

    actual_sha256 = sha256(resolved.read_bytes()).hexdigest()
    if actual_sha256 != digest:
        return [
            f"{prefix}: evidence_sha256 mismatch for '{ref}' "
            f"(expected {digest}, actual {actual_sha256})"
        ]
    return []


def _validate_measured_identity(
    identity: dict[str, Any],
    device_class: Any,
    board_kind: str,
    prefix: str,
) -> list[str]:
    vendor = identity.get("vendor_id")
    device = identity.get("device_id")
    revision = identity.get("revision")
    subsys = identity.get("subsystem_id")
    errors: list[str] = []

    if device_class == "iommu_vtd":
        if not _matches(RE_VTD_VENDOR, vendor):
            errors.append(f"{prefix}: measured iommu_vtd vendor_id must be 'ACPI:DMAR'")
        if not _matches(RE_VTD_DEVICE, device):
            errors.append(
                f"{prefix}: measured iommu_vtd device_id must match DRHD:0x<8-16 hex>"
            )
        if not _matches(RE_PCI_HEX2, revision):
            errors.append(
                f"{prefix}: measured iommu_vtd revision must match 0x<2 hex> (VT-d VER_REG)"
            )
        if subsys is not None and not _matches(RE_VTD_SUBSYS, subsys):
            errors.append(
                f"{prefix}: measured iommu_vtd subsystem_id must be null or ACPI:DMAR:REV<n>"
            )
        return errors

    if device_class == "acpi_power_reset":
        if not _matches(RE_FADT_VENDOR, vendor):
            errors.append(f"{prefix}: measured acpi_power_reset vendor_id must be 'ACPI:FADT'")
        if not _matches(RE_FADT_DEVICE, device):
            errors.append(
                f"{prefix}: measured acpi_power_reset device_id must match PM1A:0x<4-8 hex>"
            )
        if not _matches(RE_PCI_HEX2, revision):
            errors.append(
                f"{prefix}: measured acpi_power_reset revision must match 0x<2 hex> (FADT revision)"
            )
        if subsys is not None and not _matches(RE_FADT_SUBSYS, subsys):
            errors.append(
                f"{prefix}: measured acpi_power_reset subsystem_id must be null or OEM:<id>"
            )
        return errors

    if device_class == "serial_uart_16550" and _matches(RE_SERIAL_ACPI_VENDOR, vendor):
        if not _matches(RE_SERIAL_ACPI_DEVICE, device):
            errors.append(
                f"{prefix}: measured non-PCI serial device_id must match IO:0x<3-4 hex> or MMIO:0x<8-16 hex>"
            )
        if not _matches(RE_SERIAL_ACPI_REV, revision):
            errors.append(
                f"{prefix}: measured non-PCI serial revision must be '16550A' or 0x<2 hex>"
            )
        if subsys is not None and not _matches(RE_SERIAL_ACPI_SUBSYS, subsys):
            errors.append(
                f"{prefix}: measured non-PCI serial subsystem_id must be null or ACPI:SPCR:REV<n>"
            )
        return errors

    # Default: PCI / PCIe device identity format.
    if not _matches(RE_PCI_HEX4, vendor):
        errors.append(
            f"{prefix}: measured PCI vendor_id must match 0x<4 lowercase hex> (got {vendor!r})"
        )
    if not _matches(RE_PCI_HEX4, device):
        errors.append(
            f"{prefix}: measured PCI device_id must match 0x<4 lowercase hex> (got {device!r})"
        )
    if not _matches(RE_PCI_HEX2, revision):
        errors.append(
            f"{prefix}: measured PCI revision must match 0x<2 lowercase hex> (got {revision!r})"
        )
    if board_kind == "physical_workstation":
        if not _matches(RE_PCI_SUBSYS, subsys):
            errors.append(
                f"{prefix}: measured physical PCI subsystem_id must match 0x<4 hex>:0x<4 hex> (got {subsys!r})"
            )
    elif subsys is not None and not _matches(RE_PCI_SUBSYS, subsys):
        errors.append(
            f"{prefix}: measured PCI subsystem_id must be null or 0x<4 hex>:0x<4 hex> (got {subsys!r})"
        )
    return errors


def _has_unmeasured_physical_id(identity: dict[str, Any], device_class: Any) -> bool:
    return bool(_validate_measured_identity(identity, device_class, "physical_workstation", "_"))


def validate_peripheral(
    peripheral: Any,
    board_id: str,
    board_kind: str,
    evidence_root: Path,
) -> list[str]:
    if not isinstance(evidence_root, Path):
        raise TypeError("evidence_root must be a pathlib.Path")
    if not isinstance(peripheral, dict):
        return [f"{board_id}: peripheral entry must be an object"]

    subsystem = peripheral.get("subsystem", "<unknown>")
    prefix = f"{board_id}.{subsystem}"
    errors: list[str] = []

    for field in REQUIRED_PERIPHERAL_FIELDS:
        if field not in peripheral:
            errors.append(f"{prefix}: missing required field '{field}'")
    if errors:
        return errors

    if not isinstance(subsystem, str) or subsystem not in REQUIRED_SUBSYSTEMS:
        errors.append(f"{prefix}: unknown subsystem '{subsystem}'")
    for text_field in ("name", "device_class", "isolation_model", "reset_capability"):
        if not _is_non_empty_str(peripheral[text_field]):
            errors.append(f"{prefix}: '{text_field}' must be a non-empty string")

    status = peripheral["status"]
    if not isinstance(status, str) or status not in VALID_STATUSES:
        errors.append(
            f"{prefix}: invalid status '{status}' (expected one of {sorted(VALID_STATUSES)})"
        )

    driver_task = peripheral["driver_target_task"]
    if not isinstance(driver_task, str) or driver_task not in VALID_DRIVER_TASKS:
        errors.append(f"{prefix}: invalid driver_target_task '{driver_task}'")

    criteria = peripheral["verification_criteria"]
    if not isinstance(criteria, dict):
        errors.append(f"{prefix}: verification_criteria must be an object")
    else:
        for stage in ("detected", "functional", "qualified"):
            if not _is_non_empty_str(criteria.get(stage)):
                errors.append(
                    f"{prefix}: verification_criteria.{stage} must be a non-empty string"
                )

    gaps = peripheral["documentation_gaps"]
    if not isinstance(gaps, list) or not all(_is_non_empty_str(item) for item in gaps):
        errors.append(f"{prefix}: documentation_gaps must be a list of non-empty strings")

    identity = peripheral["identity"]
    identity_status: Any = None
    if not isinstance(identity, dict):
        errors.append(f"{prefix}: identity must be an object")
    else:
        for id_field in ("vendor_id", "device_id", "revision", "identity_status"):
            if id_field not in identity:
                errors.append(f"{prefix}: identity missing required field '{id_field}'")
        identity_status = identity.get("identity_status")
        if (
            not isinstance(identity_status, str)
            or identity_status not in VALID_IDENTITY_STATUSES
        ):
            errors.append(
                f"{prefix}: invalid identity_status '{identity_status}' "
                f"(expected one of {sorted(VALID_IDENTITY_STATUSES)})"
            )
        for id_field in ("vendor_id", "device_id", "revision", "subsystem_id"):
            if id_field in identity and identity[id_field] is not None:
                if not _is_non_empty_str(identity[id_field]):
                    errors.append(
                        f"{prefix}: identity.{id_field} must be a non-empty string or null"
                    )
        needs_gap = identity_status == "pending_physical_probe" or (
            board_kind == "physical_workstation"
            and _has_unmeasured_physical_id(identity, peripheral["device_class"])
        )
        if needs_gap and isinstance(gaps, list) and not gaps:
            errors.append(
                f"{prefix}: unmeasured physical identity requires at least one documentation_gaps entry"
            )

    if board_kind == "emulated_vm" and status == "qualified":
        errors.append(
            f"{prefix}: emulated_vm board cannot claim physical 'qualified' device status"
        )

    evidence_ref = peripheral["evidence_ref"]
    evidence_sha256 = peripheral["evidence_sha256"]

    if status in PROVEN_STATUSES:
        if identity_status != "measured_hardware":
            errors.append(
                f"{prefix}: status '{status}' requires identity_status 'measured_hardware' "
                f"(got '{identity_status}')"
            )
        if isinstance(identity, dict):
            errors.extend(
                _validate_measured_identity(
                    identity, peripheral["device_class"], board_kind, prefix
                )
            )
        errors.extend(
            _validate_evidence(evidence_ref, evidence_sha256, prefix, evidence_root)
        )
    elif status == "candidate":
        if evidence_ref is not None:
            errors.append(f"{prefix}: candidate device must have evidence_ref set to null")
        if evidence_sha256 is not None:
            errors.append(
                f"{prefix}: candidate device must have evidence_sha256 set to null"
            )
        if identity_status == "measured_hardware":
            errors.append(
                f"{prefix}: candidate device cannot claim identity_status 'measured_hardware'"
            )
    elif status == "unsupported":
        if identity_status == "measured_hardware" and isinstance(identity, dict):
            errors.extend(
                _validate_measured_identity(
                    identity, peripheral["device_class"], board_kind, prefix
                )
            )
        if board_kind == "physical_workstation":
            if identity_status == "pending_physical_probe":
                errors.append(
                    f"{prefix}: physical unsupported device cannot remain 'pending_physical_probe'"
                )
            errors.extend(
                _validate_evidence(evidence_ref, evidence_sha256, prefix, evidence_root)
            )
        elif evidence_ref is not None or evidence_sha256 is not None:
            errors.extend(
                _validate_evidence(evidence_ref, evidence_sha256, prefix, evidence_root)
            )

    return errors


def validate_board(board: Any, evidence_root: Path) -> list[str]:
    if not isinstance(evidence_root, Path):
        raise TypeError("evidence_root must be a pathlib.Path")
    if not isinstance(board, dict):
        return ["board: top-level JSON value must be an object"]

    board_id = board.get("board_id", "<unknown>")
    errors: list[str] = []

    if not _is_schema_v1(board.get("schema_version")):
        errors.append(f"{board_id}: schema_version must be 1")
    for text_field in ("board_id", "name"):
        if not _is_non_empty_str(board.get(text_field)):
            errors.append(f"{board_id}: '{text_field}' must be a non-empty string")

    arch = board.get("architecture")
    if not isinstance(arch, str) or arch not in VALID_ARCHITECTURES:
        errors.append(
            f"{board_id}: invalid architecture '{arch}' (expected one of {sorted(VALID_ARCHITECTURES)})"
        )

    kind = board.get("kind")
    if not isinstance(kind, str) or kind not in VALID_BOARD_KINDS:
        errors.append(
            f"{board_id}: invalid kind '{kind}' (expected one of {sorted(VALID_BOARD_KINDS)})"
        )

    qual_status = board.get("qualification_status")
    if not isinstance(qual_status, str) or qual_status not in VALID_QUALIFICATION_STATUSES:
        errors.append(
            f"{board_id}: invalid qualification_status '{qual_status}' "
            f"(expected one of {sorted(VALID_QUALIFICATION_STATUSES)})"
        )

    for section in REQUIRED_BOARD_SECTIONS:
        if not isinstance(board.get(section), dict) or not board[section]:
            errors.append(f"{board_id}: '{section}' must be a non-empty object")

    cpu = board.get("cpu_chipset")
    if isinstance(cpu, dict) and not _is_non_empty_str(cpu.get("vendor")):
        errors.append(f"{board_id}: cpu_chipset.vendor must be a non-empty string")

    if kind == "emulated_vm" and qual_status != "emulated_only":
        errors.append(
            f"{board_id}: emulated_vm board must use qualification_status 'emulated_only' "
            f"(got '{qual_status}')"
        )
    if kind == "physical_workstation" and qual_status == "emulated_only":
        errors.append(
            f"{board_id}: physical_workstation board cannot use qualification_status 'emulated_only'"
        )

    peripherals = board.get("peripherals")
    if not isinstance(peripherals, list) or not peripherals:
        errors.append(f"{board_id}: peripherals must be a non-empty list")
        return errors

    seen_subsystems: set[str] = set()
    status_by_subsystem: dict[str, str] = {}
    board_kind_str = kind if isinstance(kind, str) else ""
    for peripheral in peripherals:
        errors.extend(
            validate_peripheral(peripheral, str(board_id), board_kind_str, evidence_root)
        )
        if isinstance(peripheral, dict) and isinstance(peripheral.get("subsystem"), str):
            subsystem = peripheral["subsystem"]
            if subsystem in seen_subsystems:
                errors.append(f"{board_id}: duplicate subsystem '{subsystem}'")
            seen_subsystems.add(subsystem)
            if isinstance(peripheral.get("status"), str):
                status_by_subsystem[subsystem] = peripheral["status"]

    missing_subsystems = sorted(REQUIRED_SUBSYSTEMS - seen_subsystems)
    if missing_subsystems:
        errors.append(
            f"{board_id}: missing required subsystems: {', '.join(missing_subsystems)}"
        )

    if kind == "physical_workstation" and qual_status == "qualified_physical":
        board_identity = board.get("board_identity")
        firmware = board.get("firmware")
        iommu = board.get("iommu")
        if not isinstance(board_identity, dict) or not _is_measured_text(
            board_identity.get("board_revision")
        ):
            errors.append(
                f"{board_id}: qualified_physical board requires measured board_identity.board_revision"
            )
        if not isinstance(cpu, dict) or not _matches(
            RE_CPUID_SIG, cpu.get("cpuid_signature")
        ):
            errors.append(
                f"{board_id}: qualified_physical board requires hex cpu_chipset.cpuid_signature (0x<6-8 hex>)"
            )
        if not isinstance(firmware, dict) or not _is_measured_text(
            firmware.get("measured_version")
        ):
            errors.append(
                f"{board_id}: qualified_physical board requires measured firmware.measured_version"
            )
        if not isinstance(firmware, dict) or not _matches(
            RE_SHA256, firmware.get("measured_build_sha256")
        ):
            errors.append(
                f"{board_id}: qualified_physical board requires 64-char hex firmware.measured_build_sha256"
            )
        if not isinstance(iommu, dict) or not _is_measured_text(
            iommu.get("iommu_group_layout")
        ):
            errors.append(
                f"{board_id}: qualified_physical board requires measured iommu.iommu_group_layout"
            )
        unqualified_core = sorted(
            sub
            for sub in PHYSICAL_CORE_SUBSYSTEMS
            if status_by_subsystem.get(sub) != "qualified"
        )
        if unqualified_core:
            errors.append(
                f"{board_id}: qualified_physical board has unqualified core subsystems: "
                f"{', '.join(unqualified_core)}"
            )

    return errors


def validate_registry(
    registry_path: Path, evidence_root: Path | None = None
) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]], list[str]]:
    registry, load_errors = _load_json_object(registry_path, str(registry_path))
    if load_errors or registry is None:
        return None, {}, load_errors

    errors: list[str] = []
    if not _is_schema_v1(registry.get("schema_version")):
        errors.append("registry: schema_version must be 1")
    if registry.get("task_id") != "BOARD":
        errors.append("registry: task_id must be 'BOARD'")

    primary_id = registry.get("primary_board")
    if not _is_non_empty_str(primary_id):
        errors.append("registry: primary_board must be a non-empty string")

    alternate_ids = registry.get("alternate_boards")
    if (
        not isinstance(alternate_ids, list)
        or not alternate_ids
        or not all(_is_non_empty_str(item) for item in alternate_ids)
    ):
        errors.append(
            "registry: alternate_boards must be a non-empty list of board IDs"
        )
        alternate_ids = []

    emulated_ids = registry.get("emulated_reference_boards", [])
    if not isinstance(emulated_ids, list) or not all(
        _is_non_empty_str(item) for item in emulated_ids
    ):
        errors.append(
            "registry: emulated_reference_boards must be a list of non-empty strings"
        )
        emulated_ids = []

    entries = registry.get("boards")
    if not isinstance(entries, list) or not entries:
        errors.append("registry: boards must be a non-empty list")
        return registry, {}, errors

    base_dir = registry_path.resolve().parent
    resolved_evidence_root = (
        evidence_root.resolve()
        if evidence_root is not None
        else (base_dir / "evidence").resolve()
    )
    if base_dir.is_relative_to(resolved_evidence_root):
        errors.append(
            f"registry: evidence_root '{resolved_evidence_root}' must be a dedicated evidence "
            f"directory, not the board source directory '{base_dir}' or its ancestor"
        )

    roles_by_id: dict[str, str] = {}
    seen_paths: set[Path] = set()
    boards: dict[str, dict[str, Any]] = {}

    for index, entry in enumerate(entries):
        label = f"registry.boards[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{label}: entry must be an object")
            continue
        entry_id = entry.get("id")
        role = entry.get("role")
        rel_path = entry.get("path")
        if not _is_non_empty_str(entry_id):
            errors.append(f"{label}: id must be a non-empty string")
            continue
        if entry_id in roles_by_id:
            errors.append(f"{label}: duplicate board id '{entry_id}'")
            continue
        if not isinstance(role, str) or role not in VALID_ROLES:
            errors.append(f"{label}: invalid role '{role}'")
        else:
            roles_by_id[entry_id] = role

        if not _is_non_empty_str(rel_path):
            errors.append(f"{label}: path must be a non-empty string")
            continue
        candidate_path = Path(rel_path)
        if candidate_path.is_absolute() or ".." in candidate_path.parts:
            errors.append(f"{label}: path '{rel_path}' must stay inside registry directory")
            continue
        full_path = (base_dir / candidate_path).resolve()
        if not full_path.is_relative_to(base_dir):
            errors.append(f"{label}: path '{rel_path}' escapes registry directory")
            continue
        if full_path in seen_paths:
            errors.append(f"{label}: duplicate board path '{rel_path}'")
            continue
        if full_path.is_relative_to(resolved_evidence_root):
            errors.append(
                f"{label}: evidence_root '{resolved_evidence_root}' must not contain board source file '{rel_path}'"
            )
        seen_paths.add(full_path)

        board, board_load_errors = _load_json_object(full_path, entry_id)
        if board_load_errors or board is None:
            errors.extend(board_load_errors)
            continue
        if board.get("board_id") != entry_id:
            errors.append(
                f"{entry_id}: board_id '{board.get('board_id')}' does not match registry id"
            )
        errors.extend(validate_board(board, resolved_evidence_root))
        boards[entry_id] = board

    if isinstance(primary_id, str) and primary_id:
        if primary_id not in boards:
            errors.append(f"registry: primary_board '{primary_id}' is not loaded in boards")
        else:
            if roles_by_id.get(primary_id) != "primary":
                errors.append(f"registry: primary_board '{primary_id}' must have role 'primary'")
            primary_board = boards[primary_id]
            if primary_board.get("kind") != "physical_workstation":
                errors.append(
                    f"registry: primary_board '{primary_id}' must have kind 'physical_workstation'"
                )
            if primary_board.get("architecture") != "x86_64":
                errors.append(
                    f"registry: primary_board '{primary_id}' must use architecture 'x86_64' for Release 0"
                )

    primary_vendor = ""
    if isinstance(primary_id, str) and primary_id in boards:
        cpu = boards[primary_id].get("cpu_chipset", {})
        if isinstance(cpu, dict) and isinstance(cpu.get("vendor"), str):
            primary_vendor = cpu["vendor"].strip().lower()

    distinct_alternate_vendor = False
    for alt_id in alternate_ids:
        if alt_id == primary_id:
            errors.append(
                f"registry: alternate board '{alt_id}' cannot be the same as primary_board"
            )
            continue
        if alt_id not in boards:
            errors.append(f"registry: alternate board '{alt_id}' is not loaded in boards")
            continue
        if roles_by_id.get(alt_id) != "alternate":
            errors.append(f"registry: alternate board '{alt_id}' must have role 'alternate'")
        alt_board = boards[alt_id]
        if alt_board.get("kind") != "physical_workstation":
            errors.append(
                f"registry: alternate board '{alt_id}' must have kind 'physical_workstation'"
            )
        if alt_board.get("architecture") != "x86_64":
            errors.append(
                f"registry: alternate board '{alt_id}' must use architecture 'x86_64' for Release 0"
            )
        alt_cpu = alt_board.get("cpu_chipset", {})
        if isinstance(alt_cpu, dict) and isinstance(alt_cpu.get("vendor"), str):
            if primary_vendor and alt_cpu["vendor"].strip().lower() != primary_vendor:
                distinct_alternate_vendor = True

    if primary_vendor and alternate_ids and not distinct_alternate_vendor:
        errors.append(
            "registry: at least one alternate board must use a distinct cpu_chipset.vendor from primary_board"
        )

    for emu_id in emulated_ids:
        if emu_id not in boards:
            errors.append(
                f"registry: emulated_reference board '{emu_id}' is not loaded in boards"
            )
            continue
        if roles_by_id.get(emu_id) != "emulated_reference":
            errors.append(
                f"registry: emulated_reference board '{emu_id}' must have role 'emulated_reference'"
            )
        if boards[emu_id].get("kind") != "emulated_vm":
            errors.append(
                f"registry: emulated_reference board '{emu_id}' must have kind 'emulated_vm'"
            )

    declared_ids = set(alternate_ids) | set(emulated_ids)
    if isinstance(primary_id, str) and primary_id:
        declared_ids.add(primary_id)
    for extra_id in sorted(set(boards.keys()) - declared_ids):
        errors.append(
            f"registry: board '{extra_id}' in boards is not referenced by primary_board, "
            f"alternate_boards, or emulated_reference_boards"
        )

    return registry, boards, errors


def _summarize_board(board: dict[str, Any], role: str) -> dict[str, Any]:
    pending_board_probes: list[str] = []
    if board["kind"] == "physical_workstation":
        if not _is_measured_text(board["board_identity"].get("board_revision")):
            pending_board_probes.append("board_identity.board_revision")
        if not _matches(RE_CPUID_SIG, board["cpu_chipset"].get("cpuid_signature")):
            pending_board_probes.append("cpu_chipset.cpuid_signature")
        if not _is_measured_text(board["firmware"].get("measured_version")):
            pending_board_probes.append("firmware.measured_version")
        if not _matches(RE_SHA256, board["firmware"].get("measured_build_sha256")):
            pending_board_probes.append("firmware.measured_build_sha256")
        if not _is_measured_text(board["iommu"].get("iommu_group_layout")):
            pending_board_probes.append("iommu.iommu_group_layout")

    status_counts = {status: 0 for status in sorted(VALID_STATUSES)}
    subsystems = []
    total_gaps = 0
    for peripheral in sorted(board["peripherals"], key=lambda item: item["subsystem"]):
        status_counts[peripheral["status"]] += 1
        gaps = list(peripheral["documentation_gaps"])
        total_gaps += len(gaps)
        subsystems.append(
            {
                "subsystem": peripheral["subsystem"],
                "name": peripheral["name"],
                "status": peripheral["status"],
                "identity_status": peripheral["identity"]["identity_status"],
                "driver_target_task": peripheral["driver_target_task"],
                "documentation_gaps": gaps,
            }
        )

    return {
        "board_id": board["board_id"],
        "role": role,
        "name": board["name"],
        "kind": board["kind"],
        "cpu_vendor": board["cpu_chipset"]["vendor"],
        "qualification_status": board["qualification_status"],
        "pending_board_probes": pending_board_probes,
        "status_counts": status_counts,
        "total_documentation_gaps": total_gaps,
        "subsystems": subsystems,
    }


def build_gap_report(
    registry: dict[str, Any], boards: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    primary_id = registry["primary_board"]
    alternate_ids = sorted(registry["alternate_boards"])
    emulated_ids = sorted(registry.get("emulated_reference_boards", []))

    physical_boards = [_summarize_board(boards[primary_id], "primary")]
    physical_boards.extend(
        _summarize_board(boards[alt_id], "alternate") for alt_id in alternate_ids
    )
    emulated_boards = [
        _summarize_board(boards[emu_id], "emulated_reference")
        for emu_id in emulated_ids
    ]

    return {
        "schema_version": 1,
        "task_id": "BOARD",
        "primary_board": primary_id,
        "alternate_boards": alternate_ids,
        "emulated_reference_boards": emulated_ids,
        "physical_boards": physical_boards,
        "emulated_boards": emulated_boards,
    }


def format_gap_report_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# AuxOS BOARD Documentation Gap Report",
        "",
        f"- **Primary physical board**: `{report['primary_board']}`",
        f"- **Alternate physical boards**: {', '.join(f'`{bid}`' for bid in report['alternate_boards'])}",
        f"- **Emulated reference boards (non-qualifying)**: "
        + (
            ", ".join(f"`{bid}`" for bid in report["emulated_reference_boards"])
            if report["emulated_reference_boards"]
            else "none"
        ),
        "",
    ]

    def append_board_section(section_title: str, board_list: list[dict[str, Any]]) -> None:
        lines.append(f"## {section_title}")
        lines.append("")
        for entry in board_list:
            counts = ", ".join(
                f"{status}={count}"
                for status, count in entry["status_counts"].items()
                if count > 0
            )
            lines.append(f"### {entry['board_id']} ({entry['role']}) — {entry['name']}")
            lines.append("")
            lines.append(
                f"- **Kind**: `{entry['kind']}` | **CPU vendor**: `{entry['cpu_vendor']}` | "
                f"**Qualification**: `{entry['qualification_status']}`"
            )
            lines.append(
                f"- **Device statuses**: {counts} | "
                f"**Total documentation gaps**: {entry['total_documentation_gaps']}"
            )
            if entry["pending_board_probes"]:
                probes = ", ".join(f"`{probe}`" for probe in entry["pending_board_probes"])
                lines.append(f"- **Pending board-level probes**: {probes}")
            lines.append("")
            lines.append("| Subsystem | Status | Identity | Target Task | Gaps |")
            lines.append("| --- | --- | --- | --- | :---: |")
            for sub in entry["subsystems"]:
                lines.append(
                    f"| `{sub['subsystem']}` | `{sub['status']}` | "
                    f"`{sub['identity_status']}` | `{sub['driver_target_task']}` | "
                    f"{len(sub['documentation_gaps'])} |"
                )
            lines.append("")
            for sub in entry["subsystems"]:
                if not sub["documentation_gaps"]:
                    continue
                lines.append(f"- **`{sub['subsystem']}`** ({sub['name']}):")
                for gap in sub["documentation_gaps"]:
                    lines.append(f"  - {gap}")
            lines.append("")

    append_board_section("Physical Workstation Boards", report["physical_boards"])
    if report["emulated_boards"]:
        append_board_section(
            "Emulated Reference Boards (Not Eligible for Physical Qualification)",
            report["emulated_boards"],
        )

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--registry",
        type=Path,
        default=Path(__file__).resolve().parent / "registry.json",
        help="Path to BOARD registry.json (defaults to sibling registry.json).",
    )
    parser.add_argument(
        "--evidence-root",
        type=Path,
        default=None,
        help="Dedicated evidence directory for device evidence_ref paths (defaults to <registry_dir>/evidence).",
    )
    parser.add_argument(
        "--report",
        choices=("none", "markdown", "json"),
        default="none",
        help="Emit a deterministic documentation-gap report after validation passes.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the validation or gap report output to this file instead of stdout.",
    )
    args = parser.parse_args(argv)

    registry, boards, errors = validate_registry(
        args.registry, evidence_root=args.evidence_root
    )
    if errors or registry is None:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    report = build_gap_report(registry, boards)
    if args.report == "markdown":
        rendered = format_gap_report_markdown(report)
    elif args.report == "json":
        rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    else:
        phys_gaps = sum(b["total_documentation_gaps"] for b in report["physical_boards"])
        rendered = (
            f"PASS: validated {len(boards)} boards "
            f"(primary={report['primary_board']}, "
            f"alternates={','.join(report['alternate_boards'])}, "
            f"emulated={','.join(report['emulated_reference_boards']) or 'none'}, "
            f"physical_documentation_gaps={phys_gaps})\n"
        )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
