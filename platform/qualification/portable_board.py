#!/usr/bin/env python3
"""Portable board interface profiles for FLEET qualification (x86_64 and AArch64).

The machine-readable contract lives in ``interfaces/portable_board_interface.json``.
This module validates that contract and exposes strict, architecture-aware
validators for serial bindings, boot handoffs, firmware models, and memory page
sizes. AArch64 profiles deliberately reject x86 port I/O serial transports.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

VALID_ARCHITECTURES = ("x86_64", "aarch64")
REQUIRED_EVIDENCE_SECTIONS = (
    "architecture",
    "board",
    "firmware",
    "memory",
    "serial",
    "boot",
)
REQUIRED_ARTIFACTS = (
    "board_probe",
    "firmware_probe",
    "memory_map",
    "serial_boot_log",
    "boot_trace",
)
REQUIRED_BOARD_FIELDS = (
    "board_id",
    "kind",
    "manufacturer",
    "model",
    "revision",
    "serial_redacted",
    "probe_sha256",
)
REQUIRED_FIRMWARE_FIELDS = (
    "model",
    "version",
    "build_sha256",
    "probe_sha256",
    "measured",
)
REQUIRED_MEMORY_FIELDS = (
    "map_reconciled",
    "total_bytes",
    "page_size_bytes",
    "region_count",
    "map_sha256",
)
REQUIRED_SERIAL_FIELDS = (
    "transport",
    "base",
    "baud_rate",
    "framing",
    "captured",
    "boot_log_sha256",
    "panic_frames_dropped",
)
REQUIRED_BOOT_FIELDS = (
    "handoff",
    "entry_reached",
    "cold_boot_count",
    "serial_reconciled",
    "result",
    "trace_sha256",
    "handoff_detail",
)
REQUIRED_BOARD_KINDS = frozenset({"physical_workstation", "emulated_vm"})
SERIAL_BAUD_RATE = 115200
SERIAL_FRAMING = "8N1"
MIN_COLD_BOOTS_FOR_QUALIFICATION = 2
IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$")


class InterfaceContractError(ValueError):
    """Raised when an interface profile document is loaded directly for a caller."""


@dataclass(frozen=True)
class HandoffBinding:
    enum_fields: dict[str, tuple[str, ...]]
    positive_int_fields: tuple[str, ...]

    def validate_detail(self, detail: Any, prefix: str) -> list[str]:
        errors: list[str] = []
        if not isinstance(detail, dict):
            return [f"{prefix}: boot.handoff_detail must be an object"]
        allowed_keys = set(self.enum_fields) | set(self.positive_int_fields)
        for key in sorted(set(detail) - allowed_keys):
            errors.append(f"{prefix}: boot.handoff_detail has unknown field '{key}'")
        for field, allowed in self.enum_fields.items():
            value = detail.get(field)
            if not isinstance(value, str) or value not in allowed:
                errors.append(
                    f"{prefix}: boot.handoff_detail.{field} must be one of "
                    f"{list(allowed)} (got {value!r})"
                )
        for field in self.positive_int_fields:
            value = detail.get(field)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                errors.append(
                    f"{prefix}: boot.handoff_detail.{field} must be a positive integer "
                    f"(got {value!r})"
                )
        return errors

    def summary(self) -> dict[str, Any]:
        return {
            "enum_fields": {
                key: list(values) for key, values in sorted(self.enum_fields.items())
            },
            "positive_int_fields": list(self.positive_int_fields),
        }


@dataclass(frozen=True)
class SerialTransport:
    name: str
    base_kind: str
    base_pattern: str

    def validate_base(self, base: Any, prefix: str) -> list[str]:
        if not isinstance(base, str) or not base:
            return [f"{prefix}: serial.base is required for transport '{self.name}'"]
        if not re.match(self.base_pattern, base):
            return [
                f"{prefix}: serial.base {base!r} does not match {self.base_pattern} "
                f"for transport '{self.name}'"
            ]
        return []

    def summary(self) -> dict[str, str]:
        return {"base_kind": self.base_kind, "base_pattern": self.base_pattern}


@dataclass(frozen=True)
class ArchitectureProfile:
    architecture: str
    profile_id: str
    firmware_models: tuple[str, ...]
    boot_handoffs: dict[str, HandoffBinding]
    serial_transports: dict[str, SerialTransport]
    forbidden_serial_transports: tuple[str, ...]
    memory_page_size_bytes: tuple[int, ...]

    def validate_firmware_model(
        self, firmware: dict[str, Any], prefix: str
    ) -> list[str]:
        model = firmware.get("model")
        if not isinstance(model, str) or model not in self.firmware_models:
            return [
                f"{prefix}: firmware.model must be one of {list(self.firmware_models)} "
                f"for {self.architecture} profile '{self.profile_id}' (got {model!r})"
            ]
        return []

    def validate_serial_binding(self, serial: dict[str, Any], prefix: str) -> list[str]:
        transport = serial.get("transport")
        if not isinstance(transport, str) or not transport:
            return [f"{prefix}: serial.transport must be a non-empty string"]
        if transport in self.forbidden_serial_transports:
            return [
                f"{prefix}: serial.transport '{transport}' is forbidden on "
                f"{self.architecture} profile '{self.profile_id}'"
            ]
        binding = self.serial_transports.get(transport)
        if binding is None:
            return [
                f"{prefix}: serial.transport '{transport}' is not defined by "
                f"{self.architecture} profile '{self.profile_id}' "
                f"(allowed: {sorted(self.serial_transports)})"
            ]
        return binding.validate_base(serial.get("base"), prefix)

    def validate_memory_page_size(
        self, memory: dict[str, Any], prefix: str
    ) -> list[str]:
        page_size = memory.get("page_size_bytes")
        if (
            isinstance(page_size, bool)
            or not isinstance(page_size, int)
            or page_size not in self.memory_page_size_bytes
        ):
            return [
                f"{prefix}: memory.page_size_bytes must be one of "
                f"{list(self.memory_page_size_bytes)} for {self.architecture} "
                f"(got {page_size!r})"
            ]
        return []

    def validate_boot_handoff(self, boot: dict[str, Any], prefix: str) -> list[str]:
        handoff = boot.get("handoff")
        if not isinstance(handoff, str) or not handoff:
            return [f"{prefix}: boot.handoff must be a non-empty string"]
        binding = self.boot_handoffs.get(handoff)
        if binding is None:
            return [
                f"{prefix}: boot.handoff '{handoff}' is not defined by "
                f"{self.architecture} profile '{self.profile_id}' "
                f"(allowed: {sorted(self.boot_handoffs)})"
            ]
        return binding.validate_detail(boot.get("handoff_detail"), prefix)

    def summary(self) -> dict[str, Any]:
        return {
            "architecture": self.architecture,
            "profile_id": self.profile_id,
            "firmware_models": list(self.firmware_models),
            "boot_handoffs": sorted(self.boot_handoffs),
            "boot_handoff_requirements": {
                name: self.boot_handoffs[name].summary()
                for name in sorted(self.boot_handoffs)
            },
            "serial_transports": {
                name: self.serial_transports[name].summary()
                for name in sorted(self.serial_transports)
            },
            "forbidden_serial_transports": list(self.forbidden_serial_transports),
            "memory_page_size_bytes": list(self.memory_page_size_bytes),
            "port_io_serial_available": any(
                transport.base_kind == "io_port"
                for transport in self.serial_transports.values()
            ),
        }


@dataclass(frozen=True)
class PortableBoardInterface:
    interface_id: str
    task_id: str
    description: str
    evidence_sections: tuple[str, ...]
    required_artifacts: tuple[str, ...]
    required_board_fields: tuple[str, ...]
    required_firmware_fields: tuple[str, ...]
    required_memory_fields: tuple[str, ...]
    required_serial_fields: tuple[str, ...]
    required_boot_fields: tuple[str, ...]
    serial_baud_rate: int
    serial_framing: str
    minimum_cold_boots_for_qualification: int
    architectures: dict[str, ArchitectureProfile]

    def profile(self, architecture: str) -> ArchitectureProfile | None:
        return self.architectures.get(architecture)

    def summary(self) -> dict[str, Any]:
        return {
            "interface_id": self.interface_id,
            "task_id": self.task_id,
            "description": self.description,
            "evidence_sections": list(self.evidence_sections),
            "required_artifacts": list(self.required_artifacts),
            "serial_baud_rate": self.serial_baud_rate,
            "serial_framing": self.serial_framing,
            "minimum_cold_boots_for_qualification": (
                self.minimum_cold_boots_for_qualification
            ),
            "architectures": {
                arch: self.architectures[arch].summary()
                for arch in sorted(self.architectures)
            },
        }


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _check_string_list(
    value: Any,
    name: str,
    prefix: str,
    *,
    exact: tuple[str, ...] | None = None,
    non_empty: bool = True,
    unique: bool = True,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(value, list) or (non_empty and not value):
        return [f"{prefix}.{name} must be a non-empty list of strings"]
    if not all(_is_non_empty_str(item) for item in value):
        return [f"{prefix}.{name} must contain only non-empty strings"]
    if unique and len(set(value)) != len(value):
        errors.append(f"{prefix}.{name} must not contain duplicates")
    if exact is not None and (len(value) != len(exact) or set(value) != set(exact)):
        errors.append(f"{prefix}.{name} must be exactly {list(exact)}")
    return errors


def validate_interface_document(data: Any) -> list[str]:
    if not isinstance(data, dict):
        return ["portable-interface: top-level JSON value must be an object"]
    errors: list[str] = []
    prefix = "portable-interface"
    allowed_top = {
        "schema_version",
        "interface_id",
        "task_id",
        "description",
        "common",
        "architectures",
    }
    for key in sorted(set(data) - allowed_top):
        errors.append(f"{prefix}: unknown top-level field '{key}'")
    if isinstance(data.get("schema_version"), bool) or data.get("schema_version") != 1:
        errors.append(f"{prefix}: schema_version must be 1")
    if data.get("task_id") != "FLEET":
        errors.append(f"{prefix}: task_id must be 'FLEET'")
    for field in ("interface_id", "description"):
        if not _is_non_empty_str(data.get(field)):
            errors.append(f"{prefix}: '{field}' must be a non-empty string")

    common = data.get("common")
    if not isinstance(common, dict):
        errors.append(f"{prefix}: common must be an object")
    else:
        expected_common = {
            "evidence_sections",
            "required_artifacts",
            "required_board_fields",
            "required_firmware_fields",
            "required_memory_fields",
            "required_serial_fields",
            "required_boot_fields",
            "serial_baud_rate",
            "serial_framing",
            "minimum_cold_boots_for_qualification",
            "emulated_qualifies_physical",
        }
        for key in sorted(set(common) - expected_common):
            errors.append(f"{prefix}.common: unknown field '{key}'")
        for key in sorted(expected_common - set(common)):
            errors.append(f"{prefix}.common: missing required field '{key}'")
        errors.extend(
            _check_string_list(
                common.get("evidence_sections"),
                "evidence_sections",
                f"{prefix}.common",
                exact=REQUIRED_EVIDENCE_SECTIONS,
            )
        )
        errors.extend(
            _check_string_list(
                common.get("required_artifacts"),
                "required_artifacts",
                f"{prefix}.common",
                exact=REQUIRED_ARTIFACTS,
            )
        )
        for field, expected in (
            ("required_board_fields", REQUIRED_BOARD_FIELDS),
            ("required_firmware_fields", REQUIRED_FIRMWARE_FIELDS),
            ("required_memory_fields", REQUIRED_MEMORY_FIELDS),
            ("required_serial_fields", REQUIRED_SERIAL_FIELDS),
            ("required_boot_fields", REQUIRED_BOOT_FIELDS),
        ):
            errors.extend(
                _check_string_list(
                    common.get(field), field, f"{prefix}.common", exact=expected
                )
            )
        if (
            isinstance(common.get("serial_baud_rate"), bool)
            or common.get("serial_baud_rate") != SERIAL_BAUD_RATE
        ):
            errors.append(
                f"{prefix}.common.serial_baud_rate must be {SERIAL_BAUD_RATE}"
            )
        if common.get("serial_framing") != SERIAL_FRAMING:
            errors.append(f"{prefix}.common.serial_framing must be '{SERIAL_FRAMING}'")
        min_boots = common.get("minimum_cold_boots_for_qualification")
        if (
            isinstance(min_boots, bool)
            or not isinstance(min_boots, int)
            or min_boots < MIN_COLD_BOOTS_FOR_QUALIFICATION
        ):
            errors.append(
                f"{prefix}.common.minimum_cold_boots_for_qualification must be an "
                f"integer >= {MIN_COLD_BOOTS_FOR_QUALIFICATION}"
            )
        if common.get("emulated_qualifies_physical") is not False:
            errors.append(f"{prefix}.common.emulated_qualifies_physical must be false")

    architectures = data.get("architectures")
    if not isinstance(architectures, dict):
        errors.append(f"{prefix}: architectures must be an object")
        return errors
    if set(architectures) != set(VALID_ARCHITECTURES):
        errors.append(
            f"{prefix}: architectures must define exactly {list(VALID_ARCHITECTURES)}"
        )
    profile_ids: set[str] = set()
    for arch in VALID_ARCHITECTURES:
        profile = architectures.get(arch)
        if profile is None:
            continue
        arch_prefix = f"{prefix}.architectures.{arch}"
        if not isinstance(profile, dict):
            errors.append(f"{arch_prefix}: must be an object")
            continue
        expected_keys = {
            "profile_id",
            "firmware_models",
            "boot_handoffs",
            "serial_transports",
            "forbidden_serial_transports",
            "memory_page_size_bytes",
        }
        for key in sorted(set(profile) - expected_keys):
            errors.append(f"{arch_prefix}: unknown field '{key}'")
        for key in sorted(expected_keys - set(profile)):
            errors.append(f"{arch_prefix}: missing required field '{key}'")
        profile_id = profile.get("profile_id")
        if not _is_non_empty_str(profile_id):
            errors.append(f"{arch_prefix}.profile_id must be a non-empty string")
        elif profile_id in profile_ids:
            errors.append(f"{arch_prefix}.profile_id '{profile_id}' is not unique")
        else:
            profile_ids.add(profile_id)
        errors.extend(
            _check_string_list(
                profile.get("firmware_models"),
                "firmware_models",
                arch_prefix,
            )
        )
        errors.extend(
            _check_string_list(
                profile.get("forbidden_serial_transports"),
                "forbidden_serial_transports",
                arch_prefix,
                non_empty=False,
                unique=True,
            )
        )

        page_sizes = profile.get("memory_page_size_bytes")
        if (
            not isinstance(page_sizes, list)
            or not page_sizes
            or any(
                isinstance(size, bool)
                or not isinstance(size, int)
                or size < 4096
                or size & (size - 1) != 0
                for size in page_sizes
            )
            or len(set(page_sizes)) != len(page_sizes)
        ):
            errors.append(
                f"{arch_prefix}.memory_page_size_bytes must be unique powers of two >= 4096"
            )

        handoffs = profile.get("boot_handoffs")
        if not isinstance(handoffs, dict) or not handoffs:
            errors.append(f"{arch_prefix}.boot_handoffs must be a non-empty object")
        else:
            for name, binding in handoffs.items():
                if not isinstance(name, str) or not IDENTIFIER_RE.match(name):
                    errors.append(
                        f"{arch_prefix}.boot_handoffs: invalid handoff name {name!r}"
                    )
                    continue
                bprefix = f"{arch_prefix}.boot_handoffs.{name}"
                if not isinstance(binding, dict) or set(binding) != {
                    "enum_fields",
                    "positive_int_fields",
                }:
                    errors.append(
                        f"{bprefix}: must contain exactly enum_fields and positive_int_fields"
                    )
                    continue
                enum_fields = binding["enum_fields"]
                positive_ints = binding["positive_int_fields"]
                if not isinstance(enum_fields, dict) or not enum_fields:
                    errors.append(f"{bprefix}.enum_fields must be a non-empty object")
                else:
                    for field, values in enum_fields.items():
                        if not isinstance(field, str) or not IDENTIFIER_RE.match(field):
                            errors.append(
                                f"{bprefix}.enum_fields: invalid field name {field!r}"
                            )
                        elif (
                            not isinstance(values, list)
                            or not values
                            or not all(_is_non_empty_str(item) for item in values)
                            or len(set(values)) != len(values)
                        ):
                            errors.append(
                                f"{bprefix}.enum_fields.{field} must be a non-empty "
                                f"list of unique strings"
                            )
                if (
                    not isinstance(positive_ints, list)
                    or not all(_is_non_empty_str(item) for item in positive_ints)
                    or len(set(positive_ints)) != len(positive_ints)
                ):
                    errors.append(
                        f"{bprefix}.positive_int_fields must be a list of unique strings"
                    )
                elif isinstance(enum_fields, dict):
                    overlap = set(positive_ints) & set(enum_fields)
                    if overlap:
                        errors.append(
                            f"{bprefix}: fields cannot be both enum and positive int: "
                            f"{sorted(overlap)}"
                        )

        transports = profile.get("serial_transports")
        if not isinstance(transports, dict) or not transports:
            errors.append(f"{arch_prefix}.serial_transports must be a non-empty object")
        else:
            for name, transport in transports.items():
                if not isinstance(name, str) or not IDENTIFIER_RE.match(name):
                    errors.append(
                        f"{arch_prefix}.serial_transports: invalid transport name {name!r}"
                    )
                    continue
                tprefix = f"{arch_prefix}.serial_transports.{name}"
                if not isinstance(transport, dict) or set(transport) != {
                    "base_kind",
                    "base_pattern",
                }:
                    errors.append(
                        f"{tprefix}: must contain exactly base_kind and base_pattern"
                    )
                    continue
                if transport["base_kind"] not in {"io_port", "mmio"}:
                    errors.append(f"{tprefix}.base_kind must be 'io_port' or 'mmio'")
                pattern = transport["base_pattern"]
                if not _is_non_empty_str(pattern):
                    errors.append(f"{tprefix}.base_pattern must be a non-empty string")
                else:
                    try:
                        re.compile(pattern)
                    except re.error as exc:
                        errors.append(f"{tprefix}.base_pattern is invalid: {exc}")

    if errors:
        return errors

    try:
        return _validate_architecture_invariants(architectures)
    except (KeyError, TypeError) as exc:
        return [f"{prefix}: malformed interface contract: {exc}"]


def _validate_architecture_invariants(architectures: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    canonical_mmio_pattern = "^0x[0-9a-f]{8,16}$"
    canonical_io_port_pattern = "^0x[0-9a-f]{3,4}$"
    for arch in VALID_ARCHITECTURES:
        profile = architectures[arch]
        prefix = f"portable-interface.architectures.{arch}"
        transports = profile["serial_transports"]
        forbidden = profile["forbidden_serial_transports"]
        overlap = set(transports) & set(forbidden)
        if overlap:
            errors.append(
                f"{prefix}: transports cannot be both allowed and forbidden: "
                f"{sorted(overlap)}"
            )
        for name, transport in transports.items():
            base_kind = transport.get("base_kind")
            pattern = transport.get("base_pattern")
            expected_pattern = (
                canonical_mmio_pattern
                if base_kind == "mmio"
                else canonical_io_port_pattern
                if base_kind == "io_port"
                else None
            )
            if expected_pattern is not None and pattern != expected_pattern:
                errors.append(
                    f"{prefix}.serial_transports.{name}: base_pattern must be "
                    f"{expected_pattern!r} for base_kind '{base_kind}'"
                )
        handoffs = profile["boot_handoffs"]
        firmware = profile["firmware_models"]
        if arch == "x86_64":
            if "uefi_x86_64" not in firmware:
                errors.append(f"{prefix}: firmware_models must include 'uefi_x86_64'")
            for forbidden_model in ("uefi_aarch64", "device_tree_aarch64"):
                if forbidden_model in firmware:
                    errors.append(
                        f"{prefix}: firmware_models must not include AArch64 model "
                        f"'{forbidden_model}'"
                    )
            if "uefi_x86_64_handoff" not in handoffs:
                errors.append(
                    f"{prefix}: boot_handoffs must include 'uefi_x86_64_handoff'"
                )
            for forbidden_handoff in (
                "uefi_aarch64_handoff",
                "device_tree_psci_handoff",
            ):
                if forbidden_handoff in handoffs:
                    errors.append(
                        f"{prefix}: boot_handoffs must not include AArch64 handoff "
                        f"'{forbidden_handoff}'"
                    )
            x86_binding = handoffs.get("uefi_x86_64_handoff")
            if isinstance(x86_binding, dict):
                x86_enum_fields = x86_binding.get("enum_fields", {})
                for field, allowed in (
                    ("exit_mode", {"long_mode"}),
                    ("uefi_handoff_status", {"accepted"}),
                ):
                    values = x86_enum_fields.get(field)
                    if not isinstance(values, list) or set(values) != allowed:
                        errors.append(
                            f"{prefix}.boot_handoffs.uefi_x86_64_handoff.enum_fields."
                            f"{field} must be exactly {sorted(allowed)}"
                        )
            io_uart = transports.get("io_16550")
            if not isinstance(io_uart, dict) or io_uart.get("base_kind") != "io_port":
                errors.append(
                    f"{prefix}: serial_transports must include io_16550 with base_kind io_port"
                )
            for required_transport in ("mmio_16550", "amt_sol"):
                if required_transport not in transports:
                    errors.append(
                        f"{prefix}: serial_transports must include "
                        f"'{required_transport}'"
                    )
            for name, expected_kind in (
                ("io_16550", "io_port"),
                ("amt_sol", "io_port"),
                ("mmio_16550", "mmio"),
            ):
                transport = transports.get(name)
                if isinstance(transport, dict) and transport.get("base_kind") != expected_kind:
                    errors.append(
                        f"{prefix}.serial_transports.{name}: base_kind must be "
                        f"'{expected_kind}'"
                    )
            if "io_16550" in forbidden:
                errors.append(f"{prefix}: io_16550 cannot be forbidden on x86_64")
            if "mmio_pl011" in transports:
                errors.append(
                    f"{prefix}: serial_transports must not include mmio_pl011 on x86_64"
                )
            if "mmio_pl011" not in forbidden:
                errors.append(
                    f"{prefix}: forbidden_serial_transports must include 'mmio_pl011'"
                )
            if 4096 not in profile["memory_page_size_bytes"]:
                errors.append(f"{prefix}: memory_page_size_bytes must include 4096")
        else:
            for required_model in ("uefi_aarch64", "device_tree_aarch64"):
                if required_model not in firmware:
                    errors.append(
                        f"{prefix}: firmware_models must include '{required_model}'"
                    )
            if "uefi_x86_64" in firmware:
                errors.append(
                    f"{prefix}: firmware_models must not include x86_64 model "
                    f"'uefi_x86_64'"
                )
            for required_handoff in (
                "uefi_aarch64_handoff",
                "device_tree_psci_handoff",
            ):
                if required_handoff not in handoffs:
                    errors.append(
                        f"{prefix}: boot_handoffs must include '{required_handoff}'"
                    )
            if "uefi_x86_64_handoff" in handoffs:
                errors.append(
                    f"{prefix}: boot_handoffs must not include x86_64 handoff "
                    f"'uefi_x86_64_handoff'"
                )
            for name, transport in transports.items():
                if (
                    not isinstance(transport, dict)
                    or transport.get("base_kind") != "mmio"
                ):
                    errors.append(
                        f"{prefix}: serial transport '{name}' must be MMIO-only on aarch64"
                    )
            for required_transport in ("mmio_16550", "mmio_pl011"):
                if required_transport not in transports:
                    errors.append(
                        f"{prefix}: serial_transports must include '{required_transport}'"
                    )
            for forbidden_transport in ("io_16550", "amt_sol"):
                if forbidden_transport not in forbidden:
                    errors.append(
                        f"{prefix}: forbidden_serial_transports must include "
                        f"'{forbidden_transport}'"
                    )
            if 4096 not in profile["memory_page_size_bytes"]:
                errors.append(f"{prefix}: memory_page_size_bytes must include 4096")
            for name, binding in handoffs.items():
                if not isinstance(binding, dict):
                    continue
                enum_fields = binding.get("enum_fields", {})
                expected_domains = {
                    "exception_level": {"EL1", "EL2"},
                    "psci_conduit": {"smc", "hvc"},
                    "gic_version": {"gicv2", "gicv3", "gicv4"},
                }
                for required_enum, allowed_values in expected_domains.items():
                    if required_enum not in enum_fields:
                        errors.append(
                            f"{prefix}.boot_handoffs.{name}: enum_fields must include "
                            f"'{required_enum}'"
                        )
                    else:
                        values = enum_fields[required_enum]
                        if not isinstance(values, list) or set(values) != allowed_values:
                            errors.append(
                                f"{prefix}.boot_handoffs.{name}.enum_fields."
                                f"{required_enum} must be exactly "
                                f"{sorted(allowed_values)}"
                            )
                if "timer_frequency_hz" not in binding.get("positive_int_fields", []):
                    errors.append(
                        f"{prefix}.boot_handoffs.{name}: positive_int_fields must "
                        f"include 'timer_frequency_hz'"
                    )
    return errors


def _compile_interface(data: dict[str, Any]) -> PortableBoardInterface:
    common = data["common"]
    architectures: dict[str, ArchitectureProfile] = {}
    for arch in VALID_ARCHITECTURES:
        raw = data["architectures"][arch]
        handoffs = {
            name: HandoffBinding(
                enum_fields={
                    field: tuple(values)
                    for field, values in sorted(binding["enum_fields"].items())
                },
                positive_int_fields=tuple(binding["positive_int_fields"]),
            )
            for name, binding in sorted(raw["boot_handoffs"].items())
        }
        transports = {
            name: SerialTransport(
                name=name,
                base_kind=transport["base_kind"],
                base_pattern=transport["base_pattern"],
            )
            for name, transport in sorted(raw["serial_transports"].items())
        }
        architectures[arch] = ArchitectureProfile(
            architecture=arch,
            profile_id=raw["profile_id"],
            firmware_models=tuple(raw["firmware_models"]),
            boot_handoffs=handoffs,
            serial_transports=transports,
            forbidden_serial_transports=tuple(raw["forbidden_serial_transports"]),
            memory_page_size_bytes=tuple(
                int(size) for size in raw["memory_page_size_bytes"]
            ),
        )
    return PortableBoardInterface(
        interface_id=data["interface_id"],
        task_id=data["task_id"],
        description=data["description"],
        evidence_sections=tuple(common["evidence_sections"]),
        required_artifacts=tuple(common["required_artifacts"]),
        required_board_fields=tuple(common["required_board_fields"]),
        required_firmware_fields=tuple(common["required_firmware_fields"]),
        required_memory_fields=tuple(common["required_memory_fields"]),
        required_serial_fields=tuple(common["required_serial_fields"]),
        required_boot_fields=tuple(common["required_boot_fields"]),
        serial_baud_rate=int(common["serial_baud_rate"]),
        serial_framing=str(common["serial_framing"]),
        minimum_cold_boots_for_qualification=int(
            common["minimum_cold_boots_for_qualification"]
        ),
        architectures=architectures,
    )


def load_interface(path: Path) -> tuple[PortableBoardInterface | None, list[str]]:
    label = str(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, [f"portable-interface: failed to read {label}: {exc}"]
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, [f"portable-interface: invalid JSON in {label}: {exc}"]
    errors = validate_interface_document(data)
    if errors:
        return None, errors
    try:
        return _compile_interface(data), []
    except (KeyError, TypeError, ValueError) as exc:
        return None, [f"portable-interface: failed to compile contract: {exc}"]


def project_board_candidate(board: dict[str, Any]) -> dict[str, Any]:
    """Project a platform/boards candidate matrix into the portable board form."""

    if not isinstance(board, dict):
        raise InterfaceContractError("board candidate must be an object")
    board_identity = board.get("board_identity", {})
    if not isinstance(board_identity, dict):
        board_identity = {}
    peripherals = board.get("peripherals", [])
    status_counts: dict[str, int] = {}
    gap_count = 0
    if isinstance(peripherals, list):
        for peripheral in peripherals:
            if not isinstance(peripheral, dict):
                continue
            status = peripheral.get("status")
            if isinstance(status, str):
                status_counts[status] = status_counts.get(status, 0) + 1
            gaps = peripheral.get("documentation_gaps", [])
            if isinstance(gaps, list):
                gap_count += len(gaps)
    kind = board.get("kind")
    qualification_status = board.get("qualification_status")
    return {
        "board_id": board.get("board_id"),
        "name": board.get("name"),
        "architecture": board.get("architecture"),
        "kind": kind,
        "qualification_status": qualification_status,
        "manufacturer": board_identity.get("manufacturer"),
        "model": board_identity.get("model"),
        "device_status_counts": dict(sorted(status_counts.items())),
        "documentation_gap_count": gap_count,
        "physical_candidate": kind == "physical_workstation",
        "emulated_reference": kind == "emulated_vm",
        "emulated_only": qualification_status == "emulated_only",
        "qualifies_physical": False,
    }


def main(argv: list[str] | None = None) -> int:
    """Print the validated portable board interface summary as deterministic JSON."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--interface",
        type=Path,
        default=Path(__file__).resolve().parent
        / "interfaces"
        / "portable_board_interface.json",
        help="Path to the portable board interface contract.",
    )
    args = parser.parse_args(argv)
    interface, errors = load_interface(args.interface)
    if errors or interface is None:
        for error in errors:
            print(error)
        return 1
    print(json.dumps(interface.summary(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
