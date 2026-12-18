#!/usr/bin/env python3
"""Validate drivers/npu/capability-matrix.json against platform/boards and honesty rules."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import NoReturn

ALLOWED_QUALIFICATIONS = {"simulation_only", "pending_physical_probe", "unsupported"}
ALLOWED_CAPABILITY_STATUSES = {"simulated_supported", "pending_physical_probe", "unsupported"}
REQUIRED_CAPABILITIES = [
    "discovery_identity",
    "firmware_handshake",
    "model_loading",
    "supported_ops",
    "memory_isolation",
    "teardown",
    "telemetry",
    "reset",
]


def fail(message: str) -> NoReturn:
    raise SystemExit(f"NPU_CAPABILITY_MATRIX status=fail error={message}")


def load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"missing_file:{path}")
    except json.JSONDecodeError as error:
        fail(f"invalid_json:{path}:{error.msg}")


def main(argv: list[str]) -> int:
    if argv not in ([], ["--check"]):
        fail("usage: check_capability_matrix.py [--check]")

    repo_root = Path(__file__).resolve().parents[3]
    matrix_path = repo_root / "drivers" / "npu" / "capability-matrix.json"
    boards_root = repo_root / "platform" / "boards"
    registry = load_json(boards_root / "registry.json")
    matrix = load_json(matrix_path)

    if matrix.get("schema_version") != 1:
        fail("matrix_schema_version")
    if matrix.get("task_id") != "NPROBE":
        fail("matrix_task_id")
    if matrix.get("qualification_task") != "NPU":
        fail("matrix_qualification_task")
    if matrix.get("physical_qualification") != "blocked":
        fail("physical_qualification_not_blocked")

    blocker_codes = {blocker.get("code") for blocker in matrix.get("physical_blockers", [])}
    if "no_physical_npu_attached" not in blocker_codes:
        fail("missing_no_physical_npu_attached_blocker")
    if "physical_qualification_requires_npu_task" not in blocker_codes:
        fail("missing_npu_task_blocker")

    fixture = matrix.get("simulation_fixture", {})
    if fixture.get("label") != "software_simulation_only":
        fail("simulation_label")
    if fixture.get("qualifies_hardware") is not False:
        fail("simulation_claims_hardware_qualification")
    if fixture.get("qualification") != "simulation_only":
        fail("simulation_qualification")
    if fixture.get("physical_qualification") != "blocked":
        fail("simulation_physical_qualification")
    if len(fixture.get("supported_ops", [])) != 4:
        fail("simulation_supported_ops")

    candidates = matrix.get("candidates", [])
    board_entries = registry.get("boards", [])
    if len(candidates) != len(board_entries):
        fail("candidate_count_mismatch")
    if len(candidates) != 3:
        fail("expected_three_reference_boards")

    seen_boards: set[str] = set()
    for entry in board_entries:
        board_id = entry["id"]
        board = load_json(boards_root / entry["path"])
        if board.get("board_id") != board_id:
            fail(f"board_id_mismatch:{board_id}")
        npu_peripherals = [
            peripheral
            for peripheral in board.get("peripherals", [])
            if peripheral.get("subsystem") == "npu"
        ]
        if len(npu_peripherals) != 1:
            fail(f"npu_peripheral_count:{board_id}")
        peripheral = npu_peripherals[0]
        if peripheral.get("driver_target_task") != "NPROBE":
            fail(f"driver_target_task:{board_id}")

        matches = [candidate for candidate in candidates if candidate.get("board_id") == board_id]
        if len(matches) != 1:
            fail(f"matrix_candidate_count:{board_id}")
        candidate = matches[0]
        seen_boards.add(board_id)

        expected_source = f"platform/boards/{entry['path']}"
        if candidate.get("board_source") != expected_source:
            fail(f"board_source:{board_id}")
        if candidate.get("platform_kind") != board.get("kind"):
            fail(f"platform_kind:{board_id}")
        if candidate.get("name") != peripheral.get("name"):
            fail(f"name_mismatch:{board_id}")

        identity = peripheral.get("identity", {})
        for matrix_field, identity_field in (
            ("pci_vendor_id", "vendor_id"),
            ("pci_device_id", "device_id"),
            ("pci_subsystem_id", "subsystem_id"),
            ("pci_revision", "revision"),
        ):
            if candidate.get(matrix_field) != identity.get(identity_field):
                fail(f"{matrix_field}_mismatch:{board_id}")
        if candidate.get("identity_status") != identity.get("identity_status"):
            fail(f"identity_status_mismatch:{board_id}")
        if candidate.get("isolation_model") != peripheral.get("isolation_model"):
            fail(f"isolation_model_mismatch:{board_id}")
        if candidate.get("reset_capability") != peripheral.get("reset_capability"):
            fail(f"reset_capability_mismatch:{board_id}")
        if candidate.get("documentation_gaps") != peripheral.get("documentation_gaps"):
            fail(f"documentation_gaps_mismatch:{board_id}")

        qualification = candidate.get("qualification")
        if qualification not in ALLOWED_QUALIFICATIONS - {"simulation_only"}:
            fail(f"bad_candidate_qualification:{board_id}:{qualification}")
        capabilities = candidate.get("capabilities", [])
        if [entry.get("capability") for entry in capabilities] != REQUIRED_CAPABILITIES:
            fail(f"capability_dimensions:{board_id}")
        if any(
            entry.get("status") not in ALLOWED_CAPABILITY_STATUSES - {"simulated_supported"}
            for entry in capabilities
        ):
            fail(f"candidate_capability_status:{board_id}")
        blocker_codes = {blocker.get("code") for blocker in candidate.get("blockers", [])}
        if "physical_qualification_requires_npu_task" not in blocker_codes:
            fail(f"candidate_missing_npu_task_blocker:{board_id}")

        board_kind = board.get("kind")
        if board_kind == "physical_workstation":
            if qualification != "pending_physical_probe":
                fail(f"physical_candidate_qualification:{board_id}")
            if any(entry.get("status") != "pending_physical_probe" for entry in capabilities):
                fail(f"physical_candidate_capability_status:{board_id}")
            for required_code in (
                "physical_hardware_unavailable",
                "pci_identity_pending_physical_probe",
                "firmware_unverified",
                "isolation_unverified",
                "telemetry_and_reset_unverified",
            ):
                if required_code not in blocker_codes:
                    fail(f"missing_blocker:{board_id}:{required_code}")
        elif board_kind == "emulated_vm":
            if qualification != "unsupported":
                fail(f"emulated_candidate_qualification:{board_id}")
            if any(entry.get("status") != "unsupported" for entry in capabilities):
                fail(f"emulated_capability_status:{board_id}")
            for required_code in (
                "no_physical_npu_in_qemu_q35",
                "emulated_vm_not_qualification_eligible",
            ):
                if required_code not in blocker_codes:
                    fail(f"missing_blocker:{board_id}:{required_code}")
        else:
            fail(f"unexpected_board_kind:{board_id}:{board_kind}")

    if seen_boards != {entry["id"] for entry in board_entries}:
        fail("unmatched_boards")

    raw_text = matrix_path.read_text(encoding="utf-8")
    if '"qualified"' in raw_text:
        fail("matrix_contains_qualified_claim")

    print(
        "NPU_CAPABILITY_MATRIX status=ok candidates="
        f"{len(candidates)} physical_qualification=blocked simulation_only=1"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
