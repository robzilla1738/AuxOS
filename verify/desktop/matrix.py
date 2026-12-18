"""DESK daily-driver qualification matrix and physical-evidence honesty rule.

All device rows in this environment are explicitly BLOCKED: no physical
hardware is attached.  The matrix still models the complete daily-driver
configuration so a future physical run can populate the same rows; only
physical evidence can make those rows pass and only a complete successful
configuration can claim daily-driver support.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

SCHEMA_VERSION = 1
TASK_ID = "DESK"
CONFIGURATION_ID = "auxos-daily-driver-ref-1"

REQUIRED_WORKFLOW_IDS = (
    "browser",
    "conferencing",
    "external_display",
    "removable_media",
    "multi_user_switching",
    "accessibility",
    "backup",
    "offline_recovery",
)

PHYSICAL_DEVICES: tuple[dict[str, Any], ...] = (
    {
        "id": "wifi",
        "name": "Real Wi-Fi radio: link loss, rejoin, and resume",
        "blocker": (
            "no physical Wi-Fi/Bluetooth radio hardware and drivers/radio is "
            "absent; RADIO physical qualification is blocked"
        ),
    },
    {
        "id": "audio",
        "name": "Real audio output/microphone during conferencing load",
        "blocker": (
            "no physical audio devices; MEDIA drill is status=pass_simulated "
            "with physical_media=blocked"
        ),
    },
    {
        "id": "camera",
        "name": "Real camera capture with trusted recording indicator",
        "blocker": (
            "no physical camera device; MEDIA drill is status=pass_simulated "
            "with physical_media=blocked"
        ),
    },
    {
        "id": "resume",
        "name": "Physical suspend and wake resume preserving sessions and edits",
        "blocker": (
            "no physical AuxOS target; POWER drill is status=pass_simulated "
            "with physical_suspend=blocked physical_hardware=absent"
        ),
    },
    {
        "id": "display_reconnect",
        "name": "Physical external display hotplug and reconnect",
        "blocker": (
            "no physical external display or qualified GPU driver; RENDER "
            "physical acceleration is blocked"
        ),
    },
    {
        "id": "removable_media",
        "name": "Real removable media attach, mount, and safe removal",
        "blocker": "no physical removable media device or block driver attached",
    },
    {
        "id": "restored_files",
        "name": "Real restored files verified after backup and offline recovery",
        "blocker": (
            "no physical storage target; RECOVER and STORE evidence is seeded "
            "software simulation only"
        ),
    },
)

REQUIRED_PHYSICAL_IDS: tuple[str, ...] = tuple(
    device["id"] for device in PHYSICAL_DEVICES
)

SOFTWARE_PROBES: tuple[dict[str, Any], ...] = (
    {
        "id": "SHELL",
        "task": "SHELL",
        "path": "ui/shell",
        "kind": "cargo",
        "command": (
            "cargo",
            "+stable",
            "test",
            "--offline",
            "--locked",
            "-p",
            "auxos-shell",
            "--test",
            "shell_contract",
            "--",
            "--nocapture",
        ),
        "marker": "SHELL_DRILL",
        "accepted_statuses": ("pass",),
        "required_fields": {
            "keyboard_workflow": "1",
            "ime": "1",
            "scaling": "1",
            "bidi": "1",
            "screen_reader": "1",
            "reduced_motion": "1",
            "persistence_restart": "1",
        },
        "scope": "software_headless",
    },
    {
        "id": "ACCESS",
        "task": "ACCESS",
        "path": "ui/accessibility",
        "kind": "cargo",
        "command": (
            "cargo",
            "+stable",
            "test",
            "--offline",
            "--locked",
            "-p",
            "auxos-accessibility",
            "--test",
            "access_contract",
            "--",
            "--nocapture",
        ),
        "marker": "ACCESS_DRILL",
        "accepted_statuses": ("pass",),
        "required_fields": {
            "keyboard_spoken": "1",
            "protected_confirmation": "1",
            "scale": "1",
            "rtl": "1",
            "reduced_motion": "1",
            "screen_reader": "1",
            "live_announcements": "1",
            "magnification": "1",
            "contrast": "1",
            "input_methods": "1",
            "alternative_controls": "1",
            "semantic_navigation": "1",
            "tree_validation": "1",
        },
        "scope": "software_headless",
    },
    {
        "id": "VIEWS",
        "task": "VIEWS",
        "path": "ui/generated",
        "kind": "cargo",
        "command": (
            "cargo",
            "+stable",
            "test",
            "--offline",
            "--locked",
            "-p",
            "auxos-generated-ui",
            "--test",
            "views_contract",
            "--",
            "--nocapture",
        ),
        "marker": "VIEWS_DRILL",
        "accepted_statuses": ("pass",),
        "required_fields": {
            "action_identity": "1",
            "actions_declared_only": "1",
            "accessibility": "1",
            "edits_preserved": "1",
            "protected_approval": "denied",
            "fallback_editor": "1",
        },
        "scope": "software_headless",
    },
    {
        "id": "COMPAT",
        "task": "COMPAT",
        "path": "runtime/guests",
        "kind": "cargo",
        "command": (
            "cargo",
            "+stable",
            "test",
            "--offline",
            "--locked",
            "-p",
            "auxos-guests-runtime",
            "--test",
            "compat_contract",
            "--",
            "--nocapture",
        ),
        "marker": "COMPAT_DRILL",
        "accepted_statuses": ("pass",),
        "required_fields": {
            "web_workflow": "1",
            "legacy_tool": "1",
            "revoke_fail_closed": "1",
            "restart_native_intact": "1",
            "isolated": "1",
        },
        "scope": "software_headless",
    },
    {
        "id": "MEDIA",
        "task": "MEDIA",
        "path": "services/media",
        "kind": "cargo",
        "command": (
            "cargo",
            "+stable",
            "test",
            "--offline",
            "--locked",
            "-p",
            "auxos-media-service",
            "--test",
            "media_drill",
            "--",
            "--nocapture",
        ),
        "marker": "MEDIA_DRILL",
        "accepted_statuses": ("pass_simulated",),
        "required_fields": {
            "physical_media": "blocked",
            "muted_input": "1",
            "capture_denial": "1",
            "visible_recording_state": "1",
            "stop_on_revocation": "1",
        },
        "scope": "software_simulated",
    },
    {
        "id": "POWER",
        "task": "POWER",
        "path": "platform/power",
        "kind": "cargo",
        "command": (
            "cargo",
            "+stable",
            "test",
            "--offline",
            "--locked",
            "-p",
            "auxos-power-service",
            "--test",
            "power_contract",
            "--",
            "--nocapture",
        ),
        "marker": "POWER_DRILL",
        "accepted_statuses": ("pass_simulated",),
        "required_fields": {
            "physical_suspend": "blocked",
            "physical_hardware": "absent",
            "sessions_locked_on_resume": "100",
            "lost_input_devices": "0",
            "corrupt_mounts": "0",
            "revived_grants": "0",
        },
        "scope": "software_simulated",
    },
    {
        "id": "RECOVER",
        "task": "RECOVER",
        "path": "verify/recovery",
        "kind": "python_script",
        "command": ("python3", "-B", "verify/recovery/drill.py"),
        "marker": "RECOVER_DRILL",
        "accepted_statuses": ("pass_seeded_software",),
        "required_fields": {
            "lost_acknowledged_writes": "0",
            "partial_roots": "0",
            "unbootable_slot_pairs": "0",
            "rejected_updates_activated": "0",
            "physical_power_interruption": "blocked",
        },
        "scope": "software_seeded",
    },
    {
        "id": "STORE",
        "task": "STORE",
        "path": "services/storage",
        "kind": "cargo",
        "command": (
            "cargo",
            "+stable",
            "test",
            "--offline",
            "--locked",
            "-p",
            "auxos-storage-service",
            "--test",
            "storage_recovery",
            "--",
            "--nocapture",
        ),
        "marker": "STORE_DRILL",
        "accepted_statuses": ("pass",),
        "required_fields": {
            "crash_plans": "4",
            "crash_cases": "4",
            "export_restore": "1",
            "stable_ids": "1",
            "atomic_rename": "1",
            "branch_clone": "1",
            "snapshot_restore": "1",
            "domain_isolation": "1",
            "schema_validation": "1",
            "encrypted_chunks": "1",
        },
        "scope": "software_headless",
    },
)

WORKFLOWS: tuple[dict[str, Any], ...] = (
    {
        "id": "browser",
        "name": "Browser workflow",
        "software_probes": ("SHELL", "ACCESS", "VIEWS", "COMPAT", "STORE"),
        "physical_requirements": ("wifi", "display_reconnect"),
        "acceptance": (
            "Isolated browser guest web workflow, shell navigation, accessible "
            "generated view, and stored profile on real Wi-Fi and display."
        ),
    },
    {
        "id": "conferencing",
        "name": "Conferencing workflow",
        "software_probes": ("MEDIA", "ACCESS", "SHELL", "COMPAT"),
        "physical_requirements": (
            "wifi",
            "audio",
            "camera",
            "resume",
            "display_reconnect",
        ),
        "acceptance": (
            "Test call under inference load with muted input, capture denial, "
            "recording indicator, revocation stop, and real A/V devices."
        ),
    },
    {
        "id": "external_display",
        "name": "External display workflow",
        "software_probes": ("SHELL", "VIEWS", "ACCESS"),
        "physical_requirements": ("display_reconnect", "resume"),
        "acceptance": (
            "External display hotplug, reconnect, layout/focus preservation, "
            "and resume on physical hardware."
        ),
    },
    {
        "id": "removable_media",
        "name": "Removable media workflow",
        "software_probes": ("STORE", "RECOVER", "SHELL"),
        "physical_requirements": ("removable_media", "restored_files"),
        "acceptance": (
            "Attach, browse, export/restore, and safely remove real removable "
            "media without torn roots or lost files."
        ),
    },
    {
        "id": "multi_user_switching",
        "name": "Multi-user switching workflow",
        "software_probes": ("SHELL", "ACCESS", "POWER", "STORE"),
        "physical_requirements": ("resume", "audio"),
        "acceptance": (
            "Switch accounts with locked session restore, per-user store and "
            "audio isolation across real suspend/wake."
        ),
    },
    {
        "id": "accessibility",
        "name": "Accessibility workflow",
        "software_probes": ("ACCESS", "SHELL", "VIEWS", "MEDIA"),
        "physical_requirements": ("audio",),
        "acceptance": (
            "Keyboard/spoken workflow at variable scale, RTL, reduced motion, "
            "and screen-reader spoken output on real audio."
        ),
    },
    {
        "id": "backup",
        "name": "Backup workflow",
        "software_probes": ("STORE", "RECOVER"),
        "physical_requirements": ("restored_files",),
        "acceptance": (
            "Export backup and restore verified file contents on real storage "
            "after interrupted writes."
        ),
    },
    {
        "id": "offline_recovery",
        "name": "Offline recovery workflow",
        "software_probes": ("RECOVER", "STORE", "POWER", "SHELL"),
        "physical_requirements": ("restored_files", "resume"),
        "acceptance": (
            "Offline boot/recovery after interruption restores files and shell "
            "workspaces on physical hardware."
        ),
    },
)


class HonestyError(ValueError):
    """Raised when a report claims daily-driver support without physical evidence."""


def default_device_rows() -> list[dict[str, Any]]:
    """Return the explicit blocked physical rows for this hardware-free run."""
    return normalize_device_rows(default_blocked_rows())


def physical_row_problem(row: dict[str, Any] | None) -> str | None:
    """Return why a physical row cannot count as passed, or None when valid."""
    if row is None:
        return "missing"
    status = row.get("status")
    if status == "blocked":
        return "blocked"
    if status == "fail":
        return "fail"
    if status != "pass":
        return f"invalid_status:{status}"
    if row.get("evidence_kind") != "physical":
        return "non_physical_evidence"
    if row.get("real_device") is not True:
        return "not_real_device"
    if not isinstance(row.get("device_id"), str) or not row["device_id"].strip():
        return "missing_device_id"
    if not isinstance(row.get("evidence_ref"), str) or not row["evidence_ref"].strip():
        return "missing_evidence_ref"
    return None


def _effective_problem(row: dict[str, Any] | None) -> str | None:
    if row is None:
        return "missing"
    problem = physical_row_problem(row)
    if problem == "blocked":
        recorded = row.get("evidence_problem")
        if isinstance(recorded, str) and recorded not in ("", "blocked"):
            return recorded
    return problem


def _physical_reason(device_id: str, problem: str) -> str:
    if problem == "missing":
        return f"missing_physical_row:{device_id}"
    if problem == "blocked":
        return f"physical_blocked:{device_id}"
    if problem == "fail":
        return f"physical_failed:{device_id}"
    return f"physical_evidence_rejected:{device_id}:{problem}"


def normalize_device_rows(device_rows: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Validate supplied physical rows and return all required rows in matrix order.

    A row claiming pass without complete physical evidence is downgraded to
    blocked with ``evidence_problem`` recorded, so a software result can never
    be rendered as a physical pass.
    """
    source = default_blocked_rows() if device_rows is None else device_rows
    by_id: dict[str, dict[str, Any]] = {}
    for item in source:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            by_id[item["id"]] = item
    normalized: list[dict[str, Any]] = []
    for device in PHYSICAL_DEVICES:
        provided = by_id.get(device["id"])
        blocker = device["blocker"]
        if provided is None:
            normalized.append(
                {
                    "id": device["id"],
                    "name": device["name"],
                    "kind": "physical",
                    "required": True,
                    "status": "blocked",
                    "evidence_kind": "none",
                    "real_device": False,
                    "device_id": None,
                    "evidence_ref": None,
                    "hardware_present": False,
                    "blocker": "missing physical device row",
                    "evidence_problem": "missing",
                }
            )
            continue
        status = provided.get("status", "blocked")
        evidence_kind = provided.get("evidence_kind", "none")
        real_device = provided.get("real_device", False)
        device_id = provided.get("device_id")
        evidence_ref = provided.get("evidence_ref")
        hardware_present = provided.get("hardware_present", False)
        provided_blocker = provided.get("blocker")
        if isinstance(provided_blocker, str):
            blocker = provided_blocker
        problem = physical_row_problem(provided)
        if status == "pass" and problem is None:
            row_status = "pass"
            row_blocker = provided_blocker if provided_blocker is not None else None
            if hardware_present is not True:
                hardware_present = True
        elif problem == "fail":
            row_status = "fail"
            row_blocker = blocker
            hardware_present = bool(hardware_present)
        else:
            row_status = "blocked"
            row_blocker = blocker
            if problem != "blocked":
                row_blocker = f"physical evidence rejected: {problem}"
            hardware_present = False if problem != "blocked" else bool(hardware_present)
        normalized.append(
            {
                "id": device["id"],
                "name": device["name"],
                "kind": "physical",
                "required": True,
                "status": row_status,
                "evidence_kind": evidence_kind,
                "real_device": real_device,
                "device_id": device_id,
                "evidence_ref": evidence_ref,
                "hardware_present": hardware_present,
                "blocker": row_blocker,
                "evidence_problem": problem,
            }
        )
    return normalized


def default_blocked_rows() -> list[dict[str, Any]]:
    return [
        {
            "id": device["id"],
            "status": "blocked",
            "evidence_kind": "none",
            "real_device": False,
            "device_id": None,
            "evidence_ref": None,
            "hardware_present": False,
            "blocker": device["blocker"],
        }
        for device in PHYSICAL_DEVICES
    ]


def evaluate_daily_driver_claim(
    device_rows: list[dict[str, Any]],
    workflow_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate whether rows support a daily-driver claim; any gap rejects it."""
    devices_by_id: dict[str, dict[str, Any]] = {}
    for row in device_rows:
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            devices_by_id[row["id"]] = row
    workflows_by_id: dict[str, dict[str, Any]] = {}
    for row in workflow_rows:
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            workflows_by_id[row["id"]] = row

    reasons: list[str] = []
    counts = {"passed": 0, "failed": 0, "blocked": 0, "missing": 0, "invalid": 0}
    for device_id in REQUIRED_PHYSICAL_IDS:
        row = devices_by_id.get(device_id)
        problem = _effective_problem(row)
        if problem is None:
            counts["passed"] += 1
            continue
        if problem == "fail":
            counts["failed"] += 1
        elif problem == "blocked":
            counts["blocked"] += 1
        elif problem == "missing":
            counts["missing"] += 1
        else:
            counts["invalid"] += 1
        reasons.append(_physical_reason(device_id, problem))

    for workflow_id in REQUIRED_WORKFLOW_IDS:
        row = workflows_by_id.get(workflow_id)
        if row is None:
            reasons.append(f"missing_workflow:{workflow_id}")
            continue
        status = row.get("status")
        if status != "pass":
            reasons.append(f"workflow_not_pass:{workflow_id}:{status}")
            continue
        if row.get("software_status") != "pass" or row.get("physical_status") != "pass":
            reasons.append(f"workflow_inconsistent:{workflow_id}")

    claimable = not reasons
    return {
        "claimable": claimable,
        "decision": "supported" if claimable else "rejected",
        "physical_daily_driver": "supported" if claimable else "blocked",
        "reasons": reasons,
        "physical_rows_required": len(REQUIRED_PHYSICAL_IDS),
        "physical_rows_passed": counts["passed"],
        "physical_rows_failed": counts["failed"],
        "physical_rows_blocked": counts["blocked"],
        "physical_rows_missing": counts["missing"],
        "physical_rows_invalid_evidence": counts["invalid"],
        "workflows_required": len(REQUIRED_WORKFLOW_IDS),
    }


def _counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"pass": 0, "fail": 0, "blocked": 0}
    for row in rows:
        status = row.get("status")
        if status in counts:
            counts[status] += 1
    return counts


def _software_row(spec: dict[str, Any], result: dict[str, Any] | None) -> dict[str, Any]:
    result = result if isinstance(result, dict) else {}
    if result.get("status") == "pass":
        status = "pass"
        reason = None
    else:
        status = "fail"
        reason = result.get("reason") or "missing_probe_result"
    return {
        "id": spec["id"],
        "task": spec["task"],
        "path": spec["path"],
        "scope": result.get("scope", spec["scope"]),
        "simulated": result.get("scope", spec["scope"]) == "software_simulated",
        "command": result.get(
            "command", " ".join(str(part) for part in spec["command"])
        ),
        "marker": spec["marker"],
        "marker_status": result.get("marker_status"),
        "fields": result.get("fields", {}),
        "exit_code": result.get("exit_code"),
        "status": status,
        "reason": reason,
    }


def _physical_view(row: dict[str, Any] | None) -> tuple[str, str | None]:
    problem = _effective_problem(row)
    if problem is None:
        return "pass", None
    if problem == "fail":
        return "fail", problem
    return "blocked", problem


def _build_workflow_rows(
    software_rows: list[dict[str, Any]],
    device_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    software_by_id = {row["id"]: row for row in software_rows}
    devices_by_id = {row["id"]: row for row in device_rows}
    rows: list[dict[str, Any]] = []
    for workflow in WORKFLOWS:
        software = []
        reasons: list[str] = []
        for probe_id in workflow["software_probes"]:
            probe_row = software_by_id.get(probe_id)
            probe_status = probe_row["status"] if probe_row else "fail"
            software.append({"id": probe_id, "status": probe_status})
            if probe_status != "pass":
                reasons.append(f"software_fail:{probe_id}")
        physical = []
        for device_id in workflow["physical_requirements"]:
            device_row = devices_by_id.get(device_id)
            view_status, problem = _physical_view(device_row)
            physical.append(
                {
                    "id": device_id,
                    "status": view_status,
                    "evidence_problem": problem,
                    "blocker": device_row.get("blocker") if device_row else "missing physical row",
                }
            )
            if view_status == "fail":
                reasons.append(f"physical_failed:{device_id}")
            elif view_status == "blocked":
                if problem == "blocked":
                    reasons.append(f"physical_blocked:{device_id}")
                elif problem == "missing":
                    reasons.append(f"physical_missing:{device_id}")
                else:
                    reasons.append(f"physical_evidence_rejected:{device_id}:{problem}")
        software_status = (
            "pass" if all(item["status"] == "pass" for item in software) else "fail"
        )
        if any(item["status"] == "fail" for item in physical):
            physical_status = "fail"
        elif any(item["status"] != "pass" for item in physical):
            physical_status = "blocked"
        else:
            physical_status = "pass"
        if software_status == "fail" or physical_status == "fail":
            status = "fail"
        elif physical_status == "blocked":
            status = "blocked"
        else:
            status = "pass"
        rows.append(
            {
                "id": workflow["id"],
                "name": workflow["name"],
                "status": status,
                "software_status": software_status,
                "physical_status": physical_status,
                "software_probes": software,
                "physical_requirements": physical,
                "acceptance": workflow["acceptance"],
                "reasons": reasons,
            }
        )
    return rows


def transcript_digest(report: dict[str, Any]) -> str:
    payload = {
        key: value
        for key, value in report.items()
        if key not in ("transcript_sha256", "status_line")
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_report(
    probe_results: dict[str, dict[str, Any]],
    device_rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a deterministic DESK report with physical rows and honesty verdict."""
    software_rows = [
        _software_row(spec, probe_results.get(spec["id"])) for spec in SOFTWARE_PROBES
    ]
    devices = normalize_device_rows(device_rows)
    workflows = _build_workflow_rows(software_rows, devices)
    claim = evaluate_daily_driver_claim(devices, workflows)
    software_counts = _counts(software_rows)
    device_counts = _counts(devices)
    workflow_counts = _counts(workflows)
    if (
        software_counts["fail"] > 0
        or device_counts["fail"] > 0
        or workflow_counts["fail"] > 0
    ):
        status = "fail"
    elif claim["claimable"]:
        status = "pass"
    else:
        status = "incomplete"

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "task": TASK_ID,
        "configuration": {
            "id": CONFIGURATION_ID,
            "required_workflows": list(REQUIRED_WORKFLOW_IDS),
            "required_physical_rows": list(REQUIRED_PHYSICAL_IDS),
        },
        "software": {
            "rows": software_rows,
            "pass": software_counts["pass"],
            "fail": software_counts["fail"],
            "blocked": software_counts["blocked"],
        },
        "devices": {
            "rows": devices,
            "pass": device_counts["pass"],
            "fail": device_counts["fail"],
            "blocked": device_counts["blocked"],
        },
        "workflows": {
            "rows": workflows,
            "pass": workflow_counts["pass"],
            "fail": workflow_counts["fail"],
            "blocked": workflow_counts["blocked"],
        },
        "daily_driver": claim,
        "physical_daily_driver": claim["physical_daily_driver"],
        "status": status,
    }
    require_honest_report(report)
    report["transcript_sha256"] = transcript_digest(report)
    report["status_line"] = format_marker(report)
    return report


def verify_honesty(report: dict[str, Any]) -> list[str]:
    """Return every honesty violation in a report (empty means honest)."""
    violations: list[str] = []
    software_rows = report.get("software", {}).get("rows", [])
    device_rows = report.get("devices", {}).get("rows", [])
    workflow_rows = report.get("workflows", {}).get("rows", [])
    if (
        not isinstance(software_rows, list)
        or not isinstance(device_rows, list)
        or not isinstance(workflow_rows, list)
    ):
        return ["malformed_report_rows"]
    recomputed = evaluate_daily_driver_claim(device_rows, workflow_rows)
    for row in software_rows:
        if not isinstance(row, dict):
            violations.append("malformed_software_row")
            continue
        if row.get("status") not in ("pass", "fail"):
            violations.append(
                f"invalid_software_status:{row.get('id', 'unknown')}:{row.get('status')}"
            )
    for row in device_rows:
        if not isinstance(row, dict):
            violations.append("malformed_device_row")
            continue
        device_id = row.get("id", "unknown")
        status = row.get("status")
        if status not in ("pass", "fail", "blocked"):
            violations.append(f"invalid_device_status:{device_id}:{status}")
        if status == "pass":
            problem = physical_row_problem(row)
            if problem is not None:
                violations.append(f"unsupported_physical_pass:{device_id}:{problem}")
    expected_workflows = {
        row["id"]: row for row in _build_workflow_rows(software_rows, device_rows)
    }
    for row in workflow_rows:
        if not isinstance(row, dict):
            violations.append("malformed_workflow_row")
            continue
        workflow_id = row.get("id", "unknown")
        status = row.get("status")
        if status not in ("pass", "fail", "blocked"):
            violations.append(f"invalid_workflow_status:{workflow_id}:{status}")
        expected = expected_workflows.get(row.get("id"))
        if expected is None:
            violations.append(f"unknown_workflow:{workflow_id}")
        elif any(
            row.get(field) != expected[field]
            for field in ("status", "software_status", "physical_status")
        ):
            violations.append(f"workflow_status_mismatch:{workflow_id}")
        if status == "pass" and (
            row.get("software_status") != "pass"
            or row.get("physical_status") != "pass"
        ):
            violations.append(f"workflow_pass_without_components:{workflow_id}")

    daily = report.get("daily_driver", {})
    if not isinstance(daily, dict):
        violations.append("malformed_daily_driver")
        daily = {}
    if daily.get("claimable") is not recomputed["claimable"]:
        violations.append("daily_driver_claimable_mismatch")
    if daily.get("decision") != recomputed["decision"]:
        violations.append("daily_driver_decision_mismatch")
    if daily.get("physical_daily_driver") != recomputed["physical_daily_driver"]:
        violations.append("daily_driver_physical_mismatch")
    if report.get("physical_daily_driver") != recomputed["physical_daily_driver"]:
        violations.append("top_level_physical_daily_driver_mismatch")

    declared_support = (
        daily.get("claimable") is True
        or daily.get("decision") == "supported"
        or daily.get("physical_daily_driver") == "supported"
        or report.get("physical_daily_driver") == "supported"
    )
    if declared_support and not recomputed["claimable"]:
        violations.append("unsupported_daily_driver_claim")

    status = report.get("status")
    if status == "pass":
        if not recomputed["claimable"]:
            violations.append("status_pass_without_physical_evidence")
        if recomputed.get("physical_rows_passed") != len(REQUIRED_PHYSICAL_IDS):
            violations.append("status_pass_with_incomplete_physical_rows")
    elif status not in ("fail", "incomplete"):
        violations.append(f"invalid_report_status:{status}")

    status_line = report.get("status_line")
    if isinstance(status_line, str) and status_line:
        tokens = _marker_tokens(status_line)
        marker_physical = tokens.get("physical_daily_driver")
        marker_status = tokens.get("status")
        marker_supported = tokens.get("daily_driver_supported")
        if marker_physical == "supported" and not recomputed["claimable"]:
            violations.append("marker_claims_physical_support")
        if marker_status == "pass" and not recomputed["claimable"]:
            violations.append("marker_claims_pass")
        if marker_supported == "1" and not recomputed["claimable"]:
            violations.append("marker_claims_daily_driver_supported")
        if marker_supported == "0" and recomputed["claimable"]:
            violations.append("marker_denies_supported_daily_driver")
    return violations


def require_honest_report(report: dict[str, Any]) -> None:
    violations = verify_honesty(report)
    if violations:
        raise HonestyError("; ".join(violations))


def claim_daily_driver_support(report: dict[str, Any]) -> dict[str, Any]:
    """Return the honesty-checked verdict for claiming daily-driver support."""
    device_rows = report.get("devices", {}).get("rows", [])
    workflow_rows = report.get("workflows", {}).get("rows", [])
    if not isinstance(device_rows, list):
        device_rows = []
    if not isinstance(workflow_rows, list):
        workflow_rows = []
    verdict = evaluate_daily_driver_claim(device_rows, workflow_rows)
    violations = verify_honesty(report)
    reasons = list(violations)
    for reason in verdict["reasons"]:
        if reason not in reasons:
            reasons.append(reason)
    accepted = verdict["claimable"] and not violations
    return {
        "accepted": accepted,
        "decision": "supported" if accepted else "rejected",
        "reasons": reasons,
        "verdict": verdict,
    }


def _marker_tokens(line: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for token in line.split()[1:]:
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value
    return fields


def format_marker(report: dict[str, Any]) -> str:
    require_honest_report(report)
    daily = report["daily_driver"]
    software = report["software"]
    devices = report["devices"]
    workflows = report["workflows"]
    software_status = "pass" if software["fail"] == 0 else "fail"
    parts = [
        "DESK_DRILL",
        f"status={report['status']}",
        f"physical_daily_driver={report['physical_daily_driver']}",
        f"daily_driver_claim={daily['decision']}",
        f"configuration={report['configuration']['id']}",
        f"software_status={software_status}",
        f"software_passes={software['pass']}",
        f"software_failures={software['fail']}",
        f"devices_pass={devices['pass']}",
        f"devices_fail={devices['fail']}",
        f"devices_blocked={devices['blocked']}",
        f"workflows_pass={workflows['pass']}",
        f"workflows_fail={workflows['fail']}",
        f"workflows_blocked={workflows['blocked']}",
        f"physical_rows_required={daily['physical_rows_required']}",
        f"physical_rows_passed={daily['physical_rows_passed']}",
        f"physical_rows_blocked={daily['physical_rows_blocked']}",
        f"physical_rows_missing={daily['physical_rows_missing']}",
        f"physical_rows_invalid_evidence={daily['physical_rows_invalid_evidence']}",
        f"daily_driver_supported={1 if daily['claimable'] else 0}",
    ]
    for row in software["rows"]:
        parts.append(f"software_{row['id']}={row['status']}")
    for row in devices["rows"]:
        parts.append(f"device_{row['id']}={row['status']}")
    for row in workflows["rows"]:
        parts.append(f"workflow_{row['id']}={row['status']}")
    parts.append(f"transcript_sha256={report['transcript_sha256']}")
    return " ".join(parts)
