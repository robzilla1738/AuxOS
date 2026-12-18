#!/usr/bin/env python3
"""AuxOS Release 1 integration gate G1 deterministic matrix runner/harness.

Combines the existing software fixtures for SHELL, DIRECT, KEYS, STORE, NET,
UPDATE, and RECOVER with matrix coverage fixtures for COMP, SERV, SMP, DMA, and
IO, runs the deterministic clean/upgraded/recovered desktop workflow drill in
``workflow_drill.rs``, and publishes an honest Release 1 + physical + VM matrix.

Physical target/display/NIC drivers and the QEMU end-to-end desktop workflow are
explicitly marked blocked/missing; this harness never converts software fixture
results into a physical or full G1 pass. The default report marker is therefore
``G1_DRILL status=incomplete physical_target=blocked ...`` when all software
fixtures and workflows pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
RUST_WORKFLOW_SOURCE = HERE / "workflow_drill.rs"
DEFAULT_SEED = 0x5245_434F_5645_5231
DEFAULT_RECOVERY_SCENARIOS = 10_000
COMMAND_TIMEOUT_SECONDS = 3600.0

G1_REQUIRED_FIXTURES = ("SHELL", "DIRECT", "KEYS", "STORE", "NET", "UPDATE", "RECOVER")
WORKFLOW_NAMES = ("clean", "upgraded", "recovered")
WORKFLOW_REQUIRED_CHECKS: dict[str, tuple[str, ...]] = {
    "clean": (
        "fresh_v1_boot",
        "desktop_edit_saved",
        "restart_preserved",
        "direct_routes_equal",
        "offline_no_model",
    ),
    "upgraded": (
        "v2_staged_activated",
        "verified_boot_v2",
        "pre_upgrade_edits_preserved",
        "post_upgrade_edits_persisted",
        "restart_preserved",
    ),
    "recovered": (
        "active_corrupt_fallback",
        "offline_recover_fell_back",
        "pre_recovery_edits_preserved",
        "follow_up_edit_persisted",
        "restore_clean_target",
        "subsequent_update_v3",
        "offline_recover_discarded_staged",
    ),
}

VM_PATH_BLOCKER = (
    "no QEMU VM end-to-end desktop workflow harness binds SHELL+STORE+DIRECT+UPDATE "
    "to emulated display/input/NVMe/NIC; only per-task BOOT/SMP/SURFACE QEMU fixtures "
    "exist and G1 does not claim a VM desktop workflow pass"
)
PHYSICAL_TARGET_BLOCKER = (
    "no physical AuxOS reference workstation, physical serial capture, or verified "
    "firmware target in this environment; primary board devices remain candidate/"
    "pending_physical_probe"
)

CARGO_FIXTURES: tuple[dict[str, Any], ...] = (
    {
        "task": "SHELL",
        "package": "auxos-shell",
        "required_for_g1": True,
        "marker_prefix": "SHELL_DRILL status=pass",
    },
    {
        "task": "DIRECT",
        "package": "auxos-actions-service",
        "required_for_g1": True,
        "marker_prefix": "DIRECT_DRILL status=pass",
    },
    {
        "task": "KEYS",
        "package": "auxos-identity-service",
        "required_for_g1": True,
        "marker_prefix": "KEYS_DRILL status=pass",
        "fixture_check": (
            "services/identity/verify_fixtures.py",
            "KEYS_FIXTURE_CHECK status=pass",
        ),
    },
    {
        "task": "STORE",
        "package": "auxos-storage-service",
        "required_for_g1": True,
        "marker_prefix": "STORE_DRILL status=pass",
    },
    {
        "task": "NET",
        "package": "auxos-network-service",
        "required_for_g1": True,
        "marker_prefix": "NET_DRILL status=pass",
    },
    {
        "task": "UPDATE",
        "package": "auxos-update-service",
        "required_for_g1": True,
        "marker_prefix": "UPDATE_DRILL status=pass",
        "fixture_check": (
            "services/update/verify_fixtures.py",
            "UPDATE_FIXTURE_CHECK status=pass",
        ),
    },
    {
        "task": "COMP",
        "package": "auxos-compositor",
        "required_for_g1": False,
        "marker_prefix": "COMP_DRILL status=pass",
    },
    {
        "task": "SERV",
        "package": "auxos-supervisor-service",
        "required_for_g1": False,
        "marker_prefix": "SERV_DRILL status=pass",
    },
    {
        "task": "SMP",
        "package": "auxos-kernel-smp",
        "required_for_g1": False,
        "marker_prefix": None,
        "required_substring": (
            "scripted_decisions_match_spec_and_kernel_models ... ok"
        ),
    },
    {
        "task": "DMA",
        "package": "auxos-kernel-devices",
        "required_for_g1": False,
        "marker_prefix": "DMA_DRILL status=pass_simulated",
        "marker_substrings": (
            "qualification=simulated_fixture",
            "physical_isolation=blocked",
        ),
    },
    {
        "task": "IO",
        "package": "auxos-native-drivers",
        "required_for_g1": False,
        "marker_prefix": "IO_DRILL status=pass_simulated",
        "marker_substrings": (
            "qualification=simulated_fixture",
            "physical_devices=blocked",
        ),
    },
)

RELEASE1_TASK_ORDER = (
    "SMP",
    "DMA",
    "IO",
    "SERV",
    "KEYS",
    "STORE",
    "NET",
    "UPDATE",
    "COMP",
    "SHELL",
    "DIRECT",
    "RECOVER",
    "G1",
)

RELEASE1_TASK_META: dict[str, dict[str, Any]] = {
    "SMP": {
        "requires": ["CAPS"],
        "suggested_path": "kernel/smp",
        "software_source": "host model agreement test (auxos-kernel-smp)",
        "physical_blocker": (
            "no physical reference workstation or physical multicore wakeup/TLB evidence; "
            "host model agreement passes and QEMU SMP fixture is outside the G1 software run"
        ),
    },
    "DMA": {
        "requires": ["METAL", "SMP"],
        "suggested_path": "kernel/devices",
        "software_source": "cargo fixture auxos-kernel-devices (simulated protocol fixture)",
        "physical_blocker": (
            "simulated PCI/IOMMU protocol fixture only (physical_isolation=blocked); no physical "
            "PCI discovery, IOMMU domains, interrupt isolation, device reset quarantine, or "
            "VT-d/AMD-Vi hardware"
        ),
    },
    "IO": {
        "requires": ["DMA", "BLOCK"],
        "suggested_path": "drivers/native",
        "software_source": "cargo fixture auxos-native-drivers (simulated protocol fixture)",
        "physical_blocker": (
            "simulated driver-supervision protocol fixture only (physical_devices=blocked); no "
            "supervised physical NVMe, USB input, wired NIC, display scanout, or power-off driver "
            "and no physical peripherals"
        ),
    },
    "SERV": {
        "requires": ["CAPS", "TASK"],
        "suggested_path": "services/supervisor",
        "software_source": "cargo fixture auxos-supervisor-service",
        "physical_blocker": (
            "supervisor policy passes in host software only; no physical target boot chain "
            "distributes live kernel capabilities to restarted services"
        ),
    },
    "KEYS": {
        "requires": ["SERV"],
        "suggested_path": "services/identity",
        "software_source": "cargo fixture auxos-identity-service + VM test-key fixture check",
        "physical_blocker": (
            "fixture test keys only; no hardware entropy source, TPM/secure key store, or "
            "physical workstation boot chain"
        ),
    },
    "STORE": {
        "requires": ["BLOCK", "KEYS"],
        "suggested_path": "services/storage",
        "software_source": "cargo fixture auxos-storage-service",
        "physical_blocker": (
            "software SimDisk fixture only; no supervised native NVMe driver, physical "
            "write-cache flush semantics, or hardware power-cut test"
        ),
    },
    "NET": {
        "requires": ["IO", "KEYS"],
        "suggested_path": "services/network",
        "software_source": "cargo fixture auxos-network-service",
        "physical_blocker": (
            "software DNS/certificate/fixture transport only; no wired NIC driver, DMA/IOMMU "
            "mapping, interrupt routing, or physical NIC exchange"
        ),
    },
    "UPDATE": {
        "requires": ["STORE", "IO"],
        "suggested_path": "services/update",
        "software_source": "cargo fixture auxos-update-service + test signing-key fixture check",
        "physical_blocker": (
            "software SimDisk A/B policy with test HMAC signing keys only; no UEFI verified "
            "boot activation, physical A/B partitions, TPM/freshness counter, or asymmetric "
            "offline signing root"
        ),
    },
    "COMP": {
        "requires": ["SURFACE", "SERV"],
        "suggested_path": "ui/compositor",
        "software_source": "cargo fixture auxos-compositor",
        "physical_blocker": (
            "protected compositor policy model only; no physical display/input hardware or "
            "native display scanout driver"
        ),
    },
    "SHELL": {
        "requires": ["COMP", "STORE"],
        "suggested_path": "ui/shell",
        "software_source": "cargo fixture auxos-shell",
        "physical_blocker": (
            "desktop shell model persists via software STORE only; no physical display, "
            "keyboard/pointer input, or native compositor process on a physical target"
        ),
    },
    "DIRECT": {
        "requires": ["TASK", "STORE", "COMP"],
        "suggested_path": "services/actions",
        "software_source": "cargo fixture auxos-actions-service",
        "physical_blocker": (
            "notes-to-draft transaction executes over software STORE only; no physical "
            "target desktop workflow or hardware storage path"
        ),
    },
    "RECOVER": {
        "requires": ["UPDATE", "STORE"],
        "suggested_path": "verify/recovery",
        "software_source": "verify/recovery seeded software drill",
        "physical_blocker": (
            "all 8 physical power-interruption critical cases remain blocked: no physical "
            "target, native NVMe driver, verified A/B firmware, TPM, or power-cut/media-fault rig"
        ),
    },
    "G1": {
        "requires": ["G0", "NET", "SHELL", "DIRECT", "RECOVER"],
        "suggested_path": "verify/g1",
        "software_source": "verify/g1 clean/upgraded/recovered software workflow drill",
        "blocker": (
            "physical target/display/NIC drivers are blocked/missing and the QEMU VM desktop "
            "workflow path is missing; the verify/g0 harness exists but no G0 report or physical "
            "serial evidence is present; G1 remains incomplete"
        ),
    },
}

PHYSICAL_CASES: tuple[dict[str, Any], ...] = (
    {
        "id": "PHYS-TARGET-01",
        "subsystem": "physical_target",
        "requirement": (
            "Boot AuxOS on the named physical x86-64 reference workstation (Lenovo "
            "ThinkStation P3 Tiny Gen 2) and capture physical serial evidence"
        ),
        "status": "blocked",
        "implementation": "missing",
        "missing": [
            "physical_reference_workstation",
            "physical_serial_capture",
            "verify/g0 physical target evidence",
        ],
        "blocker": PHYSICAL_TARGET_BLOCKER,
        "passed": False,
    },
    {
        "id": "PHYS-DISPLAY-01",
        "subsystem": "display",
        "requirement": (
            "Bring up native display scanout, physical panel/EDID, and compositor/input path "
            "on the physical workstation"
        ),
        "status": "blocked",
        "implementation": "missing",
        "missing": ["native display driver integration", "physical_display_panel"],
        "blocker": (
            "display driver path is missing and no physical display is attached; only the "
            "software shell/compositor models and emulated QEMU SURFACE fixture exist"
        ),
        "passed": False,
    },
    {
        "id": "PHYS-NIC-01",
        "subsystem": "network_wired",
        "requirement": (
            "Bring up the wired Intel I219-LM NIC under a supervised driver with DMA/IOMMU "
            "isolation and complete a physical authorized exchange"
        ),
        "status": "blocked",
        "implementation": "missing",
        "missing": ["native wired NIC driver integration", "physical_NIC", "DMA/IOMMU mapping"],
        "blocker": (
            "NIC driver and DMA/IOMMU mapping are missing and no physical NIC is available; "
            "NET evidence is an offline software fixture only"
        ),
        "passed": False,
    },
    {
        "id": "PHYS-STORAGE-01",
        "subsystem": "storage",
        "requirement": (
            "Exercise supervised physical NVMe storage with power-cut write-cache flush "
            "durability on the physical workstation"
        ),
        "status": "blocked",
        "implementation": "missing",
        "missing": ["native NVMe driver integration", "physical_NVMe", "power-cut flush rig"],
        "blocker": (
            "native NVMe driver and physical storage are missing; STORE/RECOVER use software "
            "SimDisk fixtures only"
        ),
        "passed": False,
    },
    {
        "id": "PHYS-INPUT-01",
        "subsystem": "input_usb",
        "requirement": (
            "Exercise physical USB keyboard/pointer input, hotplug, and supervised driver "
            "restart on the physical workstation"
        ),
        "status": "blocked",
        "implementation": "missing",
        "missing": ["native xHCI/HID input driver integration", "physical_USB_input"],
        "blocker": (
            "xHCI/HID driver is missing and no physical keyboard/pointer is attached; SHELL "
            "uses scripted keyboard events only"
        ),
        "passed": False,
    },
    {
        "id": "PHYS-IOMMU-01",
        "subsystem": "dma_iommu",
        "requirement": (
            "Establish IOMMU domains, interrupt remapping, and DMA isolation for assigned "
            "devices on physical hardware"
        ),
        "status": "blocked",
        "implementation": "missing",
        "missing": ["physical_IOMMU_hardware", "physical_IOMMU_isolation_evidence"],
        "blocker": (
            "kernel/devices is integrated into G1 only as a simulated protocol fixture "
            "(physical_isolation=blocked), and no physical IOMMU/VT-d hardware is "
            "available; no DMA isolation claim is made"
        ),
        "passed": False,
    },
    {
        "id": "PHYS-UPDATE-01",
        "subsystem": "update_boot",
        "requirement": (
            "Activate a signed A/B release through physical firmware verified boot with "
            "hardware freshness/rollback enforcement and offline recovery"
        ),
        "status": "blocked",
        "implementation": "missing",
        "missing": [
            "verified A/B UEFI boot firmware",
            "hardware TPM/freshness counter",
            "asymmetric release signing trust root",
        ],
        "blocker": (
            "software UpdateService uses SimDisk + test HMAC keys; verified boot firmware, "
            "physical A/B activation, TPM freshness, and production signing root are missing"
        ),
        "passed": False,
    },
    {
        "id": "PHYS-RECOVER-01",
        "subsystem": "power_interruption",
        "requirement": (
            "Exercise physical power interruption and media-fault critical cases with zero "
            "lost acknowledged writes and a bootable slot pair"
        ),
        "status": "blocked",
        "implementation": "missing",
        "missing": ["physical power-cut rig", "physical media fault-injection fixture"],
        "blocker": (
            "no physical hardware power-cut/media-fault rig exists; RECOVER reports all 8 "
            "physical critical cases blocked"
        ),
        "passed": False,
    },
)


class G1Error(Exception):
    """Raised when a fixture command cannot be started or parsed."""


def parse_kv_tokens(tokens: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            parsed[key] = value
    return parsed


def extract_marker_line(output: str, prefix: str) -> str | None:
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped.startswith(prefix):
            continue
        if (
            prefix.endswith(("=", " "))
            or len(stripped) == len(prefix)
            or stripped[len(prefix)].isspace()
        ):
            return stripped
    return None


def _marker_tokens(marker: str | None) -> dict[str, str]:
    if not isinstance(marker, str):
        return {}
    parts = marker.split()
    if len(parts) < 2:
        return {}
    return parse_kv_tokens(parts[1:])


def _workflow_marker_ok(marker: Any) -> bool:
    if not isinstance(marker, str) or not marker.startswith("G1_WORKFLOW_DRILL "):
        return False
    tokens = _marker_tokens(marker)
    if tokens.get("status") != "pass":
        return False
    if "failures" in tokens and tokens["failures"] != "0":
        return False
    if "workflows" in tokens and tokens["workflows"] != str(len(WORKFLOW_NAMES)):
        return False
    return True


def _recovery_marker_ok(marker: Any) -> bool:
    if not isinstance(marker, str) or not marker.startswith("RECOVER_DRILL "):
        return False
    return _marker_tokens(marker).get("status") == "pass_seeded_software"


def parse_workflow_output(output: str) -> dict[str, Any]:
    workflows: dict[str, dict[str, Any]] = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line.startswith("G1_WORKFLOW "):
            continue
        parts = line.split()
        if len(parts) < 3 or parts[1] not in WORKFLOW_NAMES:
            continue
        name = parts[1]
        if name in workflows:
            workflows[name] = {
                "status": "fail",
                "checks": {},
                "error": "duplicate_workflow_result",
                "line": line,
            }
            continue
        kv = parse_kv_tokens(parts[2:])
        checks: dict[str, bool] = {}
        for key, value in kv.items():
            if key in ("status", "error"):
                continue
            if value in ("0", "1"):
                checks[key] = value == "1"
        workflows[name] = {
            "status": kv.get("status", "fail"),
            "checks": checks,
            "error": kv.get("error"),
            "line": line,
        }
    return {
        "workflows": workflows,
        "marker": extract_marker_line(output, "G1_WORKFLOW_DRILL status="),
    }


def parse_test_counts(output: str) -> int:
    total = 0
    for match in re.finditer(r"test result: ok\. (\d+) passed; 0 failed;", output):
        total += int(match.group(1))
    return total


def run_subprocess(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout: float | None = COMMAND_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise G1Error(
            f"command timed out after {timeout}s: {' '.join(cmd)}"
        ) from exc
    except OSError as exc:
        raise G1Error(f"failed to start {' '.join(cmd)}: {exc}") from exc


def task_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["CARGO_TERM_COLOR"] = "never"
    return env


def run_cargo_fixture(
    spec: dict[str, Any],
    target_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    task = spec["task"]
    package = spec["package"]
    logical_command = [
        "cargo",
        "+stable",
        "test",
        "-p",
        package,
        "--offline",
        "--locked",
        "--",
        "--nocapture",
    ]
    actual_command = [
        "cargo",
        "+stable",
        "test",
        "-p",
        package,
        "--offline",
        "--locked",
        "--target-dir",
        str(target_dir),
        "--",
        "--nocapture",
    ]
    completed = run_subprocess(actual_command, REPO_ROOT, env)
    output = completed.stdout + "\n" + completed.stderr
    marker = None
    if spec.get("marker_prefix"):
        marker = extract_marker_line(output, spec["marker_prefix"])
        marker_ok = marker is not None and all(
            required in marker for required in spec.get("marker_substrings", ())
        )
    else:
        marker_ok = bool(spec.get("required_substring")) and spec["required_substring"] in output
    tests_passed = parse_test_counts(output)
    passed = completed.returncode == 0 and marker_ok and tests_passed > 0
    record: dict[str, Any] = {
        "task": task,
        "required_for_g1": bool(spec["required_for_g1"]),
        "kind": "cargo",
        "package": package,
        "status": "pass" if passed else "fail",
        "marker": marker,
        "tests_passed": tests_passed,
        "exit_code": completed.returncode,
        "command": logical_command,
    }
    if not passed:
        record["error"] = (completed.stderr or completed.stdout or "missing marker").strip()[-400:]
    if "fixture_check" in spec:
        script_rel, expected_check = spec["fixture_check"]
        check_cmd = [sys.executable, "-B", script_rel]
        check_completed = run_subprocess(check_cmd, REPO_ROOT, env)
        check_output = check_completed.stdout + "\n" + check_completed.stderr
        check_marker = extract_marker_line(check_output, expected_check)
        check_ok = check_completed.returncode == 0 and check_marker is not None
        record["fixture_check"] = {
            "status": "pass" if check_ok else "fail",
            "marker": check_marker,
            "exit_code": check_completed.returncode,
            "command": ["python3", "-B", script_rel],
        }
        if not check_ok:
            record["status"] = "fail"
            record["error"] = (
                check_completed.stderr or check_completed.stdout or "fixture check failed"
            ).strip()[-400:]
    return record


def run_recovery_fixture(
    work_dir: Path,
    scenarios: int,
    seed: int,
    env: dict[str, str],
) -> dict[str, Any]:
    report_path = work_dir / "recover-report.json"
    logical_command = [
        "python3",
        "-B",
        "verify/recovery/drill.py",
        "--scenarios",
        str(scenarios),
        "--seed",
        str(seed),
    ]
    actual_command = [
        sys.executable,
        "-B",
        "verify/recovery/drill.py",
        "--scenarios",
        str(scenarios),
        "--seed",
        str(seed),
        "--report",
        str(report_path),
    ]
    completed = run_subprocess(actual_command, REPO_ROOT, env)
    output = completed.stdout + "\n" + completed.stderr
    marker = extract_marker_line(output, "RECOVER_DRILL status=")
    marker_ok = _recovery_marker_ok(marker)
    passed = completed.returncode == 0 and marker_ok
    record: dict[str, Any] = {
        "task": "RECOVER",
        "required_for_g1": True,
        "kind": "recovery_drill",
        "status": "pass" if passed else "fail",
        "marker": marker,
        "marker_status": (
            parse_kv_tokens(marker.split()[1:]).get("status") if marker else None
        ),
        "tests_passed": None,
        "exit_code": completed.returncode,
        "command": logical_command,
    }
    if report_path.is_file():
        try:
            recovery_report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            recovery_report = None
        if isinstance(recovery_report, dict):
            totals = recovery_report.get("totals", {})
            physical = recovery_report.get("physical", {})
            record["recovery_summary"] = {
                "status": recovery_report.get("status"),
                "seed": recovery_report.get("seed"),
                "scenarios": totals.get("scenarios"),
                "lost_acknowledged_writes": totals.get("lost_acknowledged_writes"),
                "partial_roots": totals.get("partial_roots"),
                "unbootable_slot_pairs": totals.get("unbootable_slot_pairs"),
                "physical_power_interruption": physical.get("physical_power_interruption"),
                "physical_cases_total": physical.get("cases_total"),
                "physical_cases_passed": physical.get("cases_passed"),
                "physical_cases_blocked": physical.get("cases_blocked"),
                "transcript_sha256": recovery_report.get("transcript_sha256"),
            }
    if not passed:
        record["error"] = (
            completed.stderr or completed.stdout or "recovery drill failed"
        ).strip()[-400:]
    return record


def run_workflow_fixture(
    work_dir: Path,
    target_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    if not RUST_WORKFLOW_SOURCE.is_file():
        return {
            "status": "fail",
            "error": f"missing Rust workflow source: {RUST_WORKFLOW_SOURCE}",
            "workflows": {},
            "marker": None,
        }
    package_dir = work_dir / "workflow-package"
    src_dir = package_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(RUST_WORKFLOW_SOURCE, src_dir / "main.rs")
    repo = REPO_ROOT.as_posix()
    manifest = """[package]
name = "auxos-g1-workflow-drill"
version = "0.1.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
auxos-block-service = { path = "%s/services/block" }
auxos-storage-service = { path = "%s/services/storage" }
auxos-shell = { path = "%s/ui/shell" }
auxos-actions-service = { path = "%s/services/actions" }
auxos-update-service = { path = "%s/services/update" }
auxos-identity-service = { path = "%s/services/identity" }
auxos-boot-handoff = { path = "%s/boot/handoff" }
""" % ((repo,) * 7)
    (package_dir / "Cargo.toml").write_text(manifest, encoding="utf-8")
    run_env = dict(env)
    run_env["CARGO_TARGET_DIR"] = str(target_dir)
    command = [
        "cargo",
        "+stable",
        "run",
        "--offline",
        "--quiet",
        "--manifest-path",
        str(package_dir / "Cargo.toml"),
    ]
    completed = run_subprocess(command, REPO_ROOT, run_env)
    output = completed.stdout + "\n" + completed.stderr
    parsed = parse_workflow_output(output)
    marker = parsed["marker"]
    marker_ok = _workflow_marker_ok(marker)
    return {
        "status": "pass" if completed.returncode == 0 and marker_ok else "fail",
        "exit_code": completed.returncode,
        "workflows": parsed["workflows"],
        "marker": marker,
        "harness": "verify/g1/workflow_drill.rs",
        "error": (
            (completed.stderr or completed.stdout).strip()[-400:]
            if completed.returncode != 0 or not marker_ok
            else None
        ),
    }


def evaluate_workflows(raw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw_workflows = raw.get("workflows", {})
    evaluated: dict[str, dict[str, Any]] = {}
    for name in WORKFLOW_NAMES:
        record = raw_workflows.get(name, {}) if isinstance(raw_workflows, dict) else {}
        checks = record.get("checks", {}) if isinstance(record, dict) else {}
        required = WORKFLOW_REQUIRED_CHECKS[name]
        check_results = {check: bool(checks.get(check, False)) for check in required}
        software_ok = (
            raw.get("status") == "pass"
            and record.get("status") == "pass"
            and all(check_results.values())
        )
        software_status = "pass" if software_ok else "fail"
        evaluated[name] = {
            "status": "incomplete" if software_ok else "fail",
            "software_status": software_status,
            "physical_status": "blocked",
            "vm_status": "missing",
            "software_fixture": {
                "status": software_status,
                "harness": "verify/g1/workflow_drill.rs",
                "checks": check_results,
                "line": record.get("line"),
            },
            "physical_target": {
                "status": "blocked",
                "passed": False,
                "blocker": PHYSICAL_TARGET_BLOCKER,
            },
            "vm_path": {
                "status": "missing",
                "blocker": VM_PATH_BLOCKER,
            },
        }
    return evaluated


def build_physical_matrix() -> list[dict[str, Any]]:
    return [dict(case) for case in PHYSICAL_CASES]


def build_vm_matrix() -> list[dict[str, Any]]:
    return [
        {
            "id": f"VM-WORKFLOW-{name.upper()}",
            "workflow": name,
            "status": "missing",
            "passed": False,
            "blocker": VM_PATH_BLOCKER,
        }
        for name in WORKFLOW_NAMES
    ]


def build_release1_matrix(fixtures: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for task in RELEASE1_TASK_ORDER:
        meta = RELEASE1_TASK_META[task]
        row: dict[str, Any] = {
            "task": task,
            "release": 1,
            "requires": list(meta["requires"]),
            "suggested_path": meta["suggested_path"],
            "software_source": meta.get("software_source"),
            "physical_blocked": True,
            "physical_blocker": meta.get(
                "physical_blocker", meta.get("blocker", PHYSICAL_TARGET_BLOCKER)
            ),
            "vm_status": "missing",
            "vm_blocker": VM_PATH_BLOCKER,
        }
        if task == "G1":
            fixture = fixtures.get("G1")
            software_status = (
                "pass"
                if isinstance(fixture, dict) and fixture.get("status") == "pass"
                else "fail"
            )
            row["software_status"] = software_status
            row["status"] = "incomplete" if software_status == "pass" else "fail"
            row["blocker"] = meta["blocker"]
        else:
            fixture = fixtures.get(task)
            if not isinstance(fixture, dict):
                row["software_status"] = "missing"
                row["status"] = "missing"
                row["blocker"] = f"no software fixture result for {task}"
            else:
                software_status = fixture.get("status", "fail")
                row["software_status"] = software_status
                row["software_marker"] = fixture.get("marker")
                row["software_fixture"] = fixture
                row["status"] = (
                    "software_pass_physical_blocked"
                    if software_status == "pass"
                    else "fail"
                )
                row["blocker"] = meta.get(
                    "physical_blocker", meta.get("blocker", PHYSICAL_TARGET_BLOCKER)
                )
        rows.append(row)
    return rows


def build_prerequisites(fixtures: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    prerequisites: dict[str, dict[str, Any]] = {
        "G0": {
            "status": "missing",
            "blocker": (
                "verify/g0 harness exists but no G0 report is present; physical target/display/NIC "
                "drivers and physical serial evidence remain blocked/missing"
            ),
        }
    }
    for task in ("NET", "SHELL", "DIRECT", "RECOVER"):
        fixture = fixtures.get(task, {})
        prerequisites[task] = {
            "status": fixture.get("status", "missing"),
            "marker": fixture.get("marker"),
            "note": "software fixture result only; physical target remains blocked",
        }
    return prerequisites


def build_report(
    fixtures: dict[str, dict[str, Any]],
    raw_workflows: dict[str, Any],
    *,
    seed: int,
    recovery_scenarios: int,
    source_revision: str | None,
) -> dict[str, Any]:
    workflows = evaluate_workflows(raw_workflows)
    physical_matrix = build_physical_matrix()
    vm_matrix = build_vm_matrix()
    release1_fixture = {
        "task": "G1",
        "kind": "g1_workflows",
        "status": (
            "pass"
            if all(workflows[name]["software_status"] == "pass" for name in WORKFLOW_NAMES)
            else "fail"
        ),
        "marker": raw_workflows.get("marker"),
    }
    all_fixtures = dict(fixtures)
    all_fixtures["G1"] = release1_fixture
    release1_matrix = build_release1_matrix(all_fixtures)
    prerequisites = build_prerequisites(fixtures)

    failures: list[str] = []
    for task in G1_REQUIRED_FIXTURES:
        record = fixtures.get(task)
        if not isinstance(record, dict) or record.get("status") != "pass":
            failures.append(f"required fixture {task} did not pass")
    for task, record in fixtures.items():
        if not isinstance(record, dict):
            failures.append(f"matrix fixture {task} malformed")
            continue
        if record.get("status") != "pass" and task not in G1_REQUIRED_FIXTURES:
            failures.append(f"matrix fixture {task} did not pass")
    for name in WORKFLOW_NAMES:
        if workflows[name]["software_status"] != "pass":
            failures.append(f"software workflow {name} did not pass")
    if raw_workflows.get("status") != "pass":
        failures.append("workflow drill did not report status=pass")
    if raw_workflows.get("marker") is None:
        failures.append("workflow drill produced no G1_WORKFLOW_DRILL marker")
    elif not _workflow_marker_ok(raw_workflows.get("marker")):
        failures.append("workflow drill marker did not report a valid status=pass")

    physical_cases_blocked = sum(
        1 for case in physical_matrix if case.get("status") == "blocked"
    )
    physical_cases_passed = sum(1 for case in physical_matrix if case.get("passed"))
    if any(
        case.get("passed") or case.get("status") != "blocked"
        for case in physical_matrix
    ):
        failures.append("physical matrix unexpectedly reported a physical pass")
    if any(
        case.get("passed") or case.get("status") != "missing"
        for case in vm_matrix
    ):
        failures.append("vm workflow matrix unexpectedly reported a workflow pass")

    status = (
        "fail"
        if failures
        else "incomplete"
        if physical_cases_blocked > 0 or any(case["status"] == "missing" for case in vm_matrix)
        else "pass"
    )
    required_fixtures_passed = sum(
        1
        for task in G1_REQUIRED_FIXTURES
        if fixtures.get(task, {}).get("status") == "pass"
    )
    matrix_software_passed = sum(
        1
        for row in release1_matrix
        if row["task"] != "G1" and row.get("software_status") == "pass"
    )
    matrix_software_missing = sum(
        1
        for row in release1_matrix
        if row["task"] != "G1" and row.get("software_status") == "missing"
    )
    workflows_software_passed = sum(
        1 for name in WORKFLOW_NAMES if workflows[name]["software_status"] == "pass"
    )
    counts = {
        "fixtures_total": len(fixtures),
        "fixtures_required_total": len(G1_REQUIRED_FIXTURES),
        "fixtures_required_passed": required_fixtures_passed,
        "fixtures_passed": sum(
            1 for record in fixtures.values() if record.get("status") == "pass"
        ),
        "workflows_total": len(WORKFLOW_NAMES),
        "workflows_software_passed": workflows_software_passed,
        "matrix_tasks": len(release1_matrix),
        "matrix_software_passed": matrix_software_passed,
        "matrix_software_missing": matrix_software_missing,
        "physical_cases_total": len(physical_matrix),
        "physical_cases_blocked": physical_cases_blocked,
        "physical_cases_passed": physical_cases_passed,
        "vm_workflows_missing": sum(1 for case in vm_matrix if case["status"] == "missing"),
        "failures": len(failures),
    }
    report: dict[str, Any] = {
        "gate": "G1",
        "release": 1,
        "status": status,
        "physical_target": "blocked",
        "seed": seed,
        "recovery_scenarios": recovery_scenarios,
        "source_revision": source_revision,
        "fixtures": fixtures,
        "workflows": workflows,
        "release1_matrix": release1_matrix,
        "release1_matrix_complete": [row["task"] for row in release1_matrix]
        == list(RELEASE1_TASK_ORDER),
        "prerequisites": prerequisites,
        "physical_matrix": physical_matrix,
        "vm_matrix": vm_matrix,
        "physical_summary": {
            "status": "blocked",
            "reason": "no_physical_target_hardware_and_missing_native_drivers",
            "cases_total": len(physical_matrix),
            "cases_passed": physical_cases_passed,
            "cases_blocked": physical_cases_blocked,
        },
        "counts": counts,
        "failures": failures,
    }
    report["transcript_sha256"] = compute_transcript_sha256(report)
    return report


def compute_transcript_sha256(report: dict[str, Any]) -> str:
    payload = {
        key: report[key]
        for key in (
            "gate",
            "release",
            "status",
            "physical_target",
            "seed",
            "recovery_scenarios",
            "fixtures",
            "workflows",
            "release1_matrix",
            "release1_matrix_complete",
            "prerequisites",
            "physical_matrix",
            "vm_matrix",
            "physical_summary",
            "counts",
            "failures",
        )
        if key in report
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def format_marker(report: dict[str, Any]) -> str:
    counts = report["counts"]
    workflows = report["workflows"]
    parts = [
        "G1_DRILL",
        f"status={report['status']}",
        f"physical_target={report['physical_target']}",
    ]
    for name in WORKFLOW_NAMES:
        parts.append(f"{name}_software={workflows[name]['software_status']}")
        parts.append(f"{name}_physical={workflows[name]['physical_status']}")
        parts.append(f"{name}_vm={workflows[name]['vm_status']}")
    parts.extend(
        [
            f"fixtures_required_passed={counts['fixtures_required_passed']}/"
            f"{counts['fixtures_required_total']}",
            f"fixtures_passed={counts['fixtures_passed']}/{counts['fixtures_total']}",
            f"matrix_tasks={counts['matrix_tasks']}",
            f"matrix_software_passed={counts['matrix_software_passed']}",
            f"matrix_software_missing={counts['matrix_software_missing']}",
            f"physical_cases={counts['physical_cases_total']}",
            f"physical_cases_blocked={counts['physical_cases_blocked']}",
            f"physical_cases_passed={counts['physical_cases_passed']}",
            f"vm_workflows_missing={counts['vm_workflows_missing']}",
            f"failures={counts['failures']}",
            f"transcript_sha256={report['transcript_sha256']}",
        ]
    )
    return " ".join(parts)


def git_revision() -> str | None:
    try:
        completed = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    revision = completed.stdout.strip()
    return revision if revision else None


def run_all(
    *,
    recovery_scenarios: int = DEFAULT_RECOVERY_SCENARIOS,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    env = task_env()
    with tempfile.TemporaryDirectory(prefix="auxos-g1-") as temp:
        work_dir = Path(temp)
        target_dir = work_dir / "target"
        target_dir.mkdir(parents=True, exist_ok=True)
        fixtures: dict[str, dict[str, Any]] = {}
        for spec in CARGO_FIXTURES:
            fixtures[spec["task"]] = run_cargo_fixture(spec, target_dir, env)
        fixtures["RECOVER"] = run_recovery_fixture(
            work_dir, recovery_scenarios, seed, env
        )
        raw_workflows = run_workflow_fixture(work_dir, target_dir, env)
    return build_report(
        fixtures,
        raw_workflows,
        seed=seed,
        recovery_scenarios=recovery_scenarios,
        source_revision=git_revision(),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--recovery-scenarios",
        type=int,
        default=DEFAULT_RECOVERY_SCENARIOS,
        help="seeded software scenarios passed to verify/recovery/drill.py",
    )
    parser.add_argument(
        "--seed",
        type=lambda value: int(value, 0),
        default=DEFAULT_SEED,
        help="base seed for the recovery drill (decimal or 0x hex)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="optional JSON report output path",
    )
    args = parser.parse_args(argv)
    try:
        report = run_all(recovery_scenarios=args.recovery_scenarios, seed=args.seed)
    except G1Error as exc:
        print(f"G1_DRILL status=fail error={exc}", file=sys.stderr)
        return 1
    for task in G1_REQUIRED_FIXTURES + ("COMP", "SERV", "SMP", "DMA", "IO"):
        record = report["fixtures"].get(task, {})
        print(f"G1_FIXTURE task={task} status={record.get('status', 'missing')}")
    for workflow in WORKFLOW_NAMES:
        result = report["workflows"][workflow]
        print(
            f"G1_WORKFLOW_RESULT workflow={workflow} "
            f"software={result['software_status']} "
            f"vm={result['vm_status']} "
            f"physical={result['physical_status']}"
        )
    print(
        "G1_PHYSICAL status=blocked "
        f"cases={report['physical_summary']['cases_total']} "
        f"passed={report['physical_summary']['cases_passed']} "
        f"blocked={report['physical_summary']['cases_blocked']} "
        "reason=no_physical_target_hardware_and_missing_native_drivers"
    )
    print(format_marker(report))
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    if report["status"] == "fail":
        for failure in report["failures"]:
            print(f"G1 failure: {failure}", file=sys.stderr)
        for task, record in report["fixtures"].items():
            if record.get("error"):
                print(f"G1 fixture {task} error: {record['error']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
