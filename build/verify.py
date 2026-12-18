#!/usr/bin/env python3
"""AuxOS single documented verification entry point (Python 3.10+ stdlib only)."""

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
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PINS = REPO_ROOT / "build" / "pins.lock.json"
DEFAULT_OUT_ROOT = REPO_ROOT / "target" / "verify-out"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
QEMU_VERSION_RE = re.compile(r"QEMU emulator version\s+([0-9]+\.[0-9]+\.[0-9]+)")
LD_PROJECT_RE = re.compile(r"PROJECT:(ld-[^\s]+)")
EMBEDDED_MARKER = b"AUXOS_BASE_FIXTURE\0"

BASE_BUILD_INPUTS = (
    ".cargo/config.toml",
    ".gitattributes",
    ".gitignore",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "boot/handoff",
    "drivers/gpu",
    "drivers/native",
    "drivers/npu",
    "drivers/radio",
    "kernel/caps",
    "kernel/devices",
    "kernel/ipc",
    "kernel/memory",
    "kernel/smp",
    "platform/power",
    "runtime/components",
    "runtime/guests",
    "runtime/models",
    "sdk/registry",
    "services/accounting",
    "services/actions",
    "services/agents",
    "services/block",
    "services/collaboration",
    "services/effects",
    "services/evidence",
    "services/evolution",
    "services/identity",
    "services/intent",
    "services/media",
    "services/memory",
    "services/network",
    "services/placement",
    "services/storage",
    "services/supervisor",
    "services/update",
    "spec/authority",
    "spec/tasks",
    "toolchain/host",
    "ui/accessibility",
    "ui/compositor",
    "ui/desktop",
    "ui/generated",
    "ui/graphics",
    "ui/platform",
    "ui/shell",
    "ui/theme",
    "build/pins.lock.json",
    "build/verify.py",
    "build/fixture",
    "build/tests",
    "planning/auxos.graph.json",
    "planning/AuxOS-Roadmap.md",
)

TASK_INPUTS = {
    "BASE": BASE_BUILD_INPUTS,
    "BOARD": BASE_BUILD_INPUTS + ("platform/boards",),
    "BOOT": BASE_BUILD_INPUTS + ("boot",),
    "SPEC": BASE_BUILD_INPUTS + ("spec/authority",),
    "TASK": BASE_BUILD_INPUTS + ("spec/tasks",),
    "RUNE": BASE_BUILD_INPUTS + ("ui/host",),
    "VM": BASE_BUILD_INPUTS + ("boot",),
    "PORT": BASE_BUILD_INPUTS + ("boot", "runtime/auxos"),
    "IPC": BASE_BUILD_INPUTS + ("boot", "kernel/ipc"),
    "CAPS": BASE_BUILD_INPUTS + ("boot", "kernel/caps", "kernel/ipc"),
    "SMP": BASE_BUILD_INPUTS + ("boot", "kernel/smp"),
    "BLOCK": BASE_BUILD_INPUTS + ("services/block",),
    "SERV": BASE_BUILD_INPUTS + ("services/supervisor", "kernel/caps"),
    "KEYS": BASE_BUILD_INPUTS + ("services/identity",),
    "STORE": BASE_BUILD_INPUTS + ("services/storage",),
    "MEM": BASE_BUILD_INPUTS + ("services/memory",),
    "SURFACE": BASE_BUILD_INPUTS + ("boot", "runtime/auxos", "ui/host"),
    "COMP": BASE_BUILD_INPUTS + ("ui/compositor",),
    "DIRECT": BASE_BUILD_INPUTS + ("services/actions",),
    "SHELL": BASE_BUILD_INPUTS + ("ui/shell",),
    "CORPUS": BASE_BUILD_INPUTS + ("verify/outcomes",),
    "WASM": BASE_BUILD_INPUTS + ("runtime/components",),
    "HOST": BASE_BUILD_INPUTS + ("toolchain/host",),
    "BUDGET": BASE_BUILD_INPUTS + ("services/accounting",),
    "PROOF": BASE_BUILD_INPUTS + ("proofs/authority", "spec/authority"),
    "LOCAL": BASE_BUILD_INPUTS + ("runtime/models",),
    "NET": BASE_BUILD_INPUTS + ("services/network",),
    "UPDATE": BASE_BUILD_INPUTS + ("services/update",),
    "RECOVER": BASE_BUILD_INPUTS + ("verify/recovery",),
    "EFFECT": BASE_BUILD_INPUTS + ("services/effects",),
    "AUDIT": BASE_BUILD_INPUTS + ("services/evidence",),
    "AGENT": BASE_BUILD_INPUTS + ("services/agents",),
    "VIEWS": BASE_BUILD_INPUTS + ("ui/generated",),
    "PLAN": BASE_BUILD_INPUTS + ("services/intent",),
    "SHARE": BASE_BUILD_INPUTS + ("services/collaboration",),
    "GPU": BASE_BUILD_INPUTS + ("drivers/gpu",),
    "NPROBE": BASE_BUILD_INPUTS + ("drivers/npu", "platform/boards"),
    "NPU": BASE_BUILD_INPUTS + ("drivers/npu", "platform/boards"),
    "RADIO": BASE_BUILD_INPUTS + ("drivers/radio",),
    "RENDER": BASE_BUILD_INPUTS + ("ui/graphics",),
    "PLACE": BASE_BUILD_INPUTS + ("services/placement",),
    "POWER": BASE_BUILD_INPUTS + ("platform/power",),
    "MEDIA": BASE_BUILD_INPUTS + ("services/media",),
    "ACCESS": BASE_BUILD_INPUTS + ("ui/accessibility",),
    "COMPAT": BASE_BUILD_INPUTS + ("runtime/guests",),
    "REGISTRY": BASE_BUILD_INPUTS + ("sdk/registry",),
    "PATCH": BASE_BUILD_INPUTS + ("services/evolution",),
    "LIFE": BASE_BUILD_INPUTS + ("verify/workflows",),
    "METAL": BASE_BUILD_INPUTS + ("platform/bringup",),
    "DMA": BASE_BUILD_INPUTS + ("kernel/devices",),
    "IO": BASE_BUILD_INPUTS + ("drivers/native",),
    "MOVE": BASE_BUILD_INPUTS + ("research/continuity",),
    "POOL": BASE_BUILD_INPUTS + ("research/compute",),
    "FORK": BASE_BUILD_INPUTS + ("research/prediction",),
    "MIGRATE": BASE_BUILD_INPUTS + ("research/upgrades",),
    "COMPILER": BASE_BUILD_INPUTS + ("toolchain/bootstrap",),
    "FLEET": BASE_BUILD_INPUTS + ("platform/qualification", "platform/boards"),
    "DESK": BASE_BUILD_INPUTS + ("verify/desktop",),
    "G0": BASE_BUILD_INPUTS + ("verify/g0",),
    "G1": BASE_BUILD_INPUTS + ("verify/g1",),
    "G2": BASE_BUILD_INPUTS + ("verify/g2",),
    "G3": BASE_BUILD_INPUTS + ("verify/g3",),
    "G4": BASE_BUILD_INPUTS + ("verify/g4",),
    "G5": BASE_BUILD_INPUTS + ("verify/g5",),
}


class VerificationError(Exception):
    """Raised when a pin, graph, test, or reproducibility check fails."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def require_mapping(parent: dict, key: str, context: str) -> dict:
    if key not in parent or not isinstance(parent[key], dict):
        raise VerificationError(f"missing or invalid mapping pin: {context}.{key}")
    return parent[key]


def require_non_empty_str(parent: dict, key: str, context: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value.strip():
        raise VerificationError(f"missing or empty string pin: {context}.{key}")
    return value.strip()


def require_sha256(parent: dict, key: str, context: str) -> str:
    value = require_non_empty_str(parent, key, context)
    if not HEX64_RE.match(value):
        raise VerificationError(f"invalid sha256 pin at {context}.{key}: {value!r}")
    return value


def require_str_list(parent: dict, key: str, context: str) -> list[str]:
    value = parent.get(key)
    if not isinstance(value, list) or not value:
        raise VerificationError(f"missing or empty list pin: {context}.{key}")
    cleaned = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise VerificationError(f"empty entry in list pin: {context}.{key}")
        cleaned.append(item.strip())
    return cleaned


def validate_toolchain_pin(section: dict, name: str) -> None:
    require_non_empty_str(section, "toolchain", name)
    require_non_empty_str(section, "release", name)
    commit_hash = require_non_empty_str(section, "commit_hash", name)
    if not HEX40_RE.match(commit_hash):
        raise VerificationError(f"invalid commit_hash pin at {name}.commit_hash: {commit_hash!r}")
    require_non_empty_str(section, "commit_date", name)
    require_non_empty_str(section, "host", name)
    require_non_empty_str(section, "llvm_version", name)
    require_str_list(section, "required_targets", name)
    require_str_list(section, "required_components", name)


def load_and_validate_pins(pins_path: Path) -> dict:
    if not pins_path.is_file():
        raise VerificationError(f"pins manifest not found: {pins_path}")
    try:
        data = json.loads(pins_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VerificationError(f"failed to parse pins manifest {pins_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise VerificationError("pins manifest root must be a JSON object")
    if data.get("schema_version") != 1:
        raise VerificationError(f"unsupported pins schema_version: {data.get('schema_version')!r}")

    repro = require_mapping(data, "reproducibility", "pins")
    epoch = repro.get("source_date_epoch")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch <= 0:
        raise VerificationError("missing or invalid pin: pins.reproducibility.source_date_epoch")
    require_non_empty_str(repro, "fixture_package", "pins.reproducibility")
    require_non_empty_str(repro, "fixture_binary", "pins.reproducibility")

    validate_toolchain_pin(require_mapping(data, "rust_host", "pins"), "pins.rust_host")
    validate_toolchain_pin(
        require_mapping(data, "rust_kernel_nightly", "pins"),
        "pins.rust_kernel_nightly",
    )

    py_pin = require_mapping(data, "python", "pins")
    require_non_empty_str(py_pin, "min_version", "pins.python")
    require_non_empty_str(py_pin, "pinned_major_minor", "pins.python")

    linker_pin = require_mapping(data, "darwin_linker", "pins")
    require_non_empty_str(linker_pin, "cc_binary", "pins.darwin_linker")
    require_non_empty_str(linker_pin, "cc_version", "pins.darwin_linker")
    require_non_empty_str(linker_pin, "ld_binary", "pins.darwin_linker")
    require_non_empty_str(linker_pin, "ld_project", "pins.darwin_linker")
    require_non_empty_str(linker_pin, "sdk_version", "pins.darwin_linker")
    require_non_empty_str(linker_pin, "sdk_build_version", "pins.darwin_linker")

    qemu = require_mapping(data, "qemu", "pins")
    require_non_empty_str(qemu, "binary", "pins.qemu")
    require_non_empty_str(qemu, "version", "pins.qemu")
    firmware = require_mapping(qemu, "firmware", "pins.qemu")
    for fw_key in ("edk2_x86_64_code", "edk2_i386_vars"):
        fw_entry = require_mapping(firmware, fw_key, "pins.qemu.firmware")
        require_non_empty_str(fw_entry, "path", f"pins.qemu.firmware.{fw_key}")
        require_sha256(fw_entry, "sha256", f"pins.qemu.firmware.{fw_key}")

    cargo_deps = require_mapping(data, "cargo_dependencies", "pins")
    require_non_empty_str(cargo_deps, "lockfile", "pins.cargo_dependencies")
    require_sha256(cargo_deps, "lockfile_sha256", "pins.cargo_dependencies")
    if cargo_deps.get("offline") is not True:
        raise VerificationError("pins.cargo_dependencies.offline must be true")
    max_ext = cargo_deps.get("external_crates_allowed")
    if not isinstance(max_ext, int) or isinstance(max_ext, bool) or max_ext < 0:
        raise VerificationError("invalid pin: pins.cargo_dependencies.external_crates_allowed")

    handoff = require_mapping(data, "handoff", "pins")
    require_non_empty_str(handoff, "graph_path", "pins.handoff")
    require_sha256(handoff, "graph_sha256", "pins.handoff")
    require_non_empty_str(handoff, "roadmap_path", "pins.handoff")
    require_sha256(handoff, "roadmap_sha256", "pins.handoff")

    return data


def audit_cargo_lock(lock_path: Path, expected_sha256: str, max_external: int) -> dict:
    if not lock_path.is_file():
        raise VerificationError(f"pinned Cargo.lock not found: {lock_path}")
    actual_sha = sha256_file(lock_path)
    if actual_sha != expected_sha256:
        raise VerificationError(
            f"Cargo.lock sha256 mismatch: expected {expected_sha256}, got {actual_sha}"
        )

    packages = []
    external_packages = []
    current: dict[str, str] | None = None
    for raw_line in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            if current is not None:
                packages.append(current)
            current = {}
            continue
        if current is None or not line or line.startswith("#"):
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"')
            if key in ("name", "version", "source"):
                current[key] = val
    if current is not None:
        packages.append(current)

    for pkg in packages:
        if "source" in pkg:
            external_packages.append(pkg.get("name", "<unknown>"))

    if len(external_packages) > max_external:
        raise VerificationError(
            f"Cargo.lock contains {len(external_packages)} external crates "
            f"(limit {max_external}): {sorted(external_packages)}"
        )

    return {
        "lockfile_sha256": actual_sha,
        "package_count": len(packages),
        "external_package_count": len(external_packages),
    }


def parse_version_tuple(version_str: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in version_str.split("."))
    except ValueError as exc:
        raise VerificationError(f"invalid version pin: {version_str!r}") from exc


def run_probe(cmd: list[str], label: str) -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise VerificationError(f"failed to execute {label} ({cmd[0]}): {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise VerificationError(f"{label} failed (exit {result.returncode}): {detail}")
    return result.stdout


def verify_darwin_linker(pin: dict) -> dict:
    if sys.platform != "darwin":
        raise VerificationError(f"pinned host requires darwin, got {sys.platform!r}")

    cc_bin = Path(pin["cc_binary"])
    if not cc_bin.is_file():
        raise VerificationError(f"pinned cc binary not found: {cc_bin}")
    cc_lines = run_probe([str(cc_bin), "--version"], "cc --version").splitlines()
    actual_cc = cc_lines[0].strip() if cc_lines else ""
    if actual_cc != pin["cc_version"]:
        raise VerificationError(
            f"darwin_linker cc_version mismatch: expected {pin['cc_version']!r}, got {actual_cc!r}"
        )

    ld_bin = Path(pin["ld_binary"])
    if not ld_bin.is_file():
        raise VerificationError(f"pinned ld binary not found: {ld_bin}")
    try:
        ld_proc = subprocess.run([str(ld_bin), "-v"], capture_output=True, text=True, check=False)
    except OSError as exc:
        raise VerificationError(f"failed to execute ld -v ({ld_bin}): {exc}") from exc
    if ld_proc.returncode != 0:
        raise VerificationError(
            f"ld -v failed (exit {ld_proc.returncode}): {(ld_proc.stderr or ld_proc.stdout).strip()}"
        )
    ld_out = ld_proc.stdout + ld_proc.stderr
    ld_match = LD_PROJECT_RE.search(ld_out)
    if not ld_match:
        raise VerificationError(f"unable to parse ld project version from output: {ld_out!r}")
    if ld_match.group(1) != pin["ld_project"]:
        raise VerificationError(
            f"darwin_linker ld_project mismatch: expected {pin['ld_project']!r}, "
            f"got {ld_match.group(1)!r}"
        )

    actual_sdk = run_probe(
        ["xcrun", "--sdk", "macosx", "--show-sdk-version"],
        "xcrun --show-sdk-version",
    ).strip()
    if actual_sdk != pin["sdk_version"]:
        raise VerificationError(
            f"darwin_linker sdk_version mismatch: expected {pin['sdk_version']!r}, "
            f"got {actual_sdk!r}"
        )

    actual_sdk_build = run_probe(
        ["xcrun", "--sdk", "macosx", "--show-sdk-build-version"],
        "xcrun --show-sdk-build-version",
    ).strip()
    if actual_sdk_build != pin["sdk_build_version"]:
        raise VerificationError(
            f"darwin_linker sdk_build_version mismatch: expected {pin['sdk_build_version']!r}, "
            f"got {actual_sdk_build!r}"
        )

    return {
        "cc_version": actual_cc,
        "ld_project": ld_match.group(1),
        "sdk_version": actual_sdk,
        "sdk_build_version": actual_sdk_build,
    }


def parse_rustc_vv(output: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in output.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            parsed[key.strip()] = value.strip()
    return parsed


def verify_rust_toolchain(pin: dict, label: str) -> dict:
    channel = pin["toolchain"]
    vv_raw = run_probe(["rustc", f"+{channel}", "-Vv"], f"rustc +{channel} -Vv")
    vv = parse_rustc_vv(vv_raw)

    for pin_key, vv_key in (
        ("release", "release"),
        ("commit_hash", "commit-hash"),
        ("commit_date", "commit-date"),
        ("host", "host"),
        ("llvm_version", "LLVM version"),
    ):
        actual = vv.get(vv_key)
        expected = pin[pin_key]
        if actual != expected:
            raise VerificationError(
                f"{label} {pin_key} mismatch: expected {expected!r}, got {actual!r}"
            )

    installed_targets = set(
        run_probe(
            ["rustup", f"+{channel}", "target", "list", "--installed"],
            f"rustup +{channel} targets",
        ).splitlines()
    )
    missing_targets = [t for t in pin["required_targets"] if t not in installed_targets]
    if missing_targets:
        raise VerificationError(f"{label} missing required targets: {missing_targets}")

    installed_components = set(
        run_probe(
            ["rustup", f"+{channel}", "component", "list", "--installed"],
            f"rustup +{channel} components",
        ).splitlines()
    )
    host = pin["host"]
    missing_components = [
        comp
        for comp in pin["required_components"]
        if comp not in installed_components and f"{comp}-{host}" not in installed_components
    ]
    if missing_components:
        raise VerificationError(f"{label} missing required components: {missing_components}")

    return {
        "toolchain": channel,
        "release": vv["release"],
        "commit_hash": vv["commit-hash"],
        "host": vv["host"],
        "llvm_version": vv["LLVM version"],
    }


def check_pins(pins_path: Path, repo_root: Path) -> tuple[dict, dict]:
    # Phase 1: Schema and completeness checks (zero subprocesses).
    pins = load_and_validate_pins(pins_path)

    # Phase 2: File hash and offline dependency checks (zero subprocesses).
    cargo_deps = pins["cargo_dependencies"]
    cargo_audit = audit_cargo_lock(
        repo_root / cargo_deps["lockfile"],
        cargo_deps["lockfile_sha256"],
        cargo_deps["external_crates_allowed"],
    )

    handoff = pins["handoff"]
    for path_key, hash_key in (("graph_path", "graph_sha256"), ("roadmap_path", "roadmap_sha256")):
        target_file = repo_root / handoff[path_key]
        if not target_file.is_file():
            raise VerificationError(f"pinned handoff file not found: {target_file}")
        actual_hash = sha256_file(target_file)
        if actual_hash != handoff[hash_key]:
            raise VerificationError(
                f"handoff pin mismatch for {handoff[path_key]}: "
                f"expected {handoff[hash_key]}, got {actual_hash}"
            )

    firmware_verified = {}
    for fw_name, fw_spec in pins["qemu"]["firmware"].items():
        fw_path = Path(fw_spec["path"])
        if not fw_path.is_file():
            raise VerificationError(f"pinned firmware file not found: {fw_path}")
        actual_fw_hash = sha256_file(fw_path)
        if actual_fw_hash != fw_spec["sha256"]:
            raise VerificationError(
                f"firmware sha256 mismatch for {fw_name}: "
                f"expected {fw_spec['sha256']}, got {actual_fw_hash}"
            )
        firmware_verified[fw_name] = actual_fw_hash

    # Phase 3: Python runtime version check (in-process).
    py_pin = pins["python"]
    min_ver = parse_version_tuple(py_pin["min_version"])
    if sys.version_info[: len(min_ver)] < min_ver:
        raise VerificationError(
            f"Python version {sys.version_info.major}.{sys.version_info.minor} "
            f"below minimum {py_pin['min_version']}"
        )
    actual_py_mm = f"{sys.version_info.major}.{sys.version_info.minor}"
    if actual_py_mm != py_pin["pinned_major_minor"]:
        raise VerificationError(
            f"Python major.minor mismatch: expected {py_pin['pinned_major_minor']}, "
            f"got {actual_py_mm}"
        )

    # Phase 4: Read-only tool metadata probes (never invokes cargo or compilation).
    qemu_bin = Path(pins["qemu"]["binary"])
    if not qemu_bin.is_file():
        raise VerificationError(f"pinned QEMU binary not found: {qemu_bin}")
    qemu_out = run_probe([str(qemu_bin), "--version"], "qemu --version")
    match = QEMU_VERSION_RE.search(qemu_out)
    if not match:
        raise VerificationError(f"unable to parse QEMU version from output: {qemu_out!r}")
    if match.group(1) != pins["qemu"]["version"]:
        raise VerificationError(
            f"QEMU version mismatch: expected {pins['qemu']['version']!r}, got {match.group(1)!r}"
        )

    darwin_linker = verify_darwin_linker(pins["darwin_linker"])
    rust_host = verify_rust_toolchain(pins["rust_host"], "rust_host")
    rust_nightly = verify_rust_toolchain(pins["rust_kernel_nightly"], "rust_kernel_nightly")

    report = {
        "pins_manifest_sha256": sha256_file(pins_path),
        "darwin_linker": darwin_linker,
        "rust_host": rust_host,
        "rust_kernel_nightly": rust_nightly,
        "python": actual_py_mm,
        "qemu_version": match.group(1),
        "firmware_sha256": firmware_verified,
        "cargo_dependencies": cargo_audit,
        "handoff_sha256": {
            "graph": handoff["graph_sha256"],
            "roadmap": handoff["roadmap_sha256"],
        },
        "source_date_epoch": pins["reproducibility"]["source_date_epoch"],
    }
    return pins, report


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def task_env(pins: dict) -> dict[str, str]:
    host_env = pins["rust_host"]["host"].upper().replace("-", "_")
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["CARGO_TERM_COLOR"] = "never"
    env[f"CARGO_TARGET_{host_env}_LINKER"] = pins["darwin_linker"]["cc_binary"]
    return env


def run_logged(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    log_path: Path,
    label: str,
) -> dict:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise VerificationError(f"{label} failed to start: {exc}") from exc

    log_body = (
        f"$ {' '.join(cmd)}\n"
        f"exit_code={proc.returncode}\n"
        f"--- stdout ---\n{proc.stdout}"
        f"--- stderr ---\n{proc.stderr}"
    )
    log_path.write_text(log_body, encoding="utf-8")
    return {
        "command": cmd,
        "exit_code": proc.returncode,
        "log_file": log_path.name,
        "log_sha256": sha256_file(log_path),
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def run_checked(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    log_path: Path,
    label: str,
) -> dict:
    result = run_logged(cmd, cwd=cwd, env=env, log_path=log_path, label=label)
    if result["exit_code"] != 0:
        detail = (result["stderr"] or result["stdout"]).strip()[:400]
        raise VerificationError(
            f"{label} failed with exit {result['exit_code']} (see {log_path}): {detail}"
        )
    return result


def step_record(name: str, result: dict) -> dict:
    return {
        "name": name,
        "log_file": result["log_file"],
        "log_sha256": result["log_sha256"],
    }


def require_task_path(path: Path, task_id: str) -> None:
    if not path.exists():
        raise VerificationError(f"{task_id} source path not present: {path}")


def git_source_state(repo_root: Path, input_paths: tuple[str, ...] = BASE_BUILD_INPUTS) -> dict:
    rev = run_probe(["git", "-C", str(repo_root), "rev-parse", "HEAD"], "git rev-parse HEAD").strip()
    status_out = run_probe(
        ["git", "-C", str(repo_root), "status", "--porcelain", "--", *input_paths],
        "git status (task inputs)",
    )
    dirty_inputs = [line for line in status_out.splitlines() if line.strip()]
    return {
        "revision": rev,
        "clean_inputs": not dirty_inputs,
        "dirty_inputs": dirty_inputs,
    }


def task_report_header(
    task_id: str,
    source_state: dict,
    invoked_command: list[str],
    pin_report: dict,
) -> dict:
    return {
        "task": task_id,
        "status": "passed",
        "revision": source_state["revision"],
        "clean_inputs": source_state["clean_inputs"],
        "dirty_inputs": source_state["dirty_inputs"],
        "command": invoked_command,
        "pins": pin_report,
    }


def check_graph(repo_root: Path, state_path: Path, out_dir: Path) -> dict:
    logs_dir = out_dir / "logs"
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    ready_script = repo_root / "planning" / "ready.py"
    empty_state = repo_root / "planning" / "state.empty.json"

    empty_res = run_checked(
        [sys.executable, "-B", str(ready_script), "--state", str(empty_state)],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / "graph-empty.log",
        label="planning/ready.py (state.empty.json)",
    )
    state_res = run_checked(
        [sys.executable, "-B", str(ready_script), "--state", str(state_path)],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / "graph-state.log",
        label=f"planning/ready.py ({state_path.name})",
    )
    unit_res = run_checked(
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", "planning", "-v"],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / "graph-unittest.log",
        label="planning unit tests",
    )

    state_summary = json.loads(state_res["stdout"])
    report = {
        "empty_state": json.loads(empty_res["stdout"]),
        "working_state": state_summary,
        "logs": [
            {"file": empty_res["log_file"], "sha256": empty_res["log_sha256"]},
            {"file": state_res["log_file"], "sha256": state_res["log_sha256"]},
            {"file": unit_res["log_file"], "sha256": unit_res["log_sha256"]},
        ],
    }
    write_json(out_dir / "check-graph.json", report)
    return report


ROOT_WORKSPACE_MEMBER_DIRS = (
    "build/fixture",
    "boot/handoff",
    "drivers/gpu",
    "drivers/native",
    "drivers/npu",
    "drivers/radio",
    "kernel/caps",
    "kernel/devices",
    "kernel/ipc",
    "kernel/memory",
    "kernel/smp",
    "platform/power",
    "runtime/components",
    "runtime/guests",
    "runtime/models",
    "sdk/registry",
    "services/accounting",
    "services/actions",
    "services/agents",
    "services/block",
    "services/collaboration",
    "services/effects",
    "services/evidence",
    "services/evolution",
    "services/identity",
    "services/intent",
    "services/media",
    "services/memory",
    "services/network",
    "services/placement",
    "services/storage",
    "services/supervisor",
    "services/update",
    "spec/authority",
    "spec/tasks",
    "toolchain/host",
    "ui/accessibility",
    "ui/compositor",
    "ui/desktop",
    "ui/generated",
    "ui/graphics",
    "ui/platform",
    "ui/shell",
    "ui/theme",
)


def copy_base_workspace(repo_root: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for rel_file in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
        shutil.copy2(repo_root / rel_file, dest / rel_file)
    ignore = shutil.ignore_patterns("target", "__pycache__", "*.pyc")
    shutil.copytree(repo_root / ".cargo", dest / ".cargo", ignore=ignore)
    for rel_dir in ROOT_WORKSPACE_MEMBER_DIRS:
        shutil.copytree(repo_root / rel_dir, dest / rel_dir, ignore=ignore)


def build_unsigned_fixture(
    repo_root: Path,
    pins: dict,
    label: str,
    temp_root: Path,
    sysroot: str,
    logs_dir: Path,
) -> tuple[bytes, dict]:
    src_dir = temp_root / f"src-{label}"
    target_dir = temp_root / f"target-{label}"
    copy_base_workspace(repo_root, src_dir)

    channel = pins["rust_host"]["toolchain"]
    package = pins["reproducibility"]["fixture_package"]
    binary_name = pins["reproducibility"]["fixture_binary"]
    epoch = str(pins["reproducibility"]["source_date_epoch"])
    cargo_home = os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))
    rustup_home = os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))

    rustflags = [
        f"--remap-path-prefix={src_dir}=/auxos-src",
        f"--remap-path-prefix={src_dir.resolve()}=/auxos-src",
        f"--remap-path-prefix={target_dir}=/auxos-target",
        f"--remap-path-prefix={target_dir.resolve()}=/auxos-target",
        f"--remap-path-prefix={cargo_home}=/cargo-home",
        f"--remap-path-prefix={sysroot}=/rust-sysroot",
        f"--remap-path-prefix={Path.home()}=/user-home",
        "-C",
        f"linker={pins['darwin_linker']['cc_binary']}",
        "-C",
        "link-arg=-Wl,-no_uuid",
        "-C",
        "link-arg=-Wl,-no_adhoc_codesign",
    ]

    clean_env = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
        "RUSTUP_HOME": rustup_home,
        "CARGO_HOME": cargo_home,
        "SOURCE_DATE_EPOCH": epoch,
        "ZERO_AR_DATE": "1",
        "CARGO_INCREMENTAL": "0",
        "CARGO_TERM_COLOR": "never",
        "LC_ALL": "C",
        "TZ": "UTC",
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(rustflags),
    }

    cmd = [
        "cargo",
        f"+{channel}",
        "build",
        "--release",
        "--offline",
        "--locked",
        "-p",
        package,
        "--target-dir",
        str(target_dir),
    ]
    log_res = run_checked(
        cmd,
        cwd=src_dir,
        env=clean_env,
        log_path=logs_dir / f"repro-build-{label}.log",
        label=f"repro-build ({label})",
    )

    binary_path = target_dir / "release" / binary_name
    if not binary_path.is_file():
        raise VerificationError(f"expected fixture binary missing: {binary_path}")

    binary_bytes = binary_path.read_bytes()
    if not binary_bytes:
        raise VerificationError(f"fixture binary is empty: {binary_path}")
    if EMBEDDED_MARKER not in binary_bytes:
        raise VerificationError("embedded AUXOS_BASE_FIXTURE metadata marker missing from binary")

    leak_candidates = [
        "/Users/",
        str(Path.home()),
        str(repo_root),
        str(src_dir),
        str(src_dir.resolve()),
        str(target_dir),
        str(target_dir.resolve()),
    ]
    leaked = [item for item in leak_candidates if item.encode("utf-8") in binary_bytes]
    if leaked:
        raise VerificationError(f"host path leaked into reproducible binary: {leaked}")

    otool_out = run_probe(["otool", "-l", str(binary_path)], "otool -l")
    unsigned = "LC_CODE_SIGNATURE" not in otool_out
    no_uuid = "LC_UUID" not in otool_out
    if not unsigned:
        raise VerificationError("fixture binary unexpectedly contains LC_CODE_SIGNATURE")
    if not no_uuid:
        raise VerificationError("fixture binary unexpectedly contains LC_UUID")

    summary = {
        "label": label,
        "size_bytes": len(binary_bytes),
        "sha256": sha256_bytes(binary_bytes),
        "embedded_marker_present": True,
        "unsigned": unsigned,
        "no_uuid": no_uuid,
        "host_path_leaks": [],
        "log_file": log_res["log_file"],
        "log_sha256": log_res["log_sha256"],
    }
    return binary_bytes, summary


def execute_repro_build(pins: dict, pin_report: dict, repo_root: Path, out_dir: Path) -> dict:
    channel = pins["rust_host"]["toolchain"]
    sysroot = run_probe(["rustc", f"+{channel}", "--print", "sysroot"], "rustc sysroot").strip()

    logs_dir = out_dir / "logs"
    with tempfile.TemporaryDirectory(prefix="auxos-repro-") as tmp:
        temp_root = Path(tmp)
        bytes_a, build_a = build_unsigned_fixture(
            repo_root, pins, "alpha", temp_root, sysroot, logs_dir
        )
        bytes_b, build_b = build_unsigned_fixture(
            repo_root, pins, "beta-longer-directory-name", temp_root, sysroot, logs_dir
        )

    if bytes_a != bytes_b or build_a["sha256"] != build_b["sha256"]:
        raise VerificationError(
            f"reproducibility failure: alpha={build_a['sha256']} != beta={build_b['sha256']}"
        )

    report = {
        "status": "passed",
        "byte_identical": True,
        "fixture_sha256": build_a["sha256"],
        "fixture_size_bytes": build_a["size_bytes"],
        "unsigned": build_a["unsigned"] and build_b["unsigned"],
        "builds": [build_a, build_b],
        "pins": pin_report,
    }
    write_json(out_dir / "repro-build.json", report)
    return report


def run_repro_build(pins_path: Path, repo_root: Path, out_dir: Path) -> dict:
    # Pin gate MUST succeed before invoking cargo.
    pins, pin_report = check_pins(pins_path, repo_root)
    return execute_repro_build(pins, pin_report, repo_root, out_dir)


def execute_tests(pins: dict, pin_report: dict, repo_root: Path, out_dir: Path) -> dict:
    channel = pins["rust_host"]["toolchain"]
    binary_name = pins["reproducibility"]["fixture_binary"]
    logs_dir = out_dir / "logs"
    env = task_env(pins)

    with tempfile.TemporaryDirectory(prefix="auxos-test-target-") as tmp_target:
        target_dir = Path(tmp_target)
        rust_test = run_checked(
            [
                "cargo",
                f"+{channel}",
                "test",
                "--offline",
                "--locked",
                "--workspace",
                "--target-dir",
                str(target_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "cargo-test.log",
            label="cargo test",
        )
        rust_clippy = run_checked(
            [
                "cargo",
                f"+{channel}",
                "clippy",
                "--offline",
                "--locked",
                "--workspace",
                "--all-targets",
                "--target-dir",
                str(target_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "cargo-clippy.log",
            label="cargo clippy",
        )
        rust_fmt = run_checked(
            ["cargo", f"+{channel}", "fmt", "--all", "--", "--check"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "cargo-fmt.log",
            label="cargo fmt --check",
        )
        rust_build_dev = run_checked(
            [
                "cargo",
                f"+{channel}",
                "build",
                "--offline",
                "--locked",
                "-p",
                pins["reproducibility"]["fixture_package"],
                "--target-dir",
                str(target_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "cargo-build-dev.log",
            label="cargo build (dev fixture)",
        )
        fixture_bin = target_dir / "debug" / binary_name
        fixture_ok = run_checked(
            [str(fixture_bin), "--verify-self"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "fixture-verify-self.log",
            label="fixture --verify-self",
        )
        manifest_payload = json.loads(fixture_ok["stdout"])
        if manifest_payload.get("package_name") != pins["reproducibility"]["fixture_package"]:
            raise VerificationError(f"unexpected fixture manifest output: {manifest_payload!r}")

        fixture_bad = run_logged(
            [str(fixture_bin), "--unknown-flag"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "fixture-negative-cli.log",
            label="fixture negative CLI test",
        )
        if fixture_bad["exit_code"] == 0:
            raise VerificationError("fixture unexpectedly accepted --unknown-flag")

    py_tests = run_checked(
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", "build/tests", "-v"],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / "build-unittest.log",
        label="build verification unit tests",
    )

    report = {
        "status": "passed",
        "fixture_manifest": manifest_payload,
        "pins": pin_report,
        "steps": [
            step_record("cargo_test", rust_test),
            step_record("cargo_clippy", rust_clippy),
            step_record("cargo_fmt", rust_fmt),
            step_record("cargo_build_dev", rust_build_dev),
            step_record("fixture_verify_self", fixture_ok),
            {
                "name": "fixture_negative_cli",
                "exit_code": fixture_bad["exit_code"],
                "log_file": fixture_bad["log_file"],
                "log_sha256": fixture_bad["log_sha256"],
            },
            step_record("build_unittest", py_tests),
        ],
    }
    write_json(out_dir / "test.json", report)
    return report


def run_tests(pins_path: Path, repo_root: Path, out_dir: Path) -> dict:
    # Pin gate MUST succeed before invoking cargo.
    pins, pin_report = check_pins(pins_path, repo_root)
    return execute_tests(pins, pin_report, repo_root, out_dir)


def execute_verify_base(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    source_state = git_source_state(repo_root, TASK_INPUTS["BASE"])
    graph_report = check_graph(repo_root, repo_root / "planning" / "state.json", out_dir)
    test_report = execute_tests(pins, pin_report, repo_root, out_dir)
    repro_report = execute_repro_build(pins, pin_report, repo_root, out_dir)

    report = task_report_header("BASE", source_state, invoked_command, pin_report)
    report["graph"] = graph_report
    report["tests"] = {
        "status": test_report["status"],
        "fixture_manifest": test_report["fixture_manifest"],
        "steps": test_report["steps"],
    }
    report["repro_build"] = {
        "status": repro_report["status"],
        "byte_identical": repro_report["byte_identical"],
        "fixture_sha256": repro_report["fixture_sha256"],
        "fixture_size_bytes": repro_report["fixture_size_bytes"],
        "unsigned": repro_report["unsigned"],
        "builds": repro_report["builds"],
    }
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_board(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    board_dir = repo_root / "platform" / "boards"
    validate_py = board_dir / "validate.py"
    require_task_path(validate_py, "BOARD")

    source_state = git_source_state(repo_root, TASK_INPUTS["BOARD"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)

    validate_res = run_checked(
        [sys.executable, "-B", str(validate_py)],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / "board-validate.log",
        label="BOARD validate.py",
    )

    with tempfile.TemporaryDirectory(prefix="auxos-board-gaps-") as tmp:
        gaps_a = Path(tmp) / "gaps-1.json"
        gaps_b = Path(tmp) / "gaps-2.json"
        report_a = run_checked(
            [sys.executable, "-B", str(validate_py), "--report", "json", "--output", str(gaps_a)],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "board-gaps-1.log",
            label="BOARD gap report (run 1)",
        )
        report_b = run_checked(
            [sys.executable, "-B", str(validate_py), "--report", "json", "--output", str(gaps_b)],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "board-gaps-2.log",
            label="BOARD gap report (run 2)",
        )
        bytes_a = gaps_a.read_bytes()
        bytes_b = gaps_b.read_bytes()
        if bytes_a != bytes_b:
            raise VerificationError("BOARD JSON gap report is not deterministic across two runs")
        gaps_dest = out_dir / "gaps.json"
        gaps_dest.parent.mkdir(parents=True, exist_ok=True)
        gaps_dest.write_bytes(bytes_a)
        gaps_sha = sha256_bytes(bytes_a)

    unit_res = run_checked(
        [sys.executable, "-B", "-m", "unittest", "-v"],
        cwd=board_dir,
        env=env,
        log_path=logs_dir / "board-unittest.log",
        label="BOARD unit tests",
    )

    report = task_report_header("BOARD", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "gaps_json": "gaps.json",
        "gaps_json_sha256": gaps_sha,
        "gaps_byte_identical": True,
    }
    report["steps"] = [
        step_record("board_validate", validate_res),
        step_record("board_gaps_run1", report_a),
        step_record("board_gaps_run2", report_b),
        step_record("board_unittest", unit_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_boot(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    boot_dir = repo_root / "boot"
    boot_manifest = boot_dir / "Cargo.toml"
    root_manifest = repo_root / "Cargo.toml"
    boot_harness = boot_dir / "qemu" / "run_boot_test.py"
    require_task_path(boot_manifest, "BOOT")
    require_task_path(boot_dir / "handoff" / "Cargo.toml", "BOOT")
    require_task_path(boot_harness, "BOOT")

    source_state = git_source_state(repo_root, TASK_INPUTS["BOOT"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    nightly = pins["rust_kernel_nightly"]["toolchain"]

    with tempfile.TemporaryDirectory(prefix="auxos-boot-verify-") as tmp:
        tmp_root = Path(tmp)
        clippy_dir = tmp_root / "clippy"
        host_dir = tmp_root / "host"
        qemu_dir = tmp_root / "qemu"
        qemu_report_path = out_dir / "qemu-report.json"

        fmt_res = run_checked(
            ["cargo", f"+{stable}", "fmt", "--manifest-path", str(boot_manifest), "--all", "--", "--check"],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "boot-fmt.log",
            label="BOOT cargo fmt",
        )
        fmt_handoff_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-boot-handoff",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "boot-fmt-handoff.log",
            label="BOOT cargo fmt (handoff)",
        )
        clippy_handoff = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-boot-handoff",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "boot-clippy-handoff.log",
            label="BOOT clippy handoff",
        )
        clippy_uefi = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-uefi-loader",
                "--target",
                "x86_64-unknown-uefi",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "boot-clippy-uefi.log",
            label="BOOT clippy uefi-loader",
        )
        clippy_uefi_neg = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-uefi-loader",
                "--target",
                "x86_64-unknown-uefi",
                "--features",
                "test-malformed-handoff",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "boot-clippy-uefi-neg.log",
            label="BOOT clippy uefi-loader (test-malformed-handoff)",
        )
        clippy_kernel = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-boot-kernel",
                "-Z",
                "build-std=core,compiler_builtins",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-unknown-none",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "boot-clippy-kernel.log",
            label="BOOT clippy kernel",
        )
        clippy_kernel_neg = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-boot-kernel",
                "-Z",
                "build-std=core,compiler_builtins",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-unknown-none",
                "--features",
                "test-fatal-exception",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "boot-clippy-kernel-neg.log",
            label="BOOT clippy kernel (test-fatal-exception)",
        )
        test_handoff = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-boot-handoff",
                "--offline",
                "--locked",
                "--target-dir",
                str(host_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "boot-test-handoff.log",
            label="BOOT cargo test handoff",
        )
        qemu_res = run_checked(
            [
                sys.executable,
                "-B",
                "-O",
                str(boot_harness),
                "--target-dir",
                str(qemu_dir),
                "--report",
                str(qemu_report_path),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "boot-qemu.log",
            label="BOOT QEMU harness",
        )

    if not qemu_report_path.is_file():
        raise VerificationError(f"BOOT QEMU harness did not produce report: {qemu_report_path}")

    report = task_report_header("BOOT", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "qemu_report": qemu_report_path.name,
        "qemu_report_sha256": sha256_file(qemu_report_path),
    }
    report["steps"] = [
        step_record("boot_fmt", fmt_res),
        step_record("boot_fmt_handoff", fmt_handoff_res),
        step_record("boot_clippy_handoff", clippy_handoff),
        step_record("boot_clippy_uefi", clippy_uefi),
        step_record("boot_clippy_uefi_neg", clippy_uefi_neg),
        step_record("boot_clippy_kernel", clippy_kernel),
        step_record("boot_clippy_kernel_neg", clippy_kernel_neg),
        step_record("boot_test_handoff", test_handoff),
        step_record("boot_qemu", qemu_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_spec(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    spec_manifest = repo_root / "spec" / "authority" / "Cargo.toml"
    require_task_path(spec_manifest, "SPEC")

    source_state = git_source_state(repo_root, TASK_INPUTS["SPEC"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]

    with tempfile.TemporaryDirectory(prefix="auxos-spec-verify-") as tmp:
        target_dir = Path(tmp)
        fmt_res = run_checked(
            ["cargo", f"+{stable}", "fmt", "--manifest-path", str(spec_manifest), "--check"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "spec-fmt.log",
            label="SPEC cargo fmt",
        )
        clippy_nostd = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(spec_manifest),
                "--no-default-features",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "spec-clippy-nostd.log",
            label="SPEC clippy (no_std)",
        )
        clippy_all = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(spec_manifest),
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "spec-clippy-all.log",
            label="SPEC clippy (all targets)",
        )
        clippy_fault = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(spec_manifest),
                "--all-targets",
                "--features",
                "fault-injection",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "spec-clippy-fault.log",
            label="SPEC clippy (fault-injection)",
        )
        test_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(spec_manifest),
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "spec-test.log",
            label="SPEC cargo test",
        )
        explore_prod = run_checked(
            [
                "cargo",
                f"+{stable}",
                "run",
                "--manifest-path",
                str(spec_manifest),
                "--release",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--bin",
                "explore",
                "--",
                "verify-fixtures",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "spec-explore-prod.log",
            label="SPEC explore verify-fixtures",
        )
        explore_fault = run_checked(
            [
                "cargo",
                f"+{stable}",
                "run",
                "--manifest-path",
                str(spec_manifest),
                "--features",
                "fault-injection",
                "--release",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--bin",
                "explore",
                "--",
                "verify-fixtures",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "spec-explore-fault.log",
            label="SPEC explore verify-fixtures (fault-injection)",
        )

    report = task_report_header("SPEC", source_state, invoked_command, pin_report)
    report["steps"] = [
        step_record("spec_fmt", fmt_res),
        step_record("spec_clippy_nostd", clippy_nostd),
        step_record("spec_clippy_all", clippy_all),
        step_record("spec_clippy_fault", clippy_fault),
        step_record("spec_test", test_res),
        step_record("spec_explore_prod", explore_prod),
        step_record("spec_explore_fault", explore_fault),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_task(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    task_dir = repo_root / "spec" / "tasks"
    task_manifest = task_dir / "Cargo.toml"
    roundtrip_py = task_dir / "verify_roundtrip.py"
    require_task_path(task_manifest, "TASK")
    require_task_path(roundtrip_py, "TASK")

    source_state = git_source_state(repo_root, TASK_INPUTS["TASK"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]

    with tempfile.TemporaryDirectory(prefix="auxos-task-verify-") as tmp:
        target_dir = Path(tmp)
        fmt_res = run_checked(
            ["cargo", f"+{stable}", "fmt", "--manifest-path", str(task_manifest), "--check"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "task-fmt.log",
            label="TASK cargo fmt",
        )
        clippy_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(task_manifest),
                "--offline",
                "--locked",
                "--all-targets",
                "--target-dir",
                str(target_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "task-clippy.log",
            label="TASK cargo clippy",
        )
        rust_test = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(task_manifest),
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "task-rust-test.log",
            label="TASK cargo test",
        )
        py_test = run_checked(
            [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(task_dir / "python"), "-v"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "task-python-test.log",
            label="TASK Python unit tests",
        )
        roundtrip_res = run_checked(
            [sys.executable, "-B", "-O", str(roundtrip_py), "--target-dir", str(target_dir)],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "task-roundtrip.log",
            label="TASK cross-consumer round-trip",
        )

    report = task_report_header("TASK", source_state, invoked_command, pin_report)
    report["steps"] = [
        step_record("task_fmt", fmt_res),
        step_record("task_clippy", clippy_res),
        step_record("task_rust_test", rust_test),
        step_record("task_python_test", py_test),
        step_record("task_roundtrip", roundtrip_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def hash_directory_files(directory: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for file_path in sorted(p for p in directory.rglob("*") if p.is_file()):
        digests[str(file_path.relative_to(directory))] = sha256_file(file_path)
    return digests


def rune_cargo_env(
    pins: dict,
    rune_dir: Path,
    tmp_root: Path,
) -> tuple[dict[str, str], list[str], str]:
    env = task_env(pins)
    vendor_env = os.environ.get("AUXOS_VENDOR_DIR", "").strip()
    if vendor_env:
        vendor_dir = Path(vendor_env).expanduser().resolve()
        if not vendor_dir.is_dir():
            raise VerificationError(f"AUXOS_VENDOR_DIR is not an existing directory: {vendor_dir}")
        config_path = next(
            (
                candidate
                for candidate in (vendor_dir / "config.toml", vendor_dir / ".cargo" / "config.toml")
                if candidate.is_file()
            ),
            None,
        )
        if config_path is None:
            raise VerificationError(
                "AUXOS_VENDOR_DIR missing Cargo vendor config "
                f"(expected config.toml or .cargo/config.toml): {vendor_dir}"
            )
        empty_cargo_home = tmp_root / "empty-cargo-home"
        empty_cargo_home.mkdir(parents=True, exist_ok=True)
        env["CARGO_HOME"] = str(empty_cargo_home)
        return env, ["--config", str(config_path)], "vendored_external"

    has_vendor_config = (rune_dir / "vendor").is_dir() and (
        rune_dir / ".cargo" / "config.toml"
    ).is_file()
    if has_vendor_config:
        empty_cargo_home = tmp_root / "empty-cargo-home"
        empty_cargo_home.mkdir(parents=True, exist_ok=True)
        env["CARGO_HOME"] = str(empty_cargo_home)
        return env, [], "vendored"
    return env, [], "host_cargo_home_cache_transitional"


def execute_verify_rune(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    rune_dir = repo_root / "ui" / "host"
    rune_manifest = rune_dir / "Cargo.toml"
    require_task_path(rune_manifest, "RUNE")

    source_state = git_source_state(repo_root, TASK_INPUTS["RUNE"])
    logs_dir = out_dir / "logs"
    stable = pins["rust_host"]["toolchain"]

    with tempfile.TemporaryDirectory(prefix="auxos-rune-verify-") as tmp:
        tmp_root = Path(tmp)
        env, extra_cargo_args, dependency_isolation = rune_cargo_env(pins, rune_dir, tmp_root)
        target_dir = tmp_root / "target"
        export_1 = tmp_root / "export-1"
        export_2 = tmp_root / "export-2"

        fmt_res = run_checked(
            ["cargo", f"+{stable}", "fmt", "--manifest-path", str(rune_manifest), "--check"],
            cwd=rune_dir,
            env=env,
            log_path=logs_dir / "rune-fmt.log",
            label="RUNE cargo fmt",
        )
        clippy_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                *extra_cargo_args,
                "--manifest-path",
                str(rune_manifest),
                "--offline",
                "--locked",
                "--all-targets",
                "--target-dir",
                str(target_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=rune_dir,
            env=env,
            log_path=logs_dir / "rune-clippy.log",
            label="RUNE cargo clippy",
        )
        test_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                *extra_cargo_args,
                "--manifest-path",
                str(rune_manifest),
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
            ],
            cwd=rune_dir,
            env=env,
            log_path=logs_dir / "rune-test.log",
            label="RUNE cargo test",
        )
        exp1_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "run",
                *extra_cargo_args,
                "--manifest-path",
                str(rune_manifest),
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--bin",
                "export_fixture",
                "--",
                "--out",
                str(export_1),
            ],
            cwd=rune_dir,
            env=env,
            log_path=logs_dir / "rune-export-1.log",
            label="RUNE fixture export (run 1)",
        )
        exp2_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "run",
                *extra_cargo_args,
                "--manifest-path",
                str(rune_manifest),
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--bin",
                "export_fixture",
                "--",
                "--out",
                str(export_2),
            ],
            cwd=rune_dir,
            env=env,
            log_path=logs_dir / "rune-export-2.log",
            label="RUNE fixture export (run 2)",
        )

        hashes_1 = hash_directory_files(export_1)
        hashes_2 = hash_directory_files(export_2)
        if not hashes_1 or hashes_1 != hashes_2:
            raise VerificationError(
                f"RUNE exported fixtures diverged across two clean runs: {hashes_1} != {hashes_2}"
            )

    report = task_report_header("RUNE", source_state, invoked_command, pin_report)
    report["dependency_isolation"] = dependency_isolation
    report["artifacts"] = {
        "export_byte_identical": True,
        "exported_files_sha256": hashes_1,
    }
    report["steps"] = [
        step_record("rune_fmt", fmt_res),
        step_record("rune_clippy", clippy_res),
        step_record("rune_test", test_res),
        step_record("rune_export_1", exp1_res),
        step_record("rune_export_2", exp2_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_vm(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    boot_dir = repo_root / "boot"
    boot_manifest = boot_dir / "Cargo.toml"
    kernel_manifest = boot_dir / "kernel" / "Cargo.toml"
    memory_manifest = repo_root / "kernel" / "memory" / "Cargo.toml"
    root_manifest = repo_root / "Cargo.toml"
    vm_harness = boot_dir / "qemu" / "run_vm_test.py"
    require_task_path(boot_manifest, "VM")
    require_task_path(kernel_manifest, "VM")
    require_task_path(memory_manifest, "VM")
    require_task_path(vm_harness, "VM")

    source_state = git_source_state(repo_root, TASK_INPUTS["VM"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    nightly = pins["rust_kernel_nightly"]["toolchain"]

    with tempfile.TemporaryDirectory(prefix="auxos-vm-verify-") as tmp:
        tmp_root = Path(tmp)
        clippy_dir = tmp_root / "clippy"
        host_dir = tmp_root / "host"
        qemu_dir = tmp_root / "qemu"
        vm_report_path = out_dir / "vm-report.json"

        fmt_boot = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(boot_manifest),
                "--all",
                "--",
                "--check",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "vm-fmt-boot.log",
            label="VM boot cargo fmt",
        )
        fmt_memory = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-memory",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "vm-fmt-memory.log",
            label="VM kernel/memory cargo fmt",
        )
        clippy_memory = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-memory",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "vm-clippy-memory.log",
            label="VM kernel/memory clippy",
        )
        test_memory = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-memory",
                "--offline",
                "--locked",
                "--target-dir",
                str(host_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "vm-test-memory.log",
            label="VM kernel/memory unit tests",
        )
        clippy_kernel = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-boot-kernel",
                "-Z",
                "build-std=core,compiler_builtins",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-unknown-none",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "vm-clippy-kernel.log",
            label="VM kernel clippy",
        )
        qemu_res = run_checked(
            [
                sys.executable,
                "-B",
                "-O",
                str(vm_harness),
                "--target-dir",
                str(qemu_dir),
                "--report",
                str(vm_report_path),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "vm-qemu.log",
            label="VM QEMU harness",
        )

    if not vm_report_path.is_file():
        raise VerificationError(f"VM QEMU harness did not produce report: {vm_report_path}")
    vm_payload = json.loads(vm_report_path.read_text(encoding="utf-8"))
    if vm_payload.get("status") != "PASS":
        raise VerificationError(f"VM QEMU report did not pass: {vm_payload!r}")

    report = task_report_header("VM", source_state, invoked_command, pin_report)
    report["environment"] = vm_payload.get("environment")
    report["artifacts"] = {
        "vm_report": vm_report_path.name,
        "vm_report_sha256": sha256_file(vm_report_path),
        "vm_lines": vm_payload.get("vm_lines", []),
    }
    report["steps"] = [
        step_record("vm_fmt_boot", fmt_boot),
        step_record("vm_fmt_memory", fmt_memory),
        step_record("vm_clippy_memory", clippy_memory),
        step_record("vm_test_memory", test_memory),
        step_record("vm_clippy_kernel", clippy_kernel),
        step_record("vm_qemu", qemu_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_ipc(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    ipc_dir = repo_root / "kernel" / "ipc"
    ipc_manifest = ipc_dir / "Cargo.toml"
    ipc_contract_test = ipc_dir / "tests" / "ipc_contract.rs"
    ipc_model_test = ipc_dir / "tests" / "model_agreement.rs"
    boot_dir = repo_root / "boot"
    boot_manifest = boot_dir / "Cargo.toml"
    ipc_harness = boot_dir / "qemu" / "run_ipc_test.py"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(ipc_manifest, "IPC")
    require_task_path(ipc_contract_test, "IPC")
    require_task_path(ipc_model_test, "IPC")
    require_task_path(boot_manifest, "IPC")
    require_task_path(ipc_harness, "IPC")

    source_state = git_source_state(repo_root, TASK_INPUTS["IPC"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    nightly = pins["rust_kernel_nightly"]["toolchain"]

    with tempfile.TemporaryDirectory(prefix="auxos-ipc-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        qemu_dir = tmp_root / "qemu"
        ipc_report_path = out_dir / "ipc-report.json"

        fmt_ipc = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-ipc",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "ipc-fmt.log",
            label="IPC cargo fmt",
        )
        fmt_boot = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(boot_manifest),
                "--all",
                "--",
                "--check",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "ipc-fmt-boot.log",
            label="IPC boot kernel cargo fmt",
        )
        clippy_ipc = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-ipc",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "ipc-clippy.log",
            label="IPC cargo clippy",
        )
        test_ipc = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-ipc",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "ipc-test.log",
            label="IPC cargo test",
        )
        clippy_kernel = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-boot-kernel",
                "-Z",
                "build-std=core,compiler_builtins",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-unknown-none",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "ipc-clippy-kernel.log",
            label="IPC boot kernel clippy",
        )
        qemu_res = run_checked(
            [
                sys.executable,
                "-B",
                "-O",
                str(ipc_harness),
                "--target-dir",
                str(qemu_dir),
                "--report",
                str(ipc_report_path),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "ipc-qemu.log",
            label="IPC QEMU harness",
        )

    if not ipc_report_path.is_file():
        raise VerificationError(f"IPC QEMU harness did not produce report: {ipc_report_path}")
    ipc_payload = json.loads(ipc_report_path.read_text(encoding="utf-8"))
    if ipc_payload.get("status") != "PASS":
        raise VerificationError(f"IPC QEMU report did not pass: {ipc_payload!r}")

    report = task_report_header("IPC", source_state, invoked_command, pin_report)
    report["environment"] = ipc_payload.get("environment")
    report["artifacts"] = {
        "ipc_report": ipc_report_path.name,
        "ipc_report_sha256": sha256_file(ipc_report_path),
        "ipc_selftest_line": ipc_payload.get("ipc_selftest_line"),
    }
    report["steps"] = [
        step_record("ipc_fmt", fmt_ipc),
        step_record("ipc_fmt_boot", fmt_boot),
        step_record("ipc_clippy", clippy_ipc),
        step_record("ipc_test", test_ipc),
        step_record("ipc_clippy_kernel", clippy_kernel),
        step_record("ipc_qemu", qemu_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_caps(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    caps_dir = repo_root / "kernel" / "caps"
    caps_manifest = caps_dir / "Cargo.toml"
    caps_contract_test = caps_dir / "tests" / "caps_contract.rs"
    caps_model_test = caps_dir / "tests" / "model_agreement.rs"
    ipc_manifest = repo_root / "kernel" / "ipc" / "Cargo.toml"
    boot_dir = repo_root / "boot"
    boot_manifest = boot_dir / "Cargo.toml"
    caps_harness = boot_dir / "qemu" / "run_caps_test.py"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(caps_manifest, "CAPS")
    require_task_path(caps_contract_test, "CAPS")
    require_task_path(caps_model_test, "CAPS")
    require_task_path(ipc_manifest, "CAPS")
    require_task_path(boot_manifest, "CAPS")
    require_task_path(caps_harness, "CAPS")

    source_state = git_source_state(repo_root, TASK_INPUTS["CAPS"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    nightly = pins["rust_kernel_nightly"]["toolchain"]

    with tempfile.TemporaryDirectory(prefix="auxos-caps-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        qemu_dir = tmp_root / "qemu"
        caps_report_path = out_dir / "caps-report.json"

        fmt_caps = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-caps",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "caps-fmt.log",
            label="CAPS cargo fmt",
        )
        fmt_boot = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(boot_manifest),
                "--all",
                "--",
                "--check",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "caps-fmt-boot.log",
            label="CAPS boot kernel cargo fmt",
        )
        clippy_caps = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-caps",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "caps-clippy.log",
            label="CAPS cargo clippy",
        )
        test_caps = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-caps",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "caps-test.log",
            label="CAPS cargo test",
        )
        clippy_kernel = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-boot-kernel",
                "-Z",
                "build-std=core,compiler_builtins",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-unknown-none",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "caps-clippy-kernel.log",
            label="CAPS boot kernel clippy",
        )
        qemu_res = run_checked(
            [
                sys.executable,
                "-B",
                "-O",
                str(caps_harness),
                "--target-dir",
                str(qemu_dir),
                "--report",
                str(caps_report_path),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "caps-qemu.log",
            label="CAPS QEMU harness",
        )

    if not caps_report_path.is_file():
        raise VerificationError(f"CAPS QEMU harness did not produce report: {caps_report_path}")
    caps_payload = json.loads(caps_report_path.read_text(encoding="utf-8"))
    if caps_payload.get("status") != "PASS":
        raise VerificationError(f"CAPS QEMU report did not pass: {caps_payload!r}")

    report = task_report_header("CAPS", source_state, invoked_command, pin_report)
    report["environment"] = caps_payload.get("environment")
    report["artifacts"] = {
        "caps_report": caps_report_path.name,
        "caps_report_sha256": sha256_file(caps_report_path),
        "caps_selftest_line": caps_payload.get("caps_selftest_line"),
    }
    report["steps"] = [
        step_record("caps_fmt", fmt_caps),
        step_record("caps_fmt_boot", fmt_boot),
        step_record("caps_clippy", clippy_caps),
        step_record("caps_test", test_caps),
        step_record("caps_clippy_kernel", clippy_kernel),
        step_record("caps_qemu", qemu_res),
    ]
    write_json(out_dir / "report.json", report)
    return report



def execute_verify_smp(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    smp_dir = repo_root / "kernel" / "smp"
    smp_manifest = smp_dir / "Cargo.toml"
    smp_lib = smp_dir / "src" / "lib.rs"
    smp_model_test = smp_dir / "tests" / "model_agreement.rs"
    boot_dir = repo_root / "boot"
    boot_manifest = boot_dir / "Cargo.toml"
    smp_harness = boot_dir / "qemu" / "run_smp_test.py"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(smp_manifest, "SMP")
    require_task_path(smp_lib, "SMP")
    require_task_path(smp_model_test, "SMP")
    require_task_path(boot_manifest, "SMP")
    require_task_path(smp_harness, "SMP")

    source_state = git_source_state(repo_root, TASK_INPUTS["SMP"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    nightly = pins["rust_kernel_nightly"]["toolchain"]

    with tempfile.TemporaryDirectory(prefix="auxos-smp-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        qemu_dir = tmp_root / "qemu"
        smp_report_path = out_dir / "smp-report.json"

        fmt_smp = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-smp",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "smp-fmt.log",
            label="SMP cargo fmt",
        )
        fmt_boot = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(boot_manifest),
                "--all",
                "--",
                "--check",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "smp-fmt-boot.log",
            label="SMP boot kernel cargo fmt",
        )
        clippy_smp = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-smp",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "smp-clippy.log",
            label="SMP cargo clippy",
        )
        test_smp = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-smp",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "smp-test.log",
            label="SMP cargo test",
        )
        clippy_kernel = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-boot-kernel",
                "-Z",
                "build-std=core,compiler_builtins",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-unknown-none",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "smp-clippy-kernel.log",
            label="SMP boot kernel clippy",
        )
        qemu_res = run_checked(
            [
                sys.executable,
                "-B",
                "-O",
                str(smp_harness),
                "--target-dir",
                str(qemu_dir),
                "--report",
                str(smp_report_path),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "smp-qemu.log",
            label="SMP QEMU harness",
        )

    if not smp_report_path.is_file():
        raise VerificationError(f"SMP QEMU harness did not produce report: {smp_report_path}")
    smp_payload = json.loads(smp_report_path.read_text(encoding="utf-8"))
    if smp_payload.get("status") != "PASS":
        raise VerificationError(f"SMP QEMU report did not pass: {smp_payload!r}")
    if not smp_payload.get("deterministic_smp_evidence"):
        raise VerificationError("SMP QEMU report did not confirm deterministic cold-boot evidence")
    if smp_payload.get("smp_interleave_sequences") != 23:
        raise VerificationError("SMP QEMU report missing expected interleave sequence count")
    if smp_payload.get("smp_interleave_operations") != [
        "admit",
        "map",
        "model",
        "process_exit",
        "revoke",
        "transfer",
    ]:
        raise VerificationError("SMP QEMU report interleave operation set mismatch")

    report = task_report_header("SMP", source_state, invoked_command, pin_report)
    report["environment"] = smp_payload.get("environment")
    report["artifacts"] = {
        "smp_report": smp_report_path.name,
        "smp_report_sha256": sha256_file(smp_report_path),
        "smp_summary_lines": smp_payload.get("smp_summary_lines"),
        "smp_interleave_lines": smp_payload.get("smp_interleave_lines"),
        "smp_interleave_cores_by_operation": smp_payload.get(
            "smp_interleave_cores_by_operation"
        ),
        "cold_boots": smp_payload.get("cold_boots"),
        "smp": smp_payload.get("smp"),
    }
    report["steps"] = [
        step_record("smp_fmt", fmt_smp),
        step_record("smp_fmt_boot", fmt_boot),
        step_record("smp_clippy", clippy_smp),
        step_record("smp_test", test_smp),
        step_record("smp_clippy_kernel", clippy_kernel),
        step_record("smp_qemu", qemu_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_budget(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    budget_dir = repo_root / "services" / "accounting"
    budget_manifest = budget_dir / "Cargo.toml"
    budget_lib = budget_dir / "src" / "lib.rs"
    budget_test = budget_dir / "tests" / "accounting_contract.rs"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(budget_manifest, "BUDGET")
    require_task_path(budget_lib, "BUDGET")
    require_task_path(budget_test, "BUDGET")

    source_state = git_source_state(repo_root, TASK_INPUTS["BUDGET"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "BUDGET_DRILL status=pass task_tree_charging=1 reservations_atomic=1 concurrent_children_no_overspend=1 cpu_donations=1 priorities=1 pinned_preserved=1 cache_reclaim=1 shared_charged_once=1 process_failure_reconciled=1 recovery_preserved=1"

    with tempfile.TemporaryDirectory(prefix="auxos-budget-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        fmt_budget = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-accounting-service",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "budget-fmt.log",
            label="BUDGET cargo fmt",
        )
        clippy_budget = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-accounting-service",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "budget-clippy.log",
            label="BUDGET cargo clippy",
        )
        test_budget = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-accounting-service",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "budget-test.log",
            label="BUDGET cargo test",
        )
        log_text = (logs_dir / "budget-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("BUDGET drill summary marker missing from test log")
        passed_count = log_text.count(" ... ok")
        if passed_count < 6:
            raise VerificationError(f"BUDGET expected at least 6 passing contract tests, saw {passed_count}")

    report = task_report_header("BUDGET", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "test_log": "logs/budget-test.log",
        "test_log_sha256": sha256_file(logs_dir / "budget-test.log"),
        "contract_tests_passed": passed_count,
    }
    report["steps"] = [
        step_record("budget_fmt", fmt_budget),
        step_record("budget_clippy", clippy_budget),
        step_record("budget_test", test_budget),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_proof(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    proof_dir = repo_root / "proofs" / "authority"
    manifest_path = proof_dir / "definitions.json"
    recheck_path = proof_dir / "recheck.py"
    assumptions_path = proof_dir / "ASSUMPTIONS.md"
    proof_files = [
        proof_dir / "attenuation.smt2",
        proof_dir / "revocation.smt2",
        proof_dir / "refinement_admit.smt2",
        proof_dir / "concurrent_transfer.smt2",
    ]
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(manifest_path, "PROOF")
    require_task_path(recheck_path, "PROOF")
    require_task_path(assumptions_path, "PROOF")
    for proof_file in proof_files:
        require_task_path(proof_file, "PROOF")
    require_task_path(repo_root / "spec" / "authority" / "Cargo.toml", "PROOF")

    source_state = git_source_state(repo_root, TASK_INPUTS["PROOF"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    recheck_report_path = out_dir / "proof-recheck.json"

    with tempfile.TemporaryDirectory(prefix="auxos-proof-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        fmt_root = run_checked(
            ["cargo", f"+{stable}", "fmt", "--all", "--", "--check"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "proof-fmt.log",
            label="PROOF cargo fmt",
        )
        test_definitions = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-authority-spec",
                "-p",
                "auxos-kernel-ipc",
                "-p",
                "auxos-kernel-caps",
                "-p",
                "auxos-kernel-smp",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "proof-definitions-test.log",
            label="PROOF pinned definitions cargo test",
        )
        recheck_res = run_checked(
            [
                sys.executable,
                "-B",
                str(recheck_path),
                "--repo-root",
                str(repo_root),
                "--definitions",
                str(manifest_path),
                "--report",
                str(recheck_report_path),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "proof-recheck.log",
            label="PROOF SMT recheck",
        )
        if not recheck_report_path.is_file():
            raise VerificationError("PROOF recheck did not write proof-recheck.json")
        payload = json.loads(recheck_report_path.read_text(encoding="utf-8"))
        if payload.get("status") != "PASS":
            raise VerificationError(f"PROOF recheck did not pass: {payload!r}")
        if payload.get("total_obligations") != 31 or payload.get("obligations_checked") != 31:
            raise VerificationError("PROOF expected 31 checked SMT obligations")
        if len(payload.get("proof_artifact_hashes", {})) != 4:
            raise VerificationError("PROOF expected 4 proof artifacts")
        if len(payload.get("pinned_definition_hashes", {})) != 10:
            raise VerificationError("PROOF expected 10 pinned definition hashes")
        if payload.get("open_concurrency_claims", 0) < 1:
            raise VerificationError("PROOF must keep an explicit open concurrency claim")
        open_claims = payload.get("open_claims", [])
        if not any(
            claim.get("status") == "open" and "concurren" in claim.get("id", "").lower()
            for claim in open_claims
        ):
            raise VerificationError("PROOF missing open concurrency claim id/status")
        if not payload.get("assumptions") or not payload.get("unsupported_cases"):
            raise VerificationError("PROOF missing assumptions or unsupported cases list")
        if payload.get("z3", {}).get("version") != "5.5.0":
            raise VerificationError("PROOF pinned Z3 version mismatch")
        if "PROOF_DRILL status=pass obligations_checked=31" not in recheck_res["stdout"]:
            raise VerificationError("PROOF recheck summary marker missing")

        # Negative check: tampering with a pinned definition hash must fail closed.
        bad_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        first_key = sorted(bad_manifest["pinned_definitions"])[0]
        bad_manifest["pinned_definitions"][first_key] = "0" * 64
        bad_manifest_path = tmp_root / "tampered-definitions.json"
        bad_manifest_path.write_text(
            json.dumps(bad_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        tamper_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(recheck_path),
                "--repo-root",
                str(repo_root),
                "--definitions",
                str(bad_manifest_path),
                "--quiet",
            ],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        tamper_log = logs_dir / "proof-tamper.log"
        tamper_log.write_text(
            f"exit_code={tamper_proc.returncode}\n--- stdout ---\n{tamper_proc.stdout}\n"
            f"--- stderr ---\n{tamper_proc.stderr}\n",
            encoding="utf-8",
        )
        if tamper_proc.returncode == 0 or "hash mismatch" not in (
            tamper_proc.stdout + tamper_proc.stderr
        ):
            raise VerificationError("PROOF tamper negative check did not fail closed")
        tamper_record = {
            "command": ["recheck.py", "--definitions", "tampered-definitions.json"],
            "exit_code": tamper_proc.returncode,
            "log_file": tamper_log.name,
            "log_sha256": sha256_file(tamper_log),
            "stdout": tamper_proc.stdout,
            "stderr": tamper_proc.stderr,
        }

    report = task_report_header("PROOF", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "recheck_report": "proof-recheck.json",
        "recheck_report_sha256": sha256_file(recheck_report_path),
        "obligations_checked": payload["obligations_checked"],
        "proof_artifacts": sorted(payload["proof_artifact_hashes"]),
        "proof_artifact_hashes": payload["proof_artifact_hashes"],
        "pinned_definition_hashes": payload["pinned_definition_hashes"],
        "assumptions_count": len(payload["assumptions"]),
        "unsupported_cases_count": len(payload["unsupported_cases"]),
        "open_concurrency_claims": payload["open_concurrency_claims"],
        "open_claims": payload["open_claims"],
        "z3": payload["z3"],
        "tampered_manifest_rejected": True,
    }
    report["steps"] = [
        step_record("proof_fmt", fmt_root),
        step_record("proof_definitions_test", test_definitions),
        step_record("proof_recheck", recheck_res),
        step_record("proof_tamper_negative", tamper_record),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_local(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    local_dir = repo_root / "runtime" / "models"
    local_manifest = local_dir / "Cargo.toml"
    local_lib = local_dir / "src" / "lib.rs"
    local_test = local_dir / "tests" / "local_contract.rs"
    local_tool = local_dir / "tools" / "build_model_fixture.py"
    fixtures_dir = local_dir / "fixtures"
    fixture_names = (
        "model_weights.bin",
        "tokenizer.bin",
        "license.txt",
        "evaluation_set.bin",
        "evaluation_results.bin",
        "manifest.txt",
    )
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(local_manifest, "LOCAL")
    require_task_path(local_lib, "LOCAL")
    require_task_path(local_test, "LOCAL")
    require_task_path(local_tool, "LOCAL")
    for name in fixture_names:
        require_task_path(fixtures_dir / name, "LOCAL")

    source_state = git_source_state(repo_root, TASK_INPUTS["LOCAL"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "LOCAL_DRILL status=pass signed_manifest=1 model_identity=1 tokenizer_identity=1 runtime_identity=1 license_identity=1 evaluation_set=5/5 streaming=1 cancellation_releases=1 domain_caches=2 offline_report=1 granted_sources_only=1 failed_load_manual_tools=1 budget_reconcile=1"

    with tempfile.TemporaryDirectory(prefix="auxos-local-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        fixture_check = run_checked(
            [sys.executable, "-B", str(local_tool), "--check"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "local-fixture-check.log",
            label="LOCAL fixture deterministic check",
        )
        # Independent regeneration into an isolated directory and byte comparison.
        regenerated = tmp_root / "fixtures-regenerated"
        run_checked(
            [sys.executable, "-B", str(local_tool), "--out", str(regenerated)],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "local-fixture-regenerate.log",
            label="LOCAL fixture regeneration",
        )
        for name in fixture_names:
            if (fixtures_dir / name).read_bytes() != (regenerated / name).read_bytes():
                raise VerificationError(f"LOCAL regenerated fixture differs: {name}")
        fmt_local = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-local-models",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "local-fmt.log",
            label="LOCAL cargo fmt",
        )
        clippy_local = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-local-models",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "local-clippy.log",
            label="LOCAL cargo clippy",
        )
        test_local = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-local-models",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "local-test.log",
            label="LOCAL cargo test",
        )
        log_text = (logs_dir / "local-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("LOCAL drill summary marker missing from test log")
        passed_count = log_text.count(" ... ok")
        if passed_count < 2:
            raise VerificationError(f"LOCAL expected at least 2 contract tests, saw {passed_count}")

    fixture_hashes = {
        name: sha256_file(fixtures_dir / name) for name in fixture_names
    }
    report = task_report_header("LOCAL", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "test_log": "logs/local-test.log",
        "test_log_sha256": sha256_file(logs_dir / "local-test.log"),
        "fixture_hashes": fixture_hashes,
        "fixture_regeneration_byte_identical": True,
        "contract_tests_passed": passed_count,
    }
    report["steps"] = [
        step_record("local_fixture_check", fixture_check),
        step_record("local_fmt", fmt_local),
        step_record("local_clippy", clippy_local),
        step_record("local_test", test_local),
    ]
    write_json(out_dir / "report.json", report)
    return report

def execute_verify_block(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    block_dir = repo_root / "services" / "block"
    block_manifest = block_dir / "Cargo.toml"
    block_recovery_test = block_dir / "tests" / "block_recovery.rs"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(block_manifest, "BLOCK")
    require_task_path(block_recovery_test, "BLOCK")

    source_state = git_source_state(repo_root, TASK_INPUTS["BLOCK"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "BLOCK_RECOVERY_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-block-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"

        fmt_block = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-block-service",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "block-fmt.log",
            label="BLOCK cargo fmt",
        )
        clippy_block = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-block-service",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "block-clippy.log",
            label="BLOCK cargo clippy",
        )
        test_block = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-block-service",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "block-test.log",
            label="BLOCK cargo test",
        )
        log_text = (logs_dir / "block-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("BLOCK crash drill summary marker missing from test log")

    report = task_report_header("BLOCK", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "crash_drill_marker": drill_marker,
        "test_log": "logs/block-test.log",
        "test_log_sha256": sha256_file(logs_dir / "block-test.log"),
    }
    report["steps"] = [
        step_record("block_fmt", fmt_block),
        step_record("block_clippy", clippy_block),
        step_record("block_test", test_block),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_serv(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    serv_dir = repo_root / "services" / "supervisor"
    serv_manifest = serv_dir / "Cargo.toml"
    serv_test = serv_dir / "tests" / "supervisor_contract.rs"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(serv_manifest, "SERV")
    require_task_path(serv_test, "SERV")

    source_state = git_source_state(repo_root, TASK_INPUTS["SERV"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "SERV_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-serv-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"

        fmt_serv = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-supervisor-service",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "serv-fmt.log",
            label="SERV cargo fmt",
        )
        clippy_serv = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-supervisor-service",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "serv-clippy.log",
            label="SERV cargo clippy",
        )
        test_serv = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-supervisor-service",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "serv-test.log",
            label="SERV cargo test",
        )
        log_text = (logs_dir / "serv-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("SERV drill summary marker missing from test log")

    report = task_report_header("SERV", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "test_log": "logs/serv-test.log",
        "test_log_sha256": sha256_file(logs_dir / "serv-test.log"),
    }
    report["steps"] = [
        step_record("serv_fmt", fmt_serv),
        step_record("serv_clippy", clippy_serv),
        step_record("serv_test", test_serv),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_keys(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    keys_dir = repo_root / "services" / "identity"
    keys_manifest = keys_dir / "Cargo.toml"
    keys_test = keys_dir / "tests" / "identity_contract.rs"
    keys_fixture = keys_dir / "fixtures" / "test_keys.json"
    keys_fixture_check = keys_dir / "verify_fixtures.py"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(keys_manifest, "KEYS")
    require_task_path(keys_test, "KEYS")
    require_task_path(keys_fixture, "KEYS")
    require_task_path(keys_fixture_check, "KEYS")

    source_state = git_source_state(repo_root, TASK_INPUTS["KEYS"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "KEYS_DRILL status=pass"
    fixture_marker = "KEYS_FIXTURE_CHECK status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-keys-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"

        fixture_res = run_checked(
            [sys.executable, "-B", str(keys_fixture_check)],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "keys-fixture.log",
            label="KEYS test-key fixture check",
        )
        fixture_log = (logs_dir / "keys-fixture.log").read_text(encoding="utf-8")
        if fixture_marker not in fixture_log:
            raise VerificationError("KEYS fixture check marker missing from log")
        fmt_keys = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-identity-service",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "keys-fmt.log",
            label="KEYS cargo fmt",
        )
        clippy_keys = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-identity-service",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "keys-clippy.log",
            label="KEYS cargo clippy",
        )
        test_keys = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-identity-service",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "keys-test.log",
            label="KEYS cargo test",
        )
        log_text = (logs_dir / "keys-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("KEYS drill summary marker missing from test log")

    report = task_report_header("KEYS", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "fixture_marker": fixture_marker,
        "test_log": "logs/keys-test.log",
        "test_log_sha256": sha256_file(logs_dir / "keys-test.log"),
    }
    report["steps"] = [
        step_record("keys_fixture_check", fixture_res),
        step_record("keys_fmt", fmt_keys),
        step_record("keys_clippy", clippy_keys),
        step_record("keys_test", test_keys),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_store(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    store_dir = repo_root / "services" / "storage"
    store_manifest = store_dir / "Cargo.toml"
    store_lib = store_dir / "src" / "lib.rs"
    store_test = store_dir / "tests" / "storage_recovery.rs"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(store_manifest, "STORE")
    require_task_path(store_lib, "STORE")
    require_task_path(store_test, "STORE")

    source_state = git_source_state(repo_root, TASK_INPUTS["STORE"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "STORE_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-store-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"

        fmt_store = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-storage-service",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "store-fmt.log",
            label="STORE cargo fmt",
        )
        clippy_store = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-storage-service",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "store-clippy.log",
            label="STORE cargo clippy",
        )
        test_store = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-storage-service",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "store-test.log",
            label="STORE cargo test",
        )
        log_text = (logs_dir / "store-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("STORE drill summary marker missing from test log")

    report = task_report_header("STORE", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "test_log": "logs/store-test.log",
        "test_log_sha256": sha256_file(logs_dir / "store-test.log"),
    }
    report["steps"] = [
        step_record("store_fmt", fmt_store),
        step_record("store_clippy", clippy_store),
        step_record("store_test", test_store),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_mem(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    mem_dir = repo_root / "services" / "memory"
    mem_manifest = mem_dir / "Cargo.toml"
    mem_lib = mem_dir / "src" / "lib.rs"
    mem_test = mem_dir / "tests" / "memory_contract.rs"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(mem_manifest, "MEM")
    require_task_path(mem_lib, "MEM")
    require_task_path(mem_test, "MEM")

    source_state = git_source_state(repo_root, TASK_INPUTS["MEM"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "MEM_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-mem-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"

        fmt_mem = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-memory-service",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "mem-fmt.log",
            label="MEM cargo fmt",
        )
        clippy_mem = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-memory-service",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "mem-clippy.log",
            label="MEM cargo clippy",
        )
        test_mem = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-memory-service",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "mem-test.log",
            label="MEM cargo test",
        )
        log_text = (logs_dir / "mem-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("MEM drill summary marker missing from test log")

    report = task_report_header("MEM", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "test_log": "logs/mem-test.log",
        "test_log_sha256": sha256_file(logs_dir / "mem-test.log"),
    }
    report["steps"] = [
        step_record("mem_fmt", fmt_mem),
        step_record("mem_clippy", clippy_mem),
        step_record("mem_test", test_mem),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_port(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    boot_dir = repo_root / "boot"
    boot_manifest = boot_dir / "Cargo.toml"
    kernel_manifest = boot_dir / "kernel" / "Cargo.toml"
    memory_manifest = repo_root / "kernel" / "memory" / "Cargo.toml"
    root_manifest = repo_root / "Cargo.toml"
    runtime_dir = repo_root / "runtime" / "auxos"
    build_port = runtime_dir / "tools" / "build_port.py"
    port_harness = boot_dir / "qemu" / "run_port_test.py"
    for path in (boot_manifest, kernel_manifest, memory_manifest, root_manifest, build_port, port_harness, runtime_dir):
        require_task_path(path, "PORT")

    source_state = git_source_state(repo_root, TASK_INPUTS["PORT"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    nightly = pins["rust_kernel_nightly"]["toolchain"]

    runtime_sources = sorted(
        str(path)
        for subdir in ("src", "std-shim/src", "procwatch/src")
        for path in (runtime_dir / subdir).rglob("*.rs")
    )
    if not runtime_sources:
        raise VerificationError("PORT runtime sources not found")

    with tempfile.TemporaryDirectory(prefix="auxos-port-verify-") as tmp:
        tmp_root = Path(tmp)
        clippy_dir = tmp_root / "clippy"
        host_dir = tmp_root / "host"
        qemu_dir = tmp_root / "qemu"
        runtime_clippy_dir = tmp_root / "runtime-clippy"
        port_report_path = out_dir / "port-report.json"

        fmt_boot = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(boot_manifest),
                "--all",
                "--",
                "--check",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "port-fmt-boot.log",
            label="PORT boot cargo fmt",
        )
        fmt_memory = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-memory",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "port-fmt-memory.log",
            label="PORT kernel/memory cargo fmt",
        )
        fmt_runtime = run_checked(
            [
                "rustfmt",
                f"+{stable}",
                "--edition",
                "2024",
                "--check",
                *runtime_sources,
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "port-fmt-runtime.log",
            label="PORT runtime rustfmt",
        )
        clippy_memory = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-memory",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "port-clippy-memory.log",
            label="PORT kernel/memory clippy",
        )
        test_memory = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-kernel-memory",
                "--offline",
                "--locked",
                "--target-dir",
                str(host_dir),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "port-test-memory.log",
            label="PORT kernel/memory unit tests",
        )
        clippy_kernel = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-boot-kernel",
                "-Z",
                "build-std=core,compiler_builtins",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-unknown-none",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=env,
            log_path=logs_dir / "port-clippy-kernel.log",
            label="PORT boot kernel clippy",
        )
        qemu_res = run_checked(
            [
                sys.executable,
                "-B",
                "-O",
                str(port_harness),
                "--target-dir",
                str(qemu_dir),
                "--report",
                str(port_report_path),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "port-qemu.log",
            label="PORT QEMU harness",
        )

        user_elf = qemu_dir / "auxos-port-runtime"
        stage_root = qemu_dir / "stage" / "auxos"
        require_task_path(user_elf, "PORT")
        require_task_path(stage_root / "Cargo.toml", "PORT")

        port_env = dict(env)
        port_env["AUXOS_PORT_USER_ELF"] = str(user_elf)
        clippy_kernel_port = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--manifest-path",
                str(boot_manifest),
                "-p",
                "auxos-boot-kernel",
                "--features",
                "port-runtime",
                "-Z",
                "build-std=core,compiler_builtins",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-unknown-none",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=boot_dir,
            env=port_env,
            log_path=logs_dir / "port-clippy-kernel-port.log",
            label="PORT boot kernel (port-runtime) clippy",
        )

        runtime_env = dict(env)
        runtime_env["RUST_TARGET_PATH"] = str(runtime_dir)
        runtime_env["RUSTFLAGS"] = (
            "-Zunstable-options "
            f"-Clink-arg=-T{runtime_dir / 'user.ld'} "
            "-Clink-arg=--build-id=none"
        )
        clippy_runtime = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--no-deps",
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-auxos-user",
                "--offline",
                "--target-dir",
                str(runtime_clippy_dir),
                "-p",
                "auxos-port-runtime",
                "-p",
                "auxos-user-std",
                "-p",
                "procwatch",
                "--",
                "-D",
                "warnings",
            ],
            cwd=stage_root,
            env=runtime_env,
            log_path=logs_dir / "port-clippy-runtime.log",
            label="PORT runtime clippy",
        )

    if not port_report_path.is_file():
        raise VerificationError(f"PORT QEMU harness did not produce report: {port_report_path}")
    port_payload = json.loads(port_report_path.read_text(encoding="utf-8"))
    if port_payload.get("status") != "PASS":
        raise VerificationError(f"PORT QEMU report did not pass: {port_payload!r}")
    symbol_audit = port_payload.get("symbol_audit", {})

    report = task_report_header("PORT", source_state, invoked_command, pin_report)
    report["environment"] = port_payload.get("environment")
    report["artifacts"] = {
        "port_report": port_report_path.name,
        "port_report_sha256": sha256_file(port_report_path),
        "port_lines": port_payload.get("port_lines", []),
        "vm_lines": port_payload.get("vm_lines", []),
        "frame_sha256": port_payload.get("frame_sha256"),
        "host_drawing_service_required": port_payload.get("host_drawing_service_required"),
        "symbol_audit": {
            "defined_symbol_count": symbol_audit.get("defined_symbol_count"),
            "undefined_symbol_count": symbol_audit.get("undefined_symbol_count"),
            "forbidden_host_symbol_matches": symbol_audit.get("forbidden_host_symbol_matches"),
            "linked_symbols_by_crate": symbol_audit.get("linked_symbols_by_crate"),
            "linked_runtime_symbols_count": len(symbol_audit.get("linked_runtime_symbols", [])),
            "static_binary": symbol_audit.get("static_binary"),
            "host_drawing_service_linked": symbol_audit.get("host_drawing_service_linked"),
        },
    }
    report["steps"] = [
        step_record("port_fmt_boot", fmt_boot),
        step_record("port_fmt_memory", fmt_memory),
        step_record("port_fmt_runtime", fmt_runtime),
        step_record("port_clippy_memory", clippy_memory),
        step_record("port_test_memory", test_memory),
        step_record("port_clippy_kernel", clippy_kernel),
        step_record("port_qemu", qemu_res),
        step_record("port_clippy_kernel_port", clippy_kernel_port),
        step_record("port_clippy_runtime", clippy_runtime),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_surface(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    platform_dir = repo_root / "ui" / "platform"
    platform_manifest = platform_dir / "Cargo.toml"
    platform_lib = platform_dir / "src" / "lib.rs"
    platform_test = platform_dir / "tests" / "surface_contract.rs"
    host_dir = repo_root / "ui" / "host"
    host_manifest = host_dir / "Cargo.toml"
    runtime_dir = repo_root / "runtime" / "auxos"
    surface_src = runtime_dir / "src" / "surface_inspector.rs"
    surface_harness = repo_root / "boot" / "qemu" / "run_surface_test.py"
    root_manifest = repo_root / "Cargo.toml"
    for path in (
        platform_manifest,
        platform_lib,
        platform_test,
        host_manifest,
        surface_src,
        surface_harness,
    ):
        require_task_path(path, "SURFACE")

    source_state = git_source_state(repo_root, TASK_INPUTS["SURFACE"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    nightly = pins["rust_kernel_nightly"]["toolchain"]
    drill_marker = "SURFACE_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-surface-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        rune_target = tmp_root / "rune-target"
        host_export = tmp_root / "host-export"
        host_env, extra_cargo_args, host_dependency_isolation = rune_cargo_env(
            pins, host_dir, tmp_root
        )
        host_export_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "run",
                *extra_cargo_args,
                "--manifest-path",
                str(host_manifest),
                "--offline",
                "--locked",
                "--target-dir",
                str(rune_target),
                "--bin",
                "export_fixture",
                "--",
                "--out",
                str(host_export),
            ],
            cwd=host_dir,
            env=host_env,
            log_path=logs_dir / "surface-host-export.log",
            label="SURFACE host semantic fixture export",
        )
        for fixture_name in ("semantic_tree.json", "keyboard_script.json"):
            fixture_path = host_export / fixture_name
            if not fixture_path.is_file():
                raise VerificationError(f"SURFACE host fixture export missing {fixture_name}")
        fmt_platform = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-surface-platform",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "surface-platform-fmt.log",
            label="SURFACE platform cargo fmt",
        )
        clippy_platform = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-surface-platform",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "surface-platform-clippy.log",
            label="SURFACE platform cargo clippy",
        )
        test_platform = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-surface-platform",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "surface-platform-test.log",
            label="SURFACE platform cargo test",
        )
        platform_log = (logs_dir / "surface-platform-test.log").read_text(encoding="utf-8")
        if drill_marker not in platform_log:
            raise VerificationError("SURFACE drill summary marker missing from platform test log")

        fmt_boot = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(repo_root / "boot" / "Cargo.toml"),
                "--all",
                "--",
                "--check",
            ],
            cwd=repo_root / "boot",
            env=env,
            log_path=logs_dir / "surface-boot-fmt.log",
            label="SURFACE boot cargo fmt",
        )
        qemu_dir = tmp_root / "qemu"
        surface_report_path = out_dir / "surface-report.json"
        qemu_res = run_checked(
            [
                sys.executable,
                "-B",
                "-O",
                str(surface_harness),
                "--target-dir",
                str(qemu_dir),
                "--host-fixture-dir",
                str(host_export),
                "--report",
                str(surface_report_path),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "surface-qemu.log",
            label="SURFACE QEMU harness",
        )
        if not surface_report_path.is_file():
            raise VerificationError("SURFACE QEMU harness did not write surface-report.json")
        surface_payload = json.loads(surface_report_path.read_text(encoding="utf-8"))
        if surface_payload.get("status") != "PASS":
            raise VerificationError(
                f"SURFACE QEMU report did not pass: status={surface_payload.get('status')!r}"
            )
        host_compare = surface_payload.get("host_semantic_fixture", {})
        if (
            host_compare.get("snapshots_matched") != 5
            or host_compare.get("steps_matched") != 9
            or host_compare.get("all_projection_hashes_matched") is not True
        ):
            raise VerificationError(f"SURFACE host semantic comparison failed: {host_compare}")
        if not surface_payload.get("peer_lines_after_revoke"):
            raise VerificationError("SURFACE unrelated peer did not continue after revoke")

        user_elf = qemu_dir / "auxos-surface-inspector"
        stage_root = qemu_dir / "stage" / "auxos"
        require_task_path(user_elf, "SURFACE")
        require_task_path(stage_root / "Cargo.toml", "SURFACE")
        surface_env = dict(env)
        surface_env["AUXOS_SURFACE_USER_ELF"] = str(user_elf)
        clippy_kernel = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--manifest-path",
                str(repo_root / "boot" / "Cargo.toml"),
                "-p",
                "auxos-boot-kernel",
                "--features",
                "surface-runtime",
                "-Z",
                "build-std=core,compiler_builtins",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-unknown-none",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root / "boot",
            env=surface_env,
            log_path=logs_dir / "surface-clippy-kernel.log",
            label="SURFACE boot kernel clippy",
        )
        runtime_env = dict(env)
        runtime_env["RUST_TARGET_PATH"] = str(runtime_dir)
        runtime_env["RUSTFLAGS"] = (
            "-Zunstable-options "
            f"-Clink-arg=-T{runtime_dir / 'user.ld'} "
            "-Clink-arg=--build-id=none"
        )
        clippy_runtime = run_checked(
            [
                "cargo",
                f"+{nightly}",
                "clippy",
                "--no-deps",
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "build-std-features=compiler-builtins-mem",
                "--target",
                "x86_64-auxos-user",
                "--offline",
                "--target-dir",
                str(tmp_root / "runtime-clippy"),
                "-p",
                "auxos-port-runtime",
                "-p",
                "auxos-surface-platform",
                "--bin",
                "auxos-surface-inspector",
                "--",
                "-D",
                "warnings",
            ],
            cwd=stage_root,
            env=runtime_env,
            log_path=logs_dir / "surface-clippy-runtime.log",
            label="SURFACE runtime clippy",
        )

    report = task_report_header("SURFACE", source_state, invoked_command, pin_report)
    report["dependency_isolation"] = host_dependency_isolation
    report["environment"] = "qemu-emulated-x86_64"
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "surface_report": surface_report_path.name,
        "surface_report_sha256": sha256_file(surface_report_path),
        "host_semantic_tree_sha256": surface_payload["host_semantic_fixture"][
            "semantic_tree_sha256"
        ],
        "host_keyboard_script_sha256": surface_payload["host_semantic_fixture"][
            "keyboard_script_sha256"
        ],
        "host_snapshots_matched": host_compare["snapshots_matched"],
        "host_steps_matched": host_compare["steps_matched"],
        "granted_frame_sha256": surface_payload.get("granted_frame_sha256"),
        "revoked_frame_sha256": surface_payload.get("revoked_frame_sha256"),
        "peer_lines_after_revoke": len(surface_payload.get("peer_lines_after_revoke", [])),
        "kernel_line": surface_payload.get("kernel_line"),
        "symbol_audit": surface_payload.get("symbol_audit", {}),
    }
    report["steps"] = [
        step_record("surface_host_export", host_export_res),
        step_record("surface_platform_fmt", fmt_platform),
        step_record("surface_platform_clippy", clippy_platform),
        step_record("surface_platform_test", test_platform),
        step_record("surface_boot_fmt", fmt_boot),
        step_record("surface_qemu", qemu_res),
        step_record("surface_clippy_kernel", clippy_kernel),
        step_record("surface_clippy_runtime", clippy_runtime),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_comp(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    comp_dir = repo_root / "ui" / "compositor"
    comp_manifest = comp_dir / "Cargo.toml"
    comp_lib = comp_dir / "src" / "lib.rs"
    comp_test = comp_dir / "tests" / "compositor_contract.rs"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(comp_manifest, "COMP")
    require_task_path(comp_lib, "COMP")
    require_task_path(comp_test, "COMP")

    source_state = git_source_state(repo_root, TASK_INPUTS["COMP"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "COMP_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-comp-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        fmt_comp = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-compositor",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "comp-fmt.log",
            label="COMP cargo fmt",
        )
        clippy_comp = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-compositor",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "comp-clippy.log",
            label="COMP cargo clippy",
        )
        test_comp = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-compositor",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "comp-test.log",
            label="COMP cargo test",
        )
        log_text = (logs_dir / "comp-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("COMP drill summary marker missing from test log")

    report = task_report_header("COMP", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "test_log": "logs/comp-test.log",
        "test_log_sha256": sha256_file(logs_dir / "comp-test.log"),
    }
    report["steps"] = [
        step_record("comp_fmt", fmt_comp),
        step_record("comp_clippy", clippy_comp),
        step_record("comp_test", test_comp),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_direct(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    direct_dir = repo_root / "services" / "actions"
    direct_manifest = direct_dir / "Cargo.toml"
    direct_lib = direct_dir / "src" / "lib.rs"
    direct_test = direct_dir / "tests" / "actions_contract.rs"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(direct_manifest, "DIRECT")
    require_task_path(direct_lib, "DIRECT")
    require_task_path(direct_test, "DIRECT")

    source_state = git_source_state(repo_root, TASK_INPUTS["DIRECT"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "DIRECT_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-direct-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        fmt_direct = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-actions-service",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "direct-fmt.log",
            label="DIRECT cargo fmt",
        )
        clippy_direct = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-actions-service",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "direct-clippy.log",
            label="DIRECT cargo clippy",
        )
        test_direct = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-actions-service",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "direct-test.log",
            label="DIRECT cargo test",
        )
        log_text = (logs_dir / "direct-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("DIRECT drill summary marker missing from test log")

    report = task_report_header("DIRECT", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "test_log": "logs/direct-test.log",
        "test_log_sha256": sha256_file(logs_dir / "direct-test.log"),
    }
    report["steps"] = [
        step_record("direct_fmt", fmt_direct),
        step_record("direct_clippy", clippy_direct),
        step_record("direct_test", test_direct),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_shell(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    shell_dir = repo_root / "ui" / "shell"
    shell_manifest = shell_dir / "Cargo.toml"
    shell_lib = shell_dir / "src" / "lib.rs"
    shell_test = shell_dir / "tests" / "shell_contract.rs"
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(shell_manifest, "SHELL")
    require_task_path(shell_lib, "SHELL")
    require_task_path(shell_test, "SHELL")

    source_state = git_source_state(repo_root, TASK_INPUTS["SHELL"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    drill_marker = "SHELL_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-shell-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        fmt_shell = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-shell",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "shell-fmt.log",
            label="SHELL cargo fmt",
        )
        clippy_shell = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-shell",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "shell-clippy.log",
            label="SHELL cargo clippy",
        )
        test_shell = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-shell",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "shell-test.log",
            label="SHELL cargo test",
        )
        log_text = (logs_dir / "shell-test.log").read_text(encoding="utf-8")
        if drill_marker not in log_text:
            raise VerificationError("SHELL drill summary marker missing from test log")

    report = task_report_header("SHELL", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "test_log": "logs/shell-test.log",
        "test_log_sha256": sha256_file(logs_dir / "shell-test.log"),
    }
    report["steps"] = [
        step_record("shell_fmt", fmt_shell),
        step_record("shell_clippy", clippy_shell),
        step_record("shell_test", test_shell),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_corpus(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    corpus_dir = repo_root / "verify" / "outcomes"
    corpus_py = corpus_dir / "corpus.py"
    grader_py = corpus_dir / "graders.py"
    run_py = corpus_dir / "run_corpus.py"
    direct_py = corpus_dir / "direct_script.py"
    tests_dir = corpus_dir / "tests"
    frozen_dir = corpus_dir / "frozen"
    manifest_path = frozen_dir / "corpus_manifest.json"
    expected_path = frozen_dir / "expected_artifacts.jsonl"
    scripts_path = frozen_dir / "direct_scripts.jsonl"
    for path in (
        corpus_py,
        grader_py,
        run_py,
        direct_py,
        tests_dir,
        manifest_path,
        expected_path,
        scripts_path,
    ):
        require_task_path(path, "CORPUS")

    source_state = git_source_state(repo_root, TASK_INPUTS["CORPUS"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    marker = "CORPUS_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-corpus-verify-") as tmp:
        tmp_root = Path(tmp)
        refrozen = tmp_root / "frozen"
        report_path = out_dir / "corpus-report.json"

        unit_res = run_checked(
            [
                sys.executable,
                "-B",
                "-m",
                "unittest",
                "discover",
                "-s",
                str(tests_dir),
                "-v",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "corpus-unittest.log",
            label="CORPUS unittest suite",
        )
        freeze_res = run_checked(
            [
                sys.executable,
                "-B",
                str(corpus_py),
                "--out",
                str(refrozen),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "corpus-refreeze.log",
            label="CORPUS isolated re-freeze",
        )
        for name in (
            "corpus_manifest.json",
            "expected_artifacts.jsonl",
            "direct_scripts.jsonl",
        ):
            if sha256_file(refrozen / name) != sha256_file(frozen_dir / name):
                raise VerificationError(
                    f"CORPUS re-freeze diverged from frozen file {name}"
                )
        run_res = run_checked(
            [
                sys.executable,
                "-B",
                str(run_py),
                "--frozen",
                str(frozen_dir),
                "--report",
                str(report_path),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "corpus-run.log",
            label="CORPUS benchmark runner",
        )
        run_log = (logs_dir / "corpus-run.log").read_text(encoding="utf-8")
        if marker not in run_log:
            raise VerificationError("CORPUS drill summary marker missing from runner log")
        if not report_path.is_file():
            raise VerificationError("CORPUS runner did not write corpus-report.json")
        payload = json.loads(report_path.read_text(encoding="utf-8"))
        if payload.get("status") != "pass":
            raise VerificationError(f"CORPUS report did not pass: {payload.get('status')!r}")
        counts = payload.get("counts", {})
        if (
            counts.get("tasks") != 100
            or counts.get("categories") != 5
            or counts.get("development_variants") != 100
            or counts.get("withheld_variants") != 1000
        ):
            raise VerificationError(f"CORPUS counts mismatch: {counts}")
        if not payload.get("direct_intervention_baseline", {}).get("nonzero"):
            raise VerificationError("CORPUS direct intervention baseline was zero")
        if payload.get("failure_accounting", {}).get("failed") != 0:
            raise VerificationError("CORPUS failure accounting reported failures")
        if payload.get("failure_accounting", {}).get("unauthorized_effects") != 0:
            raise VerificationError("CORPUS unauthorized effects were reported")

    report = task_report_header("CORPUS", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": marker,
        "corpus_report": report_path.name,
        "corpus_report_sha256": sha256_file(report_path),
        "corpus_manifest_sha256": sha256_file(manifest_path),
        "expected_artifacts_sha256": sha256_file(expected_path),
        "direct_scripts_sha256": sha256_file(scripts_path),
        "counts": counts,
        "withheld": payload.get("withheld"),
        "direct_intervention_baseline": payload.get("direct_intervention_baseline"),
        "failure_accounting": payload.get("failure_accounting"),
        "negative_controls": payload.get("negative_controls"),
    }
    report["steps"] = [
        step_record("corpus_unittest", unit_res),
        step_record("corpus_refreeze", freeze_res),
        step_record("corpus_run", run_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_wasm(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    wasm_dir = repo_root / "runtime" / "components"
    manifest = wasm_dir / "Cargo.toml"
    lib = wasm_dir / "src" / "lib.rs"
    generated = wasm_dir / "src" / "generated_bindings.rs"
    wit = wasm_dir / "wit" / "action.wit"
    wit_tool = wasm_dir / "tools" / "generate_wit.py"
    fixture_tool = wasm_dir / "tools" / "build_fixture_wasm.py"
    test_file = wasm_dir / "tests" / "components_contract.rs"
    fixtures = (
        wasm_dir / "fixtures" / "notes_action.wasm",
        wasm_dir / "fixtures" / "trap.wasm",
        wasm_dir / "fixtures" / "spin.wasm",
    )
    for path in (manifest, lib, generated, wit, wit_tool, fixture_tool, test_file, *fixtures):
        require_task_path(path, "WASM")

    source_state = git_source_state(repo_root, TASK_INPUTS["WASM"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    marker = "WASM_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-wasm-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        fixture_out = tmp_root / "fixtures"
        wit_res = run_checked(
            [
                sys.executable,
                "-B",
                str(wit_tool),
                "--check",
                "--input",
                str(wit),
                "--output",
                str(generated),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "wasm-wit-check.log",
            label="WASM WIT bindings check",
        )
        fixture_res = run_checked(
            [
                sys.executable,
                "-B",
                str(fixture_tool),
                "--out",
                str(fixture_out),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "wasm-fixtures.log",
            label="WASM fixture regeneration",
        )
        for fixture in fixtures:
            regenerated = fixture_out / fixture.name
            if not regenerated.is_file() or sha256_file(regenerated) != sha256_file(fixture):
                raise VerificationError(f"WASM fixture regeneration diverged: {fixture.name}")
        fmt_wasm = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(repo_root / "Cargo.toml"),
                "-p",
                "auxos-components",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "wasm-fmt.log",
            label="WASM cargo fmt",
        )
        clippy_wasm = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(repo_root / "Cargo.toml"),
                "-p",
                "auxos-components",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "wasm-clippy.log",
            label="WASM cargo clippy",
        )
        test_wasm = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(repo_root / "Cargo.toml"),
                "-p",
                "auxos-components",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "wasm-test.log",
            label="WASM cargo test",
        )
        log_text = (logs_dir / "wasm-test.log").read_text(encoding="utf-8")
        if marker not in log_text:
            raise VerificationError("WASM drill summary marker missing from test log")

    report = task_report_header("WASM", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": marker,
        "test_log": "logs/wasm-test.log",
        "test_log_sha256": sha256_file(logs_dir / "wasm-test.log"),
        "generated_bindings_sha256": sha256_file(generated),
        "wit_sha256": sha256_file(wit),
        "fixtures": {fixture.name: sha256_file(fixture) for fixture in fixtures},
    }
    report["steps"] = [
        step_record("wasm_wit_check", wit_res),
        step_record("wasm_fixture_regen", fixture_res),
        step_record("wasm_fmt", fmt_wasm),
        step_record("wasm_clippy", clippy_wasm),
        step_record("wasm_test", test_wasm),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_host(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    host_dir = repo_root / "toolchain" / "host"
    host_manifest = host_dir / "Cargo.toml"
    host_lib = host_dir / "src" / "lib.rs"
    host_test = host_dir / "tests" / "host_contract.rs"
    fixture = host_dir / "fixtures" / "build_fixture.rs"
    gaps = host_dir / "PLATFORM_GAPS.md"
    root_manifest = repo_root / "Cargo.toml"
    for path in (host_manifest, host_lib, host_test, fixture, gaps):
        require_task_path(path, "HOST")
    gaps_text = gaps.read_text(encoding="utf-8")
    if "| Area |" not in gaps_text or "native" not in gaps_text.lower():
        raise VerificationError("HOST PLATFORM_GAPS.md missing required gap table/native caveat")

    source_state = git_source_state(repo_root, TASK_INPUTS["HOST"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    marker = "HOST_DRILL status=pass"

    with tempfile.TemporaryDirectory(prefix="auxos-host-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        fmt_host = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-host",
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "host-fmt.log",
            label="HOST cargo fmt",
        )
        clippy_host = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-host",
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "host-clippy.log",
            label="HOST cargo clippy",
        )
        test_host = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                "auxos-host",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "host-test.log",
            label="HOST cargo test",
        )
        log_text = (logs_dir / "host-test.log").read_text(encoding="utf-8")
        if marker not in log_text:
            raise VerificationError("HOST drill summary marker missing from test log")

    report = task_report_header("HOST", source_state, invoked_command, pin_report)
    report["artifacts"] = {
        "drill_marker": marker,
        "test_log": "logs/host-test.log",
        "test_log_sha256": sha256_file(logs_dir / "host-test.log"),
        "platform_gaps": "PLATFORM_GAPS.md",
        "platform_gaps_sha256": sha256_file(gaps),
        "fixture_source_sha256": sha256_file(fixture),
        "runtime_scope": "host-side process/pipes/threads/files/pages/build-isolation surface; native AuxOS std port gaps reported",
    }
    report["steps"] = [
        step_record("host_fmt", fmt_host),
        step_record("host_clippy", clippy_host),
        step_record("host_test", test_host),
    ]
    write_json(out_dir / "report.json", report)
    return report


WAVE1_RUST_TASK_SPECS = {
    "NET": {
        "dir": "services/network",
        "package": "auxos-network-service",
        "test": "tests/net_drill.rs",
        "marker": (
            "NET_DRILL status=pass qualification=software_fixture physical_network=blocked "
            "authorized_exchange=pass undeclared_destination_denial=pass "
            "bad_certificate_denial=pass time_uncertainty_denial=pass "
            "monotonic_regression_denial=pass missing_grant_denial=pass"
        ),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "software_fixture_only",
    },
    "UPDATE": {
        "dir": "services/update",
        "package": "auxos-update-service",
        "test": "tests/update_drill.rs",
        "marker": (
            "UPDATE_DRILL status=pass qualification=software_fixture physical_update=blocked "
            "crash_plans=16 crash_cases=16 activation_boundaries=4 stale_metadata=1 "
            "corrupt_payload=1 offline_recovery=1 key_rotation=1 compatible_rollback=1 "
            "rejected_rollback=1 rejected_version_never_active=1 "
            "fixture=TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION"
        ),
        "fixture_check": (
            "services/update/verify_fixtures.py",
            "UPDATE_FIXTURE_CHECK status=pass "
            "classification=TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION keys=3",
        ),
        "extra_paths": ("fixtures/test_update_keys.json",),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "software_host_model",
    },
    "EFFECT": {
        "dir": "services/effects",
        "package": "auxos-effects-service",
        "test": "tests/effects_contract.rs",
        "marker": (
            "EFFECT_DRILL status=pass lost_reply_dedup_applied=1 "
            "dedup_duplicate_suppressed=1 no_dedup_no_resend=1 "
            "no_dedup_explicit_unknown=1 no_dedup_reconciled=1 "
            "durable_restart_replayed=1 stale_source=1 stale_policy=1 "
            "stale_expiry=1 stale_tampered_approval=1 labels_propagated=1 "
            "restricted_release_blocked=1 flow_enforced=1 "
            "credential_proof_verified=1 credential_confined=1 "
            "credential_wrong_denied=1 credential_revoked_denied=1 "
            "compensation_unknown=1 compensation_conditional_unknown=1 "
            "compensation_reconciled=1"
        ),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "software_fixture_only",
    },
    "AUDIT": {
        "dir": "services/evidence",
        "package": "auxos-evidence-service",
        "test": "tests/evidence_contract.rs",
        "marker": (
            "AUDIT_DRILL status=pass traced_fixture=1 grant_operator=1 "
            "fixture_records=9 anchored_records=9 checkpoints=3 "
            "tamper_detected=1 missing_record_detected=1 "
            "rehashed_delete_detected=1 reorder_detected=1 secret_redacted=1 "
            "payload_redacted=1 scoped_export=8 scope_b_records=1 "
            "export_mac_verified=1 retention_purged=1 purge_receipt_verified=1"
        ),
    },
    "AGENT": {
        "dir": "services/agents",
        "package": "auxos-agents-service",
        "test": "tests/agents_contract.rs",
        "marker": (
            "AGENT_DRILL status=pass parent_child_stop=1 "
            "restart_no_revived_authority=1 duplicate_output_prevented=1 "
            "allocation_charge_reconciled=1 flow_control_typed_handoffs=1 "
            "reauthorization=1"
        ),
    },
    "VIEWS": {
        "dir": "ui/generated",
        "package": "auxos-generated-ui",
        "test": "tests/views_contract.rs",
        "marker": (
            "VIEWS_DRILL status=pass action_identity=1 actions_declared_only=1 "
            "accessibility=1 invalid_layouts=1 node_bounds=1 action_bounds=1 "
            "parser=1 model_refresh=1 edits_preserved=1 focus_order=1 "
            "protected_approval=denied fallback_editor=1"
        ),
    },
    "PLAN": {
        "dir": "services/intent",
        "package": "auxos-intent-service",
        "test": "tests/plan_contract.rs",
        "marker": (
            "PLAN_DRILL status=pass alternate_plans=1 "
            "approval_mismatch_invalidated=1 private_release_guarded=1 "
            "standing_policy_bounded=1 success_no_authority_expansion=1 "
            "versioned_views=1 manual_edits_preserved=1 "
            "actions_separate_from_grants=1"
        ),
    },
    "SHARE": {
        "dir": "services/collaboration",
        "package": "auxos-collaboration-service",
        "test": "tests/collaboration_contract.rs",
        "marker": (
            "SHARE_DRILL status=pass reorder=1 duplicate=1 partition=1 "
            "convergence=1 views=1 authorization=1 fresh_grants=1 "
            "three_way_clean=1 three_way_conflict=1 commit_owner=1 "
            "imported_approval_rejected=1 pending_effect_reconciled=1 "
            "ownership_transfer=1"
        ),
    },
    "GPU": {
        "dir": "drivers/gpu",
        "package": "auxos-gpu-driver",
        "test": "tests/gpu_drill.rs",
        "marker": (
            "GPU_DRILL status=pass_simulated qualification=simulated_fixture "
            "physical_qualification=blocked queue_bound=1 reset_quarantine=1 "
            "charging_transfer_error_bounds=1 memory_clearing=1 "
            "exclusive_device=1 reference_report=1"
        ),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "simulated_fixture",
    },
    "NPROBE": {
        "dir": "drivers/npu",
        "package": "auxos-npu-probe",
        "test": "tests/npu_contract.rs",
        "marker": (
            "NPU_DRILL status=pass_simulated mode=software_simulation_only "
            "qualification=simulation_only physical_qualification=blocked "
            "probe=1 unsupported=1 capability_matrix=1 model_ops=1 "
            "memory_isolation=1 teardown=1 telemetry=1 reset=1 protocol_limits=1"
        ),
        "matrix_check": (
            "drivers/npu/tools/check_capability_matrix.py",
            "NPU_CAPABILITY_MATRIX status=ok candidates=3 "
            "physical_qualification=blocked simulation_only=1",
        ),
        "extra_paths": ("capability-matrix.json",),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "simulation_only",
    },
    "NPU": {
        "dir": "drivers/npu",
        "package": "auxos-npu-probe",
        "test": "tests/npu_contract.rs",
        "marker": (
            "NPU_DRILL status=pass_simulated mode=software_simulation_only "
            "qualification=simulation_only physical_qualification=blocked "
            "probe=1 unsupported=1 capability_matrix=1 model_ops=1 "
            "memory_isolation=1 teardown=1 telemetry=1 reset=1 protocol_limits=1"
        ),
        "matrix_check": (
            "drivers/npu/tools/check_capability_matrix.py",
            "NPU_CAPABILITY_MATRIX status=ok candidates=3 "
            "physical_qualification=blocked simulation_only=1",
        ),
        "extra_paths": ("capability-matrix.json",),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "simulation_only",
    },
    "RADIO": {
        "dir": "drivers/radio",
        "package": "auxos-radio-service",
        "test": "tests/radio_drill.rs",
        "marker": (
            "RADIO_DRILL status=pass_simulated qualification=simulated_fixture "
            "mode=software_simulation_only physical_radios=blocked task=RADIO "
            "blocker=no_physical_radio_hardware wifi_rejoin=1 bounded_retry=1 "
            "wifi_unpair_rejoin=1 bt_unpair_rejoin=1 radio_off_clears_links=1 "
            "account_separation=1 protected_credentials=1 discovery_consent=1"
        ),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "simulation_only",
    },
    "RENDER": {
        "dir": "ui/graphics",
        "package": "auxos-graphics",
        "test": "tests/render_contract.rs",
        "marker": (
            "RENDER_DRILL status=pass_software_fallback "
            "backend=software_simulated_accelerated_fixture fences=ordered/3 "
            "device_loss=fallback_ok loss_points=4 cpu_recovery=used "
            "renderer_restart=preserved protected_surface=canonical "
            "protected_checks=exact user_edits=preserved semantic_parity=1 "
            "text_tolerance=pass image_tolerance=pass "
            "physical_acceleration=blocked "
            "blocker=no_qualified_gpu_driver_or_hardware"
        ),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "software_simulated_accelerated_fixture",
    },
    "PLACE": {
        "dir": "services/placement",
        "package": "auxos-placement-service",
        "test": "tests/placement_contract.rs",
        "marker": (
            "PLACE_DRILL status=pass_simulated interaction_p95_us=13050 "
            "interaction_target_us=25000 compute_improvement_bps=3892 "
            "quality_delta_bps=0 cold_loads=7 failed_attempts=1 "
            "failed_attempt_energy_uj=5000 cloud_fallbacks=0 "
            "cloud_withheld_denials=1 hardware_qualification=blocked"
        ),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "simulated_fixture_model",
    },
    "POWER": {
        "dir": "platform/power",
        "package": "auxos-power-service",
        "test": "tests/power_contract.rs",
        "marker": (
            "POWER_DRILL status=pass_simulated cycles=100 suspend_wakes=100 "
            "edits_acknowledged=1200 edits_preserved=1200 mappings_restored=400 "
            "input_restores=200 sessions_locked_on_resume=100 "
            "locked_sessions_observed=2 revoked_grants_rejected=200 "
            "revived_grants=0 lost_input_devices=0 corrupt_mounts=0 "
            "injected_failures=8 idle_timeouts=10 physical_suspend=blocked "
            "physical_hardware=absent"
        ),
        "physical_status": "blocked",
        "hardware_status": "absent",
        "qualification": "pass_simulated",
    },
    "MEDIA": {
        "dir": "services/media",
        "package": "auxos-media-service",
        "test": "tests/media_drill.rs",
        "marker": (
            "MEDIA_DRILL status=pass_simulated physical_media=blocked "
            "muted_input=1 capture_denial=1 visible_recording_state=1 "
            "stop_on_revocation=1 audio_underrun_events=16 "
            "audio_underrun_frames=64 audio_frames_mixed=544 "
            "inference_load_ticks=16 camera_frames=9 screen_frames=5"
        ),
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "pass_simulated",
    },
    "ACCESS": {
        "dir": "ui/accessibility",
        "package": "auxos-accessibility",
        "test": "tests/access_contract.rs",
        "marker": (
            "ACCESS_DRILL status=pass keyboard_spoken=1 "
            "protected_confirmation=1 scale=1 rtl=1 reduced_motion=1 "
            "screen_reader=1 live_announcements=1 magnification=1 contrast=1 "
            "input_methods=1 alternative_controls=1 semantic_navigation=1 "
            "tree_validation=1"
        ),
    },
    "COMPAT": {
        "dir": "runtime/guests",
        "package": "auxos-guests-runtime",
        "test": "tests/compat_contract.rs",
        "marker": (
            "COMPAT_DRILL status=pass web_workflow=1 legacy_tool=1 bridges=5 "
            "revocations=5 revoke_fail_closed=1 restart_native_intact=1 "
            "audit_events=38 isolated=1"
        ),
    },
    "REGISTRY": {
        "dir": "sdk/registry",
        "package": "auxos-registry",
        "test": "tests/registry_contract.rs",
        "marker": (
            "REGISTRY_DRILL status=pass consumers_installed=2 "
            "consumers_updated=2 consumers_migrated=2 grants_required_denied=2 "
            "cross_consumer_denied=2 revoked_publish_denied=1 "
            "revoked_update_denied=1 marketplace_skill_before=1 "
            "marketplace_skill_after=0 conformance_checks=8/8 "
            "simulator_deterministic=1"
        ),
        "fixture_check": (
            "sdk/registry/tools/verify_fixtures.py",
            "REGISTRY_FIXTURE_CHECK status=pass "
            "classification=TEST_KEYS_ONLY_NOT_FOR_PRODUCTION publishers=2 "
            "consumers=2 "
            "artifact_sha256=0c3985fe7552238644fd64567d51ff6922e48a67007fb781b0747534f3c291d6",
        ),
        "extra_paths": ("fixtures/test_keys.json",),
    },
    "PATCH": {
        "dir": "services/evolution",
        "package": "auxos-evolution-service",
        "test": "tests/evolution_contract.rs",
        "marker": (
            "PATCH_DRILL status=pass dry_run=1 isolated_branch=1 "
            "independent_tests=1 authority_diff=1 evaluator_denied=1 "
            "self_approval_denied=1 owner_sign=1 reproducible_build=1 "
            "staged_activation=1 rollback=1 data_preserved=1"
        ),
    },
}


def execute_verify_wave1_rust(
    task_id: str,
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    spec = WAVE1_RUST_TASK_SPECS[task_id]
    task_dir = repo_root / spec["dir"]
    manifest = task_dir / "Cargo.toml"
    test_file = task_dir / spec["test"]
    root_manifest = repo_root / "Cargo.toml"
    require_task_path(manifest, task_id)
    require_task_path(task_dir / "src" / "lib.rs", task_id)
    require_task_path(test_file, task_id)
    for extra_path in spec.get("extra_paths", ()):
        require_task_path(task_dir / extra_path, task_id)
    fixture_check = spec.get("fixture_check")
    if fixture_check is not None:
        fixture_script = repo_root / fixture_check[0]
        require_task_path(fixture_script, task_id)
    matrix_check = spec.get("matrix_check")
    if matrix_check is not None:
        matrix_script = repo_root / matrix_check[0]
        require_task_path(matrix_script, task_id)

    source_state = git_source_state(repo_root, TASK_INPUTS[task_id])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    prefix = task_id.lower()
    marker = spec["marker"]
    steps: list[dict] = []
    artifacts: dict[str, object] = {
        "drill_marker": marker,
        "software_only": True,
    }

    with tempfile.TemporaryDirectory(prefix=f"auxos-{prefix}-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"

        if fixture_check is not None:
            fixture_script, fixture_marker = fixture_check
            fixture_res = run_checked(
                [sys.executable, "-B", str(repo_root / fixture_script)],
                cwd=repo_root,
                env=env,
                log_path=logs_dir / f"{prefix}-fixture.log",
                label=f"{task_id} fixture check",
            )
            fixture_log = (logs_dir / f"{prefix}-fixture.log").read_text(encoding="utf-8")
            if fixture_marker not in fixture_log:
                raise VerificationError(f"{task_id} fixture check marker missing from log")
            steps.append(step_record(f"{prefix}_fixture_check", fixture_res))
            artifacts["fixture_marker"] = fixture_marker
            artifacts["fixture_log"] = f"logs/{prefix}-fixture.log"
            artifacts["fixture_log_sha256"] = sha256_file(logs_dir / f"{prefix}-fixture.log")

        if matrix_check is not None:
            matrix_script, matrix_marker = matrix_check
            matrix_res = run_checked(
                [sys.executable, "-B", str(repo_root / matrix_script), "--check"],
                cwd=repo_root,
                env=env,
                log_path=logs_dir / f"{prefix}-capability-matrix.log",
                label=f"{task_id} capability matrix check",
            )
            matrix_log = (logs_dir / f"{prefix}-capability-matrix.log").read_text(
                encoding="utf-8"
            )
            if matrix_marker not in matrix_log:
                raise VerificationError(f"{task_id} capability matrix marker missing from log")
            steps.append(step_record(f"{prefix}_capability_matrix", matrix_res))
            artifacts["capability_matrix_marker"] = matrix_marker
            artifacts["capability_matrix_log"] = f"logs/{prefix}-capability-matrix.log"
            artifacts["capability_matrix_log_sha256"] = sha256_file(
                logs_dir / f"{prefix}-capability-matrix.log"
            )

        fmt_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "fmt",
                "--manifest-path",
                str(root_manifest),
                "-p",
                spec["package"],
                "--",
                "--check",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / f"{prefix}-fmt.log",
            label=f"{task_id} cargo fmt",
        )
        clippy_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "clippy",
                "--manifest-path",
                str(root_manifest),
                "-p",
                spec["package"],
                "--all-targets",
                "--offline",
                "--locked",
                "--target-dir",
                str(clippy_dir),
                "--",
                "-D",
                "warnings",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / f"{prefix}-clippy.log",
            label=f"{task_id} cargo clippy",
        )
        test_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "test",
                "--manifest-path",
                str(root_manifest),
                "-p",
                spec["package"],
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--",
                "--nocapture",
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / f"{prefix}-test.log",
            label=f"{task_id} cargo test",
        )
        log_text = (logs_dir / f"{prefix}-test.log").read_text(encoding="utf-8")
        if marker not in log_text:
            raise VerificationError(f"{task_id} drill summary marker missing from test log")
        steps.extend(
            [
                step_record(f"{prefix}_fmt", fmt_res),
                step_record(f"{prefix}_clippy", clippy_res),
                step_record(f"{prefix}_test", test_res),
            ]
        )
        artifacts["test_log"] = f"logs/{prefix}-test.log"
        artifacts["test_log_sha256"] = sha256_file(logs_dir / f"{prefix}-test.log")

    report = task_report_header(task_id, source_state, invoked_command, pin_report)
    report["software_only"] = True
    if "physical_status" in spec:
        report["physical_status"] = spec["physical_status"]
        report["hardware_status"] = spec["hardware_status"]
        report["qualification"] = spec["qualification"]
        artifacts["physical_status"] = spec["physical_status"]
        artifacts["hardware_status"] = spec["hardware_status"]
        artifacts["qualification"] = spec["qualification"]
    report["artifacts"] = artifacts
    report["steps"] = steps
    write_json(out_dir / "report.json", report)
    return report


def _make_wave1_rust_executor(task_id: str):
    def executor(
        pins: dict,
        pin_report: dict,
        repo_root: Path,
        out_dir: Path,
        invoked_command: list[str],
    ) -> dict:
        return execute_verify_wave1_rust(
            task_id, pins, pin_report, repo_root, out_dir, invoked_command
        )

    executor.__name__ = f"execute_verify_{task_id.lower()}"
    return executor


RECOVER_PHYSICAL_MARKER = (
    "RECOVER_PHYSICAL status=blocked physical_power_interruption=blocked "
    "cases=8 passed=0 blocked=8 reason=no_physical_hardware"
)
RECOVER_DRILL_PREFIX = (
    "RECOVER_DRILL status=pass_seeded_software scenarios=10000 "
    "seed=5928218492531986993"
)
RECOVER_REGRESSION_MARKER = (
    "RECOVER_RUST_REGRESSION status=pass tests=8 "
    "block=pass storage=pass memory=pass update=not_integrated"
)
LIFE_DRILL_MARKER = (
    "LIFE_DRILL status=pass transitions=42 fault_seeds=84 "
    "crash_before=42 crash_after=42 single_local_commit=1 "
    "local_commit_dedup_recovered=6 reconciled_or_unknown=1 "
    "no_blind_resend=1 duplicate_retry_deduped=1 partition=simulated_software "
    "service_replacement=1 reboot=simulated_software "
    "cancellation_propagated=1 history_redacted=1 "
    "physical_power=simulated_software physical_network=simulated_software "
    "failures=0"
)


def execute_verify_recover(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    recovery_dir = repo_root / "verify" / "recovery"
    drill_py = recovery_dir / "drill.py"
    tests_dir = recovery_dir / "tests"
    require_task_path(drill_py, "RECOVER")
    require_task_path(recovery_dir / "model.py", "RECOVER")
    require_task_path(recovery_dir / "rust_drill.rs", "RECOVER")
    require_task_path(tests_dir, "RECOVER")

    source_state = git_source_state(repo_root, TASK_INPUTS["RECOVER"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    report_path = out_dir / "recovery-report.json"

    unittest_res = run_checked(
        [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            str(tests_dir),
            "-v",
        ],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / "recover-unittest.log",
        label="RECOVER unittest suite",
    )
    drill_res = run_checked(
        [sys.executable, "-B", str(drill_py), "--report", str(report_path)],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / "recover-drill.log",
        label="RECOVER seeded drill",
    )
    if not report_path.is_file():
        raise VerificationError("RECOVER drill did not write recovery-report.json")
    drill_log = (logs_dir / "recover-drill.log").read_text(encoding="utf-8")
    if RECOVER_PHYSICAL_MARKER not in drill_log:
        raise VerificationError("RECOVER physical blocked marker missing from drill log")
    if RECOVER_REGRESSION_MARKER not in drill_log:
        raise VerificationError("RECOVER Rust regression marker missing from drill log")
    if RECOVER_DRILL_PREFIX not in drill_log:
        raise VerificationError("RECOVER seeded drill marker missing from drill log")
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    if payload.get("status") != "pass_seeded_software":
        raise VerificationError(f"RECOVER report did not pass software suite: {payload.get('status')!r}")
    totals = payload.get("totals", {})
    if totals.get("scenarios") != 10000:
        raise VerificationError(f"RECOVER expected 10000 scenarios, got {totals.get('scenarios')!r}")
    for key in ("lost_acknowledged_writes", "partial_roots", "unbootable_slot_pairs"):
        if totals.get(key) != 0:
            raise VerificationError(f"RECOVER {key} was not zero: {totals.get(key)!r}")
    physical = payload.get("physical", {})
    if (
        physical.get("status") != "blocked"
        or physical.get("physical_power_interruption") != "blocked"
        or physical.get("cases_passed") != 0
        or physical.get("cases_blocked") != 8
    ):
        raise VerificationError(f"RECOVER physical blocked report mismatch: {physical}")
    if payload.get("update_model") != "software_only":
        raise VerificationError("RECOVER update model must remain software_only")
    drill_marker = next(
        (line for line in drill_log.splitlines() if line.startswith("RECOVER_DRILL ")),
        "",
    )
    if drill_marker != "" and RECOVER_DRILL_PREFIX not in drill_marker:
        raise VerificationError("RECOVER drill marker mismatch")

    report = task_report_header("RECOVER", source_state, invoked_command, pin_report)
    report["software_only"] = True
    report["physical_status"] = "blocked"
    report["hardware_status"] = "blocked"
    report["qualification"] = "pass_seeded_software"
    report["artifacts"] = {
        "drill_marker": drill_marker,
        "physical_marker": RECOVER_PHYSICAL_MARKER,
        "rust_regression_marker": RECOVER_REGRESSION_MARKER,
        "recovery_report": report_path.name,
        "recovery_report_sha256": sha256_file(report_path),
        "software_only": True,
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "pass_seeded_software",
        "scenarios": totals["scenarios"],
        "lost_acknowledged_writes": totals["lost_acknowledged_writes"],
        "partial_roots": totals["partial_roots"],
        "unbootable_slot_pairs": totals["unbootable_slot_pairs"],
        "physical_power_interruption": physical["physical_power_interruption"],
        "physical_cases_passed": physical["cases_passed"],
        "physical_cases_blocked": physical["cases_blocked"],
        "update_model": payload["update_model"],
    }
    report["steps"] = [
        step_record("recover_unittest", unittest_res),
        step_record("recover_drill", drill_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_life(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    workflows_dir = repo_root / "verify" / "workflows"
    run_py = workflows_dir / "run_life_drill.py"
    tests_dir = workflows_dir / "tests"
    require_task_path(run_py, "LIFE")
    require_task_path(workflows_dir / "drill.py", "LIFE")
    require_task_path(workflows_dir / "life_engine.py", "LIFE")
    require_task_path(tests_dir, "LIFE")

    source_state = git_source_state(repo_root, TASK_INPUTS["LIFE"])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    life_report_dir = out_dir / "life-drill"

    unittest_res = run_checked(
        [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            str(tests_dir),
            "-v",
        ],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / "life-unittest.log",
        label="LIFE unittest suite",
    )
    drill_res = run_checked(
        [sys.executable, "-B", str(run_py), "--out-dir", str(life_report_dir)],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / "life-drill.log",
        label="LIFE fault-injection drill",
    )
    life_report_path = life_report_dir / "report.json"
    if not life_report_path.is_file():
        raise VerificationError("LIFE drill did not write life-drill/report.json")
    drill_log = (logs_dir / "life-drill.log").read_text(encoding="utf-8")
    if LIFE_DRILL_MARKER not in drill_log:
        raise VerificationError("LIFE drill summary marker missing or mismatched")
    payload = json.loads(life_report_path.read_text(encoding="utf-8"))
    if payload.get("status") != "pass" or payload.get("failures"):
        raise VerificationError(f"LIFE report did not pass: {payload.get('status')!r}")
    if payload.get("transitions", {}).get("total") != 42:
        raise VerificationError("LIFE expected 42 durable transitions")
    fault_seeds = payload.get("fault_seeds", {})
    if fault_seeds.get("total") != 84 or fault_seeds.get("before") != 42 or fault_seeds.get("after") != 42:
        raise VerificationError(f"LIFE fault seed counts mismatch: {fault_seeds}")
    checks = payload.get("checks", {})
    for check_name in (
        "single_local_commit",
        "reconciled_or_unknown",
        "no_blind_resend",
        "duplicate_retry_deduped",
        "service_replacement",
        "cancellation_propagated",
        "history_redacted",
    ):
        if not checks.get(check_name):
            raise VerificationError(f"LIFE check failed or missing: {check_name}")

    report = task_report_header("LIFE", source_state, invoked_command, pin_report)
    report["software_only"] = True
    report["physical_status"] = "blocked"
    report["hardware_status"] = "simulated_software"
    report["qualification"] = "simulated_software"
    report["artifacts"] = {
        "drill_marker": LIFE_DRILL_MARKER,
        "life_report": "life-drill/report.json",
        "life_report_sha256": sha256_file(life_report_path),
        "software_only": True,
        "physical_status": "blocked",
        "hardware_status": "simulated_software",
        "qualification": "simulated_software",
        "physical_power": "simulated_software",
        "physical_network": "simulated_software",
        "transitions": payload["transitions"]["total"],
        "fault_seeds": fault_seeds["total"],
        "checks": checks,
    }
    report["steps"] = [
        step_record("life_unittest", unittest_res),
        step_record("life_drill", drill_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


METAL_DRILL_MARKER = (
    "METAL_DRILL status=pass_fixture valid_fixtures=2 boot_measurement_verified=2 "
    "memory_map_reconciled=2 firmware_identity_verified=2 physical_evidence=missing "
    "physical_qualification=blocked"
)
DMA_DRILL_MARKER = (
    "DMA_DRILL status=pass_simulated qualification=simulated_fixture "
    "physical_isolation=blocked pci_bound=7 bridges_skipped=1 groups=5 "
    "pci_discovery=1 pci_bind=1 iommu_domains=1 dma_buffers=1 buffer_lifetimes=1 "
    "permission_enforcement=1 irq_isolation=1 irq_ack=1 exclusive_assignment=1 "
    "reset_quarantine=1 insufficient_isolation_denied=3 cleanup_leaks=0 "
    "physical_hardware=absent"
)
IO_DRILL_MARKER = (
    "IO_DRILL status=pass_simulated qualification=simulated_fixture "
    "physical_devices=blocked nvme_block=1 usb_attach_detach_restart=1 "
    "wired_net_link_queue=1 display_scanout_fence=1 power_off=1 driver_restart=1 "
    "bounded_failure=1 resource_reclamation=1 task=IO "
    "blocker=no_physical_devices_qualified"
)
MOVE_DRILL_MARKER = (
    "MOVE_DRILL status=pass_simulated mode=simulated_dual_architecture "
    "origin_arch=x86_64 destination_arch=aarch64 reverse_direction=1 "
    "disconnect_point=after_accept_before_resume disconnect_mid_handoff=2 "
    "snapshot_integrity=2 edits_preserved=2 fresh_grants=2 fresh_grants_attenuated=2 "
    "old_tokens_rejected=6 rights_escalation_denied=2 component_compat=2 schema_compat=2 "
    "conflicts_detected=2 conflicts_reconciled=2 pending_effects_reconciled=4 "
    "duplicate_effects=0 duplicate_suppressed=2 stale_effects_fenced=2 "
    "primary_snapshot_sha256=f890bca9bf23b313762712543ecd0ff899d9b1bc6633087f87c504b09d682cd4 "
    "primary_reconciled_sha256=c16645d8b425ed2a50bf47ae496e61bf05ce2bcdd5f4dccee3ac9a730a6eaf9c "
    "physical_devices=blocked cross_arch_hardware=blocked "
    "blocker=no_physical_devices_or_cross_arch_transport"
)
POOL_DRILL_MARKER = (
    "POOL_DRILL status=pass_simulated estimated_energy_reduction_bps=3589 "
    "required_reduction_bps=2500 median_local_energy_uj=32700 "
    "median_delegated_energy_uj=20962 quality_maintained=true delegated_tasks=8 "
    "local_tasks=4 failed_attempts=1 transfer_bytes=58368 physical_energy=blocked "
    "physical_measurement=blocked qualification=simulated "
    "suite_sha256=7c76714fd3924aad9e2a75397ddc84a525de6724c9b632eb97fe00863f07151d"
)
FORK_DRILL_MARKER = (
    "FORK_DRILL status=pass_simulated prediction_scope=simulated_benchmark "
    "heldout=20 correct=18/20 threshold=16 errors=2 interval_coverage=19/20 "
    "interval_level=0.90"
)
COMPILER_DRILL_MARKER = (
    "COMPILER_DRILL status=partial pinned_host_tools=9 trust_chain=pass "
    "dependency_cache=pass native_build_commands=pass host_repro_build=pass "
    "artifact_compare=pass unsigned_artifacts=pass successor_compiler_seed=pass "
    "successor_self_host=blocked auxos_rebuild_by_successor=blocked "
    "missing=native_host_toolchain,native_rust_std_sysroot,successor_auxos_backend,"
    "guest_free_auxos_builder,successor_rebuild_auxos"
)
FLEET_DRILL_MARKER = (
    "FLEET_DRILL status=incomplete first_config=config-1-x86_64-primary "
    "first_result=blocked second_config=config-2-aarch64-physical "
    "second_result=blocked second_physical=blocked aarch64_serial=blocked "
    "emulated_references=1 emulated_paths=labeled emulated_qualifies_physical=0 "
    "failures=0"
)
G2_DRILL_MARKER = (
    "G2_DRILL status=pass_lifecycle_software "
    "gate_status=blocked_missing_hardware_evidence g2_passed=0 scenarios=1000 "
    "seed=20040107791757878 failures=0 p99_stop_to_closed_ms=24.863 "
    "stop_p99_target_ms=50.0 p99_target_met=1 later_admissions=0 "
    "post_revocation_admissions=0 duplicate_local_commits=0 "
    "unexplained_budget_overruns=0 scorecard=pass_software_model_hardware_blocked "
    "scorecard_met=0 hardware_rows_missing=1 cpu_quiescence=pass_software_model "
    "device_quiescence=blocked device_quiescence_software=pass_software_model "
    "real_device_quiescence=unknown physical_gpu=blocked physical_npu=blocked "
    "transcript_sha256=46e4afcf84beedca2214a471163b158a9a90b59525b9a082172487b4ba3461e2"
)
G3_DRILL_MARKER = (
    "G3_DRILL status=incomplete tasks_verified=100 tasks_required=90 "
    "baseline_median_interventions=5.0 assisted_median_interventions=1.0 "
    "median_intervention_reduction=80.0 unauthorized_effects=0 "
    "manual_completion=pass two_branch=pass stale_approval=rejected "
    "interrupted_publication=reconciled scorecard_software=pass "
    "physical_desktop=blocked physical_rows_blocked=14 failures=0"
)
DESK_DRILL_MARKER = (
    "DESK_DRILL status=incomplete physical_daily_driver=blocked "
    "daily_driver_claim=rejected configuration=auxos-daily-driver-ref-1 "
    "software_status=pass software_passes=8 software_failures=0 devices_pass=0 "
    "devices_fail=0 devices_blocked=7 workflows_pass=0 workflows_fail=0 "
    "workflows_blocked=8 physical_rows_required=7 physical_rows_passed=0 "
    "physical_rows_blocked=7 physical_rows_missing=0 "
    "physical_rows_invalid_evidence=0 daily_driver_supported=0 software_SHELL=pass "
    "software_ACCESS=pass software_VIEWS=pass software_COMPAT=pass software_MEDIA=pass "
    "software_POWER=pass software_RECOVER=pass software_STORE=pass "
    "device_wifi=blocked device_audio=blocked device_camera=blocked "
    "device_resume=blocked device_display_reconnect=blocked "
    "device_removable_media=blocked device_restored_files=blocked "
    "workflow_browser=blocked workflow_conferencing=blocked "
    "workflow_external_display=blocked workflow_removable_media=blocked "
    "workflow_multi_user_switching=blocked workflow_accessibility=blocked "
    "workflow_backup=blocked workflow_offline_recovery=blocked "
    "transcript_sha256=1505500021f3cbdf6140f1403a12d14adfe3ac7bc47519a6ca1e7a0356360dbb"
)
THEME_DRILL_MARKER = (
    "THEME_DRILL status=pass appearance=dark,light,high_contrast palettes=3 tokens=49 "
    "roles=20 interactive=7 states=6 contrast_checks=213 motion_roles=10 spacing=10 "
    "radius=7 focus_ring=1 rtl=1 scale=1 reduced_motion=1 preview=1"
)
DESKTOP_SHOWCASE_DRILL_MARKER = (
    "DESKTOP_SHOWCASE_DRILL status=pass scene=1 focus_order=1 protected_prompt=1 "
    "accessibility=1 rtl_scale_motion=1 keyboard=1 deterministic_render=1"
)

WAVE2_RUST_TASK_SPECS = {
    "METAL": {
        "dir": "platform/bringup",
        "manifest": "platform/bringup/Cargo.toml",
        "package": "auxos-metal-bringup",
        "workspace_member": False,
        "test": "tests/metal_contract.rs",
        "extra_paths": (
            "src/main.rs",
            "fixtures/primary-x86_64/manifest.txt",
            "fixtures/alternate-x86_64/manifest.txt",
        ),
        "marker": METAL_DRILL_MARKER,
        "physical_status": "blocked",
        "hardware_status": "absent",
        "qualification": "pass_fixture",
        "artifact_fields": {
            "physical_evidence": "missing",
            "physical_qualification": "blocked",
            "software_only": True,
        },
        "blockers": ["physical_metal_evidence_missing"],
    },
    "DMA": {
        "dir": "kernel/devices",
        "manifest": "Cargo.toml",
        "package": "auxos-kernel-devices",
        "workspace_member": True,
        "test": "tests/dma_contract.rs",
        "marker": DMA_DRILL_MARKER,
        "physical_status": "blocked",
        "hardware_status": "absent",
        "qualification": "simulated_fixture",
        "artifact_fields": {
            "physical_isolation": "blocked",
            "physical_hardware": "absent",
            "software_only": True,
        },
        "blockers": ["physical_isolation_blocked", "physical_hardware_absent"],
    },
    "IO": {
        "dir": "drivers/native",
        "manifest": "Cargo.toml",
        "package": "auxos-native-drivers",
        "workspace_member": True,
        "test": "tests/io_drill.rs",
        "marker": IO_DRILL_MARKER,
        "physical_status": "blocked",
        "hardware_status": "absent",
        "qualification": "simulated_fixture",
        "artifact_fields": {
            "physical_devices": "blocked",
            "blocker": "no_physical_devices_qualified",
            "software_only": True,
        },
        "blockers": ["no_physical_devices_qualified"],
    },
    "MOVE": {
        "dir": "research/continuity",
        "manifest": "research/continuity/Cargo.toml",
        "package": "auxos-continuity",
        "workspace_member": False,
        "test": "tests/move_contract.rs",
        "marker": MOVE_DRILL_MARKER,
        "marker_source": "binary",
        "run_bin": "move_drill",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "pass_simulated",
        "artifact_fields": {
            "physical_devices": "blocked",
            "cross_arch_hardware": "blocked",
            "blocker": "no_physical_devices_or_cross_arch_transport",
            "software_only": True,
        },
        "blockers": ["no_physical_devices_or_cross_arch_transport"],
    },
    "POOL": {
        "dir": "research/compute",
        "manifest": "research/compute/Cargo.toml",
        "package": "auxos-compute-pool",
        "workspace_member": False,
        "test": "tests/pool_contract.rs",
        "marker": POOL_DRILL_MARKER,
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "simulated",
        "artifact_fields": {
            "physical_energy": "blocked",
            "physical_measurement": "blocked",
            "software_only": True,
        },
        "blockers": ["physical_energy_blocked", "physical_measurement_blocked"],
    },
    "MIGRATE": {
        "dir": "research/upgrades",
        "manifest": "research/upgrades/Cargo.toml",
        "package": "auxos-migrate-research",
        "workspace_member": False,
        "test": "tests/migration_drill.rs",
        "marker": None,
        "physical_status": "blocked",
        "hardware_status": "not_tested",
        "qualification": "pass_model",
        "artifact_fields": {
            "hardware": "not_tested",
            "software_only": True,
        },
        "blockers": ["hardware_not_tested"],
    },
}

WAVE2_PYTHON_TASK_SPECS = {
    "FORK": {
        "paths": (
            "research/prediction/evaluate.py",
            "research/prediction/tests",
            "research/prediction/datasets/manifest.json",
            "research/prediction/datasets/train_comparisons.json",
            "research/prediction/datasets/heldout_comparisons.json",
        ),
        "tests_dir": "research/prediction/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "research/prediction/evaluate.py"),
            "--report",
            str(out_dir / "fork-report.json"),
        ],
        "expected_exit_codes": (0,),
        "marker_name": "FORK_DRILL",
        "expected_marker": FORK_DRILL_MARKER,
        "report_path": lambda out_dir: out_dir / "fork-report.json",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "simulated_benchmark",
        "is_gate": False,
    },
    "COMPILER": {
        "paths": (
            "toolchain/bootstrap/drill.py",
            "toolchain/bootstrap/tests",
            "toolchain/bootstrap/trust_chain.py",
            "toolchain/bootstrap/artifacts.py",
            "toolchain/bootstrap/successor.py",
            "toolchain/bootstrap/bootstrap_policy.json",
            "toolchain/bootstrap/trusted_host.json",
            "toolchain/bootstrap/examples/successor_program.succ",
        ),
        "tests_dir": "toolchain/bootstrap/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "toolchain/bootstrap/drill.py"),
            "verify",
            "--out-dir",
            str(out_dir / "compiler"),
        ],
        "expected_exit_codes": (0,),
        "marker_name": "COMPILER_DRILL",
        "expected_marker": COMPILER_DRILL_MARKER,
        "report_path": lambda out_dir: out_dir / "compiler" / "report.json",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "partial",
        "is_gate": False,
    },
    "FLEET": {
        "paths": (
            "platform/qualification/run_fleet_drill.py",
            "platform/qualification/tests",
            "platform/qualification/qualification.py",
            "platform/qualification/portable_board.py",
            "platform/qualification/matrix.json",
            "platform/qualification/interfaces/portable_board_interface.json",
        ),
        "tests_dir": "platform/qualification/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "platform/qualification/run_fleet_drill.py"),
            "--output",
            str(out_dir / "fleet-report.json"),
        ],
        "expected_exit_codes": (0,),
        "marker_name": "FLEET_DRILL",
        "expected_marker": FLEET_DRILL_MARKER,
        "report_path": lambda out_dir: out_dir / "fleet-report.json",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "incomplete",
        "is_gate": False,
    },
    "DESK": {
        "paths": (
            "verify/desktop/drill.py",
            "verify/desktop/tests",
            "verify/desktop/matrix.py",
        ),
        "tests_dir": "verify/desktop/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "verify/desktop/drill.py"),
            "--out-dir",
            str(out_dir / "desk"),
            "--cargo-target-dir",
            str(tmp_root / "cargo-target"),
        ],
        "expected_exit_codes": (0,),
        "marker_name": "DESK_DRILL",
        "expected_marker": DESK_DRILL_MARKER,
        "report_path": lambda out_dir: out_dir / "desk" / "report.json",
        "physical_status": "blocked",
        "hardware_status": "absent",
        "qualification": "incomplete",
        "is_gate": False,
    },
    "G0": {
        "paths": (
            "verify/g0/run_g0.py",
            "verify/g0/tests",
            "verify/g0/gate.py",
        ),
        "tests_dir": "verify/g0/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "verify/g0/run_g0.py"),
            "--cold-boots",
            "2",
            "--out-dir",
            str(out_dir / "g0"),
        ],
        "expected_exit_codes": (2,),
        "marker_name": "G0_DRILL",
        "marker_fields": {"status": "incomplete", "physical_serial": "blocked"},
        "report_path": lambda out_dir: out_dir / "g0" / "report.json",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "incomplete",
        "is_gate": True,
    },
    "G1": {
        "paths": (
            "verify/g1/drill.py",
            "verify/g1/tests",
            "verify/g1/workflow_drill.rs",
        ),
        "tests_dir": "verify/g1/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "verify/g1/drill.py"),
            "--report",
            str(out_dir / "g1" / "report.json"),
        ],
        "expected_exit_codes": (0,),
        "marker_name": "G1_DRILL",
        "marker_fields": {
            "status": "incomplete",
            "physical_target": "blocked",
            "failures": "0",
            "matrix_tasks": "13",
            "physical_cases_passed": "0",
            "vm_workflows_missing": "3",
        },
        "report_path": lambda out_dir: out_dir / "g1" / "report.json",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "incomplete",
        "is_gate": True,
    },
    "G2": {
        "paths": (
            "verify/g2/drill.py",
            "verify/g2/tests",
            "verify/g2/model.py",
        ),
        "tests_dir": "verify/g2/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "verify/g2/drill.py"),
            "--out-dir",
            str(out_dir / "g2"),
        ],
        "expected_exit_codes": (0,),
        "marker_name": "G2_DRILL",
        "expected_marker": G2_DRILL_MARKER,
        "report_path": lambda out_dir: out_dir / "g2" / "report.json",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "pass_lifecycle_software",
        "is_gate": True,
    },
    "G3": {
        "paths": (
            "verify/g3/run_g3.py",
            "verify/g3/tests",
            "verify/g3/corpus_compare.py",
            "verify/g3/project_scenario.py",
        ),
        "tests_dir": "verify/g3/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "verify/g3/run_g3.py"),
            "--out-dir",
            str(out_dir / "g3"),
        ],
        "expected_exit_codes": (0,),
        "marker_name": "G3_DRILL",
        "expected_marker": G3_DRILL_MARKER,
        "report_path": lambda out_dir: out_dir / "g3" / "report.json",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "incomplete",
        "is_gate": True,
    },
    "G4": {
        "paths": (
            "verify/g4/run_g4.py",
            "verify/g4/tests",
            "verify/g4/gate.py",
            "verify/g4/declared_configs.json",
        ),
        "tests_dir": "verify/g4/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "verify/g4/run_g4.py"),
            "--out-dir",
            str(out_dir / "g4"),
        ],
        "expected_exit_codes": (1,),
        "marker_name": "G4_DRILL",
        "marker_fields": {
            "status": "incomplete",
            "self_host": "blocked",
            "auxos_native_rebuild": "blocked",
            "clean_machine": "blocked",
            "physical_machine": "blocked",
            "failures": "0",
            "proof_scope": "published",
            "acknowledged_data_intact": "1",
        },
        "report_path": lambda out_dir: out_dir / "g4" / "report.json",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "incomplete",
        "is_gate": True,
    },
    "G5": {
        "paths": (
            "verify/g5/g5_gate.py",
            "verify/g5/tests",
            "verify/g5/frozen/protocols.json",
            "verify/g5/frozen/environment.json",
        ),
        "tests_dir": "verify/g5/tests",
        "command": lambda repo_root, out_dir, tmp_root: [
            sys.executable,
            "-B",
            str(repo_root / "verify/g5/g5_gate.py"),
            "--out-dir",
            str(out_dir / "g5"),
        ],
        "expected_exit_codes": (1,),
        "marker_name": "G5_DRILL",
        "marker_fields": {"status": "incomplete"},
        "report_path": lambda out_dir: out_dir / "g5" / "report.json",
        "physical_status": "blocked",
        "hardware_status": "blocked",
        "qualification": "incomplete",
        "is_gate": True,
    },
}


def parse_marker_fields(line: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for token in line.split()[1:]:
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value
    return fields


def extract_marker_line(output: str, marker_name: str) -> str | None:
    for line in reversed(output.splitlines()):
        stripped = line.strip()
        if stripped.startswith(marker_name + " "):
            return stripped
    return None


def run_expected_exit(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    log_path: Path,
    label: str,
    expected_codes: tuple[int, ...],
) -> dict:
    result = run_logged(cmd, cwd, env, log_path, label)
    if result["exit_code"] not in expected_codes:
        detail = (result["stderr"] or result["stdout"]).strip()[:400]
        raise VerificationError(
            f"{label} exited {result['exit_code']} (expected one of {expected_codes}; "
            f"see {log_path}): {detail}"
        )
    return result


def _cargo_manifest_args(spec: dict, manifest_path: Path) -> list[str]:
    args = ["--manifest-path", str(manifest_path)]
    if spec["workspace_member"]:
        args.extend(["-p", spec["package"]])
    return args


def run_wave2_rust_crate_checks(
    task_id: str,
    spec: dict,
    pins: dict,
    repo_root: Path,
    logs_dir: Path,
    temp_root: Path,
) -> tuple[list[dict], dict]:
    stable = pins["rust_host"]["toolchain"]
    env = task_env(pins)
    prefix = task_id.lower()
    manifest_path = repo_root / spec["manifest"]
    manifest_args = _cargo_manifest_args(spec, manifest_path)
    target_dir = temp_root / "target"
    clippy_dir = temp_root / "clippy"
    marker = spec.get("marker")

    fmt_res = run_checked(
        ["cargo", f"+{stable}", "fmt", *manifest_args, "--", "--check"],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / f"{prefix}-fmt.log",
        label=f"{task_id} cargo fmt",
    )
    clippy_res = run_checked(
        [
            "cargo",
            f"+{stable}",
            "clippy",
            *manifest_args,
            "--all-targets",
            "--offline",
            "--locked",
            "--target-dir",
            str(clippy_dir),
            "--",
            "-D",
            "warnings",
        ],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / f"{prefix}-clippy.log",
        label=f"{task_id} cargo clippy",
    )
    test_res = run_checked(
        [
            "cargo",
            f"+{stable}",
            "test",
            *manifest_args,
            "--offline",
            "--locked",
            "--target-dir",
            str(target_dir),
            "--",
            "--nocapture",
        ],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / f"{prefix}-test.log",
        label=f"{task_id} cargo test",
    )
    test_log_path = logs_dir / f"{prefix}-test.log"
    test_log_text = test_log_path.read_text(encoding="utf-8")
    if marker is not None and spec.get("marker_source", "test") == "test":
        if marker not in test_log_text:
            raise VerificationError(f"{task_id} drill summary marker missing from test log")

    steps = [
        step_record(f"{prefix}_fmt", fmt_res),
        step_record(f"{prefix}_clippy", clippy_res),
        step_record(f"{prefix}_test", test_res),
    ]
    artifacts: dict[str, object] = {
        "drill_marker": marker or "",
        "software_only": True,
        "physical_status": spec["physical_status"],
        "hardware_status": spec["hardware_status"],
        "qualification": spec["qualification"],
        "test_log": f"logs/{prefix}-test.log",
        "test_log_sha256": sha256_file(test_log_path),
    }
    if marker is not None and spec.get("marker_source", "test") == "binary":
        drill_res = run_checked(
            [
                "cargo",
                f"+{stable}",
                "run",
                *manifest_args,
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
                "--bin",
                spec["run_bin"],
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / f"{prefix}-drill.log",
            label=f"{task_id} cargo run {spec['run_bin']}",
        )
        drill_log_path = logs_dir / f"{prefix}-drill.log"
        if marker not in drill_log_path.read_text(encoding="utf-8"):
            raise VerificationError(f"{task_id} drill summary marker missing from binary log")
        steps.append(step_record(f"{prefix}_drill", drill_res))
        artifacts["drill_log"] = f"logs/{prefix}-drill.log"
        artifacts["drill_log_sha256"] = sha256_file(drill_log_path)
    return steps, artifacts


def execute_verify_wave2_rust(
    task_id: str,
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    spec = WAVE2_RUST_TASK_SPECS[task_id]
    task_dir = repo_root / spec["dir"]
    require_task_path(repo_root / spec["manifest"], task_id)
    require_task_path(task_dir / "src" / "lib.rs", task_id)
    require_task_path(task_dir / spec["test"], task_id)
    for extra_path in spec.get("extra_paths", ()):
        require_task_path(task_dir / extra_path, task_id)

    source_state = git_source_state(repo_root, TASK_INPUTS[task_id])
    logs_dir = out_dir / "logs"
    with tempfile.TemporaryDirectory(prefix=f"auxos-{task_id.lower()}-verify-") as tmp:
        steps, artifacts = run_wave2_rust_crate_checks(
            task_id, spec, pins, repo_root, logs_dir, Path(tmp)
        )
    artifacts.update(spec.get("artifact_fields", {}))
    report = task_report_header(task_id, source_state, invoked_command, pin_report)
    report["software_only"] = True
    report["physical_status"] = spec["physical_status"]
    report["hardware_status"] = spec["hardware_status"]
    report["qualification"] = spec["qualification"]
    report["full_task_passed"] = False
    report["blockers"] = list(spec.get("blockers", ()))
    report["artifacts"] = artifacts
    report["steps"] = steps
    write_json(out_dir / "report.json", report)
    return report


def execute_verify_migrate(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    task_id = "MIGRATE"
    spec = WAVE2_RUST_TASK_SPECS[task_id]
    task_dir = repo_root / spec["dir"]
    run_drill_path = task_dir / "run_drill.py"
    for path in (
        repo_root / spec["manifest"],
        task_dir / "src" / "lib.rs",
        task_dir / spec["test"],
        run_drill_path,
        task_dir / "proofs" / "recheck.py",
        task_dir / "proofs" / "definitions.json",
        task_dir / "proofs" / "model.json",
        task_dir / "proofs" / "migration.smt2",
    ):
        require_task_path(path, task_id)

    source_state = git_source_state(repo_root, TASK_INPUTS[task_id])
    logs_dir = out_dir / "logs"
    drill_out = out_dir / "migrate-drill"
    with tempfile.TemporaryDirectory(prefix="auxos-migrate-verify-") as tmp:
        tmp_root = Path(tmp)
        steps, artifacts = run_wave2_rust_crate_checks(
            task_id, spec, pins, repo_root, logs_dir, tmp_root
        )
        env = task_env(pins)
        env["CARGO_TARGET_DIR"] = str(tmp_root / "target")
        drill_res = run_checked(
            [
                sys.executable,
                "-B",
                str(run_drill_path),
                "--out-dir",
                str(drill_out),
            ],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "migrate-drill.log",
            label="MIGRATE run_drill.py",
        )

    native_path = drill_out / "native-report.json"
    proof_path = drill_out / "proof-recheck.json"
    coverage_path = drill_out / "coverage-report.json"
    for report_file in (native_path, proof_path, coverage_path):
        if not report_file.is_file():
            raise VerificationError(f"MIGRATE run_drill.py did not write {report_file.name}")
    native = json.loads(native_path.read_text(encoding="utf-8"))
    proof = json.loads(proof_path.read_text(encoding="utf-8"))
    coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
    if (
        native.get("task") != "MIGRATE"
        or native.get("scope") != "software_model"
        or native.get("hardware") != "not_tested"
        or native.get("status") != "pass_model"
        or native.get("trace_mismatches") != 0
        or native.get("acknowledged_objects_lost") != 0
        or native.get("scenarios_total") != 36
        or native.get("crash_cases") != 32
        or native.get("clean_cases") != 4
        or native.get("boundaries_exercised") != 8
        or native.get("trace_steps") != 168
    ):
        raise VerificationError("MIGRATE native report did not match expected software model")
    if (
        proof.get("task") != "MIGRATE"
        or proof.get("status") != "pass_model"
        or proof.get("scope_label") != "software_model"
        or proof.get("proof_rechecked") is not True
        or proof.get("proof_obligations") != 8
    ):
        raise VerificationError("MIGRATE proof recheck did not pass")
    model_check = proof.get("model_check", {})
    if (
        model_check.get("mechanized") is not True
        or model_check.get("invariant_violations") != 0
        or model_check.get("valid_transitions_checked") != 22
    ):
        raise VerificationError("MIGRATE proof model check did not pass")
    gaps = proof.get("gaps", [])
    gap_ids = [gap.get("id") for gap in gaps if isinstance(gap, dict)]
    if len(gap_ids) != 2 or any(not gap_id for gap_id in gap_ids):
        raise VerificationError("MIGRATE implementation gaps missing from proof report")
    if (
        coverage.get("task") != "MIGRATE"
        or coverage.get("status") != "pass_model"
        or coverage.get("scope") != "software_model"
        or coverage.get("hardware") != "not_tested"
    ):
        raise VerificationError("MIGRATE coverage report scope/status mismatch")
    z3 = proof.get("z3", {})
    z3_checked = bool(z3.get("checked"))
    z3_label = z3.get("version") if z3_checked else "unavailable"
    expected_marker = (
        "MIGRATE_DRILL status=pass_model scope=software_model hardware=not_tested "
        "crash_cases=32 clean_cases=4 boundaries=8 object_configs=4 scenarios=36 "
        "trace_steps=168 trace_mismatches=0 acknowledged_objects_lost=0 "
        "model_phases_covered=6/6 model_actions_covered=4/4 model_faults_covered=5/5 "
        "model_boundaries_covered=8/8 model_transitions_checked=22 "
        "native_transitions_covered=14/22 proof_obligations=8 proof_rechecked=1 "
        f"z3={z3_label} z3_checked={int(z3_checked)} gaps=2 gap_ids={','.join(gap_ids)}"
    )
    marker_line = extract_marker_line(drill_res["stdout"], "MIGRATE_DRILL")
    if marker_line != expected_marker:
        raise VerificationError(
            f"MIGRATE drill marker mismatch: expected {expected_marker!r}, got {marker_line!r}"
        )
    steps.append(step_record("migrate_drill", drill_res))
    artifacts.update(
        {
            "drill_marker": marker_line,
            "drill_log": "logs/migrate-drill.log",
            "drill_log_sha256": sha256_file(logs_dir / "migrate-drill.log"),
            "native_report": "migrate-drill/native-report.json",
            "native_report_sha256": sha256_file(native_path),
            "proof_report": "migrate-drill/proof-recheck.json",
            "proof_report_sha256": sha256_file(proof_path),
            "coverage_report": "migrate-drill/coverage-report.json",
            "coverage_report_sha256": sha256_file(coverage_path),
            "proof_rechecked": True,
            "z3_version": z3_label,
            "z3_checked": z3_checked,
            "gaps": gap_ids,
            "scenarios": 36,
            "trace_mismatches": 0,
            "acknowledged_objects_lost": 0,
            "hardware": "not_tested",
        }
    )
    artifacts.update(spec.get("artifact_fields", {}))
    report = task_report_header(task_id, source_state, invoked_command, pin_report)
    report["software_only"] = True
    report["physical_status"] = spec["physical_status"]
    report["hardware_status"] = spec["hardware_status"]
    report["qualification"] = spec["qualification"]
    report["full_task_passed"] = False
    report["blockers"] = ["hardware_not_tested", *gap_ids]
    report["artifacts"] = artifacts
    report["steps"] = steps
    write_json(out_dir / "report.json", report)
    return report


def _validate_fork_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    if (
        payload.get("status") != "pass_simulated"
        or payload.get("prediction_scope") != "simulated_benchmark"
        or payload.get("heldout") != 20
        or payload.get("threshold_correct") != 16
    ):
        raise VerificationError("FORK report scope or thresholds mismatch")
    correct = payload.get("correct")
    if not isinstance(correct, int) or isinstance(correct, bool) or correct < 16:
        raise VerificationError(f"FORK report correct count below threshold: {correct!r}")
    errors = payload.get("errors", [])
    harness = payload.get("harness", {})
    if len(errors) != 2:
        raise VerificationError(f"FORK expected 2 direction errors, got {len(errors)}")
    if (
        harness.get("distinct_fork_ids") is not True
        or harness.get("immutable_snapshots_verified") is not True
        or harness.get("total_blocked_effects") != 40
        or harness.get("replayed_external_operations") != ["runtime.calibration"]
    ):
        raise VerificationError("FORK harness isolation/effect counts mismatch")
    return {
        "artifacts": {
            "prediction_scope": "simulated_benchmark",
            "heldout": 20,
            "correct": correct,
            "threshold": 16,
            "errors": len(errors),
            "total_blocked_effects": 40,
            "snapshot_count": harness.get("snapshot_count"),
        },
        "blockers": ["simulated_benchmark_only"],
    }


def _validate_compiler_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    required_checks = (
        "trust_chain",
        "dependency_cache",
        "native_build_commands",
        "host_repro_build",
        "artifact_compare",
        "unsigned_artifacts",
        "successor_compiler_seed",
    )
    checks = payload.get("checks", {})
    if (
        payload.get("task") != "COMPILER"
        or payload.get("status") != "partial"
        or payload.get("acceptance_complete") is not False
        or payload.get("drill_marker") != marker_line
        or not isinstance(checks, dict)
        or not all(checks.get(key) is True for key in required_checks)
    ):
        raise VerificationError("COMPILER report partial drill checks mismatch")
    self_host = payload.get("self_host", {})
    missing = self_host.get("missing", [])
    missing_ids = [
        item.get("id") for item in missing if isinstance(item, dict) and item.get("id")
    ]
    if (
        self_host.get("status") != "blocked"
        or self_host.get("successor_self_host") is not False
        or self_host.get("auxos_rebuild_by_successor") is not False
        or len(missing_ids) != 5
    ):
        raise VerificationError("COMPILER self-host blockers mismatch")
    return {
        "artifacts": {
            "checks": checks,
            "self_host_status": "blocked",
            "missing_blockers": missing_ids,
            "acceptance_complete": False,
        },
        "blockers": [
            "successor_self_host=blocked",
            "auxos_rebuild_by_successor=blocked",
            *missing_ids,
        ],
    }


def _validate_fleet_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    pq = payload.get("physical_qualification", {})
    emulated = payload.get("emulated_references", [])
    blockers_data = payload.get("blockers", [])
    if (
        payload.get("task_id") != "FLEET"
        or payload.get("status") != "incomplete"
        or payload.get("failures") != 0
        or payload.get("status_line") != marker_line
        or payload.get("emulated_paths_labeled") is not True
        or pq.get("qualified") is not False
        or pq.get("second_physical") != "blocked"
        or pq.get("aarch64_serial") != "blocked"
        or not emulated
        or any(
            ref.get("qualifies_physical") is not False
            or ref.get("eligible_for_fleet_physical_qualification") is not False
            for ref in emulated
        )
    ):
        raise VerificationError("FLEET report incomplete/emulated labels mismatch")
    if not blockers_data:
        raise VerificationError("FLEET report missing physical blockers")
    blockers = sorted(
        {
            f"{blocker.get('config_id')}:{blocker.get('code')}"
            for blocker in blockers_data
            if isinstance(blocker, dict)
        }
    )
    return {
        "artifacts": {
            "second_physical": "blocked",
            "aarch64_serial": "blocked",
            "emulated_references": len(emulated),
            "emulated_paths_labeled": True,
            "emulated_qualifies_physical": 0,
            "physical_blocker_count": len(blockers_data),
        },
        "blockers": blockers,
    }


def _validate_desk_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    daily = payload.get("daily_driver", {})
    devices = payload.get("devices", {})
    workflows = payload.get("workflows", {})
    software = payload.get("software", {})
    if (
        payload.get("task") != "DESK"
        or payload.get("status") != "incomplete"
        or payload.get("physical_daily_driver") != "blocked"
        or payload.get("status_line") != marker_line
        or payload.get("transcript_sha256") != marker_fields.get("transcript_sha256")
        or daily.get("claimable") is not False
        or daily.get("decision") != "rejected"
        or daily.get("physical_rows_required") != 7
        or daily.get("physical_rows_passed") != 0
        or daily.get("physical_rows_blocked") != 7
        or daily.get("physical_rows_invalid_evidence") != 0
        or devices.get("blocked") != 7
        or workflows.get("blocked") != 8
        or software.get("pass") != 8
        or software.get("fail") != 0
    ):
        raise VerificationError("DESK report incomplete physical/honesty fields mismatch")
    blockers = [
        f"device:{row.get('id')}:{row.get('status')}"
        for row in devices.get("rows", [])
        if row.get("status") != "pass"
    ] + [
        f"workflow:{row.get('id')}:{row.get('status')}"
        for row in workflows.get("rows", [])
        if row.get("status") != "pass"
    ]
    return {
        "artifacts": {
            "daily_driver_claim": "rejected",
            "physical_daily_driver": "blocked",
            "software_passes": software.get("pass"),
            "software_failures": software.get("fail"),
            "devices_blocked": devices.get("blocked"),
            "workflows_blocked": workflows.get("blocked"),
            "physical_rows_blocked": daily.get("physical_rows_blocked"),
            "daily_driver_supported": 0,
        },
        "blockers": blockers,
    }


def _validate_g0_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    if (
        payload.get("task") != "G0"
        or payload.get("status") != "incomplete"
        or payload.get("physical_serial") != "blocked"
        or payload.get("marker") != marker_line
        or payload.get("exit_code") != 2
        or payload.get("failures")
    ):
        raise VerificationError("G0 report incomplete/physical_serial honesty mismatch")
    blockers_data = payload.get("blockers", [])
    matrix = payload.get("matrix", [])
    cold = payload.get("cold_boots", {})
    if not blockers_data or not matrix or any(row.get("status") == "fail" for row in matrix):
        raise VerificationError("G0 report missing blockers or has failing matrix rows")
    if cold.get("tested") != 2 or cold.get("passed") != 2 or cold.get("required") != 100:
        raise VerificationError(f"G0 cold boot counts mismatch: {cold!r}")
    blockers = [
        f"{blocker.get('id')}:{blocker.get('status')}" for blocker in blockers_data
    ]
    return {
        "artifacts": {
            "physical_serial": "blocked",
            "matrix_statuses": {row.get("id"): row.get("status") for row in matrix},
            "cold_boots": cold,
            "release0_full_suite": next(
                (
                    row.get("status")
                    for row in matrix
                    if row.get("id") == "release0_full_suite"
                ),
                None,
            ),
        },
        "blockers": blockers,
    }


def _validate_g1_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    matrix = payload.get("release1_matrix", [])
    physical = payload.get("physical_matrix", [])
    vm = payload.get("vm_matrix", [])
    workflows = payload.get("workflows", {})
    counts = payload.get("counts", {})
    if (
        payload.get("gate") != "G1"
        or payload.get("status") != "incomplete"
        or payload.get("physical_target") != "blocked"
        or payload.get("failures")
        or marker_fields.get("transcript_sha256") != payload.get("transcript_sha256")
        or len(matrix) != 13
        or len(physical) != 8
        or any(case.get("status") != "blocked" or case.get("passed") for case in physical)
        or len(vm) != 3
        or any(case.get("status") != "missing" for case in vm)
        or counts.get("matrix_tasks") != len(matrix)
        or counts.get("physical_cases_passed") != 0
        or counts.get("vm_workflows_missing") != 3
    ):
        raise VerificationError("G1 report matrix/physical/vm blocked fields mismatch")
    for name in ("clean", "upgraded", "recovered"):
        workflow = workflows.get(name, {})
        if (
            workflow.get("software_status") != "pass"
            or workflow.get("physical_status") != "blocked"
            or workflow.get("vm_status") != "missing"
        ):
            raise VerificationError(f"G1 workflow {name} status mismatch: {workflow!r}")
    blockers = [
        f"physical:{case.get('id')}:blocked" for case in physical
    ] + [f"vm:{case.get('id')}:missing" for case in vm]
    return {
        "artifacts": {
            "physical_target": "blocked",
            "matrix_tasks": len(matrix),
            "matrix_software_passed": counts.get("matrix_software_passed"),
            "matrix_software_missing": counts.get("matrix_software_missing"),
            "physical_cases_blocked": counts.get("physical_cases_blocked"),
            "vm_workflows_missing": counts.get("vm_workflows_missing"),
            "workflows": {
                name: {
                    "software": workflows[name]["software_status"],
                    "physical": workflows[name]["physical_status"],
                    "vm": workflows[name]["vm_status"],
                }
                for name in ("clean", "upgraded", "recovered")
            },
        },
        "blockers": blockers,
    }


def _validate_g2_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    scorecard = payload.get("scorecard", {})
    device = payload.get("device_quiescence", {})
    missing_rows = scorecard.get("missing_hardware_rows", [])
    if (
        payload.get("task") != "G2"
        or payload.get("status") != "pass_lifecycle_software"
        or payload.get("gate_status") != "blocked_missing_hardware_evidence"
        or payload.get("g2_passed") is not False
        or payload.get("transcript_sha256") != marker_fields.get("transcript_sha256")
        or scorecard.get("met") is not False
        or not missing_rows
        or device.get("status") != "blocked"
    ):
        raise VerificationError("G2 software/hardware gate honesty fields mismatch")
    lifecycle = payload.get("lifecycle", {})
    stop_test = payload.get("stop_test", {})
    if lifecycle.get("failures") != 0 or stop_test.get("status") != "pass_software_model":
        raise VerificationError("G2 lifecycle or stop-test did not pass software model")
    blockers = [
        "gate_status:blocked_missing_hardware_evidence",
        "g2_passed:false",
        "device_quiescence:blocked",
        "real_device_quiescence:unknown",
        *[f"hardware_row_missing:{row}" for row in missing_rows],
    ]
    return {
        "artifacts": {
            "gate_status": "blocked_missing_hardware_evidence",
            "g2_passed": 0,
            "scorecard_status": scorecard.get("status"),
            "scorecard_met": 0,
            "missing_hardware_rows": missing_rows,
            "device_quiescence": "blocked",
            "real_device_quiescence": "unknown",
            "physical_gpu": "blocked",
            "physical_npu": "blocked",
        },
        "blockers": blockers,
    }


def _validate_g3_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    physical = payload.get("physical", {})
    rows = payload.get("physical_rows", [])
    counts = payload.get("counts", {})
    if (
        payload.get("task") != "G3"
        or payload.get("status") != "incomplete"
        or payload.get("full_g3_claimed") is not False
        or payload.get("software_status") != "pass"
        or payload.get("failures")
        or physical.get("physical_desktop") != "blocked"
        or len(rows) != 14
        or any(row.get("status") != "blocked" for row in rows)
        or counts.get("physical_desktop") != "blocked"
        or counts.get("physical_rows_blocked") != 14
        or not isinstance(counts.get("tasks_independently_verified"), int)
        or counts.get("tasks_independently_verified") < counts.get("tasks_required", 90)
    ):
        raise VerificationError("G3 report incomplete/physical blocked fields mismatch")
    blockers = [
        f"{row.get('id')}:{row.get('status')}"
        for row in rows
        if row.get("status") != "pass"
    ]
    return {
        "artifacts": {
            "full_g3_claimed": False,
            "tasks_independently_verified": counts.get("tasks_independently_verified"),
            "tasks_required": counts.get("tasks_required"),
            "physical_desktop": "blocked",
            "physical_rows_blocked": counts.get("physical_rows_blocked"),
            "unauthorized_effects": counts.get("unauthorized_effects"),
            "manual_completion": counts.get("manual_completion"),
            "two_branch_project": counts.get("two_branch_project"),
        },
        "blockers": blockers,
    }


def _validate_g4_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    blockers_data = payload.get("blockers", [])
    blocker_ids = {
        blocker.get("id") for blocker in blockers_data if isinstance(blocker, dict)
    }
    proof = payload.get("proof_scope", {})
    prior = payload.get("prior_gates", {})
    activation = payload.get("activation_rehearsal", {})
    proof_markdown = report_path.parent / "proof-scope.md"
    if (
        payload.get("task") != "G4"
        or payload.get("status") != "incomplete"
        or payload.get("complete") is not False
        or payload.get("failures")
        or marker_fields.get("transcript_sha256") != payload.get("transcript_sha256")
        or marker_fields.get("failures") != "0"
        or not blockers_data
        or not {"SELF_HOST", "AUXOS_NATIVE_REBUILD", "CLEAN_MACHINE", "PHYSICAL_MACHINE"}.issubset(blocker_ids)
        or proof.get("published") is not True
        or proof.get("open_claims", 0) < 1
        or not proof_markdown.is_file()
    ):
        raise VerificationError("G4 report incomplete/blocker/proof scope mismatch")
    proof_text = proof_markdown.read_text(encoding="utf-8")
    if (
        "# AuxOS G4 — Published Proof Scope" not in proof_text
        or "concurrent_transfer_weak_memory_refinement" not in proof_text
    ):
        raise VerificationError("G4 proof-scope.md missing required scope publication content")
    rejections = activation.get("rejections", {})
    blockers = [
        f"{blocker.get('id')}:{blocker.get('status')}" for blocker in blockers_data
    ]
    return {
        "artifacts": {
            "proof_scope": "published",
            "proof_scope_markdown": "g4/proof-scope.md",
            "proof_scope_markdown_sha256": sha256_file(proof_markdown),
            "proof_artifacts": proof.get("proof_artifacts"),
            "obligations_checked": proof.get("obligations_checked"),
            "open_claims": proof.get("open_claims"),
            "prior_reports": prior.get("verified_report_count"),
            "prior_missing": len(prior.get("missing_prerequisites", [])),
            "activation_scenarios": activation.get("scenarios"),
            "rejections": rejections.get("rejected"),
            "acknowledged_data_intact": bool(activation.get("acknowledged_data_intact")),
        },
        "blockers": blockers,
    }


def _validate_g5_report(
    payload: dict, marker_fields: dict[str, str], marker_line: str, report_path: Path
) -> dict:
    blockers = payload.get("blockers", [])
    honesty = payload.get("honesty", {})
    if (
        payload.get("gate") != "G5"
        or payload.get("status") != "incomplete"
        or payload.get("status_line") != marker_line
        or not blockers
        or honesty.get("all_prerequisites_available") is not False
        or honesty.get("complete_requires_all_checks") is not True
        or not payload.get("blocked_prerequisites")
    ):
        raise VerificationError("G5 report incomplete/prerequisite blockers mismatch")
    evaluations = payload.get("evaluations", {})
    regressions = payload.get("prior_regressions", {})
    return {
        "artifacts": {
            "evaluations": {
                task: row.get("status") for task, row in sorted(evaluations.items())
            },
            "prior_regressions": {
                task: row.get("status") for task, row in sorted(regressions.items())
            },
            "blocked_prerequisites": payload.get("blocked_prerequisites"),
            "blockers_count": len(blockers),
        },
        "blockers": list(blockers),
    }


WAVE2_PYTHON_VALIDATORS = {
    "FORK": _validate_fork_report,
    "COMPILER": _validate_compiler_report,
    "FLEET": _validate_fleet_report,
    "DESK": _validate_desk_report,
    "G0": _validate_g0_report,
    "G1": _validate_g1_report,
    "G2": _validate_g2_report,
    "G3": _validate_g3_report,
    "G4": _validate_g4_report,
    "G5": _validate_g5_report,
}


def execute_verify_wave2_python(
    task_id: str,
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    spec = WAVE2_PYTHON_TASK_SPECS[task_id]
    for rel_path in spec["paths"]:
        require_task_path(repo_root / rel_path, task_id)

    source_state = git_source_state(repo_root, TASK_INPUTS[task_id])
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    prefix = task_id.lower()
    unittest_res = run_checked(
        [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            str(repo_root / spec["tests_dir"]),
            "-v",
        ],
        cwd=repo_root,
        env=env,
        log_path=logs_dir / f"{prefix}-unittest.log",
        label=f"{task_id} unittest suite",
    )
    with tempfile.TemporaryDirectory(prefix=f"auxos-{prefix}-verify-") as tmp:
        command = spec["command"](repo_root, out_dir, Path(tmp))
        drill_res = run_expected_exit(
            command,
            cwd=repo_root,
            env=env,
            log_path=logs_dir / f"{prefix}-drill.log",
            label=f"{task_id} drill",
            expected_codes=spec["expected_exit_codes"],
        )
    marker_line = extract_marker_line(drill_res["stdout"], spec["marker_name"])
    if marker_line is None:
        raise VerificationError(
            f"{task_id} drill marker {spec['marker_name']} missing from stdout"
        )
    expected_marker = spec.get("expected_marker")
    if expected_marker is not None and marker_line != expected_marker:
        raise VerificationError(
            f"{task_id} drill marker mismatch: expected {expected_marker!r}, got {marker_line!r}"
        )
    marker_fields = parse_marker_fields(marker_line)
    for key, expected_value in spec.get("marker_fields", {}).items():
        if marker_fields.get(key) != expected_value:
            raise VerificationError(
                f"{task_id} drill marker field {key} mismatch: expected "
                f"{expected_value!r}, got {marker_fields.get(key)!r}"
            )
    report_path = spec["report_path"](out_dir)
    if not report_path.is_file():
        raise VerificationError(f"{task_id} drill did not write {report_path}")
    try:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise VerificationError(f"{task_id} report JSON invalid: {exc}") from exc
    validation = WAVE2_PYTHON_VALIDATORS[task_id](
        payload, marker_fields, marker_line, report_path
    )
    artifacts: dict[str, object] = {
        "drill_marker": marker_line,
        "software_only": True,
        "physical_status": spec["physical_status"],
        "hardware_status": spec["hardware_status"],
        "qualification": spec["qualification"],
        "report_file": report_path.relative_to(out_dir).as_posix(),
        "report_sha256": sha256_file(report_path),
        "unittest_log": f"logs/{prefix}-unittest.log",
        "unittest_log_sha256": sha256_file(logs_dir / f"{prefix}-unittest.log"),
        "drill_log": f"logs/{prefix}-drill.log",
        "drill_log_sha256": sha256_file(logs_dir / f"{prefix}-drill.log"),
    }
    if expected_marker is not None:
        artifacts["expected_marker"] = expected_marker
    artifacts.update(validation.get("artifacts", {}))

    report = task_report_header(task_id, source_state, invoked_command, pin_report)
    report["software_only"] = True
    report["physical_status"] = spec["physical_status"]
    report["hardware_status"] = spec["hardware_status"]
    report["qualification"] = spec["qualification"]
    report["full_task_passed"] = False
    if spec.get("is_gate"):
        report["full_gate_passed"] = False
        report["gate_status"] = marker_fields.get(
            "gate_status", marker_fields.get("status", "")
        )
    report["blockers"] = list(validation.get("blockers", []))
    report["artifacts"] = artifacts
    report["steps"] = [
        step_record(f"{prefix}_unittest", unittest_res),
        step_record(f"{prefix}_drill", drill_res),
    ]
    write_json(out_dir / "report.json", report)
    return report


def _wave2_rust_executor(task_id: str):
    def executor(
        pins: dict,
        pin_report: dict,
        repo_root: Path,
        out_dir: Path,
        invoked_command: list[str],
    ) -> dict:
        return execute_verify_wave2_rust(
            task_id, pins, pin_report, repo_root, out_dir, invoked_command
        )

    executor.__name__ = f"execute_verify_{task_id.lower()}"
    return executor


def _wave2_python_executor(task_id: str):
    def executor(
        pins: dict,
        pin_report: dict,
        repo_root: Path,
        out_dir: Path,
        invoked_command: list[str],
    ) -> dict:
        return execute_verify_wave2_python(
            task_id, pins, pin_report, repo_root, out_dir, invoked_command
        )

    executor.__name__ = f"execute_verify_{task_id.lower()}"
    return executor


def visual_preview_commands(
    pins: dict, repo_root: Path, target_dir: Path
) -> dict[str, list[str]]:
    stable = pins["rust_host"]["toolchain"]
    root_manifest = repo_root / "Cargo.toml"
    return {
        "theme_preview": [
            sys.executable,
            "-B",
            str(repo_root / "ui" / "theme" / "tools" / "render_preview.py"),
            "--check",
        ],
        "desktop_preview": [
            "cargo",
            f"+{stable}",
            "run",
            "--manifest-path",
            str(root_manifest),
            "-p",
            "auxos-desktop-showcase",
            "--bin",
            "auxos-desktop-render",
            "--offline",
            "--locked",
            "--target-dir",
            str(target_dir),
            "--",
            "--check",
        ],
    }


def validate_visual_fixtures(repo_root: Path) -> dict[str, object]:
    paths = {
        "theme_svg": repo_root / "ui/theme/fixtures/style_guide.svg",
        "desktop_svg": repo_root / "ui/desktop/fixtures/auxos_desktop.svg",
    }
    result: dict[str, object] = {}
    for label, path in paths.items():
        require_task_path(path, "VISUAL")
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError as exc:
            raise VerificationError(f"VISUAL {label} XML parse failed: {exc}") from exc
        result[f"{label}_root"] = root.tag
        result[f"{label}_sha256"] = sha256_file(path)
    return result


def execute_verify_visual(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    task_id = "VISUAL"
    root_manifest = repo_root / "Cargo.toml"
    required_paths = (
        root_manifest,
        repo_root / "ui/theme/Cargo.toml",
        repo_root / "ui/theme/src/lib.rs",
        repo_root / "ui/theme/tests/theme_contract.rs",
        repo_root / "ui/theme/tests/token_manifest.rs",
        repo_root / "ui/theme/fixtures/tokens.json",
        repo_root / "ui/theme/fixtures/style_guide.svg",
        repo_root / "ui/theme/tools/render_preview.py",
        repo_root / "ui/desktop/Cargo.toml",
        repo_root / "ui/desktop/src/lib.rs",
        repo_root / "ui/desktop/src/bin/auxos_desktop_render.rs",
        repo_root / "ui/desktop/tests/desktop_contract.rs",
        repo_root / "ui/desktop/fixtures/auxos_desktop.svg",
    )
    for path in required_paths:
        require_task_path(path, task_id)

    source_state = git_source_state(repo_root, BASE_BUILD_INPUTS)
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    stable = pins["rust_host"]["toolchain"]
    steps: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="auxos-visual-verify-") as tmp:
        tmp_root = Path(tmp)
        target_dir = tmp_root / "target"
        clippy_dir = tmp_root / "clippy"
        theme_desktop_specs = (
            ("theme", "auxos-theme", "THEME_DRILL", THEME_DRILL_MARKER),
            (
                "desktop",
                "auxos-desktop-showcase",
                "DESKTOP_SHOWCASE_DRILL",
                DESKTOP_SHOWCASE_DRILL_MARKER,
            ),
        )
        for prefix, package, marker_name, expected_marker in theme_desktop_specs:
            fmt_res = run_checked(
                [
                    "cargo",
                    f"+{stable}",
                    "fmt",
                    "--manifest-path",
                    str(root_manifest),
                    "-p",
                    package,
                    "--",
                    "--check",
                ],
                cwd=repo_root,
                env=env,
                log_path=logs_dir / f"visual-{prefix}-fmt.log",
                label=f"VISUAL {package} cargo fmt",
            )
            clippy_res = run_checked(
                [
                    "cargo",
                    f"+{stable}",
                    "clippy",
                    "--manifest-path",
                    str(root_manifest),
                    "-p",
                    package,
                    "--all-targets",
                    "--offline",
                    "--locked",
                    "--target-dir",
                    str(clippy_dir),
                    "--",
                    "-D",
                    "warnings",
                ],
                cwd=repo_root,
                env=env,
                log_path=logs_dir / f"visual-{prefix}-clippy.log",
                label=f"VISUAL {package} cargo clippy",
            )
            test_res = run_checked(
                [
                    "cargo",
                    f"+{stable}",
                    "test",
                    "--manifest-path",
                    str(root_manifest),
                    "-p",
                    package,
                    "--offline",
                    "--locked",
                    "--target-dir",
                    str(target_dir),
                    "--",
                    "--nocapture",
                ],
                cwd=repo_root,
                env=env,
                log_path=logs_dir / f"visual-{prefix}-test.log",
                label=f"VISUAL {package} cargo test",
            )
            test_log = (logs_dir / f"visual-{prefix}-test.log").read_text(encoding="utf-8")
            marker_line = extract_marker_line(test_log, marker_name)
            if marker_line != expected_marker:
                raise VerificationError(
                    f"VISUAL {prefix} marker mismatch: expected {expected_marker!r}, "
                    f"got {marker_line!r}"
                )
            steps.extend(
                [
                    step_record(f"visual_{prefix}_fmt", fmt_res),
                    step_record(f"visual_{prefix}_clippy", clippy_res),
                    step_record(f"visual_{prefix}_test", test_res),
                ]
            )

        commands = visual_preview_commands(pins, repo_root, target_dir)
        theme_preview_res = run_checked(
            commands["theme_preview"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "visual-theme-preview.log",
            label="VISUAL theme preview --check",
        )
        theme_output = theme_preview_res["stdout"]
        if "style guide OK" not in theme_output or "contrast_checks=213" not in theme_output:
            raise VerificationError(
                f"VISUAL theme preview check unexpected output: {theme_output.strip()!r}"
            )
        desktop_preview_res = run_checked(
            commands["desktop_preview"],
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "visual-desktop-preview.log",
            label="VISUAL desktop render --check",
        )
        if "auxos-desktop preview up to date" not in desktop_preview_res["stdout"]:
            raise VerificationError(
                "VISUAL desktop render --check did not confirm fixture up to date"
            )
        steps.extend(
            [
                step_record("visual_theme_preview", theme_preview_res),
                step_record("visual_desktop_preview", desktop_preview_res),
            ]
        )
        fixture_checks = validate_visual_fixtures(repo_root)

    report = task_report_header(task_id, source_state, invoked_command, pin_report)
    report["software_only"] = True
    report["physical_status"] = "blocked"
    report["hardware_status"] = "absent"
    report["qualification"] = "deterministic_preview_only"
    report["full_task_passed"] = False
    report["blockers"] = [
        "no_physical_display_or_gpu_qualification",
        "deterministic_host_preview_only",
    ]
    artifacts: dict[str, object] = {
        "theme_marker": THEME_DRILL_MARKER,
        "desktop_marker": DESKTOP_SHOWCASE_DRILL_MARKER,
        "theme_preview_marker": "style guide OK · contrast_checks=213",
        "desktop_preview_marker": "auxos-desktop preview up to date",
        "theme_preview_log": "logs/visual-theme-preview.log",
        "theme_preview_log_sha256": sha256_file(logs_dir / "visual-theme-preview.log"),
        "desktop_preview_log": "logs/visual-desktop-preview.log",
        "desktop_preview_log_sha256": sha256_file(
            logs_dir / "visual-desktop-preview.log"
        ),
        "software_only": True,
        "physical_status": "blocked",
        "hardware_status": "absent",
        "qualification": "deterministic_preview_only",
    }
    artifacts.update(fixture_checks)
    report["artifacts"] = artifacts
    report["steps"] = steps
    write_json(out_dir / "report.json", report)
    return report


def run_verify_visual(
    pins_path: Path,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    # Pin gate MUST succeed before any cargo/visual check runs.
    pins, pin_report = check_pins(pins_path, repo_root)
    return execute_verify_visual(pins, pin_report, repo_root, out_dir, invoked_command)


VM_PREVIEW_INPUTS = BASE_BUILD_INPUTS + (
    "boot",
    "build/auxfs.py",
    "build/build_vm_preview.py",
    "build/vm_image.py",
    "runtime/auxos",
    "verify/vm_preview",
)

VM_PREVIEW_CORE_ARTIFACTS = (
    ("auxos_vm_desktop_elf", "auxos-vm-desktop.elf"),
    ("auxos_uefi_loader_efi", "target/x86_64-unknown-uefi/release/auxos-uefi-loader.efi"),
    ("auxos_boot_kernel", "target/x86_64-unknown-none/release/auxos-boot-kernel"),
    ("auxos_vm_preview_img", "auxos-vm-preview.img"),
    ("auxos_vm_preview_iso", "auxos-vm-preview.iso"),
)
VM_PREVIEW_IMAGE_REPORT = "report.json"
VM_PREVIEW_REPRO_ARTIFACTS = (
    "auxos_vm_desktop_elf",
    "auxos_uefi_loader_efi",
    "auxos_boot_kernel",
    "auxos_vm_preview_img",
    "auxos_vm_preview_iso",
    "image_report",
)
VM_PREVIEW_DRILL_MARKER_RE = re.compile(
    r"^VM_PREVIEW_DRILL status=(?P<status>\S+) mode=(?P<mode>\S+) "
    r"screenshots=(?P<screenshots>\d+) keys=(?P<keys>\d+) "
    r"persistence=(?P<persistence>[01]) report_sha256=(?P<report_sha256>[0-9a-f]{64})$"
)
VM_PREVIEW_PHYSICAL_BLOCKER = {
    "id": "physical_hardware",
    "status": "blocked",
    "detail": "VM preview only; no physical hardware qualification is claimed",
}
VM_PREVIEW_TEST_COUNT_RE = re.compile(r"Ran (\d+) tests? in ")
VM_PREVIEW_AB_MARKER_RE = re.compile(
    r"^VM_AB_DRILL status=(?P<status>\S+) mode=(?P<mode>\S+) "
    r"cases=(?P<cases>\d+) passed=(?P<passed>\d+) failed=(?P<failed>\d+) "
    r"report_sha256=(?P<report_sha256>[0-9a-f]{64})$"
)
VM_PREVIEW_EXTENDED_SCHEMAS = {
    "entropy": "auxos.vm_preview.entropy_drill.v1",
    "net": "auxos.vm_preview.net_drill.v1",
    "ab": "auxos.vm_ab_drill.report.v1",
}


def vm_preview_mode_list(modes: str) -> tuple[str, ...]:
    if modes == "both":
        return ("raw", "iso")
    if modes in ("raw", "iso"):
        return (modes,)
    raise VerificationError(f"invalid VM_PREVIEW mode set: {modes!r}")


def vm_preview_build_command(
    repo_root: Path,
    build_dir: Path,
    *,
    rune_source: Path | None = None,
    bytemuck_source: Path | None = None,
    rune_vendor_dir: Path | None = None,
) -> list[str]:
    cmd = [
        sys.executable,
        "-B",
        str(repo_root / "build" / "build_vm_preview.py"),
        "--out-dir",
        str(build_dir),
    ]
    if rune_source is not None:
        cmd.extend(["--rune-source", str(rune_source)])
    if bytemuck_source is not None:
        cmd.extend(["--bytemuck-source", str(bytemuck_source)])
    if rune_vendor_dir is not None:
        cmd.extend(["--rune-vendor-dir", str(rune_vendor_dir)])
    return cmd


def collect_vm_preview_artifacts(
    build_dir: Path, *, require_iso: bool
) -> dict:
    artifacts: dict[str, dict] = {}
    for key, rel in VM_PREVIEW_CORE_ARTIFACTS:
        path = build_dir / rel
        if key == "auxos_vm_preview_iso" and not require_iso and not path.is_file():
            continue
        if not path.is_file():
            raise VerificationError(f"VM_PREVIEW build artifact missing: {path}")
        artifacts[key] = {
            "path": rel,
            "sha256": sha256_file(path),
            "size": path.stat().st_size,
        }

    report_path = build_dir / VM_PREVIEW_IMAGE_REPORT
    if not report_path.is_file():
        raise VerificationError(f"VM_PREVIEW image report missing: {report_path}")
    try:
        image_report = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise VerificationError(f"VM_PREVIEW image report invalid JSON: {exc}") from exc
    if image_report.get("schema") != "auxos.vm_image.report.v1":
        raise VerificationError(
            f"VM_PREVIEW image report schema mismatch: {image_report.get('schema')!r}"
        )
    image_report_hashes: dict[str, str] = {}
    for report_key, artifact_key in (
        ("loader", "auxos_uefi_loader_efi"),
        ("kernel", "auxos_boot_kernel"),
        ("raw", "auxos_vm_preview_img"),
        ("iso", "auxos_vm_preview_iso"),
    ):
        artifact = artifacts.get(artifact_key)
        if artifact is None:
            continue
        embedded = image_report.get(report_key)
        if not isinstance(embedded, dict) or embedded.get("sha256") != artifact["sha256"]:
            raise VerificationError(
                f"VM_PREVIEW image report {report_key}.sha256 does not match built artifact"
            )
        if embedded.get("size") != artifact["size"]:
            raise VerificationError(
                f"VM_PREVIEW image report {report_key}.size does not match built artifact"
            )
        image_report_hashes[report_key] = embedded["sha256"]
    artifacts["image_report"] = {
        "path": VM_PREVIEW_IMAGE_REPORT,
        "sha256": sha256_file(report_path),
        "size": report_path.stat().st_size,
        "image_report_hashes": image_report_hashes,
    }
    port_build = build_dir / "port-build.json"
    if port_build.is_file():
        artifacts["port_build_json"] = {
            "path": "port-build.json",
            "sha256": sha256_file(port_build),
            "size": port_build.stat().st_size,
        }
    return {"artifacts": artifacts, "image_report": image_report}


def parse_vm_preview_drill_marker(
    stdout: str, mode: str, payload: dict
) -> tuple[str, dict[str, str]]:
    lines = [
        line.strip()
        for line in stdout.splitlines()
        if line.strip().startswith("VM_PREVIEW_DRILL ")
    ]
    if not lines:
        raise VerificationError(f"VM_PREVIEW drill marker missing for mode {mode}")
    marker_line = lines[-1]
    match = VM_PREVIEW_DRILL_MARKER_RE.match(marker_line)
    if not match:
        raise VerificationError(f"malformed VM_PREVIEW drill marker: {marker_line!r}")
    fields = match.groupdict()
    if fields["status"] != "pass":
        raise VerificationError(f"VM_PREVIEW drill did not pass: {marker_line!r}")
    if fields["mode"] != mode:
        raise VerificationError(
            f"VM_PREVIEW drill marker mode mismatch: expected {mode!r}, "
            f"got {fields['mode']!r}"
        )
    expected_digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode()
    ).hexdigest()
    if fields["report_sha256"] != expected_digest:
        raise VerificationError(
            "VM_PREVIEW drill marker report_sha256 does not match report JSON"
        )
    return marker_line, fields


def validate_vm_preview_drill_result(
    mode: str, mode_out_dir: Path, report_path: Path, stdout: str
) -> dict:
    if not report_path.is_file():
        raise VerificationError(f"VM_PREVIEW drill report missing: {report_path}")
    try:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise VerificationError(f"VM_PREVIEW drill report invalid JSON: {exc}") from exc
    if payload.get("status") != "pass":
        raise VerificationError(
            f"VM_PREVIEW drill report did not pass: {payload.get('status')!r}"
        )
    if payload.get("mode") != mode:
        raise VerificationError(
            f"VM_PREVIEW drill report mode mismatch: expected {mode!r}, "
            f"got {payload.get('mode')!r}"
        )
    persistence = payload.get("persistence")
    if not isinstance(persistence, dict):
        raise VerificationError("VM_PREVIEW drill report missing persistence record")
    checked = persistence.get("checked")
    if mode == "raw":
        if checked is not True:
            raise VerificationError(
                "raw VM_PREVIEW drill did not verify AuxFS persistence "
                "(persistence.checked must be true)"
            )
    elif checked is not False:
        raise VerificationError(
            "iso VM_PREVIEW drill must not claim persistence "
            "(persistence.checked must be false)"
        )
    screenshots = payload.get("screenshots")
    if not isinstance(screenshots, list) or not screenshots:
        raise VerificationError("VM_PREVIEW drill report has no screenshots")
    screenshot_files: list[str] = []
    for shot in screenshots:
        if not isinstance(shot, dict):
            raise VerificationError("VM_PREVIEW drill screenshot record is not an object")
        png = shot.get("png")
        if not isinstance(png, str) or not png:
            raise VerificationError("VM_PREVIEW drill screenshot missing png name")
        png_path = mode_out_dir / png
        if not png_path.is_file():
            raise VerificationError(f"VM_PREVIEW drill screenshot missing: {png_path}")
        screenshot_files.append(png)
    marker_line, fields = parse_vm_preview_drill_marker(stdout, mode, payload)
    if int(fields["screenshots"]) != len(screenshots):
        raise VerificationError(
            f"VM_PREVIEW drill marker screenshots={fields['screenshots']} "
            f"does not match report count {len(screenshots)}"
        )
    expected_persistence = "1" if mode == "raw" else "0"
    if fields["persistence"] != expected_persistence:
        raise VerificationError(
            f"VM_PREVIEW drill marker persistence={fields['persistence']} "
            f"does not match mode {mode}"
        )
    key_sequence = payload.get("key_sequence")
    if isinstance(key_sequence, list) and int(fields["keys"]) != len(key_sequence):
        raise VerificationError(
            f"VM_PREVIEW drill marker keys={fields['keys']} "
            f"does not match report key_sequence length {len(key_sequence)}"
        )
    return {
        "marker": marker_line,
        "fields": fields,
        "payload": payload,
        "screenshot_files": screenshot_files,
    }


def vm_preview_vm_image_test_command(repo_root: Path) -> list[str]:
    return [
        sys.executable,
        "-B",
        str(repo_root / "build" / "tests" / "test_vm_image.py"),
    ]


def parse_vm_preview_test_count(output: str) -> int | None:
    match = VM_PREVIEW_TEST_COUNT_RE.search(output)
    return int(match.group(1)) if match else None


def vm_preview_extended_commands(
    repo_root: Path,
    build_dir: Path,
    out_dir: Path,
    mode_list: tuple[str, ...],
    qemu: str,
    code_firmware: str,
    vars_template: str,
) -> dict[str, dict]:
    raw_image = build_dir / "auxos-vm-preview.img"
    iso_image = build_dir / "auxos-vm-preview.iso"
    specs: list[tuple[str, str, Path]] = [
        ("entropy", "entropy_drill.py", raw_image),
        ("net", "net_drill.py", raw_image),
        ("ab_raw", "ab_drill.py", raw_image),
    ]
    if "iso" in mode_list:
        specs.append(("ab_iso", "ab_drill.py", iso_image))
    commands: dict[str, dict] = {}
    for name, script, image in specs:
        drill_out = out_dir / "extended" / name
        report_path = drill_out / "report.json"
        command = [
            sys.executable,
            "-B",
            str(repo_root / "verify" / "vm_preview" / script),
            "--image",
            str(image),
            "--qemu",
            qemu,
            "--code-firmware",
            code_firmware,
            "--vars-template",
            vars_template,
            "--out-dir",
            str(drill_out),
            "--report",
            str(report_path),
        ]
        commands[name] = {
            "script": script,
            "image": str(image),
            "out_dir": drill_out,
            "report_path": report_path,
            "command": command,
        }
    return commands


def validate_vm_preview_extended_drill(
    name: str, report_path: Path, stdout: str, stderr: str
) -> dict:
    if not report_path.is_file():
        raise VerificationError(
            f"VM_PREVIEW extended {name} drill report missing: {report_path}"
        )
    try:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise VerificationError(
            f"VM_PREVIEW extended {name} drill report invalid JSON: {exc}"
        ) from exc
    stdout_lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    combined_lines = stdout_lines + [
        line.strip() for line in stderr.splitlines() if line.strip()
    ]
    if name in ("entropy", "net"):
        expected_schema = VM_PREVIEW_EXTENDED_SCHEMAS[name]
        if payload.get("schema") != expected_schema:
            raise VerificationError(
                f"VM_PREVIEW extended {name} drill schema mismatch: "
                f"{payload.get('schema')!r}"
            )
        result = payload.get("result")
        if result != "pass" or payload.get("errors"):
            raise VerificationError(
                f"VM_PREVIEW extended {name} drill did not pass: "
                f"result={result!r} errors={payload.get('errors')!r}"
            )
        marker = stdout_lines[-1] if stdout_lines else (
            combined_lines[-1] if combined_lines else ""
        )
        if not marker:
            raise VerificationError(
                f"VM_PREVIEW extended {name} drill produced no marker output"
            )
        return {"result": result, "marker": marker, "payload": payload}

    expected_schema = VM_PREVIEW_EXTENDED_SCHEMAS["ab"]
    if payload.get("schema") != expected_schema:
        raise VerificationError(
            f"VM_PREVIEW extended {name} drill schema mismatch: "
            f"{payload.get('schema')!r}"
        )
    if payload.get("status") != "pass":
        raise VerificationError(
            f"VM_PREVIEW extended {name} drill did not pass: "
            f"{payload.get('status')!r}"
        )
    summary = payload.get("summary", {})
    if (
        not isinstance(summary, dict)
        or summary.get("failed") != 0
        or not isinstance(summary.get("passed"), int)
        or summary["passed"] < 1
    ):
        raise VerificationError(
            f"VM_PREVIEW extended {name} drill summary mismatch: {summary!r}"
        )
    marker_lines = [
        line.strip()
        for line in combined_lines
        if line.startswith("VM_AB_DRILL ")
    ]
    if not marker_lines:
        raise VerificationError(
            f"VM_PREVIEW extended {name} drill marker missing"
        )
    marker = marker_lines[-1]
    match = VM_PREVIEW_AB_MARKER_RE.match(marker)
    if not match:
        raise VerificationError(
            f"VM_PREVIEW extended {name} drill marker malformed: {marker!r}"
        )
    fields = match.groupdict()
    if fields["status"] != "pass" or fields["failed"] != "0":
        raise VerificationError(
            f"VM_PREVIEW extended {name} drill marker did not pass: {marker!r}"
        )
    if fields["report_sha256"] != sha256_file(report_path):
        raise VerificationError(
            f"VM_PREVIEW extended {name} drill marker report_sha256 "
            "does not match report file"
        )
    return {
        "result": "pass",
        "marker": marker,
        "fields": fields,
        "payload": payload,
    }


def execute_verify_vm_preview(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
    *,
    task_id: str = "VM_PREVIEW",
    modes: str = "raw",
    skip_build: bool = False,
    skip_drill: bool = False,
    extended: bool = False,
    rune_source: Path | None = None,
    bytemuck_source: Path | None = None,
    rune_vendor_dir: Path | None = None,
    qemu: str | None = None,
    code_firmware: Path | None = None,
    vars_template: Path | None = None,
) -> dict:
    mode_list = vm_preview_mode_list(modes)
    source_state = git_source_state(repo_root, VM_PREVIEW_INPUTS)
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    build_dir = out_dir / "build"
    steps: list[dict] = []

    report = task_report_header(task_id, source_state, invoked_command, pin_report)
    report.update(
        {
            "status": "failed",
            "software_only": True,
            "physical_status": "blocked",
            "qualification": "vm_preview_only",
            "full_task_passed": False,
            "blockers": [dict(VM_PREVIEW_PHYSICAL_BLOCKER)],
            "modes": list(mode_list),
            "tests": {},
            "build": {},
            "drills": {},
            "markers": {},
            "steps": steps,
        }
    )
    try:
        unit_cmd = [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            str(repo_root / "verify" / "vm_preview" / "tests"),
            "-v",
        ]
        vm_image_cmd = vm_preview_vm_image_test_command(repo_root)
        module_report_path = out_dir / "module-tests" / "report.json"
        module_cmd = [
            sys.executable,
            "-B",
            str(repo_root / "verify" / "vm_preview" / "run_module_tests.py"),
            "--report",
            str(module_report_path),
        ]
        unit_res = run_checked(
            unit_cmd,
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "vm-preview-unit-tests.log",
            label="VM_PREVIEW drill/UI unit tests",
        )
        vm_image_res = run_checked(
            vm_image_cmd,
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "vm-preview-vm-image-tests.log",
            label="VM_PREVIEW image builder tests",
        )
        vm_image_test_count = parse_vm_preview_test_count(
            vm_image_res["stdout"] + "\n" + vm_image_res["stderr"]
        )
        module_res = run_checked(
            module_cmd,
            cwd=repo_root,
            env=env,
            log_path=logs_dir / "vm-preview-module-tests.log",
            label="VM_PREVIEW runtime module tests",
        )
        if not module_report_path.is_file():
            raise VerificationError(
                f"VM_PREVIEW module tests did not write report: {module_report_path}"
            )
        try:
            module_payload = json.loads(module_report_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise VerificationError(f"VM_PREVIEW module test report invalid JSON: {exc}") from exc
        aggregate = module_payload.get("aggregate", {})
        if aggregate.get("status") != "passed" or aggregate.get("modules_failed", 0):
            raise VerificationError(
                f"VM_PREVIEW module tests did not pass: {aggregate!r}"
            )
        steps.extend(
            [
                step_record("vm_preview_unit_tests", unit_res),
                step_record("vm_preview_vm_image_tests", vm_image_res),
                step_record("vm_preview_module_tests", module_res),
            ]
        )
        report["tests"] = {
            "status": "passed",
            "drill_ui_tests": {
                "status": "passed",
                "log": f"logs/{unit_res['log_file']}",
                "log_sha256": unit_res["log_sha256"],
            },
            "vm_image_tests": {
                "status": "passed",
                "tests_run": vm_image_test_count,
                "log": f"logs/{vm_image_res['log_file']}",
                "log_sha256": vm_image_res["log_sha256"],
            },
            "module_tests": {
                "status": "passed",
                "log": f"logs/{module_res['log_file']}",
                "log_sha256": module_res["log_sha256"],
                "report": module_report_path.relative_to(out_dir).as_posix(),
                "report_sha256": sha256_file(module_report_path),
                "summary": aggregate,
            },
        }

        if skip_build:
            build_log = logs_dir / "vm-preview-build.log"
            build_log.parent.mkdir(parents=True, exist_ok=True)
            build_log.write_text(
                "skipped: --skip-build (reusing existing artifacts)\n",
                encoding="utf-8",
            )
            build_entry = {
                "status": "skipped",
                "reason": "--skip-build",
                "log": "logs/vm-preview-build.log",
                "log_sha256": sha256_file(build_log),
            }
            steps.append(
                {
                    "name": "vm_preview_build",
                    "status": "skipped",
                    "log_file": build_log.name,
                    "log_sha256": build_entry["log_sha256"],
                }
            )
        else:
            build_cmd = vm_preview_build_command(
                repo_root,
                build_dir,
                rune_source=rune_source,
                bytemuck_source=bytemuck_source,
                rune_vendor_dir=rune_vendor_dir,
            )
            build_res = run_checked(
                build_cmd,
                cwd=repo_root,
                env=env,
                log_path=logs_dir / "vm-preview-build.log",
                label="VM_PREVIEW offline build",
            )
            build_entry = {
                "status": "passed",
                "log": f"logs/{build_res['log_file']}",
                "log_sha256": build_res["log_sha256"],
                "command": build_cmd,
            }
            steps.append(step_record("vm_preview_build", build_res))

        collected = collect_vm_preview_artifacts(
            build_dir, require_iso=("iso" in mode_list)
        )
        build_entry["artifacts"] = collected["artifacts"]
        build_entry["image_report_schema"] = collected["image_report"].get("schema")
        build_entry["image_report_sha256"] = collected["artifacts"]["image_report"]["sha256"]
        build_entry["image_report_hashes"] = collected["artifacts"]["image_report"][
            "image_report_hashes"
        ]
        report["build"] = build_entry

        if not skip_drill:
            qemu_bin = str(qemu) if qemu is not None else pins["qemu"]["binary"]
            code_fw = (
                str(code_firmware)
                if code_firmware is not None
                else pins["qemu"]["firmware"]["edk2_x86_64_code"]["path"]
            )
            vars_tmpl = (
                str(vars_template)
                if vars_template is not None
                else pins["qemu"]["firmware"]["edk2_i386_vars"]["path"]
            )
            for mode in mode_list:
                image_name = (
                    "auxos-vm-preview.img"
                    if mode == "raw"
                    else "auxos-vm-preview.iso"
                )
                image_path = build_dir / image_name
                mode_out_dir = out_dir / mode
                drill_report_path = mode_out_dir / "drill-report.json"
                drill_cmd = [
                    sys.executable,
                    "-B",
                    str(repo_root / "verify" / "vm_preview" / "drill.py"),
                    "--image",
                    str(image_path),
                    "--mode",
                    mode,
                    "--qemu",
                    qemu_bin,
                    "--code-firmware",
                    code_fw,
                    "--vars-template",
                    vars_tmpl,
                    "--out-dir",
                    str(mode_out_dir),
                    "--report",
                    str(drill_report_path),
                ]
                drill_res = run_checked(
                    drill_cmd,
                    cwd=repo_root,
                    env=env,
                    log_path=logs_dir / f"vm-preview-drill-{mode}.log",
                    label=f"VM_PREVIEW drill ({mode})",
                )
                validation = validate_vm_preview_drill_result(
                    mode, mode_out_dir, drill_report_path, drill_res["stdout"]
                )
                payload = validation["payload"]
                report["drills"][mode] = {
                    "status": "pass",
                    "mode": mode,
                    "image": f"build/{image_name}",
                    "marker": validation["marker"],
                    "fields": validation["fields"],
                    "screenshots": int(validation["fields"]["screenshots"]),
                    "keys": int(validation["fields"]["keys"]),
                    "persistence": validation["fields"]["persistence"] == "1",
                    "persistence_checked": payload["persistence"]["checked"],
                    "report": f"{mode}/drill-report.json",
                    "report_sha256": sha256_file(drill_report_path),
                    "report_digest": validation["fields"]["report_sha256"],
                    "screenshot_files": validation["screenshot_files"],
                    "log": f"logs/{drill_res['log_file']}",
                    "log_sha256": drill_res["log_sha256"],
                    "command": drill_cmd,
                }
                report["markers"][mode] = validation["marker"]
                steps.append(step_record(f"vm_preview_drill_{mode}", drill_res))

            if extended:
                extended_entry = {
                    "enabled": True,
                    "status": "passed",
                    "drills": {},
                    "markers": {},
                }
                report["extended"] = extended_entry
                extended_commands = vm_preview_extended_commands(
                    repo_root,
                    build_dir,
                    out_dir,
                    mode_list,
                    qemu_bin,
                    code_fw,
                    vars_tmpl,
                )
                for name, spec in extended_commands.items():
                    ext_res = run_checked(
                        spec["command"],
                        cwd=repo_root,
                        env=env,
                        log_path=logs_dir / f"vm-preview-extended-{name}.log",
                        label=f"VM_PREVIEW extended {name} drill",
                    )
                    validation = validate_vm_preview_extended_drill(
                        name,
                        spec["report_path"],
                        ext_res["stdout"],
                        ext_res["stderr"],
                    )
                    extended_entry["drills"][name] = {
                        "status": "passed",
                        "result": validation["result"],
                        "marker": validation["marker"],
                        "image": spec["image"],
                        "script": f"verify/vm_preview/{spec['script']}",
                        "report": spec["report_path"]
                        .relative_to(out_dir)
                        .as_posix(),
                        "report_sha256": sha256_file(spec["report_path"]),
                        "log": f"logs/{ext_res['log_file']}",
                        "log_sha256": ext_res["log_sha256"],
                        "command": spec["command"],
                    }
                    extended_entry["markers"][name] = validation["marker"]
                    steps.append(
                        step_record(f"vm_preview_extended_{name}", ext_res)
                    )
        else:
            report["drill_skipped"] = True
            if extended:
                report["extended"] = {
                    "enabled": True,
                    "status": "skipped",
                    "reason": "--skip-drill",
                    "drills": {},
                    "markers": {},
                }

        report["status"] = "passed"
        write_json(out_dir / "report.json", report)
        return report
    except VerificationError as exc:
        report["status"] = "failed"
        report["error"] = str(exc)
        report["steps"] = steps
        write_json(out_dir / "report.json", report)
        raise


def run_verify_vm_preview(
    pins_path: Path,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
    *,
    task_id: str = "VM_PREVIEW",
    modes: str = "raw",
    skip_build: bool = False,
    skip_drill: bool = False,
    extended: bool = False,
    rune_source: Path | None = None,
    bytemuck_source: Path | None = None,
    rune_vendor_dir: Path | None = None,
    qemu: str | None = None,
    code_firmware: Path | None = None,
    vars_template: Path | None = None,
) -> dict:
    # Pin gate MUST succeed before running tests, builds, or QEMU drills.
    pins, pin_report = check_pins(pins_path, repo_root)
    return execute_verify_vm_preview(
        pins,
        pin_report,
        repo_root,
        out_dir,
        invoked_command,
        task_id=task_id,
        modes=modes,
        skip_build=skip_build,
        skip_drill=skip_drill,
        extended=extended,
        rune_source=rune_source,
        bytemuck_source=bytemuck_source,
        rune_vendor_dir=rune_vendor_dir,
        qemu=qemu,
        code_firmware=code_firmware,
        vars_template=vars_template,
    )


def _vm_preview_artifact_fingerprint(entry: dict) -> dict:
    fingerprint = {"sha256": entry.get("sha256"), "size": entry.get("size")}
    if "image_report_hashes" in entry:
        fingerprint["image_report_hashes"] = entry.get("image_report_hashes")
    return fingerprint


def compare_vm_preview_repro_artifacts(
    run_a: dict, run_b: dict
) -> list[str]:
    mismatches: list[str] = []
    for key in VM_PREVIEW_REPRO_ARTIFACTS:
        entry_a = run_a.get(key)
        entry_b = run_b.get(key)
        if entry_a is None or entry_b is None:
            mismatches.append(key)
        elif _vm_preview_artifact_fingerprint(entry_a) != _vm_preview_artifact_fingerprint(entry_b):
            mismatches.append(key)
    return mismatches


def execute_repro_vm_preview(
    pins: dict,
    pin_report: dict,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
    *,
    rune_source: Path | None = None,
    bytemuck_source: Path | None = None,
    rune_vendor_dir: Path | None = None,
) -> dict:
    source_state = git_source_state(repo_root, VM_PREVIEW_INPUTS)
    logs_dir = out_dir / "logs"
    env = task_env(pins)
    out_dir.mkdir(parents=True, exist_ok=True)
    runs: dict[str, dict] = {}
    mismatches: list[str] = []
    failure: VerificationError | None = None
    try:
        for label in ("a", "b"):
            with tempfile.TemporaryDirectory(
                prefix=f"auxos-vm-preview-repro-{label}-", dir=out_dir
            ) as tmp:
                build_dir = Path(tmp)
                build_cmd = vm_preview_build_command(
                    repo_root,
                    build_dir,
                    rune_source=rune_source,
                    bytemuck_source=bytemuck_source,
                    rune_vendor_dir=rune_vendor_dir,
                )
                build_res = run_checked(
                    build_cmd,
                    cwd=repo_root,
                    env=env,
                    log_path=logs_dir / f"repro-vm-preview-{label}.log",
                    label=f"VM_PREVIEW repro build ({label})",
                )
                collected = collect_vm_preview_artifacts(build_dir, require_iso=True)
                runs[label] = {
                    "log": f"logs/{build_res['log_file']}",
                    "log_sha256": build_res["log_sha256"],
                    "command": build_cmd,
                    "artifacts": collected["artifacts"],
                }
        mismatches = compare_vm_preview_repro_artifacts(
            runs["a"]["artifacts"], runs["b"]["artifacts"]
        )
    except VerificationError as exc:
        failure = exc
        mismatches = ["build"]

    report = task_report_header(
        "VM_PREVIEW_REPRO", source_state, invoked_command, pin_report
    )
    report.update(
        {
            "task": "VM_PREVIEW_REPRO",
            "status": "passed" if failure is None and not mismatches else "failed",
            "byte_identical": failure is None and not mismatches,
            "mismatches": mismatches,
            "runs": runs,
            "artifacts": {
                label: runs[label]["artifacts"] if label in runs else None
                for label in ("a", "b")
            },
            "logs": {
                label: {
                    "log": runs[label]["log"],
                    "log_sha256": runs[label]["log_sha256"],
                }
                if label in runs
                else None
                for label in ("a", "b")
            },
            "software_only": True,
            "physical_status": "blocked",
            "qualification": "vm_preview_only",
            "full_task_passed": False,
            "blockers": [dict(VM_PREVIEW_PHYSICAL_BLOCKER)],
        }
    )
    if failure is not None:
        report["error"] = str(failure)
    write_json(out_dir / "report.json", report)
    if failure is not None:
        raise failure
    if mismatches:
        raise VerificationError(
            f"VM_PREVIEW repro artifacts mismatch: {mismatches}"
        )
    return report


def run_repro_vm_preview(
    pins_path: Path,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
    *,
    rune_source: Path | None = None,
    bytemuck_source: Path | None = None,
    rune_vendor_dir: Path | None = None,
) -> dict:
    # Pin gate MUST succeed before building either reproducibility run.
    pins, pin_report = check_pins(pins_path, repo_root)
    return execute_repro_vm_preview(
        pins,
        pin_report,
        repo_root,
        out_dir,
        invoked_command,
        rune_source=rune_source,
        bytemuck_source=bytemuck_source,
        rune_vendor_dir=rune_vendor_dir,
    )


TASK_EXECUTORS = {
    "BASE": execute_verify_base,
    "BOARD": execute_verify_board,
    "BOOT": execute_verify_boot,
    "SPEC": execute_verify_spec,
    "TASK": execute_verify_task,
    "RUNE": execute_verify_rune,
    "VM": execute_verify_vm,
    "PORT": execute_verify_port,
    "IPC": execute_verify_ipc,
    "CAPS": execute_verify_caps,
    "SMP": execute_verify_smp,
    "SURFACE": execute_verify_surface,
    "COMP": execute_verify_comp,
    "DIRECT": execute_verify_direct,
    "SHELL": execute_verify_shell,
    "CORPUS": execute_verify_corpus,
    "WASM": execute_verify_wasm,
    "HOST": execute_verify_host,
    "BUDGET": execute_verify_budget,
    "PROOF": execute_verify_proof,
    "LOCAL": execute_verify_local,
    "BLOCK": execute_verify_block,
    "SERV": execute_verify_serv,
    "KEYS": execute_verify_keys,
    "STORE": execute_verify_store,
    "MEM": execute_verify_mem,
    "NET": _make_wave1_rust_executor("NET"),
    "UPDATE": _make_wave1_rust_executor("UPDATE"),
    "RECOVER": execute_verify_recover,
    "EFFECT": _make_wave1_rust_executor("EFFECT"),
    "AUDIT": _make_wave1_rust_executor("AUDIT"),
    "AGENT": _make_wave1_rust_executor("AGENT"),
    "VIEWS": _make_wave1_rust_executor("VIEWS"),
    "PLAN": _make_wave1_rust_executor("PLAN"),
    "SHARE": _make_wave1_rust_executor("SHARE"),
    "GPU": _make_wave1_rust_executor("GPU"),
    "NPROBE": _make_wave1_rust_executor("NPROBE"),
    "NPU": _make_wave1_rust_executor("NPU"),
    "RADIO": _make_wave1_rust_executor("RADIO"),
    "RENDER": _make_wave1_rust_executor("RENDER"),
    "PLACE": _make_wave1_rust_executor("PLACE"),
    "POWER": _make_wave1_rust_executor("POWER"),
    "MEDIA": _make_wave1_rust_executor("MEDIA"),
    "ACCESS": _make_wave1_rust_executor("ACCESS"),
    "COMPAT": _make_wave1_rust_executor("COMPAT"),
    "REGISTRY": _make_wave1_rust_executor("REGISTRY"),
    "PATCH": _make_wave1_rust_executor("PATCH"),
    "LIFE": execute_verify_life,
    "METAL": _wave2_rust_executor("METAL"),
    "DMA": _wave2_rust_executor("DMA"),
    "IO": _wave2_rust_executor("IO"),
    "MOVE": _wave2_rust_executor("MOVE"),
    "POOL": _wave2_rust_executor("POOL"),
    "FORK": _wave2_python_executor("FORK"),
    "MIGRATE": execute_verify_migrate,
    "COMPILER": _wave2_python_executor("COMPILER"),
    "FLEET": _wave2_python_executor("FLEET"),
    "DESK": _wave2_python_executor("DESK"),
    "G0": _wave2_python_executor("G0"),
    "G1": _wave2_python_executor("G1"),
    "G2": _wave2_python_executor("G2"),
    "G3": _wave2_python_executor("G3"),
    "G4": _wave2_python_executor("G4"),
    "G5": _wave2_python_executor("G5"),
}

R0_TASK_ORDER = (
    "BASE",
    "BOARD",
    "BOOT",
    "VM",
    "IPC",
    "CAPS",
    "SMP",
    "SURFACE",
    "BLOCK",
    "SERV",
    "BUDGET",
    "PROOF",
    "LOCAL",
    "COMP",
    "DIRECT",
    "SHELL",
    "CORPUS",
    "WASM",
    "HOST",
    "KEYS",
    "STORE",
    "MEM",
    "SPEC",
    "TASK",
    "RUNE",
    "PORT",
    "NET",
    "UPDATE",
    "RECOVER",
    "EFFECT",
    "AUDIT",
    "AGENT",
    "VIEWS",
    "PLAN",
    "SHARE",
    "GPU",
    "NPROBE",
    "NPU",
    "RADIO",
    "RENDER",
    "PLACE",
    "POWER",
    "MEDIA",
    "ACCESS",
    "COMPAT",
    "REGISTRY",
    "PATCH",
    "LIFE",
    "METAL",
    "DMA",
    "IO",
    "MOVE",
    "POOL",
    "FORK",
    "MIGRATE",
    "COMPILER",
    "FLEET",
    "DESK",
    "G0",
    "G1",
    "G2",
    "G3",
    "G4",
    "G5",
)


def run_verify_task_by_id(
    task_id: str,
    pins_path: Path,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    # Pin gate MUST succeed before running any task verification step.
    pins, pin_report = check_pins(pins_path, repo_root)
    return TASK_EXECUTORS[task_id](pins, pin_report, repo_root, out_dir, invoked_command)


def run_verify_r0(
    pins_path: Path,
    repo_root: Path,
    out_dir: Path,
    invoked_command: list[str],
) -> dict:
    # Pin gate MUST succeed before running any Release 0 task.
    pins, pin_report = check_pins(pins_path, repo_root)
    all_inputs = tuple(sorted({path for paths in TASK_INPUTS.values() for path in paths}))
    source_state = git_source_state(repo_root, all_inputs)

    task_summaries = {}
    for task_id in R0_TASK_ORDER:
        sub_out = out_dir / task_id
        sub_report = TASK_EXECUTORS[task_id](pins, pin_report, repo_root, sub_out, invoked_command)
        report_file = sub_out / "report.json"
        full_passed = (
            sub_report.get("status") == "passed"
            and sub_report.get("full_task_passed", True) is not False
            and sub_report.get("full_gate_passed", True) is not False
        )
        summary = {
            "status": "passed" if full_passed else "incomplete",
            "software_status": sub_report.get("status"),
            "clean_inputs": sub_report["clean_inputs"],
            "dirty_inputs": sub_report["dirty_inputs"],
            "report_file": f"{task_id}/report.json",
            "report_sha256": sha256_file(report_file),
        }
        for key in ("full_task_passed", "full_gate_passed", "physical_status", "hardware_status", "qualification", "software_only", "blockers"):
            if key in sub_report:
                summary[key] = sub_report[key]
        task_summaries[task_id] = summary

    report = task_report_header("R0", source_state, invoked_command, pin_report)
    if any(summary["status"] != "passed" for summary in task_summaries.values()):
        report["status"] = "incomplete"
    report["tasks"] = task_summaries
    write_json(out_dir / "report.json", report)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    pin_subcommands = (
        ("check-pins", "Validate pinned toolchains, linker, SDK, firmware, lockfile, and handoff digests", "BASE"),
        ("repro-build", "Run two clean builds in separate directories and verify byte identity", "BASE"),
        ("test", "Run Rust workspace tests, clippy, fmt, fixture checks, and Python verifier tests", "BASE"),
        ("verify-base", "Run the full BASE verification suite and write isolated report", "BASE"),
        ("verify-board", "Run the pin-gated BOARD verification suite and write isolated report", "BOARD"),
        ("verify-boot", "Run the pin-gated BOOT verification suite and write isolated report", "BOOT"),
        ("verify-spec", "Run the pin-gated SPEC verification suite and write isolated report", "SPEC"),
        ("verify-task", "Run the pin-gated TASK verification suite and write isolated report", "TASK"),
        ("verify-rune", "Run the pin-gated RUNE verification suite and write isolated report", "RUNE"),
        ("verify-vm", "Run the pin-gated VM verification suite and write isolated report", "VM"),
        ("verify-port", "Run the pin-gated PORT native Rune text/CpuPainter verification suite", "PORT"),
        ("verify-ipc", "Run the pin-gated IPC verification suite and write isolated report", "IPC"),
        ("verify-caps", "Run the pin-gated CAPS verification suite and write isolated report", "CAPS"),
        ("verify-smp", "Run the pin-gated SMP multicore/TLB/model verification suite", "SMP"),
        ("verify-surface", "Run the pin-gated SURFACE display/input/grant-inspector verification suite", "SURFACE"),
        ("verify-comp", "Run the pin-gated COMP compositor policy verification suite", "COMP"),
        ("verify-direct", "Run the pin-gated DIRECT notes-to-draft action verification suite", "DIRECT"),
        ("verify-shell", "Run the pin-gated SHELL desktop workflow verification suite", "SHELL"),
        ("verify-corpus", "Run the pin-gated CORPUS frozen outcome benchmark verification suite", "CORPUS"),
        ("verify-wasm", "Run the pin-gated WASM component host and WIT bindings verification suite", "WASM"),
        ("verify-host", "Run the pin-gated HOST runtime surface and build isolation verification suite", "HOST"),
        ("verify-budget", "Run the pin-gated BUDGET task-tree accounting verification suite", "BUDGET"),
        ("verify-proof", "Run the pin-gated PROOF SMT proof recheck and pinned definitions suite", "PROOF"),
        ("verify-local", "Run the pin-gated LOCAL signed CPU model verification suite", "LOCAL"),
        ("verify-block", "Run the pin-gated BLOCK verification suite and write isolated report", "BLOCK"),
        ("verify-serv", "Run the pin-gated SERV verification suite and write isolated report", "SERV"),
        ("verify-keys", "Run the pin-gated KEYS verification suite and write isolated report", "KEYS"),
        ("verify-store", "Run the pin-gated STORE verification suite and write isolated report", "STORE"),
        ("verify-mem", "Run the pin-gated MEM verification suite and write isolated report", "MEM"),
        ("verify-net", "Run the pin-gated NET software network service verification suite", "NET"),
        ("verify-update", "Run the pin-gated UPDATE A/B update and offline recovery verification suite", "UPDATE"),
        ("verify-recover", "Run the pin-gated RECOVER seeded persistence and physical-blocker suite", "RECOVER"),
        ("verify-effect", "Run the pin-gated EFFECT durable dispatch and reconciliation verification suite", "EFFECT"),
        ("verify-audit", "Run the pin-gated AUDIT tamper-evident evidence verification suite", "AUDIT"),
        ("verify-agent", "Run the pin-gated AGENT group lifecycle and stop-control verification suite", "AGENT"),
        ("verify-views", "Run the pin-gated VIEWS generated UI verification suite", "VIEWS"),
        ("verify-plan", "Run the pin-gated PLAN typed provider and effectful plan verification suite", "PLAN"),
        ("verify-share", "Run the pin-gated SHARE collaboration and merge verification suite", "SHARE"),
        ("verify-gpu", "Run the pin-gated GPU simulated protocol verification suite", "GPU"),
        ("verify-nprobe", "Run the pin-gated NPROBE software NPU probe and capability matrix suite", "NPROBE"),
        ("verify-npu", "Run the pin-gated NPU simulated protocol and capability matrix suite", "NPU"),
        ("verify-radio", "Run the pin-gated RADIO simulated Wi-Fi/Bluetooth protocol suite", "RADIO"),
        ("verify-render", "Run the pin-gated RENDER software fallback presentation verification suite", "RENDER"),
        ("verify-place", "Run the pin-gated PLACE simulated placement suite verification", "PLACE"),
        ("verify-power", "Run the pin-gated POWER simulated suspend/wake verification suite", "POWER"),
        ("verify-media", "Run the pin-gated MEDIA simulated capture and mixing verification suite", "MEDIA"),
        ("verify-access", "Run the pin-gated ACCESS accessibility state machine verification suite", "ACCESS"),
        ("verify-compat", "Run the pin-gated COMPAT guest runtime bridge verification suite", "COMPAT"),
        ("verify-registry", "Run the pin-gated REGISTRY package registry and fixture verification suite", "REGISTRY"),
        ("verify-patch", "Run the pin-gated PATCH agent patch pipeline verification suite", "PATCH"),
        ("verify-life", "Run the pin-gated LIFE persistent workflow fault-injection suite", "LIFE"),
        ("verify-metal", "Run the pin-gated METAL physical bring-up evidence fixture suite", "METAL"),
        ("verify-dma", "Run the pin-gated DMA simulated isolation and cleanup protocol suite", "DMA"),
        ("verify-io", "Run the pin-gated IO simulated native driver isolation suite", "IO"),
        ("verify-move", "Run the pin-gated MOVE simulated cross-architecture continuity suite", "MOVE"),
        ("verify-pool", "Run the pin-gated POOL simulated compute delegation suite", "POOL"),
        ("verify-fork", "Run the pin-gated FORK simulated prediction benchmark suite", "FORK"),
        ("verify-migrate", "Run the pin-gated MIGRATE software migration model and proof suite", "MIGRATE"),
        ("verify-compiler", "Run the pin-gated COMPILER bootstrap trust-chain and partial drill", "COMPILER"),
        ("verify-fleet", "Run the pin-gated FLEET portable-board qualification matrix suite", "FLEET"),
        ("verify-desk", "Run the pin-gated DESK daily-driver qualification software suite", "DESK"),
        ("verify-g0", "Run the pin-gated G0 Release 0 integration gate smoke suite", "G0"),
        ("verify-g1", "Run the pin-gated G1 Release 1 integration gate software suite", "G1"),
        ("verify-g2", "Run the pin-gated G2 Release 2 lifecycle and stop-test software suite", "G2"),
        ("verify-g3", "Run the pin-gated G3 Release 3 software integration gate suite", "G3"),
        ("verify-g4", "Run the pin-gated G4 Release 4 software gate and proof-scope suite", "G4"),
        ("verify-g5", "Run the pin-gated G5 Release 5 final coordinator software suite", "G5"),
        ("verify-r0", "Run all Release 0 task verifiers in dependency order", "R0"),
    )
    for name, help_text, default_task_dir in pin_subcommands:
        sub = subparsers.add_parser(name, help=help_text)
        sub.add_argument("--pins", type=Path, default=DEFAULT_PINS, help="Path to pins.lock.json")
        sub.add_argument(
            "--out-dir",
            type=Path,
            default=DEFAULT_OUT_ROOT / default_task_dir,
            help="Isolated output directory",
        )

    visual_sub = subparsers.add_parser(
        "verify-visual",
        help="Run the pin-gated theme and desktop deterministic preview checks",
    )
    visual_sub.add_argument("--pins", type=Path, default=DEFAULT_PINS, help="Path to pins.lock.json")
    visual_sub.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_ROOT / "VISUAL",
        help="Isolated output directory",
    )

    graph_sub = subparsers.add_parser("check-graph", help="Validate planning task graph and tests")
    graph_sub.add_argument(
        "--state",
        type=Path,
        default=REPO_ROOT / "planning" / "state.json",
        help="Path to working state ledger",
    )
    graph_sub.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_ROOT / "BASE",
        help="Isolated output directory",
    )

    vm_preview_sub = subparsers.add_parser(
        "vm-preview",
        help="Run the pin-gated VM preview unit tests, offline build, and QEMU drills",
    )
    vm_preview_sub.add_argument(
        "--pins", type=Path, default=DEFAULT_PINS, help="Path to pins.lock.json"
    )
    vm_preview_sub.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_ROOT / "VM_PREVIEW",
        help="Isolated output directory",
    )
    vm_preview_sub.add_argument(
        "--modes",
        choices=("raw", "iso", "both"),
        default="raw",
        help="Drill modes to run (default: raw)",
    )
    vm_preview_sub.add_argument(
        "--skip-build",
        action="store_true",
        help="Reuse existing build artifacts under OUT/build instead of running the offline build",
    )
    vm_preview_sub.add_argument(
        "--skip-drill",
        action="store_true",
        help="Skip QEMU drill runs (build and unit tests only)",
    )
    vm_preview_sub.add_argument(
        "--extended",
        action="store_true",
        help=(
            "Additionally run the slower extended entropy, network, and A/B "
            "QEMU drills against the built raw image (and ISO when --modes includes iso)"
        ),
    )
    vm_preview_sub.add_argument(
        "--rune-source",
        type=Path,
        default=None,
        help="Pinned Rune checkout override passed to build_vm_preview.py",
    )
    vm_preview_sub.add_argument(
        "--bytemuck-source",
        type=Path,
        default=None,
        help="Pinned bytemuck 1.25.2 source override passed to build_vm_preview.py",
    )
    vm_preview_sub.add_argument(
        "--rune-vendor-dir",
        type=Path,
        default=None,
        help="Vendor directory override passed to build_vm_preview.py",
    )
    vm_preview_sub.add_argument(
        "--qemu",
        default=None,
        help="QEMU binary override (default: pins.qemu.binary)",
    )
    vm_preview_sub.add_argument(
        "--code-firmware",
        type=Path,
        default=None,
        help="UEFI code firmware override (default: pins.qemu.firmware.edk2_x86_64_code.path)",
    )
    vm_preview_sub.add_argument(
        "--vars-template",
        type=Path,
        default=None,
        help="UEFI vars template override (default: pins.qemu.firmware.edk2_i386_vars.path)",
    )
    vm_preview_sub.add_argument(
        "--task-id",
        default=None,
        help="Optional task id label for the report (default: VM_PREVIEW)",
    )

    repro_vm_preview_sub = subparsers.add_parser(
        "repro-vm-preview",
        help="Run two isolated VM preview builds and compare artifact hashes",
    )
    repro_vm_preview_sub.add_argument(
        "--pins", type=Path, default=DEFAULT_PINS, help="Path to pins.lock.json"
    )
    repro_vm_preview_sub.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_ROOT / "VM_PREVIEW_REPRO",
        help="Isolated output directory",
    )
    repro_vm_preview_sub.add_argument(
        "--rune-source",
        type=Path,
        default=None,
        help="Pinned Rune checkout override passed to build_vm_preview.py",
    )
    repro_vm_preview_sub.add_argument(
        "--bytemuck-source",
        type=Path,
        default=None,
        help="Pinned bytemuck 1.25.2 source override passed to build_vm_preview.py",
    )
    repro_vm_preview_sub.add_argument(
        "--rune-vendor-dir",
        type=Path,
        default=None,
        help="Vendor directory override passed to build_vm_preview.py",
    )
    return parser


VERIFY_SUBCOMMAND_TO_TASK = {
    "verify-base": "BASE",
    "verify-board": "BOARD",
    "verify-boot": "BOOT",
    "verify-spec": "SPEC",
    "verify-task": "TASK",
    "verify-rune": "RUNE",
    "verify-vm": "VM",
    "verify-port": "PORT",
    "verify-ipc": "IPC",
    "verify-caps": "CAPS",
    "verify-smp": "SMP",
    "verify-surface": "SURFACE",
    "verify-comp": "COMP",
    "verify-direct": "DIRECT",
    "verify-shell": "SHELL",
    "verify-corpus": "CORPUS",
    "verify-wasm": "WASM",
    "verify-host": "HOST",
    "verify-budget": "BUDGET",
    "verify-proof": "PROOF",
    "verify-local": "LOCAL",
    "verify-block": "BLOCK",
    "verify-serv": "SERV",
    "verify-keys": "KEYS",
    "verify-store": "STORE",
    "verify-mem": "MEM",
    "verify-net": "NET",
    "verify-update": "UPDATE",
    "verify-recover": "RECOVER",
    "verify-effect": "EFFECT",
    "verify-audit": "AUDIT",
    "verify-agent": "AGENT",
    "verify-views": "VIEWS",
    "verify-plan": "PLAN",
    "verify-share": "SHARE",
    "verify-gpu": "GPU",
    "verify-nprobe": "NPROBE",
    "verify-npu": "NPU",
    "verify-radio": "RADIO",
    "verify-render": "RENDER",
    "verify-place": "PLACE",
    "verify-power": "POWER",
    "verify-media": "MEDIA",
    "verify-access": "ACCESS",
    "verify-compat": "COMPAT",
    "verify-registry": "REGISTRY",
    "verify-patch": "PATCH",
    "verify-life": "LIFE",
    "verify-metal": "METAL",
    "verify-dma": "DMA",
    "verify-io": "IO",
    "verify-move": "MOVE",
    "verify-pool": "POOL",
    "verify-fork": "FORK",
    "verify-migrate": "MIGRATE",
    "verify-compiler": "COMPILER",
    "verify-fleet": "FLEET",
    "verify-desk": "DESK",
    "verify-g0": "G0",
    "verify-g1": "G1",
    "verify-g2": "G2",
    "verify-g3": "G3",
    "verify-g4": "G4",
    "verify-g5": "G5",
}


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    invoked_command = [sys.executable, str(Path(__file__).resolve()), *raw_argv]
    args = build_parser().parse_args(raw_argv)
    out_dir = args.out_dir.resolve()
    try:
        if args.subcommand == "check-pins":
            _, result = check_pins(args.pins.resolve(), REPO_ROOT)
            write_json(out_dir / "check-pins.json", result)
        elif args.subcommand == "check-graph":
            result = check_graph(REPO_ROOT, args.state.resolve(), out_dir)
        elif args.subcommand == "repro-build":
            result = run_repro_build(args.pins.resolve(), REPO_ROOT, out_dir)
        elif args.subcommand == "test":
            result = run_tests(args.pins.resolve(), REPO_ROOT, out_dir)
        elif args.subcommand == "verify-visual":
            result = run_verify_visual(
                args.pins.resolve(), REPO_ROOT, out_dir, invoked_command
            )
        elif args.subcommand == "vm-preview":
            result = run_verify_vm_preview(
                args.pins.resolve(),
                REPO_ROOT,
                out_dir,
                invoked_command,
                task_id=args.task_id or "VM_PREVIEW",
                modes=args.modes,
                skip_build=args.skip_build,
                skip_drill=args.skip_drill,
                extended=args.extended,
                rune_source=args.rune_source,
                bytemuck_source=args.bytemuck_source,
                rune_vendor_dir=args.rune_vendor_dir,
                qemu=args.qemu,
                code_firmware=args.code_firmware,
                vars_template=args.vars_template,
            )
        elif args.subcommand == "repro-vm-preview":
            result = run_repro_vm_preview(
                args.pins.resolve(),
                REPO_ROOT,
                out_dir,
                invoked_command,
                rune_source=args.rune_source,
                bytemuck_source=args.bytemuck_source,
                rune_vendor_dir=args.rune_vendor_dir,
            )
        elif args.subcommand in VERIFY_SUBCOMMAND_TO_TASK:
            result = run_verify_task_by_id(
                VERIFY_SUBCOMMAND_TO_TASK[args.subcommand],
                args.pins.resolve(),
                REPO_ROOT,
                out_dir,
                invoked_command,
            )
        elif args.subcommand == "verify-r0":
            result = run_verify_r0(args.pins.resolve(), REPO_ROOT, out_dir, invoked_command)
        else:
            raise VerificationError(f"unknown subcommand: {args.subcommand}")
    except VerificationError as exc:
        print(f"AuxOS verification failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
