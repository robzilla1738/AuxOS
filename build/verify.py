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
    "kernel/caps",
    "kernel/ipc",
    "kernel/memory",
    "kernel/smp",
    "services/accounting",
    "services/actions",
    "services/block",
    "services/identity",
    "services/memory",
    "services/storage",
    "services/supervisor",
    "spec/authority",
    "spec/tasks",
    "runtime/components",
    "runtime/models",
    "toolchain/host",
    "ui/compositor",
    "ui/platform",
    "ui/shell",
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

    actual_sdk = run_probe(["xcrun", "--show-sdk-version"], "xcrun --show-sdk-version").strip()
    if actual_sdk != pin["sdk_version"]:
        raise VerificationError(
            f"darwin_linker sdk_version mismatch: expected {pin['sdk_version']!r}, "
            f"got {actual_sdk!r}"
        )

    actual_sdk_build = run_probe(
        ["xcrun", "--show-sdk-build-version"], "xcrun --show-sdk-build-version"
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
    "kernel/caps",
    "kernel/ipc",
    "kernel/memory",
    "kernel/smp",
    "runtime/components",
    "runtime/models",
    "services/accounting",
    "services/actions",
    "services/block",
    "services/identity",
    "services/memory",
    "services/storage",
    "services/supervisor",
    "spec/authority",
    "spec/tasks",
    "toolchain/host",
    "ui/compositor",
    "ui/platform",
    "ui/shell",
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
        task_summaries[task_id] = {
            "status": sub_report["status"],
            "clean_inputs": sub_report["clean_inputs"],
            "dirty_inputs": sub_report["dirty_inputs"],
            "report_file": f"{task_id}/report.json",
            "report_sha256": sha256_file(report_file),
        }

    report = task_report_header("R0", source_state, invoked_command, pin_report)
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
