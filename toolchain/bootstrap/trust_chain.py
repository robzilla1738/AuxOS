#!/usr/bin/env python3
"""Deterministic host bootstrap trust-chain recorder and validator (COMPILER).

The recorder resolves the pinned host bootstrap tools (stable and nightly rustc/cargo,
the Darwin C linker/driver and ld, lldb, git, and Python), hashes the actual binaries,
verifies their identities against ``build/pins.lock.json``, and records the reproducible
build environment, dependency-cache state, and native build commands. The validator
checks a recorded manifest against the committed policy, the pinned host tool manifest,
and live files without invoking any compiler.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from typing import Any, Callable, Mapping, Sequence

SCHEMA_VERSION = 1
TASK_ID = "COMPILER"
DEFAULT_PYTHON = sys.executable

REQUIRED_TOOL_ROLES = (
    "rustc",
    "cargo",
    "rustc.kernel",
    "cargo.kernel",
    "linker.cc",
    "linker.ld",
    "debugger.lldb",
    "source_control.git",
    "python",
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
LD_PROJECT_RE = re.compile(r"PROJECT:(ld-[^\s]+)")
GIT_VERSION_RE = re.compile(r"^git version \d+\.\d+")
PYTHON_VERSION_RE = re.compile(r"^Python (\d+)\.(\d+)(?:\.(\d+))?")
PYTHON_MM_RE = re.compile(r"^\d+\.\d+$")

Probe = Callable[[Sequence[str]], str]
WhichFn = Callable[[str], str | None]


class TrustChainError(Exception):
    """Raised when trust-chain capture, schema, or validation fails."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def canonical_json(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def compute_chain_digest(manifest: Mapping[str, Any]) -> str:
    body = {key: value for key, value in manifest.items() if key != "chain_digest"}
    return sha256_bytes(canonical_json(body))


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TrustChainError(f"{label} must be a JSON object")
    return value


def _require_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list) or not value:
        raise TrustChainError(f"{label} must be a non-empty JSON array")
    return value


def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TrustChainError(f"{label} must be a non-empty string")
    return value


def _require_hex64(value: Any, label: str) -> str:
    text = _require_str(value, label)
    if not HEX64_RE.match(text):
        raise TrustChainError(f"{label} must be a lowercase SHA-256 digest")
    return text


def _require_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TrustChainError(f"{label} must be an integer")
    return value


def _require_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise TrustChainError(f"{label} must be a boolean")
    return value


def _load_json(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise TrustChainError(f"{label} not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TrustChainError(f"failed to parse {label} {path}: {exc}") from exc
    return _require_mapping(payload, label)


def _safe_repo_relative(repo_root: Path, relative: str, label: str) -> Path:
    rel = _require_str(relative, label)
    rel_path = Path(rel)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        raise TrustChainError(f"{label} must be a relative path inside the repository: {rel!r}")
    root = repo_root.resolve()
    candidate = (root / rel_path).resolve()
    if not candidate.is_relative_to(root):
        raise TrustChainError(f"{label} escapes repository root: {rel!r}")
    return root / rel_path


def _relative_to_repo(repo_root: Path, path: Path) -> str:
    root = repo_root.resolve()
    resolved = path.resolve()
    if not resolved.is_relative_to(root):
        raise TrustChainError(f"path is outside repository root: {path}")
    return resolved.relative_to(root).as_posix()


def _default_probe(cmd: Sequence[str]) -> str:
    try:
        result = subprocess.run(
            [str(part) for part in cmd],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise TrustChainError(f"failed to run probe {cmd!r}: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise TrustChainError(
            f"probe {' '.join(str(part) for part in cmd)} failed ({result.returncode}): {detail}"
        )
    if result.stdout and result.stderr:
        return f"{result.stdout.rstrip()}\n{result.stderr.rstrip()}".strip()
    return (result.stdout or result.stderr).strip()


def _default_which(name: str, env: Mapping[str, str]) -> str | None:
    return shutil.which(name, path=env.get("PATH"))


def _first_line(text: str, label: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    raise TrustChainError(f"empty output from {label}")


def _parse_rustc_vv(output: str, label: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in output.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            parsed[key.strip()] = value.strip()
    required = ("release", "commit-hash", "commit-date", "host", "LLVM version")
    missing = [key for key in required if not parsed.get(key)]
    if missing:
        raise TrustChainError(f"unable to parse rustc -Vv fields {missing} for {label}")
    return {
        "release": parsed["release"],
        "commit_hash": parsed["commit-hash"],
        "commit_date": parsed["commit-date"],
        "host": parsed["host"],
        "llvm_version": parsed["LLVM version"],
    }


def parse_version_tuple(version: str) -> tuple[int, ...]:
    try:
        parts = tuple(int(part) for part in version.split("."))
    except ValueError as exc:
        raise TrustChainError(f"invalid version value: {version!r}") from exc
    if not parts:
        raise TrustChainError(f"invalid version value: {version!r}")
    return parts


def _check_tool_file(path: Path, label: str) -> None:
    if not path.is_file():
        raise TrustChainError(f"{label} not found: {path}")


def _make_tool_record(
    role: str,
    invoked: Path,
    resolved: Path,
    version: str,
    identity: Mapping[str, Any],
) -> dict[str, Any]:
    _check_tool_file(invoked, f"{role} invoked binary")
    _check_tool_file(resolved, f"{role} resolved binary")
    resolved = resolved.resolve()
    size = resolved.stat().st_size
    if size <= 0:
        raise TrustChainError(f"{role} binary is empty: {resolved}")
    return {
        "role": role,
        "invoked_path": str(invoked),
        "invoked_sha256": sha256_file(invoked),
        "path": str(resolved),
        "sha256": sha256_file(resolved),
        "size_bytes": size,
        "version": _require_str(version, f"{role}.version"),
        "identity": dict(identity),
    }


def _resolve_which(role: str, binary: str, env: Mapping[str, str], which: WhichFn) -> Path:
    found = which(binary)
    if not found:
        raise TrustChainError(f"required bootstrap executable not found on PATH: {role} ({binary})")
    path = Path(found)
    _check_tool_file(path, f"{role} executable")
    return path


def _capture_rust_toolchain(
    pins_section: Mapping[str, Any],
    pin_label: str,
    *,
    role_rustc: str,
    role_cargo: str,
    env: Mapping[str, str],
    which: WhichFn,
    probe: Probe,
) -> dict[str, dict[str, Any]]:
    channel = _require_str(pins_section.get("toolchain"), f"pins.{pin_label}.toolchain")
    expected_release = _require_str(pins_section.get("release"), f"pins.{pin_label}.release")
    expected_commit = _require_str(pins_section.get("commit_hash"), f"pins.{pin_label}.commit_hash")
    if not HEX40_RE.match(expected_commit):
        raise TrustChainError(f"pins.{pin_label}.commit_hash must be a 40-hex commit")
    expected_date = _require_str(pins_section.get("commit_date"), f"pins.{pin_label}.commit_date")
    expected_host = _require_str(pins_section.get("host"), f"pins.{pin_label}.host")
    expected_llvm = _require_str(
        pins_section.get("llvm_version"), f"pins.{pin_label}.llvm_version"
    )

    rustc_invoked = _resolve_which(role_rustc, "rustc", env, which)
    rustc_vv = probe([str(rustc_invoked), f"+{channel}", "-Vv"])
    parsed_vv = _parse_rustc_vv(rustc_vv, role_rustc)
    if parsed_vv["release"] != expected_release:
        raise TrustChainError(
            f"{role_rustc} release mismatch: expected {expected_release!r}, "
            f"got {parsed_vv['release']!r}"
        )
    if parsed_vv["commit_hash"] != expected_commit:
        raise TrustChainError(
            f"{role_rustc} commit mismatch: expected {expected_commit!r}, "
            f"got {parsed_vv['commit_hash']!r}"
        )
    if parsed_vv["commit_date"] != expected_date:
        raise TrustChainError(
            f"{role_rustc} commit date mismatch: expected {expected_date!r}, "
            f"got {parsed_vv['commit_date']!r}"
        )
    if parsed_vv["host"] != expected_host:
        raise TrustChainError(
            f"{role_rustc} host mismatch: expected {expected_host!r}, got {parsed_vv['host']!r}"
        )
    if parsed_vv["llvm_version"] != expected_llvm:
        raise TrustChainError(
            f"{role_rustc} LLVM mismatch: expected {expected_llvm!r}, "
            f"got {parsed_vv['llvm_version']!r}"
        )

    sysroot_text = probe([str(rustc_invoked), f"+{channel}", "--print", "sysroot"]).strip()
    if not sysroot_text:
        raise TrustChainError(f"empty sysroot probe for {role_rustc}")
    sysroot = Path(sysroot_text).resolve()
    if not sysroot.is_dir():
        raise TrustChainError(f"rust sysroot does not exist for {role_rustc}: {sysroot}")
    rustc_resolved = sysroot / "bin" / "rustc"
    if not rustc_resolved.is_file():
        rustc_resolved = rustc_invoked.resolve()
    rustc_identity = {
        "channel": channel,
        "pin": pin_label,
        "release": parsed_vv["release"],
        "commit_hash": parsed_vv["commit_hash"],
        "commit_date": parsed_vv["commit_date"],
        "host": parsed_vv["host"],
        "llvm_version": parsed_vv["llvm_version"],
        "sysroot": str(sysroot),
    }
    rustc_record = _make_tool_record(
        role_rustc,
        rustc_invoked,
        rustc_resolved,
        _first_line(rustc_vv, role_rustc),
        rustc_identity,
    )

    cargo_invoked = _resolve_which(role_cargo, "cargo", env, which)
    cargo_version = probe([str(cargo_invoked), f"+{channel}", "--version"])
    cargo_line = _first_line(cargo_version, role_cargo)
    tokens = cargo_line.split()
    if len(tokens) < 2 or tokens[0] != "cargo":
        raise TrustChainError(f"unexpected cargo version output for {role_cargo}: {cargo_line!r}")
    if tokens[1] != expected_release:
        raise TrustChainError(
            f"{role_cargo} release mismatch: expected {expected_release!r}, got {tokens[1]!r}"
        )
    cargo_resolved = sysroot / "bin" / "cargo"
    if not cargo_resolved.is_file():
        cargo_resolved = cargo_invoked.resolve()
    cargo_record = _make_tool_record(
        role_cargo,
        cargo_invoked,
        cargo_resolved,
        cargo_line,
        {"channel": channel, "pin": pin_label, "release": tokens[1]},
    )
    return {role_rustc: rustc_record, role_cargo: cargo_record}


def _capture_darwin_linker(
    pins: Mapping[str, Any], *, probe: Probe
) -> dict[str, dict[str, Any]]:
    linker_pin = _require_mapping(pins.get("darwin_linker"), "pins.darwin_linker")
    cc_binary = _require_str(linker_pin.get("cc_binary"), "pins.darwin_linker.cc_binary")
    ld_binary = _require_str(linker_pin.get("ld_binary"), "pins.darwin_linker.ld_binary")
    cc_version = _require_str(linker_pin.get("cc_version"), "pins.darwin_linker.cc_version")
    ld_project = _require_str(linker_pin.get("ld_project"), "pins.darwin_linker.ld_project")

    cc_path = Path(cc_binary)
    _check_tool_file(cc_path, "linker.cc binary")
    cc_output = probe([cc_binary, "--version"])
    actual_cc = _first_line(cc_output, "cc --version")
    if actual_cc != cc_version:
        raise TrustChainError(
            f"linker.cc version mismatch: expected {cc_version!r}, got {actual_cc!r}"
        )

    ld_path = Path(ld_binary)
    _check_tool_file(ld_path, "linker.ld binary")
    ld_output = probe([ld_binary, "-v"])
    match = LD_PROJECT_RE.search(ld_output)
    if not match:
        raise TrustChainError(f"unable to parse ld project from ld -v output: {ld_output!r}")
    if match.group(1) != ld_project:
        raise TrustChainError(
            f"linker.ld project mismatch: expected {ld_project!r}, got {match.group(1)!r}"
        )

    sdk_version = probe(["xcrun", "--show-sdk-version"]).strip()
    sdk_build_version = probe(["xcrun", "--show-sdk-build-version"]).strip()
    pinned_sdk = _require_str(linker_pin.get("sdk_version"), "pins.darwin_linker.sdk_version")
    pinned_sdk_build = _require_str(
        linker_pin.get("sdk_build_version"), "pins.darwin_linker.sdk_build_version"
    )
    if sdk_version != pinned_sdk:
        raise TrustChainError(
            f"linker SDK version mismatch: expected {pinned_sdk!r}, got {sdk_version!r}"
        )
    if sdk_build_version != pinned_sdk_build:
        raise TrustChainError(
            f"linker SDK build mismatch: expected {pinned_sdk_build!r}, "
            f"got {sdk_build_version!r}"
        )

    return {
        "linker.cc": _make_tool_record(
            "linker.cc",
            cc_path,
            cc_path.resolve(),
            actual_cc,
            {"cc_version": actual_cc, "sdk_version": sdk_version, "sdk_build_version": sdk_build_version},
        ),
        "linker.ld": _make_tool_record(
            "linker.ld",
            ld_path,
            ld_path.resolve(),
            match.group(1),
            {"ld_project": match.group(1), "sdk_version": sdk_version, "sdk_build_version": sdk_build_version},
        ),
    }


def _capture_lldb(env: Mapping[str, str], which: WhichFn, probe: Probe) -> dict[str, dict[str, Any]]:
    invoked = _resolve_which("debugger.lldb", "lldb", env, which)
    output = probe([str(invoked), "--version"])
    line = _first_line(output, "lldb --version")
    if "lldb" not in line.lower():
        raise TrustChainError(f"unexpected lldb version output: {line!r}")
    return {
        "debugger.lldb": _make_tool_record(
            "debugger.lldb",
            invoked,
            invoked.resolve(),
            line,
            {"version": line},
        )
    }


def _capture_git(env: Mapping[str, str], which: WhichFn, probe: Probe) -> dict[str, dict[str, Any]]:
    invoked = _resolve_which("source_control.git", "git", env, which)
    output = probe([str(invoked), "--version"])
    line = _first_line(output, "git --version")
    if not GIT_VERSION_RE.match(line):
        raise TrustChainError(f"unexpected git version output: {line!r}")
    return {
        "source_control.git": _make_tool_record(
            "source_control.git",
            invoked,
            invoked.resolve(),
            line,
            {"version": line},
        )
    }


def _capture_python(
    pins: Mapping[str, Any],
    *,
    python_executable: str,
    probe: Probe,
) -> dict[str, dict[str, Any]]:
    py_pin = _require_mapping(pins.get("python"), "pins.python")
    min_version = _require_str(py_pin.get("min_version"), "pins.python.min_version")
    pinned_mm = _require_str(py_pin.get("pinned_major_minor"), "pins.python.pinned_major_minor")
    invoked = Path(python_executable)
    _check_tool_file(invoked, "python executable")
    output = probe([str(invoked), "--version"])
    line = _first_line(output, "python --version")
    match = PYTHON_VERSION_RE.match(line)
    if not match:
        raise TrustChainError(f"unexpected python version output: {line!r}")
    actual_mm = f"{int(match.group(1))}.{int(match.group(2))}"
    if actual_mm != pinned_mm:
        raise TrustChainError(
            f"python major.minor mismatch: expected {pinned_mm!r}, got {actual_mm!r}"
        )
    actual_tuple = (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)) if match.group(3) is not None else 0,
    )
    if actual_tuple < parse_version_tuple(min_version):
        raise TrustChainError(
            f"python version {actual_mm} below minimum pinned {min_version}"
        )
    return {
        "python": _make_tool_record(
            "python",
            invoked,
            invoked.resolve(),
            line,
            {"major_minor": actual_mm, "min_version": min_version},
        )
    }


def validate_policy(policy: Mapping[str, Any]) -> None:
    policy = _require_mapping(policy, "policy")
    if _require_int(policy.get("schema_version"), "policy.schema_version") != SCHEMA_VERSION:
        raise TrustChainError("unsupported policy schema_version")
    if _require_str(policy.get("task"), "policy.task") != TASK_ID:
        raise TrustChainError(f"policy.task must be {TASK_ID}")
    for field in ("pins_file", "trusted_host_file"):
        relative = _require_str(policy.get(field), f"policy.{field}")
        rel_path = Path(relative)
        if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
            raise TrustChainError(
                f"policy.{field} must be a safe repository-relative path: {relative!r}"
            )
    roles = _require_list(policy.get("required_roles"), "policy.required_roles")
    if any(not isinstance(role, str) or not role for role in roles):
        raise TrustChainError("policy.required_roles entries must be non-empty strings")
    if len(set(roles)) != len(roles):
        raise TrustChainError("policy.required_roles contains duplicates")
    missing_roles = [role for role in REQUIRED_TOOL_ROLES if role not in roles]
    if missing_roles:
        raise TrustChainError(f"policy.required_roles missing required roles: {missing_roles}")
    unknown_roles = sorted(set(roles) - set(REQUIRED_TOOL_ROLES))
    if unknown_roles:
        raise TrustChainError(
            f"policy.required_roles contains unsupported roles: {unknown_roles}"
        )
    repo_inputs = _require_list(policy.get("repo_inputs"), "policy.repo_inputs")
    for relative in repo_inputs:
        _require_str(relative, "policy.repo_inputs[]")
        rel_path = Path(relative)
        if (
            rel_path.is_absolute()
            or ".." in rel_path.parts
            or not rel_path.parts
        ):
            raise TrustChainError(f"policy.repo_inputs entry escapes repository: {relative!r}")
    if len(set(repo_inputs)) != len(repo_inputs):
        raise TrustChainError("policy.repo_inputs contains duplicates")
    environment = _require_mapping(policy.get("environment"), "policy.environment")
    for key, value in environment.items():
        _require_str(key, "policy.environment key")
        if "=" in key or "\0" in key:
            raise TrustChainError(f"invalid environment key in policy: {key!r}")
        if not isinstance(value, str):
            raise TrustChainError(f"policy.environment.{key} must be a string")
        if "\0" in value:
            raise TrustChainError(f"policy.environment.{key} must not contain NUL")
    template = _require_list(policy.get("rustflags_template"), "policy.rustflags_template")
    if any(not isinstance(flag, str) or not flag for flag in template):
        raise TrustChainError("policy.rustflags_template entries must be non-empty strings")


def validate_pins(pins: Mapping[str, Any]) -> None:
    pins = _require_mapping(pins, "pins")
    for section in ("rust_host", "rust_kernel_nightly", "darwin_linker", "python", "cargo_dependencies", "reproducibility"):
        if section not in pins or not isinstance(pins[section], dict):
            raise TrustChainError(f"pins missing mapping section: {section}")
    for label in ("rust_host", "rust_kernel_nightly"):
        section = pins[label]
        for key in ("toolchain", "release", "commit_hash", "commit_date", "host", "llvm_version"):
            _require_str(section.get(key), f"pins.{label}.{key}")
        if not HEX40_RE.match(section["commit_hash"]):
            raise TrustChainError(f"pins.{label}.commit_hash must be a 40-hex commit")
    linker = pins["darwin_linker"]
    for key in (
        "cc_binary",
        "ld_binary",
        "cc_version",
        "ld_project",
        "sdk_version",
        "sdk_build_version",
    ):
        _require_str(linker.get(key), f"pins.darwin_linker.{key}")
    python = pins["python"]
    min_version = _require_str(python.get("min_version"), "pins.python.min_version")
    parse_version_tuple(min_version)
    pinned_mm = _require_str(
        python.get("pinned_major_minor"), "pins.python.pinned_major_minor"
    )
    if not PYTHON_MM_RE.match(pinned_mm):
        raise TrustChainError("pins.python.pinned_major_minor must be 'major.minor'")
    dependencies = pins["cargo_dependencies"]
    lockfile = _require_str(dependencies.get("lockfile"), "pins.cargo_dependencies.lockfile")
    lock_rel = Path(lockfile)
    if lock_rel.is_absolute() or ".." in lock_rel.parts or not lock_rel.parts:
        raise TrustChainError("pins.cargo_dependencies.lockfile must be repository-relative")
    _require_hex64(dependencies.get("lockfile_sha256"), "pins.cargo_dependencies.lockfile_sha256")
    _require_bool(dependencies.get("offline"), "pins.cargo_dependencies.offline")
    allowed = _require_int(
        dependencies.get("external_crates_allowed"),
        "pins.cargo_dependencies.external_crates_allowed",
    )
    if allowed < 0:
        raise TrustChainError("pins.cargo_dependencies.external_crates_allowed must be >= 0")
    reproducibility = pins["reproducibility"]
    epoch = reproducibility.get("source_date_epoch")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch <= 0:
        raise TrustChainError("pins.reproducibility.source_date_epoch must be a positive integer")
    _require_str(
        reproducibility.get("fixture_package"),
        "pins.reproducibility.fixture_package",
    )
    _require_str(
        reproducibility.get("fixture_binary"),
        "pins.reproducibility.fixture_binary",
    )


def _select_which(env: Mapping[str, str], which: WhichFn | None) -> WhichFn:
    if which is not None:
        return which
    return lambda name: _default_which(name, env)


def capture_tools(
    policy: Mapping[str, Any],
    pins: Mapping[str, Any],
    *,
    env: Mapping[str, str],
    which: WhichFn | None = None,
    probe: Probe | None = None,
    python_executable: str | None = None,
) -> dict[str, dict[str, Any]]:
    probe_fn = probe or _default_probe
    which_fn = _select_which(env, which)
    tools: dict[str, dict[str, Any]] = {}
    tools.update(
        _capture_rust_toolchain(
            pins["rust_host"],
            "rust_host",
            role_rustc="rustc",
            role_cargo="cargo",
            env=env,
            which=which_fn,
            probe=probe_fn,
        )
    )
    tools.update(
        _capture_rust_toolchain(
            pins["rust_kernel_nightly"],
            "rust_kernel_nightly",
            role_rustc="rustc.kernel",
            role_cargo="cargo.kernel",
            env=env,
            which=which_fn,
            probe=probe_fn,
        )
    )
    tools.update(_capture_darwin_linker(pins, probe=probe_fn))
    tools.update(_capture_lldb(env, which_fn, probe_fn))
    tools.update(_capture_git(env, which_fn, probe_fn))
    tools.update(
        _capture_python(
            pins,
            python_executable=python_executable or DEFAULT_PYTHON,
            probe=probe_fn,
        )
    )
    expected_roles = set(policy["required_roles"])
    missing = sorted(role for role in expected_roles if role not in tools)
    if missing:
        raise TrustChainError(f"no capture implementation for required policy roles: {missing}")
    unexpected = sorted(role for role in tools if role not in expected_roles)
    if unexpected:
        raise TrustChainError(f"captured roles absent from policy.required_roles: {unexpected}")
    return {role: tools[role] for role in sorted(tools)}


def expected_build_environment(policy: Mapping[str, Any], pins: Mapping[str, Any]) -> dict[str, str]:
    environment = {str(key): str(value) for key, value in policy["environment"].items()}
    environment["SOURCE_DATE_EPOCH"] = str(pins["reproducibility"]["source_date_epoch"])
    host_env = str(pins["rust_host"]["host"]).upper().replace("-", "_")
    environment[f"CARGO_TARGET_{host_env}_LINKER"] = str(pins["darwin_linker"]["cc_binary"])
    return {key: environment[key] for key in sorted(environment)}


def _parse_lockfile(lock_path: Path) -> tuple[int, list[str]]:
    packages = 0
    external = []
    current: dict[str, str] | None = None
    for raw_line in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            if current is not None and "source" in current:
                external.append(current.get("name", "<unknown>"))
            packages += 1
            current = {}
            continue
        if current is None or not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if key in ("name", "source"):
            current[key] = val.strip().strip('"')
    if current is not None and "source" in current:
        external.append(current.get("name", "<unknown>"))
    return packages, sorted(external)


def _config_net_offline(config_text: str) -> bool:
    section = None
    for raw_line in config_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if section == "net" and line.replace(" ", "") == "offline=true":
            return True
    return False


def capture_dependency_cache(
    repo_root: Path,
    pins: Mapping[str, Any],
    env: Mapping[str, str],
) -> dict[str, Any]:
    dependencies = pins["cargo_dependencies"]
    lock_relative = str(dependencies["lockfile"])
    lock_path = _safe_repo_relative(repo_root, lock_relative, "pins.cargo_dependencies.lockfile")
    if not lock_path.is_file():
        raise TrustChainError(f"pinned Cargo.lock not found: {lock_path}")
    lock_sha = sha256_file(lock_path)
    if lock_sha != dependencies["lockfile_sha256"]:
        raise TrustChainError(
            f"Cargo.lock sha256 mismatch: expected {dependencies['lockfile_sha256']}, got {lock_sha}"
        )
    package_count, external_packages = _parse_lockfile(lock_path)
    limit = int(dependencies["external_crates_allowed"])
    if len(external_packages) > limit:
        raise TrustChainError(
            f"Cargo.lock has {len(external_packages)} external crates (limit {limit}): {external_packages}"
        )
    if not bool(dependencies["offline"]):
        raise TrustChainError("pinned cargo dependency policy must be offline")

    config_path = repo_root / ".cargo" / "config.toml"
    if not config_path.is_file():
        raise TrustChainError(f".cargo/config.toml not found: {config_path}")
    if not _config_net_offline(config_path.read_text(encoding="utf-8")):
        raise TrustChainError(".cargo/config.toml must configure [net] offline = true")

    home = env.get("HOME", str(Path.home()))
    cargo_home = env.get("CARGO_HOME", str(Path(home) / ".cargo"))
    rustup_home = env.get("RUSTUP_HOME", str(Path(home) / ".rustup"))
    cargo_home_path = Path(cargo_home)
    rustup_home_path = Path(rustup_home)
    return {
        "lockfile": lock_relative,
        "lockfile_sha256": lock_sha,
        "lockfile_package_count": package_count,
        "external_package_count": len(external_packages),
        "external_packages": external_packages,
        "offline": True,
        "locked_builds_required": True,
        "config_offline": True,
        "network_required": False,
        "cargo_home": str(cargo_home_path),
        "rustup_home": str(rustup_home_path),
        "cargo_home_present": cargo_home_path.is_dir(),
        "registry_cache_present": (cargo_home_path / "registry").is_dir(),
        "git_cache_present": (cargo_home_path / "git").is_dir(),
        "rustup_toolchains_present": (rustup_home_path / "toolchains").is_dir(),
    }


def build_native_commands(
    policy: Mapping[str, Any],
    pins: Mapping[str, Any],
    tools: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    channel = str(pins["rust_host"]["toolchain"])
    fixture_package = str(pins["reproducibility"]["fixture_package"])
    environment_keys = sorted(expected_build_environment(policy, pins).keys())
    rustflags_template = list(policy["rustflags_template"])
    return [
        {
            "name": "rustc_probe",
            "argv": ["rustc", f"+{channel}", "-Vv"],
        },
        {
            "name": "cargo_probe",
            "argv": ["cargo", f"+{channel}", "--version"],
        },
        {
            "name": "linker_probe",
            "argv": [str(pins["darwin_linker"]["cc_binary"]), "--version"],
        },
        {
            "name": "ld_probe",
            "argv": [str(pins["darwin_linker"]["ld_binary"]), "-v"],
        },
        {
            "name": "debugger_probe",
            "argv": [str(tools["debugger.lldb"]["path"]), "--version"],
        },
        {
            "name": "vcs_probe",
            "argv": [str(tools["source_control.git"]["path"]), "--version"],
        },
        {
            "name": "dependency_pin_gate",
            "argv": [
                "python3",
                "-B",
                "build/verify.py",
                "check-pins",
                "--pins",
                "build/pins.lock.json",
                "--out-dir",
                "{out_dir}/pins",
            ],
            "cwd": "{repo_root}",
        },
        {
            "name": "native_fixture_build",
            "argv": [
                "cargo",
                f"+{channel}",
                "build",
                "--release",
                "--offline",
                "--locked",
                "-p",
                fixture_package,
                "--target-dir",
                "{target_dir}",
            ],
            "cwd": "{source_dir}",
            "environment_keys": environment_keys,
            "rustflags_template": rustflags_template,
        },
        {
            "name": "successor_seed_build",
            "argv": [
                "python3",
                "-B",
                "toolchain/bootstrap/successor.py",
                "build",
                "--source",
                "{source}",
                "--output",
                "{output}",
            ],
        },
    ]


def capture_manifest(
    repo_root: Path,
    policy_path: Path,
    pins_path: Path,
    *,
    env: Mapping[str, str] | None = None,
    which: WhichFn | None = None,
    probe: Probe | None = None,
    python_executable: str | None = None,
) -> dict[str, Any]:
    repo_root = Path(repo_root).resolve()
    policy_path = Path(policy_path).resolve()
    pins_path = Path(pins_path).resolve()
    env_map = dict(os.environ if env is None else env)
    policy = _load_json(policy_path, "bootstrap policy")
    validate_policy(policy)
    policy_pins_path = _safe_repo_relative(repo_root, policy["pins_file"], "policy.pins_file")
    if policy_pins_path.resolve() != pins_path:
        raise TrustChainError(
            f"pins path {pins_path} does not match policy.pins_file {policy['pins_file']!r}"
        )
    pins = _load_json(pins_path, "pins manifest")
    validate_pins(pins)

    repo_inputs: dict[str, str] = {}
    for relative in policy["repo_inputs"]:
        file_path = _safe_repo_relative(repo_root, relative, f"policy.repo_inputs[{relative}]")
        if not file_path.is_file():
            raise TrustChainError(f"pinned repository input missing: {relative}")
        repo_inputs[relative] = sha256_file(file_path)

    tools = capture_tools(
        policy,
        pins,
        env=env_map,
        which=which,
        probe=probe,
        python_executable=python_executable,
    )
    build_environment = expected_build_environment(policy, pins)
    dependency_cache = capture_dependency_cache(repo_root, pins, env_map)
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "task": TASK_ID,
        "host": {
            "platform": sys.platform,
            "machine": platform.machine(),
            "pinned_triple": str(pins["rust_host"]["host"]),
        },
        "policy": {
            "path": _relative_to_repo(repo_root, policy_path),
            "sha256": sha256_file(policy_path),
        },
        "pins": {
            "path": _relative_to_repo(repo_root, pins_path),
            "sha256": sha256_file(pins_path),
        },
        "repo_inputs": {key: repo_inputs[key] for key in sorted(repo_inputs)},
        "tools": tools,
        "build_environment": build_environment,
        "rustflags_template": list(policy["rustflags_template"]),
        "dependency_cache": dependency_cache,
        "native_build_commands": build_native_commands(policy, pins, tools),
    }
    manifest["chain_digest"] = compute_chain_digest(manifest)
    return manifest


def build_trusted_host(
    manifest: Mapping[str, Any],
    *,
    policy_path_label: str | None = None,
) -> dict[str, Any]:
    manifest = _require_mapping(manifest, "manifest")
    policy = _require_mapping(manifest.get("policy"), "manifest.policy")
    tools = _require_mapping(manifest.get("tools"), "manifest.tools")
    pinned_tools: dict[str, Any] = {}
    for role in sorted(tools):
        record = _require_mapping(tools[role], f"manifest.tools.{role}")
        size = _require_int(record.get("size_bytes"), f"manifest.tools.{role}.size_bytes")
        if size <= 0:
            raise TrustChainError(f"manifest.tools.{role}.size_bytes must be positive")
        pinned_tools[role] = {
            "path": _require_str(record.get("path"), f"manifest.tools.{role}.path"),
            "sha256": _require_hex64(
                record.get("sha256"), f"manifest.tools.{role}.sha256"
            ),
            "size_bytes": size,
            "version": _require_str(
                record.get("version"), f"manifest.tools.{role}.version"
            ),
            "identity": dict(
                _require_mapping(
                    record.get("identity"), f"manifest.tools.{role}.identity"
                )
            ),
        }
    host = _require_mapping(manifest.get("host"), "manifest.host")
    return {
        "schema_version": SCHEMA_VERSION,
        "task": TASK_ID,
        "host": _require_str(host.get("pinned_triple"), "manifest.host.pinned_triple"),
        "policy_path": _require_str(
            policy_path_label if policy_path_label is not None else policy.get("path"),
            "manifest.policy.path",
        ),
        "policy_sha256": _require_hex64(
            policy.get("sha256"), "manifest.policy.sha256"
        ),
        "tools": pinned_tools,
    }


def validate_trusted_host_schema(trusted_host: Mapping[str, Any]) -> None:
    trusted_host = _require_mapping(trusted_host, "trusted_host")
    if _require_int(trusted_host.get("schema_version"), "trusted_host.schema_version") != SCHEMA_VERSION:
        raise TrustChainError("unsupported trusted_host schema_version")
    if _require_str(trusted_host.get("task"), "trusted_host.task") != TASK_ID:
        raise TrustChainError(f"trusted_host.task must be {TASK_ID}")
    _require_str(trusted_host.get("host"), "trusted_host.host")
    _require_str(trusted_host.get("policy_path"), "trusted_host.policy_path")
    _require_hex64(trusted_host.get("policy_sha256"), "trusted_host.policy_sha256")
    tools = _require_mapping(trusted_host.get("tools"), "trusted_host.tools")
    if not tools:
        raise TrustChainError("trusted_host.tools must not be empty")
    for role, record in tools.items():
        _require_str(role, "trusted_host.tools role")
        entry = _require_mapping(record, f"trusted_host.tools.{role}")
        _require_str(entry.get("path"), f"trusted_host.tools.{role}.path")
        _require_hex64(entry.get("sha256"), f"trusted_host.tools.{role}.sha256")
        size = _require_int(entry.get("size_bytes"), f"trusted_host.tools.{role}.size_bytes")
        if size <= 0:
            raise TrustChainError(f"trusted_host.tools.{role}.size_bytes must be positive")
        _require_str(entry.get("version"), f"trusted_host.tools.{role}.version")
        _require_mapping(entry.get("identity"), f"trusted_host.tools.{role}.identity")


def _validate_tool_record(role: str, record: Mapping[str, Any]) -> None:
    _require_str(record.get("role"), f"manifest.tools.{role}.role")
    if record["role"] != role:
        raise TrustChainError(f"manifest.tools.{role}.role mismatch: {record['role']!r}")
    _require_str(record.get("invoked_path"), f"manifest.tools.{role}.invoked_path")
    _require_hex64(record.get("invoked_sha256"), f"manifest.tools.{role}.invoked_sha256")
    _require_str(record.get("path"), f"manifest.tools.{role}.path")
    _require_hex64(record.get("sha256"), f"manifest.tools.{role}.sha256")
    size = _require_int(record.get("size_bytes"), f"manifest.tools.{role}.size_bytes")
    if size <= 0:
        raise TrustChainError(f"manifest.tools.{role}.size_bytes must be positive")
    _require_str(record.get("version"), f"manifest.tools.{role}.version")
    _require_mapping(record.get("identity"), f"manifest.tools.{role}.identity")


def _expect_tool_field(
    role: str, field: str, actual: Any, expected: Any, source: str
) -> None:
    if actual != expected:
        raise TrustChainError(
            f"{role} identity mismatch against {source}.{field}: "
            f"expected {expected!r}, got {actual!r}"
        )


def _validate_tools_match_pins(
    tools: Mapping[str, Mapping[str, Any]], pins: Mapping[str, Any]
) -> None:
    for role, pin_label in (
        ("rustc", "rust_host"),
        ("cargo", "rust_host"),
        ("rustc.kernel", "rust_kernel_nightly"),
        ("cargo.kernel", "rust_kernel_nightly"),
    ):
        identity = _require_mapping(tools[role].get("identity"), f"tools.{role}.identity")
        pin = pins[pin_label]
        for field, expected in (
            ("channel", pin["toolchain"]),
            ("pin", pin_label),
            ("release", pin["release"]),
        ):
            _expect_tool_field(
                f"tools.{role}", field, identity.get(field), expected, f"pins.{pin_label}"
            )
        if role in ("rustc", "rustc.kernel"):
            for field in ("commit_hash", "commit_date", "host", "llvm_version"):
                _expect_tool_field(
                    f"tools.{role}",
                    field,
                    identity.get(field),
                    pin[field],
                    f"pins.{pin_label}",
                )
            _require_str(identity.get("sysroot"), f"tools.{role}.identity.sysroot")
    linker = pins["darwin_linker"]
    cc_identity = _require_mapping(
        tools["linker.cc"].get("identity"), "tools.linker.cc.identity"
    )
    for field, expected in (
        ("cc_version", linker["cc_version"]),
        ("sdk_version", linker["sdk_version"]),
        ("sdk_build_version", linker["sdk_build_version"]),
    ):
        _expect_tool_field(
            "tools.linker.cc", field, cc_identity.get(field), expected, "pins.darwin_linker"
        )
    if tools["linker.cc"].get("version") != linker["cc_version"]:
        raise TrustChainError("tools.linker.cc version mismatch against pins.darwin_linker.cc_version")
    if Path(str(tools["linker.cc"].get("path"))).resolve() != Path(
        str(linker["cc_binary"])
    ).resolve():
        raise TrustChainError("tools.linker.cc path mismatch against pins.darwin_linker.cc_binary")
    ld_identity = _require_mapping(
        tools["linker.ld"].get("identity"), "tools.linker.ld.identity"
    )
    for field, expected in (
        ("ld_project", linker["ld_project"]),
        ("sdk_version", linker["sdk_version"]),
        ("sdk_build_version", linker["sdk_build_version"]),
    ):
        _expect_tool_field(
            "tools.linker.ld", field, ld_identity.get(field), expected, "pins.darwin_linker"
        )
    if tools["linker.ld"].get("version") != linker["ld_project"]:
        raise TrustChainError("tools.linker.ld version mismatch against pins.darwin_linker.ld_project")
    if Path(str(tools["linker.ld"].get("path"))).resolve() != Path(
        str(linker["ld_binary"])
    ).resolve():
        raise TrustChainError("tools.linker.ld path mismatch against pins.darwin_linker.ld_binary")
    python_identity = _require_mapping(
        tools["python"].get("identity"), "tools.python.identity"
    )
    python_pin = pins["python"]
    _expect_tool_field(
        "tools.python",
        "major_minor",
        python_identity.get("major_minor"),
        python_pin["pinned_major_minor"],
        "pins.python",
    )
    _expect_tool_field(
        "tools.python",
        "min_version",
        python_identity.get("min_version"),
        python_pin["min_version"],
        "pins.python",
    )
    version_match = PYTHON_VERSION_RE.match(str(tools["python"].get("version", "")))
    if not version_match or (
        f"{int(version_match.group(1))}.{int(version_match.group(2))}"
        != python_pin["pinned_major_minor"]
    ):
        raise TrustChainError(
            f"tools.python version {tools['python'].get('version')!r} does not match "
            f"pins.python.pinned_major_minor {python_pin['pinned_major_minor']!r}"
        )


def validate_manifest(
    manifest: Mapping[str, Any],
    repo_root: Path,
    policy_path: Path,
    pins_path: Path,
    trusted_host_path: Path,
) -> dict[str, Any]:
    manifest = _require_mapping(manifest, "manifest")
    repo_root = Path(repo_root).resolve()
    policy_path = Path(policy_path).resolve()
    pins_path = Path(pins_path).resolve()
    trusted_host_path = Path(trusted_host_path).resolve()

    if _require_int(manifest.get("schema_version"), "manifest.schema_version") != SCHEMA_VERSION:
        raise TrustChainError("unsupported manifest schema_version")
    if _require_str(manifest.get("task"), "manifest.task") != TASK_ID:
        raise TrustChainError(f"manifest.task must be {TASK_ID}")
    expected_digest = compute_chain_digest(manifest)
    if _require_hex64(manifest.get("chain_digest"), "manifest.chain_digest") != expected_digest:
        raise TrustChainError("manifest chain_digest does not match canonical payload")

    policy = _load_json(policy_path, "bootstrap policy")
    validate_policy(policy)
    pins = _load_json(pins_path, "pins manifest")
    validate_pins(pins)
    trusted_host = _load_json(trusted_host_path, "trusted host pin")
    validate_trusted_host_schema(trusted_host)

    policy_rel = _relative_to_repo(repo_root, policy_path)
    pins_rel = _relative_to_repo(repo_root, pins_path)
    manifest_policy = _require_mapping(manifest.get("policy"), "manifest.policy")
    manifest_pins = _require_mapping(manifest.get("pins"), "manifest.pins")
    if manifest_policy.get("path") != policy_rel:
        raise TrustChainError(
            f"manifest.policy.path mismatch: expected {policy_rel!r}, got {manifest_policy.get('path')!r}"
        )
    if _require_hex64(manifest_policy.get("sha256"), "manifest.policy.sha256") != sha256_file(policy_path):
        raise TrustChainError("manifest.policy.sha256 does not match current policy")
    if manifest_pins.get("path") != pins_rel:
        raise TrustChainError(
            f"manifest.pins.path mismatch: expected {pins_rel!r}, got {manifest_pins.get('path')!r}"
        )
    if _require_hex64(manifest_pins.get("sha256"), "manifest.pins.sha256") != sha256_file(pins_path):
        raise TrustChainError("manifest.pins.sha256 does not match current pins manifest")

    if trusted_host.get("policy_sha256") != sha256_file(policy_path):
        raise TrustChainError("trusted_host.policy_sha256 does not match current policy")
    if trusted_host.get("policy_path") != manifest_policy.get("path"):
        raise TrustChainError("trusted_host.policy_path does not match manifest policy path")
    if trusted_host.get("host") != pins["rust_host"]["host"]:
        raise TrustChainError("trusted_host.host does not match pinned rust host triple")
    host_section = _require_mapping(manifest.get("host"), "manifest.host")
    if host_section.get("pinned_triple") != pins["rust_host"]["host"]:
        raise TrustChainError("manifest.host.pinned_triple does not match pinned rust host triple")
    _require_str(host_section.get("platform"), "manifest.host.platform")
    _require_str(host_section.get("machine"), "manifest.host.machine")

    repo_inputs = _require_mapping(manifest.get("repo_inputs"), "manifest.repo_inputs")
    expected_inputs = set(policy["repo_inputs"])
    if set(repo_inputs) != expected_inputs:
        raise TrustChainError(
            "manifest.repo_inputs set mismatch: "
            f"missing={sorted(expected_inputs - set(repo_inputs))}, "
            f"extra={sorted(set(repo_inputs) - expected_inputs)}"
        )
    for relative in sorted(expected_inputs):
        file_path = _safe_repo_relative(repo_root, relative, f"policy.repo_inputs[{relative}]")
        if not file_path.is_file():
            raise TrustChainError(f"pinned repository input missing: {relative}")
        recorded_hash = _require_hex64(repo_inputs[relative], f"manifest.repo_inputs[{relative}]")
        actual_hash = sha256_file(file_path)
        if recorded_hash != actual_hash:
            raise TrustChainError(
                f"repository input drift for {relative}: manifest={recorded_hash}, current={actual_hash}"
            )

    tools = _require_mapping(manifest.get("tools"), "manifest.tools")
    required_roles = set(policy["required_roles"])
    if set(tools) != required_roles:
        raise TrustChainError(
            f"manifest.tools set mismatch: expected {sorted(required_roles)}, got {sorted(tools)}"
        )
    pinned_tools = _require_mapping(trusted_host.get("tools"), "trusted_host.tools")
    if set(pinned_tools) != required_roles:
        raise TrustChainError(
            "trusted_host.tools set mismatch: "
            f"expected {sorted(required_roles)}, got {sorted(pinned_tools)}"
        )
    for role in sorted(required_roles):
        record = _require_mapping(tools[role], f"manifest.tools.{role}")
        _validate_tool_record(role, record)
        pin_record = _require_mapping(pinned_tools[role], f"trusted_host.tools.{role}")
        live_path = Path(str(record["path"]))
        if not live_path.is_file():
            raise TrustChainError(f"pinned live binary missing for {role}: {live_path}")
        if live_path.stat().st_size != int(record["size_bytes"]):
            raise TrustChainError(f"live binary size drift for {role}: {live_path}")
        if sha256_file(live_path) != record["sha256"]:
            raise TrustChainError(f"live binary hash drift for {role}: {live_path}")
        invoked_path = Path(str(record["invoked_path"]))
        if not invoked_path.is_file():
            raise TrustChainError(f"invoked binary missing for {role}: {invoked_path}")
        if sha256_file(invoked_path) != record["invoked_sha256"]:
            raise TrustChainError(f"invoked shim hash drift for {role}: {invoked_path}")
        for field in ("path", "sha256", "size_bytes", "version", "identity"):
            if record[field] != pin_record.get(field):
                raise TrustChainError(
                    f"trusted host pin mismatch for {role}.{field}: "
                    f"pinned={pin_record.get(field)!r}, captured={record[field]!r}"
                )
    _validate_tools_match_pins(tools, pins)

    if manifest.get("rustflags_template") != list(policy["rustflags_template"]):
        raise TrustChainError("manifest.rustflags_template does not match policy")
    expected_env = expected_build_environment(policy, pins)
    if manifest.get("build_environment") != expected_env:
        raise TrustChainError("manifest.build_environment does not match policy/pins")

    dependency_cache = _require_mapping(manifest.get("dependency_cache"), "manifest.dependency_cache")
    lock_relative = str(pins["cargo_dependencies"]["lockfile"])
    lock_path = _safe_repo_relative(repo_root, lock_relative, "pins.cargo_dependencies.lockfile")
    if not lock_path.is_file():
        raise TrustChainError(f"pinned Cargo.lock missing: {lock_path}")
    current_lock_sha = sha256_file(lock_path)
    if dependency_cache.get("lockfile") != lock_relative:
        raise TrustChainError("manifest.dependency_cache.lockfile mismatch")
    if dependency_cache.get("lockfile_sha256") != current_lock_sha:
        raise TrustChainError("manifest.dependency_cache.lockfile_sha256 drift")
    if current_lock_sha != pins["cargo_dependencies"]["lockfile_sha256"]:
        raise TrustChainError("Cargo.lock no longer matches pins lockfile_sha256")
    packages, external = _parse_lockfile(lock_path)
    recorded_packages = _require_int(
        dependency_cache.get("lockfile_package_count"),
        "manifest.dependency_cache.lockfile_package_count",
    )
    if recorded_packages != packages:
        raise TrustChainError("manifest.dependency_cache.lockfile_package_count drift")
    recorded_external = _require_int(
        dependency_cache.get("external_package_count"),
        "manifest.dependency_cache.external_package_count",
    )
    if recorded_external != len(external):
        raise TrustChainError("manifest.dependency_cache.external_package_count drift")
    if dependency_cache.get("external_packages") != external:
        raise TrustChainError("manifest.dependency_cache.external_packages drift")
    if len(external) > int(pins["cargo_dependencies"]["external_crates_allowed"]):
        raise TrustChainError("Cargo.lock exceeds allowed external crates")
    for key in ("offline", "config_offline"):
        if _require_bool(dependency_cache.get(key), f"manifest.dependency_cache.{key}") is not True:
            raise TrustChainError(f"manifest.dependency_cache.{key} must be true")
    if _require_bool(dependency_cache.get("network_required"), "manifest.dependency_cache.network_required"):
        raise TrustChainError("manifest.dependency_cache.network_required must be false")
    if _require_bool(
        dependency_cache.get("locked_builds_required"), "manifest.dependency_cache.locked_builds_required"
    ) is not True:
        raise TrustChainError("manifest.dependency_cache.locked_builds_required must be true")
    for key in ("cargo_home", "rustup_home"):
        _require_str(dependency_cache.get(key), f"manifest.dependency_cache.{key}")
    for key in ("cargo_home_present", "registry_cache_present", "git_cache_present", "rustup_toolchains_present"):
        _require_bool(dependency_cache.get(key), f"manifest.dependency_cache.{key}")
    config_path = repo_root / ".cargo" / "config.toml"
    if not config_path.is_file() or not _config_net_offline(config_path.read_text(encoding="utf-8")):
        raise TrustChainError(".cargo/config.toml no longer enforces [net] offline = true")

    commands = manifest.get("native_build_commands")
    if not isinstance(commands, list) or not commands:
        raise TrustChainError("manifest.native_build_commands must be a non-empty array")
    expected_commands = build_native_commands(policy, pins, tools)
    if commands != expected_commands:
        raise TrustChainError("manifest.native_build_commands does not match expected command set")

    return {
        "status": "pass",
        "chain_digest": expected_digest,
        "tool_count": len(tools),
        "pinned_tools": sorted(tools),
        "policy_sha256": sha256_file(policy_path),
        "trusted_host_sha256": sha256_file(trusted_host_path),
        "pins_sha256": sha256_file(pins_path),
        "dependency_cache": dependency_cache,
        "native_build_commands": len(commands),
    }
