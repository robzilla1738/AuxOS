#!/usr/bin/env python3
"""COMPILER bootstrap drill: pinned trust chain, two clean fixture builds, and successor seed.

This harness exercises real host toolchain bootstrap behavior and records an honest
partial result. It verifies the pinned host trust chain through the existing
``build/verify.py check-pins`` gate, rebuilds the deterministic unsigned fixture twice in
independent clean workspaces using the pinned rustc/Cargo/linker environment, compares
the unsigned artifacts byte-for-byte, and compiles/runs the successor compiler seed twice
with independent bytecode comparison and VM execution. Native AuxOS-hosted self-hosting
and rebuilding AuxOS with a successor compiler are explicitly reported as blocked.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import artifacts  # noqa: E402
import successor  # noqa: E402
import trust_chain  # noqa: E402

POLICY_RELATIVE = "toolchain/bootstrap/bootstrap_policy.json"
TRUSTED_HOST_RELATIVE = "toolchain/bootstrap/trusted_host.json"
PINS_RELATIVE = "build/pins.lock.json"
SUCCESSOR_EXAMPLE_RELATIVE = "toolchain/bootstrap/examples/successor_program.succ"
SUCCESSOR_EXPECTED_RESULT = 6055

DRILL_CHECK_KEYS = (
    "trust_chain",
    "dependency_cache",
    "native_build_commands",
    "host_repro_build",
    "artifact_compare",
    "unsigned_artifacts",
    "successor_compiler_seed",
)

SELF_HOST_BLOCKERS: tuple[dict[str, str], ...] = (
    {
        "id": "native_host_toolchain",
        "detail": (
            "No rustc, Cargo, linker, debugger, source-control, or dependency-cache binaries "
            "run natively on AuxOS; the recorded trust chain pins macOS host binaries only."
        ),
    },
    {
        "id": "native_rust_std_sysroot",
        "detail": (
            "No AuxOS-native Rust standard library/sysroot or target libraries exist; HOST "
            "PLATFORM_GAPS (native process/pipe/thread/file/VM/build-isolation contracts) remain open."
        ),
    },
    {
        "id": "successor_auxos_backend",
        "detail": (
            "The successor compiler seed compiles only a small integer-only language to canonical "
            "bytecode for a bounded VM; it has no Rust/Cargo frontend, object/linker backend, or "
            "ELF/Mach-O/UEFI AuxOS target."
        ),
    },
    {
        "id": "guest_free_auxos_builder",
        "detail": (
            "No guest-free AuxOS build supervisor/process contract can execute native compilers "
            "and build scripts inside AuxOS without a host service."
        ),
    },
    {
        "id": "successor_rebuild_auxos",
        "detail": (
            "AuxOS kernel/loader/service images have not been rebuilt end-to-end by a successor "
            "compiler or compared as unsigned artifacts against the pinned AuxOS build."
        ),
    },
)
MISSING_BLOCKER_IDS = tuple(item["id"] for item in SELF_HOST_BLOCKERS)


class DrillError(Exception):
    """Raised when the executable bootstrap drill fails a gated check."""


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def format_drill_marker(checks: Mapping[str, bool], *, tool_count: int) -> str:
    parts = ["COMPILER_DRILL", "status=partial", f"pinned_host_tools={tool_count}"]
    for key in DRILL_CHECK_KEYS:
        state = "pass" if bool(checks.get(key, False)) else "fail"
        parts.append(f"{key}={state}")
    parts.extend(
        (
            "successor_self_host=blocked",
            "auxos_rebuild_by_successor=blocked",
            f"missing={','.join(MISSING_BLOCKER_IDS)}",
        )
    )
    return " ".join(parts)


def _log_record(path: Path, out_dir: Path) -> dict[str, str]:
    return {
        "log_file": path.relative_to(out_dir).as_posix(),
        "log_sha256": trust_chain.sha256_file(path),
    }


def run_logged(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    log_path: Path,
    label: str,
    timeout: int = 300,
) -> dict[str, Any]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = subprocess.run(
            [str(part) for part in cmd],
            cwd=cwd,
            env=dict(env),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DrillError(f"{label} failed to run: {exc}") from exc
    log_text = (
        f"$ {' '.join(str(part) for part in cmd)}\n"
        f"exit_code={result.returncode}\n"
        f"--- stdout ---\n{result.stdout}"
        f"--- stderr ---\n{result.stderr}"
    )
    log_path.write_text(log_text, encoding="utf-8")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[:400]
        raise DrillError(
            f"{label} failed with exit {result.returncode} (see {log_path}): {detail}"
        )
    return {
        "command": [str(part) for part in cmd],
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "log_path": log_path,
    }


def run_pinned_gate(repo_root: Path, out_dir: Path) -> dict[str, Any]:
    log_path = out_dir / "logs" / "check-pins.log"
    cmd = [
        sys.executable,
        "-B",
        str(repo_root / "build" / "verify.py"),
        "check-pins",
        "--out-dir",
        str(out_dir / "pins"),
    ]
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = run_logged(
        cmd,
        cwd=repo_root,
        env=env,
        log_path=log_path,
        label="existing pinned verification check-pins",
    )
    report_path = out_dir / "pins" / "check-pins.json"
    if not report_path.is_file():
        raise DrillError(f"check-pins report missing: {report_path}")
    try:
        pin_report = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DrillError(f"failed to parse check-pins report: {exc}") from exc
    if not isinstance(pin_report, dict):
        raise DrillError("check-pins report must be a JSON object")
    for key in (
        "pins_manifest_sha256",
        "rust_host",
        "rust_kernel_nightly",
        "darwin_linker",
        "python",
        "cargo_dependencies",
    ):
        if key not in pin_report:
            raise DrillError(f"check-pins report missing required field '{key}'")
    pins_sha = trust_chain.sha256_file(repo_root / PINS_RELATIVE)
    if pin_report.get("pins_manifest_sha256") != pins_sha:
        raise DrillError(
            "check-pins report pins_manifest_sha256 does not match live pins manifest"
        )
    summary = {
        "status": "pass",
        "command": result["command"],
        "exit_code": result["exit_code"],
        "pins_manifest_sha256": pin_report["pins_manifest_sha256"],
        "rust_host": pin_report["rust_host"],
        "rust_kernel_nightly": pin_report["rust_kernel_nightly"],
        "darwin_linker": pin_report["darwin_linker"],
        "cargo_dependencies": pin_report["cargo_dependencies"],
        "python": pin_report["python"],
        "report_file": report_path.relative_to(out_dir).as_posix(),
        "report_sha256": trust_chain.sha256_file(report_path),
        **_log_record(log_path, out_dir),
    }
    return summary


def _extract_toml_sections(text: str, prefixes: Sequence[str]) -> str:
    collected: list[str] = []
    active = False
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            active = any(section == prefix or section.startswith(prefix + ".") for prefix in prefixes)
        if active:
            collected.append(line)
    return "".join(collected).strip() + "\n"


def fixture_workspace_manifest(repo_root: Path) -> str:
    root_manifest = repo_root / "Cargo.toml"
    if not root_manifest.is_file():
        raise DrillError(f"workspace Cargo.toml not found: {root_manifest}")
    text = root_manifest.read_text(encoding="utf-8")
    headers = {
        line.strip()[1:-1].strip()
        for line in text.splitlines()
        if line.strip().startswith("[") and line.strip().endswith("]")
    }
    if "workspace.package" not in headers or "profile.release" not in headers:
        raise DrillError("root Cargo.toml missing workspace.package or profile.release sections")
    sections = _extract_toml_sections(
        text, ("workspace.package", "workspace.lints", "profile.release")
    )
    return '[workspace]\nresolver = "2"\nmembers = ["fixture"]\n\n' + sections


def _workspace_package_version(manifest_text: str) -> str:
    section = _extract_toml_sections(manifest_text, ("workspace.package",))
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', section)
    if not match:
        raise DrillError("unable to determine workspace package version")
    return match.group(1)


def _lockfile_version(lock_text: str) -> int:
    match = re.search(r"(?m)^version\s*=\s*(\d+)\s*$", lock_text)
    if not match:
        raise DrillError("unable to determine Cargo.lock version from repository lockfile")
    return int(match.group(1))


def prepare_fixture_workspace(repo_root: Path, pins: Mapping[str, Any], dest: Path) -> dict[str, str]:
    workspace_manifest = fixture_workspace_manifest(repo_root)
    package = str(pins["reproducibility"]["fixture_package"])
    version = _workspace_package_version(workspace_manifest)
    lock_version = _lockfile_version((repo_root / "Cargo.lock").read_text(encoding="utf-8"))
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "Cargo.toml").write_text(workspace_manifest, encoding="utf-8")
    lock_text = (
        "# Minimal clean-workspace lockfile for the pinned deterministic fixture build.\n"
        "version = "
        f"{lock_version}\n\n"
        "[[package]]\n"
        f'name = "{package}"\n'
        f'version = "{version}"\n'
    )
    (dest / "Cargo.lock").write_text(lock_text, encoding="utf-8")
    shutil.copytree(
        repo_root / "build" / "fixture",
        dest / "fixture",
        ignore=shutil.ignore_patterns("target", "__pycache__", "*.pyc"),
    )
    inputs = {
        "Cargo.toml": trust_chain.sha256_file(dest / "Cargo.toml"),
        "Cargo.lock": trust_chain.sha256_file(dest / "Cargo.lock"),
        "fixture/Cargo.toml": trust_chain.sha256_file(dest / "fixture" / "Cargo.toml"),
        "fixture/src/lib.rs": trust_chain.sha256_file(dest / "fixture" / "src" / "lib.rs"),
        "fixture/src/main.rs": trust_chain.sha256_file(dest / "fixture" / "src" / "main.rs"),
    }
    return inputs


def expand_rustflags(
    template: Sequence[str],
    replacements: Mapping[str, str],
) -> list[str]:
    expanded_flags: list[str] = []
    pending = re.compile(r"\{[^{}]*\}")
    for flag in template:
        expanded = flag
        for key, value in replacements.items():
            expanded = expanded.replace("{" + key + "}", value)
        leftover = pending.search(expanded)
        if leftover:
            raise DrillError(f"unexpanded rustflags placeholder {leftover.group(0)!r} in {flag!r}")
        expanded_flags.append(expanded)
    return expanded_flags


def _fixture_replacements(
    *,
    src_dir: Path,
    target_dir: Path,
    manifest: Mapping[str, Any],
    pins: Mapping[str, Any],
    env: Mapping[str, str],
) -> tuple[dict[str, str], str, str, str]:
    cache = manifest["dependency_cache"]
    cargo_home = str(cache["cargo_home"])
    rustup_home = str(cache["rustup_home"])
    home = env.get("HOME", str(Path.home()))
    sysroot = str(manifest["tools"]["rustc"]["identity"]["sysroot"])
    cc_binary = str(pins["darwin_linker"]["cc_binary"])
    replacements = {
        "src": str(src_dir),
        "src_resolved": str(src_dir.resolve()),
        "target": str(target_dir),
        "target_resolved": str(target_dir.resolve()),
        "cargo_home": cargo_home,
        "cargo_home_resolved": str(Path(cargo_home).resolve()),
        "rustup_home": rustup_home,
        "rustup_home_resolved": str(Path(rustup_home).resolve()),
        "sysroot": sysroot,
        "home": home,
        "home_resolved": str(Path(home).resolve()),
        "cc_binary": cc_binary,
    }
    return replacements, cargo_home, rustup_home, home


def build_fixture_once(
    repo_root: Path,
    pins: Mapping[str, Any],
    manifest: Mapping[str, Any],
    out_dir: Path,
    temp_root: Path,
    label: str,
    path_suffix: str,
) -> dict[str, Any]:
    src_dir = temp_root / f"src-{label}-{path_suffix}"
    target_dir = temp_root / f"target-{label}-{path_suffix}"
    source_hashes = prepare_fixture_workspace(repo_root, pins, src_dir)

    replacements, cargo_home, rustup_home, home = _fixture_replacements(
        src_dir=src_dir,
        target_dir=target_dir,
        manifest=manifest,
        pins=pins,
        env=dict(os.environ),
    )
    flags = expand_rustflags(manifest["rustflags_template"], replacements)
    build_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
        "HOME": home,
        "RUSTUP_HOME": rustup_home,
        "CARGO_HOME": cargo_home,
        **manifest["build_environment"],
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags),
    }
    channel = str(pins["rust_host"]["toolchain"])
    package = str(pins["reproducibility"]["fixture_package"])
    command = [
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
    log_path = out_dir / "logs" / f"fixture-build-{label}.log"
    result = run_logged(
        command,
        cwd=src_dir,
        env=build_env,
        log_path=log_path,
        label=f"fixture native build ({label})",
        timeout=300,
    )
    binary_name = str(pins["reproducibility"]["fixture_binary"])
    binary_path = target_dir / "release" / binary_name
    if not binary_path.is_file():
        raise DrillError(f"expected fixture binary missing: {binary_path}")
    data = binary_path.read_bytes()
    if not data:
        raise DrillError("fixture binary is empty")
    if b"AUXOS_BASE_FIXTURE\0" not in data:
        raise DrillError("embedded AUXOS_BASE_FIXTURE marker missing from fixture binary")
    leak_candidates = {
        "/Users/",
        home,
        str(Path(home).resolve()),
        str(repo_root),
        str(repo_root.resolve()),
        str(src_dir),
        str(src_dir.resolve()),
        str(target_dir),
        str(target_dir.resolve()),
    }
    leaked = sorted(item for item in leak_candidates if item and item.encode("utf-8") in data)
    if leaked:
        raise DrillError(f"host path leaked into fixture binary: {leaked}")
    classification = artifacts.classify_artifact(data, label=binary_name)
    if classification["format"] != "macho":
        raise DrillError(
            f"expected a Mach-O host fixture artifact, got {classification['format']!r}"
        )
    if classification["signed"] or classification["code_signature"] != "none":
        raise DrillError("fixture binary unexpectedly contains a code signature")
    if classification["has_uuid"] is not False:
        raise DrillError("fixture binary unexpectedly contains an LC_UUID load command")

    artifact_dir = out_dir / "artifacts" / f"host-fixture-{label}"
    if artifact_dir.exists():
        shutil.rmtree(artifact_dir)
    artifact_dir.mkdir(parents=True)
    shutil.copyfile(binary_path, artifact_dir / binary_name)
    return {
        "label": label,
        "command": result["command"],
        "cwd": str(src_dir),
        "environment": {key: build_env[key] for key in sorted(build_env)},
        "rustflags": flags,
        "source_inputs": source_hashes,
        "binary": binary_name,
        "size_bytes": len(data),
        "sha256": trust_chain.sha256_bytes(data),
        "embedded_marker_present": True,
        "host_path_leaks": [],
        "classification": classification,
        "artifact_dir": artifact_dir.relative_to(out_dir).as_posix(),
        **_log_record(log_path, out_dir),
    }


def build_fixture_twice(
    repo_root: Path,
    pins: Mapping[str, Any],
    manifest: Mapping[str, Any],
    out_dir: Path,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="auxos-compiler-fixture-") as tmp:
        temp_root = Path(tmp)
        build_a = build_fixture_once(
            repo_root, pins, manifest, out_dir, temp_root, "alpha", "short"
        )
        build_b = build_fixture_once(
            repo_root,
            pins,
            manifest,
            out_dir,
            temp_root,
            "beta",
            "longer-directory-name-to-stress-remapping",
        )
    if build_a["sha256"] != build_b["sha256"] or build_a["size_bytes"] != build_b["size_bytes"]:
        raise DrillError(
            f"fixture build output differs: alpha={build_a['sha256']} beta={build_b['sha256']}"
        )
    comparison = artifacts.compare_artifact_dirs(
        out_dir / "artifacts" / "host-fixture-alpha",
        out_dir / "artifacts" / "host-fixture-beta",
    )
    artifacts.enforce_artifact_contract(comparison, require_unsigned=True, require_no_uuid=True)
    return {
        "status": "pass",
        "byte_identical": True,
        "unsigned": True,
        "no_uuid": True,
        "fixture_sha256": build_a["sha256"],
        "fixture_size_bytes": build_a["size_bytes"],
        "builds": [build_a, build_b],
        "comparison": comparison,
    }


def verify_successor_seed(repo_root: Path, out_dir: Path) -> dict[str, Any]:
    example_path = repo_root / SUCCESSOR_EXAMPLE_RELATIVE
    if not example_path.is_file():
        raise DrillError(f"successor example program missing: {example_path}")
    source_bytes = example_path.read_bytes()
    source_sha = trust_chain.sha256_bytes(source_bytes)
    builds: list[dict[str, Any]] = []
    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
    }
    with tempfile.TemporaryDirectory(prefix="auxos-compiler-successor-") as tmp:
        temp_root = Path(tmp)
        for label, suffix in (("alpha", "short"), ("beta", "longer-workspace-name")):
            src_dir = temp_root / f"succ-src-{label}-{suffix}"
            src_dir.mkdir(parents=True)
            source_copy = src_dir / "successor_program.succ"
            source_copy.write_bytes(source_bytes)
            artifact_dir = out_dir / "artifacts" / f"successor-{label}"
            if artifact_dir.exists():
                shutil.rmtree(artifact_dir)
            artifact_dir.mkdir(parents=True)
            bytecode_path = artifact_dir / "successor_program.succbc"
            build_log = out_dir / "logs" / f"successor-build-{label}.log"
            build_result = run_logged(
                [
                    sys.executable,
                    "-B",
                    str(HERE / "successor.py"),
                    "build",
                    "--source",
                    str(source_copy),
                    "--output",
                    str(bytecode_path),
                ],
                cwd=repo_root,
                env=clean_env,
                log_path=build_log,
                label=f"successor seed build ({label})",
                timeout=120,
            )
            if "SUCCESSOR_BUILD status=ok" not in build_result["stdout"]:
                raise DrillError("successor build did not report SUCCESSOR_BUILD status=ok")
            if not bytecode_path.is_file():
                raise DrillError(f"successor bytecode artifact missing: {bytecode_path}")
            run_log = out_dir / "logs" / f"successor-run-{label}.log"
            run_result = run_logged(
                [
                    sys.executable,
                    "-B",
                    str(HERE / "successor.py"),
                    "run",
                    "--input",
                    str(bytecode_path),
                ],
                cwd=repo_root,
                env=clean_env,
                log_path=run_log,
                label=f"successor seed VM run ({label})",
                timeout=120,
            )
            match = re.search(r"\bresult=(-?\d+)\b", run_result["stdout"])
            if not match:
                raise DrillError("successor VM output missing result field")
            result_value = int(match.group(1))
            if result_value != SUCCESSOR_EXPECTED_RESULT:
                raise DrillError(
                    f"successor VM result mismatch: expected {SUCCESSOR_EXPECTED_RESULT}, "
                    f"got {result_value}"
                )
            steps_match = re.search(r"\bsteps=(\d+)\b", run_result["stdout"])
            bytecode_bytes = bytecode_path.read_bytes()
            if not bytecode_bytes.startswith(successor.MAGIC):
                raise DrillError("successor bytecode artifact is missing the AUXSUCC magic")
            classification = artifacts.classify_artifact(
                bytecode_bytes, label="successor_program.succbc"
            )
            if classification["format"] != "raw":
                raise DrillError(
                    "successor bytecode artifact must classify as raw bytecode data, "
                    f"got {classification['format']!r}"
                )
            if classification["signed"]:
                raise DrillError("successor bytecode artifact unexpectedly signed")
            builds.append(
                {
                    "label": label,
                    "build_command": build_result["command"],
                    "run_command": run_result["command"],
                    "source_sha256": source_sha,
                    "artifact_sha256": trust_chain.sha256_bytes(bytecode_bytes),
                    "artifact_size_bytes": len(bytecode_bytes),
                    "classification": classification,
                    "vm_result": result_value,
                    "vm_steps": int(steps_match.group(1)) if steps_match else None,
                    "expected_result": SUCCESSOR_EXPECTED_RESULT,
                    "log_file": build_log.relative_to(out_dir).as_posix(),
                    "log_sha256": trust_chain.sha256_file(build_log),
                    "run_log_file": run_log.relative_to(out_dir).as_posix(),
                    "run_log_sha256": trust_chain.sha256_file(run_log),
                }
            )
    if builds[0]["artifact_sha256"] != builds[1]["artifact_sha256"]:
        raise DrillError(
            "successor seed bytecode differs across independent builds: "
            f"{builds[0]['artifact_sha256']} != {builds[1]['artifact_sha256']}"
        )
    comparison = artifacts.compare_artifact_dirs(
        out_dir / "artifacts" / "successor-alpha",
        out_dir / "artifacts" / "successor-beta",
    )
    artifacts.enforce_artifact_contract(comparison, require_unsigned=True, require_no_uuid=True)
    return {
        "status": "pass",
        "source": SUCCESSOR_EXAMPLE_RELATIVE,
        "source_sha256": source_sha,
        "expected_result": SUCCESSOR_EXPECTED_RESULT,
        "byte_identical": True,
        "unsigned": True,
        "builds": builds,
        "comparison": comparison,
        "language_scope": (
            "Integer-only successor seed language with functions, recursion, local variables, "
            "assignment, if/else, while, arithmetic/comparison/logical expressions, compiled to "
            "canonical bytecode executed by a bounded Python stdlib VM. Not a self-hosting Rust/Cargo "
            "compiler and has no AuxOS image backend."
        ),
    }


def _git_revision(repo_root: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if result.returncode != 0:
        return None
    revision = result.stdout.strip()
    return revision or None


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    policy_path = repo_root / POLICY_RELATIVE
    pins_path = repo_root / PINS_RELATIVE
    trusted_host_path = repo_root / TRUSTED_HOST_RELATIVE

    gate = run_pinned_gate(repo_root, out_dir)
    manifest = trust_chain.capture_manifest(repo_root, policy_path, pins_path)
    trust_summary = trust_chain.validate_manifest(
        manifest, repo_root, policy_path, pins_path, trusted_host_path
    )
    write_json(out_dir / "trust-chain.json", manifest)
    pins = json.loads(pins_path.read_text(encoding="utf-8"))
    host_result = build_fixture_twice(repo_root, pins, manifest, out_dir)
    successor_result = verify_successor_seed(repo_root, out_dir)

    host_comparison = host_result["comparison"]
    successor_comparison = successor_result["comparison"]
    checks = {
        "trust_chain": trust_summary["status"] == "pass",
        "dependency_cache": bool(manifest["dependency_cache"]["offline"])
        and bool(manifest["dependency_cache"]["config_offline"])
        and not bool(manifest["dependency_cache"]["network_required"])
        and manifest["dependency_cache"]["external_package_count"] == 0,
        "native_build_commands": len(manifest["native_build_commands"]) > 0,
        "host_repro_build": host_result["status"] == "pass"
        and bool(host_comparison["byte_identical"]),
        "artifact_compare": bool(host_comparison["byte_identical"])
        and bool(successor_comparison["byte_identical"]),
        "unsigned_artifacts": bool(host_comparison["all_unsigned"])
        and bool(host_comparison["no_macho_uuid"])
        and bool(successor_comparison["all_unsigned"]),
        "successor_compiler_seed": successor_result["status"] == "pass"
        and bool(successor_result["byte_identical"]),
    }
    if not all(checks.values()):
        raise DrillError(f"bootstrap drill check failed: {checks}")
    marker = format_drill_marker(checks, tool_count=trust_summary["tool_count"])
    report = {
        "task": "COMPILER",
        "status": "partial",
        "acceptance_complete": False,
        "drill_marker": marker,
        "checks": checks,
        "revision": _git_revision(repo_root),
        "host": manifest["host"],
        "pinned_gate": gate,
        "trust_chain": {
            "status": "pass",
            "manifest_file": "trust-chain.json",
            "chain_digest": trust_summary["chain_digest"],
            "tool_count": trust_summary["tool_count"],
            "pinned_tools": trust_summary["pinned_tools"],
            "policy_sha256": trust_summary["policy_sha256"],
            "trusted_host_sha256": trust_summary["trusted_host_sha256"],
            "pins_sha256": trust_summary["pins_sha256"],
            "tools": {
                role: {
                    "path": record["path"],
                    "sha256": record["sha256"],
                    "size_bytes": record["size_bytes"],
                    "version": record["version"],
                    "identity": record["identity"],
                }
                for role, record in manifest["tools"].items()
            },
            "build_environment": manifest["build_environment"],
            "rustflags_template": manifest["rustflags_template"],
            "dependency_cache": manifest["dependency_cache"],
            "native_build_commands": manifest["native_build_commands"],
        },
        "host_rebuild": host_result,
        "successor_seed": successor_result,
        "self_host": {
            "status": "blocked",
            "successor_self_host": False,
            "auxos_rebuild_by_successor": False,
            "guest_or_host_service_required_for_auxos_build": True,
            "not_claimed": [
                "successor compiler is self-hosting",
                "AuxOS rebuilt without a guest or host service",
                "native AuxOS-hosted rustc/Cargo/linker/debugger/source-control/dependency cache",
                "working successor compiler capable of building rustc/Cargo/AuxOS targets",
            ],
            "missing": [dict(item) for item in SELF_HOST_BLOCKERS],
        },
    }
    write_json(out_dir / "report.json", report)
    print(marker)
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    policy_path = repo_root / POLICY_RELATIVE
    pins_path = repo_root / PINS_RELATIVE
    trusted_host_path = repo_root / TRUSTED_HOST_RELATIVE
    manifest = trust_chain.capture_manifest(repo_root, policy_path, pins_path)
    write_json(out_dir / "trust-chain.json", manifest)
    if trusted_host_path.is_file():
        summary = trust_chain.validate_manifest(
            manifest, repo_root, policy_path, pins_path, trusted_host_path
        )
        print(
            "TRUST_CHAIN status=pass "
            f"chain_digest={summary['chain_digest']} "
            f"pinned_host_tools={summary['tool_count']} "
            f"manifest={out_dir / 'trust-chain.json'}"
        )
    else:
        print(
            "TRUST_CHAIN status=recorded "
            f"chain_digest={manifest['chain_digest']} "
            f"tools={len(manifest['tools'])} "
            "trusted_host=missing"
        )
    return 0


def cmd_pin_host(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    policy_path = repo_root / POLICY_RELATIVE
    pins_path = repo_root / PINS_RELATIVE
    manifest = trust_chain.capture_manifest(repo_root, policy_path, pins_path)
    trusted = trust_chain.build_trusted_host(manifest)
    trust_chain.validate_trusted_host_schema(trusted)
    output_path = Path(args.output)
    if not output_path.is_absolute():
        output_path = repo_root / output_path
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(trusted, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = trust_chain.validate_manifest(
        manifest, repo_root, policy_path, pins_path, output_path
    )
    print(
        "TRUSTED_HOST status=pinned "
        f"path={output_path} sha256={trust_chain.sha256_file(output_path)} "
        f"tools={summary['tool_count']} chain_digest={summary['chain_digest']}"
    )
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    left = Path(args.left)
    right = Path(args.right)
    report = artifacts.compare_artifact_dirs(left, right)
    artifacts.enforce_artifact_contract(
        report,
        require_unsigned=not args.allow_signed,
        require_no_uuid=not args.allow_uuid,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify", help="Run the complete partial bootstrap drill")
    verify.add_argument("--repo-root", default=str(REPO_ROOT))
    verify.add_argument(
        "--out-dir", default=str(REPO_ROOT / "target" / "verify-out" / "COMPILER")
    )
    verify.set_defaults(func=cmd_verify)

    record = sub.add_parser("record", help="Capture and validate the host trust-chain manifest")
    record.add_argument("--repo-root", default=str(REPO_ROOT))
    record.add_argument(
        "--out-dir", default=str(REPO_ROOT / "target" / "verify-out" / "COMPILER")
    )
    record.set_defaults(func=cmd_record)

    pin_host = sub.add_parser(
        "pin-host", help="Capture the current host tools and write trusted_host.json (owner action)"
    )
    pin_host.add_argument("--repo-root", default=str(REPO_ROOT))
    pin_host.add_argument("--output", default=TRUSTED_HOST_RELATIVE)
    pin_host.set_defaults(func=cmd_pin_host)

    compare = sub.add_parser("compare", help="Compare two artifact directories byte-for-byte")
    compare.add_argument("--left", required=True)
    compare.add_argument("--right", required=True)
    compare.add_argument("--allow-signed", action="store_true")
    compare.add_argument("--allow-uuid", action="store_true")
    compare.set_defaults(func=cmd_compare)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (
        DrillError,
        trust_chain.TrustChainError,
        artifacts.ArtifactError,
        successor.SuccessorError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
