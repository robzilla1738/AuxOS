#!/usr/bin/env python3
"""AuxOS Release 0 Gate G0 integration harness.

This harness integrates the First light checks on the merged image and emits an explicit
pass/fail/blocked/incomplete matrix. It:

* reruns existing Release 0 verifiers (``verify-task`` and ``verify-block`` by default, or
  ``verify-r0`` for every Release 0 task verifier with ``--release0-scope full``),
* builds the pinned SURFACE native grant-inspector image with the existing boot harness and
  runs ``--cold-boots`` consecutive cold QEMU boots, checking deterministic serial output
  and exit codes,
* validates the SURFACE host semantic fixture and native grant revocation demonstration,
* runs the existing CAPS and IPC 10,000-history differential model tests against
  ``spec/authority``,
* reports physical METAL serial evidence as BLOCKED unless validated evidence is supplied.

Missing physical METAL serial evidence is genuinely blocked in this environment (no
physical board attached). A cold-boot subset smaller than 100 is always reported as
incomplete; the marker never claims 100 boots or a physical pass unless actually observed.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
sys.path.insert(0, str(SCRIPT_DIR))

import gate  # noqa: E402

MODEL_TESTS = (
    (
        "caps",
        "auxos-kernel-caps",
        "caps_seeded_corpus_10000_histories_zero_disagreements_and_zero_post_revoke",
    ),
    (
        "ipc",
        "auxos-kernel-ipc",
        "seeded_corpus_10000_histories_zero_disagreements",
    ),
)

SURFACE_BUILD_COMMANDS = [
    "runtime/auxos/tools/build_port.py --bin auxos-surface-inspector (offline staged Rune CPU target)",
    "cargo +stable build -p auxos-uefi-loader --target x86_64-unknown-uefi --release --offline --locked",
    (
        "cargo +nightly build -p auxos-boot-kernel --features surface-runtime "
        "-Z build-std=core,compiler_builtins -Z build-std-features=compiler-builtins-mem "
        "--target x86_64-unknown-none --release --offline --locked"
    ),
    "cargo +stable run --manifest-path ui/host/Cargo.toml --offline --locked --bin export_fixture",
    "boot/qemu/run_boot_test.py::boot_qemu (cold ESP per boot, pinned QEMU/machine/firmware)",
]


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def host_cargo_env(
    pins: dict[str, Any],
    work_root: Path,
    rune_dir: Path,
) -> tuple[dict[str, str], list[str], str]:
    env = gate.base_cargo_env(pins)
    vendor_env = os.environ.get("AUXOS_VENDOR_DIR", "").strip()
    if vendor_env:
        vendor_dir = Path(vendor_env).expanduser().resolve()
        if not vendor_dir.is_dir():
            raise gate.GateError(f"AUXOS_VENDOR_DIR is not an existing directory: {vendor_dir}")
        config_path = next(
            (
                candidate
                for candidate in (vendor_dir / "config.toml", vendor_dir / ".cargo" / "config.toml")
                if candidate.is_file()
            ),
            None,
        )
        if config_path is None:
            raise gate.GateError(
                "AUXOS_VENDOR_DIR missing Cargo vendor config "
                f"(expected config.toml or .cargo/config.toml): {vendor_dir}"
            )
        empty_cargo_home = work_root / "empty-cargo-home"
        empty_cargo_home.mkdir(parents=True, exist_ok=True)
        env["CARGO_HOME"] = str(empty_cargo_home)
        return env, ["--config", str(config_path)], "vendored_external"
    if (rune_dir / "vendor").is_dir() and (rune_dir / ".cargo" / "config.toml").is_file():
        empty_cargo_home = work_root / "empty-cargo-home"
        empty_cargo_home.mkdir(parents=True, exist_ok=True)
        env["CARGO_HOME"] = str(empty_cargo_home)
        return env, [], "vendored"
    return env, [], "host_cargo_home_cache_transitional"


def run_verify_subcommand(
    subcommand: str,
    out_subdir: Path,
    repo_root: Path,
    pins_path: Path,
    env: dict[str, str],
    logs_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any] | None, Path]:
    log_path = logs_dir / f"g0-{subcommand}.log"
    cmd = [
        sys.executable,
        "-B",
        str(repo_root / "build" / "verify.py"),
        subcommand,
        "--pins",
        str(pins_path),
        "--out-dir",
        str(out_subdir),
    ]
    result = gate.run_command(cmd, repo_root, env, log_path, f"G0 {subcommand}")
    report_path = out_subdir / "report.json"
    payload: dict[str, Any] | None = None
    if report_path.is_file():
        try:
            loaded = json.loads(report_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                payload = loaded
        except (OSError, json.JSONDecodeError):
            payload = None
    return result, payload, report_path


def _verify_row(
    check_id: str,
    subcommand: str,
    result: dict[str, Any],
    payload: dict[str, Any] | None,
    report_path: Path,
    out_dir: Path,
    *,
    required_marker: str | None = None,
) -> dict[str, Any]:
    evidence: dict[str, Any] = {
        "subcommand": subcommand,
        "exit_code": result["exit_code"],
        "log_file": f"logs/{result['log_file']}",
        "log_sha256": result["log_sha256"],
    }
    if result.get("error"):
        evidence["error"] = result["error"]
    if report_path.is_file():
        evidence["report"] = report_path.relative_to(out_dir).as_posix()
        evidence["report_sha256"] = gate.sha256_file(report_path)

    problems: list[str] = []
    if result["exit_code"] != 0:
        problems.append(
            f"{subcommand} exited {result['exit_code']}"
            + (f" ({result['error']})" if result.get("error") else "")
        )
    if payload is None:
        problems.append(f"{subcommand} did not produce a parsed report.json")
    elif payload.get("status") != "passed":
        problems.append(f"{subcommand} report status is {payload.get('status')!r}")
    marker = None
    if required_marker is not None and payload is not None:
        artifacts = payload.get("artifacts")
        marker = artifacts.get("crash_drill_marker") if isinstance(artifacts, dict) else None
        evidence["required_marker"] = required_marker
        evidence["observed_marker"] = marker
        if marker != required_marker:
            problems.append(f"{subcommand} report missing marker {required_marker!r}")

    if problems:
        return gate.make_row(check_id, gate.FAIL, "; ".join(problems), evidence=evidence)
    steps = payload.get("steps") if isinstance(payload, dict) else None
    step_count = len(steps) if isinstance(steps, list) else 0
    return gate.make_row(
        check_id,
        gate.PASS,
        (
            f"{subcommand} passed on merged image "
            f"({step_count} logged steps, clean_inputs={payload.get('clean_inputs') if payload else None})"
        ),
        evidence=evidence,
    )


def run_targeted_release0(
    repo_root: Path,
    pins_path: Path,
    out_dir: Path,
    env: dict[str, str],
    logs_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    checks_root = out_dir / "checks"
    log("[g0] running existing verify-task verifier")
    task_result, task_payload, task_report = run_verify_subcommand(
        "verify-task", checks_root / "verify-task", repo_root, pins_path, env, logs_dir
    )
    task_row = _verify_row(
        "release0_task_contract",
        "verify-task",
        task_result,
        task_payload,
        task_report,
        out_dir,
    )

    log("[g0] running existing verify-block verifier")
    block_result, block_payload, block_report = run_verify_subcommand(
        "verify-block", checks_root / "verify-block", repo_root, pins_path, env, logs_dir
    )
    block_row = _verify_row(
        "release0_block_service",
        "verify-block",
        block_result,
        block_payload,
        block_report,
        out_dir,
        required_marker="BLOCK_RECOVERY_DRILL status=pass",
    )

    full_row = gate.make_row(
        "release0_full_suite",
        gate.INCOMPLETE,
        (
            "full Release 0 suite not requested (--release0-scope targeted); "
            "rerun with --release0-scope full to execute build/verify.py verify-r0 "
            "across every Release 0 task verifier"
        ),
        evidence={"targeted_verifiers": ["verify-task", "verify-block"]},
    )
    return task_row, block_row, full_row


def run_full_release0(
    repo_root: Path,
    pins_path: Path,
    out_dir: Path,
    env: dict[str, str],
    logs_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    log("[g0] running existing verify-r0 full Release 0 suite")
    out_subdir = out_dir / "release0"
    result, payload, report_path = run_verify_subcommand(
        "verify-r0", out_subdir, repo_root, pins_path, env, logs_dir
    )
    tasks = payload.get("tasks") if isinstance(payload, dict) else None
    if not isinstance(tasks, dict):
        tasks = {}
    passed_tasks = sorted(
        task_id
        for task_id, summary in tasks.items()
        if isinstance(summary, dict) and summary.get("status") == "passed"
    )
    failed_tasks = sorted(task_id for task_id in tasks if task_id not in passed_tasks)
    report_ref: dict[str, Any] = {
        "log_file": f"logs/{result['log_file']}",
        "log_sha256": result["log_sha256"],
        "exit_code": result["exit_code"],
    }
    if report_path.is_file():
        report_ref["report"] = report_path.relative_to(out_dir).as_posix()
        report_ref["report_sha256"] = gate.sha256_file(report_path)

    suite_ok = (
        result["exit_code"] == 0
        and isinstance(payload, dict)
        and payload.get("status") == "passed"
        and bool(tasks)
        and not failed_tasks
    )
    if suite_ok:
        suite_row = gate.make_row(
            "release0_full_suite",
            gate.PASS,
            f"verify-r0 passed all {len(passed_tasks)} Release 0 task verifiers on merged image",
            evidence={**report_ref, "tasks_passed": len(passed_tasks)},
            counts={"tasks_total": len(tasks), "tasks_passed": len(passed_tasks)},
        )
    else:
        detail = (
            f"verify-r0 failed (exit={result['exit_code']}, tasks_passed={len(passed_tasks)}, "
            f"tasks_failed={len(failed_tasks)})"
        )
        if result.get("error"):
            detail += f": {result['error']}"
        suite_row = gate.make_row(
            "release0_full_suite",
            gate.FAIL,
            detail,
            evidence={
                **report_ref,
                "tasks_passed": passed_tasks,
                "tasks_failed": failed_tasks,
            },
            counts={"tasks_total": len(tasks), "tasks_passed": len(passed_tasks)},
        )

    def task_row_for(check_id: str, task_id: str) -> dict[str, Any]:
        summary = tasks.get(task_id)
        ok = (
            suite_ok
            and isinstance(summary, dict)
            and summary.get("status") == "passed"
        )
        evidence = {
            "source": "verify-r0",
            "report": report_ref.get("report"),
            "report_sha256": report_ref.get("report_sha256"),
            "task_summary": summary,
        }
        detail = (
            f"verify-r0 reported {task_id} passed on merged image"
            if ok
            else f"verify-r0 did not report a passing {task_id} task"
        )
        return gate.make_row(check_id, gate.PASS if ok else gate.FAIL, detail, evidence=evidence)

    return (
        task_row_for("release0_task_contract", "TASK"),
        task_row_for("release0_block_service", "BLOCK"),
        suite_row,
    )


def run_model_histories_check(
    repo_root: Path,
    pins: dict[str, Any],
    work_root: Path,
    logs_dir: Path,
    env: dict[str, str],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    try:
        bounds_sha, metadata = gate.load_model_bounds(repo_root)
    except Exception as exc:  # noqa: BLE001 - every failure becomes a matrix row
        row = gate.build_model_row(ok=False, detail=f"published model corpus invalid: {exc}", errors=[str(exc)])
        return row, row["counts"], {}

    log("[g0] running existing CAPS/IPC 10,000-history differential model tests")
    stable = pins["rust_host"]["toolchain"]
    target_dir = work_root / "model-target"
    evidence: dict[str, Any] = {
        "bounds_file": "spec/authority/fixtures/bounds.json",
        "bounds_sha256": bounds_sha,
        "seed_start": metadata.get("seed_start"),
        "seed_count": metadata.get("seed_count"),
        "steps_per_history": metadata.get("steps_per_history"),
        "total_transitions": metadata.get("total_transitions"),
        "corpus_digest_fnv1a64": metadata.get("corpus_digest_fnv1a64"),
        "models": {},
    }
    errors: list[str] = []
    for key, package, expected_test in MODEL_TESTS:
        cmd = [
            "cargo",
            f"+{stable}",
            "test",
            "--manifest-path",
            str(repo_root / "Cargo.toml"),
            "-p",
            package,
            "--test",
            "model_agreement",
            "--offline",
            "--locked",
            "--target-dir",
            str(target_dir),
        ]
        result = gate.run_command(
            cmd,
            repo_root,
            env,
            logs_dir / f"g0-model-{key}.log",
            f"G0 model_agreement {package}",
        )
        ok, message = gate.parse_model_test_log(
            result["stdout"], result["stderr"], expected_test
        )
        if result["exit_code"] != 0 or result.get("error"):
            ok = False
            message = (
                f"exit={result['exit_code']}"
                + (f" error={result['error']}" if result.get("error") else "")
                + f"; {message}"
            )
        evidence["models"][key] = {
            "package": package,
            "expected_test": expected_test,
            "passed": ok,
            "detail": message,
            "exit_code": result["exit_code"],
            "log_file": f"logs/{result['log_file']}",
            "log_sha256": result["log_sha256"],
        }
        if not ok:
            errors.append(f"{key}: {message}")

    ok = not errors
    if ok:
        detail = (
            "CAPS and IPC differential tests passed over the published 10,000-history corpus "
            f"({gate.MODEL_TRANSITIONS_REQUIRED} transitions/model, "
            f"digest {gate.MODEL_CORPUS_DIGEST_REQUIRED}, zero disagreements)"
        )
    else:
        detail = "; ".join(errors)
    row = gate.build_model_row(ok=ok, detail=detail, evidence=evidence, errors=errors)
    return row, row["counts"], metadata


def surface_failure_result(
    *,
    requested: int,
    message: str,
    tested: int = 0,
    passed: int = 0,
    deterministic: bool = False,
    artifacts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cold_row = gate.build_cold_boots_row(
        requested=requested,
        tested=tested,
        passed=passed,
        deterministic=deterministic,
        error=message,
    )
    surface_row = gate.build_surface_row(
        False,
        f"native Rune grant demonstration not validated: {message}",
        evidence={"error": message},
    )
    boot_counts = {
        "requested": requested,
        "tested": tested,
        "passed": passed,
        "required": gate.COLD_BOOT_REQUIREMENT,
        "deterministic": bool(deterministic),
    }
    return {
        "surface_row": surface_row,
        "cold_boots_row": cold_row,
        "boot_counts": boot_counts,
        "artifacts_part": artifacts or {},
        "environment": "qemu-emulated-x86_64",
    }


def run_surface_and_cold_boots(
    *,
    requested: int,
    repo_root: Path,
    pins: dict[str, Any],
    pins_path: Path,
    out_dir: Path,
    work_root: Path,
    logs_dir: Path,
) -> dict[str, Any]:
    try:
        sys.path.insert(0, str(repo_root / "boot" / "qemu"))
        import run_boot_test as boot_harness  # type: ignore  # noqa: PLC0415
        import run_surface_test as surface_harness  # type: ignore  # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        return surface_failure_result(requested=requested, message=f"boot harness import failed: {exc}")

    machine_path = repo_root / "boot" / "qemu" / "machine.json"
    try:
        machine = json.loads(machine_path.read_text(encoding="utf-8"))
        boot_harness.verify_pinned_firmware(machine)
    except Exception as exc:  # noqa: BLE001
        return surface_failure_result(
            requested=requested,
            message=f"pinned QEMU/firmware prerequisite failed: {exc}",
        )
    environment = (
        f"qemu-emulated-x86_64 ({machine.get('name')}, QEMU {machine.get('qemu_version')})"
    )

    host_dir = repo_root / "ui" / "host"
    host_export = work_root / "host-export"
    try:
        host_env, extra_args, dependency_isolation = host_cargo_env(pins, work_root, host_dir)
        stable = pins["rust_host"]["toolchain"]
        host_cmd = [
            "cargo",
            f"+{stable}",
            "run",
            *extra_args,
            "--manifest-path",
            str(host_dir / "Cargo.toml"),
            "--offline",
            "--locked",
            "--target-dir",
            str(work_root / "rune-target"),
            "--bin",
            "export_fixture",
            "--",
            "--out",
            str(host_export),
        ]
        log("[g0] exporting host semantic fixture from ui/host")
        host_result = gate.run_command(
            host_cmd,
            host_dir,
            host_env,
            logs_dir / "g0-host-export.log",
            "G0 host fixture export",
        )
    except Exception as exc:  # noqa: BLE001
        return surface_failure_result(requested=requested, message=f"host fixture export setup failed: {exc}")

    if host_result["exit_code"] != 0:
        detail = (
            f"host fixture export failed (exit={host_result['exit_code']}"
            + (f", error={host_result['error']}" if host_result.get("error") else "")
            + ")"
        )
        return surface_failure_result(requested=requested, message=detail)
    missing_fixture = [
        name
        for name in ("semantic_tree.json", "keyboard_script.json")
        if not (host_export / name).is_file()
    ]
    if missing_fixture:
        return surface_failure_result(
            requested=requested,
            message=f"host fixture export missing {', '.join(missing_fixture)}",
        )
    host_hashes = {
        "semantic_tree_sha256": gate.sha256_file(host_export / "semantic_tree.json"),
        "keyboard_script_sha256": gate.sha256_file(host_export / "keyboard_script.json"),
        "dependency_isolation": dependency_isolation,
    }
    build_recipe: dict[str, Any] = {
        "pins_manifest": "build/pins.lock.json",
        "pins_sha256": gate.sha256_file(pins_path),
        "source_date_epoch": pins.get("reproducibility", {}).get("source_date_epoch"),
        "dependency_isolation": dependency_isolation,
        "commands": list(SURFACE_BUILD_COMMANDS),
    }
    artifacts_part: dict[str, Any] = {
        "build_recipe": build_recipe,
        "host_fixture": host_hashes,
    }

    log("[g0] building pinned SURFACE native Rune image (offline, isolated target)")
    surface_target = work_root / "surface-target"
    try:
        build_artifacts = surface_harness.build_artifacts(surface_target, logs_dir)
        build_report = json.loads(
            Path(build_artifacts["build_report"]).read_text(encoding="utf-8")
        )
        audit = surface_harness.symbol_audit(build_artifacts["user_elf"])
        loader_sha = boot_harness.sha256_file(build_artifacts["loader"])
        kernel_sha = boot_harness.sha256_file(build_artifacts["kernel"])
        kernel_span, loaded_sha = boot_harness.inspect_kernel_elf(build_artifacts["kernel"])
        user_sha = boot_harness.sha256_file(build_artifacts["user_elf"])
    except Exception as exc:  # noqa: BLE001
        return surface_failure_result(
            requested=requested,
            message=f"SURFACE artifact build/audit failed: {exc}",
            artifacts=artifacts_part,
        )

    build_recipe.update(
        {
            "rune_revision": build_report.get("rune_revision"),
            "rune_tree_sha256": build_report.get("rune_tree_sha256"),
            "bytemuck_version": build_report.get("bytemuck_version"),
            "bytemuck_tree_sha256": build_report.get("bytemuck_tree_sha256"),
        }
    )
    artifacts_part["image"] = {
        "prod_loader_sha256": loader_sha,
        "prod_kernel_sha256": kernel_sha,
        "prod_kernel_loaded_sha256": loaded_sha,
        "surface_user_elf_sha256": user_sha,
        "surface_kernel_text_span": [kernel_span[0], kernel_span[1]],
        "surface_user_entry": audit.get("elf_entry"),
    }

    boots_dir = out_dir / "boots"
    boots_dir.mkdir(parents=True, exist_ok=True)
    for stale in boots_dir.glob("boot-*.auxos.log"):
        stale.unlink()

    tested = 0
    passed = 0
    deterministic = True
    error: str | None = None
    first_lines: list[str] | None = None
    first_digest: str | None = None
    first_parsed: dict[str, Any] | None = None
    per_boot: list[dict[str, Any]] = []
    expected_exit = machine["debug_exit"]["exit_codes"]["ok"]

    for index in range(1, requested + 1):
        tested = index
        try:
            run = boot_harness.boot_qemu(
                machine, build_artifacts["loader"], build_artifacts["kernel"]
            )
        except Exception as exc:  # noqa: BLE001
            error = f"cold boot {index}/{requested} failed to run: {exc}"
            break
        raw_log = logs_dir / f"boot-{index:03d}-raw.log"
        raw_body = run.raw_serial
        if run.stderr:
            raw_body += "\n--- stderr ---\n" + run.stderr
        raw_log.write_text(raw_body, encoding="utf-8")

        if run.exit_code != expected_exit:
            error = (
                f"cold boot {index}/{requested} exited {run.exit_code}, "
                f"expected {expected_exit}"
            )
            break
        try:
            parsed = surface_harness.verify_surface_boot(run, machine, host_export)
        except Exception as exc:  # noqa: BLE001
            error = f"cold boot {index}/{requested} SURFACE verification failed: {exc}"
            break

        normalized_lines = gate.normalize_auxos_trace(run.auxos_lines)
        trace_text = "\n".join(normalized_lines) + "\n"
        digest = gate.sha256_bytes(trace_text.encode("utf-8"))
        trace_rel = f"boots/boot-{index:03d}.auxos.log"
        (out_dir / trace_rel).write_text(trace_text, encoding="utf-8")
        if first_lines is None:
            first_lines = list(normalized_lines)
            first_digest = digest
            first_parsed = parsed
        elif normalized_lines != first_lines or digest != first_digest:
            deterministic = False
            error = (
                f"cold boot {index}/{requested} normalized AUXOS_* serial output "
                "differs from boot 1"
            )
            break
        passed = index
        per_boot.append(
            {
                "index": index,
                "exit_code": run.exit_code,
                "auxos_line_count": len(run.auxos_lines),
                "trace_file": trace_rel,
                "trace_sha256": digest,
                "surface_record_count": len(parsed["surface_lines"]),
                "peer_record_count": len(parsed["peer_lines"]),
                "granted_frame_sha256": parsed["granted_frame_sha256"],
                "revoked_frame_sha256": parsed["revoked_frame_sha256"],
                "kernel_line": parsed["kernel_line"],
            }
        )
        log(
            f"[g0] cold boot {index}/{requested} passed "
            f"(exit={run.exit_code}, trace_sha256={digest[:12]}, lines={len(normalized_lines)})"
        )

    if error is not None:
        deterministic = False
    boot_counts = {
        "requested": requested,
        "tested": tested,
        "passed": passed,
        "required": gate.COLD_BOOT_REQUIREMENT,
        "deterministic": bool(deterministic),
    }
    cold_row = gate.build_cold_boots_row(
        requested=requested,
        tested=tested,
        passed=passed,
        deterministic=bool(deterministic),
        error=error,
    )

    surface_evidence: dict[str, Any] = {}
    if first_parsed is not None:
        surface_evidence = {
            "host_semantic_fixture": {
                "semantic_tree_sha256": host_hashes["semantic_tree_sha256"],
                "keyboard_script_sha256": host_hashes["keyboard_script_sha256"],
            },
            "snapshots_matched": len(first_parsed["snapshot_summaries"]),
            "steps_matched": len(first_parsed["step_summaries"]),
            "frame_hashes": first_parsed["frame_hashes"],
            "granted_frame_sha256": first_parsed["granted_frame_sha256"],
            "revoked_frame_sha256": first_parsed["revoked_frame_sha256"],
            "display": first_parsed["display_summary"],
            "input": first_parsed["input_summary"],
            "policy": first_parsed["policy_summary"],
            "revoke": first_parsed["revoke_summary"],
            "runtime": first_parsed["runtime_summary"],
            "peer_lines_after_revoke": first_parsed["peer_lines_after_revoke"],
            "kernel_line": first_parsed["kernel_line"],
            "symbol_audit": audit,
        }
        surface_ok, surface_problems = gate.validate_surface_evidence(surface_evidence)
        if surface_ok:
            surface_detail = (
                "native Rune grant inspector and unrelated peer matched the host semantic fixture "
                "(5 snapshots, 9 steps); keyboard input changed native frames; the revoked document "
                "read was denied while the unrelated counter stayed responsive; unprivileged runtime "
                "linked no host drawing service"
            )
        else:
            surface_detail = "; ".join(surface_problems)
        surface_row = gate.build_surface_row(
            surface_ok, surface_detail, evidence=surface_evidence
        )
    else:
        surface_row = gate.build_surface_row(
            False,
            f"native Rune grant demonstration not validated: {error or 'no cold boot completed'}",
            evidence={"error": error},
        )

    if first_digest is not None and first_lines is not None:
        artifacts_part["boot_trace"] = {
            "first_boot_sha256": first_digest,
            "first_boot_trace_file": per_boot[0]["trace_file"] if per_boot else None,
            "trace_files": [entry["trace_file"] for entry in per_boot],
            "per_boot": per_boot,
            "first_boot_auxos_lines": first_lines,
        }

    return {
        "surface_row": surface_row,
        "cold_boots_row": cold_row,
        "boot_counts": boot_counts,
        "artifacts_part": artifacts_part,
        "environment": environment,
    }


def collect_logs(logs_dir: Path, out_dir: Path) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    if logs_dir.is_dir():
        for path in sorted(p for p in logs_dir.rglob("*") if p.is_file()):
            entries.append(
                {
                    "file": path.relative_to(out_dir).as_posix(),
                    "sha256": gate.sha256_file(path),
                }
            )
    return entries


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cold-boots",
        "--boots",
        dest="cold_boots",
        type=int,
        default=gate.DEFAULT_COLD_BOOTS,
        help=(
            "number of consecutive cold QEMU VM boots to run "
            f"(default: {gate.DEFAULT_COLD_BOOTS}; {gate.COLD_BOOT_REQUIREMENT} required for Gate 0)"
        ),
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / gate.DEFAULT_OUT_DIR,
        help="isolated output directory for logs, boot traces and report.json",
    )
    parser.add_argument(
        "--pins",
        type=Path,
        default=REPO_ROOT / gate.DEFAULT_PINS,
        help="path to pins.lock.json",
    )
    parser.add_argument(
        "--release0-scope",
        choices=("targeted", "full"),
        default="targeted",
        help=(
            "targeted runs existing verify-task and verify-block; full invokes "
            "build/verify.py verify-r0 for all Release 0 task verifiers"
        ),
    )
    parser.add_argument(
        "--physical-serial-evidence",
        type=Path,
        default=None,
        help=(
            "optional JSON evidence captured from a physical METAL board; when omitted, "
            "physical serial evidence is reported BLOCKED"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if args.cold_boots < 1:
        parser.error("--cold-boots must be >= 1")

    repo_root = REPO_ROOT
    out_dir = args.out_dir.resolve()
    logs_dir = out_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    pins_path = args.pins.resolve()

    try:
        pins, pins_sha = gate.load_pins(pins_path)
        source_state = gate.git_source_state(repo_root)
    except gate.GateError as exc:
        print(f"AuxOS G0 gate setup failed: {exc}", file=sys.stderr)
        return 1
    env = gate.base_cargo_env(pins)
    log(
        f"[g0] Gate 0 integration harness starting: revision={source_state['revision']} "
        f"scope={args.release0_scope} cold_boots={args.cold_boots} "
        f"pins_sha256={pins_sha[:12]}"
    )

    try:
        with tempfile.TemporaryDirectory(prefix="auxos-g0-") as tmp:
            work_root = Path(tmp)

            if args.release0_scope == "full":
                task_row, block_row, full_row = run_full_release0(
                    repo_root, pins_path, out_dir, env, logs_dir
                )
            else:
                task_row, block_row, full_row = run_targeted_release0(
                    repo_root, pins_path, out_dir, env, logs_dir
                )

            try:
                model_row, model_counts, model_metadata = run_model_histories_check(
                    repo_root, pins, work_root, logs_dir, env
                )
            except Exception as exc:  # noqa: BLE001
                row = gate.build_model_row(
                    ok=False,
                    detail=f"model check harness error: {exc}",
                    errors=[str(exc)],
                )
                model_row, model_counts, model_metadata = row, row["counts"], {}

            try:
                boot_result = run_surface_and_cold_boots(
                    requested=args.cold_boots,
                    repo_root=repo_root,
                    pins=pins,
                    pins_path=pins_path,
                    out_dir=out_dir,
                    work_root=work_root,
                    logs_dir=logs_dir,
                )
            except Exception as exc:  # noqa: BLE001
                boot_result = surface_failure_result(
                    requested=args.cold_boots,
                    message=f"SURFACE/boot harness error: {exc}",
                )
    except Exception as exc:  # noqa: BLE001
        print(f"AuxOS G0 gate setup failed: {exc}", file=sys.stderr)
        return 1

    validation = gate.validate_physical_serial_evidence(
        args.physical_serial_evidence, repo_root
    )
    physical_row = gate.build_physical_row(validation)

    artifacts: dict[str, Any] = dict(boot_result.get("artifacts_part", {}))
    artifacts["model"] = {
        "authority_model": model_metadata.get("authority_model"),
        "authority_model_schema_version": model_metadata.get("authority_model_schema_version"),
        "corpus_digest_fnv1a64": model_metadata.get("corpus_digest_fnv1a64"),
        "kernel_models": list(gate.MODEL_KERNEL_MODELS),
    }
    artifacts["seeds"] = {
        "seed_start": model_metadata.get("seed_start"),
        "seed_count": model_metadata.get("seed_count"),
        "steps_per_history": model_metadata.get("steps_per_history"),
        "total_transitions": model_metadata.get("total_transitions"),
        "prng": model_metadata.get("prng"),
    }
    trace = artifacts.get("boot_trace")
    trace_files_exist = False
    if isinstance(trace, dict) and isinstance(trace.get("trace_files"), list):
        trace_files_exist = bool(trace["trace_files"]) and all(
            (out_dir / path).is_file() for path in trace["trace_files"]
        )
    evidence_row = gate.evaluate_evidence_bundle(
        artifacts, boot_trace_files_exist=trace_files_exist
    )

    checks = {
        "release0_task_contract": task_row,
        "release0_block_service": block_row,
        "release0_full_suite": full_row,
        "surface_grant_demo": boot_result["surface_row"],
        "cold_vm_boots": boot_result["cold_boots_row"],
        "model_histories_10000": model_row,
        "physical_metal_serial": physical_row,
        "gate0_evidence_bundle": evidence_row,
    }
    command = [sys.executable, str(Path(__file__).resolve()), *raw_argv]
    report = gate.assemble_gate_report(
        checks,
        boot_counts=boot_result["boot_counts"],
        model_counts=model_counts,
        command=command,
        revision=source_state["revision"],
        dirty_inputs=source_state["dirty_inputs"],
        environment=boot_result.get("environment", "qemu-emulated-x86_64"),
        artifacts=artifacts,
        logs=collect_logs(logs_dir, out_dir),
    )
    report_path = gate.write_report(out_dir, report)
    for line in gate.matrix_lines(report):
        log(line)
    log(f"[g0] wrote {report_path}")
    print(report["marker"])
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
