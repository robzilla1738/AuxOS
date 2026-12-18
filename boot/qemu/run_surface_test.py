#!/usr/bin/env python3
"""Cold-QEMU verification harness for the AuxOS SURFACE native grant inspector.

Builds the pinned Rune SURFACE userspace ELF offline via
`runtime/auxos/tools/build_port.py --bin auxos-surface-inspector`, builds the production
UEFI loader and a kernel embedding the ELF with `--features surface-runtime`, audits the
static ELF symbol table, and runs two cold QEMU UEFI boots. The boots must:
  - preserve every existing AUXOS_VM_* record,
  - execute the unprivileged grant inspector plus an unrelated peer process concurrently,
  - show double-buffered display handoff and acquire/release completion fences for 10 frames,
  - apply the 9-step keyboard/supervisor script through the scoped input endpoint,
  - deny the revoked document read while the counter stays responsive,
  - match every host semantic-tree snapshot and keyboard-script step hash,
  - show the unrelated peer continues after the revocation and exits cleanly,
  - reclaim all tasks/frames and emit the final AUXOS_SURFACE_KERNEL summary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import run_boot_test as boot_harness  # noqa: E402
import run_port_test as port_harness  # noqa: E402
import run_vm_test as vm_harness  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parent.parent
BUILD_PORT = REPO_ROOT / "runtime" / "auxos" / "tools" / "build_port.py"

REQUIRED_LINKED_CRATES = (
    "rune_text",
    "rune_text_fonts",
    "rune_text_raster",
    "rune_cpu_boot",
    "rune_core",
    "rune_paint",
    "rune_sha",
    "auxos_surface_platform",
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SEP = "\x1f"


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_checked(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    log_path: Path | None = None,
) -> None:
    result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(
            f"$ {' '.join(cmd)}\n\n--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}\n",
            encoding="utf-8",
        )
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


def parse_kv(line: str) -> dict[str, str]:
    return dict(token.split("=", 1) for token in line.split()[1:] if "=" in token)


def opt_field(value: object) -> str:
    return "-" if value is None else str(value)


def rect_field(rect: list[float]) -> str:
    return ",".join(f"{float(v):.1f}" for v in rect)


def host_header_hash(semantic: dict) -> str:
    projection = SEP.join(
        [
            "fixture",
            str(semantic["schema_version"]),
            semantic["fixture"],
            ",".join(f"{float(v):.1f}" for v in semantic["viewport"]),
            f"{float(semantic['scale']):.1f}",
            str(semantic["clock_step_ms"]),
            semantic["font_policy"],
            semantic["font_smoothing"],
        ]
    ) + "\n"
    return hashlib.sha256(projection.encode("utf-8")).hexdigest()


def host_snapshot_hashes(semantic: dict) -> list[tuple[str, str]]:
    hashes = []
    for snapshot in semantic["snapshots"]:
        protected = snapshot["protected_region"]
        lines = [
            SEP.join(
                [
                    "snapshot",
                    snapshot["checkpoint"],
                    str(snapshot["time_ms"]),
                    snapshot["grant_status"],
                    str(snapshot["counter"]),
                    snapshot["last_outcome"],
                    opt_field(snapshot["last_rejection"]),
                    opt_field(snapshot["focused_key"]),
                    ",".join(snapshot["declared_actions"]),
                    protected["key"],
                    rect_field(protected["rect"]),
                    "true" if protected["synthetic_input_allowed"] else "false",
                    "true" if protected["untrusted_overlap_allowed"] else "false",
                    str(len(snapshot["elements"])),
                ]
            )
            + "\n"
        ]
        for element in snapshot["elements"]:
            lines.append(
                SEP.join(
                    [
                        "element",
                        element["key"],
                        element["path"],
                        element["role"],
                        opt_field(element["label"]),
                        opt_field(element["accessible_name"]),
                        opt_field(element["text"]),
                        "true" if element["focusable"] else "false",
                        "true" if element["focused"] else "false",
                        opt_field(element["bound_action"]),
                        rect_field(element["rect"]),
                    ]
                )
                + "\n"
            )
        projection = "".join(lines)
        hashes.append(
            (snapshot["checkpoint"], hashlib.sha256(projection.encode("utf-8")).hexdigest())
        )
    return hashes


def host_step_hashes(script: dict) -> list[tuple[int, str, dict]]:
    results = []
    for step in script["steps"]:
        projection = (
            SEP.join(
                [
                    "step",
                    str(step["step"]),
                    str(step["time_ms"]),
                    step["event"],
                    step["provenance"],
                    opt_field(step["focused_before"]),
                    opt_field(step["focused_after"]),
                    step["grant_status"],
                    step["outcome"],
                    str(step["counter"]),
                ]
            )
            + "\n"
        )
        results.append(
            (step["step"], hashlib.sha256(projection.encode("utf-8")).hexdigest(), step)
        )
    return results


def symbol_audit(path: Path) -> dict:
    parsed = port_harness.parse_elf_symbols(path)
    defined = parsed["defined_symbols"]
    undefined = parsed["undefined_symbols"]
    counts = {
        crate: sum(1 for symbol in defined if crate in symbol)
        for crate in REQUIRED_LINKED_CRATES
    }
    counts["auxos_sys"] = sum(1 for symbol in defined if "auxos_sys" in symbol)
    counts["auxos_surface_main"] = sum(
        1 for symbol in defined if "auxos_surface_main" in symbol
    )
    forbidden = sorted(
        {
            symbol
            for symbol in defined + undefined
            if any(pattern in symbol.lower() for pattern in port_harness.FORBIDDEN_SYMBOL_PATTERNS)
        }
    )
    check(not undefined, f"SURFACE ELF has undefined symbols: {undefined[:20]}")
    check(not forbidden, f"SURFACE ELF contains forbidden host symbols: {forbidden[:20]}")
    missing = [crate for crate in REQUIRED_LINKED_CRATES if counts[crate] == 0]
    check(not missing, f"Required runtime crates missing from linked symbols: {missing}")
    check(counts["auxos_surface_main"] > 0, "auxos_surface_main symbol missing")
    check(counts["auxos_sys"] > 0, "auxos_sys syscall symbols missing")
    check(len(defined) >= 1000, f"Suspiciously few linked symbols: {len(defined)}")
    return {
        "elf_entry": f"0x{parsed['entry']:x}",
        "pt_load_segments": [
            {
                "vaddr": f"0x{seg['vaddr']:x}",
                "memsz": seg["memsz"],
                "flags": seg["flags"],
            }
            for seg in parsed["segments"]
            if seg["type"] == port_harness.PT_LOAD
        ],
        "static_binary": True,
        "dynamic_dependencies": [],
        "undefined_symbols": undefined,
        "undefined_symbol_count": len(undefined),
        "defined_symbol_count": len(defined),
        "linked_symbols_by_crate": counts,
        "forbidden_host_symbol_matches": forbidden,
        "host_drawing_service_linked": False,
    }


def build_artifacts(target_dir: Path, logs_dir: Path) -> dict:
    user_elf = target_dir / "auxos-surface-inspector"
    stage_dir = target_dir / "stage"
    stage_target = target_dir / "stage-target"
    build_report = target_dir / "surface-build-report.json"
    run_checked(
        [
            sys.executable,
            "-B",
            str(BUILD_PORT),
            "--bin",
            "auxos-surface-inspector",
            "--output",
            str(user_elf),
            "--work-dir",
            str(stage_dir),
            "--target-dir",
            str(stage_target),
            "--report",
            str(build_report),
        ],
        cwd=REPO_ROOT,
        log_path=logs_dir / "surface-build.log",
    )
    prod_target = target_dir / "prod"
    boot_dir = REPO_ROOT / "boot"
    run_checked(
        [
            "cargo",
            "+stable",
            "build",
            "-p",
            "auxos-uefi-loader",
            "--target",
            "x86_64-unknown-uefi",
            "--release",
            "--offline",
            "--locked",
            "--target-dir",
            str(prod_target),
        ],
        cwd=boot_dir,
        log_path=logs_dir / "surface-loader-build.log",
    )
    kernel_env = os.environ.copy()
    kernel_env["AUXOS_SURFACE_USER_ELF"] = str(user_elf)
    run_checked(
        [
            "cargo",
            "+nightly",
            "build",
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
            "--release",
            "--offline",
            "--locked",
            "--target-dir",
            str(prod_target),
        ],
        cwd=boot_dir,
        env=kernel_env,
        log_path=logs_dir / "surface-kernel-build.log",
    )
    return {
        "loader": prod_target / "x86_64-unknown-uefi/release/auxos-uefi-loader.efi",
        "kernel": prod_target / "x86_64-unknown-none/release/auxos-boot-kernel",
        "user_elf": user_elf,
        "build_report": build_report,
    }


def verify_surface_boot(run: boot_harness.BootRun, machine: dict, host_dir: Path) -> dict:
    expected_exit = machine["debug_exit"]["exit_codes"]["ok"]
    check(
        run.exit_code == expected_exit,
        f"Expected QEMU exit {expected_exit}, got {run.exit_code}\n"
        f"stdout:\n{run.raw_serial}\nstderr:\n{run.stderr}",
    )
    for prefix in ("AUXOS_PANIC", "AUXOS_VM_FAIL", "AUXOS_SURFACE_FAIL"):
        check(
            not any(line.startswith(prefix) for line in run.auxos_lines),
            f"Unexpected {prefix}:\n{run.raw_serial}",
        )
    check(
        "AUXOS_BOOT_READY status=ok" in run.auxos_lines,
        f"Missing AUXOS_BOOT_READY:\n{run.raw_serial}",
    )
    vm_lines = [line for line in run.auxos_lines if line.startswith("AUXOS_VM_")]
    check(
        vm_lines == vm_harness.EXPECTED_VM_LINES,
        "Existing VM records changed:\n"
        f"expected:\n{vm_harness.EXPECTED_VM_LINES}\nactual:\n{vm_lines}",
    )
    check(
        not any(line.startswith("AUXOS_PORT_") for line in run.auxos_lines),
        "SURFACE kernel unexpectedly emitted PORT records",
    )

    semantic = json.loads((host_dir / "semantic_tree.json").read_text(encoding="utf-8"))
    script = json.loads((host_dir / "keyboard_script.json").read_text(encoding="utf-8"))

    fixture_lines = [l for l in run.auxos_lines if l.startswith("AUXOS_SURFACE_FIXTURE ")]
    check(len(fixture_lines) == 1, f"Expected one SURFACE_FIXTURE line: {fixture_lines}")
    fixture = parse_kv(fixture_lines[0])
    check(fixture.get("status") == "pass", f"Bad SURFACE_FIXTURE: {fixture}")
    check(fixture.get("schema") == str(semantic["schema_version"]), f"Schema mismatch: {fixture}")
    check(fixture.get("fixture") == semantic["fixture"], f"Fixture name mismatch: {fixture}")
    check(
        fixture.get("header_sha256") == host_header_hash(semantic),
        "Fixture header projection hash mismatch vs host semantic tree",
    )

    snapshots = [l for l in run.auxos_lines if l.startswith("AUXOS_SURFACE_SNAPSHOT ")]
    expected_snapshots = host_snapshot_hashes(semantic)
    check(
        len(snapshots) == len(expected_snapshots),
        f"Snapshot count mismatch: {len(snapshots)} != {len(expected_snapshots)}",
    )
    snapshot_summaries = []
    for line, (checkpoint, expected_hash) in zip(snapshots, expected_snapshots):
        kv = parse_kv(line)
        check(kv.get("checkpoint") == checkpoint, f"Snapshot checkpoint order mismatch: {kv}")
        check(
            kv.get("sha256") == expected_hash,
            f"Snapshot {checkpoint} semantic projection hash mismatch vs host fixture: "
            f"{kv.get('sha256')} != {expected_hash}",
        )
        check(kv.get("nodes") == str(len(semantic["snapshots"][0]["elements"])), f"Bad nodes: {kv}")
        snapshot_summaries.append(kv)

    script_lines = [l for l in run.auxos_lines if l.startswith("AUXOS_SURFACE_SCRIPT ")]
    expected_steps = host_step_hashes(script)
    check(
        len(script_lines) == len(expected_steps),
        f"Script step count mismatch: {len(script_lines)} != {len(expected_steps)}",
    )
    step_summaries = []
    for line, (step_number, expected_hash, expected) in zip(script_lines, expected_steps):
        kv = parse_kv(line)
        check(kv.get("step") == str(step_number), f"Step order mismatch: {kv}")
        check(kv.get("time_ms") == str(expected["time_ms"]), f"Step time mismatch: {kv}")
        check(kv.get("event") == expected["event"], f"Step event mismatch: {kv}")
        check(kv.get("provenance") == expected["provenance"], f"Step provenance mismatch: {kv}")
        check(
            kv.get("sha256") == expected_hash,
            f"Step {step_number} projection hash mismatch vs host keyboard script: "
            f"{kv.get('sha256')} != {expected_hash}",
        )
        step_summaries.append(kv)

    frame_lines = [l for l in run.auxos_lines if l.startswith("AUXOS_SURFACE_FRAME ")]
    check(len(frame_lines) == 10, f"Expected 10 rendered frames, got {len(frame_lines)}")
    frame_summaries = []
    frame_hashes = []
    for step_index, line in enumerate(frame_lines):
        kv = parse_kv(line)
        check(kv.get("step") == str(step_index), f"Frame step order mismatch: {kv}")
        check(kv.get("time_ms") == str(step_index * 16), f"Frame time mismatch: {kv}")
        check(kv.get("acquire_fence") == "1", f"Missing acquire fence evidence: {kv}")
        check(kv.get("release_fence") == "1", f"Missing release fence evidence: {kv}")
        check(kv.get("frame_seq") == str(step_index + 1), f"Bad frame sequence: {kv}")
        check(kv.get("generation") == str(step_index + 1), f"Bad surface generation: {kv}")
        check(kv.get("protected_untrusted_overlap") == "0", f"Untrusted overlap: {kv}")
        instances = int(kv.get("instances", "0"))
        glyphs = int(kv.get("glyphs", "0"))
        check(0 < instances <= 1024, f"Paint instance bound violated: {kv}")
        check(glyphs > 0, f"Frame has no text glyphs: {kv}")
        digest = kv.get("sha256", "")
        check(HEX64_RE.match(digest) is not None, f"Bad frame sha256: {kv}")
        if frame_hashes:
            check(
                digest != frame_hashes[-1],
                f"Keyboard/supervisor step {step_index} did not change the native frame",
            )
        frame_hashes.append(digest)
        frame_summaries.append(kv)
    check(
        frame_hashes[2] != frame_hashes[7],
        "Granted and revoked frames must differ",
    )

    def single_line(prefix: str) -> tuple[str, dict[str, str]]:
        matches = [l for l in run.auxos_lines if l.startswith(prefix)]
        check(len(matches) == 1, f"Expected one {prefix.strip()} line, got {matches}")
        return matches[0], parse_kv(matches[0])

    _, display = single_line("AUXOS_SURFACE_DISPLAY ")
    check(display.get("status") == "pass", f"Display summary not pass: {display}")
    for key, value in (
        ("width", "640"),
        ("height", "400"),
        ("bgra8", "1"),
        ("handoff", "1"),
        ("acquire_fence", "1"),
        ("release_fence", "1"),
        ("frames", "10"),
        ("changes", "9"),
        ("generations", "10"),
        ("double_buffer", "1"),
    ):
        check(display.get(key) == value, f"Display {key} mismatch: {display}")

    _, input_summary = single_line("AUXOS_SURFACE_INPUT ")
    check(input_summary.get("status") == "pass", f"Input summary not pass: {input_summary}")
    for key, value in (
        ("endpoint", "1"),
        ("events", "9"),
        ("tab", "4"),
        ("enter", "4"),
        ("revoke", "1"),
        ("hardware", "1"),
        ("synthetic", "8"),
        ("queued", "0"),
    ):
        check(input_summary.get(key) == value, f"Input {key} mismatch: {input_summary}")

    _, policy = single_line("AUXOS_SURFACE_POLICY ")
    check(policy.get("status") == "pass", f"Policy summary not pass: {policy}")
    check(policy.get("protected_region") == "0.0,320.0,640.0,80.0", f"Protected rect: {policy}")
    check(policy.get("protected_untrusted_overlap") == "0", f"Protected overlap: {policy}")
    check(policy.get("synthetic_approval") == "rejected", f"Synthetic approval: {policy}")
    check(policy.get("undeclared_action") == "rejected", f"Undeclared action: {policy}")

    _, revoke = single_line("AUXOS_SURFACE_REVOKE ")
    check(revoke.get("status") == "pass", f"Revoke summary not pass: {revoke}")
    check(revoke.get("document_grant") == "REVOKED", f"Grant not revoked: {revoke}")
    check(revoke.get("reads_ok") == "1", f"Reads ok mismatch: {revoke}")
    check(revoke.get("reads_denied") == "1", f"Reads denied mismatch: {revoke}")
    check(revoke.get("outcome") == "AccessDenied", f"Denial outcome missing: {revoke}")
    check(revoke.get("counter") == "2", f"Counter not responsive: {revoke}")
    check(revoke.get("unrelated_counter_responsive") == "1", f"Counter responsive: {revoke}")

    _, runtime = single_line("AUXOS_SURFACE_RUNTIME status=pass ")
    check(runtime.get("status") == "pass", f"Runtime not pass: {runtime}")
    check(runtime.get("unprivileged") == "1", f"Runtime privilege: {runtime}")
    check(runtime.get("host_drawing_service") == "0", f"Host drawing service: {runtime}")
    check(runtime.get("native_rune_cpu") == "1", f"Native Rune CPU path: {runtime}")
    check(runtime.get("monotonic_ok") == "1", f"Monotonic clock regression: {runtime}")

    surface_lines = [
        l
        for l in run.auxos_lines
        if l.startswith("AUXOS_SURFACE_") and not l.startswith("AUXOS_SURFACE_PEER ")
    ]
    peer_lines = [l for l in run.auxos_lines if l.startswith("AUXOS_SURFACE_PEER ")]
    peer_statuses = [parse_kv(line).get("status") for line in peer_lines]
    check("start" in peer_statuses, f"Missing peer start: {peer_lines}")
    check("done" in peer_statuses, f"Missing peer done: {peer_lines}")
    check(peer_statuses.count("progress") >= 3, f"Too few peer progress lines: {peer_lines}")
    step5_index = run.auxos_lines.index(
        next(l for l in script_lines if parse_kv(l).get("step") == "5")
    )
    peer_after_revoke = [
        l for l in peer_lines if run.auxos_lines.index(l) > step5_index
    ]
    check(
        len(peer_after_revoke) >= 1,
        "Unrelated peer did not continue after inspector document revoke",
    )

    kernel_line = surface_lines[-1]
    check(
        kernel_line.startswith("AUXOS_SURFACE_KERNEL status=pass "),
        f"Final SURFACE line must be kernel summary: {kernel_line}",
    )
    kernel = parse_kv(kernel_line)
    check(kernel.get("peer_exit") == "0", f"Peer exit mismatch: {kernel}")
    check(kernel.get("inspector_exit") == "0", f"Inspector exit mismatch: {kernel}")
    check(kernel.get("frame_leak") == "0", f"Frame leak: {kernel}")
    check(kernel.get("preemptions") == "observed", f"No timer preemption evidence: {kernel}")
    check(kernel.get("inspector_pid") != kernel.get("peer_pid"), f"PID collision: {kernel}")

    return {
        "vm_lines": vm_lines,
        "snapshot_summaries": snapshot_summaries,
        "step_summaries": step_summaries,
        "frame_summaries": frame_summaries,
        "frame_hashes": frame_hashes,
        "granted_frame_sha256": frame_hashes[2],
        "revoked_frame_sha256": frame_hashes[7],
        "display_summary": display,
        "input_summary": input_summary,
        "policy_summary": policy,
        "revoke_summary": revoke,
        "runtime_summary": runtime,
        "peer_lines": peer_lines,
        "peer_lines_after_revoke": peer_after_revoke,
        "kernel_line": kernel_line,
        "kernel_summary": kernel,
        "surface_lines": surface_lines,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AuxOS Release 0 SURFACE verification.")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=Path("/tmp/auxos-surface-target"),
        help="Isolated Cargo build target directory",
    )
    parser.add_argument(
        "--host-fixture-dir",
        type=Path,
        required=True,
        help="Directory containing exported host semantic_tree.json and keyboard_script.json",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional path to write a structured JSON verification report",
    )
    args = parser.parse_args()

    for name in ("semantic_tree.json", "keyboard_script.json"):
        check(
            (args.host_fixture_dir / name).is_file(),
            f"Missing host semantic fixture file: {args.host_fixture_dir / name}",
        )
    machine = json.loads(boot_harness.MACHINE_JSON.read_text(encoding="utf-8"))
    boot_harness.verify_pinned_firmware(machine)
    args.target_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = args.target_dir / "logs"

    print("[1/5] Building pinned Rune SURFACE userspace ELF offline...")
    artifacts = build_artifacts(args.target_dir, logs_dir)
    build_report = json.loads(artifacts["build_report"].read_text(encoding="utf-8"))
    user_sha = boot_harness.sha256_file(artifacts["user_elf"])
    print(f"      SURFACE ELF sha256: {user_sha} (Rune rev {build_report['rune_revision']})")

    print("[2/5] Auditing linked runtime symbols and host drawing-service exclusion...")
    audit = symbol_audit(artifacts["user_elf"])
    print(
        f"      PASS ({audit['defined_symbol_count']} defined symbols, "
        "0 undefined, 0 forbidden host drawing symbols)"
    )

    loader_sha = boot_harness.sha256_file(artifacts["loader"])
    kernel_sha = boot_harness.sha256_file(artifacts["kernel"])
    kernel_span, loaded_sha = boot_harness.inspect_kernel_elf(artifacts["kernel"])
    print(f"      BOOTX64.EFI sha256: {loader_sha}")
    print(f"      KERNEL.ELF  sha256: {kernel_sha} (loaded {loaded_sha[:16]}...)")

    print("[3/5] Running cold QEMU boot #1 (native grant inspector + peer)...")
    start1 = time.monotonic()
    run1 = boot_harness.boot_qemu(machine, artifacts["loader"], artifacts["kernel"])
    elapsed1 = time.monotonic() - start1
    parsed1 = verify_surface_boot(run1, machine, args.host_fixture_dir)
    print(
        f"      PASS (exit={run1.exit_code}, {len(parsed1['surface_lines'])} SURFACE records, "
        f"{len(parsed1['peer_lines'])} peer records, {elapsed1:.2f}s, "
        f"granted={parsed1['granted_frame_sha256'][:12]} revoked={parsed1['revoked_frame_sha256'][:12]})"
    )

    print("[4/5] Running cold QEMU boot #2 (determinism + host comparison)...")
    start2 = time.monotonic()
    run2 = boot_harness.boot_qemu(machine, artifacts["loader"], artifacts["kernel"])
    elapsed2 = time.monotonic() - start2
    parsed2 = verify_surface_boot(run2, machine, args.host_fixture_dir)
    check(
        parsed1["surface_lines"] == parsed2["surface_lines"],
        "Non-deterministic SURFACE serial evidence across cold boots",
    )
    peer_statuses_1 = [parse_kv(line).get("status") for line in parsed1["peer_lines"]]
    peer_statuses_2 = [parse_kv(line).get("status") for line in parsed2["peer_lines"]]
    check(
        peer_statuses_1 == peer_statuses_2,
        "Non-deterministic unrelated peer status sequence across cold boots",
    )
    check(
        parsed1["vm_lines"] == parsed2["vm_lines"],
        "Non-deterministic VM serial records across cold boots",
    )
    print(
        f"      PASS ({len(parsed2['surface_lines'])} SURFACE records identical across 2 cold boots, "
        f"{elapsed2:.2f}s)"
    )

    print("[5/5] Writing structured verification report...")
    report = {
        "task": "SURFACE",
        "status": "PASS",
        "environment": "qemu-emulated-x86_64",
        "machine": machine["name"],
        "qemu_version": machine["qemu_version"],
        "provenance": {
            "rune_revision": build_report["rune_revision"],
            "rune_tree_sha256": build_report["rune_tree_sha256"],
            "bytemuck_version": build_report["bytemuck_version"],
            "bytemuck_tree_sha256": build_report["bytemuck_tree_sha256"],
            "offline_build": True,
            "root_external_crates": 0,
        },
        "host_semantic_fixture": {
            "semantic_tree_sha256": boot_harness.sha256_file(
                args.host_fixture_dir / "semantic_tree.json"
            ),
            "keyboard_script_sha256": boot_harness.sha256_file(
                args.host_fixture_dir / "keyboard_script.json"
            ),
            "snapshots_matched": len(parsed1["snapshot_summaries"]),
            "steps_matched": len(parsed1["step_summaries"]),
            "all_projection_hashes_matched": True,
        },
        "binaries": {
            "surface_user_elf_sha256": user_sha,
            "prod_loader_sha256": loader_sha,
            "surface_kernel_sha256": kernel_sha,
            "surface_kernel_loaded_sha256": loaded_sha,
            "surface_kernel_text_span": [kernel_span[0], kernel_span[1]],
        },
        "cold_boots": 2,
        "boot_elapsed_seconds": [round(elapsed1, 3), round(elapsed2, 3)],
        "deterministic_vm_records": True,
        "deterministic_surface_records": True,
        "host_drawing_service_required": False,
        "vm_lines": parsed1["vm_lines"],
        "surface_lines": parsed1["surface_lines"],
        "frame_hashes": parsed1["frame_hashes"],
        "granted_frame_sha256": parsed1["granted_frame_sha256"],
        "revoked_frame_sha256": parsed1["revoked_frame_sha256"],
        "peer_lines": parsed1["peer_lines"],
        "peer_lines_after_revoke": parsed1["peer_lines_after_revoke"],
        "kernel_line": parsed1["kernel_line"],
        "symbol_audit": audit,
    }
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"Wrote verification report to {args.report}")

    print("ALL AUXOS SURFACE VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
