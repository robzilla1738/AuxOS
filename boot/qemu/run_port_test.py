#!/usr/bin/env python3
"""Cold-QEMU verification harness for the AuxOS PORT native Rune text scene.

Builds the pinned Rune lower-layer userspace ELF offline via
`runtime/auxos/tools/build_port.py`, builds the production UEFI loader and a
port-enabled kernel that embeds the ELF (`--features port-runtime`), audits the
linked userspace symbol table for host drawing-service dependencies, and runs two
cold QEMU UEFI boots. The boots must:
  - preserve every AUXOS_VM_* record from the existing VM verification,
  - execute the unprivileged ring-3 native text scene,
  - fill Windfoil glyph masks and paint a deterministic 640x400 BGRA8 frame,
  - pass allocator/sync/clock/JSON positive-negative-recovery checks,
  - fail closed on a GPU-only modifier and recover on the next valid frame,
  - leave the protected approval region untouched and reclaim all frames.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import run_boot_test as boot_harness  # noqa: E402
import run_vm_test as vm_harness  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parent.parent
BUILD_PORT = REPO_ROOT / "runtime" / "auxos" / "tools" / "build_port.py"

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PF_X = 1
PF_W = 2
SHT_SYMTAB = 2
SHN_UNDEF = 0

SHA256_RE = re.compile(r"\bsha256=([0-9a-f]{64})\b")

FORBIDDEN_SYMBOL_PATTERNS = (
    "rune_gpu",
    "rune_render",
    "rune_runtime",
    "rune_window",
    "rune_staging",
    "rune_transfer",
    "rune_objc",
    "raw_window_handle",
    "objc_msg",
    "cfrunloop",
    "cgdisplay",
    "cgevent",
    "cgsmain",
    "cvdisplaylink",
    "ctfont",
    "appkit",
    "corefoundation",
    "pthread",
    "clock_gettime",
    "proc_pidinfo",
    "dlopen",
    "dlsym",
)

REQUIRED_LINKED_CRATES = (
    "rune_text",
    "rune_text_fonts",
    "rune_text_raster",
    "rune_text_types",
    "rune_font",
    "rune_unicode",
    "rune_shape",
    "rune_justify",
    "rune_motion",
    "rune_image",
    "rune_paint",
    "rune_cpu_boot",
    "rune_sha",
    "rune_json",
    "rune_core",
    "rune_deflate",
    "rune_vector",
)

PORT_TAG_REQUIRED_FRAGMENTS = (
    "AUXOS_PORT_ALLOC status=pass",
    "recovery=pass",
    "AUXOS_PORT_SYNC status=pass",
    "mutex=pass_once_lock=pass_rwlock=pass_atomic=pass",
    "AUXOS_PORT_JSON status=pass",
    "roundtrip=pass invalid_rejected=pass",
    "AUXOS_PORT_TEXT status=pass family=Inter system_fonts=0 smoothing=Windfoil",
    "AUXOS_PORT_CLOCK status=pass syscall=SYS_CLOCK_NS",
    "frame_dt_ms=16",
    "AUXOS_PORT_FRAME width=640 height=400 scale=1",
    "bgra8=1 premul=1",
    "AUXOS_PORT_GPU_REJECT status=pass reason=LayerBlur recovery=pass",
    "AUXOS_PORT_RUNTIME status=pass unprivileged=1 host_drawing_service=0",
    "AUXOS_PORT_KERNEL status=pass",
    "frame_leak=0",
)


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


def parse_elf_symbols(path: Path) -> dict:
    data = path.read_bytes()
    check(len(data) >= 64 and data[:4] == b"\x7fELF", f"Invalid ELF magic in {path}")
    check(data[4] == 2 and data[5] == 1, f"Expected ELF64 little-endian in {path}")
    e_type, e_machine, _version, e_entry, e_phoff, e_shoff = struct.unpack_from(
        "<HHIQQQ", data, 16
    )
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
        "<HHHHH", data, 54
    )
    check(e_type == 2, f"PORT ELF must be ET_EXEC, got {e_type}")
    check(e_machine == 62, f"PORT ELF must be x86-64, got machine {e_machine}")

    segments = []
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from("<IIQQQQQQ", data, offset)
        )
        segments.append(
            {
                "type": p_type,
                "flags": p_flags,
                "offset": p_offset,
                "vaddr": p_vaddr,
                "paddr": p_paddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
                "align": p_align,
            }
        )
    check(
        all(seg["type"] not in (PT_DYNAMIC, PT_INTERP) for seg in segments),
        "PORT ELF must be statically linked (no PT_DYNAMIC/PT_INTERP)",
    )
    loads = [seg for seg in segments if seg["type"] == PT_LOAD and seg["memsz"] > 0]
    check(len(loads) >= 3, f"Expected text/rodata/data PT_LOAD segments, got {len(loads)}")
    check(
        all(not (seg["flags"] & PF_W and seg["flags"] & PF_X) for seg in loads),
        "PORT ELF has a writable+executable PT_LOAD segment",
    )
    check(loads[0]["vaddr"] == 0x4000_0000, "PORT ELF base must be 0x40000000")
    check(e_entry == 0x4000_0000, f"Unexpected PORT ELF entry {e_entry:#x}")
    check(
        any(
            seg["flags"] & PF_X and seg["vaddr"] <= e_entry < seg["vaddr"] + seg["memsz"]
            for seg in loads
        ),
        "PORT ELF entry is not inside an executable segment",
    )

    sections = []
    for index in range(e_shnum):
        offset = e_shoff + index * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, offset
        )
        sections.append(
            {
                "type": sh_type,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "entsize": sh_entsize,
            }
        )
    symtab = next((sec for sec in sections if sec["type"] == SHT_SYMTAB), None)
    check(symtab is not None, "PORT ELF has no .symtab symbol table")
    strtab = sections[symtab["link"]]
    str_data = data[strtab["offset"] : strtab["offset"] + strtab["size"]]

    def string_at(offset: int) -> str:
        end = str_data.find(b"\x00", offset)
        check(end >= 0, f"Unterminated symbol string at {offset}")
        return str_data[offset:end].decode("utf-8", errors="replace")

    defined: list[str] = []
    undefined: list[str] = []
    entsize = symtab["entsize"] or 24
    count = symtab["size"] // entsize
    for index in range(count):
        offset = symtab["offset"] + index * entsize
        st_name, _st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from(
            "<IBBHQQ", data, offset
        )
        if st_name == 0:
            continue
        name = string_at(st_name)
        if st_shndx == SHN_UNDEF:
            undefined.append(name)
        else:
            defined.append(name)

    return {
        "data": data,
        "segments": segments,
        "entry": e_entry,
        "defined_symbols": defined,
        "undefined_symbols": undefined,
    }


def symbol_audit(path: Path) -> dict:
    parsed = parse_elf_symbols(path)
    defined = parsed["defined_symbols"]
    undefined = parsed["undefined_symbols"]
    counts = {
        crate: sum(1 for symbol in defined if crate in symbol)
        for crate in REQUIRED_LINKED_CRATES
    }
    counts["auxos_sys"] = sum(1 for symbol in defined if "auxos_sys" in symbol)
    counts["auxos_port_main"] = sum(1 for symbol in defined if "auxos_port_main" in symbol)
    forbidden_matches = sorted(
        {
            symbol
            for symbol in defined + undefined
            if any(pattern in symbol.lower() for pattern in FORBIDDEN_SYMBOL_PATTERNS)
        }
    )
    runtime_symbols = sorted(
        symbol
        for symbol in defined
        if any(crate in symbol for crate in REQUIRED_LINKED_CRATES)
        or "auxos_sys" in symbol
        or "auxos_port_main" in symbol
    )
    check(not undefined, f"PORT ELF has undefined symbols: {undefined[:20]}")
    check(not forbidden_matches, f"PORT ELF contains forbidden host symbols: {forbidden_matches[:20]}")
    missing = [crate for crate in REQUIRED_LINKED_CRATES if counts[crate] == 0]
    check(not missing, f"Required runtime crates missing from linked symbols: {missing}")
    check(counts["auxos_port_main"] > 0, "auxos_port_main symbol missing")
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
            if seg["type"] == PT_LOAD
        ],
        "static_binary": True,
        "dynamic_dependencies": [],
        "undefined_symbols": undefined,
        "undefined_symbol_count": len(undefined),
        "defined_symbol_count": len(defined),
        "linked_symbols_by_crate": counts,
        "forbidden_host_symbol_matches": forbidden_matches,
        "host_drawing_service_linked": False,
        "linked_runtime_symbols": runtime_symbols,
    }


def build_artifacts(target_dir: Path, logs_dir: Path) -> dict:
    user_elf = target_dir / "auxos-port-runtime"
    stage_dir = target_dir / "stage"
    stage_target = target_dir / "stage-target"
    build_report = target_dir / "port-build-report.json"
    build_port_cmd = [
        sys.executable,
        "-B",
        str(BUILD_PORT),
        "--output",
        str(user_elf),
        "--work-dir",
        str(stage_dir),
        "--target-dir",
        str(stage_target),
        "--report",
        str(build_report),
    ]
    run_checked(build_port_cmd, cwd=REPO_ROOT, log_path=logs_dir / "port-build.log")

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
        log_path=logs_dir / "port-loader-build.log",
    )
    kernel_env = os.environ.copy()
    kernel_env["AUXOS_PORT_USER_ELF"] = str(user_elf)
    run_checked(
        [
            "cargo",
            "+nightly",
            "build",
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
            "--release",
            "--offline",
            "--locked",
            "--target-dir",
            str(prod_target),
        ],
        cwd=boot_dir,
        env=kernel_env,
        log_path=logs_dir / "port-kernel-build.log",
    )
    return {
        "loader": prod_target / "x86_64-unknown-uefi/release/auxos-uefi-loader.efi",
        "kernel": prod_target / "x86_64-unknown-none/release/auxos-boot-kernel",
        "user_elf": user_elf,
        "build_report": build_report,
    }


def verify_port_boot(run: boot_harness.BootRun, machine: dict) -> dict:
    expected_exit = machine["debug_exit"]["exit_codes"]["ok"]
    check(
        run.exit_code == expected_exit,
        f"Expected QEMU exit {expected_exit}, got {run.exit_code}\n"
        f"stdout:\n{run.raw_serial}\nstderr:\n{run.stderr}",
    )
    check(
        not any(line.startswith("AUXOS_PANIC") for line in run.auxos_lines),
        f"Unexpected kernel panic:\n{run.raw_serial}",
    )
    check(
        not any(line.startswith("AUXOS_VM_FAIL") for line in run.auxos_lines),
        f"Unexpected VM failure:\n{run.raw_serial}",
    )
    check(
        not any(line.startswith("AUXOS_PORT_FAIL") for line in run.auxos_lines),
        f"Unexpected PORT failure:\n{run.raw_serial}",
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
    port_lines = [line for line in run.auxos_lines if line.startswith("AUXOS_PORT_")]
    check(port_lines, f"No AUXOS_PORT_ records in serial output:\n{run.raw_serial}")
    combined = "\n".join(port_lines)
    for fragment in PORT_TAG_REQUIRED_FRAGMENTS:
        check(fragment in combined, f"Missing PORT evidence fragment {fragment!r}:\n{combined}")
    check(
        port_lines[0] == "AUXOS_PORT_RUNTIME status=start",
        f"PORT start record must be first: {port_lines[0]}",
    )
    frame_line = next(
        (line for line in port_lines if line.startswith("AUXOS_PORT_FRAME ")), None
    )
    check(frame_line is not None, "Missing AUXOS_PORT_FRAME record")
    match = SHA256_RE.search(frame_line)
    check(match is not None, f"Malformed frame sha256: {frame_line}")
    frame_sha = match.group(1)
    kv = dict(token.split("=", 1) for token in frame_line.split()[1:] if "=" in token)
    check(kv.get("width") == "640" and kv.get("height") == "400", f"Bad frame dimensions: {kv}")
    check(kv.get("scale") == "1", f"Bad frame scale: {kv}")
    check(kv.get("protected_region_clear") == "1", f"Protected region was painted: {kv}")
    check(kv.get("changed_pixels") == str(640 * 320), f"Unexpected changed pixel count: {kv}")
    check(int(kv.get("instances", "0")) > 0 and int(kv.get("instances", "0")) <= 1024, f"Bad instance count: {kv}")
    check(int(kv.get("glyphs", "0")) > 0, f"Bad glyph count: {kv}")
    check(
        frame_sha
        == "59131889d5d892a5423bdb962ded18b0b20dd55d83e0878bd06471f0215d7bea",
        f"Frame hash drifted from the pinned native scene: {frame_sha}",
    )
    kernel_line = next(
        (line for line in port_lines if line.startswith("AUXOS_PORT_KERNEL ")), None
    )
    check(kernel_line is not None, "Missing AUXOS_PORT_KERNEL record")
    check(
        port_lines[-1] == kernel_line,
        f"Kernel port summary must be the final PORT record: {port_lines[-1]}",
    )
    return {
        "vm_lines": vm_lines,
        "port_lines": port_lines,
        "frame_sha256": frame_sha,
        "kernel_line": kernel_line,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AuxOS Release 0 PORT verification.")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=Path("/tmp/auxos-port-target"),
        help="Isolated Cargo build target directory (default: /tmp/auxos-port-target)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional path to write a structured JSON verification report",
    )
    args = parser.parse_args()

    machine = json.loads(boot_harness.MACHINE_JSON.read_text(encoding="utf-8"))
    boot_harness.verify_pinned_firmware(machine)
    args.target_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = args.target_dir / "logs"

    print("[1/5] Building pinned Rune PORT userspace ELF offline...")
    artifacts = build_artifacts(args.target_dir, logs_dir)
    build_report = json.loads(artifacts["build_report"].read_text(encoding="utf-8"))
    user_sha = boot_harness.sha256_file(artifacts["user_elf"])
    print(f"      PORT ELF sha256: {user_sha} (Rune rev {build_report['rune_revision']})")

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

    print("[3/5] Running cold QEMU boot #1 (unprivileged native text scene)...")
    start1 = time.monotonic()
    run1 = boot_harness.boot_qemu(machine, artifacts["loader"], artifacts["kernel"])
    elapsed1 = time.monotonic() - start1
    parsed1 = verify_port_boot(run1, machine)
    print(
        f"      PASS (exit={run1.exit_code}, {len(parsed1['port_lines'])} PORT records, "
        f"{elapsed1:.2f}s, frame_sha256={parsed1['frame_sha256']})"
    )

    print("[4/5] Running cold QEMU boot #2 (determinism check)...")
    start2 = time.monotonic()
    run2 = boot_harness.boot_qemu(machine, artifacts["loader"], artifacts["kernel"])
    elapsed2 = time.monotonic() - start2
    parsed2 = verify_port_boot(run2, machine)
    check(
        parsed1["port_lines"] == parsed2["port_lines"],
        "Non-deterministic PORT serial evidence across cold boots:\n"
        f"{parsed1['port_lines']}\n{parsed2['port_lines']}",
    )
    check(
        run1.auxos_lines == run2.auxos_lines,
        "Non-deterministic AUXOS serial output across cold boots",
    )
    print(
        f"      PASS ({len(parsed2['port_lines'])} PORT records identical across 2 cold boots, "
        f"{elapsed2:.2f}s)"
    )

    print("[5/5] Writing structured verification report...")
    report = {
        "task": "PORT",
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
        "binaries": {
            "port_user_elf_sha256": user_sha,
            "prod_loader_sha256": loader_sha,
            "port_kernel_sha256": kernel_sha,
            "port_kernel_loaded_sha256": loaded_sha,
            "port_kernel_text_span": [kernel_span[0], kernel_span[1]],
        },
        "cold_boots": 2,
        "boot_elapsed_seconds": [round(elapsed1, 3), round(elapsed2, 3)],
        "deterministic_vm_records": True,
        "deterministic_port_records": True,
        "host_drawing_service_required": False,
        "vm_lines": parsed1["vm_lines"],
        "port_lines": parsed1["port_lines"],
        "frame_sha256": parsed1["frame_sha256"],
        "symbol_audit": audit,
        "runtime_symbols_file_hint": "linked_runtime_symbols in symbol_audit",
    }

    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"Wrote verification report to {args.report}")

    print("ALL AUXOS PORT VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
