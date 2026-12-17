#!/usr/bin/env python3
"""Deterministic QEMU UEFI boot test harness for AuxOS Release 0 (BOOT).

Builds the production UEFI loader (`x86_64-unknown-uefi`) and freestanding x86-64
kernel (`x86_64-unknown-none`) offline with `--locked` and zero third-party crates,
then runs:
  1. Two consecutive cold QEMU UEFI boots verifying deterministic machine, layout,
     memory map, raw-ELF and loaded `.text`+`.rodata` SHA-256 measurements, and live
     IDT `#BP` self-test.
  2. Seven live malformed-handoff negative boots using a test-only loader variant
     against the unmodified production kernel ELF.
  3. One live fatal `#UD` exception boot using a test-only kernel variant against
     the unmodified production UEFI loader, checking RIP against `fault_kernel`'s own `.text`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

BOOT_DIR = Path(__file__).resolve().parent.parent
MACHINE_JSON = Path(__file__).resolve().parent / "machine.json"
DEFAULT_TARGET_DIR = Path("/tmp/auxos-boot-target")
PAGE_SIZE = 4096
MEASUREMENT_DOMAIN = b"AUXOS-BOOT-MEASUREMENT-V1\x00"

PT_LOAD = 1
PF_X = 1
PF_W = 2

REGION_KIND_TO_RAW = {
    "usable": 1,
    "acpi_reclaimable": 2,
    "reserved": 3,
    "kernel_and_modules": 4,
    "framebuffer": 5,
    "bootloader_reclaimable": 6,
}

PIXEL_FORMAT_TO_RAW = {
    "none": 0,
    "rgb888": 1,
    "bgr888": 2,
}

NEGATIVE_CASES = [
    ("checksum_mismatch", "checksum_mismatch"),
    ("bad_magic", "bad_magic"),
    ("unsupported_version", "unsupported_version"),
    ("null_handoff", "null_pointer"),
    ("overlapping_regions", "overlapping_regions"),
    ("loaded_measurement_mismatch", "measurement_mismatch"),
    ("kernel_overlap_map", "kernel_overlap"),
]


@dataclass(frozen=True)
class BootRun:
    exit_code: int
    raw_serial: str
    stderr: str
    auxos_lines: list[str]


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_kernel_elf(path: Path) -> tuple[tuple[int, int], str]:
    """Return `(text_span, loaded_immutable_sha256)` parsed independently from an ELF64 kernel."""
    data = path.read_bytes()
    check(len(data) >= 64 and data[:4] == b"\x7fELF", f"Invalid ELF header in {path}")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)

    exec_span: tuple[int, int] | None = None
    imm_segments: list[tuple[int, int, bytes]] = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, _vaddr, p_paddr, p_filesz, p_memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type != PT_LOAD or p_memsz == 0:
            continue
        if p_flags & PF_X:
            exec_span = (p_paddr, p_paddr + p_memsz)
        if (p_flags & PF_W) == 0:
            seg_bytes = data[p_offset : p_offset + p_filesz] + b"\x00" * (p_memsz - p_filesz)
            imm_segments.append((p_paddr, p_memsz, seg_bytes))

    check(exec_span is not None, f"No executable PT_LOAD segment in {path}")
    check(len(imm_segments) > 0, f"No immutable (!PF_W) PT_LOAD segments in {path}")

    imm_segments.sort(key=lambda s: s[0])
    h = hashlib.sha256()
    expected_addr = imm_segments[0][0]
    for p_paddr, p_memsz, seg_bytes in imm_segments:
        check(p_paddr == expected_addr, f"Non-contiguous immutable segment at {p_paddr:#x}")
        h.update(seg_bytes)
        expected_addr += p_memsz

    assert exec_span is not None
    return exec_span, h.hexdigest()


def run_checked(cmd: list[str], cwd: Path) -> None:
    result = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


def verify_pinned_firmware(machine: dict) -> None:
    qemu_bin = Path(machine["qemu_binary"])
    if not qemu_bin.is_file():
        raise FileNotFoundError(f"QEMU binary missing: {qemu_bin}")

    version_out = subprocess.run(
        [str(qemu_bin), "--version"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    expected_version = machine["qemu_version"]
    if expected_version not in version_out:
        raise ValueError(
            f"QEMU version mismatch: expected {expected_version!r} in {version_out.splitlines()[0]!r}"
        )

    for key in ("firmware_code", "firmware_vars_template"):
        spec = machine[key]
        path = Path(spec["path"])
        if not path.is_file():
            raise FileNotFoundError(f"Pinned firmware missing: {path}")
        actual = sha256_file(path)
        expected = spec["sha256"]
        if actual != expected:
            raise ValueError(
                f"Firmware SHA-256 mismatch for {path}: got {actual}, expected {expected}"
            )


def verify_production_isolation(artifacts: dict[str, Path]) -> None:
    prod_loader_bytes = artifacts["prod_loader"].read_bytes()
    fault_marker_utf16 = "FAULT.TXT".encode("utf-16-le")
    check(
        fault_marker_utf16 not in prod_loader_bytes and b"BADMAGIC" not in prod_loader_bytes,
        "Production BOOTX64.EFI must not contain test-malformed-handoff markers",
    )
    check(
        prod_loader_bytes != artifacts["fault_loader"].read_bytes(),
        "Fault-injecting loader must differ from production BOOTX64.EFI",
    )
    check(
        artifacts["prod_kernel"].read_bytes() != artifacts["fault_kernel"].read_bytes(),
        "Fatal-exception kernel must differ from production KERNEL.ELF",
    )


def build_artifacts(target_dir: Path) -> dict[str, Path]:
    prod_target = target_dir / "prod"
    fault_target = target_dir / "test-fault"

    # Production UEFI loader (no test features).
    run_checked(
        [
            "cargo", "+stable", "build",
            "-p", "auxos-uefi-loader",
            "--target", "x86_64-unknown-uefi",
            "--release", "--offline", "--locked",
            "--target-dir", str(prod_target),
        ],
        cwd=BOOT_DIR,
    )

    # Production freestanding x86-64 kernel (no test features).
    run_checked(
        [
            "cargo", "+nightly", "build",
            "-p", "auxos-boot-kernel",
            "-Z", "build-std=core,compiler_builtins",
            "-Z", "build-std-features=compiler-builtins-mem",
            "--target", "x86_64-unknown-none",
            "--release", "--offline", "--locked",
            "--target-dir", str(prod_target),
        ],
        cwd=BOOT_DIR,
    )

    # Test-only fault-injecting UEFI loader (isolated target dir).
    run_checked(
        [
            "cargo", "+stable", "build",
            "-p", "auxos-uefi-loader",
            "--features", "test-malformed-handoff",
            "--target", "x86_64-unknown-uefi",
            "--release", "--offline", "--locked",
            "--target-dir", str(fault_target),
        ],
        cwd=BOOT_DIR,
    )

    # Test-only fatal-exception kernel (isolated target dir).
    run_checked(
        [
            "cargo", "+nightly", "build",
            "-p", "auxos-boot-kernel",
            "--features", "test-fatal-exception",
            "-Z", "build-std=core,compiler_builtins",
            "-Z", "build-std-features=compiler-builtins-mem",
            "--target", "x86_64-unknown-none",
            "--release", "--offline", "--locked",
            "--target-dir", str(fault_target),
        ],
        cwd=BOOT_DIR,
    )

    return {
        "prod_loader": prod_target / "x86_64-unknown-uefi/release/auxos-uefi-loader.efi",
        "prod_kernel": prod_target / "x86_64-unknown-none/release/auxos-boot-kernel",
        "fault_loader": fault_target / "x86_64-unknown-uefi/release/auxos-uefi-loader.efi",
        "fault_kernel": fault_target / "x86_64-unknown-none/release/auxos-boot-kernel",
    }


def boot_qemu(
    machine: dict,
    loader_efi: Path,
    kernel_elf: Path,
    fault_mode: str | None = None,
) -> BootRun:
    with tempfile.TemporaryDirectory(prefix="auxos-qemu-esp-") as tmp:
        tmp_dir = Path(tmp)
        esp_boot = tmp_dir / "esp/EFI/BOOT"
        esp_auxos = tmp_dir / "esp/EFI/AUXOS"
        esp_boot.mkdir(parents=True)
        esp_auxos.mkdir(parents=True)

        shutil.copyfile(loader_efi, esp_boot / "BOOTX64.EFI")
        shutil.copyfile(kernel_elf, esp_auxos / "KERNEL.ELF")
        if fault_mode is not None:
            (esp_auxos / "FAULT.TXT").write_text(f"{fault_mode}\n", encoding="ascii")

        vars_copy = tmp_dir / "vars.fd"
        shutil.copyfile(machine["firmware_vars_template"]["path"], vars_copy)

        dbg = machine["debug_exit"]
        cmd = [
            machine["qemu_binary"],
            "-machine", machine["machine"],
            "-cpu", machine["cpu"],
            "-m", machine["memory"],
            "-smp", str(machine["smp"]),
            "-rtc", machine["rtc"],
            *machine["extra_flags"],
            "-device", f"isa-debug-exit,iobase={dbg['iobase']},iosize={dbg['iosize']}",
            "-drive", f"if=pflash,format=raw,readonly=on,file={machine['firmware_code']['path']}",
            "-drive", f"if=pflash,format=raw,file={vars_copy}",
            "-drive", f"if=virtio,format=raw,readonly=on,file=fat:{tmp_dir / 'esp'}",
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=machine["timeout_seconds"],
        )
        auxos_lines = [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip().startswith("AUXOS_")
        ]
        return BootRun(
            exit_code=result.returncode,
            raw_serial=result.stdout,
            stderr=result.stderr,
            auxos_lines=auxos_lines,
        )


def parse_kv(line: str) -> tuple[str, dict[str, str]]:
    parts = line.split()
    tag = parts[0]
    kv: dict[str, str] = {}
    for token in parts[1:]:
        if "=" not in token:
            raise ValueError(f"Malformed key=value token {token!r} in {line!r}")
        k, v = token.split("=", 1)
        kv[k] = v
    return tag, kv


def parse_span(span: str) -> tuple[int, int]:
    start_s, end_s = span.split("..", 1)
    return int(start_s, 16), int(end_s, 16)


def verify_positive_boot(
    run: BootRun,
    machine: dict,
    kernel_sha256: str,
    expected_loaded_sha256: str,
) -> dict:
    expected_exit = machine["debug_exit"]["exit_codes"]["ok"]
    check(
        run.exit_code == expected_exit,
        f"Expected QEMU exit {expected_exit}, got {run.exit_code}\n"
        f"stdout:\n{run.raw_serial}\nstderr:\n{run.stderr}",
    )

    records: dict[str, dict[str, str]] = {}
    regions: list[dict[str, str]] = []
    for line in run.auxos_lines:
        tag, kv = parse_kv(line)
        if tag == "AUXOS_MEMORY_REGION":
            regions.append(kv)
        else:
            records[tag] = kv

    required = [
        "AUXOS_BOOT_RECORD",
        "AUXOS_MACHINE",
        "AUXOS_KERNEL_LAYOUT",
        "AUXOS_HANDOFF",
        "AUXOS_MEASUREMENT",
        "AUXOS_MEMORY_SUMMARY",
        "AUXOS_IDT_SELFTEST",
        "AUXOS_BOOT_READY",
    ]
    for tag in required:
        check(tag in records, f"Missing required serial record {tag}\n{run.raw_serial}")

    check(
        records["AUXOS_BOOT_RECORD"] == {"version": "1", "arch": "x86_64", "abi": "1"},
        f"Unexpected AUXOS_BOOT_RECORD: {records['AUXOS_BOOT_RECORD']}",
    )
    check(records["AUXOS_BOOT_READY"]["status"] == "ok", "Unexpected boot ready status")
    check(
        records["AUXOS_IDT_SELFTEST"] == {"status": "pass", "bp_hits": "1"},
        f"Unexpected IDT selftest record: {records['AUXOS_IDT_SELFTEST']}",
    )

    mach = records["AUXOS_MACHINE"]
    check(mach["arch"] == "x86_64", f"Unexpected arch: {mach}")
    check(
        mach["smep"] == "1" and mach["smap"] == "1" and mach["nx"] == "1",
        f"Missing CPU protections: {mach}",
    )
    check(len(mach["vendor"]) > 0, "Empty CPU vendor")

    # Verify page-aligned linker layout and guard/stack sizing.
    layout = records["AUXOS_KERNEL_LAYOUT"]
    k_start = int(layout["start"], 16)
    k_end = int(layout["end"], 16)
    text_s, text_e = parse_span(layout["text"])
    ro_s, ro_e = parse_span(layout["rodata"])
    data_s, data_e = parse_span(layout["data"])
    bss_s, bss_e = parse_span(layout["bss"])
    guard_s, guard_e = parse_span(layout["stack_guard"])
    stack_s, stack_e = parse_span(layout["stack"])

    check(k_start == text_s == 0x0200_0000, f"Unexpected kernel base: {k_start:#x}")
    check(text_e == ro_s and ro_e == data_s and data_e == bss_s, f"Non-contiguous sections: {layout}")
    check(bss_e == guard_s and guard_e == stack_s and stack_e == k_end, f"Bad stack layout: {layout}")
    check(guard_e - guard_s == PAGE_SIZE, "Stack guard must be 1 page")
    check(stack_e - stack_s == 65536, "Boot stack must be 64 KiB")
    for addr in (k_start, text_e, ro_e, data_e, bss_e, guard_e, k_end):
        check(addr % PAGE_SIZE == 0, f"Unaligned kernel section boundary {addr:#x}")

    # Verify handoff kernel bounds & RSDP presence.
    handoff = records["AUXOS_HANDOFF"]
    check(handoff["abi"] == "1", f"Unexpected handoff ABI: {handoff}")
    flags = int(handoff["flags"], 16)
    rsdp = int(handoff["rsdp"], 16)
    check(rsdp != 0, "ACPI RSDP address must be non-zero")
    phys_s, phys_e = parse_span(handoff["kernel_phys"])
    check((phys_s, phys_e) == (k_start, k_end), "Handoff kernel_phys disagrees with linker layout")

    # Independently recompute memory map summary & SHA-256 measurements in Python.
    summary = records["AUXOS_MEMORY_SUMMARY"]
    check(int(summary["regions"]) == len(regions) and len(regions) > 0, "Memory region count mismatch")

    mmap_hasher = hashlib.sha256()
    totals_by_kind = {k: 0 for k in REGION_KIND_TO_RAW}
    usable_regions = 0
    prev_end = 0
    for idx, reg in enumerate(regions):
        check(int(reg["index"]) == idx, f"Non-sequential region index at {idx}")
        base = int(reg["base"], 16)
        length = int(reg["len"], 16)
        kind = reg["kind"]
        check(base % PAGE_SIZE == 0 and length % PAGE_SIZE == 0 and length > 0, f"Invalid region {reg}")
        check(base >= prev_end, f"Memory regions overlap or unsorted at index {idx}")
        prev_end = base + length
        totals_by_kind[kind] += length
        if kind == "usable":
            usable_regions += 1
        mmap_hasher.update(struct.pack("<QQII", base, length, REGION_KIND_TO_RAW[kind], 0))

    check(int(summary["usable_regions"]) == usable_regions, "usable_regions mismatch")
    check(int(summary["usable_bytes"]) == totals_by_kind["usable"], "usable_bytes mismatch")
    check(int(summary["acpi_bytes"]) == totals_by_kind["acpi_reclaimable"], "acpi_bytes mismatch")
    check(int(summary["reserved_bytes"]) == totals_by_kind["reserved"], "reserved_bytes mismatch")
    check(
        int(summary["kernel_bytes"]) == totals_by_kind["kernel_and_modules"] == (k_end - k_start),
        "kernel_bytes mismatch",
    )
    check(int(summary["fb_bytes"]) == totals_by_kind["framebuffer"], "fb_bytes mismatch")
    check(
        int(summary["boot_reclaim_bytes"]) == totals_by_kind["bootloader_reclaimable"],
        "boot_reclaim_bytes mismatch",
    )
    check(int(summary["total_bytes"]) == sum(totals_by_kind.values()), "total_bytes mismatch")
    check(totals_by_kind["usable"] > 128 * 1024 * 1024, "Expected >128 MiB usable RAM on 256M QEMU")

    # Cross-check bare-metal SHA-256 digests against Python's independent hashlib implementation.
    meas = records["AUXOS_MEASUREMENT"]
    expected_mmap_sha = mmap_hasher.hexdigest()
    fb_base = int(handoff["fb_base"], 16)
    fb_size = int(handoff["fb_size"], 16)
    fb_w = int(handoff["fb_w"])
    fb_h = int(handoff["fb_h"])
    fb_stride = int(handoff["fb_stride"])
    fb_fmt_raw = PIXEL_FORMAT_TO_RAW[handoff["fb_fmt"]]

    expected_boot_meas = hashlib.sha256(
        MEASUREMENT_DOMAIN
        + bytes.fromhex(kernel_sha256)
        + bytes.fromhex(expected_loaded_sha256)
        + struct.pack(
            "<IIQQQQQIIII",
            1,
            flags,
            rsdp,
            phys_s,
            phys_e - phys_s,
            fb_base,
            fb_size,
            fb_w,
            fb_h,
            fb_stride,
            fb_fmt_raw,
        )
        + bytes.fromhex(expected_mmap_sha)
    ).hexdigest()

    check(meas["kernel_sha256"] == kernel_sha256, "Kernel ELF SHA-256 mismatch")
    check(
        meas["kernel_loaded_sha256"] == expected_loaded_sha256,
        "Loaded .text+.rodata SHA-256 mismatch",
    )
    check(meas["mmap_sha256"] == expected_mmap_sha, "Memory map SHA-256 mismatch")
    check(meas["boot_measurement"] == expected_boot_meas, "Boot measurement digest mismatch")

    return {
        "machine": mach,
        "kernel_layout": layout,
        "handoff": handoff,
        "measurement": meas,
        "memory_summary": summary,
        "region_count": len(regions),
    }


def verify_negative_boot(run: BootRun, machine: dict, expected_reason: str) -> str:
    expected_exit = machine["debug_exit"]["exit_codes"]["handoff_rejected"]
    check(
        run.exit_code == expected_exit,
        f"Negative case ({expected_reason}): expected exit {expected_exit}, "
        f"got {run.exit_code}\n{run.raw_serial}",
    )
    check(
        not any(line.startswith("AUXOS_BOOT_READY") for line in run.auxos_lines),
        f"Negative case ({expected_reason}) must never reach AUXOS_BOOT_READY",
    )

    rejected_lines = [
        line for line in run.auxos_lines if line.startswith("AUXOS_HANDOFF_REJECTED ")
    ]
    check(
        len(rejected_lines) == 1,
        f"Negative case ({expected_reason}): expected 1 rejection line, got:\n{run.raw_serial}",
    )
    _, kv = parse_kv(rejected_lines[0])
    check(
        kv.get("reason") == expected_reason,
        f"Negative case mismatch: expected reason={expected_reason!r}, got {kv!r}",
    )
    return rejected_lines[0]


def verify_fatal_exception_boot(run: BootRun, machine: dict, text_span: tuple[int, int]) -> str:
    expected_exit = machine["debug_exit"]["exit_codes"]["exception_panic"]
    check(
        run.exit_code == expected_exit,
        f"Fatal exception test: expected exit {expected_exit}, got {run.exit_code}\n{run.raw_serial}",
    )
    check(
        not any(line.startswith("AUXOS_BOOT_READY") for line in run.auxos_lines),
        "Fatal exception test must never reach AUXOS_BOOT_READY",
    )

    panic_lines = [line for line in run.auxos_lines if line.startswith("AUXOS_PANIC ")]
    check(len(panic_lines) == 1, f"Expected 1 AUXOS_PANIC line, got:\n{run.raw_serial}")
    _, kv = parse_kv(panic_lines[0])
    check(kv.get("reason") == "invalid_opcode", f"Unexpected panic reason: {kv}")
    check(kv.get("vec") == "6", f"Unexpected exception vector: {kv}")
    check(kv.get("err") == "0x0", f"Unexpected error code: {kv}")
    rip = int(kv["rip"], 16)
    check(
        text_span[0] <= rip < text_span[1],
        f"Panic RIP {rip:#x} outside fault kernel .text {text_span}",
    )
    return panic_lines[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AuxOS Release 0 QEMU UEFI boot verification.")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=DEFAULT_TARGET_DIR,
        help="Isolated Cargo target directory (default: /tmp/auxos-boot-target)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional path to write a structured JSON verification report",
    )
    args = parser.parse_args()

    machine = json.loads(MACHINE_JSON.read_text(encoding="utf-8"))
    verify_pinned_firmware(machine)

    print("[1/5] Building production and test-only UEFI + kernel binaries offline (--locked)...")
    artifacts = build_artifacts(args.target_dir)
    verify_production_isolation(artifacts)
    prod_loader_sha = sha256_file(artifacts["prod_loader"])
    prod_kernel_sha = sha256_file(artifacts["prod_kernel"])
    _, prod_loaded_sha = inspect_kernel_elf(artifacts["prod_kernel"])
    fault_text_span, _ = inspect_kernel_elf(artifacts["fault_kernel"])
    print(f"      BOOTX64.EFI sha256: {prod_loader_sha}")
    print(f"      KERNEL.ELF  sha256: {prod_kernel_sha}")

    print("[2/5] Running positive QEMU cold boot #1 (production binaries)...")
    boot1 = boot_qemu(machine, artifacts["prod_loader"], artifacts["prod_kernel"])
    parsed_boot1 = verify_positive_boot(boot1, machine, prod_kernel_sha, prod_loaded_sha)
    print(
        f"      PASS (exit={boot1.exit_code}, regions={parsed_boot1['region_count']}, "
        f"usable={int(parsed_boot1['memory_summary']['usable_bytes']) // (1024 * 1024)} MiB, "
        f"idt_selftest=pass)"
    )

    print("[3/5] Running positive QEMU cold boot #2 (determinism check)...")
    boot2 = boot_qemu(machine, artifacts["prod_loader"], artifacts["prod_kernel"])
    _ = verify_positive_boot(boot2, machine, prod_kernel_sha, prod_loaded_sha)
    if boot1.auxos_lines != boot2.auxos_lines:
        raise AssertionError(
            "Non-deterministic boot output between consecutive cold QEMU boots!\n"
            f"Boot 1:\n{boot1.auxos_lines}\nBoot 2:\n{boot2.auxos_lines}"
        )
    print(f"      PASS ({len(boot1.auxos_lines)} AUXOS_* lines identical across 2 cold boots)")

    print("[4/5] Running negative malformed-handoff QEMU boots (unmodified production KERNEL.ELF)...")
    negative_results: dict[str, str] = {}
    for fault_mode, expected_reason in NEGATIVE_CASES:
        neg_run = boot_qemu(
            machine,
            artifacts["fault_loader"],
            artifacts["prod_kernel"],
            fault_mode=fault_mode,
        )
        line = verify_negative_boot(neg_run, machine, expected_reason)
        negative_results[fault_mode] = line
        print(f"      PASS {fault_mode:28s} -> {line} (exit={neg_run.exit_code})")

    print("[5/5] Running fatal #UD exception vector QEMU boot (unmodified production BOOTX64.EFI)...")
    exc_run = boot_qemu(machine, artifacts["prod_loader"], artifacts["fault_kernel"])
    exc_line = verify_fatal_exception_boot(exc_run, machine, fault_text_span)
    print(f"      PASS -> {exc_line} (exit={exc_run.exit_code})")

    report = {
        "machine": machine["name"],
        "qemu_version": machine["qemu_version"],
        "binaries": {
            "prod_loader_sha256": prod_loader_sha,
            "prod_kernel_sha256": prod_kernel_sha,
            "prod_kernel_loaded_sha256": prod_loaded_sha,
        },
        "positive_boot": parsed_boot1,
        "deterministic_cold_boots": 2,
        "negative_handoff_boots": negative_results,
        "fatal_exception_boot": exc_line,
        "status": "PASS",
    }

    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote verification report to {args.report}")

    print("ALL AUXOS BOOT VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
