#!/usr/bin/env python3
"""Deterministic QEMU VM verification harness for AuxOS Release 0 (VM).

Builds the production UEFI loader and freestanding kernel offline with `--locked`,
checks the production image contains no test-only fault scaffolding, then runs two
cold QEMU UEFI boots and verifies physical-frame zeroing/reclamation, W^X paging,
two independent Ring-3 worker processes plus a Ring-3 supervisor, timer preemption,
and single-caller fault containment with deterministic serial evidence.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import run_boot_test as boot_harness  # noqa: E402

EXPECTED_VM_LINES = [
    "AUXOS_VM_PAGING status=pass kernel_wx=1 stack_guard_unmapped=1 user_isolation=1 nx=1 smep=1 smap=1",
    "AUXOS_VM_FRAMES status=pass zeroed_reuse=pass double_free=rejected unusable_free=rejected leak=0",
    "AUXOS_VM_USER pid=1 msg=supervisor_start",
    "AUXOS_VM_USER pid=1 msg=supervisor_verified",
    "AUXOS_VM_FAULT pid=2 vec=14 err=0x5 cr2=0x2000000 action=terminated",
    "AUXOS_VM_USER pid=3 msg=worker_b_spawn_denied",
    "AUXOS_VM_USER pid=3 msg=worker_b_done",
    "AUXOS_VM_RECLAIM status=pass process_zero_checks=3 leak=0",
    "AUXOS_VM_SCHED status=pass timer_preemption=observed thread_states=pass",
    "AUXOS_VM_SUMMARY status=pass supervisor=user_mode processes=3 fault_contained=1 spawn_denied=1 reclamation=complete",
]


def verify_vm_boot(run: boot_harness.BootRun, machine: dict) -> list[str]:
    expected_exit = machine["debug_exit"]["exit_codes"]["ok"]
    boot_harness.check(
        run.exit_code == expected_exit,
        f"Expected QEMU exit {expected_exit}, got {run.exit_code}\n"
        f"stdout:\n{run.raw_serial}\nstderr:\n{run.stderr}",
    )
    boot_harness.check(
        not any(line.startswith("AUXOS_PANIC") for line in run.auxos_lines),
        f"Unexpected kernel panic:\n{run.raw_serial}",
    )
    boot_harness.check(
        not any(line.startswith("AUXOS_VM_FAIL") for line in run.auxos_lines),
        f"Unexpected VM failure:\n{run.raw_serial}",
    )
    boot_harness.check(
        "AUXOS_BOOT_READY status=ok" in run.auxos_lines,
        f"Missing AUXOS_BOOT_READY:\n{run.raw_serial}",
    )
    vm_lines = [line for line in run.auxos_lines if line.startswith("AUXOS_VM_")]
    boot_harness.check(
        vm_lines == EXPECTED_VM_LINES,
        "VM serial evidence mismatch:\n"
        f"expected:\n{EXPECTED_VM_LINES}\nactual:\n{vm_lines}\nfull:\n{run.raw_serial}",
    )
    return vm_lines


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AuxOS Release 0 QEMU VM verification.")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=Path("/tmp/auxos-vm-target"),
        help="Isolated Cargo target directory (default: /tmp/auxos-vm-target)",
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

    print("[1/3] Building production UEFI loader and kernel offline (--locked)...")
    artifacts = boot_harness.build_artifacts(args.target_dir)
    boot_harness.verify_production_isolation(artifacts)
    loader_sha = boot_harness.sha256_file(artifacts["prod_loader"])
    kernel_sha = boot_harness.sha256_file(artifacts["prod_kernel"])
    loaded_span, loaded_sha = boot_harness.inspect_kernel_elf(artifacts["prod_kernel"])
    print(f"      BOOTX64.EFI sha256: {loader_sha}")
    print(f"      KERNEL.ELF  sha256: {kernel_sha}")

    print("[2/3] Running cold QEMU boot #1 (production binaries)...")
    run1 = boot_harness.boot_qemu(
        machine, artifacts["prod_loader"], artifacts["prod_kernel"]
    )
    vm_lines_1 = verify_vm_boot(run1, machine)
    print(f"      PASS (exit={run1.exit_code}, {len(vm_lines_1)} VM records)")

    print("[3/3] Running cold QEMU boot #2 (determinism check)...")
    run2 = boot_harness.boot_qemu(
        machine, artifacts["prod_loader"], artifacts["prod_kernel"]
    )
    vm_lines_2 = verify_vm_boot(run2, machine)
    boot_harness.check(
        vm_lines_1 == vm_lines_2,
        f"Non-deterministic VM evidence across cold boots:\n{vm_lines_1}\n{vm_lines_2}",
    )
    print(f"      PASS ({len(vm_lines_1)} VM records identical across 2 cold boots)")

    report = {
        "task": "VM",
        "status": "PASS",
        "machine": machine["name"],
        "qemu_version": machine["qemu_version"],
        "environment": "qemu-emulated-x86_64",
        "binaries": {
            "prod_loader_sha256": loader_sha,
            "prod_kernel_sha256": kernel_sha,
            "prod_kernel_loaded_sha256": loaded_sha,
            "prod_kernel_text_span": [loaded_span[0], loaded_span[1]],
        },
        "cold_boots": 2,
        "deterministic_vm_records": True,
        "vm_lines": vm_lines_1,
    }

    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"Wrote verification report to {args.report}")

    print("ALL AUXOS VM VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
