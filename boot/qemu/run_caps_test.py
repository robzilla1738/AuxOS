#!/usr/bin/env python3
"""QEMU CAPS integration verification harness for AuxOS Release 0 (CAPS).

Builds the production UEFI loader and freestanding kernel offline with `--locked`,
checks production isolation, runs a cold QEMU UEFI boot, and requires the production
kernel's `auxos-kernel-caps` self-test to prove rights attenuation, escalation/depth
refusal, generation validation/retirement, branch revocation, sibling independence,
and deferred reclamation in the live kernel.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import run_boot_test as boot_harness  # noqa: E402

EXPECTED_CAPS_SELFTEST = (
    "AUXOS_CAPS_SELFTEST status=pass derive=attenuated escalation=rejected depth=bounded "
    "generation=stale slot=retired revoke=branch sibling=valid reclaim=deferred"
)


def verify_caps_boot(run: boot_harness.BootRun, machine: dict) -> str:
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
        f"Unexpected bootstrap failure:\n{run.raw_serial}",
    )
    boot_harness.check(
        "AUXOS_BOOT_READY status=ok" in run.auxos_lines,
        f"Missing AUXOS_BOOT_READY:\n{run.raw_serial}",
    )
    selftest_lines = [
        line for line in run.auxos_lines if line.startswith("AUXOS_CAPS_SELFTEST")
    ]
    boot_harness.check(
        selftest_lines == [EXPECTED_CAPS_SELFTEST],
        "CAPS selftest evidence mismatch:\n"
        f"expected:\n[{EXPECTED_CAPS_SELFTEST}]\nactual:\n{selftest_lines}\n"
        f"full:\n{run.raw_serial}",
    )
    return selftest_lines[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AuxOS Release 0 QEMU CAPS verification.")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=Path("/tmp/auxos-caps-target"),
        help="Isolated Cargo target directory (default: /tmp/auxos-caps-target)",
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

    print("[1/2] Building production UEFI loader and kernel offline (--locked)...")
    artifacts = boot_harness.build_artifacts(args.target_dir)
    boot_harness.verify_production_isolation(artifacts)
    loader_sha = boot_harness.sha256_file(artifacts["prod_loader"])
    kernel_sha = boot_harness.sha256_file(artifacts["prod_kernel"])
    _, loaded_sha = boot_harness.inspect_kernel_elf(artifacts["prod_kernel"])
    print(f"      BOOTX64.EFI sha256: {loader_sha}")
    print(f"      KERNEL.ELF  sha256: {kernel_sha}")

    print("[2/2] Running cold QEMU boot (production binaries)...")
    run = boot_harness.boot_qemu(
        machine, artifacts["prod_loader"], artifacts["prod_kernel"]
    )
    selftest_line = verify_caps_boot(run, machine)
    print(f"      PASS (exit={run.exit_code}) {selftest_line}")

    report = {
        "task": "CAPS",
        "status": "PASS",
        "machine": machine["name"],
        "qemu_version": machine["qemu_version"],
        "environment": "qemu-emulated-x86_64",
        "binaries": {
            "prod_loader_sha256": loader_sha,
            "prod_kernel_sha256": kernel_sha,
            "prod_kernel_loaded_sha256": loaded_sha,
        },
        "caps_selftest_line": selftest_line,
        "cold_boots": 1,
    }
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"Wrote verification report to {args.report}")

    print("ALL AUXOS CAPS VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
