#!/usr/bin/env python3
"""Cold-QEMU two-core verification harness for AuxOS `SMP` (Release 1).

Builds the production UEFI loader and freestanding kernel offline with `--locked`,
checks production isolation, and runs two cold QEMU UEFI boots with `-smp 2`. The
boots must bring up both cores from ACPI MADT, keep all existing Release 0 VM records
byte-for-byte intact, schedule four Ring-3 workers (two per core) with timer preemption
on both cores, execute the model-compared authority/interleave script on both cores,
interleave a real Ring-3 process exit with transfer/revoke decisions, verify cross-core
TLB shootdown quiescence for remap/unmap (old -> new -> absent) with no stale access,
and finish with zero frame leak.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import run_boot_test as boot_harness  # noqa: E402
import run_vm_test as vm_harness  # noqa: E402

EXPECTED_TOPOLOGY = {
    "cores": "2",
    "bsp_apic_id": "0",
}
EXPECTED_BRINGUP = {
    "status": "pass",
    "cores": "2",
    "online": "2",
    "low_trampoline_unmapped": "1",
}
EXPECTED_SCHED = (
    "AUXOS_SMP_SCHED status=pass tasks=4 cpu0_tasks=2 cpu1_tasks=2 "
    "preemptions_cpu0=observed preemptions_cpu1=observed frame_leak=0"
)
EXPECTED_TLB = (
    "AUXOS_SMP_TLB status=pass old=0x41 new=0x42 remap_observed=1 stale_access=0 "
    "shootdowns=2 acks=complete unmapped_quiesced=1 frames_reclaimed=1"
)
EXPECTED_AUTH = (
    "AUXOS_SMP_AUTH status=pass decisions=16 mismatches=0 "
    "model=auxos-kernel-smp cores=2"
)
EXPECTED_SELFTEST = (
    "AUXOS_SMP_SELFTEST status=pass cores=2 "
    "interleave=revoke,map,transfer,exit model_match=1 no_stale_access=1 frame_leak=0"
)
EXPECTED_INTERLEAVE = [
    (0, 0, "model", "setup_match"),
    (1, 0, "model", "setup_match"),
    (2, 0, "model", "setup_match"),
    (3, 0, "model", "setup_match"),
    (4, 0, "model", "setup_match"),
    (5, 0, "model", "setup_match"),
    (6, 0, "model", "setup_match"),
    (7, 1, "process_exit", "ring3_start"),
    (8, 0, "transfer", "queue_match"),
    (9, 1, "process_exit", "ring3_reaped_cpu1"),
    (10, 0, "map", "probe_old_mapped"),
    (11, 1, "map", "tlb_read_old_ok"),
    (12, 1, "revoke", "decision_match"),
    (13, 0, "map", "remap_new_shootdown_ack"),
    (14, 1, "map", "tlb_read_new_no_stale"),
    (15, 0, "transfer", "receive_rejected_match"),
    (16, 1, "revoke", "admit_denied_match"),
    (17, 0, "map", "unmap_quiesced_absent"),
    (18, 0, "revoke", "reclaim_revoked_match"),
    (19, 1, "admit", "admit_sibling_match"),
    (20, 1, "transfer", "queue_task1_match"),
    (21, 0, "process_exit", "kill_task1_match"),
    (22, 1, "process_exit", "reclaim_task1_match"),
]


def verify_smp_boot(run: boot_harness.BootRun, machine: dict) -> dict:
    expected_exit = machine["debug_exit"]["exit_codes"]["ok"]
    boot_harness.check(
        run.exit_code == expected_exit,
        f"Expected QEMU exit {expected_exit}, got {run.exit_code}\n"
        f"stdout:\n{run.raw_serial}\nstderr:\n{run.stderr}",
    )
    for prefix in ("AUXOS_PANIC", "AUXOS_VM_FAIL", "AUXOS_SMP_FAIL"):
        boot_harness.check(
            not any(line.startswith(prefix) for line in run.auxos_lines),
            f"Unexpected {prefix}:\n{run.raw_serial}",
        )
    boot_harness.check(
        "AUXOS_BOOT_READY status=ok" in run.auxos_lines,
        f"Missing AUXOS_BOOT_READY:\n{run.raw_serial}",
    )

    records: dict[str, dict[str, str]] = {}
    interleave: list[dict[str, str]] = []
    for line in run.auxos_lines:
        tag, kv = boot_harness.parse_kv(line)
        if tag == "AUXOS_SMP_INTERLEAVE":
            interleave.append(kv)
        else:
            records[tag] = kv

    boot_harness.check(
        records.get("AUXOS_SMP_TOPOLOGY") == EXPECTED_TOPOLOGY,
        f"SMP topology mismatch: {records.get('AUXOS_SMP_TOPOLOGY')}",
    )
    boot_harness.check(
        records.get("AUXOS_SMP_BRINGUP") == EXPECTED_BRINGUP,
        f"SMP bring-up mismatch: {records.get('AUXOS_SMP_BRINGUP')}",
    )
    expected_lines = {
        "AUXOS_SMP_SCHED": EXPECTED_SCHED,
        "AUXOS_SMP_TLB": EXPECTED_TLB,
        "AUXOS_SMP_AUTH": EXPECTED_AUTH,
        "AUXOS_SMP_SELFTEST": EXPECTED_SELFTEST,
    }
    for tag, expected in expected_lines.items():
        actual = [line for line in run.auxos_lines if line.startswith(f"{tag} ")]
        boot_harness.check(
            actual == [expected],
            f"{tag} mismatch:\nexpected: [{expected}]\nactual: {actual}",
        )

    vm_lines = [line for line in run.auxos_lines if line.startswith("AUXOS_VM_")]
    boot_harness.check(
        vm_lines == vm_harness.EXPECTED_VM_LINES,
        "Existing VM records changed on two-core boot:\n"
        f"expected:\n{vm_harness.EXPECTED_VM_LINES}\nactual:\n{vm_lines}",
    )

    boot_harness.check(
        len(interleave) == len(EXPECTED_INTERLEAVE),
        f"Unexpected interleave record count: {len(interleave)}",
    )
    for kv, (seq, core, operation, detail) in zip(interleave, EXPECTED_INTERLEAVE):
        boot_harness.check(
            kv
            == {
                "seq": str(seq),
                "core": str(core),
                "op": operation,
                "detail": detail,
            },
            f"Interleave mismatch at seq {seq}: actual={kv} expected={(seq, core, operation, detail)}",
        )
    operations = {kv["op"] for kv in interleave}
    boot_harness.check(
        {"revoke", "map", "transfer", "process_exit"}.issubset(operations),
        f"Interleave missing required operation types: {operations}",
    )
    cores_by_op: dict[str, set[str]] = {}
    for kv in interleave:
        cores_by_op.setdefault(kv["op"], set()).add(kv["core"])
    boot_harness.check(
        len(cores_by_op.get("map", set())) == 2,
        f"Map/TLB operations must span both cores: {cores_by_op}",
    )
    boot_harness.check(
        len(cores_by_op.get("revoke", set())) == 2,
        f"Revoke operations must span both cores: {cores_by_op}",
    )
    boot_harness.check(
        len(cores_by_op.get("transfer", set())) == 2,
        f"Transfer operations must span both cores: {cores_by_op}",
    )
    boot_harness.check(
        cores_by_op.get("process_exit", set()) == {"0", "1"},
        f"Process exit interleave must span both cores: {cores_by_op}",
    )

    summary_lines = [
        line
        for line in run.auxos_lines
        if line.startswith(
            (
                "AUXOS_SMP_TOPOLOGY ",
                "AUXOS_SMP_BRINGUP ",
                "AUXOS_SMP_SCHED ",
                "AUXOS_SMP_TLB ",
                "AUXOS_SMP_AUTH ",
                "AUXOS_SMP_SELFTEST ",
                "AUXOS_VM_",
                "AUXOS_BOOT_READY ",
            )
        )
    ]
    return {
        "summary_lines": summary_lines,
        "interleave_lines": [
            line for line in run.auxos_lines if line.startswith("AUXOS_SMP_INTERLEAVE ")
        ],
        "interleave_sequences": len(interleave),
        "interleave_operations": sorted(operations),
        "interleave_cores_by_operation": {
            operation: sorted(cores) for operation, cores in sorted(cores_by_op.items())
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AuxOS two-core QEMU SMP verification.")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=Path("/tmp/auxos-smp-target"),
        help="Isolated Cargo target directory (default: /tmp/auxos-smp-target)",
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
    smp_machine = dict(machine)
    smp_machine["smp"] = 2

    print("[1/3] Building production UEFI loader and kernel offline (--locked)...")
    artifacts = boot_harness.build_artifacts(args.target_dir)
    boot_harness.verify_production_isolation(artifacts)
    loader_sha = boot_harness.sha256_file(artifacts["prod_loader"])
    kernel_sha = boot_harness.sha256_file(artifacts["prod_kernel"])
    _, loaded_sha = boot_harness.inspect_kernel_elf(artifacts["prod_kernel"])
    print(f"      BOOTX64.EFI sha256: {loader_sha}")
    print(f"      KERNEL.ELF  sha256: {kernel_sha}")

    print("[2/3] Running cold two-core QEMU boot #1 (production binaries)...")
    run1 = boot_harness.boot_qemu(
        smp_machine, artifacts["prod_loader"], artifacts["prod_kernel"]
    )
    parsed1 = verify_smp_boot(run1, smp_machine)
    print(
        f"      PASS (exit={run1.exit_code}, interleave={parsed1['interleave_sequences']} records, "
        f"auth=16 decisions, tlb=0 stale)"
    )

    print("[3/3] Running cold two-core QEMU boot #2 (determinism check)...")
    run2 = boot_harness.boot_qemu(
        smp_machine, artifacts["prod_loader"], artifacts["prod_kernel"]
    )
    parsed2 = verify_smp_boot(run2, smp_machine)
    boot_harness.check(
        parsed1["summary_lines"] == parsed2["summary_lines"]
        and parsed1["interleave_lines"] == parsed2["interleave_lines"],
        "Non-deterministic SMP evidence across cold boots:\n"
        f"boot1:\n{parsed1['summary_lines']}\nboot2:\n{parsed2['summary_lines']}",
    )
    print(
        f"      PASS ({len(parsed1['summary_lines'])} summary + "
        f"{parsed1['interleave_sequences']} interleave lines identical)"
    )

    report = {
        "task": "SMP",
        "status": "PASS",
        "machine": machine["name"],
        "smp": 2,
        "qemu_version": machine["qemu_version"],
        "environment": "qemu-emulated-x86_64-smp2",
        "binaries": {
            "prod_loader_sha256": loader_sha,
            "prod_kernel_sha256": kernel_sha,
            "prod_kernel_loaded_sha256": loaded_sha,
        },
        "cold_boots": 2,
        "deterministic_smp_evidence": True,
        "smp_interleave_sequences": parsed1["interleave_sequences"],
        "smp_interleave_operations": parsed1["interleave_operations"],
        "smp_interleave_cores_by_operation": parsed1["interleave_cores_by_operation"],
        "smp_summary_lines": parsed1["summary_lines"],
        "smp_interleave_lines": parsed1["interleave_lines"],
    }
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"Wrote verification report to {args.report}")

    print("ALL AUXOS SMP VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
