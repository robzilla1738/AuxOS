#!/usr/bin/env python3
"""Boot an AuxOS VM preview raw image with and without a virtio-net device.

Stdlib-only Python 3.10+. The drill proves the kernel's polled legacy virtio-net
driver brings up QEMU's `virtio-net-pci` device on the VM preview image and that
boot remains healthy when no network device is attached:

- with_net: boot with `-netdev user,id=n0` and
  `virtio-net-pci,netdev=n0,addr=0x3`, assert the serial log emits
  `AUXOS_VM_NET status=present ... link=up` with a non-zero unicast MAC, and
  that boot reaches `AUXOS_BOOT_READY status=ok`.
- without_net: boot with `-net none`, assert the serial log emits
  `AUXOS_VM_NET status=absent reason=...` and still reaches
  `AUXOS_BOOT_READY status=ok`.

The explicit `addr=0x4` on `virtio-rng-pci` keeps the entropy device from
shifting virtio-blk/rng PCI discovery while OVMF boots the active A/B kernel
slot. QEMU is always terminated on timeout or failure; the JSON report is
written even when a case fails.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_QEMU = "/opt/homebrew/bin/qemu-system-x86_64"
DEFAULT_CODE = "/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
DEFAULT_VARS = "/opt/homebrew/share/qemu/edk2-i386-vars.fd"
NET_MARKER = "AUXOS_VM_NET"
PRESENT_RE = re.compile(
    r"AUXOS_VM_NET status=present mac=((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}) "
    r"link=(up|down)\r?$",
    re.MULTILINE,
)
ABSENT_RE = re.compile(
    r"AUXOS_VM_NET status=absent reason=([a-z0-9_]+)\r?$", re.MULTILINE
)
READY_MARKER = "AUXOS_BOOT_READY status=ok"
FAILURE_MARKERS = (
    "AUXOS_PANIC",
    "AUXOS_VM_FAIL",
    "AUXOS_VM_PREVIEW_FAIL",
    "AUXOS_VM_DESKTOP_FAIL",
    "AUXOS_HANDOFF_REJECTED",
)


class DrillError(RuntimeError):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise DrillError(message)


def serial_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def qemu_command(
    *,
    qemu: str,
    code_firmware: Path,
    vars_copy: Path,
    disk: Path,
    serial_path: Path,
    with_net: bool,
    kvm: bool,
) -> list[str]:
    """Exact QEMU arguments for one drill case (documented in the report)."""
    if kvm:
        cpu_args = ["-enable-kvm", "-cpu", "host"]
    else:
        cpu_args = ["-cpu", "qemu64,+smap,+smep"]
    cmd = [
        qemu,
        "-machine",
        "q35",
        *cpu_args,
        "-m",
        "512M",
        "-smp",
        "1",
        "-rtc",
        "base=2026-01-01T00:00:00,clock=vm",
        "-no-reboot",
        "-display",
        "none",
        "-serial",
        f"file:{serial_path}",
        "-monitor",
        "none",
    ]
    if with_net:
        cmd += [
            "-netdev",
            "user,id=n0",
            "-device",
            "virtio-net-pci,netdev=n0,addr=0x3",
        ]
    else:
        cmd += ["-net", "none"]
    cmd += [
        "-device",
        "virtio-rng-pci,addr=0x4",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={code_firmware}",
        "-drive",
        f"if=pflash,format=raw,file={vars_copy}",
        "-drive",
        f"if=none,id=vmdisk,format=raw,file={disk}",
        "-device",
        "virtio-blk-pci,drive=vmdisk,bootindex=1",
    ]
    return cmd


def stop_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_case(
    *,
    name: str,
    with_net: bool,
    image: Path,
    code_firmware: Path,
    vars_template: Path,
    qemu: str,
    out_dir: Path,
    kvm: bool,
    timeout: float,
) -> dict[str, object]:
    case_dir = out_dir / name
    case_dir.mkdir(parents=True, exist_ok=True)
    disk = case_dir / "disk.img"
    vars_copy = case_dir / "vars.fd"
    serial_path = case_dir / "serial.log"
    stderr_path = case_dir / "qemu-stderr.log"
    shutil.copyfile(image, disk)
    shutil.copyfile(vars_template, vars_copy)
    if serial_path.exists():
        serial_path.unlink()
    cmd = qemu_command(
        qemu=qemu,
        code_firmware=code_firmware,
        vars_copy=vars_copy,
        disk=disk,
        serial_path=serial_path,
        with_net=with_net,
        kvm=kvm,
    )
    started = time.monotonic()
    result: dict[str, object] = {
        "ok": False,
        "with_net": with_net,
        "qemu_args": cmd,
        "serial_log": str(serial_path),
        "marker": None,
        "error": None,
    }
    proc: subprocess.Popen[bytes] | None = None
    try:
        with stderr_path.open("wb") as stderr_file:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr_file,
            )
            deadline = started + timeout
            while True:
                text = serial_text(serial_path)
                if with_net:
                    done = bool(PRESENT_RE.search(text)) and READY_MARKER in text
                else:
                    done = bool(ABSENT_RE.search(text)) and READY_MARKER in text
                if done:
                    break
                for failure in FAILURE_MARKERS:
                    if failure in text:
                        raise DrillError(f"boot emitted failure marker {failure}")
                if proc.poll() is not None:
                    raise DrillError(
                        f"QEMU exited early with status {proc.returncode}"
                    )
                if time.monotonic() >= deadline:
                    tail = "\n".join(text.splitlines()[-12:])
                    raise DrillError(
                        f"serial did not reach expected {NET_MARKER} marker within "
                        f"{timeout}s; serial tail:\n{tail}"
                    )
                time.sleep(0.05)
        text = serial_text(serial_path)
        for failure in FAILURE_MARKERS:
            check(failure not in text, f"boot emitted failure marker {failure}")
        check(READY_MARKER in text, "boot did not reach AUXOS_BOOT_READY status=ok")
        if with_net:
            matches = PRESENT_RE.findall(text)
            check(bool(matches), "missing AUXOS_VM_NET status=present marker")
            mac_text, link = matches[-1]
            mac_bytes = [int(part, 16) for part in mac_text.split(":")]
            unicast = mac_bytes[0] & 1 == 0
            nonzero = any(mac_bytes)
            result.update(
                {
                    "present": True,
                    "link_up": link == "up",
                    "mac": mac_text.lower(),
                    "mac_unicast": unicast,
                    "mac_nonzero": nonzero,
                    "boot_ready": True,
                    "marker": lines_with(
                        text, f"{NET_MARKER} status=present"
                    )[-1],
                }
            )
            check(link == "up", f"link is {link!r}, expected up")
            check(nonzero, "MAC address is all zeros")
            check(unicast, f"MAC address {mac_text} has the multicast bit set")
        else:
            check(
                f"{NET_MARKER} status=present" not in text,
                "net marker reported present without a netdev",
            )
            matches = ABSENT_RE.findall(text)
            check(bool(matches), "missing AUXOS_VM_NET status=absent marker")
            result.update(
                {
                    "present": False,
                    "absent_reason": matches[-1],
                    "boot_ready": True,
                    "marker": lines_with(
                        text, f"{NET_MARKER} status=absent"
                    )[-1],
                }
            )
        result["ok"] = True
    except Exception as exc:  # noqa: BLE001 - recorded in the failure report
        result["error"] = str(exc)
    finally:
        if proc is not None:
            stop_process(proc)
        result["duration_seconds"] = round(time.monotonic() - started, 3)
    return result


def lines_with(text: str, needle: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if needle in line]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Probe virtio-net bring-up and absence on an AuxOS VM preview raw image."
    )
    parser.add_argument("--image", required=True, type=Path, help="raw GPT VM preview image")
    parser.add_argument("--qemu", default=DEFAULT_QEMU, help="qemu-system-x86_64 binary")
    parser.add_argument(
        "--code-firmware", type=Path, default=Path(DEFAULT_CODE), help="OVMF code firmware"
    )
    parser.add_argument(
        "--vars-template", type=Path, default=Path(DEFAULT_VARS), help="OVMF vars template"
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "target" / "verify-out" / "NET_DRILL",
        help="directory for disk copies, serial logs, and report",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="JSON report path (default: <out-dir>/report.json)",
    )
    parser.add_argument("--kvm", action="store_true", help="enable KVM acceleration")
    parser.add_argument(
        "--timeout", type=float, default=45.0, help="per-case serial timeout in seconds"
    )
    args = parser.parse_args(argv)

    out_dir: Path = args.out_dir
    report_path: Path = args.report or (out_dir / "report.json")
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    errors: list[str] = []
    for label, path in (
        ("image", args.image),
        ("qemu", Path(args.qemu)),
        ("code firmware", args.code_firmware),
        ("vars template", args.vars_template),
    ):
        if not path.is_file():
            errors.append(f"{label} not found: {path}")

    cases: dict[str, dict[str, object]] = {}
    if not errors:
        for name, with_net in (("with_net", True), ("without_net", False)):
            case = run_case(
                name=name,
                with_net=with_net,
                image=args.image,
                code_firmware=args.code_firmware,
                vars_template=args.vars_template,
                qemu=args.qemu,
                out_dir=out_dir,
                kvm=args.kvm,
                timeout=args.timeout,
            )
            cases[name] = case
            if not case["ok"]:
                errors.append(f"{name}: {case['error']}")

    report = {
        "schema": "auxos.vm_preview.net_drill.v1",
        "image": str(args.image),
        "qemu": args.qemu,
        "kvm": args.kvm,
        "cases": cases,
        "result": "pass" if not errors else "fail",
        "errors": errors,
    }
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"result": report["result"], "errors": errors, "report": str(report_path)}))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
