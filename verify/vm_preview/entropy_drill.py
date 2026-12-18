#!/usr/bin/env python3
"""Boot an AuxOS VM preview raw image with and without a hardware entropy device.

Stdlib-only Python 3.10+. The drill proves the kernel's fail-closed entropy policy:

- with_virtio_rng: boot with `-device virtio-rng-pci,addr=0x4` on a CPU without
  RDRAND (`qemu64`), assert the serial log emits
  `AUXOS_VM_ENTROPY status=ready source=virtio-rng ...` and reaches the lock
  screen.
- without_rng: boot with no RNG device and no RDRAND, assert the serial log emits
  `AUXOS_VM_ENTROPY status=degraded source=timer-fallback ...` plus
  `AUXOS_VM_CAPS status=pass`, submit a setup passphrase through the QEMU monitor,
  and assert setup fails closed with `AUXOS_VM_LOCK status=error mode=setup
  reason=no_entropy`.

Each case uses a fresh disk copy; QEMU is always terminated on timeout or failure
and the JSON report is written even when a case fails. It performs no
planning-ledger writes and makes no physical-hardware claim.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_QEMU = "/opt/homebrew/bin/qemu-system-x86_64"
DEFAULT_CODE = "/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
DEFAULT_VARS = "/opt/homebrew/share/qemu/edk2-i386-vars.fd"
READY_MARKER = "AUXOS_BOOT_READY status=ok"
CAPS_MARKER = "AUXOS_VM_CAPS status=pass"
LOCK_MARKER_RE = re.compile(r"AUXOS_VM_LOCK status=locked mode=(setup|unlock)")
WITH_RNG_ENTROPY_RE = re.compile(
    r"AUXOS_VM_ENTROPY status=ready source=virtio-rng rdrand=[01] virtio_rng=1"
)
DEGRADED_ENTROPY_MARKER = (
    "AUXOS_VM_ENTROPY status=degraded source=timer-fallback rdrand=0 virtio_rng=0"
)
NO_ENTROPY_LOCK_MARKER = (
    "AUXOS_VM_LOCK status=error mode=setup reason=no_entropy attempts=0"
)
DESKTOP_READY_MARKER = "AUXOS_VM_DESKTOP status=ready mode=interactive"
SETUP_PASSPHRASE = "auxostest"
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


def lines_with(text: str, needle: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if needle in line]


def line_count(serial_path: Path) -> int:
    return len(serial_text(serial_path).splitlines())


def wait_for(predicate, timeout: float, message: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise DrillError(message)


class QemuMonitor:
    def __init__(self, socket_path: Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        deadline = time.monotonic() + 10
        while True:
            try:
                self.sock.connect(str(socket_path))
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        self._read_prompt()

    def _read_prompt(self) -> str:
        buf = b""
        while b"(qemu) " not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise DrillError("QEMU monitor closed unexpectedly")
            buf += chunk
        return buf.decode("utf-8", errors="replace")

    def command(self, line: str) -> str:
        self.sock.sendall((line + "\n").encode("ascii"))
        return self._read_prompt()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def qemu_command(
    *,
    qemu: str,
    code_firmware: Path,
    vars_copy: Path,
    disk: Path,
    serial_path: Path,
    monitor_path: Path,
    with_rng: bool,
) -> list[str]:
    """Exact QEMU arguments for one drill case (documented in the report)."""
    cmd = [
        qemu,
        "-machine",
        "q35",
        "-cpu",
        "qemu64,+smap,+smep",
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
        f"unix:{monitor_path},server,nowait",
        "-net",
        "none",
    ]
    if with_rng:
        # Pin the entropy device away from virtio-blk's PCI slot so OVMF still
        # boots the AuxFS disk directly.
        cmd += ["-device", "virtio-rng-pci,addr=0x4"]
    cmd += [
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


def type_lock_text(
    monitor: QemuMonitor,
    serial_path: Path,
    *,
    field: str,
    text: str,
    timeout: float,
) -> None:
    """Send lock-screen keys one at a time, waiting for each length marker."""
    for index, ch in enumerate(text, start=1):
        check(ch.isascii() and ch.isalnum(), f"unsupported lock input character {ch!r}")
        before = line_count(serial_path)
        monitor.command(f"sendkey {ch.lower()}")
        needle = f"AUXOS_VM_LOCK status=input field={field} len={index}"
        wait_for(
            lambda needle=needle, before=before: any(
                line.strip() == needle
                for line in serial_text(serial_path).splitlines()[before:]
            ),
            timeout,
            f"lock key {ch!r} did not emit {needle!r}",
        )


def submit_setup_without_entropy(
    monitor: QemuMonitor,
    serial_path: Path,
    timeout: float,
) -> None:
    type_lock_text(
        monitor,
        serial_path,
        field="pass",
        text=SETUP_PASSPHRASE,
        timeout=timeout,
    )
    before_tab = line_count(serial_path)
    monitor.command("sendkey tab")
    wait_for(
        lambda: any(
            line.strip() == "AUXOS_VM_LOCK status=focus field=confirm"
            for line in serial_text(serial_path).splitlines()[before_tab:]
        ),
        timeout,
        "setup lock screen did not switch focus to confirm field",
    )
    type_lock_text(
        monitor,
        serial_path,
        field="confirm",
        text=SETUP_PASSPHRASE,
        timeout=timeout,
    )
    before_submit = line_count(serial_path)
    monitor.command("sendkey ret")
    wait_for(
        lambda: any(
            line.strip() == NO_ENTROPY_LOCK_MARKER
            for line in serial_text(serial_path).splitlines()[before_submit:]
        ),
        timeout,
        f"setup submission did not emit {NO_ENTROPY_LOCK_MARKER!r}",
    )


def run_case(
    *,
    name: str,
    with_rng: bool,
    image: Path,
    code_firmware: Path,
    vars_template: Path,
    qemu: str,
    out_dir: Path,
    timeout: float,
) -> dict[str, object]:
    case_dir = out_dir / name
    case_dir.mkdir(parents=True, exist_ok=True)
    disk = case_dir / "disk.img"
    vars_copy = case_dir / "vars.fd"
    serial_path = case_dir / "serial.log"
    # Unix domain socket paths are limited to ~104 bytes; keep the monitor socket in a
    # short /tmp directory independent of the report output path depth.
    monitor_dir = Path(tempfile.mkdtemp(prefix="auxent-", dir="/tmp"))
    monitor_path = monitor_dir / "m.sock"
    stderr_path = case_dir / "qemu-stderr.log"
    shutil.copyfile(image, disk)
    shutil.copyfile(vars_template, vars_copy)
    if serial_path.exists():
        serial_path.unlink()
    if monitor_path.exists():
        monitor_path.unlink()
    cmd = qemu_command(
        qemu=qemu,
        code_firmware=code_firmware,
        vars_copy=vars_copy,
        disk=disk,
        serial_path=serial_path,
        monitor_path=monitor_path,
        with_rng=with_rng,
    )
    started = time.monotonic()
    result: dict[str, object] = {
        "ok": False,
        "with_rng": with_rng,
        "qemu_args": cmd,
        "serial_log": str(serial_path),
        "marker": None,
        "error": None,
    }
    proc: subprocess.Popen[bytes] | None = None
    monitor: QemuMonitor | None = None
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
                if with_rng:
                    lock_ready = bool(LOCK_MARKER_RE.search(text))
                    entropy_ready = bool(WITH_RNG_ENTROPY_RE.search(text))
                    done = lock_ready and entropy_ready and READY_MARKER in text
                else:
                    lock_ready = (
                        "AUXOS_VM_LOCK status=locked mode=setup" in text
                    )
                    done = (
                        lock_ready
                        and READY_MARKER in text
                        and CAPS_MARKER in text
                        and DEGRADED_ENTROPY_MARKER in text
                    )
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
                    tail = "\n".join(text.splitlines()[-16:])
                    raise DrillError(
                        f"serial did not reach expected markers within {timeout}s; "
                        f"serial tail:\n{tail}"
                    )
                time.sleep(0.05)

            monitor = QemuMonitor(monitor_path)
            if with_rng:
                text = serial_text(serial_path)
                for failure in FAILURE_MARKERS:
                    check(failure not in text, f"boot emitted failure marker {failure}")
                check(READY_MARKER in text, "boot did not reach AUXOS_BOOT_READY status=ok")
                check(
                    "source=timer-fallback" not in text,
                    "kernel reported timer fallback despite virtio-rng",
                )
                matches = WITH_RNG_ENTROPY_RE.findall(text)
                check(
                    bool(matches),
                    "missing AUXOS_VM_ENTROPY status=ready source=virtio-rng marker",
                )
                lock_match = LOCK_MARKER_RE.search(text)
                check(lock_match is not None, "lock screen marker missing")
                result.update(
                    {
                        "lock_mode": lock_match.group(1),
                        "entropy": lines_with(
                            text, "AUXOS_VM_ENTROPY status=ready"
                        )[-1],
                        "marker": lines_with(
                            text, "AUXOS_VM_ENTROPY status=ready"
                        )[-1],
                    }
                )
            else:
                text = serial_text(serial_path)
                for failure in FAILURE_MARKERS:
                    check(failure not in text, f"boot emitted failure marker {failure}")
                check(READY_MARKER in text, "boot did not reach AUXOS_BOOT_READY status=ok")
                check(CAPS_MARKER in text, "AUXOS_VM_CAPS status=pass marker missing")
                check(
                    "AUXOS_VM_ENTROPY status=ready" not in text,
                    "kernel reported ready entropy without a hardware source",
                )
                check(
                    DEGRADED_ENTROPY_MARKER in text,
                    "missing degraded timer-fallback entropy marker",
                )
                submit_setup_without_entropy(monitor, serial_path, timeout)
                text = serial_text(serial_path)
                check(
                    NO_ENTROPY_LOCK_MARKER in text,
                    "setup did not fail closed with no_entropy",
                )
                check(
                    DESKTOP_READY_MARKER not in text,
                    "desktop became ready without hardware entropy",
                )
                check(
                    "AUXOS_VM_LOCK status=setup reason=created" not in text,
                    "setup created auth record without hardware entropy",
                )
                check(
                    "AUXOS_VM_WORKSPACE " not in text,
                    "workspace initialized without hardware entropy",
                )
                result.update(
                    {
                        "entropy": DEGRADED_ENTROPY_MARKER,
                        "lock_error": NO_ENTROPY_LOCK_MARKER,
                        "marker": NO_ENTROPY_LOCK_MARKER,
                    }
                )
        result["ok"] = True
    except Exception as exc:  # noqa: BLE001 - recorded in the failure report
        result["error"] = str(exc)
    finally:
        if monitor is not None:
            monitor.close()
        if proc is not None:
            stop_process(proc)
        shutil.rmtree(monitor_dir, ignore_errors=True)
        result["duration_seconds"] = round(time.monotonic() - started, 3)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Probe hardware entropy bring-up and fail-closed degraded boot on an AuxOS VM preview raw image."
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
        default=REPO_ROOT / "target" / "verify-out" / "ENTROPY_DRILL",
        help="directory for disk copies, serial logs, and report",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="JSON report path (default: <out-dir>/report.json)",
    )
    parser.add_argument(
        "--timeout", type=float, default=90.0, help="per-case serial timeout in seconds"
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
        for name, with_rng in (("with_virtio_rng", True), ("without_rng", False)):
            case = run_case(
                name=name,
                with_rng=with_rng,
                image=args.image,
                code_firmware=args.code_firmware,
                vars_template=args.vars_template,
                qemu=args.qemu,
                out_dir=out_dir,
                timeout=args.timeout,
            )
            cases[name] = case
            if not case["ok"]:
                errors.append(f"{name}: {case['error']}")

    report = {
        "schema": "auxos.vm_preview.entropy_drill.v1",
        "image": str(args.image),
        "qemu": args.qemu,
        "cases": cases,
        "result": "pass" if not errors else "fail",
        "errors": errors,
    }
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"result": report["result"], "errors": errors, "report": str(report_path)}))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
