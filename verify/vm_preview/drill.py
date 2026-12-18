#!/usr/bin/env python3
"""Boot an AuxOS VM preview image in QEMU OVMF and exercise the clean desktop.

Stdlib-only Python 3.10+. The check captures serial markers, screendumps the UEFI
framebuffer through the QEMU monitor, injects PS/2 keyboard events, navigates the
workspace apps, and (for the writable raw image) reboots to verify AuxFS persistence.
It performs no planning-ledger writes and makes no physical hardware claim.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_QEMU = "/opt/homebrew/bin/qemu-system-x86_64"
DEFAULT_CODE = "/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
DEFAULT_VARS = "/opt/homebrew/share/qemu/edk2-i386-vars.fd"
READY_MARKER = "AUXOS_VM_DESKTOP status=ready mode=interactive"
LOCK_SETUP_MARKER = "AUXOS_VM_LOCK status=locked mode=setup"
LOCK_UNLOCK_MARKER = "AUXOS_VM_LOCK status=locked mode=unlock"
ENTROPY_READY_MARKER = "AUXOS_VM_ENTROPY status=ready"
ENTROPY_SOURCES = ("virtio-rng", "rdrand")
SETUP_PASSPHRASE = "auxostest"
WRONG_PASSPHRASE = "wrongpass"
# The draft canary is a runtime-assembled snippet: bare "# Draft" also exists as
# a literal inside the bundled desktop ELF stored in the image, so it would be a
# false positive even on a blank image.
PLAINTEXT_CANARIES = (b"helloauxos", b"# Draft\n\n## ideas.md")
FAILURE_MARKERS = (
    "AUXOS_PANIC",
    "AUXOS_VM_FAIL",
    "AUXOS_VM_PREVIEW_FAIL",
    "AUXOS_VM_DESKTOP_FAIL",
    "AUXOS_HANDOFF_REJECTED",
)

# Grant app security demo sequence after opening the app.
KEY_MARKERS = (
    ("tab", "app=Grant windows=4 focus=0 grant=GRANTED grant_focus=1 reads_ok=0 reads_denied=0 counter=0"),
    ("ret", "app=Grant windows=4 focus=0 grant=GRANTED grant_focus=1 reads_ok=0 reads_denied=0 counter=1"),
    ("r", "app=Grant windows=4 focus=0 grant=REVOKED grant_focus=1 reads_ok=0 reads_denied=0 counter=1"),
    ("tab", "app=Grant windows=4 focus=0 grant=REVOKED grant_focus=0 reads_ok=0 reads_denied=0 counter=1"),
    ("ret", "app=Grant windows=4 focus=0 grant=REVOKED grant_focus=0 reads_ok=0 reads_denied=1 counter=1"),
)
KEY_ESCAPE = 27
KEY_BACKSPACE = 8
KEY_TAB = 9
KEY_ENTER = 13
KEY_UP = 0x101
KEY_DOWN = 0x102
KEY_LEFT = 0x103
KEY_RIGHT = 0x104


class PreviewError(RuntimeError):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise PreviewError(message)


def parse_ppm(data: bytes) -> tuple[int, int, bytes]:
    parts = data.split(b"\n", 3)
    check(len(parts) == 4 and parts[0] == b"P6", "screendump is not a binary P6 PPM")
    width, height = (int(v) for v in parts[1].split())
    check(int(parts[2]) == 255, "screendump is not 8-bit RGB")
    pixels = parts[3]
    check(len(pixels) == width * height * 3, "screendump pixel byte count mismatch")
    return width, height, pixels


def pixel_stats(pixels: bytes) -> dict[str, int]:
    stride = 3
    sample = pixels[:: stride * 16]
    counts: dict[bytes, int] = {}
    for index in range(0, len(pixels) - 2, stride * 16):
        key = pixels[index : index + 3]
        counts[key] = counts.get(key, 0) + 1
    background = max(counts, key=counts.get) if counts else b"\x00\x00\x00"
    changed = sum(
        1
        for index in range(0, len(pixels) - 2, stride * 16)
        if pixels[index : index + 3] != background
    )
    return {
        "sample_count": len(sample),
        "sampled_non_background": changed,
        "distinct_sampled_colors": len(counts),
    }


def ppm_to_png(ppm: bytes) -> bytes:
    width, height, pixels = parse_ppm(ppm)
    raw = b"".join(
        b"\x00" + pixels[y * width * 3 : (y + 1) * width * 3] for y in range(height)
    )

    def chunk(tag: bytes, payload: bytes) -> bytes:
        return (
            struct.pack(">I", len(payload))
            + tag
            + payload
            + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 6))
        + chunk(b"IEND", b"")
    )


class QemuMonitor:
    def __init__(self, socket_path: Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        deadline = time.time() + 10
        while True:
            try:
                self.sock.connect(str(socket_path))
                break
            except OSError:
                if time.time() >= deadline:
                    raise
                time.sleep(0.05)
        self._read_prompt()

    def _read_prompt(self) -> str:
        buf = b""
        while b"(qemu) " not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise PreviewError("QEMU monitor closed unexpectedly")
            buf += chunk
        return buf.decode("utf-8", errors="replace")

    def command(self, line: str) -> str:
        self.sock.sendall((line + "\n").encode("ascii"))
        return self._read_prompt()

    def quit(self) -> None:
        try:
            self.sock.sendall(b"quit\n")
        except OSError:
            pass
        self.close()

    def close(self) -> None:
        self.sock.close()


def serial_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def wait_for(predicate, timeout: float, message: str) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise PreviewError(message)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def terminal_marker(op: str, output: bytes) -> str:
    """Exact non-leaking AUXOS_VM_TERMINAL marker for a known output string."""
    first_line = output.split(b"\n", 1)[0]
    return (
        f"AUXOS_VM_TERMINAL status=ok op={op} output_len={len(output)} "
        f"output_sha256={sha256_hex(output)} first_len={len(first_line)} "
        f"first_sha256={sha256_hex(first_line)}"
    )


SNAPSHOT_RESTORE_OUTPUT = b"restore proposed; awaiting approval"
_SNAPSHOT_SAVED_RE = re.compile(
    r"AUXOS_VM_SNAPSHOT status=saved name=([a-z0-9._-]+) bytes=(\d+) chunks=(\d+)"
)
_SNAPSHOT_RESTORED_RE = re.compile(
    r"AUXOS_VM_SNAPSHOT status=restored name=([a-z0-9._-]+) files=(\d+)"
)
_AUDIT_LOADED_RE = re.compile(
    r"AUXOS_VM_AUDIT status=loaded entries=(\d+) discarded=(\d+)"
)


def parse_snapshot_saved(line: str) -> tuple[str, int, int] | None:
    """Parse a snapshot-saved serial marker into (name, bytes, chunks)."""
    match = _SNAPSHOT_SAVED_RE.fullmatch(line.strip())
    if match is None:
        return None
    return match.group(1), int(match.group(2)), int(match.group(3))


def snapshot_saved_output(name: str, bytes_len: int, chunks: int) -> bytes:
    """Deterministic terminal output for `snap save <name>`."""
    return f"snapshot saved: name={name} bytes={bytes_len} chunks={chunks}".encode("ascii")


def parse_snapshot_restored(line: str) -> tuple[str, int] | None:
    """Parse a snapshot-restored serial marker into (name, files)."""
    match = _SNAPSHOT_RESTORED_RE.fullmatch(line.strip())
    if match is None:
        return None
    return match.group(1), int(match.group(2))


def parse_audit_loaded_marker(text: str) -> tuple[int, int] | None:
    """Return (entries, discarded) from the most recent loaded audit marker."""
    matches = _AUDIT_LOADED_RE.findall(text)
    if not matches:
        return None
    entries, discarded = matches[-1]
    return int(entries), int(discarded)


def check_entropy_marker(text: str) -> None:
    check(
        "source=timer-fallback" not in text,
        "kernel fell back to timer entropy instead of hardware entropy",
    )
    sources = re.findall(
        r"AUXOS_VM_ENTROPY status=ready(?: [^\n]*)? source=([a-z-]+)", text
    )
    check(
        bool(sources) and sources[-1] in ENTROPY_SOURCES,
        f"kernel entropy marker missing or not a hardware source: {sources!r}",
    )


def line_count(serial_path: Path) -> int:
    return len(serial_text(serial_path).splitlines())


def scan_plaintext_canaries(
    path: Path, canaries: tuple[bytes, ...] = PLAINTEXT_CANARIES
) -> list[str]:
    """Return printable names of canaries present verbatim in `path` bytes."""
    if not canaries:
        return []
    overlap = max(len(canary) for canary in canaries) - 1
    found: set[str] = set()
    tail = b""
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(4 * 1024 * 1024)
            if not chunk:
                break
            window = tail + chunk
            for canary in canaries:
                if canary in window:
                    found.add(canary.decode("ascii", errors="replace"))
            if len(found) == len(canaries):
                break
            tail = window[-overlap:] if overlap > 0 else b""
    return sorted(found)


def keys_for_text(text: str) -> list[str]:
    keys: list[str] = []
    for ch in text:
        if ch == " ":
            keys.append("spc")
        elif ch.isalnum():
            keys.append(ch.lower())
        elif ch == ".":
            keys.append("dot")
        elif ch == "-":
            keys.append("minus")
        else:
            raise PreviewError(f"unsupported text key {ch!r}")
    return keys


class BootSession:
    def __init__(
        self,
        *,
        qemu: str,
        code_firmware: Path,
        vars_template: Path,
        image: Path,
        mode: str,
        disk: Path | None,
        serial_path: Path,
        work_dir: Path,
        kvm: bool,
        timeout: float,
    ):
        self.serial_path = serial_path
        self.timeout = timeout
        self.frames: list[str] = []
        work_dir.mkdir(parents=True, exist_ok=True)
        monitor_path = work_dir / "monitor.sock"
        self.monitor_socket = monitor_path
        if monitor_path.exists():
            monitor_path.unlink()
        if serial_path.exists():
            serial_path.unlink()
        vars_copy = work_dir / "vars.fd"
        shutil.copyfile(vars_template, vars_copy)
        cmd = [
            qemu,
            "-machine",
            "q35",
            *(
                ["-enable-kvm", "-cpu", "host"]
                if kvm
                else ["-cpu", "qemu64,+smap,+smep"]
            ),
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
            # Pin the entropy device away from virtio-blk's PCI slot so OVMF
            # still boots the AuxFS disk directly.
            "-device",
            "virtio-rng-pci,addr=0x4",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={code_firmware}",
            "-drive",
            f"if=pflash,format=raw,file={vars_copy}",
        ]
        if mode == "raw":
            check(disk is not None, "raw mode requires a writable disk copy")
            cmd += ["-drive", f"if=virtio,format=raw,file={disk}"]
        elif mode == "iso":
            cmd += [
                "-drive",
                f"if=none,id=cd0,media=cdrom,format=raw,readonly=on,file={image}",
                "-device",
                "ide-cd,drive=cd0,bootindex=1",
            ]
        else:
            raise PreviewError(f"unknown mode {mode}")
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.monitor: QemuMonitor | None = None

    def _ensure_monitor(self) -> QemuMonitor:
        if self.monitor is None:
            self.monitor = QemuMonitor(self.monitor_socket)
        return self.monitor

    def wait_lock_mode(self, *, expect_storage: bool) -> str:
        wait_for(
            lambda: (
                LOCK_SETUP_MARKER in serial_text(self.serial_path)
                or LOCK_UNLOCK_MARKER in serial_text(self.serial_path)
            ),
            self.timeout,
            f"serial did not reach a lock marker within {self.timeout}s",
        )
        text = serial_text(self.serial_path)
        for marker in FAILURE_MARKERS:
            check(marker not in text, f"boot emitted failure marker {marker}")
        check("AUXOS_BOOT_READY status=ok" in text, "BOOT_READY marker missing")
        check("AUXOS_VM_DESKTOP status=start" in text, "desktop start marker missing")
        check_entropy_marker(text)
        if expect_storage:
            check("AUXOS_VM_STORAGE status=present" in text, "raw disk storage not detected")
        else:
            check("AUXOS_VM_STORAGE status=absent" in text, "ISO mode should not report raw disk")
        check(READY_MARKER not in text, "desktop reported ready while still locked")
        check("AUXOS_VM_WORKSPACE " not in text, "workspace initialized while still locked")
        check("AUXOS_VM_KEY " not in text, "desktop emitted key markers while locked")
        self._ensure_monitor()
        if LOCK_SETUP_MARKER in text:
            return "setup"
        return "unlock"

    def wait_ready(self, *, expect_storage: bool) -> None:
        wait_for(
            lambda: READY_MARKER in serial_text(self.serial_path),
            self.timeout,
            f"serial did not reach {READY_MARKER!r} within {self.timeout}s",
        )
        text = serial_text(self.serial_path)
        for marker in FAILURE_MARKERS:
            check(marker not in text, f"boot emitted failure marker {marker}")
        check("AUXOS_BOOT_READY status=ok" in text, "BOOT_READY marker missing")
        check("AUXOS_VM_DESKTOP status=start" in text, "desktop start marker missing")
        check_entropy_marker(text)
        if expect_storage:
            check("AUXOS_VM_STORAGE status=present" in text, "raw disk storage not detected")
            check("AUXOS_VM_WORKSPACE storage=persistent" in text, "AuxFS workspace not persistent")
        else:
            check("AUXOS_VM_WORKSPACE storage=memory" in text, "ISO mode should use in-memory workspace")
        self._ensure_monitor()

    def wait_serial_line(self, needle: str, *, start_line: int = 0) -> str:
        wait_for(
            lambda: any(
                needle in line
                for line in serial_text(self.serial_path).splitlines()[start_line:]
            ),
            self.timeout,
            f"serial did not emit {needle!r} within {self.timeout}s",
        )
        return needle

    def lock_type(self, text: str, *, field: str, start_len: int = 0) -> int:
        """Send lock-screen keys one at a time, waiting for each length marker."""
        assert self.monitor is not None
        length = start_len
        for ch in text:
            keys = keys_for_text(ch)
            check(len(keys) == 1, f"unsupported lock input character {ch!r}")
            length += 1
            before = line_count(self.serial_path)
            self.monitor.command("sendkey " + keys[0])
            needle = f"AUXOS_VM_LOCK status=input field={field} len={length}"
            wait_for(
                lambda needle=needle, before=before: any(
                    line.strip() == needle
                    for line in serial_text(self.serial_path).splitlines()[before:]
                ),
                self.timeout,
                f"lock key {ch!r} did not emit {needle!r}",
            )
        return length

    def lock_tab(self, expect_field: str) -> None:
        assert self.monitor is not None
        before = line_count(self.serial_path)
        self.monitor.command("sendkey tab")
        self.wait_serial_line(
            f"AUXOS_VM_LOCK status=focus field={expect_field}", start_line=before
        )

    def lock_submit(self, expect_marker: str) -> int:
        assert self.monitor is not None
        before = line_count(self.serial_path)
        self.monitor.command("sendkey ret")
        self.wait_serial_line(expect_marker, start_line=before)
        return before

    def frames_since(self, start_line: int) -> list[str]:
        lines = serial_text(self.serial_path).splitlines()[start_line:]
        return [
            match.group(1)
            for line in lines
            if line.startswith("AUXOS_VM_DESKTOP status=frame ")
            and (match := re.search(r"sha256=([0-9a-f]{64})", line))
        ]

    def press(self, keys: list[str], expected_key: int, expected_fragment: str) -> None:
        assert self.monitor is not None
        before = line_count(self.serial_path)
        frame_before = len(self.frames)
        for key in keys:
            self.monitor.command("sendkey " + key)
            time.sleep(0.06)
        needle_key = f"AUXOS_VM_KEY key={expected_key} "
        wait_for(
            lambda: any(
                line.startswith(needle_key) and expected_fragment in line
                for line in serial_text(self.serial_path).splitlines()[before:]
            ),
            self.timeout,
            f"keys {keys!r} did not produce key={expected_key} {expected_fragment!r}",
        )
        wait_for(
            lambda: len(self.frames_since(before)) >= 1,
            self.timeout,
            f"no desktop frame after keys {keys!r}",
        )
        new_frames = self.frames_since(before)
        if new_frames:
            check(
                not self.frames or new_frames[-1] != self.frames[-1],
                f"frame pixels did not change after keys {keys!r}",
            )
            self.frames.extend(new_frames)
        _ = frame_before

    def type_keys(self, keys: list[str]) -> None:
        """Send keys one at a time, waiting for each key marker so no PS/2 byte is lost."""
        assert self.monitor is not None
        for key in keys:
            before = line_count(self.serial_path)
            self.monitor.command("sendkey " + key)
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_KEY ")
                    for line in serial_text(self.serial_path).splitlines()[before:]
                ),
                self.timeout,
                f"key {key!r} was not processed by the desktop",
            )

    def text(self, text: str, *, last_key: int, fragment: str) -> None:
        assert self.monitor is not None
        before = line_count(self.serial_path)
        for key in keys_for_text(text):
            self.monitor.command("sendkey " + key)
            time.sleep(0.035)
        wait_for(
            lambda: any(
                line.startswith(f"AUXOS_VM_KEY key={last_key} ") and fragment in line
                for line in serial_text(self.serial_path).splitlines()[before:]
            ),
            self.timeout,
            f"typing {text!r} did not reach expected state",
        )
        wait_for(
            lambda: len(self.frames_since(before)) >= 1,
            self.timeout,
            f"no desktop frame after typing {text!r}",
        )
        self.frames.extend(self.frames_since(before))

    def shot(self, out_dir: Path, index: int, stage: str) -> dict:
        assert self.monitor is not None
        ppm_path = out_dir / f"screen-{index}-{stage}.ppm"
        png_path = out_dir / f"screen-{index}-{stage}.png"
        temp_path = out_dir / f".screendump-{index}.ppm"
        # With -display none QEMU composes the display surface lazily; capture until two
        # consecutive dumps agree so screenshots always show the settled frame.
        last: bytes | None = None
        stable = 0
        data = b""
        for _ in range(12):
            if temp_path.exists():
                temp_path.unlink()
            time.sleep(0.2)
            self.monitor.command(f"screendump {temp_path}")
            wait_for(
                lambda: temp_path.exists() and temp_path.stat().st_size > 99,
                10,
                f"screendump {stage} missing",
            )
            data = temp_path.read_bytes()
            if last is not None and data == last:
                stable += 1
                if stable >= 2:
                    break
            else:
                stable = 0
            last = data
        if temp_path.exists():
            temp_path.unlink()
        ppm_path.write_bytes(data)

        width, height, pixels = parse_ppm(data)
        check(width >= 640 and height >= 400, f"unexpected framebuffer size {width}x{height}")
        stats = pixel_stats(pixels)
        check(stats["sampled_non_background"] > 20, f"{stage} screen has too little content")
        png_path.write_bytes(ppm_to_png(data))
        digest = hashlib.sha256(pixels).hexdigest()
        if self.frames:
            last = self.frames[-1]
            # Screenshot pixels may include the pointer; content must be deterministic per boot,
            # so only record the screenshot digest here.
        return {
            "stage": stage,
            "sha256": digest,
            "width": width,
            "height": height,
            "stats": stats,
            "png": png_path.name,
        }

    def close(self) -> None:
        if self.monitor is not None:
            self.monitor.quit()
            self.monitor = None
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def cleanup(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def drive_image(
    image: Path,
    *,
    mode: str,
    qemu: str,
    code_firmware: Path,
    vars_template: Path,
    out_dir: Path,
    timeout: float = 60.0,
    inject_keys: bool = True,
    kvm: bool = False,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("screen-*.ppm"):
        old.unlink()
    for old in out_dir.glob("screen-*.png"):
        old.unlink()
    for old in out_dir.glob("serial-boot*.log"):
        old.unlink()
    with tempfile.TemporaryDirectory(prefix="auxos-vm-preview-") as tmp:
        work_root = Path(tmp)
        disk: Path | None = None
        initial_canaries: list[str] = []
        if mode == "raw":
            disk = work_root / "disk.img"
            shutil.copyfile(image, disk)
            initial_canaries = scan_plaintext_canaries(disk)
            check(
                not initial_canaries,
                f"source image already contains plaintext canaries: {initial_canaries}",
            )
        serial1 = out_dir / "serial-boot1.log"
        boot1 = BootSession(
            qemu=qemu,
            code_firmware=code_firmware,
            vars_template=vars_template,
            image=image,
            mode=mode,
            disk=disk,
            serial_path=serial1,
            work_dir=work_root / "boot1",
            kvm=kvm,
            timeout=timeout,
        )
        (work_root / "boot1").mkdir(exist_ok=True)
        screenshots: list[dict] = []
        try:
            lock_mode = boot1.wait_lock_mode(expect_storage=(mode == "raw"))
            check(
                lock_mode == "setup",
                f"fresh boot should lock in setup mode, got {lock_mode!r}",
            )
            check(boot1.monitor is not None, "monitor unavailable")
            time.sleep(0.3)
            boot1.frames = boot1.frames_since(0)
            screenshots.append(boot1.shot(out_dir, 0, "lock-setup"))
            if not inject_keys:
                boot1.close()
                return {
                    "status": "pass",
                    "mode": mode,
                    "image": str(image),
                    "serial": str(serial1),
                    "screenshots": screenshots,
                    "frame_hashes": boot1.frames,
                    "key_sequence": [],
                    "lock_modes": {"boot1": lock_mode},
                }

            # First boot: create the passphrase and confirm it on the lock screen.
            boot1.lock_type(SETUP_PASSPHRASE, field="pass", start_len=0)
            boot1.lock_tab("confirm")
            boot1.lock_type(SETUP_PASSPHRASE, field="confirm", start_len=0)
            setup_before = boot1.lock_submit(
                "AUXOS_VM_LOCK status=setup reason=created"
            )
            boot1.wait_serial_line(
                "AUXOS_VM_LOCK status=unlocked mode=setup attempts=0",
                start_line=setup_before,
            )
            boot1.wait_ready(expect_storage=(mode == "raw"))
            boot1.frames = boot1.frames_since(0)
            time.sleep(0.25)
            screenshots.append(boot1.shot(out_dir, 1, "home"))

            # Use function-key shortcuts to open/raise each desktop app window.
            boot1.press(["f2"], 0x202, "app=Notes windows=2 focus=0")
            screenshots.append(boot1.shot(out_dir, 2, "notes"))
            boot1.press(["f3"], 0x203, "app=Files windows=3 focus=0")
            screenshots.append(boot1.shot(out_dir, 3, "files"))
            boot1.press(["f4"], 0x204, "app=Terminal windows=4 focus=0")
            before_term = line_count(serial1)
            boot1.type_keys(keys_for_text("write hello helloauxos"))
            assert boot1.monitor is not None
            boot1.monitor.command("sendkey ret")
            write_marker = terminal_marker("write", b"wrote 10 bytes to hello")
            wait_for(
                lambda: any(
                    line.strip() == write_marker
                    for line in serial_text(serial1).splitlines()[before_term:]
                ),
                timeout,
                "terminal write command did not complete",
            )
            wait_for(
                lambda: len(boot1.frames_since(before_term)) >= 1,
                timeout,
                "no frame after terminal write",
            )
            boot1.frames.extend(boot1.frames_since(before_term))
            screenshots.append(boot1.shot(out_dir, 4, "terminal"))
            # Save an encrypted workspace snapshot through the terminal before draft apply.
            snap_before = line_count(serial1)
            boot1.type_keys(keys_for_text("snap save s1"))
            assert boot1.monitor is not None
            boot1.monitor.command("sendkey ret")
            wait_for(
                lambda: any(
                    (parsed := parse_snapshot_saved(line)) is not None
                    and parsed[0] == "s1"
                    for line in serial_text(serial1).splitlines()[snap_before:]
                ),
                timeout,
                "terminal snap save did not emit saved marker",
            )
            saved_snap_line = next(
                line
                for line in serial_text(serial1).splitlines()[snap_before:]
                if parse_snapshot_saved(line) is not None
            )
            saved_snap = parse_snapshot_saved(saved_snap_line)
            check(saved_snap is not None, "saved snapshot marker did not parse")
            snap_name, snap_bytes, snap_chunks = saved_snap
            check(
                snap_name == "s1" and snap_bytes > 0 and snap_chunks > 0,
                f"unexpected saved snapshot metadata: {saved_snap!r}",
            )
            snap_output_marker = terminal_marker(
                "snap", snapshot_saved_output(snap_name, snap_bytes, snap_chunks)
            )
            wait_for(
                lambda: any(
                    line.strip() == snap_output_marker
                    for line in serial_text(serial1).splitlines()[snap_before:]
                ),
                timeout,
                "terminal snap save command marker did not match",
            )
            wait_for(
                lambda: len(boot1.frames_since(snap_before)) >= 1,
                timeout,
                "no frame after terminal snap save",
            )
            boot1.frames.extend(boot1.frames_since(snap_before))
            screenshots.append(boot1.shot(out_dir, 5, "terminal-snap"))
            boot1.press(["f5"], 0x205, "app=Draft windows=4 focus=0")
            draft_before = line_count(serial1)
            boot1.press(["ret"], KEY_ENTER, "draft=1")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_EFFECT status=proposed id=1 kind=draft_apply ")
                    for line in serial_text(serial1).splitlines()[draft_before:]
                ),
                timeout,
                "draft proposal effect was not created",
            )
            screenshots.append(boot1.shot(out_dir, 6, "draft-proposed"))
            # Modal review: Tab moves focus from Deny to Approve; Enter applies the effect.
            boot1.press(["tab"], KEY_TAB, "pending_effect=1")
            boot1.press(["ret"], KEY_ENTER, "pending_effect=0")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_EFFECT status=applied id=1 path=draft.md ")
                    for line in serial_text(serial1).splitlines()[draft_before:]
                ),
                timeout,
                "approved draft effect was not applied",
            )
            wait_for(
                lambda: len(boot1.frames_since(draft_before)) >= 2,
                timeout,
                "no frame after draft approval",
            )
            boot1.frames.extend(boot1.frames_since(draft_before))
            screenshots.append(boot1.shot(out_dir, 7, "draft-applied"))
            # A second proposal is denied with Esc; committed draft.md stays intact.
            deny_before = line_count(serial1)
            boot1.press(["ret"], KEY_ENTER, "draft=1")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_EFFECT status=proposed id=2 kind=draft_apply ")
                    for line in serial_text(serial1).splitlines()[deny_before:]
                ),
                timeout,
                "second draft proposal effect was not created",
            )
            boot1.press(["esc"], KEY_ESCAPE, "pending_effect=0")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_EFFECT status=denied id=2 kind=draft_apply ")
                    for line in serial_text(serial1).splitlines()[deny_before:]
                ),
                timeout,
                "draft proposal was not denied",
            )
            boot1.press(["f6"], 0x206, "app=Settings windows=4 focus=0")
            boot1.press(["ret"], KEY_ENTER, "app=Settings windows=4 focus=0")
            screenshots.append(boot1.shot(out_dir, 8, "settings"))
            boot1.press(["f7"], 0x207, "app=System windows=4 focus=0")
            screenshots.append(boot1.shot(out_dir, 9, "system"))
            boot1.press(["tab"], KEY_TAB, "tab=grants")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_SYSTEM tab=grants")
                    for line in serial_text(serial1).splitlines()[-40:]
                ),
                timeout,
                "System window did not switch to Grants tab",
            )
            boot1.press(["tab"], KEY_TAB, "tab=effects")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_SYSTEM tab=effects")
                    for line in serial_text(serial1).splitlines()[-40:]
                ),
                timeout,
                "System window did not switch to Effects tab",
            )
            screenshots.append(boot1.shot(out_dir, 10, "system-effects"))
            boot1.press(["tab"], KEY_TAB, "tab=audit")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_SYSTEM tab=audit")
                    for line in serial_text(serial1).splitlines()[-40:]
                ),
                timeout,
                "System window did not switch to Audit tab",
            )
            screenshots.append(boot1.shot(out_dir, 11, "system-audit"))
            boot1.press(["tab"], KEY_TAB, "tab=snapshots")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_SYSTEM tab=snapshots")
                    for line in serial_text(serial1).splitlines()[-40:]
                ),
                timeout,
                "System window did not switch to Snapshots tab",
            )
            screenshots.append(boot1.shot(out_dir, 12, "system-snapshots"))
            boot1.press(["f8"], 0x208, "app=Grant windows=4 focus=0")
            key_map = {"ret": KEY_ENTER, "tab": KEY_TAB, "r": 0x72}
            for key, fragment in KEY_MARKERS:
                boot1.press([key], key_map[key], fragment)
            screenshots.append(boot1.shot(out_dir, 13, "grant"))
            check(
                any("grant=REVOKED" in line for line in serial_text(serial1).splitlines()[-40:]),
                "grant was not revoked",
            )
            # Pointer drag on the Grant title bar moves the window.
            drag_before = line_count(serial1)
            assert boot1.monitor is not None
            boot1.monitor.command("mouse_move -244 -282")  # (360, 54) on Grant's title bar
            time.sleep(0.18)
            boot1.monitor.command("mouse_button 1")
            time.sleep(0.18)
            boot1.monitor.command("mouse_move 40 18")
            time.sleep(0.18)
            boot1.monitor.command("mouse_button 0")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_WINDOW status=moved app=Grant ")
                    for line in serial_text(serial1).splitlines()[drag_before:]
                ),
                timeout,
                "title-bar drag did not move the Grant window",
            )
            wait_for(
                lambda: len(boot1.frames_since(drag_before)) >= 1,
                timeout,
                "no frame after window drag",
            )
            boot1.frames.extend(boot1.frames_since(drag_before))
            # Pointer click on the Home dock icon opens a Home window over Grant.
            mouse_before = line_count(serial1)
            assert boot1.monitor is not None
            boot1.monitor.command("mouse_move -213 262")  # (187, 348) on the Home dock icon
            time.sleep(0.18)
            boot1.monitor.command("mouse_button 1")
            time.sleep(0.15)
            boot1.monitor.command("mouse_button 0")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_MOUSE status=click ") and "app=Home" in line
                    for line in serial_text(serial1).splitlines()[mouse_before:]
                ),
                timeout,
                "mouse click on Home dock icon did not open Home",
            )
            wait_for(
                lambda: len(boot1.frames_since(mouse_before)) >= 1,
                timeout,
                "no frame after mouse click",
            )
            boot1.frames.extend(boot1.frames_since(mouse_before))
            screenshots.append(boot1.shot(out_dir, 14, "mouse-home"))
            # Click the menu-bar Apps button to open the launcher overlay, then close with Esc.
            apps_before = line_count(serial1)
            assert boot1.monitor is not None
            for dx, dy in (
                (-200, -200),
                (-200, -200),
                (200, 0),
                (200, 0),
                (59, 12),
            ):
                boot1.monitor.command(f"mouse_move {dx} {dy}")
                time.sleep(0.1)
            time.sleep(0.18)
            boot1.monitor.command("mouse_button 1")
            time.sleep(0.15)
            boot1.monitor.command("mouse_button 0")
            wait_for(
                lambda: any(
                    line.startswith(
                        "AUXOS_VM_APPS status=open entries=8 builtin=8 installed=0"
                    )
                    for line in serial_text(serial1).splitlines()[apps_before:]
                ),
                timeout,
                "Apps menu click did not open the launcher overlay",
            )
            wait_for(
                lambda: len(boot1.frames_since(apps_before)) >= 1,
                timeout,
                "no frame after opening Apps overlay",
            )
            boot1.frames.extend(boot1.frames_since(apps_before))
            screenshots.append(boot1.shot(out_dir, 15, "apps-overlay"))
            apps_close_before = line_count(serial1)
            boot1.press(["esc"], KEY_ESCAPE, "app=Home windows=4")
            wait_for(
                lambda: any(
                    line.startswith("AUXOS_VM_APPS status=closed")
                    for line in serial_text(serial1).splitlines()[apps_close_before:]
                ),
                timeout,
                "Esc did not close the Apps overlay",
            )
            boot1.close()

            lock_modes = {"boot1": lock_mode}
            if mode == "raw":
                check(disk is not None, "raw mode missing disk copy")
                canaries_boot1 = scan_plaintext_canaries(disk)
                check(
                    not canaries_boot1,
                    f"plaintext canary found at rest after boot1: {canaries_boot1}",
                )
                # Reboot the same writable disk copy and verify encrypted persistence.
                serial2 = out_dir / "serial-boot2.log"
                boot2 = BootSession(
                    qemu=qemu,
                    code_firmware=code_firmware,
                    vars_template=vars_template,
                    image=image,
                    mode="raw",
                    disk=disk,
                    serial_path=serial2,
                    work_dir=work_root / "boot2",
                    kvm=kvm,
                    timeout=timeout,
                )
                (work_root / "boot2").mkdir(exist_ok=True)
                try:
                    reboot_lock_mode = boot2.wait_lock_mode(expect_storage=True)
                    check(
                        reboot_lock_mode == "unlock",
                        f"reboot should require unlock, got {reboot_lock_mode!r}",
                    )
                    lock_modes["reboot"] = reboot_lock_mode
                    check(boot2.monitor is not None, "monitor unavailable on reboot")
                    time.sleep(0.3)
                    boot2.frames = boot2.frames_since(0)
                    screenshots.append(boot2.shot(out_dir, 16, "lock-unlock"))
                    # Wrong passphrase is rejected through the session attempt counter.
                    boot2.lock_type(WRONG_PASSPHRASE, field="pass", start_len=0)
                    boot2.lock_submit(
                        "AUXOS_VM_LOCK status=error mode=unlock reason=bad_passphrase attempts=1"
                    )
                    check(
                        READY_MARKER not in serial_text(serial2),
                        "desktop became ready after wrong passphrase",
                    )
                    check(
                        "AUXOS_VM_WORKSPACE " not in serial_text(serial2),
                        "workspace unlocked after wrong passphrase",
                    )
                    # Correct passphrase unlocks and decrypts the workspace.
                    boot2.lock_type(SETUP_PASSPHRASE, field="pass", start_len=0)
                    boot2.lock_submit(
                        "AUXOS_VM_LOCK status=unlocked mode=unlock attempts=1"
                    )
                    boot2.wait_ready(expect_storage=True)
                    audit_loaded = parse_audit_loaded_marker(serial_text(serial2))
                    check(
                        audit_loaded is not None
                        and audit_loaded[0] > 0
                        and audit_loaded[1] == 0,
                        f"persistent audit log not loaded after reboot: {audit_loaded!r}",
                    )
                    boot2.frames = boot2.frames_since(0)
                    time.sleep(0.25)
                    boot2.press(["f4"], 0x204, "app=Terminal windows=2 focus=0")
                    before_cat = line_count(serial2)
                    boot2.type_keys(keys_for_text("cat hello"))
                    assert boot2.monitor is not None
                    boot2.monitor.command("sendkey ret")
                    cat_marker_text = terminal_marker("cat", b"helloauxos")
                    wait_for(
                        lambda: any(
                            line.strip() == cat_marker_text
                            for line in serial_text(serial2).splitlines()[before_cat:]
                        ),
                        timeout,
                        "persisted file hello was not found after reboot",
                    )
                    cat_lines = serial_text(serial2).splitlines()
                    cat_marker = next(
                        index
                        for index, line in enumerate(cat_lines)
                        if line.strip() == cat_marker_text
                    )
                    wait_for(
                        lambda: len(boot2.frames_since(cat_marker + 1)) >= 1,
                        timeout,
                        "no frame after reboot cat",
                    )
                    boot2.frames.extend(boot2.frames_since(cat_marker + 1))
                    # Draft content also decrypts transparently after reboot.
                    before_draft = line_count(serial2)
                    boot2.type_keys(keys_for_text("cat draft.md"))
                    boot2.monitor.command("sendkey ret")
                    draft_suffix = (
                        f"first_len={len(b'# Draft')} "
                        f"first_sha256={sha256_hex(b'# Draft')}"
                    )
                    draft_pattern = re.compile(
                        r"AUXOS_VM_TERMINAL status=ok op=cat output_len=\d+ "
                        r"output_sha256=[0-9a-f]{64} "
                        + re.escape(draft_suffix)
                    )
                    wait_for(
                        lambda: any(
                            draft_pattern.fullmatch(line.strip())
                            for line in serial_text(serial2).splitlines()[before_draft:]
                        ),
                        timeout,
                        "persisted draft.md did not decrypt after reboot",
                    )
                    draft_lines = serial_text(serial2).splitlines()
                    draft_marker = next(
                        index
                        for index, line in enumerate(draft_lines)
                        if draft_pattern.fullmatch(line.strip())
                    )
                    wait_for(
                        lambda: len(boot2.frames_since(draft_marker + 1)) >= 1,
                        timeout,
                        "no frame after reboot draft cat",
                    )
                    boot2.frames.extend(boot2.frames_since(draft_marker + 1))
                    screenshots.append(boot2.shot(out_dir, 17, "persisted"))
                    # Overwrite hello, then restore the saved snapshot through the approval modal.
                    write_other_before = line_count(serial2)
                    boot2.type_keys(keys_for_text("write hello other"))
                    assert boot2.monitor is not None
                    boot2.monitor.command("sendkey ret")
                    write_other_marker = terminal_marker("write", b"wrote 5 bytes to hello")
                    wait_for(
                        lambda: any(
                            line.strip() == write_other_marker
                            for line in serial_text(serial2).splitlines()[write_other_before:]
                        ),
                        timeout,
                        "terminal overwrite of hello did not complete",
                    )
                    wait_for(
                        lambda: len(boot2.frames_since(write_other_before)) >= 1,
                        timeout,
                        "no frame after terminal overwrite",
                    )
                    boot2.frames.extend(boot2.frames_since(write_other_before))
                    restore_before = line_count(serial2)
                    boot2.type_keys(keys_for_text("snap restore s1"))
                    assert boot2.monitor is not None
                    boot2.monitor.command("sendkey ret")
                    restore_output_marker = terminal_marker("snap", SNAPSHOT_RESTORE_OUTPUT)
                    wait_for(
                        lambda: any(
                            line.strip() == restore_output_marker
                            for line in serial_text(serial2).splitlines()[restore_before:]
                        ),
                        timeout,
                        "snap restore command did not report awaiting approval",
                    )
                    wait_for(
                        lambda: any(
                            line.startswith("AUXOS_VM_SNAPSHOT status=proposed name=s1 ")
                            for line in serial_text(serial2).splitlines()[restore_before:]
                        ),
                        timeout,
                        "snap restore did not emit proposed marker",
                    )
                    wait_for(
                        lambda: any(
                            line.startswith(
                                "AUXOS_VM_EFFECT status=proposed id=1 kind=snapshot_restore name=s1 "
                            )
                            for line in serial_text(serial2).splitlines()[restore_before:]
                        ),
                        timeout,
                        "snap restore did not propose snapshot_restore effect",
                    )
                    wait_for(
                        lambda: len(boot2.frames_since(restore_before)) >= 1,
                        timeout,
                        "no frame after snapshot restore proposal",
                    )
                    boot2.frames.extend(boot2.frames_since(restore_before))
                    screenshots.append(
                        boot2.shot(out_dir, 18, "snapshot-restore-proposed")
                    )
                    restore_approve_before = line_count(serial2)
                    boot2.press(["tab"], KEY_TAB, "pending_effect=1")
                    boot2.press(["ret"], KEY_ENTER, "pending_effect=0")
                    wait_for(
                        lambda: any(
                            (parsed := parse_snapshot_restored(line)) is not None
                            and parsed[0] == "s1"
                            for line in serial_text(serial2).splitlines()[
                                restore_approve_before:
                            ]
                        ),
                        timeout,
                        "approved snapshot restore did not emit restored marker",
                    )
                    restored_line = next(
                        line
                        for line in serial_text(serial2).splitlines()[restore_approve_before:]
                        if parse_snapshot_restored(line) is not None
                    )
                    restored = parse_snapshot_restored(restored_line)
                    check(restored is not None, "restored snapshot marker did not parse")
                    check(
                        restored[0] == "s1" and restored[1] > 0,
                        f"unexpected restored snapshot metadata: {restored!r}",
                    )
                    wait_for(
                        lambda: any(
                            line.startswith(
                                "AUXOS_VM_EFFECT status=applied id=1 kind=snapshot_restore name=s1 "
                            )
                            for line in serial_text(serial2).splitlines()[
                                restore_approve_before:
                            ]
                        ),
                        timeout,
                        "approved snapshot restore effect was not applied",
                    )
                    wait_for(
                        lambda: len(boot2.frames_since(restore_approve_before)) >= 1,
                        timeout,
                        "no frame after snapshot restore approval",
                    )
                    boot2.frames.extend(boot2.frames_since(restore_approve_before))
                    restored_cat_before = line_count(serial2)
                    boot2.type_keys(keys_for_text("cat hello"))
                    assert boot2.monitor is not None
                    boot2.monitor.command("sendkey ret")
                    restored_cat_marker = terminal_marker("cat", b"helloauxos")
                    wait_for(
                        lambda: any(
                            line.strip() == restored_cat_marker
                            for line in serial_text(serial2).splitlines()[
                                restored_cat_before:
                            ]
                        ),
                        timeout,
                        "restored hello did not match snapshot content",
                    )
                    wait_for(
                        lambda: len(boot2.frames_since(restored_cat_before)) >= 1,
                        timeout,
                        "no frame after restored cat",
                    )
                    boot2.frames.extend(boot2.frames_since(restored_cat_before))
                    screenshots.append(boot2.shot(out_dir, 19, "snapshot-restored"))
                    boot2.close()
                    canaries_boot2 = scan_plaintext_canaries(disk)
                    check(
                        not canaries_boot2,
                        f"plaintext canary found at rest after reboot: {canaries_boot2}",
                    )
                    serial_files = [str(serial1), str(serial2)]
                    persistence = {
                        "snapshot_restore": {
                            "name": "s1",
                            "saved_marker": saved_snap_line.strip(),
                            "restored_marker": restored_line.strip(),
                            "files": restored[1],
                            "terminal_marker": terminal_marker("cat", b"helloauxos"),
                            "audit_loaded_entries": audit_loaded[0],
                        },
                        "checked": True,
                        "file": "hello",
                        "content": "helloauxos",
                        "draft_file": "draft.md",
                        "draft_first_line": "# Draft",
                        "serial_reboot": str(serial2),
                        "marker": terminal_marker("cat", b"helloauxos"),
                        "plaintext_canary_absent": True,
                        "plaintext_canaries": [
                            canary.decode("ascii") for canary in PLAINTEXT_CANARIES
                        ],
                        "canaries_found_initial": initial_canaries,
                        "canaries_found_after_boot1": canaries_boot1,
                        "canaries_found_after_reboot": canaries_boot2,
                        "canary_scope": "raw image bytes",
                        "encrypted_at_rest": True,
                    }
                finally:
                    boot2.cleanup()
            else:
                serial_files = [str(serial1)]
                persistence = {"checked": False, "reason": "iso is read-only; memory fallback"}
            return {
                "status": "pass",
                "mode": mode,
                "image": str(image),
                "serial": serial_files,
                "screenshots": screenshots,
                "frame_hashes": boot1.frames,
                "key_sequence": [k for k, _ in KEY_MARKERS],
                "lock_modes": lock_modes,
                "persistence": persistence,
            }
        finally:
            boot1.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--mode", choices=("raw", "iso"), default="raw")
    parser.add_argument("--qemu", default=DEFAULT_QEMU)
    parser.add_argument("--code-firmware", type=Path, default=Path(DEFAULT_CODE))
    parser.add_argument("--vars-template", type=Path, default=Path(DEFAULT_VARS))
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "target" / "verify-out" / "VM_PREVIEW",
    )
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--kvm", action="store_true", help="use KVM with -cpu host")
    parser.add_argument("--no-keys", action="store_true")
    parser.add_argument("--report", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        result = drive_image(
            args.image.resolve(),
            mode=args.mode,
            qemu=args.qemu,
            code_firmware=args.code_firmware.resolve(),
            vars_template=args.vars_template.resolve(),
            out_dir=args.out_dir.resolve(),
            timeout=args.timeout,
            inject_keys=not args.no_keys,
            kvm=args.kvm,
        )
    except (PreviewError, OSError, AssertionError, ValueError) as exc:
        print(f"VM_PREVIEW_DRILL status=fail error={exc}", file=sys.stderr)
        return 1
    digest = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
    marker = (
        f"VM_PREVIEW_DRILL status=pass mode={result['mode']} "
        f"screenshots={len(result['screenshots'])} keys={len(result['key_sequence'])} "
        f"persistence={1 if result.get('persistence', {}).get('checked') else 0} "
        f"report_sha256={digest}"
    )
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(marker)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
