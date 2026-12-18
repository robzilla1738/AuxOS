#!/usr/bin/env python3
"""QEMU/OVMF A/B kernel-slot drill for AuxOS VM images (stdlib Python 3.10+).

Extracts the loader and slot kernels from the ESP (GPT raw image) or the El Torito
FAT16 boot image (ISO) of `--image`, deterministically builds slot A/B variants with
`build/vm_image.py`, boots each under QEMU OVMF, and checks the loader's COM1 records,
kernel boot-ready marker, and fallback/error exits.

It makes no physical-hardware claim and never writes planning ledgers.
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
import time
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_DIR = REPO_ROOT / "build"
if str(BUILD_DIR) not in sys.path:
    sys.path.insert(0, str(BUILD_DIR))
import vm_image  # noqa: E402

DEFAULT_QEMU = "/opt/homebrew/bin/qemu-system-x86_64"
DEFAULT_CODE = "/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
DEFAULT_VARS = "/opt/homebrew/share/qemu/edk2-i386-vars.fd"
ESP_TYPE_GUID = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
ISO_BLOCK = 2048
EXIT_LOADER_ERROR = 41  # QEMU isa-debug-exit (0x14 << 1) | 1
FORBIDDEN_MARKERS = (
    "AUXOS_PANIC",
    "AUXOS_HANDOFF_REJECTED",
    "AUXOS_VM_PREVIEW_FAIL",
    "AUXOS_VM_FAIL",
    "AUXOS_VM_DESKTOP_FAIL",
)
INVALID_ELF_A = b"AUXOS_AB_INVALID_ELF_A\n" + b"\xA5" * 160
INVALID_ELF_B = b"AUXOS_AB_INVALID_ELF_B\n" + b"\x5A" * 160
MALFORMED_CFG = b"auxboot v2\nactive=b\n"
POST_READY_SETTLE_SECONDS = 0.8


class AbDrillError(RuntimeError):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AbDrillError(message)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


class FatVolume:
    """Minimal FAT16/FAT32 reader/patcher for the ESP and ISO boot image."""

    def __init__(self, data: bytearray) -> None:
        self.data = data
        b = data
        check(len(b) >= 512 and b[510:512] == b"\x55\xAA", "FAT boot sector invalid")
        self.bps = u16(b, 11)
        self.spc = b[13]
        self.reserved = u16(b, 14)
        self.num_fats = b[16]
        root_entry_count = u16(b, 17)
        total16 = u16(b, 19)
        fat16 = u16(b, 22)
        total32 = u32(b, 32)
        fat32 = u32(b, 36)
        self.bits = 32 if root_entry_count == 0 and fat16 == 0 else 16
        self.total_sectors = total16 or total32
        self.fat_size = fat32 if self.bits == 32 else fat16
        check(self.bps == 512 and self.spc == 1, "unexpected FAT geometry")
        self.cluster_size = self.bps * self.spc
        self.fat_offset = self.reserved * self.bps
        self.root_dir_sectors = (
            (root_entry_count * 32 + self.bps - 1) // self.bps
            if self.bits == 16
            else 0
        )
        self.root_offset = (self.reserved + self.num_fats * self.fat_size) * self.bps
        self.data_offset = (
            self.reserved + self.num_fats * self.fat_size + self.root_dir_sectors
        ) * self.bps
        self.clusters = (
            (self.total_sectors * self.bps - self.data_offset) // self.cluster_size
        )
        self.root_cluster = u32(b, 44) if self.bits == 32 else 0
        self.fat = self._read_fat()

    def _read_fat(self) -> list[int]:
        entry_bytes = 4 if self.bits == 32 else 2
        raw = self.data[
            self.fat_offset : self.fat_offset + self.fat_size * self.bps
        ]
        count = self.clusters + 2
        check(len(raw) >= count * entry_bytes, "FAT larger than FAT region")
        if self.bits == 32:
            return [u32(raw, i * 4) & 0x0FFFFFFF for i in range(count)]
        return [u16(raw, i * 2) for i in range(count)]

    def cluster_offset(self, cluster: int) -> int:
        return self.data_offset + (cluster - 2) * self.cluster_size

    def chain(self, start: int) -> list[int]:
        if start == 0:
            return []
        eoc = 0x0FFFFFF8 if self.bits == 32 else 0xFFF8
        seen: set[int] = set()
        chain: list[int] = []
        cluster = start
        while True:
            check(2 <= cluster <= self.clusters + 1, f"FAT cluster {cluster} out of range")
            check(cluster not in seen, "FAT cluster chain cycle")
            seen.add(cluster)
            chain.append(cluster)
            nxt = self.fat[cluster]
            if nxt >= eoc:
                return chain
            check(2 <= nxt <= self.clusters + 1, f"FAT bad next cluster {nxt}")
            cluster = nxt

    def dir_entries(self, start: int | None) -> list[dict[str, object]]:
        if self.bits == 16 and start is None:
            raw = bytes(
                self.data[
                    self.root_offset : self.root_offset + self.root_dir_sectors * self.bps
                ]
            )
            regions = [(self.root_offset, raw)]
        else:
            cluster_start = self.root_cluster if start is None else start
            regions = []
            for cluster in self.chain(cluster_start):
                offset = self.cluster_offset(cluster)
                regions.append(
                    (
                        offset,
                        bytes(
                            self.data[
                                offset : offset + self.cluster_size
                            ]
                        ),
                    )
                )
        entries: list[dict[str, object]] = []
        for base, raw in regions:
            for pos in range(0, len(raw), 32):
                entry = raw[pos : pos + 32]
                if entry[0] == 0:
                    return entries
                if entry[0] == 0xE5:
                    continue
                attr = entry[11]
                name11 = entry[0:11]
                if attr & 0x08:
                    name = name11.decode("ascii").rstrip()
                elif name11 == b".          ":
                    name = "."
                elif name11 == b"..         ":
                    name = ".."
                else:
                    stem = name11[:8].decode("ascii").rstrip()
                    ext = name11[8:11].decode("ascii").rstrip()
                    name = stem + ("." + ext if ext else "")
                high = u16(entry, 20) if self.bits == 32 else 0
                cluster = (high << 16) | u16(entry, 26)
                entries.append(
                    {
                        "name": name,
                        "attr": attr,
                        "cluster": cluster,
                        "size": u32(entry, 28),
                        "entry_offset": base + pos,
                    }
                )
        return entries

    @staticmethod
    def find(entries: list[dict[str, object]], name: str) -> dict[str, object]:
        matches = [entry for entry in entries if entry["name"] == name]
        check(len(matches) == 1, f"expected one FAT entry {name!r}, found {len(matches)}")
        return matches[0]

    def has_entry(self, path: str) -> bool:
        parts = path.split("/")
        entries = self.dir_entries(None)
        for component in parts[:-1]:
            matches = [entry for entry in entries if entry["name"] == component]
            if not matches:
                return False
            check(len(matches) == 1, f"ambiguous FAT entry {component!r}")
            entry = matches[0]
            if not (int(entry["attr"]) & 0x10):
                return False
            entries = self.dir_entries(int(entry["cluster"]))
        matches = [entry for entry in entries if entry["name"] == parts[-1]]
        check(len(matches) <= 1, f"ambiguous FAT entry {parts[-1]!r}")
        return len(matches) == 1

    def lookup(self, path: str) -> dict[str, object]:
        parts = path.split("/")
        entries = self.dir_entries(None)
        for component in parts[:-1]:
            entry = self.find(entries, component)
            check(bool(int(entry["attr"]) & 0x10), f"{component} is not a directory")
            entries = self.dir_entries(int(entry["cluster"]))
        entry = self.find(entries, parts[-1])
        check(not (int(entry["attr"]) & 0x10), f"{path} is a directory")
        return entry

    def read_file(self, path: str) -> bytes:
        entry = self.lookup(path)
        size = int(entry["size"])
        cluster = int(entry["cluster"])
        if size == 0:
            check(cluster == 0, f"empty file {path} has cluster {cluster}")
            return b""
        out = bytearray()
        for c in self.chain(cluster):
            offset = self.cluster_offset(c)
            out += self.data[offset : offset + self.cluster_size]
        check(len(out) >= size, f"FAT file {path} truncated")
        return bytes(out[:size])

    def overwrite_same_size(self, path: str, content: bytes) -> None:
        entry = self.lookup(path)
        size = int(entry["size"])
        check(
            len(content) == size,
            f"refusing size change for {path}: {len(content)} != {size}",
        )
        if size == 0:
            check(content == b"", f"empty file {path} cannot hold data")
            return
        offset_in_file = 0
        for cluster in self.chain(int(entry["cluster"])):
            take = min(self.cluster_size, size - offset_in_file)
            if take <= 0:
                break
            offset = self.cluster_offset(cluster)
            self.data[offset : offset + take] = content[
                offset_in_file : offset_in_file + take
            ]
            offset_in_file += take
        check(offset_in_file == size, f"FAT file {path} chain too short")

    def rename_entry(self, path: str, new_name11: bytes) -> None:
        check(len(new_name11) == 11, "FAT 8.3 name must be 11 bytes")
        entry = self.lookup(path)
        offset = int(entry["entry_offset"])
        self.data[offset : offset + 11] = new_name11


def boot_fs_bounds(data: bytes) -> tuple[str, int, int]:
    if len(data) >= 17 * ISO_BLOCK and data[16 * ISO_BLOCK : 16 * ISO_BLOCK + 6] == b"\x01CD001":
        catalog_lba = u32(data, 17 * ISO_BLOCK + 71)
        catalog_offset = catalog_lba * ISO_BLOCK
        check(
            catalog_offset + ISO_BLOCK <= len(data),
            "ISO El Torito catalog out of bounds",
        )
        sector_count = u16(data, catalog_offset + 32 + 6)
        image_lba = u32(data, catalog_offset + 32 + 8)
        offset = image_lba * ISO_BLOCK
        size = sector_count * 512
        check(offset + size <= len(data), "ISO El Torito boot image out of bounds")
        return "iso", offset, size
    check(
        len(data) >= 34 * 512
        and data[510:512] == b"\x55\xAA"
        and data[512:520] == b"EFI PART",
        "image is neither a GPT raw disk nor an ISO9660 El Torito image",
    )
    entries_lba = u64(data, 512 + 72)
    entries_offset = entries_lba * 512
    check(entries_offset + 128 * 128 <= len(data), "GPT entries out of bounds")
    for index in range(128):
        entry_offset = entries_offset + index * 128
        type_guid = bytes(data[entry_offset : entry_offset + 16])
        if type_guid == ESP_TYPE_GUID.bytes_le:
            first_lba = u64(data, entry_offset + 32)
            last_lba = u64(data, entry_offset + 40)
            check(last_lba >= first_lba, "ESP GPT range invalid")
            offset = first_lba * 512
            size = (last_lba - first_lba + 1) * 512
            check(offset + size <= len(data), "ESP GPT bounds outside image")
            return "raw", offset, size
    raise AbDrillError("image has no EFI System Partition entry")


def patch_boot_fs(data: bytearray, mutator) -> None:
    _, offset, size = boot_fs_bounds(data)
    vol = FatVolume(bytearray(data[offset : offset + size]))
    mutator(vol)
    data[offset : offset + size] = vol.data


def extract_slots(image: bytes) -> tuple[bytes, bytes, bytes, str]:
    kind, offset, size = boot_fs_bounds(image)
    vol = FatVolume(bytearray(image[offset : offset + size]))
    loader = vol.read_file("EFI/BOOT/BOOTX64.EFI")
    slot_a_path = "EFI/AUXOS/KERNEL_A.ELF"
    slot_b_path = "EFI/AUXOS/KERNEL_B.ELF"
    has_a = vol.has_entry(slot_a_path)
    has_b = vol.has_entry(slot_b_path)
    if not has_a and not has_b:
        # Legacy single-kernel layout only when BOTH A/B slot files are absent.
        legacy = vol.read_file("EFI/AUXOS/KERNEL.ELF")
        slot_a = legacy
        slot_b = legacy
    else:
        # If either slot file is present, both are authoritative: a missing,
        # truncated, or corrupt slot file propagates an error rather than silently
        # falling back to legacy KERNEL.ELF during extraction.
        slot_a = vol.read_file(slot_a_path)
        slot_b = vol.read_file(slot_b_path)
    return loader, slot_a, slot_b, kind


def build_variant(
    kind: str,
    loader: bytes,
    kernel_a: bytes,
    kernel_b: bytes,
    boot_slot: str,
    patch: str | None,
) -> bytearray:
    if kind == "raw":
        image = bytearray(
            vm_image.build_raw(
                loader, kernel_a, kernel_b=kernel_b, boot_slot=boot_slot
            ).data
        )
    else:
        image = bytearray(
            vm_image.build_iso(
                loader, kernel_a, kernel_b=kernel_b, boot_slot=boot_slot
            ).data
        )

    def mutate(vol: FatVolume) -> None:
        if patch == "rename_a":
            vol.rename_entry("EFI/AUXOS/KERNEL_A.ELF", b"KERNEL_XELF")
        elif patch == "rename_b":
            vol.rename_entry("EFI/AUXOS/KERNEL_B.ELF", b"KERNEL_XELF")
        elif patch == "malformed_cfg":
            vol.overwrite_same_size("EFI/AUXOS/BOOT.CFG", MALFORMED_CFG)
        elif patch == "legacy_no_cfg":
            vol.rename_entry("EFI/AUXOS/BOOT.CFG", b"BOOT    CFX")
            vol.rename_entry("EFI/AUXOS/KERNEL_A.ELF", b"KERNEL  ELF")
            vol.rename_entry("EFI/AUXOS/KERNEL_B.ELF", b"KERNEL_XELF")
        elif patch is not None:
            raise AbDrillError(f"unknown image patch {patch!r}")

    if patch is not None:
        patch_boot_fs(image, mutate)
    return image


def serial_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def run_qemu_case(
    image: bytes,
    kind: str,
    *,
    qemu: str,
    code_firmware: Path,
    vars_template: Path,
    serial_path: Path,
    timeout: float,
    kvm: bool,
) -> tuple[int, str]:
    serial_path.parent.mkdir(parents=True, exist_ok=True)
    if serial_path.exists():
        serial_path.unlink()
    with tempfile.TemporaryDirectory(prefix="auxos-ab-case-") as tmp:
        work = Path(tmp)
        image_path = work / ("disk.img" if kind == "raw" else "boot.iso")
        image_path.write_bytes(image)
        vars_copy = work / "vars.fd"
        shutil.copyfile(vars_template, vars_copy)
        cpu_args = ["-enable-kvm", "-cpu", "host"] if kvm else ["-cpu", "qemu64,+smap,+smep"]
        cmd = [
            qemu,
            "-machine", "q35",
            *cpu_args,
            "-m", "512M",
            "-smp", "1",
            "-rtc", "base=2026-01-01T00:00:00,clock=vm",
            "-no-reboot",
            "-display", "none",
            "-serial", f"file:{serial_path}",
            "-monitor", "none",
            "-net", "none",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-drive", f"if=pflash,format=raw,readonly=on,file={code_firmware}",
            "-drive", f"if=pflash,format=raw,file={vars_copy}",
        ]
        if kind == "raw":
            cmd += ["-drive", f"if=virtio,format=raw,file={image_path}"]
        else:
            cmd += [
                "-drive",
                f"if=none,id=cd0,media=cdrom,format=raw,readonly=on,file={image_path}",
                "-device",
                "ide-cd,drive=cd0,bootindex=1",
            ]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + timeout
        ready_seen_at: float | None = None
        try:
            while time.time() < deadline:
                if proc.poll() is not None:
                    break
                text = serial_text(serial_path)
                if ready_seen_at is None and "AUXOS_BOOT_READY status=ok" in text:
                    ready_seen_at = time.time()
                if (
                    ready_seen_at is not None
                    and time.time() - ready_seen_at >= POST_READY_SETTLE_SECONDS
                ):
                    break
                time.sleep(0.05)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        stderr = (
            proc.stderr.read().decode("utf-8", errors="replace")
            if proc.stderr is not None
            else ""
        )
        if stderr and proc.returncode not in (0, -15, 41):
            raise AbDrillError(f"QEMU failed ({proc.returncode}): {stderr.strip()}")
        return int(proc.returncode or 0), serial_text(serial_path)


def parse_observation(rc: int, text: str, serial_path: Path) -> dict[str, object]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    markers: dict[str, list[str]] = {
        "loader_cfg": [l for l in lines if l.startswith("AUXOS_LOADER_CFG ")],
        "loader_slot": [l for l in lines if l.startswith("AUXOS_LOADER_SLOT ")],
        "loader_slot_fail": [l for l in lines if l.startswith("AUXOS_LOADER_SLOT_FAIL ")],
        "loader_error": [l for l in lines if l.startswith("AUXOS_LOADER_ERROR ")],
    }
    return {
        "exit_code": rc,
        "serial_path": str(serial_path),
        "serial_sha256": sha256_hex(text.encode("utf-8")),
        "lines": lines,
        "markers": markers,
        "boot_ready": "AUXOS_BOOT_READY status=ok" in lines,
        "forbidden": [
            line
            for line in lines
            if any(line.startswith(prefix) for prefix in FORBIDDEN_MARKERS)
        ],
    }


CASES = (
    {
        "name": "clean_active_a",
        "description": "clean image with BOOT.CFG active=a boots slot A",
        "active_slot": "a",
        "patch": None,
        "kernel_a": "slot_a",
        "kernel_b": "slot_b",
        "expect_cfg": "AUXOS_LOADER_CFG status=ok active=a",
        "expect_slot": "AUXOS_LOADER_SLOT active=a selected=a fallback=0",
        "expect_fails": [],
        "expect_ready": True,
    },
    {
        "name": "clean_active_b",
        "description": "clean image with BOOT.CFG active=b boots slot B",
        "active_slot": "b",
        "patch": None,
        "kernel_a": "slot_a",
        "kernel_b": "slot_b",
        "expect_cfg": "AUXOS_LOADER_CFG status=ok active=b",
        "expect_slot": "AUXOS_LOADER_SLOT active=b selected=b fallback=0",
        "expect_fails": [],
        "expect_ready": True,
    },
    {
        "name": "fallback_missing_a",
        "description": "active slot A missing falls back to slot B",
        "active_slot": "a",
        "patch": "rename_a",
        "kernel_a": "slot_a",
        "kernel_b": "slot_b",
        "expect_cfg": "AUXOS_LOADER_CFG status=ok active=a",
        "expect_slot": "AUXOS_LOADER_SLOT active=a selected=b fallback=1",
        "expect_fails": ["AUXOS_LOADER_SLOT_FAIL slot=a reason=file_open_failed"],
        "expect_ready": True,
    },
    {
        "name": "fallback_invalid_a",
        "description": "active slot A invalid ELF falls back to slot B",
        "active_slot": "a",
        "patch": None,
        "kernel_a": "invalid_a",
        "kernel_b": "slot_b",
        "expect_cfg": "AUXOS_LOADER_CFG status=ok active=a",
        "expect_slot": "AUXOS_LOADER_SLOT active=a selected=b fallback=1",
        "expect_fails": ["AUXOS_LOADER_SLOT_FAIL slot=a reason=elf_bad_magic"],
        "expect_ready": True,
    },
    {
        "name": "fallback_missing_b",
        "description": "active slot B missing falls back to slot A",
        "active_slot": "b",
        "patch": "rename_b",
        "kernel_a": "slot_a",
        "kernel_b": "slot_b",
        "expect_cfg": "AUXOS_LOADER_CFG status=ok active=b",
        "expect_slot": "AUXOS_LOADER_SLOT active=b selected=a fallback=1",
        "expect_fails": ["AUXOS_LOADER_SLOT_FAIL slot=b reason=file_open_failed"],
        "expect_ready": True,
    },
    {
        "name": "malformed_boot_cfg",
        "description": "malformed BOOT.CFG defaults to active slot A",
        "active_slot": "b",
        "patch": "malformed_cfg",
        "kernel_a": "slot_a",
        "kernel_b": "slot_b",
        "expect_cfg": "AUXOS_LOADER_CFG status=malformed reason=boot_cfg_bad_header active=a",
        "expect_slot": "AUXOS_LOADER_SLOT active=a selected=a fallback=0",
        "expect_fails": [],
        "expect_ready": True,
    },
    {
        "name": "legacy_no_boot_cfg",
        "description": "legacy image without BOOT.CFG/A/B files boots legacy KERNEL.ELF as slot A",
        "active_slot": "a",
        "patch": "legacy_no_cfg",
        "kernel_a": "slot_a",
        "kernel_b": "slot_b",
        "expect_cfg": "AUXOS_LOADER_CFG status=missing active=a",
        "expect_slot": "AUXOS_LOADER_SLOT active=a selected=a fallback=0",
        "expect_fails": [],
        "expect_ready": True,
    },
    {
        "name": "both_slots_invalid",
        "description": "both slot kernels invalid abort with loader error exit 41",
        "active_slot": "a",
        "patch": None,
        "kernel_a": "invalid_a",
        "kernel_b": "invalid_b",
        "expect_cfg": "AUXOS_LOADER_CFG status=ok active=a",
        "expect_slot": None,
        "expect_fails": [
            "AUXOS_LOADER_SLOT_FAIL slot=a reason=elf_bad_magic",
            "AUXOS_LOADER_SLOT_FAIL slot=b reason=elf_bad_magic",
        ],
        "expect_ready": False,
    },
)


def verify_case(
    case: dict[str, object], observed: dict[str, object]
) -> None:
    markers = observed["markers"]
    lines = observed["lines"]
    assert isinstance(markers, dict) and isinstance(lines, list)
    cfg = markers["loader_cfg"]
    slots = markers["loader_slot"]
    fails = markers["loader_slot_fail"]
    errors = markers["loader_error"]
    check(cfg == [case["expect_cfg"]], f"{case['name']}: cfg markers {cfg}")
    check(fails == case["expect_fails"], f"{case['name']}: slot-fail markers {fails}")
    check(observed["forbidden"] == [], f"{case['name']}: forbidden markers {observed['forbidden']}")

    if case["expect_ready"]:
        check(bool(observed["boot_ready"]), f"{case['name']}: AUXOS_BOOT_READY missing")
        check(slots == [case["expect_slot"]], f"{case['name']}: slot markers {slots}")
        check(errors == [], f"{case['name']}: unexpected loader errors {errors}")
        # Deterministic order: loader records precede kernel boot record/ready.
        slot_index = lines.index(str(case["expect_slot"]))
        cfg_index = lines.index(str(case["expect_cfg"]))
        check(cfg_index < slot_index, f"{case['name']}: cfg marker not before slot marker")
        for fail_line in case["expect_fails"]:
            check(
                lines.index(fail_line) < slot_index,
                f"{case['name']}: slot-fail marker not before success marker",
            )
        kernel_indexes = [
            index
            for index, line in enumerate(lines)
            if line.startswith("AUXOS_BOOT_RECORD ")
        ]
        check(len(kernel_indexes) == 1, f"{case['name']}: kernel boot record count {kernel_indexes}")
        check(
            slot_index < kernel_indexes[0],
            f"{case['name']}: loader marker not before kernel output",
        )
        ready_index = lines.index("AUXOS_BOOT_READY status=ok")
        check(
            kernel_indexes[0] < ready_index,
            f"{case['name']}: kernel boot record not before boot ready",
        )
    else:
        check(not observed["boot_ready"], f"{case['name']}: unexpectedly reached boot ready")
        check(slots == [], f"{case['name']}: unexpected slot success marker {slots}")
        check(
            errors == ["AUXOS_LOADER_ERROR reason=both_slots_failed"],
            f"{case['name']}: loader error markers {errors}",
        )
        check(
            observed["exit_code"] == EXIT_LOADER_ERROR,
            f"{case['name']}: expected loader exit {EXIT_LOADER_ERROR}, got {observed['exit_code']}",
        )


def resolve_kernel(kind: str, slot_a: bytes, slot_b: bytes) -> bytes:
    if kind == "slot_a":
        return slot_a
    if kind == "slot_b":
        return slot_b
    if kind == "invalid_a":
        return INVALID_ELF_A
    if kind == "invalid_b":
        return INVALID_ELF_B
    raise AbDrillError(f"unknown kernel kind {kind!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True, help="raw GPT or ISO VM image")
    parser.add_argument("--qemu", default=DEFAULT_QEMU)
    parser.add_argument("--code-firmware", type=Path, default=Path(DEFAULT_CODE))
    parser.add_argument("--vars-template", type=Path, default=Path(DEFAULT_VARS))
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "target" / "verify-out" / "VM_AB_DRILL",
    )
    parser.add_argument("--report", type=Path, default=None)
    parser.add_argument("--timeout", type=float, default=90.0)
    parser.add_argument("--kvm", action="store_true", help="use KVM with -cpu host")
    args = parser.parse_args(argv)

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = args.report.resolve() if args.report is not None else out_dir / "report.json"
    results: list[dict[str, object]] = []
    source_info: dict[str, object] = {}
    try:
        source_bytes = args.image.resolve().read_bytes()
        loader, slot_a, slot_b, kind = extract_slots(source_bytes)
        source_info = {
            "image": str(args.image.resolve()),
            "image_sha256": sha256_hex(source_bytes),
            "boot_fs_kind": kind,
            "loader_sha256": sha256_hex(loader),
            "slot_a_sha256": sha256_hex(slot_a),
            "slot_b_sha256": sha256_hex(slot_b),
        }
    except (OSError, AbDrillError, ValueError) as exc:
        report = {
            "schema": "auxos.vm_ab_drill.report.v1",
            "status": "fail",
            "error": str(exc),
            "cases": [],
        }
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"VM_AB_DRILL status=fail error={exc}", file=sys.stderr)
        return 1

    for case in CASES:
        serial_path = out_dir / str(case["name"]) / "serial.log"
        record: dict[str, object] = {
            "name": case["name"],
            "description": case["description"],
            "status": "fail",
            "kind": kind,
            "serial": str(serial_path),
            "expected": {
                "cfg": case["expect_cfg"],
                "slot": case["expect_slot"],
                "slot_fail": case["expect_fails"],
                "boot_ready": case["expect_ready"],
            },
        }
        try:
            kernel_a = resolve_kernel(str(case["kernel_a"]), slot_a, slot_b)
            kernel_b = resolve_kernel(str(case["kernel_b"]), slot_a, slot_b)
            image = build_variant(
                kind,
                loader,
                kernel_a,
                kernel_b,
                str(case["active_slot"]),
                case["patch"] if isinstance(case["patch"], str) else None,
            )
            rc, text = run_qemu_case(
                bytes(image),
                kind,
                qemu=args.qemu,
                code_firmware=args.code_firmware.resolve(),
                vars_template=args.vars_template.resolve(),
                serial_path=serial_path,
                timeout=args.timeout,
                kvm=args.kvm,
            )
            observed = parse_observation(rc, text, serial_path)
            verify_case(case, observed)
            markers = observed["markers"]
            assert isinstance(markers, dict)
            record["observed"] = {
                "exit_code": observed["exit_code"],
                "serial_sha256": observed["serial_sha256"],
                "boot_ready": observed["boot_ready"],
                "loader_cfg": markers["loader_cfg"],
                "loader_slot": markers["loader_slot"],
                "loader_slot_fail": markers["loader_slot_fail"],
                "loader_error": markers["loader_error"],
            }
            record["status"] = "pass"
        except (AbDrillError, OSError, ValueError, subprocess.SubprocessError) as exc:
            record["error"] = str(exc)
        results.append(record)

    passed = sum(1 for item in results if item["status"] == "pass")
    failed = len(results) - passed
    status = "pass" if failed == 0 else "fail"
    report = {
        "schema": "auxos.vm_ab_drill.report.v1",
        "status": status,
        "source": source_info,
        "qemu": args.qemu,
        "accel": "kvm" if args.kvm else "tcg",
        "code_firmware": str(args.code_firmware.resolve()),
        "vars_template": str(args.vars_template.resolve()),
        "cases": results,
        "summary": {"total": len(results), "passed": passed, "failed": failed},
        "markers": {
            str(item["name"]): item.get("observed", {})
            for item in results
        },
        "limitations": [
            "Loader-side per-boot A/B selection and fallback only; BOOT.CFG is not rewritten on fallback.",
            "OS-initiated slot switching, mark-good, trial-boot budget, and vm_upgrade/anti-downgrade integration remain future work.",
            "Emulated QEMU/OVMF evidence only; makes no physical-hardware claim and writes no planning ledger.",
        ],
    }
    report_text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report_text, encoding="utf-8")
    digest = sha256_hex(report_text.encode("utf-8"))
    if status == "pass":
        print(
            f"VM_AB_DRILL status=pass mode={kind} cases={len(results)} "
            f"passed={passed} failed={failed} report_sha256={digest}"
        )
        return 0
    print(
        f"VM_AB_DRILL status=fail mode={kind} cases={len(results)} "
        f"passed={passed} failed={failed} report_sha256={digest}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
