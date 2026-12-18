"""Structural and determinism tests for build/vm_image.py."""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
import zlib

REPO_ROOT = Path(__file__).resolve().parents[2]
VM_IMAGE = REPO_ROOT / "build" / "vm_image.py"
if str(REPO_ROOT / "build") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "build"))
import auxfs  # noqa: E402
import vm_image  # noqa: E402

MIB = 1024 * 1024
ISO_BLOCK = 2048
ESP_TYPE_GUID = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
DATA_TYPE_GUID = uuid.UUID("41555846-5300-4f53-8000-4155584f5300")


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def be16(data: bytes, offset: int) -> int:
    return struct.unpack_from(">H", data, offset)[0]


def be32(data: bytes, offset: int) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def both16(data: bytes, offset: int) -> int:
    little = u16(data, offset)
    assert little == be16(data, offset + 2), "both-endian 16 mismatch"
    return little


def both32(data: bytes, offset: int) -> int:
    little = u32(data, offset)
    assert little == be32(data, offset + 4), "both-endian 32 mismatch"
    return little


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FatVolume:
    """Small independent FAT16/FAT32 reader used by the image tests."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.bytes_per_sector = u16(data, 11)
        self.sectors_per_cluster = data[13]
        self.reserved = u16(data, 14)
        self.num_fats = data[16]
        self.root_entry_count = u16(data, 17)
        self.total16 = u16(data, 19)
        self.media = data[21]
        self.fat16 = u16(data, 22)
        self.fat32 = u32(data, 36)
        self.total32 = u32(data, 32)
        self.bits = 32 if self.root_entry_count == 0 and self.fat16 == 0 else 16
        self.fat_size = self.fat32 if self.bits == 32 else self.fat16
        self.total_sectors = self.total16 or self.total32
        self.root_dir_sectors = (
            (self.root_entry_count * 32 + self.bytes_per_sector - 1)
            // self.bytes_per_sector
            if self.bits == 16
            else 0
        )
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster
        self.fat_offset = self.reserved * self.bytes_per_sector
        self.root_offset = (
            self.reserved + self.num_fats * self.fat_size
        ) * self.bytes_per_sector
        self.data_offset = (
            self.reserved + self.num_fats * self.fat_size + self.root_dir_sectors
        ) * self.bytes_per_sector
        self.clusters = (
            self.total_sectors - self.data_offset // self.bytes_per_sector
        ) // self.sectors_per_cluster
        self.root_cluster = u32(data, 44) if self.bits == 32 else 0
        self.fat = self._read_fat()

    def _read_fat(self) -> list[int]:
        entry_bytes = 4 if self.bits == 32 else 2
        required = (self.clusters + 2) * entry_bytes
        assert self.fat_size * self.bytes_per_sector >= required
        raw = self.data[
            self.fat_offset : self.fat_offset + self.fat_size * self.bytes_per_sector
        ]
        if self.bits == 32:
            return [u32(raw, i * 4) & 0x0FFFFFFF for i in range(self.clusters + 2)]
        return [u16(raw, i * 2) for i in range(self.clusters + 2)]

    def cluster_offset(self, cluster: int) -> int:
        return self.data_offset + (cluster - 2) * self.cluster_size

    def cluster_chain(self, start: int) -> list[int]:
        if start == 0:
            return []
        eoc = 0x0FFFFFF8 if self.bits == 32 else 0xFFF8
        chain: list[int] = []
        seen: set[int] = set()
        cluster = start
        while True:
            assert 2 <= cluster <= self.clusters + 1, f"cluster {cluster} out of range"
            assert cluster not in seen, "cluster chain cycle"
            seen.add(cluster)
            chain.append(cluster)
            nxt = self.fat[cluster]
            if nxt >= eoc:
                break
            assert 2 <= nxt <= self.clusters + 1, f"bad next cluster {nxt}"
            cluster = nxt
        return chain

    def read_chain(self, start: int, size: int) -> bytes:
        if size == 0:
            assert start == 0
            return b""
        chain = self.cluster_chain(start)
        out = bytearray()
        for cluster in chain:
            offset = self.cluster_offset(cluster)
            out += self.data[offset : offset + self.cluster_size]
        assert len(out) >= size
        return bytes(out[:size])

    def dir_entries(self, start: int | None) -> list[dict[str, object]]:
        if start is None:
            assert self.bits == 16
            raw = self.data[
                self.root_offset : self.root_offset
                + self.root_dir_sectors * self.bytes_per_sector
            ]
        else:
            raw = b"".join(
                self.data[
                    self.cluster_offset(cluster) : self.cluster_offset(cluster)
                    + self.cluster_size
                ]
                for cluster in self.cluster_chain(start)
            )
        entries: list[dict[str, object]] = []
        for offset in range(0, len(raw), 32):
            entry = raw[offset : offset + 32]
            if entry[0] == 0:
                break
            if entry[0] == 0xE5:
                continue
            attr = entry[11]
            assert attr != 0x0F, "unexpected FAT long-name entry"
            name11 = entry[0:11]
            if attr & 0x08:
                name = name11.decode("ascii").rstrip()
            elif name11 == b".          ":
                name = "."
            elif name11 == b"..         ":
                name = ".."
            else:
                base = name11[:8].decode("ascii").rstrip()
                ext = name11[8:11].decode("ascii").rstrip()
                name = base + ("." + ext if ext else "")
            high = u16(entry, 20) if self.bits == 32 else 0
            cluster = (high << 16) | u16(entry, 26)
            size = u32(entry, 28)
            entries.append(
                {"name": name, "attr": attr, "cluster": cluster, "size": size, "raw": entry}
            )
        return entries

    def root_entries(self) -> list[dict[str, object]]:
        return self.dir_entries(None if self.bits == 16 else self.root_cluster)

    @staticmethod
    def find(entries: list[dict[str, object]], name: str) -> dict[str, object]:
        matches = [entry for entry in entries if entry["name"] == name]
        assert len(matches) == 1, f"expected one {name!r}, found {matches}"
        return matches[0]

    def read_file(self, path: tuple[str, ...]) -> bytes:
        current = None if self.bits == 16 else self.root_cluster
        entries = self.dir_entries(current)
        for component in path[:-1]:
            entry = self.find(entries, component)
            assert entry["attr"] & 0x10
            assert entry["size"] == 0
            entries = self.dir_entries(entry["cluster"])
        entry = self.find(entries, path[-1])
        assert not entry["attr"] & 0x10
        size = entry["size"]
        cluster = entry["cluster"]
        if size:
            assert len(self.cluster_chain(cluster)) == math.ceil(size / self.cluster_size)
        else:
            assert cluster == 0
        return self.read_chain(cluster, size)


def parse_iso_dir_record(record: bytes) -> dict[str, object]:
    length = record[0]
    assert length == len(record) and length >= 34 and length % 2 == 0
    assert record[1] == 0
    extent = both32(record, 2)
    size = both32(record, 10)
    assert record[18:25] == b"\x7e\x01\x01\x00\x00\x00\x00"
    flags = record[25]
    assert record[26] == 0 and record[27] == 0
    assert both16(record, 28) == 1
    id_len = record[32]
    identifier = bytes(record[33 : 33 + id_len])
    expected = 33 + id_len
    if expected % 2:
        expected += 1
    assert length == expected
    return {
        "id": identifier,
        "extent": extent,
        "size": size,
        "flags": flags,
        "raw": record,
    }


def parse_iso_directory(data: bytes, extent_lba: int, size: int) -> list[dict[str, object]]:
    assert size % ISO_BLOCK == 0 and size > 0
    blob = data[extent_lba * ISO_BLOCK : extent_lba * ISO_BLOCK + size]
    assert len(blob) == size
    records: list[dict[str, object]] = []
    for block_offset in range(0, size, ISO_BLOCK):
        block = blob[block_offset : block_offset + ISO_BLOCK]
        pos = 0
        while pos < ISO_BLOCK:
            length = block[pos]
            if length == 0:
                assert block[pos:] == b"\x00" * (ISO_BLOCK - pos)
                break
            assert pos + length <= ISO_BLOCK
            records.append(parse_iso_dir_record(block[pos : pos + length]))
            pos += length
    return records


def parse_path_table(
    data: bytes, lba: int, size: int, little_endian: bool
) -> list[tuple[bytes, int, int]]:
    endian = "<" if little_endian else ">"
    blob = data[lba * ISO_BLOCK : lba * ISO_BLOCK + size]
    assert len(blob) == size
    entries: list[tuple[bytes, int, int]] = []
    offset = 0
    while offset < size:
        id_len = blob[offset]
        assert 1 <= id_len <= 31
        extent = struct.unpack_from(endian + "I", blob, offset + 2)[0]
        parent = struct.unpack_from(endian + "H", blob, offset + 6)[0]
        identifier = blob[offset + 8 : offset + 8 + id_len]
        raw_len = 8 + id_len
        if raw_len % 2:
            assert blob[offset + raw_len] == 0
            raw_len += 1
        entries.append((bytes(identifier), extent, parent))
        offset += raw_len
    assert offset == size
    return entries


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def parse_auxfs_superblock(partition: bytes) -> dict[str, int]:
    assert len(partition) % 512 == 0
    assert len(partition) >= 1024
    sb = partition[:512]
    assert partition[512:1024] == sb
    assert sb[0:8] == b"AUXFS2\x00\x00"
    geometry = {
        "version": u32(sb, 8),
        "sector_size": u32(sb, 12),
        "total_sectors": u32(sb, 16),
        "data_start": u32(sb, 20),
        "metadata_start": u32(sb, 24),
        "journal_start": u32(sb, 28),
        "extent_sectors": u32(sb, 32),
        "max_files": u32(sb, 36),
        "metadata_sectors": u32(sb, 40),
        "journal_sectors": u32(sb, 44),
        "extent_count": u32(sb, 48),
        "max_file_bytes": u32(sb, 52),
    }
    assert geometry["version"] == 2
    assert geometry["sector_size"] == 512
    assert geometry["data_start"] == 512
    assert geometry["metadata_start"] == 34
    assert geometry["journal_start"] == 2
    assert geometry["extent_sectors"] == 512
    assert geometry["max_files"] == 64
    assert geometry["metadata_sectors"] == 18
    assert geometry["journal_sectors"] == 32
    assert geometry["max_file_bytes"] == 8 * 1024 * 1024
    assert u32(sb, 56) == crc32(sb[:56])
    assert sb[60:512] == b"\x00" * (512 - 60)
    assert geometry["total_sectors"] == (
        geometry["data_start"]
        + geometry["extent_count"] * geometry["extent_sectors"]
    )
    assert geometry["total_sectors"] == len(partition) // 512
    return geometry


def parse_auxfs_metadata(
    partition: bytes, geometry: dict[str, int]
) -> tuple[int, list[dict[str, object]], bytes]:
    start = geometry["metadata_start"] * 512
    size = geometry["metadata_sectors"] * 512
    record = partition[start : start + size]
    assert len(record) == size
    header = record[:512]
    assert header[0:8] == b"AUXMDAT2"
    assert u32(header, 8) == 2
    assert u32(header, 12) == geometry["max_files"]
    generation = u64(header, 16)
    file_count = u32(header, 24)
    assert u32(header, 28) == geometry["extent_count"]
    assert u32(header, 32) == crc32(record[512:])
    assert u32(header, 36) == crc32(header[:36])
    assert header[40:512] == b"\x00" * (512 - 40)
    directory = record[512 : 512 + geometry["max_files"] * 128]
    bitmap = record[17 * 512 : 18 * 512]
    assert len(directory) == geometry["max_files"] * 128
    assert len(bitmap) == 512
    remaining = bytearray(bitmap)
    for bit in range(geometry["extent_count"], 4096):
        assert (remaining[bit >> 3] >> (bit & 7)) & 1 == 0
    entries: list[dict[str, object]] = []
    seen_names: set[str] = set()
    extent_bytes = geometry["extent_sectors"] * 512
    for index in range(geometry["max_files"]):
        entry = directory[index * 128 : (index + 1) * 128]
        if entry[0] == 0:
            assert entry == b"\x00" * 128
            continue
        assert u32(entry, 124) == crc32(entry[:124])
        assert u32(entry, 32) == 1
        assert u16(entry, 40) <= 32
        assert u16(entry, 42) == 0
        assert entry[52:60] == b"\x00" * 8
        name_field = entry[0:32]
        name_len = name_field.index(0) if 0 in name_field else 32
        assert 1 <= name_len <= 31
        assert name_field[name_len:] == b"\x00" * (32 - name_len)
        name_bytes = name_field[:name_len]
        assert all(0x20 <= byte <= 0x7E for byte in name_bytes)
        name = name_bytes.decode("ascii")
        assert name not in seen_names
        seen_names.add(name)
        size_value = u32(entry, 36)
        assert size_value <= 8 * 1024 * 1024
        extent_count = u16(entry, 40)
        assert extent_count == (size_value + extent_bytes - 1) // extent_bytes
        extents = [u16(entry, 60 + j * 2) for j in range(extent_count)]
        assert entry[60 + extent_count * 2 : 124] == b"\x00" * (
            124 - (60 + extent_count * 2)
        )
        assert len(set(extents)) == len(extents)
        for extent in extents:
            assert extent < geometry["extent_count"]
            assert (remaining[extent >> 3] >> (extent & 7)) & 1 == 1
            remaining[extent >> 3] &= ~(1 << (extent & 7))
        entries.append(
            {
                "name": name,
                "size": size_value,
                "extents": extents,
                "ticks": u64(entry, 44),
                "slot": index,
            }
        )
    assert len(entries) == file_count
    assert bytes(remaining) == b"\x00" * 512
    return generation, entries, bytes(bitmap)


def assert_auxfs_journal_clean(partition: bytes, geometry: dict[str, int]) -> None:
    start = geometry["journal_start"] * 512
    size = geometry["journal_sectors"] * 512
    assert partition[start : start + size] == b"\x00" * size


def read_auxfs_file(
    partition: bytes, geometry: dict[str, int], entry: dict[str, object]
) -> bytes:
    extent_bytes = geometry["extent_sectors"] * 512
    remaining = int(entry["size"])
    output = bytearray()
    for extent in entry["extents"]:
        start = (geometry["data_start"] + extent * geometry["extent_sectors"]) * 512
        take = min(remaining, extent_bytes)
        output += partition[start : start + take]
        remaining -= take
    assert remaining == 0
    return bytes(output)


def sample_loader() -> bytes:
    pattern = bytes((i * 37 + 11) & 0xFF for i in range(4096))
    return b"MZ" + pattern * 19 + b"AUXOS_LOADER_END"


def sample_kernel() -> bytes:
    pattern = bytes((i * 29 + 7) & 0xFF for i in range(8192))
    return b"\x7fELF" + pattern * 25 + b"AUXOS_KERNEL_END"


def sample_kernel_b() -> bytes:
    pattern = bytes((i * 43 + 19) & 0xFF for i in range(10240))
    return b"\x7fELF" + pattern * 20 + b"AUXOS_KERNEL_B_END"


class VmImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.loader = sample_loader()
        cls.kernel = sample_kernel()
        cls.raw = vm_image.build_raw(cls.loader, cls.kernel)
        cls.iso = vm_image.build_iso(cls.loader, cls.kernel)

    def run_cli(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-B", str(VM_IMAGE), *args],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_raw_gpt_structure(self) -> None:
        raw = self.raw.data
        self.assertIsInstance(raw, bytes)
        self.assertEqual(len(raw), 97 * MIB)
        self.assertEqual(len(raw) % 512, 0)
        total_sectors = len(raw) // 512
        mbr = raw[:512]
        self.assertEqual(mbr[510:512], b"\x55\xaa")
        mbr_entry = mbr[446:462]
        self.assertEqual(mbr_entry[4], 0xEE)
        self.assertEqual(u32(mbr_entry, 8), 1)
        self.assertEqual(u32(mbr_entry, 12), min(total_sectors - 1, 0xFFFFFFFF))
        self.assertEqual(mbr[462:510], b"\x00" * 48)

        def check_header(
            sector: bytes, current: int, backup: int, entries_lba: int
        ) -> bytes:
            self.assertEqual(len(sector), 512)
            header = sector[:92]
            self.assertEqual(header[:8], b"EFI PART")
            self.assertEqual(u32(header, 8), 0x00010000)
            self.assertEqual(u32(header, 12), 92)
            self.assertEqual(u32(header, 20), 0)
            stored_crc = u32(header, 16)
            zeroed = bytearray(header)
            zeroed[16:20] = b"\x00" * 4
            self.assertEqual(zlib.crc32(zeroed) & 0xFFFFFFFF, stored_crc)
            self.assertEqual(u64(header, 24), current)
            self.assertEqual(u64(header, 32), backup)
            self.assertEqual(u64(header, 40), 34)
            self.assertEqual(u64(header, 48), total_sectors - 34)
            self.assertEqual(u64(header, 72), entries_lba)
            self.assertEqual(u32(header, 80), 128)
            self.assertEqual(u32(header, 84), 128)
            self.assertEqual(sector[92:], b"\x00" * (512 - 92))
            return header

        primary_header = check_header(
            raw[512:1024], 1, total_sectors - 1, 2
        )
        backup_header = check_header(
            raw[(total_sectors - 1) * 512 : total_sectors * 512],
            total_sectors - 1,
            1,
            total_sectors - 33,
        )
        self.assertEqual(primary_header[56:72], backup_header[56:72])
        disk_guid = uuid.UUID(bytes_le=bytes(primary_header[56:72]))
        self.assertEqual(disk_guid, self.raw.disk_guid)
        self.assertNotEqual(disk_guid, uuid.UUID(int=0))

        entries = raw[2 * 512 : 2 * 512 + 128 * 128]
        backup_entries = raw[
            (total_sectors - 33) * 512 : (total_sectors - 33) * 512 + 128 * 128
        ]
        self.assertEqual(len(entries), 128 * 128)
        self.assertEqual(entries, backup_entries)
        entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
        self.assertEqual(u32(primary_header, 88), entries_crc)
        self.assertEqual(u32(backup_header, 88), entries_crc)

        for index in range(128):
            chunk = entries[index * 128 : (index + 1) * 128]
            if index >= 2:
                self.assertEqual(chunk, b"\x00" * 128, f"GPT entry {index}")
                continue
            type_guid = uuid.UUID(bytes_le=bytes(chunk[:16]))
            part_guid = uuid.UUID(bytes_le=bytes(chunk[16:32]))
            first = u64(chunk, 32)
            last = u64(chunk, 40)
            self.assertEqual(u64(chunk, 48), 0)
            self.assertGreaterEqual(first, 34)
            self.assertLessEqual(last, total_sectors - 34)
            name = chunk[56:128].decode("utf-16-le").rstrip("\x00")
            if index == 0:
                self.assertEqual(type_guid, ESP_TYPE_GUID)
                self.assertEqual(part_guid, self.raw.partition_guid)
                self.assertNotEqual(part_guid, uuid.UUID(int=0))
                self.assertNotEqual(part_guid, disk_guid)
                self.assertEqual(first, 2048)
                self.assertEqual(first * 512, MIB)
                self.assertEqual(name, "EFI System Partition")
                esp_bytes = raw[first * 512 : (last + 1) * 512]
                self.assertEqual(len(esp_bytes), self.raw.esp_size)
                self.assertEqual(self.raw.esp_offset, first * 512)
                self.assertEqual(sha256(esp_bytes), self.raw.esp_sha256)
            else:
                self.assertEqual(type_guid, DATA_TYPE_GUID)
                self.assertNotEqual(part_guid, uuid.UUID(int=0))
                self.assertNotEqual(part_guid, disk_guid)
                self.assertNotEqual(part_guid, self.raw.partition_guid)
                self.assertEqual(first, 131072)
                self.assertEqual(last, 131072 + 65536 - 1)
                self.assertEqual(last - first + 1, 65536)
                self.assertEqual(name, "AuxFS")
                self.assertLess(u64(entries, 40), first)

    def test_raw_auxfs_data_partition(self) -> None:
        raw = self.raw.data
        total_sectors = len(raw) // 512
        self.assertEqual(
            str(DATA_TYPE_GUID), "41555846-5300-4f53-8000-4155584f5300"
        )
        self.assertEqual(self.raw.data_offset, 131072 * 512)
        self.assertEqual(self.raw.data_offset, 64 * MIB)
        self.assertEqual(self.raw.data_size, 65536 * 512)
        self.assertEqual(self.raw.data_size, 32 * MIB)
        self.assertEqual(len(raw), 97 * MIB)
        self.assertEqual(total_sectors, 131072 + 65536 + 2048)
        self.assertLessEqual(
            self.raw.esp_offset + self.raw.esp_size, self.raw.data_offset
        )
        self.assertLessEqual(
            self.raw.data_offset + self.raw.data_size,
            (total_sectors - 33) * 512,
        )

        partition = raw[
            self.raw.data_offset : self.raw.data_offset + self.raw.data_size
        ]
        self.assertEqual(len(partition), self.raw.data_size)
        geometry = parse_auxfs_superblock(partition)
        self.assertEqual(geometry["total_sectors"], 65536)
        self.assertEqual(geometry["extent_count"], 127)
        generation, entries, bitmap = parse_auxfs_metadata(partition, geometry)
        self.assertEqual(generation, 0)
        self.assertEqual(entries, [])
        self.assertEqual(bitmap, b"\x00" * 512)
        assert_auxfs_journal_clean(partition, geometry)
        self.assertEqual(
            partition[52 * 512 : geometry["data_start"] * 512],
            b"\x00" * ((geometry["data_start"] - 52) * 512),
        )
        self.assertEqual(
            partition[geometry["data_start"] * 512 :],
            b"\x00" * (self.raw.data_size - geometry["data_start"] * 512),
        )
        self.assertEqual(
            sha256(partition[:512]), self.raw.data_superblock_sha256
        )
        self.assertEqual(sha256(partition), self.raw.data_partition_sha256)
        self.assertEqual(partition, auxfs.build_partition())
        self.assertEqual(self.raw.auxfs_files, ())

    def test_auxfs_writer_places_files_at_sorted_extents(self) -> None:
        big = bytes((index * 13 + 5) & 0xFF for index in range(2 * auxfs.EXTENT_BYTES + 123))
        system = bytes((index * 7 + 3) & 0xFF for index in range(auxfs.EXTENT_BYTES + 1))
        files = {
            "notes/welcome.txt": b"hello auxfs v2\n",
            "apps/desktop.elf": big,
            "system/storage.elf": system,
            "empty.txt": b"",
        }
        raw = vm_image.build_raw(self.loader, self.kernel, auxfs_files=files)
        self.assertEqual(raw.auxfs_files, tuple(sorted(files)))
        self.assertEqual(raw.data_superblock_sha256, self.raw.data_superblock_sha256)
        self.assertNotEqual(raw.data_partition_sha256, self.raw.data_partition_sha256)
        self.assertEqual(
            sha256(raw.data[raw.data_offset : raw.data_offset + raw.data_size]),
            raw.data_partition_sha256,
        )
        partition = raw.data[raw.data_offset : raw.data_offset + raw.data_size]
        geometry = parse_auxfs_superblock(partition)
        generation, entries, bitmap = parse_auxfs_metadata(partition, geometry)
        self.assertEqual(generation, 0)
        assert_auxfs_journal_clean(partition, geometry)
        self.assertEqual(
            [entry["name"] for entry in entries],
            ["apps/desktop.elf", "empty.txt", "notes/welcome.txt", "system/storage.elf"],
        )
        self.assertEqual(entries[0]["extents"], [0, 1, 2])
        self.assertEqual(entries[1]["extents"], [])
        self.assertEqual(entries[2]["extents"], [3])
        self.assertEqual(entries[3]["extents"], [4, 5])
        for entry in entries:
            self.assertEqual(
                read_auxfs_file(partition, geometry, entry),
                files[str(entry["name"])],
            )
            self.assertEqual(entry["ticks"], 0)
        expected_bitmap = bytearray(512)
        for extent in range(6):
            expected_bitmap[extent >> 3] |= 1 << (extent & 7)
        self.assertEqual(bitmap, bytes(expected_bitmap))
        self.assertEqual(raw, vm_image.build_raw(self.loader, self.kernel, auxfs_files=files))
        self.assertEqual(vm_image.build_iso(self.loader, self.kernel), self.iso)

    def test_auxfs_writer_validation_and_errors(self) -> None:
        for bad_name in (
            "",
            "x" * 32,
            "caf\u00e9.txt",
            "bad\x00name",
            "bad\nname",
            "bad\tname",
            "bad\x1fname",
            "bad\x7fname",
        ):
            with self.assertRaises(ValueError):
                auxfs.build_partition({bad_name: b"data"})
        max_name = "~" * auxfs.MAX_NAME_LEN
        part = auxfs.build_partition({" ": b"space", max_name: b"tilde"})
        geometry = parse_auxfs_superblock(part)
        _generation, entries, _bitmap = parse_auxfs_metadata(part, geometry)
        self.assertEqual([entry["name"] for entry in entries], [" ", max_name])
        self.assertEqual(read_auxfs_file(part, geometry, entries[0]), b"space")
        self.assertEqual(read_auxfs_file(part, geometry, entries[1]), b"tilde")
        with self.assertRaises(ValueError):
            auxfs.build_partition([("a.txt", b"1"), ("a.txt", b"2")])
        with self.assertRaises(TypeError):
            auxfs.build_partition({"a.txt": "text"})
        with self.assertRaises(ValueError):
            auxfs.build_partition({"too.bin": b"\x00" * (auxfs.MAX_FILE_SIZE + 1)})
        with self.assertRaises(ValueError):
            auxfs.build_partition({f"f{i}.txt": b"" for i in range(auxfs.MAX_FILES + 1)})
        with self.assertRaises(ValueError):
            auxfs.build_partition(
                {"one.bin": b"a" * 200_000, "two.bin": b"b" * 200_000},
                total_sectors=1024,
            )
        with self.assertRaises(ValueError):
            auxfs.build_partition(total_sectors=1025)
        with self.assertRaises(ValueError):
            auxfs.build_partition(total_sectors=512)

    def test_raw_rejects_esp_that_crosses_data_partition(self) -> None:
        oversized_loader = b"\x00" * (61 * MIB)
        with self.assertRaisesRegex(ValueError, "data partition"):
            vm_image.build_raw(oversized_loader, self.kernel)

    def test_raw_fat32_files_and_invariants(self) -> None:
        esp = self.raw.data[
            self.raw.esp_offset : self.raw.esp_offset + self.raw.esp_size
        ]
        vol = FatVolume(esp)
        self.assertEqual(vol.bits, 32)
        self.assertEqual(vol.bytes_per_sector, 512)
        self.assertEqual(vol.sectors_per_cluster, 1)
        self.assertEqual(vol.reserved, 32)
        self.assertEqual(vol.num_fats, 2)
        self.assertEqual(vol.root_entry_count, 0)
        self.assertEqual(vol.fat16, 0)
        self.assertGreater(vol.fat_size, 0)
        self.assertEqual(vol.total16, 0)
        self.assertEqual(vol.total32, len(esp) // 512)
        self.assertEqual(vol.total_sectors, len(esp) // 512)
        self.assertEqual(vol.media, 0xF8)
        self.assertGreaterEqual(vol.clusters, 65525)
        self.assertLessEqual(vol.clusters, 0x0FFFFFF4)
        self.assertGreaterEqual(vol.clusters, 4 + math.ceil(len(self.loader) / 512)
                                + 2 * math.ceil(len(self.kernel) / 512)
                                + math.ceil(len(vm_image.boot_cfg_bytes("a")) / 512))

        self.assertEqual(esp[:3], b"\xEB\x58\x90")
        self.assertEqual(esp[3:11], b"AUXOS   ")
        self.assertEqual(esp[510:512], b"\x55\xAA")
        self.assertEqual(esp[64], 0x80)
        self.assertEqual(esp[66], 0x29)
        self.assertNotEqual(u32(esp, 67), 0)
        self.assertEqual(esp[71:82], b"AUXOS_VM   ")
        self.assertEqual(esp[82:90], b"FAT32   ")
        self.assertEqual(vol.root_cluster, 2)
        self.assertEqual(u16(esp, 48), 1)
        self.assertEqual(u16(esp, 50), 6)

        fat_bytes_a = esp[vol.fat_offset : vol.fat_offset + vol.fat_size * 512]
        fat_bytes_b = esp[
            vol.fat_offset + vol.fat_size * 512 : vol.fat_offset + vol.fat_size * 1024
        ]
        self.assertEqual(fat_bytes_a, fat_bytes_b)
        self.assertEqual(vol.fat[0], 0x0FFFFFF8)
        self.assertEqual(vol.fat[1], 0x0FFFFFFF)
        fsinfo = esp[512:1024]
        self.assertEqual(u32(fsinfo, 0), 0x41615252)
        self.assertEqual(u32(fsinfo, 484), 0x61417272)
        self.assertEqual(u32(fsinfo, 508), 0xAA550000)
        used = sum(1 for value in vol.fat[2:] if value != 0)
        self.assertEqual(u32(fsinfo, 488), vol.clusters - used)
        self.assertGreaterEqual(u32(fsinfo, 492), 2)
        self.assertLessEqual(u32(fsinfo, 492), vol.clusters + 2)
        self.assertEqual(esp[6 * 512 : 7 * 512], esp[:512])
        self.assertEqual(esp[7 * 512 : 8 * 512], fsinfo)

        root = vol.root_entries()
        label_entries = [entry for entry in root if entry["attr"] & 0x08]
        self.assertEqual(len(label_entries), 1)
        self.assertEqual(label_entries[0]["name"], "AUXOS_VM")
        efi = vol.find(root, "EFI")
        self.assertTrue(efi["attr"] & 0x10)
        self.assertEqual(efi["size"], 0)
        efi_entries = vol.dir_entries(efi["cluster"])
        self.assertEqual([e["name"] for e in efi_entries[:2]], [".", ".."])
        self.assertEqual(efi_entries[0]["cluster"], efi["cluster"])
        self.assertEqual(efi_entries[1]["cluster"], 0)
        auxos = vol.find(efi_entries, "AUXOS")
        boot = vol.find(efi_entries, "BOOT")
        self.assertTrue(auxos["attr"] & 0x10)
        self.assertTrue(boot["attr"] & 0x10)
        boot_entries = vol.dir_entries(boot["cluster"])
        self.assertEqual([e["name"] for e in boot_entries[:2]], [".", ".."])
        self.assertEqual(boot_entries[0]["cluster"], boot["cluster"])
        self.assertEqual(boot_entries[1]["cluster"], efi["cluster"])
        auxos_entries = vol.dir_entries(auxos["cluster"])
        self.assertEqual([e["name"] for e in auxos_entries[:2]], [".", ".."])
        self.assertEqual(auxos_entries[0]["cluster"], auxos["cluster"])
        self.assertEqual(auxos_entries[1]["cluster"], efi["cluster"])
        self.assertEqual(
            [e["name"] for e in auxos_entries[2:]],
            ["BOOT.CFG", "KERNEL_A.ELF", "KERNEL_B.ELF"],
        )
        loader_entry = vol.find(boot_entries, "BOOTX64.EFI")
        boot_cfg_entry = vol.find(auxos_entries, "BOOT.CFG")
        kernel_a_entry = vol.find(auxos_entries, "KERNEL_A.ELF")
        kernel_b_entry = vol.find(auxos_entries, "KERNEL_B.ELF")
        self.assertFalse(loader_entry["attr"] & 0x10)
        self.assertFalse(boot_cfg_entry["attr"] & 0x10)
        self.assertFalse(kernel_a_entry["attr"] & 0x10)
        self.assertFalse(kernel_b_entry["attr"] & 0x10)
        self.assertEqual(loader_entry["size"], len(self.loader))
        self.assertEqual(kernel_a_entry["size"], len(self.kernel))
        self.assertEqual(kernel_b_entry["size"], len(self.kernel))
        self.assertEqual(
            boot_cfg_entry["size"], len(vm_image.boot_cfg_bytes("a"))
        )

        expected_date = ((2026 - 1980) << 9) | (1 << 5) | 1
        all_entries = [
            label_entries[0],
            efi,
            *efi_entries,
            boot,
            auxos,
            *boot_entries,
            *auxos_entries,
        ]
        for entry in all_entries:
            raw_entry = entry["raw"]
            self.assertEqual(u16(raw_entry, 16), expected_date)
            self.assertEqual(u16(raw_entry, 18), expected_date)
            self.assertEqual(u16(raw_entry, 24), expected_date)
            self.assertEqual(u16(raw_entry, 14), 0)
            self.assertEqual(u16(raw_entry, 22), 0)

        self.assertEqual(
            vol.read_file(("EFI", "BOOT", "BOOTX64.EFI")), self.loader
        )
        self.assertEqual(
            vol.read_file(("EFI", "AUXOS", "BOOT.CFG")),
            vm_image.boot_cfg_bytes("a"),
        )
        self.assertEqual(
            vol.read_file(("EFI", "AUXOS", "KERNEL_A.ELF")), self.kernel
        )
        self.assertEqual(
            vol.read_file(("EFI", "AUXOS", "KERNEL_B.ELF")), self.kernel
        )

    def test_iso9660_structure_and_files(self) -> None:
        iso = self.iso.data
        self.assertEqual(len(iso) % ISO_BLOCK, 0)
        total_blocks = len(iso) // ISO_BLOCK
        self.assertEqual(iso[: 16 * ISO_BLOCK], b"\x00" * (16 * ISO_BLOCK))
        pvd = iso[16 * ISO_BLOCK : 17 * ISO_BLOCK]
        self.assertEqual(pvd[0], 1)
        self.assertEqual(pvd[1:6], b"CD001")
        self.assertEqual(pvd[6], 1)
        self.assertEqual(pvd[8:40].decode("ascii"), "AUXOS".ljust(32))
        self.assertEqual(pvd[40:72].decode("ascii"), "AUXOS_VM".ljust(32))
        self.assertEqual(both32(pvd, 80), total_blocks)
        self.assertEqual(both16(pvd, 120), 1)
        self.assertEqual(both16(pvd, 124), 1)
        self.assertEqual(both16(pvd, 128), ISO_BLOCK)
        path_table_size = both32(pvd, 132)
        self.assertEqual(path_table_size, 48)
        l_loc = u32(pvd, 140)
        m_loc = be32(pvd, 148)
        self.assertEqual(u32(pvd, 144), 0)
        self.assertEqual(be32(pvd, 152), 0)
        self.assertEqual(pvd[813:830], b"2026010100000000\x00")
        self.assertEqual(pvd[830:847], b"2026010100000000\x00")
        self.assertEqual(pvd[881], 1)
        self.assertEqual(pvd[882], 0)

        root_pvd = parse_iso_dir_record(pvd[156:190])
        root_lba = root_pvd["extent"]
        self.assertEqual(root_pvd["id"], b"\x00")
        self.assertEqual(root_pvd["size"], ISO_BLOCK)
        self.assertEqual(root_pvd["flags"] & 0x02, 0x02)

        root_records = parse_iso_directory(iso, root_lba, root_pvd["size"])
        root_ids = [record["id"] for record in root_records]
        self.assertEqual(root_ids, sorted(root_ids))
        self.assertEqual(root_ids[:2], [b"\x00", b"\x01"])
        self.assertEqual(root_records[0]["extent"], root_lba)
        self.assertEqual(root_records[1]["extent"], root_lba)

        efi = next(record for record in root_records if record["id"] == b"EFI")
        self.assertEqual(efi["flags"] & 0x02, 0x02)
        self.assertEqual(efi["size"], ISO_BLOCK)
        efi_records = parse_iso_directory(iso, efi["extent"], efi["size"])
        efi_ids = [record["id"] for record in efi_records]
        self.assertEqual(efi_ids, sorted(efi_ids))
        self.assertEqual(efi_records[0]["extent"], efi["extent"])
        self.assertEqual(efi_records[1]["extent"], root_lba)
        auxos = next(record for record in efi_records if record["id"] == b"AUXOS")
        boot = next(record for record in efi_records if record["id"] == b"BOOT")
        self.assertEqual(auxos["flags"] & 0x02, 0x02)
        self.assertEqual(boot["flags"] & 0x02, 0x02)

        auxos_records = parse_iso_directory(iso, auxos["extent"], auxos["size"])
        auxos_ids = [record["id"] for record in auxos_records]
        self.assertEqual(auxos_ids, sorted(auxos_ids))
        self.assertEqual(auxos_records[0]["extent"], auxos["extent"])
        self.assertEqual(auxos_records[1]["extent"], efi["extent"])
        boot_cfg_record = next(
            record for record in auxos_records if record["id"] == b"BOOT.CFG;1"
        )
        self.assertEqual(boot_cfg_record["flags"], 0)
        self.assertEqual(
            boot_cfg_record["size"], len(vm_image.boot_cfg_bytes("a"))
        )
        boot_cfg_start = boot_cfg_record["extent"] * ISO_BLOCK
        self.assertEqual(
            iso[boot_cfg_start : boot_cfg_start + boot_cfg_record["size"]],
            vm_image.boot_cfg_bytes("a"),
        )
        kernel_record = next(
            record for record in auxos_records if record["id"] == b"KERNEL_A.ELF;1"
        )
        self.assertEqual(kernel_record["flags"], 0)
        self.assertEqual(kernel_record["size"], len(self.kernel))
        kernel_start = kernel_record["extent"] * ISO_BLOCK
        self.assertEqual(
            iso[kernel_start : kernel_start + kernel_record["size"]], self.kernel
        )
        kernel_b_record = next(
            record for record in auxos_records if record["id"] == b"KERNEL_B.ELF;1"
        )
        self.assertEqual(kernel_b_record["flags"], 0)
        self.assertEqual(kernel_b_record["size"], len(self.kernel))
        kernel_b_start = kernel_b_record["extent"] * ISO_BLOCK
        self.assertEqual(
            iso[kernel_b_start : kernel_b_start + kernel_b_record["size"]],
            self.kernel,
        )

        boot_records = parse_iso_directory(iso, boot["extent"], boot["size"])
        boot_ids = [record["id"] for record in boot_records]
        self.assertEqual(boot_ids, sorted(boot_ids))
        self.assertEqual(boot_records[0]["extent"], boot["extent"])
        self.assertEqual(boot_records[1]["extent"], efi["extent"])
        loader_record = next(
            record for record in boot_records if record["id"] == b"BOOTX64.EFI;1"
        )
        self.assertEqual(loader_record["flags"], 0)
        self.assertEqual(loader_record["size"], len(self.loader))
        loader_start = loader_record["extent"] * ISO_BLOCK
        self.assertEqual(
            iso[loader_start : loader_start + loader_record["size"]], self.loader
        )
        self.assertLessEqual(
            kernel_record["extent"] * ISO_BLOCK + kernel_record["size"], len(iso)
        )
        self.assertLessEqual(
            loader_record["extent"] * ISO_BLOCK + loader_record["size"], len(iso)
        )

        l_entries = parse_path_table(iso, l_loc, path_table_size, True)
        m_entries = parse_path_table(iso, m_loc, path_table_size, False)
        self.assertEqual(l_entries, m_entries)
        self.assertEqual(
            l_entries,
            [
                (b"\x00", root_lba, 1),
                (b"EFI", efi["extent"], 1),
                (b"AUXOS", auxos["extent"], 2),
                (b"BOOT", boot["extent"], 2),
            ],
        )

    def test_iso_eltorito_fat16_boot_image(self) -> None:
        iso = self.iso.data
        boot_record = iso[17 * ISO_BLOCK : 18 * ISO_BLOCK]
        self.assertEqual(boot_record[0], 0)
        self.assertEqual(boot_record[1:6], b"CD001")
        self.assertEqual(boot_record[6], 1)
        self.assertEqual(
            boot_record[7:39], b"EL TORITO SPECIFICATION".ljust(32, b"\x00")
        )
        self.assertEqual(boot_record[39:71], b"\x00" * 32)
        catalog_lba = u32(boot_record, 71)
        self.assertEqual(catalog_lba, self.iso.boot_catalog_lba)
        self.assertEqual(boot_record[75:], b"\x00" * (ISO_BLOCK - 75))
        terminator = iso[18 * ISO_BLOCK : 19 * ISO_BLOCK]
        self.assertEqual(terminator[0], 255)
        self.assertEqual(terminator[1:6], b"CD001")
        self.assertEqual(terminator[6], 1)
        self.assertEqual(terminator[7:], b"\x00" * (ISO_BLOCK - 7))

        catalog = iso[catalog_lba * ISO_BLOCK : (catalog_lba + 1) * ISO_BLOCK]
        validation = catalog[:32]
        self.assertEqual(validation[0], 1)
        self.assertEqual(validation[1], 0xEF)
        self.assertEqual(validation[2:4], b"\x00\x00")
        self.assertEqual(validation[4:28], b"AUXOS".ljust(24, b"\x00"))
        self.assertEqual(validation[30:32], b"\x55\xAA")
        self.assertEqual(sum(struct.unpack("<16H", validation)) & 0xFFFF, 0)
        initial = catalog[32:64]
        self.assertEqual(initial[0], 0x88)
        self.assertEqual(initial[1], 0x00)
        self.assertEqual(u16(initial, 2), 0)
        self.assertEqual(initial[4], 0)
        self.assertEqual(initial[5], 0)
        sector_count = u16(initial, 6)
        boot_image_lba = u32(initial, 8)
        self.assertEqual(boot_image_lba, self.iso.boot_image_lba)
        self.assertGreater(sector_count, 0)
        self.assertLessEqual(sector_count, 0xFFFF)
        self.assertEqual(catalog[64:], b"\x00" * (ISO_BLOCK - 64))

        boot_image = iso[
            boot_image_lba * ISO_BLOCK : boot_image_lba * ISO_BLOCK + sector_count * 512
        ]
        self.assertEqual(len(boot_image), sector_count * 512)
        self.assertEqual(len(boot_image), self.iso.boot_image_size)
        self.assertEqual(sha256(boot_image), self.iso.boot_image_sha256)
        self.assertEqual(len(boot_image) % ISO_BLOCK, 0)
        self.assertGreaterEqual(len(boot_image), 8 * MIB)
        self.assertLessEqual(len(boot_image), 31 * MIB)

        vol = FatVolume(boot_image)
        self.assertEqual(vol.bits, 16)
        self.assertEqual(vol.bytes_per_sector, 512)
        self.assertEqual(vol.sectors_per_cluster, 1)
        self.assertEqual(vol.reserved, 1)
        self.assertEqual(vol.num_fats, 2)
        self.assertEqual(vol.root_entry_count, 512)
        self.assertGreater(vol.fat_size, 0)
        self.assertEqual(vol.total16, len(boot_image) // 512)
        self.assertLessEqual(vol.total16, 0xFFFF)
        self.assertEqual(vol.total32, 0)
        self.assertEqual(vol.total_sectors, len(boot_image) // 512)
        self.assertEqual(vol.media, 0xF8)
        self.assertGreaterEqual(vol.clusters, 4085)
        self.assertLessEqual(vol.clusters, 65524)
        self.assertEqual(boot_image[:3], b"\xEB\x3C\x90")
        self.assertEqual(boot_image[3:11], b"AUXOS   ")
        self.assertEqual(boot_image[38], 0x29)
        self.assertEqual(boot_image[510:512], b"\x55\xAA")
        self.assertEqual(boot_image[36], 0x80)
        self.assertEqual(boot_image[43:54], b"AUXOS_VM   ")
        self.assertEqual(boot_image[54:62], b"FAT16   ")

        fat_a = boot_image[
            vol.fat_offset : vol.fat_offset + vol.fat_size * 512
        ]
        fat_b = boot_image[
            vol.fat_offset + vol.fat_size * 512 : vol.fat_offset + vol.fat_size * 1024
        ]
        self.assertEqual(fat_a, fat_b)
        self.assertEqual(vol.fat[0], 0xFFF8)
        self.assertEqual(vol.fat[1], 0xFFFF)

        root = vol.root_entries()
        label_entries = [entry for entry in root if entry["attr"] & 0x08]
        self.assertEqual(len(label_entries), 1)
        self.assertEqual(label_entries[0]["name"], "AUXOS_VM")
        efi = vol.find(root, "EFI")
        efi_entries = vol.dir_entries(efi["cluster"])
        auxos = vol.find(efi_entries, "AUXOS")
        boot = vol.find(efi_entries, "BOOT")
        self.assertTrue(auxos["attr"] & 0x10)
        self.assertTrue(boot["attr"] & 0x10)
        boot_entries = vol.dir_entries(boot["cluster"])
        auxos_entries = vol.dir_entries(auxos["cluster"])
        self.assertEqual([e["name"] for e in boot_entries[:2]], [".", ".."])
        self.assertEqual([e["name"] for e in auxos_entries[:2]], [".", ".."])
        self.assertEqual(boot_entries[0]["cluster"], boot["cluster"])
        self.assertEqual(auxos_entries[0]["cluster"], auxos["cluster"])
        self.assertEqual(boot_entries[1]["cluster"], efi["cluster"])
        self.assertEqual(auxos_entries[1]["cluster"], efi["cluster"])
        self.assertEqual(vol.read_file(("EFI", "BOOT", "BOOTX64.EFI")), self.loader)
        self.assertEqual(
            vol.read_file(("EFI", "AUXOS", "BOOT.CFG")),
            vm_image.boot_cfg_bytes("a"),
        )
        self.assertEqual(
            vol.read_file(("EFI", "AUXOS", "KERNEL_A.ELF")), self.kernel
        )
        self.assertEqual(
            vol.read_file(("EFI", "AUXOS", "KERNEL_B.ELF")), self.kernel
        )

    def test_deterministic_builders(self) -> None:
        raw_again = vm_image.build_raw(self.loader, self.kernel)
        iso_again = vm_image.build_iso(self.loader, self.kernel)
        self.assertEqual(raw_again, self.raw)
        self.assertEqual(iso_again, self.iso)
        self.assertEqual(raw_again.data, self.raw.data)
        self.assertEqual(iso_again.data, self.iso.data)
        self.assertEqual(raw_again.data_offset, self.raw.data_offset)
        self.assertEqual(raw_again.data_size, self.raw.data_size)
        self.assertEqual(
            raw_again.data_superblock_sha256, self.raw.data_superblock_sha256
        )
        self.assertEqual(
            raw_again.data_partition_sha256, self.raw.data_partition_sha256
        )
        self.assertEqual(raw_again.auxfs_files, self.raw.auxfs_files)

    def test_deterministic_image_hashes(self) -> None:
        self.assertEqual(
            sha256(self.raw.data),
            "272142a9749c439bac6a2e5973b74ca757f1b2a5577d192c4d77dd4284c8a117",
        )
        self.assertEqual(
            sha256(self.iso.data),
            "e451d2b4a0aad26f9cda3fd4ca854e0f32e5096670e16d26429613efbb2a78db",
        )
        self.assertEqual(
            self.raw.data_superblock_sha256,
            "8580f6499eebf8efd5e12a0b9c2ffeed891b9d818fdbeaee2465f06d93876664",
        )
        self.assertEqual(
            self.raw.data_partition_sha256,
            "1b43f1c0f324ba2b2acfb4a429e5043a71331f3a7b3ed672e438c3767e3951f3",
        )
        self.assertEqual(
            sha256(self.raw.data),
            sha256(vm_image.build_raw(self.loader, self.kernel).data),
        )

    def test_label_normalization_and_custom_label(self) -> None:
        self.assertEqual(vm_image.normalize_label("auxos_probe"), "AUXOS_PROBE")
        for invalid in ("", "bad-label", "toolonglabel", "with space"):
            with self.assertRaises(ValueError):
                vm_image.normalize_label(invalid)

        custom = vm_image.build_iso(self.loader, self.kernel, "auxos_probe")
        pvd = custom.data[16 * ISO_BLOCK : 17 * ISO_BLOCK]
        self.assertEqual(pvd[40:72].decode("ascii"), "AUXOS_PROBE".ljust(32))
        catalog_lba = custom.boot_catalog_lba
        catalog = custom.data[
            catalog_lba * ISO_BLOCK : (catalog_lba + 1) * ISO_BLOCK
        ]
        boot_lba = u32(catalog[32:64], 8)
        boot_image = custom.data[
            boot_lba * ISO_BLOCK : boot_lba * ISO_BLOCK + custom.boot_image_size
        ]
        vol = FatVolume(boot_image)
        label_entries = [
            entry for entry in vol.root_entries() if entry["attr"] & 0x08
        ]
        self.assertEqual(label_entries[0]["name"], "AUXOS_PROBE")

        custom_raw = vm_image.build_raw(self.loader, self.kernel, "auxos_probe")
        self.assertNotEqual(custom_raw.disk_guid, self.raw.disk_guid)
        self.assertNotEqual(custom_raw.partition_guid, self.raw.partition_guid)
        self.assertEqual(custom_raw.data_offset, self.raw.data_offset)
        self.assertEqual(custom_raw.data_size, self.raw.data_size)
        self.assertEqual(
            custom_raw.data_superblock_sha256, self.raw.data_superblock_sha256
        )
        self.assertEqual(
            custom_raw.data_partition_sha256, self.raw.data_partition_sha256
        )
        custom_entries = custom_raw.data[2 * 512 : 2 * 512 + 128 * 128]
        custom_data_entry = custom_entries[128:256]
        self.assertEqual(
            uuid.UUID(bytes_le=bytes(custom_data_entry[:16])), DATA_TYPE_GUID
        )
        custom_data_guid = uuid.UUID(bytes_le=bytes(custom_data_entry[16:32]))
        self.assertNotEqual(custom_data_guid, uuid.UUID(int=0))
        self.assertNotEqual(custom_data_guid, custom_raw.partition_guid)
        self.assertNotEqual(custom_data_guid, custom_raw.disk_guid)
        esp = custom_raw.data[
            custom_raw.esp_offset : custom_raw.esp_offset + custom_raw.esp_size
        ]
        vol = FatVolume(esp)
        label_entries = [entry for entry in vol.root_entries() if entry["attr"] & 0x08]
        self.assertEqual(label_entries[0]["name"], "AUXOS_PROBE")

    def test_cli_outputs_and_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-vm-image-test-") as tmp:
            root = Path(tmp)
            loader_path = root / "BOOTX64.EFI"
            kernel_path = root / "KERNEL.ELF"
            loader_path.write_bytes(self.loader)
            kernel_path.write_bytes(self.kernel)
            raw_path = root / "out" / "auxos.raw"
            iso_path = root / "out" / "auxos.iso"
            report_path = root / "out" / "report.json"

            proc = self.run_cli(
                [
                    "--loader",
                    str(loader_path),
                    "--kernel",
                    str(kernel_path),
                    "--raw",
                    str(raw_path),
                    "--iso",
                    str(iso_path),
                    "--report",
                    str(report_path),
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(raw_path.read_bytes(), self.raw.data)
            self.assertEqual(iso_path.read_bytes(), self.iso.data)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            expected = {
                "schema": "auxos.vm_image.report.v1",
                "label": "AUXOS_VM",
                "loader": {"size": len(self.loader), "sha256": sha256(self.loader)},
                "kernel": {"size": len(self.kernel), "sha256": sha256(self.kernel)},
                "slot_a_sha256": sha256(self.kernel),
                "slot_b_sha256": sha256(self.kernel),
                "boot_slot": "a",
                "boot_cfg_sha256": sha256(vm_image.boot_cfg_bytes("a")),
                "raw": {
                    "size": len(self.raw.data),
                    "sha256": sha256(self.raw.data),
                    "disk_guid": str(self.raw.disk_guid),
                    "partition_guid": str(self.raw.partition_guid),
                    "esp_offset": self.raw.esp_offset,
                    "esp_size": self.raw.esp_size,
                    "esp_sha256": self.raw.esp_sha256,
                    "esp_type_guid": str(ESP_TYPE_GUID),
                    "data_offset": self.raw.data_offset,
                    "data_size": self.raw.data_size,
                    "data_type_guid": str(DATA_TYPE_GUID),
                    "data_superblock_sha256": self.raw.data_superblock_sha256,
                    "data_partition_sha256": self.raw.data_partition_sha256,
                    "auxfs_version": 2,
                    "auxfs_files": [],
                },
                "iso": {
                    "size": len(self.iso.data),
                    "sha256": sha256(self.iso.data),
                    "volume_id": "AUXOS_VM",
                    "boot_catalog_lba": self.iso.boot_catalog_lba,
                    "boot_image_lba": self.iso.boot_image_lba,
                    "boot_image_size": self.iso.boot_image_size,
                    "boot_image_sha256": self.iso.boot_image_sha256,
                    "platform_id": "0xEF",
                },
            }
            self.assertEqual(report, expected)

            iso_a = root / "a" / "one.iso"
            report_a = root / "a" / "one.json"
            iso_b = root / "b" / "two.iso"
            report_b = root / "b" / "two.json"
            for iso_out, report_out in ((iso_a, report_a), (iso_b, report_b)):
                proc = self.run_cli(
                    [
                        "--loader",
                        str(loader_path),
                        "--kernel",
                        str(kernel_path),
                        "--iso",
                        str(iso_out),
                        "--report",
                        str(report_out),
                    ]
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(iso_a.read_bytes(), self.iso.data)
            self.assertEqual(iso_b.read_bytes(), self.iso.data)
            self.assertEqual(report_a.read_bytes(), report_b.read_bytes())
            iso_only_report = json.loads(report_a.read_text(encoding="utf-8"))
            self.assertNotIn("raw", iso_only_report)
            self.assertEqual(iso_only_report["iso"], report["iso"])
            self.assertEqual(report_a.read_bytes(), report_b.read_bytes())

            missing = self.run_cli(
                ["--loader", str(loader_path), "--kernel", str(kernel_path)]
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("at least one of --raw or --iso", missing.stderr)
            bad_label = self.run_cli(
                [
                    "--loader",
                    str(loader_path),
                    "--kernel",
                    str(kernel_path),
                    "--iso",
                    str(root / "bad.iso"),
                    "--label",
                    "bad-label",
                ]
            )
            self.assertNotEqual(bad_label.returncode, 0)
            self.assertIn("label", bad_label.stderr)

    def test_cli_auxfs_file_option(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-vm-image-auxfs-") as tmp:
            root = Path(tmp)
            loader_path = root / "BOOTX64.EFI"
            kernel_path = root / "KERNEL.ELF"
            loader_path.write_bytes(self.loader)
            kernel_path.write_bytes(self.kernel)
            desktop_data = bytes((i * 17 + 9) & 0xFF for i in range(300_000))
            manifest_data = b"name=welcome\nversion=2\n"
            desktop_path = root / "desktop.elf"
            manifest_path = root / "manifest.txt"
            desktop_path.write_bytes(desktop_data)
            manifest_path.write_bytes(manifest_data)
            raw_path = root / "out" / "auxos.raw"
            report_path = root / "out" / "report.json"
            proc = self.run_cli(
                [
                    "--loader",
                    str(loader_path),
                    "--kernel",
                    str(kernel_path),
                    "--raw",
                    str(raw_path),
                    "--report",
                    str(report_path),
                    "--auxfs-file",
                    f"system/manifest.txt={manifest_path}",
                    "--auxfs-file",
                    f"apps/desktop.elf={desktop_path}",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            expected_files = {
                "system/manifest.txt": manifest_data,
                "apps/desktop.elf": desktop_data,
            }
            expected_raw = vm_image.build_raw(
                self.loader, self.kernel, auxfs_files=expected_files
            )
            self.assertEqual(raw_path.read_bytes(), expected_raw.data)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(
                report["raw"]["auxfs_files"],
                ["apps/desktop.elf", "system/manifest.txt"],
            )
            self.assertEqual(report["raw"]["auxfs_version"], 2)
            self.assertEqual(
                report["raw"]["data_partition_sha256"],
                expected_raw.data_partition_sha256,
            )
            partition = raw_path.read_bytes()[
                expected_raw.data_offset : expected_raw.data_offset + expected_raw.data_size
            ]
            geometry = parse_auxfs_superblock(partition)
            generation, entries, _bitmap = parse_auxfs_metadata(partition, geometry)
            self.assertEqual(generation, 0)
            assert_auxfs_journal_clean(partition, geometry)
            self.assertEqual(
                [entry["name"] for entry in entries],
                ["apps/desktop.elf", "system/manifest.txt"],
            )
            for entry in entries:
                self.assertEqual(
                    read_auxfs_file(partition, geometry, entry),
                    expected_files[str(entry["name"])],
                )

            bad_spec = self.run_cli(
                [
                    "--loader",
                    str(loader_path),
                    "--kernel",
                    str(kernel_path),
                    "--raw",
                    str(root / "bad.raw"),
                    "--auxfs-file",
                    "not-a-pair",
                ]
            )
            self.assertNotEqual(bad_spec.returncode, 0)
            self.assertIn("--auxfs-file", bad_spec.stderr)
            duplicate = self.run_cli(
                [
                    "--loader",
                    str(loader_path),
                    "--kernel",
                    str(kernel_path),
                    "--raw",
                    str(root / "bad.raw"),
                    "--auxfs-file",
                    f"a.txt={manifest_path}",
                    "--auxfs-file",
                    f"a.txt={desktop_path}",
                ]
            )
            self.assertNotEqual(duplicate.returncode, 0)
            self.assertIn("duplicate", duplicate.stderr)

    def test_dual_slot_packaging_and_boot_slot(self) -> None:
        kernel_b = sample_kernel_b()
        self.assertNotEqual(kernel_b, self.kernel)
        raw_b = vm_image.build_raw(
            self.loader, self.kernel, kernel_b=kernel_b, boot_slot="b"
        )
        self.assertEqual(
            raw_b, vm_image.build_raw(
                self.loader, self.kernel, kernel_b=kernel_b, boot_slot="b"
            )
        )
        raw_a = vm_image.build_raw(self.loader, self.kernel, kernel_b=kernel_b)
        self.assertNotEqual(raw_b.esp_sha256, raw_a.esp_sha256)
        self.assertEqual(raw_b.data_partition_sha256, raw_a.data_partition_sha256)
        self.assertNotEqual(raw_b.data, raw_a.data)

        esp = raw_b.data[raw_b.esp_offset : raw_b.esp_offset + raw_b.esp_size]
        vol = FatVolume(esp)
        self.assertEqual(
            vol.read_file(("EFI", "AUXOS", "KERNEL_A.ELF")), self.kernel
        )
        self.assertEqual(
            vol.read_file(("EFI", "AUXOS", "KERNEL_B.ELF")), kernel_b
        )
        self.assertEqual(
            vol.read_file(("EFI", "AUXOS", "BOOT.CFG")),
            b"auxboot v1\nactive=b\n",
        )

        iso_b = vm_image.build_iso(
            self.loader, self.kernel, kernel_b=kernel_b, boot_slot="b"
        )
        self.assertEqual(
            iso_b, vm_image.build_iso(
                self.loader, self.kernel, kernel_b=kernel_b, boot_slot="b"
            )
        )
        catalog = iso_b.data[
            iso_b.boot_catalog_lba * ISO_BLOCK : (iso_b.boot_catalog_lba + 1) * ISO_BLOCK
        ]
        boot_lba = u32(catalog[32:64], 8)
        boot_image = iso_b.data[
            boot_lba * ISO_BLOCK : boot_lba * ISO_BLOCK + iso_b.boot_image_size
        ]
        iso_vol = FatVolume(boot_image)
        self.assertEqual(
            iso_vol.read_file(("EFI", "AUXOS", "KERNEL_A.ELF")), self.kernel
        )
        self.assertEqual(
            iso_vol.read_file(("EFI", "AUXOS", "KERNEL_B.ELF")), kernel_b
        )
        self.assertEqual(
            iso_vol.read_file(("EFI", "AUXOS", "BOOT.CFG")),
            b"auxboot v1\nactive=b\n",
        )

        with tempfile.TemporaryDirectory(prefix="auxos-vm-image-ab-") as tmp:
            root = Path(tmp)
            loader_path = root / "BOOTX64.EFI"
            kernel_path = root / "KERNEL_A.ELF"
            kernel_b_path = root / "KERNEL_B.ELF"
            loader_path.write_bytes(self.loader)
            kernel_path.write_bytes(self.kernel)
            kernel_b_path.write_bytes(kernel_b)
            raw_path = root / "out" / "auxos.raw"
            iso_path = root / "out" / "auxos.iso"
            report_path = root / "out" / "report.json"
            proc = self.run_cli(
                [
                    "--loader", str(loader_path),
                    "--kernel", str(kernel_path),
                    "--kernel-b", str(kernel_b_path),
                    "--boot-slot", "b",
                    "--raw", str(raw_path),
                    "--iso", str(iso_path),
                    "--report", str(report_path),
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(raw_path.read_bytes(), raw_b.data)
            self.assertEqual(iso_path.read_bytes(), iso_b.data)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["slot_a_sha256"], sha256(self.kernel))
            self.assertEqual(report["slot_b_sha256"], sha256(kernel_b))
            self.assertEqual(report["boot_slot"], "b")
            self.assertEqual(
                report["boot_cfg_sha256"], sha256(b"auxboot v1\nactive=b\n")
            )

    def test_boot_cfg_and_kernel_b_validation(self) -> None:
        self.assertEqual(vm_image.boot_cfg_bytes("a"), b"auxboot v1\nactive=a\n")
        self.assertEqual(vm_image.boot_cfg_bytes("b"), b"auxboot v1\nactive=b\n")
        for bad in ("", "A", "c", "ab"):
            with self.assertRaises(ValueError):
                vm_image.normalize_boot_slot(bad)
            with self.assertRaises(ValueError):
                vm_image.boot_cfg_bytes(bad)
        with self.assertRaises(ValueError):
            vm_image.build_raw(self.loader, self.kernel, boot_slot="c")
        with self.assertRaises(ValueError):
            vm_image.build_iso(self.loader, self.kernel, boot_slot="bogus")

        # Default kernel-b is a byte-identical copy of --kernel; slot A default is "a".
        self.assertEqual(
            vm_image.build_raw(self.loader, self.kernel),
            vm_image.build_raw(
                self.loader, self.kernel, kernel_b=self.kernel, boot_slot="a"
            ),
        )
        self.assertEqual(
            vm_image.build_iso(self.loader, self.kernel),
            vm_image.build_iso(
                self.loader, self.kernel, kernel_b=self.kernel, boot_slot="a"
            ),
        )

        # Packager stores opaque bytes; the loader validates ELF structure at boot.
        opaque = b"not-an-elf"
        raw = vm_image.build_raw(
            self.loader, opaque, kernel_b=self.kernel, boot_slot="a"
        )
        esp = raw.data[raw.esp_offset : raw.esp_offset + raw.esp_size]
        vol = FatVolume(esp)
        self.assertEqual(vol.read_file(("EFI", "AUXOS", "KERNEL_A.ELF")), opaque)

        with tempfile.TemporaryDirectory(prefix="auxos-vm-image-bad-") as tmp:
            root = Path(tmp)
            loader_path = root / "BOOTX64.EFI"
            kernel_path = root / "KERNEL_A.ELF"
            loader_path.write_bytes(self.loader)
            kernel_path.write_bytes(self.kernel)
            missing_b = self.run_cli(
                [
                    "--loader", str(loader_path),
                    "--kernel", str(kernel_path),
                    "--kernel-b", str(root / "missing.elf"),
                    "--raw", str(root / "out.raw"),
                ]
            )
            self.assertNotEqual(missing_b.returncode, 0)
            self.assertIn("missing.elf", missing_b.stderr)
            bad_slot = self.run_cli(
                [
                    "--loader", str(loader_path),
                    "--kernel", str(kernel_path),
                    "--boot-slot", "z",
                    "--raw", str(root / "out.raw"),
                ]
            )
            self.assertNotEqual(bad_slot.returncode, 0)
            self.assertIn("--boot-slot", bad_slot.stderr)


if __name__ == "__main__":
    unittest.main()
