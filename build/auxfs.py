#!/usr/bin/env python3
"""Deterministic AuxFS v2 partition formatter and initial-file writer.

AuxFS v2 is the crash-consistent extent filesystem mounted by
``runtime/auxos/src/auxfs.rs`` from the VM raw disk's AuxFS partition at LBA 131072
(64 MiB). It is also the read-only format the kernel loader parses for app ELFs. This
module is Python 3.10+ stdlib only and produces deterministic bytes: files passed to
``build_partition()`` are validated, sorted by name, and placed at deterministic
first-fit extents.

On-disk layout (partition-relative 512-byte sectors):

* Sector 0: primary superblock.
* Sector 1: backup superblock (byte-identical to sector 0).
* Sectors 2..33: journal area (32 sectors). Sector 2 is the commit header; sectors
  3..20 hold an 18-sector metadata payload copy; sectors 21..33 are reserved zero.
* Sectors 34..51: home metadata (18 sectors): sector 34 header, sectors 35..50
  directory (64 entries x 128 bytes), sector 51 allocation bitmap (512 bytes).
* Sectors 52..511: reserved zero.
* Sectors 512..total_sectors-1: data extents of 512 sectors (256 KiB) each. The
  default 65536-sector (32 MiB) partition has 127 data extents.

Superblock (512 bytes, sectors 0 and 1):

* 0..8   magic ``AUXFS2\\0\\0``
* 8..12  version u32 = 2
* 12..16 sector size u32 = 512
* 16..20 total sectors u32
* 20..24 data start sector u32 = 512
* 24..28 metadata start sector u32 = 34
* 28..32 journal start sector u32 = 2
* 32..36 extent sectors u32 = 512
* 36..40 max files u32 = 64
* 40..44 metadata sectors u32 = 18
* 44..48 journal sectors u32 = 32
* 48..52 extent count u32
* 52..56 max file bytes u32 = 8388608
* 56..60 CRC-32 (IEEE, same as ``zlib.crc32``) over bytes 0..56
* 60..512 reserved zero

Metadata record (18 sectors = 9216 bytes, copied verbatim to the journal payload):

* Header sector (relative sector 0): 0..8 magic ``AUXMDAT2``; 8..12 version u32 = 2;
  12..16 entry count u32 = 64; 16..24 generation u64; 24..28 file count u32;
  28..32 extent count u32; 32..36 CRC-32 over bytes 512..9216 (directory + bitmap,
  8704 bytes); 36..40 CRC-32 over header bytes 0..36; bytes 40..512 zero.
* Directory sectors 1..16 hold 64 entries of 128 bytes (4 per sector):
  0..32 NUL-padded printable ASCII name (1..31 bytes, each 0x20..=0x7E);
  32..36 kind u32 = 1 (file);
  36..40 size u32; 40..42 extent count u16 (0..32); 42..44 reserved zero;
  44..52 updated ticks u64; 52..60 reserved zero; 60..124 up to 32 extent block
  indices (u16 little-endian, unused slots zero); 124..128 CRC-32 over entry bytes
  0..124. An empty entry is 128 zero bytes.
* Bitmap sector (relative sector 17): bit ``i`` (LSB-first) marks extent ``i``;
  bits at or above extent_count and bytes after the 512-byte bitmap range are zero.

Journal commit header (sector 2, 512 bytes):

* 0..8 magic ``AUXJRNL2``; 8..12 version u32 = 2; 12..16 state u32 = 1;
  16..20 payload sectors u32 = 18; 20..24 reserved zero; 24..32 generation u64;
  32..36 CRC-32 over the 18-sector metadata payload; 36..40 reserved zero;
  40..44 CRC-32 over header bytes 0..40; 44..512 zero.

``build_partition()`` always emits a clean journal (sector 2 and the journal area are
zero) and generation 0 metadata, matching a freshly formatted blank volume.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import struct
import zlib

SECTOR_SIZE = 512
VOLUME_SECTORS = 65_536
MAX_VOLUME_SECTORS = 65_536
MIN_VOLUME_SECTORS = 1_024
DATA_START_SECTOR = 512
METADATA_START_SECTOR = 34
METADATA_SECTORS = 18
JOURNAL_START_SECTOR = 2
JOURNAL_SECTORS = 32
EXTENT_SECTORS = 512
EXTENT_BYTES = EXTENT_SECTORS * SECTOR_SIZE
MAX_FILES = 64
MAX_FILE_SIZE = 8 * 1024 * 1024
MAX_FILE_EXTENTS = 32
MAX_EXTENTS = 4_096

MAGIC = b"AUXFS2\x00\x00"
VERSION = 2
METADATA_MAGIC = b"AUXMDAT2"
JOURNAL_MAGIC = b"AUXJRNL2"

BITMAP_SECTOR_INDEX = 17
ENTRY_SIZE = 128
NAME_FIELD_SIZE = 32
MAX_NAME_LEN = 31
EXTENTS_OFFSET = 60
ENTRY_CRC_OFFSET = 124


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _validate_name(name: str) -> bytes:
    if not isinstance(name, str):
        raise TypeError("AuxFS file name must be a str")
    try:
        raw = name.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"AuxFS file name must be printable ASCII: {name!r}") from exc
    if not 1 <= len(raw) <= MAX_NAME_LEN:
        raise ValueError(
            f"AuxFS file name must be 1..{MAX_NAME_LEN} printable ASCII bytes"
        )
    if any(not 0x20 <= byte <= 0x7E for byte in raw):
        raise ValueError(
            "AuxFS file name must contain only printable ASCII 0x20..=0x7E bytes"
        )
    return raw


def normalize_files(
    files: Mapping[str, bytes] | Iterable[tuple[str, bytes]],
) -> list[tuple[str, bytes]]:
    """Validate and deterministically sort initial AuxFS files by name."""
    items = files.items() if isinstance(files, Mapping) else list(files)
    normalized: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    for item in items:
        try:
            name, data = item
        except (TypeError, ValueError) as exc:
            raise ValueError("AuxFS files must be (name, bytes) pairs") from exc
        _validate_name(name)
        if name in seen:
            raise ValueError(f"duplicate AuxFS file name: {name!r}")
        seen.add(name)
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"AuxFS file data for {name!r} must be bytes-like")
        payload = bytes(data)
        if len(payload) > MAX_FILE_SIZE:
            raise ValueError(
                f"AuxFS file {name!r} exceeds {MAX_FILE_SIZE} bytes"
            )
        normalized.append((name, payload))
    if len(normalized) > MAX_FILES:
        raise ValueError(f"AuxFS supports at most {MAX_FILES} files")
    normalized.sort(key=lambda item: item[0])
    return normalized


def _encode_entry(name: str, data: bytes, extents: list[int]) -> bytes:
    entry = bytearray(ENTRY_SIZE)
    raw_name = _validate_name(name)
    entry[0 : len(raw_name)] = raw_name
    struct.pack_into("<I", entry, 32, 1)
    struct.pack_into("<I", entry, 36, len(data))
    struct.pack_into("<H", entry, 40, len(extents))
    struct.pack_into("<Q", entry, 44, 0)
    for index, extent in enumerate(extents):
        struct.pack_into("<H", entry, EXTENTS_OFFSET + index * 2, extent)
    struct.pack_into("<I", entry, ENTRY_CRC_OFFSET, _crc32(bytes(entry[:ENTRY_CRC_OFFSET])))
    return bytes(entry)


def _encode_superblock(total_sectors: int, extent_count: int) -> bytes:
    sector = bytearray(SECTOR_SIZE)
    sector[0:8] = MAGIC
    struct.pack_into("<I", sector, 8, VERSION)
    struct.pack_into("<I", sector, 12, SECTOR_SIZE)
    struct.pack_into("<I", sector, 16, total_sectors)
    struct.pack_into("<I", sector, 20, DATA_START_SECTOR)
    struct.pack_into("<I", sector, 24, METADATA_START_SECTOR)
    struct.pack_into("<I", sector, 28, JOURNAL_START_SECTOR)
    struct.pack_into("<I", sector, 32, EXTENT_SECTORS)
    struct.pack_into("<I", sector, 36, MAX_FILES)
    struct.pack_into("<I", sector, 40, METADATA_SECTORS)
    struct.pack_into("<I", sector, 44, JOURNAL_SECTORS)
    struct.pack_into("<I", sector, 48, extent_count)
    struct.pack_into("<I", sector, 52, MAX_FILE_SIZE)
    struct.pack_into("<I", sector, 56, _crc32(bytes(sector[:56])))
    return bytes(sector)


def _encode_metadata(
    entries: list[bytes], bitmap: bytearray, extent_count: int
) -> bytes:
    record = bytearray(METADATA_SECTORS * SECTOR_SIZE)
    directory_offset = SECTOR_SIZE
    for index, entry in enumerate(entries):
        offset = directory_offset + index * ENTRY_SIZE
        record[offset : offset + ENTRY_SIZE] = entry
    bitmap_offset = BITMAP_SECTOR_INDEX * SECTOR_SIZE
    record[bitmap_offset : bitmap_offset + SECTOR_SIZE] = bitmap
    payload_crc = _crc32(bytes(record[SECTOR_SIZE:]))
    record[0:8] = METADATA_MAGIC
    struct.pack_into("<I", record, 8, VERSION)
    struct.pack_into("<I", record, 12, MAX_FILES)
    struct.pack_into("<Q", record, 16, 0)
    struct.pack_into("<I", record, 24, len(entries))
    struct.pack_into("<I", record, 28, extent_count)
    struct.pack_into("<I", record, 32, payload_crc)
    struct.pack_into("<I", record, 36, _crc32(bytes(record[:36])))
    return bytes(record)


def build_partition(
    files: Mapping[str, bytes] | Iterable[tuple[str, bytes]] = (),
    *,
    total_sectors: int = VOLUME_SECTORS,
) -> bytes:
    """Return deterministic AuxFS v2 partition bytes with optional initial files.

    ``files`` is a mapping or iterable of ``(name, data)`` pairs. Names must be 1..31
    printable ASCII bytes (each 0x20..=0x7E), data must be at most 8 MiB, and names are sorted before
    allocation. Non-empty files receive ``ceil(len(data) / 256 KiB)`` extents chosen
    by first-fit from extent 0 upward, so the default blank partition and sorted
    single-pass placement are fully deterministic. Empty files occupy only a directory
    entry (zero extents). The emitted journal is clean and metadata generation is 0.
    """
    if not isinstance(total_sectors, int):
        raise TypeError("total_sectors must be an int")
    if total_sectors < MIN_VOLUME_SECTORS or total_sectors > MAX_VOLUME_SECTORS:
        raise ValueError(
            f"total_sectors must be {MIN_VOLUME_SECTORS}..{MAX_VOLUME_SECTORS}"
        )
    if (total_sectors - DATA_START_SECTOR) % EXTENT_SECTORS != 0:
        raise ValueError(
            "total_sectors must equal DATA_START_SECTOR plus whole extents"
        )
    extent_count = (total_sectors - DATA_START_SECTOR) // EXTENT_SECTORS
    if extent_count < 1 or extent_count > MAX_EXTENTS:
        raise ValueError("invalid AuxFS extent count")
    normalized = normalize_files(files)
    partition = bytearray(total_sectors * SECTOR_SIZE)
    bitmap = bytearray(SECTOR_SIZE)
    entries: list[bytes] = []

    for name, data in normalized:
        needed = (len(data) + EXTENT_BYTES - 1) // EXTENT_BYTES
        if needed > MAX_FILE_EXTENTS:
            raise ValueError(f"AuxFS file {name!r} needs too many extents")
        chosen: list[int] = []
        if needed > 0:
            for index in range(extent_count):
                if not (bitmap[index >> 3] >> (index & 7)) & 1:
                    chosen.append(index)
                    if len(chosen) == needed:
                        break
        if len(chosen) != needed:
            raise ValueError(
                f"AuxFS partition does not fit all files (while placing {name!r})"
            )
        for index in chosen:
            bitmap[index >> 3] |= 1 << (index & 7)
        offset = 0
        for block in chosen:
            chunk = data[offset : offset + EXTENT_BYTES]
            block_start = (
                DATA_START_SECTOR + block * EXTENT_SECTORS
            ) * SECTOR_SIZE
            partition[block_start : block_start + len(chunk)] = chunk
            offset += len(chunk)
        entries.append(_encode_entry(name, data, chosen))

    metadata = _encode_metadata(entries, bitmap, extent_count)
    metadata_offset = METADATA_START_SECTOR * SECTOR_SIZE
    partition[metadata_offset : metadata_offset + len(metadata)] = metadata
    superblock = _encode_superblock(total_sectors, extent_count)
    partition[0:SECTOR_SIZE] = superblock
    partition[SECTOR_SIZE : 2 * SECTOR_SIZE] = superblock
    return bytes(partition)
