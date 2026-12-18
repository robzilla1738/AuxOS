#!/usr/bin/env python3
"""Deterministic offline AuxOS VM image packager (Python 3.10+ stdlib only).

Packages an existing UEFI loader and freestanding kernel ELF into:
- A raw GPT disk with one EFI System Partition (FAT32, starting at 1 MiB) and
  a writable AuxFS v2 data partition (65536 sectors = 32 MiB) starting at LBA
  131072 (64 MiB). Optional initial AuxFS files are placed deterministically by
  ``build/auxfs.py``; the raw image is 97 MiB including GPT backup slack.
- A bootable ISO9660 image with an El Torito EFI (platform 0xEF) boot entry
  whose FAT16 ESP contains the same files. ISO boot uses the desktop's
  in-memory AuxFS fallback and has no AuxFS partition.

The ISO also contains /EFI/BOOT/BOOTX64.EFI plus the A/B slot kernels
(/EFI/AUXOS/KERNEL_A.ELF, /EFI/AUXOS/KERNEL_B.ELF) and /EFI/AUXOS/BOOT.CFG in
its ISO9660 level-1 filesystem for inspection. Both the FAT32 ESP and FAT16 boot
image carry the same slot layout; the loader selects the active slot from BOOT.CFG
(canonical `auxboot v1\nactive=a|b\n`) and falls back to the other slot on failure.

Limitations: the ISO is not a hybrid MBR/GPT image and has no BIOS El Torito
entry, Joliet, or Rock Ridge extensions. Its FAT16 boot image is capped at
31 MiB so the El Torito 16-bit sector count stays exact. All timestamps,
volume serials, and GUIDs are fixed or derived deterministically from the
label and input bytes.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping
import dataclasses
import hashlib
import json
import math
from pathlib import Path
import struct
import uuid
import zlib

import auxfs

SECTOR_SIZE = 512
ISO_BLOCK_SIZE = 2048
MIB = 1024 * 1024
DEFAULT_LABEL = "AUXOS_VM"
BOOT_CFG_MAGIC = "auxboot v1"
BOOT_SLOTS = ("a", "b")


def normalize_boot_slot(slot: str) -> str:
    if slot not in BOOT_SLOTS:
        raise ValueError("boot slot must be 'a' or 'b'")
    return slot


def boot_cfg_bytes(active: str) -> bytes:
    return f"{BOOT_CFG_MAGIC}\nactive={normalize_boot_slot(active)}\n".encode("ascii")

ESP_START_LBA = MIB // SECTOR_SIZE
ESP_TYPE_GUID = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")

DATA_START_LBA = 131072
DATA_SECTORS = auxfs.VOLUME_SECTORS
DATA_END_LBA = DATA_START_LBA + DATA_SECTORS - 1
DATA_TYPE_GUID = uuid.UUID("41555846-5300-4f53-8000-4155584f5300")
DATA_NAME = "AuxFS"
BACKUP_GPT_SLACK_SECTORS = MIB // SECTOR_SIZE
GPT_ALIGN_SECTORS = MIB // SECTOR_SIZE

AUXFS_MAGIC = auxfs.MAGIC
AUXFS_VERSION = auxfs.VERSION
AUXFS_DATA_START_SECTOR = auxfs.DATA_START_SECTOR

FAT32_MIN_CLUSTERS = 65525
FAT32_MAX_CLUSTERS = 0x0FFFFFF4
FAT16_MIN_CLUSTERS = 4085
FAT16_MAX_CLUSTERS = 65524
MIN_RAW_FAT32_MIB = 48
MIN_ISO_FAT16_MIB = 8
MAX_ISO_FAT16_MIB = 31

DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1
ISO_RECORD_DATE = bytes((126, 1, 1, 0, 0, 0, 0))
ISO_VOLUME_DATE = b"2026010100000000\x00"
ISO_UNSET_DATE = b"0000000000000000\x00"

ISO_L_PATH_TABLE_LBA = 19
ISO_M_PATH_TABLE_LBA = 20
ISO_ROOT_LBA = 21
ISO_EFI_LBA = 22
ISO_AUXOS_LBA = 23
ISO_BOOT_LBA = 24
ISO_BOOT_CATALOG_LBA = 25
ISO_BOOT_IMAGE_LBA = 26


@dataclasses.dataclass(frozen=True)
class RawImage:
    data: bytes
    disk_guid: uuid.UUID
    partition_guid: uuid.UUID
    esp_offset: int
    esp_size: int
    esp_sha256: str
    data_offset: int
    data_size: int
    data_superblock_sha256: str
    data_partition_sha256: str
    auxfs_files: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class IsoImage:
    data: bytes
    boot_image_size: int
    boot_image_sha256: str
    boot_catalog_lba: int
    boot_image_lba: int


@dataclasses.dataclass(frozen=True)
class _FatGeometry:
    total_sectors: int
    reserved_sectors: int
    num_fats: int
    root_entries: int
    root_dir_sectors: int
    sectors_per_cluster: int
    fat_sectors: int
    clusters: int
    data_start_sector: int


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_label(label: str) -> str:
    value = label.upper()
    if not 1 <= len(value) <= 11 or any(
        ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for ch in value
    ):
        raise ValueError("label must be 1-11 characters from A-Z, 0-9, and _")
    return value


def _fat_geometry(total_bytes: int, bits: int) -> _FatGeometry:
    if total_bytes % SECTOR_SIZE:
        raise ValueError("FAT image size must be a multiple of 512 bytes")
    total_sectors = total_bytes // SECTOR_SIZE
    sectors_per_cluster = 1
    if bits == 32:
        reserved, num_fats, root_entries, entry_bytes = 32, 2, 0, 4
    elif bits == 16:
        reserved, num_fats, root_entries, entry_bytes = 1, 2, 512, 2
    else:
        raise ValueError("FAT type must be 16 or 32")
    root_dir_sectors = (root_entries * 32 + SECTOR_SIZE - 1) // SECTOR_SIZE
    max_data_clusters = (
        total_sectors - reserved - root_dir_sectors
    ) // sectors_per_cluster
    fat_sectors = math.ceil(
        (max_data_clusters + 2) * entry_bytes / SECTOR_SIZE
    )
    data_start_sector = reserved + num_fats * fat_sectors + root_dir_sectors
    data_sectors = total_sectors - data_start_sector
    if data_sectors <= 0:
        raise ValueError("FAT image too small")
    clusters = data_sectors // sectors_per_cluster
    if math.ceil((clusters + 2) * entry_bytes / SECTOR_SIZE) > fat_sectors:
        raise ValueError("FAT geometry calculation failed")
    return _FatGeometry(
        total_sectors=total_sectors,
        reserved_sectors=reserved,
        num_fats=num_fats,
        root_entries=root_entries,
        root_dir_sectors=root_dir_sectors,
        sectors_per_cluster=sectors_per_cluster,
        fat_sectors=fat_sectors,
        clusters=clusters,
        data_start_sector=data_start_sector,
    )


def _short_name(name: str) -> bytes:
    base, _, ext = name.partition(".")
    if (
        not 1 <= len(base) <= 8
        or len(ext) > 3
        or not all(ch.isalnum() or ch == "_" for ch in base + ext)
    ):
        raise ValueError(f"name does not fit FAT 8.3: {name!r}")
    return base.upper().ljust(8).encode("ascii") + ext.upper().ljust(3).encode("ascii")


def _dirent(name11: bytes, attr: int, cluster: int, size: int) -> bytes:
    if len(name11) != 11:
        raise ValueError("FAT directory name must be 11 bytes")
    entry = bytearray(32)
    entry[0:11] = name11
    entry[11] = attr
    struct.pack_into("<H", entry, 16, DOS_DATE)
    struct.pack_into("<H", entry, 18, DOS_DATE)
    struct.pack_into("<H", entry, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", entry, 24, DOS_DATE)
    struct.pack_into("<H", entry, 26, cluster & 0xFFFF)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def _pack_dir(entries: list[bytes]) -> bytes:
    data = b"".join(entries)
    if len(data) > SECTOR_SIZE:
        raise ValueError("FAT directory exceeds one cluster")
    return data.ljust(SECTOR_SIZE, b"\x00")


def _fat_image(
    size_bytes: int,
    bits: int,
    label: str,
    loader: bytes,
    kernel_a: bytes,
    kernel_b: bytes,
    boot_cfg: bytes,
) -> bytes:
    geom = _fat_geometry(size_bytes, bits)
    image = bytearray(size_bytes)
    is32 = bits == 32
    serial = zlib.crc32(label.encode("ascii")) & 0xFFFFFFFF
    label11 = label.encode("ascii").ljust(11, b" ")

    if is32:
        root_cluster, efi_cluster, boot_cluster, auxos_cluster = 2, 3, 4, 5
        next_cluster = 6
        eoc = 0x0FFFFFFF
    else:
        root_cluster, efi_cluster, boot_cluster, auxos_cluster = 0, 2, 3, 4
        next_cluster = 5
        eoc = 0xFFFF

    def alloc(data: bytes) -> tuple[int, list[int]]:
        nonlocal next_cluster
        if not data:
            return 0, []
        count = math.ceil(len(data) / SECTOR_SIZE)
        start = next_cluster
        if start + count - 1 > geom.clusters + 1:
            raise ValueError("payload does not fit in FAT image")
        next_cluster += count
        return start, list(range(start, start + count))

    loader_start, loader_clusters = alloc(loader)
    kernel_a_start, kernel_a_clusters = alloc(kernel_a)
    kernel_b_start, kernel_b_clusters = alloc(kernel_b)
    boot_cfg_start, boot_cfg_clusters = alloc(boot_cfg)

    fat = [0] * (geom.clusters + 2)
    fat[0] = 0x0FFFFFF8 if is32 else 0xFFF8
    fat[1] = eoc
    if is32:
        fat[root_cluster] = eoc
    for cluster in (efi_cluster, boot_cluster, auxos_cluster):
        fat[cluster] = eoc
    for clusters in (
        loader_clusters,
        kernel_a_clusters,
        kernel_b_clusters,
        boot_cfg_clusters,
    ):
        for index, cluster in enumerate(clusters):
            fat[cluster] = clusters[index + 1] if index + 1 < len(clusters) else eoc

    data_offset = geom.data_start_sector * SECTOR_SIZE

    def put_chain(clusters: list[int], data: bytes) -> None:
        for index, cluster in enumerate(clusters):
            chunk = data[index * SECTOR_SIZE : (index + 1) * SECTOR_SIZE]
            if not chunk:
                break
            offset = data_offset + (cluster - 2) * SECTOR_SIZE
            image[offset : offset + len(chunk)] = chunk

    put_chain(loader_clusters, loader)
    put_chain(kernel_a_clusters, kernel_a)
    put_chain(kernel_b_clusters, kernel_b)
    put_chain(boot_cfg_clusters, boot_cfg)

    dot = b".          "
    dotdot = b"..         "
    root_entries = [
        _dirent(label11, 0x08, 0, 0),
        _dirent(_short_name("EFI"), 0x10, efi_cluster, 0),
    ]
    efi_entries = [
        _dirent(dot, 0x10, efi_cluster, 0),
        _dirent(dotdot, 0x10, 0, 0),
        _dirent(_short_name("AUXOS"), 0x10, auxos_cluster, 0),
        _dirent(_short_name("BOOT"), 0x10, boot_cluster, 0),
    ]
    boot_entries = [
        _dirent(dot, 0x10, boot_cluster, 0),
        _dirent(dotdot, 0x10, efi_cluster, 0),
        _dirent(_short_name("BOOTX64.EFI"), 0x00, loader_start, len(loader)),
    ]
    auxos_entries = [
        _dirent(dot, 0x10, auxos_cluster, 0),
        _dirent(dotdot, 0x10, efi_cluster, 0),
        _dirent(_short_name("BOOT.CFG"), 0x00, boot_cfg_start, len(boot_cfg)),
        _dirent(_short_name("KERNEL_A.ELF"), 0x00, kernel_a_start, len(kernel_a)),
        _dirent(_short_name("KERNEL_B.ELF"), 0x00, kernel_b_start, len(kernel_b)),
    ]

    for cluster, entries in (
        (efi_cluster, efi_entries),
        (boot_cluster, boot_entries),
        (auxos_cluster, auxos_entries),
    ):
        data = _pack_dir(entries)
        offset = data_offset + (cluster - 2) * SECTOR_SIZE
        image[offset : offset + len(data)] = data
    if is32:
        root_data = _pack_dir(root_entries)
        offset = data_offset + (root_cluster - 2) * SECTOR_SIZE
        image[offset : offset + len(root_data)] = root_data
    else:
        root_offset = (
            geom.reserved_sectors + geom.num_fats * geom.fat_sectors
        ) * SECTOR_SIZE
        root_data = b"".join(root_entries).ljust(
            geom.root_dir_sectors * SECTOR_SIZE, b"\x00"
        )
        image[root_offset : root_offset + len(root_data)] = root_data

    fat_bytes = bytearray(geom.fat_sectors * SECTOR_SIZE)
    for index, value in enumerate(fat):
        if is32:
            struct.pack_into("<I", fat_bytes, index * 4, value & 0x0FFFFFFF)
        else:
            struct.pack_into("<H", fat_bytes, index * 2, value & 0xFFFF)
    for index in range(geom.num_fats):
        offset = (geom.reserved_sectors + index * geom.fat_sectors) * SECTOR_SIZE
        image[offset : offset + len(fat_bytes)] = fat_bytes

    boot = bytearray(SECTOR_SIZE)
    boot[0:3] = b"\xEB\x58\x90" if is32 else b"\xEB\x3C\x90"
    boot[3:11] = b"AUXOS   "
    struct.pack_into("<H", boot, 11, SECTOR_SIZE)
    boot[13] = geom.sectors_per_cluster
    struct.pack_into("<H", boot, 14, geom.reserved_sectors)
    boot[16] = geom.num_fats
    struct.pack_into("<H", boot, 17, geom.root_entries)
    if is32 or geom.total_sectors > 0xFFFF:
        struct.pack_into("<H", boot, 19, 0)
    else:
        struct.pack_into("<H", boot, 19, geom.total_sectors)
    boot[21] = 0xF8
    struct.pack_into("<H", boot, 24, 63)
    struct.pack_into("<H", boot, 26, 255)
    struct.pack_into("<I", boot, 28, 0)
    if is32:
        struct.pack_into("<H", boot, 22, 0)
        struct.pack_into("<I", boot, 32, geom.total_sectors)
        struct.pack_into("<I", boot, 36, geom.fat_sectors)
        struct.pack_into("<H", boot, 40, 0)
        struct.pack_into("<H", boot, 42, 0)
        struct.pack_into("<I", boot, 44, root_cluster)
        struct.pack_into("<H", boot, 48, 1)
        struct.pack_into("<H", boot, 50, 6)
        boot[64] = 0x80
        boot[66] = 0x29
        struct.pack_into("<I", boot, 67, serial)
        boot[71:82] = label11
        boot[82:90] = b"FAT32   "
    else:
        struct.pack_into("<H", boot, 22, geom.fat_sectors)
        struct.pack_into(
            "<I",
            boot,
            32,
            0 if geom.total_sectors <= 0xFFFF else geom.total_sectors,
        )
        boot[36] = 0x80
        boot[38] = 0x29
        struct.pack_into("<I", boot, 39, serial)
        boot[43:54] = label11
        boot[54:62] = b"FAT16   "
    boot[510:512] = b"\x55\xAA"
    image[0:SECTOR_SIZE] = boot

    if is32:
        allocated = (
            1
            + 3
            + len(loader_clusters)
            + len(kernel_a_clusters)
            + len(kernel_b_clusters)
            + len(boot_cfg_clusters)
        )
        fsinfo = bytearray(SECTOR_SIZE)
        struct.pack_into("<I", fsinfo, 0, 0x41615252)
        struct.pack_into("<I", fsinfo, 484, 0x61417272)
        struct.pack_into("<I", fsinfo, 488, geom.clusters - allocated)
        struct.pack_into(
            "<I",
            fsinfo,
            492,
            next_cluster if next_cluster <= geom.clusters + 1 else 0xFFFFFFFF,
        )
        struct.pack_into("<I", fsinfo, 508, 0xAA550000)
        image[SECTOR_SIZE : 2 * SECTOR_SIZE] = fsinfo
        image[6 * SECTOR_SIZE : 7 * SECTOR_SIZE] = boot
        image[7 * SECTOR_SIZE : 8 * SECTOR_SIZE] = fsinfo

    return bytes(image)


def _cluster_count(data: bytes) -> int:
    return math.ceil(len(data) / SECTOR_SIZE)


def _build_fat32(
    label: str,
    loader: bytes,
    kernel_a: bytes,
    kernel_b: bytes,
    boot_cfg: bytes,
) -> bytes:
    needed = (
        4
        + _cluster_count(loader)
        + _cluster_count(kernel_a)
        + _cluster_count(kernel_b)
        + _cluster_count(boot_cfg)
    )
    size_mib = max(
        MIN_RAW_FAT32_MIB,
        math.ceil((needed * SECTOR_SIZE + 2 * MIB) / MIB),
    )
    while True:
        size = size_mib * MIB
        geom = _fat_geometry(size, 32)
        if (
            FAT32_MIN_CLUSTERS <= geom.clusters <= FAT32_MAX_CLUSTERS
            and geom.clusters >= needed
        ):
            return _fat_image(size, 32, label, loader, kernel_a, kernel_b, boot_cfg)
        size_mib += 1


def _build_fat16(
    label: str,
    loader: bytes,
    kernel_a: bytes,
    kernel_b: bytes,
    boot_cfg: bytes,
) -> bytes:
    needed = (
        3
        + _cluster_count(loader)
        + _cluster_count(kernel_a)
        + _cluster_count(kernel_b)
        + _cluster_count(boot_cfg)
    )
    for size_mib in range(MIN_ISO_FAT16_MIB, MAX_ISO_FAT16_MIB + 1):
        size = size_mib * MIB
        geom = _fat_geometry(size, 16)
        if (
            FAT16_MIN_CLUSTERS <= geom.clusters <= FAT16_MAX_CLUSTERS
            and geom.clusters >= needed
        ):
            return _fat_image(size, 16, label, loader, kernel_a, kernel_b, boot_cfg)
    raise ValueError(
        "payload does not fit ISO FAT16 boot image (31 MiB maximum)"
    )


def _guid_for(label: str, role: str) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"auxos-vm-image:{label}:{role}")


def _gpt_header(
    current_lba: int,
    backup_lba: int,
    entries_lba: int,
    first_usable: int,
    last_usable: int,
    disk_guid: uuid.UUID,
    entries_crc: int,
) -> bytes:
    header = bytearray(92)
    header[0:8] = b"EFI PART"
    struct.pack_into("<I", header, 8, 0x00010000)
    struct.pack_into("<I", header, 12, 92)
    struct.pack_into("<I", header, 20, 0)
    struct.pack_into("<Q", header, 24, current_lba)
    struct.pack_into("<Q", header, 32, backup_lba)
    struct.pack_into("<Q", header, 40, first_usable)
    struct.pack_into("<Q", header, 48, last_usable)
    header[56:72] = disk_guid.bytes_le
    struct.pack_into("<Q", header, 72, entries_lba)
    struct.pack_into("<I", header, 80, 128)
    struct.pack_into("<I", header, 84, 128)
    struct.pack_into("<I", header, 88, entries_crc)
    struct.pack_into("<I", header, 16, zlib.crc32(header) & 0xFFFFFFFF)
    return bytes(header).ljust(SECTOR_SIZE, b"\x00")


def _build_raw(
    label: str,
    loader: bytes,
    kernel_a: bytes,
    kernel_b: bytes,
    boot_cfg: bytes,
    auxfs_files: Mapping[str, bytes] | Iterable[tuple[str, bytes]] = (),
) -> RawImage:
    esp = _build_fat32(label, loader, kernel_a, kernel_b, boot_cfg)
    esp_sectors = len(esp) // SECTOR_SIZE
    esp_end_lba = ESP_START_LBA + esp_sectors - 1
    min_disk_bytes = math.ceil(
        (ESP_START_LBA * SECTOR_SIZE + len(esp) + 2 * MIB) / MIB
    ) * MIB
    previous_sectors = (
        max(MIN_RAW_FAT32_MIB * MIB, min_disk_bytes) // SECTOR_SIZE
    )
    required_sectors = (
        DATA_START_LBA + DATA_SECTORS + BACKUP_GPT_SLACK_SECTORS
    )
    required_sectors = (
        (required_sectors + GPT_ALIGN_SECTORS - 1) // GPT_ALIGN_SECTORS
    ) * GPT_ALIGN_SECTORS
    total_sectors = max(previous_sectors, required_sectors)
    first_usable = 34
    last_usable = total_sectors - 34
    backup_header_lba = total_sectors - 1
    backup_entries_lba = total_sectors - 33
    if not (
        first_usable <= ESP_START_LBA
        and ESP_START_LBA <= esp_end_lba < DATA_START_LBA
    ):
        raise ValueError("ESP overlaps AuxFS data partition or GPT metadata")
    if not (first_usable <= DATA_START_LBA and DATA_END_LBA <= last_usable):
        raise ValueError("AuxFS data partition does not fit inside GPT usable range")

    disk_guid = _guid_for(label, "disk")
    partition_guid = _guid_for(label, "esp")
    data_partition_guid = _guid_for(label, "data")
    entries = bytearray(128 * 128)
    entry = bytearray(128)
    entry[0:16] = ESP_TYPE_GUID.bytes_le
    entry[16:32] = partition_guid.bytes_le
    struct.pack_into("<Q", entry, 32, ESP_START_LBA)
    struct.pack_into("<Q", entry, 40, esp_end_lba)
    struct.pack_into("<Q", entry, 48, 0)
    name = "EFI System Partition".encode("utf-16-le")
    entry[56 : 56 + len(name)] = name
    entries[0:128] = entry

    data_entry = bytearray(128)
    data_entry[0:16] = DATA_TYPE_GUID.bytes_le
    data_entry[16:32] = data_partition_guid.bytes_le
    struct.pack_into("<Q", data_entry, 32, DATA_START_LBA)
    struct.pack_into("<Q", data_entry, 40, DATA_END_LBA)
    struct.pack_into("<Q", data_entry, 48, 0)
    data_name = DATA_NAME.encode("utf-16-le")
    data_entry[56 : 56 + len(data_name)] = data_name
    entries[128:256] = data_entry
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    disk = bytearray(total_sectors * SECTOR_SIZE)
    disk[ESP_START_LBA * SECTOR_SIZE : ESP_START_LBA * SECTOR_SIZE + len(esp)] = esp
    data_offset = DATA_START_LBA * SECTOR_SIZE
    data_size = DATA_SECTORS * SECTOR_SIZE
    partition = auxfs.build_partition(auxfs_files, total_sectors=DATA_SECTORS)
    if len(partition) != data_size:
        raise ValueError("AuxFS partition size does not match GPT data size")
    disk[data_offset : data_offset + data_size] = partition
    superblock = partition[:SECTOR_SIZE]
    disk[SECTOR_SIZE : 2 * SECTOR_SIZE] = _gpt_header(
        1,
        backup_header_lba,
        2,
        first_usable,
        last_usable,
        disk_guid,
        entries_crc,
    )
    disk[2 * SECTOR_SIZE : 2 * SECTOR_SIZE + len(entries)] = entries
    backup_offset = backup_entries_lba * SECTOR_SIZE
    disk[backup_offset : backup_offset + len(entries)] = entries
    backup_header_offset = backup_header_lba * SECTOR_SIZE
    disk[backup_header_offset : backup_header_offset + SECTOR_SIZE] = _gpt_header(
        backup_header_lba,
        1,
        backup_entries_lba,
        first_usable,
        last_usable,
        disk_guid,
        entries_crc,
    )

    mbr = bytearray(SECTOR_SIZE)
    mbr_entry = bytearray(16)
    mbr_entry[0] = 0x00
    mbr_entry[1:4] = b"\x00\x02\x00"
    mbr_entry[4] = 0xEE
    mbr_entry[5:8] = b"\xFF\xFF\xFF"
    struct.pack_into("<I", mbr_entry, 8, 1)
    struct.pack_into("<I", mbr_entry, 12, min(total_sectors - 1, 0xFFFFFFFF))
    mbr[446:462] = mbr_entry
    mbr[510:512] = b"\x55\xAA"
    disk[0:SECTOR_SIZE] = mbr

    return RawImage(
        data=bytes(disk),
        disk_guid=disk_guid,
        partition_guid=partition_guid,
        esp_offset=ESP_START_LBA * SECTOR_SIZE,
        esp_size=len(esp),
        esp_sha256=_sha256(esp),
        data_offset=data_offset,
        data_size=data_size,
        data_superblock_sha256=_sha256(superblock),
        data_partition_sha256=_sha256(partition),
        auxfs_files=tuple(name for name, _ in auxfs.normalize_files(auxfs_files)),
    )


def _both16(value: int) -> bytes:
    return struct.pack("<H", value) + struct.pack(">H", value)


def _both32(value: int) -> bytes:
    return struct.pack("<I", value) + struct.pack(">I", value)


def _iso_dir_record(
    identifier: bytes,
    extent_lba: int,
    data_length: int,
    is_dir: bool,
) -> bytes:
    record = bytearray([0, 0])
    record += _both32(extent_lba)
    record += _both32(data_length)
    record += ISO_RECORD_DATE
    record.append(0x02 if is_dir else 0x00)
    record += b"\x00\x00"
    record += _both16(1)
    record.append(len(identifier))
    record += identifier
    if len(record) % 2:
        record.append(0)
    record[0] = len(record)
    return bytes(record)


def _iso_dir(entries: list[bytes]) -> bytes:
    data = b"".join(entries)
    if len(data) > ISO_BLOCK_SIZE:
        raise ValueError("ISO directory exceeds one sector")
    return data.ljust(ISO_BLOCK_SIZE, b"\x00")


def _iso_path_table(
    directories: list[tuple[bytes, int, int]],
    little_endian: bool,
) -> bytes:
    table = bytearray()
    endian = "<" if little_endian else ">"
    for identifier, extent_lba, parent in directories:
        entry = bytearray([len(identifier), 0])
        entry += struct.pack(endian + "I", extent_lba)
        entry += struct.pack(endian + "H", parent)
        entry += identifier
        if len(entry) % 2:
            entry.append(0)
        table += entry
    return bytes(table)


def _put_a_char(buffer: bytearray, offset: int, length: int, text: str) -> None:
    encoded = text.encode("ascii")
    if len(encoded) > length:
        raise ValueError("ISO9660 field too long")
    buffer[offset : offset + length] = encoded.ljust(length, b" ")


def _build_iso(
    label: str,
    loader: bytes,
    kernel_a: bytes,
    kernel_b: bytes,
    boot_cfg: bytes,
) -> IsoImage:
    boot_image = _build_fat16(label, loader, kernel_a, kernel_b, boot_cfg)
    boot_image_blocks = len(boot_image) // ISO_BLOCK_SIZE
    loader_lba = ISO_BOOT_IMAGE_LBA + boot_image_blocks
    loader_blocks = max(1, math.ceil(len(loader) / ISO_BLOCK_SIZE))
    kernel_a_lba = loader_lba + loader_blocks
    kernel_a_blocks = max(1, math.ceil(len(kernel_a) / ISO_BLOCK_SIZE))
    kernel_b_lba = kernel_a_lba + kernel_a_blocks
    kernel_b_blocks = max(1, math.ceil(len(kernel_b) / ISO_BLOCK_SIZE))
    boot_cfg_lba = kernel_b_lba + kernel_b_blocks
    boot_cfg_blocks = max(1, math.ceil(len(boot_cfg) / ISO_BLOCK_SIZE))
    total_sectors = boot_cfg_lba + boot_cfg_blocks

    directories = [
        (b"\x00", ISO_ROOT_LBA, 1),
        (b"EFI", ISO_EFI_LBA, 1),
        (b"AUXOS", ISO_AUXOS_LBA, 2),
        (b"BOOT", ISO_BOOT_LBA, 2),
    ]
    l_table = _iso_path_table(directories, True)
    m_table = _iso_path_table(directories, False)
    if len(l_table) != len(m_table) or len(l_table) > ISO_BLOCK_SIZE:
        raise ValueError("ISO path table invalid")

    root_dir = _iso_dir([
        _iso_dir_record(b"\x00", ISO_ROOT_LBA, ISO_BLOCK_SIZE, True),
        _iso_dir_record(b"\x01", ISO_ROOT_LBA, ISO_BLOCK_SIZE, True),
        _iso_dir_record(b"EFI", ISO_EFI_LBA, ISO_BLOCK_SIZE, True),
    ])
    efi_dir = _iso_dir([
        _iso_dir_record(b"\x00", ISO_EFI_LBA, ISO_BLOCK_SIZE, True),
        _iso_dir_record(b"\x01", ISO_ROOT_LBA, ISO_BLOCK_SIZE, True),
        _iso_dir_record(b"AUXOS", ISO_AUXOS_LBA, ISO_BLOCK_SIZE, True),
        _iso_dir_record(b"BOOT", ISO_BOOT_LBA, ISO_BLOCK_SIZE, True),
    ])
    auxos_dir = _iso_dir([
        _iso_dir_record(b"\x00", ISO_AUXOS_LBA, ISO_BLOCK_SIZE, True),
        _iso_dir_record(b"\x01", ISO_EFI_LBA, ISO_BLOCK_SIZE, True),
        _iso_dir_record(b"BOOT.CFG;1", boot_cfg_lba, len(boot_cfg), False),
        _iso_dir_record(b"KERNEL_A.ELF;1", kernel_a_lba, len(kernel_a), False),
        _iso_dir_record(b"KERNEL_B.ELF;1", kernel_b_lba, len(kernel_b), False),
    ])
    boot_dir = _iso_dir([
        _iso_dir_record(b"\x00", ISO_BOOT_LBA, ISO_BLOCK_SIZE, True),
        _iso_dir_record(b"\x01", ISO_EFI_LBA, ISO_BLOCK_SIZE, True),
        _iso_dir_record(b"BOOTX64.EFI;1", loader_lba, len(loader), False),
    ])

    pvd = bytearray(ISO_BLOCK_SIZE)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    _put_a_char(pvd, 8, 32, "AUXOS")
    _put_a_char(pvd, 40, 32, label)
    pvd[80:88] = _both32(total_sectors)
    pvd[120:124] = _both16(1)
    pvd[124:128] = _both16(1)
    pvd[128:132] = _both16(ISO_BLOCK_SIZE)
    pvd[132:140] = _both32(len(l_table))
    struct.pack_into("<I", pvd, 140, ISO_L_PATH_TABLE_LBA)
    struct.pack_into("<I", pvd, 144, 0)
    struct.pack_into(">I", pvd, 148, ISO_M_PATH_TABLE_LBA)
    struct.pack_into(">I", pvd, 152, 0)
    pvd[156:190] = _iso_dir_record(b"\x00", ISO_ROOT_LBA, ISO_BLOCK_SIZE, True)
    _put_a_char(pvd, 190, 128, "AUXOS_VM")
    _put_a_char(pvd, 318, 128, "AUXOS")
    _put_a_char(pvd, 446, 128, "AUXOS")
    _put_a_char(pvd, 574, 128, "AUXOS VM IMAGE PACKAGER")
    pvd[702:739] = b" " * 37
    pvd[739:776] = b" " * 37
    pvd[776:813] = b" " * 37
    pvd[813:830] = ISO_VOLUME_DATE
    pvd[830:847] = ISO_VOLUME_DATE
    pvd[847:864] = ISO_UNSET_DATE
    pvd[864:881] = ISO_UNSET_DATE
    pvd[881] = 1

    boot_record = bytearray(ISO_BLOCK_SIZE)
    boot_record[0] = 0
    boot_record[1:6] = b"CD001"
    boot_record[6] = 1
    boot_record[7:39] = b"EL TORITO SPECIFICATION".ljust(32, b"\x00")
    struct.pack_into("<I", boot_record, 71, ISO_BOOT_CATALOG_LBA)

    terminator = bytearray(ISO_BLOCK_SIZE)
    terminator[0] = 255
    terminator[1:6] = b"CD001"
    terminator[6] = 1

    catalog = bytearray(ISO_BLOCK_SIZE)
    validation = bytearray(32)
    validation[0] = 1
    validation[1] = 0xEF
    validation[4:28] = b"AUXOS".ljust(24, b"\x00")
    validation[30] = 0x55
    validation[31] = 0xAA
    checksum = (
        -sum(struct.unpack_from("<H", validation, i)[0] for i in range(0, 32, 2))
    ) & 0xFFFF
    struct.pack_into("<H", validation, 28, checksum)
    initial = bytearray(32)
    initial[0] = 0x88
    initial[1] = 0x00
    struct.pack_into("<H", initial, 6, len(boot_image) // SECTOR_SIZE)
    struct.pack_into("<I", initial, 8, ISO_BOOT_IMAGE_LBA)
    catalog[0:32] = validation
    catalog[32:64] = initial

    iso = bytearray(total_sectors * ISO_BLOCK_SIZE)

    def put_block(lba: int, data: bytes) -> None:
        offset = lba * ISO_BLOCK_SIZE
        iso[offset : offset + len(data)] = data

    put_block(16, pvd)
    put_block(17, boot_record)
    put_block(18, terminator)
    put_block(ISO_L_PATH_TABLE_LBA, l_table)
    put_block(ISO_M_PATH_TABLE_LBA, m_table)
    put_block(ISO_ROOT_LBA, root_dir)
    put_block(ISO_EFI_LBA, efi_dir)
    put_block(ISO_AUXOS_LBA, auxos_dir)
    put_block(ISO_BOOT_LBA, boot_dir)
    put_block(ISO_BOOT_CATALOG_LBA, catalog)
    put_block(ISO_BOOT_IMAGE_LBA, boot_image)
    iso[loader_lba * ISO_BLOCK_SIZE : loader_lba * ISO_BLOCK_SIZE + len(loader)] = loader
    iso[
        kernel_a_lba * ISO_BLOCK_SIZE : kernel_a_lba * ISO_BLOCK_SIZE + len(kernel_a)
    ] = kernel_a
    iso[
        kernel_b_lba * ISO_BLOCK_SIZE : kernel_b_lba * ISO_BLOCK_SIZE + len(kernel_b)
    ] = kernel_b
    iso[
        boot_cfg_lba * ISO_BLOCK_SIZE : boot_cfg_lba * ISO_BLOCK_SIZE + len(boot_cfg)
    ] = boot_cfg

    return IsoImage(
        data=bytes(iso),
        boot_image_size=len(boot_image),
        boot_image_sha256=_sha256(boot_image),
        boot_catalog_lba=ISO_BOOT_CATALOG_LBA,
        boot_image_lba=ISO_BOOT_IMAGE_LBA,
    )


def build_raw(
    loader: bytes,
    kernel: bytes,
    label: str = DEFAULT_LABEL,
    auxfs_files: Mapping[str, bytes] | Iterable[tuple[str, bytes]] = (),
    kernel_b: bytes | None = None,
    boot_slot: str = "a",
) -> RawImage:
    kernel_b_bytes = kernel if kernel_b is None else kernel_b
    active = normalize_boot_slot(boot_slot)
    return _build_raw(
        normalize_label(label),
        loader,
        kernel,
        kernel_b_bytes,
        boot_cfg_bytes(active),
        auxfs_files,
    )


def build_iso(
    loader: bytes,
    kernel: bytes,
    label: str = DEFAULT_LABEL,
    kernel_b: bytes | None = None,
    boot_slot: str = "a",
) -> IsoImage:
    kernel_b_bytes = kernel if kernel_b is None else kernel_b
    active = normalize_boot_slot(boot_slot)
    return _build_iso(
        normalize_label(label),
        loader,
        kernel,
        kernel_b_bytes,
        boot_cfg_bytes(active),
    )


def _write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministically package AuxOS UEFI loader and kernel into raw GPT and El Torito ISO images."
    )
    parser.add_argument("--loader", required=True, type=Path, help="UEFI loader binary")
    parser.add_argument("--kernel", required=True, type=Path, help="slot A kernel ELF binary")
    parser.add_argument(
        "--kernel-b",
        type=Path,
        default=None,
        help="slot B kernel ELF binary (default: same bytes as --kernel)",
    )
    parser.add_argument(
        "--boot-slot",
        choices=BOOT_SLOTS,
        default="a",
        help="active slot written into /EFI/AUXOS/BOOT.CFG (default: a)",
    )
    parser.add_argument("--raw", type=Path, help="output raw GPT disk image")
    parser.add_argument("--iso", type=Path, help="output bootable ISO9660 image")
    parser.add_argument("--report", type=Path, help="output JSON report")
    parser.add_argument("--label", default=DEFAULT_LABEL, help="volume label (default AUXOS_VM)")
    parser.add_argument(
        "--auxfs-file",
        action="append",
        default=[],
        metavar="NAME=LOCAL_PATH",
        help="initial file to place in the raw image's AuxFS partition (repeatable)",
    )
    args = parser.parse_args(argv)

    if args.raw is None and args.iso is None:
        parser.error("at least one of --raw or --iso is required")
    try:
        label = normalize_label(args.label)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        loader = args.loader.read_bytes()
        kernel = args.kernel.read_bytes()
        kernel_b = kernel if args.kernel_b is None else args.kernel_b.read_bytes()
    except OSError as exc:
        parser.error(str(exc))
    boot_slot = normalize_boot_slot(args.boot_slot)
    boot_cfg = boot_cfg_bytes(boot_slot)

    auxfs_files: list[tuple[str, bytes]] = []
    for spec in args.auxfs_file:
        name, separator, path_text = spec.partition("=")
        if not separator or not name or not path_text:
            parser.error("--auxfs-file must be NAME=LOCAL_PATH")
        try:
            data = Path(path_text).read_bytes()
        except OSError as exc:
            parser.error(str(exc))
        auxfs_files.append((name, data))
    try:
        auxfs_files = auxfs.normalize_files(auxfs_files)
    except (TypeError, ValueError) as exc:
        parser.error(str(exc))

    report: dict[str, object] = {
        "schema": "auxos.vm_image.report.v1",
        "label": label,
        "loader": {"size": len(loader), "sha256": _sha256(loader)},
        "kernel": {"size": len(kernel), "sha256": _sha256(kernel)},
        "slot_a_sha256": _sha256(kernel),
        "slot_b_sha256": _sha256(kernel_b),
        "boot_slot": boot_slot,
        "boot_cfg_sha256": _sha256(boot_cfg),
    }

    if args.raw is not None:
        try:
            raw = _build_raw(label, loader, kernel, kernel_b, boot_cfg, auxfs_files)
        except ValueError as exc:
            parser.error(str(exc))
        _write_file(args.raw, raw.data)
        report["raw"] = {
            "size": len(raw.data),
            "sha256": _sha256(raw.data),
            "disk_guid": str(raw.disk_guid),
            "partition_guid": str(raw.partition_guid),
            "esp_offset": raw.esp_offset,
            "esp_size": raw.esp_size,
            "esp_sha256": raw.esp_sha256,
            "esp_type_guid": str(ESP_TYPE_GUID),
            "data_offset": raw.data_offset,
            "data_size": raw.data_size,
            "data_type_guid": str(DATA_TYPE_GUID),
            "data_superblock_sha256": raw.data_superblock_sha256,
            "data_partition_sha256": raw.data_partition_sha256,
            "auxfs_version": AUXFS_VERSION,
            "auxfs_files": list(raw.auxfs_files),
        }
    if args.iso is not None:
        iso = _build_iso(label, loader, kernel, kernel_b, boot_cfg)
        _write_file(args.iso, iso.data)
        report["iso"] = {
            "size": len(iso.data),
            "sha256": _sha256(iso.data),
            "volume_id": label,
            "boot_catalog_lba": iso.boot_catalog_lba,
            "boot_image_lba": iso.boot_image_lba,
            "boot_image_size": iso.boot_image_size,
            "boot_image_sha256": iso.boot_image_sha256,
            "platform_id": "0xEF",
        }
    if args.report is not None:
        report_text = json.dumps(report, indent=2, sort_keys=True) + "\n"
        _write_file(args.report, report_text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
