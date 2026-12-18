"""Deterministic software crash model for AuxOS RECOVER verification.

This module models three things without external dependencies:

* A sector-level copy-on-write block format matching ``services/block``
  (``AUXRT001`` root slots, ``AUXOSMAN`` manifests, two flush boundaries) with
  power-loss injection at before/during/after flush boundaries. Unflushed
  writes may be dropped, applied, or persisted as torn sector prefixes.
* A checksummed, schema-versioned storage state layered over that block format
  with keyed authentication tags, branch export blobs, and clean-target
  restore, mirroring the crash boundaries of ``services/storage``.
* A software-only A/B update activation model (dual image slots, double-buffered
  boot metadata, stage/metadata/confirm flush boundaries, rollback floor and
  emergency fallback). The real ``services/update`` crate exists in the
  workspace but is not integrated into this seeded drill, so this model verifies
  the recovery contract but is not a substitute for the real updater or physical
  boot firmware.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
from dataclasses import dataclass
from typing import Any

SECTOR_SIZE = 512
ZERO_SECTOR = bytes(SECTOR_SIZE)

MASK64 = (1 << 64) - 1


class ModelError(Exception):
    """Explicit model failure with a stable machine-readable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class PowerLoss(ModelError):
    """Raised when an armed power-loss plan interrupts a flush boundary."""

    def __init__(self) -> None:
        super().__init__("power_loss")


class SplitMix64:
    """Small deterministic PRNG with a stable sequence across Python versions."""

    def __init__(self, seed: int) -> None:
        self.state = seed & MASK64

    def clone(self) -> "SplitMix64":
        copy = SplitMix64(0)
        copy.state = self.state
        return copy

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
        return (value ^ (value >> 31)) & MASK64

    def below(self, bound: int) -> int:
        if bound <= 0:
            raise ValueError("bound must be positive")
        return self.next_u64() % bound

    def payload(self, length: int) -> bytes:
        return bytes(self.next_u64() & 0xFF for _ in range(length))


BEFORE_FLUSH = "before_flush"
DURING_FLUSH = "during_flush"
AFTER_FLUSH = "after_flush"
CRASH_MODES = (BEFORE_FLUSH, DURING_FLUSH, AFTER_FLUSH)


@dataclass(frozen=True)
class CrashPlan:
    boundary: int
    mode: str
    torn: bool


def _torn_prefix(old: bytes, new: bytes, rng: SplitMix64) -> bytes:
    cut = 1 + rng.below(SECTOR_SIZE - 1)
    return new[:cut] + old[cut:]


class PowerDisk:
    """Block device with volatile pending writes and deterministic power loss."""

    def __init__(self, sector_count: int) -> None:
        self._durable = [ZERO_SECTOR] * sector_count
        self._pending: dict[int, bytes] = {}
        self._flush_calls = 0
        self._crash: CrashPlan | None = None
        self._crashed = False
        self._rng = SplitMix64(0)

    @classmethod
    def from_durable(cls, sectors: list[bytes]) -> "PowerDisk":
        disk = cls(len(sectors))
        disk._durable = [bytes(sector) for sector in sectors]
        return disk

    @property
    def sector_count(self) -> int:
        return len(self._durable)

    def durable_sectors(self) -> list[bytes]:
        return [bytes(sector) for sector in self._durable]

    def arm(self, plan: CrashPlan, rng: SplitMix64) -> None:
        self._pending.clear()
        self._flush_calls = 0
        self._crash = plan
        self._crashed = False
        self._rng = rng.clone()

    def read_sector(self, sector: int) -> bytes:
        if not 0 <= sector < len(self._durable):
            raise ModelError("out_of_range")
        pending = self._pending.get(sector)
        return pending if pending is not None else self._durable[sector]

    def write_sector(self, sector: int, data: bytes) -> None:
        if self._crashed:
            raise ModelError("io")
        if not 0 <= sector < len(self._durable):
            raise ModelError("out_of_range")
        if len(data) != SECTOR_SIZE:
            raise ModelError("invalid_sector_size")
        self._pending[sector] = bytes(data)

    def flush(self) -> None:
        self._flush_calls += 1
        plan = self._crash
        if plan is not None and plan.boundary == self._flush_calls:
            self._materialize_crash(plan)
            self._crash = None
            self._crashed = True
            raise PowerLoss()
        self._apply_all_pending()

    def _apply_all_pending(self) -> None:
        for sector, data in self._pending.items():
            self._durable[sector] = data
        self._pending.clear()

    def _materialize_crash(self, plan: CrashPlan) -> None:
        pending = dict(self._pending)
        self._pending.clear()
        if plan.mode == AFTER_FLUSH:
            for sector, data in pending.items():
                self._durable[sector] = data
            return
        if not pending:
            return
        ordered = sorted(pending.items())
        if plan.mode == BEFORE_FLUSH:
            if not plan.torn:
                return
            for sector, data in ordered:
                old = self._durable[sector]
                choice = self._rng.below(4)
                if choice == 0:
                    continue
                if choice == 1:
                    self._durable[sector] = data
                else:
                    self._durable[sector] = _torn_prefix(old, data, self._rng)
            return
        if plan.mode == DURING_FLUSH:
            if not plan.torn:
                for sector, data in ordered[:-1]:
                    self._durable[sector] = data
                return
            for position, (sector, data) in enumerate(ordered):
                old = self._durable[sector]
                if position == 0:
                    self._durable[sector] = _torn_prefix(old, data, self._rng)
                    continue
                choice = self._rng.below(20)
                if choice < 3:
                    continue
                if choice < 7:
                    self._durable[sector] = _torn_prefix(old, data, self._rng)
                else:
                    self._durable[sector] = data
            return
        raise ModelError("invalid_crash_mode", plan.mode)


# ---------------------------------------------------------------------------
# Sector-level block format matching services/block
# ---------------------------------------------------------------------------

ROOT_SECTORS = 2
MANIFEST_SECTORS = 2
DATA_SECTORS = 30
BANK_SECTORS = MANIFEST_SECTORS + DATA_SECTORS
SCRATCH_SECTORS = ROOT_SECTORS + 2 * BANK_SECTORS
MAX_ENTRIES = 8
MAX_DATA_BYTES = DATA_SECTORS * SECTOR_SIZE
ROOT_MAGIC = b"AUXRT001"
MANIFEST_MAGIC = b"AUXOSMAN"
FORMAT_VERSION = 1
ROOT_HEADER_BYTES = 480
ROOT_CHECKSUM_OFFSET = 480
MANIFEST_ENTRY_OFFSET = 32
MANIFEST_ENTRY_BYTES = 48


def _sectors_for_len(length: int) -> int:
    return (length + SECTOR_SIZE - 1) // SECTOR_SIZE


def _bank_base(bank: int) -> int:
    if bank == 0:
        return ROOT_SECTORS
    if bank == 1:
        return ROOT_SECTORS + BANK_SECTORS
    raise ModelError("corrupt_media", "invalid bank")


def _entry_sector(bank: int, offset_sectors: int) -> int:
    base = _bank_base(bank) + MANIFEST_SECTORS + offset_sectors
    if base >= SCRATCH_SECTORS:
        raise ModelError("corrupt_media", "entry outside scratch")
    return base


@dataclass(frozen=True)
class ManifestEntry:
    entry_id: int
    offset_sectors: int
    length: int
    sha256: bytes
    data: bytes


@dataclass(frozen=True)
class MountedRoot:
    sequence: int
    bank: int
    entries: tuple[ManifestEntry, ...]


def serialize_root(sequence: int, bank: int, entry_count: int, manifest_sha: bytes) -> bytes:
    sector = bytearray(SECTOR_SIZE)
    sector[0:8] = ROOT_MAGIC
    struct.pack_into("<I", sector, 8, FORMAT_VERSION)
    struct.pack_into("<I", sector, 12, bank)
    struct.pack_into("<Q", sector, 16, sequence)
    struct.pack_into("<I", sector, 24, MANIFEST_SECTORS)
    struct.pack_into("<I", sector, 28, entry_count)
    sector[32:64] = manifest_sha
    sector[ROOT_CHECKSUM_OFFSET:SECTOR_SIZE] = hashlib.sha256(
        sector[:ROOT_HEADER_BYTES]
    ).digest()
    return bytes(sector)


def serialize_manifest(sequence: int, entries: list[tuple[int, int, int, bytes]]) -> bytes:
    manifest = bytearray(MANIFEST_SECTORS * SECTOR_SIZE)
    manifest[0:8] = MANIFEST_MAGIC
    struct.pack_into("<I", manifest, 8, FORMAT_VERSION)
    struct.pack_into("<I", manifest, 12, len(entries))
    struct.pack_into("<Q", manifest, 16, sequence)
    total_sectors = 0
    for index, (entry_id, offset, length, digest) in enumerate(entries):
        base = MANIFEST_ENTRY_OFFSET + index * MANIFEST_ENTRY_BYTES
        struct.pack_into("<Q", manifest, base, entry_id)
        struct.pack_into("<I", manifest, base + 8, offset)
        struct.pack_into("<I", manifest, base + 12, length)
        manifest[base + 16 : base + 48] = digest
        total_sectors += _sectors_for_len(length)
    struct.pack_into("<I", manifest, 24, total_sectors)
    return bytes(manifest)


def _write_manifest(disk: PowerDisk, bank: int, manifest: bytes) -> None:
    base = _bank_base(bank)
    for index in range(MANIFEST_SECTORS):
        start = index * SECTOR_SIZE
        disk.write_sector(base + index, manifest[start : start + SECTOR_SIZE])


def _read_manifest(disk: PowerDisk, bank: int) -> bytes:
    base = _bank_base(bank)
    return b"".join(disk.read_sector(base + index) for index in range(MANIFEST_SECTORS))


def _parse_root_sector(sector: bytes, slot: int) -> tuple[int, int, int, bytes]:
    if sector[0:8] != ROOT_MAGIC:
        raise ModelError("corrupt_media", "root magic")
    if hashlib.sha256(sector[:ROOT_HEADER_BYTES]).digest() != sector[ROOT_CHECKSUM_OFFSET:]:
        raise ModelError("corrupt_media", "root checksum")
    if struct.unpack_from("<I", sector, 8)[0] != FORMAT_VERSION:
        raise ModelError("corrupt_media", "root version")
    bank = struct.unpack_from("<I", sector, 12)[0]
    if bank > 1 or bank != slot:
        raise ModelError("corrupt_media", "root bank")
    sequence = struct.unpack_from("<Q", sector, 16)[0]
    if sequence == 0:
        raise ModelError("corrupt_media", "root sequence")
    if struct.unpack_from("<I", sector, 24)[0] != MANIFEST_SECTORS:
        raise ModelError("corrupt_media", "manifest sectors")
    entry_count = struct.unpack_from("<I", sector, 28)[0]
    if entry_count > MAX_ENTRIES:
        raise ModelError("corrupt_media", "entry count")
    if any(sector[64:ROOT_HEADER_BYTES]):
        raise ModelError("corrupt_media", "reserved bytes")
    return sequence, bank, entry_count, sector[32:64]


def _parse_manifest(
    manifest: bytes, expected_sequence: int, expected_count: int
) -> list[tuple[int, int, int, bytes]]:
    if manifest[0:8] != MANIFEST_MAGIC:
        raise ModelError("corrupt_media", "manifest magic")
    if struct.unpack_from("<I", manifest, 8)[0] != FORMAT_VERSION:
        raise ModelError("corrupt_media", "manifest version")
    entry_count = struct.unpack_from("<I", manifest, 12)[0]
    if entry_count != expected_count or entry_count > MAX_ENTRIES:
        raise ModelError("corrupt_media", "manifest entry count")
    if struct.unpack_from("<Q", manifest, 16)[0] != expected_sequence:
        raise ModelError("corrupt_media", "manifest sequence")
    if struct.unpack_from("<I", manifest, 28)[0] != 0:
        raise ModelError("corrupt_media", "manifest reserved")
    if struct.unpack_from("<I", manifest, 24)[0] > DATA_SECTORS:
        raise ModelError("corrupt_media", "manifest total sectors")
    parsed: list[tuple[int, int, int, bytes]] = []
    seen: set[int] = set()
    for index in range(entry_count):
        base = MANIFEST_ENTRY_OFFSET + index * MANIFEST_ENTRY_BYTES
        entry_id = struct.unpack_from("<Q", manifest, base)[0]
        offset = struct.unpack_from("<I", manifest, base + 8)[0]
        length = struct.unpack_from("<I", manifest, base + 12)[0]
        digest = manifest[base + 16 : base + 48]
        if length > MAX_DATA_BYTES:
            raise ModelError("corrupt_media", "entry too large")
        if offset + _sectors_for_len(length) > DATA_SECTORS:
            raise ModelError("corrupt_media", "entry outside bank")
        if entry_id in seen:
            raise ModelError("corrupt_media", "duplicate entry id")
        seen.add(entry_id)
        parsed.append((entry_id, offset, length, digest))
    return parsed


def _read_entry_data(disk: PowerDisk, bank: int, offset: int, length: int) -> bytes:
    if length == 0:
        return b""
    base = _entry_sector(bank, offset)
    sectors = _sectors_for_len(length)
    raw = b"".join(disk.read_sector(base + index) for index in range(sectors))
    return raw[:length]


def _parse_candidate(disk: PowerDisk, slot: int, sector: bytes) -> MountedRoot:
    sequence, bank, entry_count, manifest_sha = _parse_root_sector(sector, slot)
    manifest = _read_manifest(disk, bank)
    if hashlib.sha256(manifest).digest() != manifest_sha:
        raise ModelError("corrupt_media", "manifest checksum")
    raw_entries = _parse_manifest(manifest, sequence, entry_count)
    entries: list[ManifestEntry] = []
    total_sectors = 0
    for entry_id, offset, length, digest in raw_entries:
        data = _read_entry_data(disk, bank, offset, length)
        if hashlib.sha256(data).digest() != digest:
            raise ModelError("corrupt_media", "entry checksum")
        total_sectors += _sectors_for_len(length)
        entries.append(ManifestEntry(entry_id, offset, length, digest, data))
    if total_sectors > DATA_SECTORS:
        raise ModelError("corrupt_media", "entry overlap")
    return MountedRoot(sequence, bank, tuple(entries))


def mount_block(disk: PowerDisk) -> MountedRoot:
    if disk.sector_count < SCRATCH_SECTORS:
        raise ModelError("out_of_range")
    best: MountedRoot | None = None
    any_magic = False
    for slot in (0, 1):
        sector = disk.read_sector(slot)
        if sector[0:8] != ROOT_MAGIC:
            continue
        any_magic = True
        try:
            candidate = _parse_candidate(disk, slot, sector)
        except ModelError:
            continue
        if best is None or candidate.sequence > best.sequence:
            best = candidate
    if best is not None:
        return best
    if any_magic:
        raise ModelError("corrupt_media", "no complete root slot")
    raise ModelError("unformatted")


def format_block_disk() -> PowerDisk:
    disk = PowerDisk(SCRATCH_SECTORS)
    empty_manifest = serialize_manifest(1, [])
    bank = 1
    disk.write_sector(0, ZERO_SECTOR)
    _write_manifest(disk, bank, empty_manifest)
    root = serialize_root(1, bank, 0, hashlib.sha256(empty_manifest).digest())
    disk.write_sector(bank, root)
    disk.flush()
    return disk


class BlockServiceModel:
    """Copy-on-write block publisher with the same two flush boundaries as Rust."""

    def __init__(self, disk: PowerDisk, root: MountedRoot) -> None:
        self.disk = disk
        self.root = root

    @classmethod
    def open(cls, disk: PowerDisk) -> "BlockServiceModel":
        return cls(disk, mount_block(disk))

    def snapshot(self) -> tuple[int, tuple[tuple[int, bytes], ...]]:
        return self.root.sequence, tuple(
            (entry.entry_id, entry.data) for entry in self.root.entries
        )

    def read_entry(self, entry_id: int) -> bytes:
        for entry in self.root.entries:
            if entry.entry_id == entry_id:
                return entry.data
        raise ModelError("not_found")

    def publish_entry(self, entry_id: int, data: bytes) -> dict[str, Any]:
        if len(data) > MAX_DATA_BYTES:
            raise ModelError("no_space")
        old_root = self.root
        existing = next(
            (index for index, entry in enumerate(old_root.entries) if entry.entry_id == entry_id),
            None,
        )
        new_count = len(old_root.entries) + (1 if existing is None else 0)
        if new_count > MAX_ENTRIES:
            raise ModelError("too_many_entries")
        new_values: list[tuple[int, bytes]] = []
        for index, entry in enumerate(old_root.entries):
            if index == existing:
                new_values.append((entry_id, data))
            else:
                new_values.append((entry.entry_id, entry.data))
        if existing is None:
            new_values.append((entry_id, data))
        total_sectors = sum(_sectors_for_len(len(value)) for _, value in new_values)
        if total_sectors > DATA_SECTORS:
            raise ModelError("no_space")
        new_sequence = old_root.sequence + 1
        new_bank = 1 - old_root.bank
        base = _bank_base(new_bank) + MANIFEST_SECTORS
        layout: list[tuple[int, int, int, bytes]] = []
        new_entries: list[ManifestEntry] = []
        offset = 0
        old_by_id = {entry.entry_id: entry for entry in old_root.entries}
        for value_id, value in new_values:
            digest = hashlib.sha256(value).digest()
            prior = old_by_id.get(value_id)
            if prior is not None and prior.data == value:
                source_base = _entry_sector(old_root.bank, prior.offset_sectors)
                for index in range(_sectors_for_len(prior.length)):
                    sector = self.disk.read_sector(source_base + index)
                    self.disk.write_sector(base + offset + index, sector)
            else:
                for index in range(_sectors_for_len(len(value))):
                    start = index * SECTOR_SIZE
                    sector = value[start : start + SECTOR_SIZE]
                    sector = sector + bytes(SECTOR_SIZE - len(sector))
                    self.disk.write_sector(base + offset + index, sector)
            layout.append((value_id, offset, len(value), digest))
            new_entries.append(
                ManifestEntry(value_id, offset, len(value), digest, bytes(value))
            )
            offset += _sectors_for_len(len(value))
        manifest = serialize_manifest(new_sequence, layout)
        _write_manifest(self.disk, new_bank, manifest)
        self.disk.flush()
        root_sector = serialize_root(
            new_sequence, new_bank, new_count, hashlib.sha256(manifest).digest()
        )
        self.disk.write_sector(new_bank, root_sector)
        self.disk.flush()
        self.root = MountedRoot(new_sequence, new_bank, tuple(new_entries))
        return {
            "sequence": new_sequence,
            "bank": new_bank,
            "bytes_written": len(data),
            "entry_count": new_count,
        }

    def verify_media(self) -> None:
        for entry in self.root.entries:
            if hashlib.sha256(entry.data).digest() != entry.sha256:
                raise ModelError("corrupt_media", "verify media")


# ---------------------------------------------------------------------------
# Storage state, export, and clean-target restore model
# ---------------------------------------------------------------------------

STATE_ENTRY_ID = 1
STATE_MAGIC = b"AUXST001"
STATE_SCHEMA_VERSION = 1
EXPORT_MAGIC = b"AUXEXP01"
EXPORT_SCHEMA_VERSION = 1
MAX_OBJECT_BYTES = 384


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _decode_b64_text(value: Any, code: str, detail: str) -> bytes:
    if not isinstance(value, str):
        raise ModelError(code, detail)
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ModelError(code, detail) from exc
    if base64.b64encode(raw).decode("ascii") != value:
        raise ModelError(code, detail)
    return raw


def _validate_object_name(value: Any, code: str) -> None:
    raw = _decode_b64_text(value, code, "object name")
    if not 1 <= len(raw) <= 16:
        raise ModelError(code, "object name")


def _validate_object_data(value: Any, code: str) -> bytes:
    raw = _decode_b64_text(value, code, "object data")
    if len(raw) > MAX_OBJECT_BYTES:
        raise ModelError(code, "object data")
    return raw


def _valid_tag(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdefABCDEF" for ch in value)
    )


def _parse_canonical_id(key: Any, max_value: int, code: str, detail: str) -> int:
    if not isinstance(key, str) or not key.isdigit():
        raise ModelError(code, detail)
    value = int(key)
    if value <= 0 or value > max_value or str(value) != key:
        raise ModelError(code, detail)
    return value


def _domain_key(master_key: bytes, domain: int) -> bytes:
    return hmac.new(
        master_key, b"auxos-domain" + struct.pack("<H", domain), hashlib.sha256
    ).digest()


def _object_tag(key: bytes, domain: int, data: bytes) -> str:
    chunk_id = hashlib.sha256(data).digest()
    mac = hmac.new(
        key, struct.pack("<H", domain) + chunk_id + data, hashlib.sha256
    ).digest()
    return mac.hex()


def empty_storage_state() -> dict[str, Any]:
    return {"next_object_id": 1, "domains": {}, "branches": {}}


def encode_storage_state(state: dict[str, Any]) -> bytes:
    payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body = STATE_MAGIC + struct.pack("<II", STATE_SCHEMA_VERSION, len(payload)) + payload
    return body + hashlib.sha256(body).digest()


def decode_storage_state(data: bytes) -> dict[str, Any]:
    if len(data) < 16 or data[:8] != STATE_MAGIC:
        raise ModelError("corrupt_store", "magic")
    schema, length = struct.unpack_from("<II", data, 8)
    if schema != STATE_SCHEMA_VERSION:
        raise ModelError("unsupported_schema")
    if len(data) != 16 + length + 32:
        raise ModelError("corrupt_store", "length")
    body = data[: 16 + length]
    if hashlib.sha256(body).digest() != data[16 + length :]:
        raise ModelError("corrupt_store", "checksum")
    try:
        state = json.loads(data[16 : 16 + length].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ModelError("corrupt_store", str(exc)) from exc
    _validate_storage_state(state)
    return state


def _validate_storage_state(state: Any) -> None:
    if not isinstance(state, dict):
        raise ModelError("corrupt_store", "state object")
    if set(state.keys()) != {"next_object_id", "domains", "branches"}:
        raise ModelError("corrupt_store", "state keys")
    next_id = state["next_object_id"]
    if not _is_int(next_id) or not 1 <= next_id <= MASK64:
        raise ModelError("corrupt_store", "next id")
    domains = state["domains"]
    branches = state["branches"]
    if not isinstance(domains, dict) or not isinstance(branches, dict):
        raise ModelError("corrupt_store", "tables")
    if len(domains) > 3 or len(branches) > 4:
        raise ModelError("corrupt_store", "capacity")
    for domain_key, domain in domains.items():
        if not isinstance(domain, dict):
            raise ModelError("corrupt_store", "domain")
        _parse_canonical_id(domain_key, 0xFFFF, "corrupt_store", "domain key")
        if set(domain.keys()) != {"nonce"}:
            raise ModelError("corrupt_store", "domain fields")
        nonce = domain["nonce"]
        if not _is_int(nonce) or not 1 <= nonce <= MASK64:
            raise ModelError("corrupt_store", "nonce")
    seen_ids: set[int] = set()
    for branch_key, branch in branches.items():
        if not isinstance(branch, dict):
            raise ModelError("corrupt_store", "branch")
        _parse_canonical_id(branch_key, 0xFFFF, "corrupt_store", "branch key")
        if set(branch.keys()) != {"domain", "objects"}:
            raise ModelError("corrupt_store", "branch fields")
        branch_domain = branch["domain"]
        if (
            not _is_int(branch_domain)
            or not 1 <= branch_domain <= 0xFFFF
            or str(branch_domain) not in domains
        ):
            raise ModelError("corrupt_store", "branch domain")
        objects = branch["objects"]
        if not isinstance(objects, list) or len(objects) > 4:
            raise ModelError("corrupt_store", "objects")
        names: set[str] = set()
        for obj in objects:
            if not isinstance(obj, dict) or set(obj.keys()) != {"id", "name", "data", "tag"}:
                raise ModelError("corrupt_store", "object fields")
            if (
                not _is_int(obj["id"])
                or obj["id"] < 1
                or obj["id"] >= next_id
                or obj["id"] in seen_ids
            ):
                raise ModelError("corrupt_store", "object id")
            seen_ids.add(obj["id"])
            if not isinstance(obj["name"], str) or obj["name"] in names:
                raise ModelError("corrupt_store", "object name")
            names.add(obj["name"])
            _validate_object_name(obj["name"], "corrupt_store")
            _validate_object_data(obj["data"], "corrupt_store")
            if not _valid_tag(obj["tag"]):
                raise ModelError("corrupt_store", "object tag")


class StorageServiceModel:
    """Storage service model over BlockServiceModel."""

    def __init__(self, block: BlockServiceModel, master_key: bytes, state: dict[str, Any]) -> None:
        self.block = block
        self.master_key = bytes(master_key)
        self.state = state

    @classmethod
    def open(cls, disk: PowerDisk, master_key: bytes) -> "StorageServiceModel":
        block = BlockServiceModel.open(disk)
        if any(entry.entry_id == STATE_ENTRY_ID for entry in block.root.entries):
            state = decode_storage_state(block.read_entry(STATE_ENTRY_ID))
        else:
            state = empty_storage_state()
        return cls(block, master_key, state)

    def _commit(self, next_state: dict[str, Any]) -> None:
        encoded = encode_storage_state(next_state)
        self.block.publish_entry(STATE_ENTRY_ID, encoded)
        self.state = next_state

    def _branch(self, domain: int, branch: int) -> dict[str, Any]:
        record = self.state["branches"].get(str(branch))
        if record is None:
            raise ModelError("branch_not_found")
        if record["domain"] != domain:
            raise ModelError("domain_mismatch")
        return record

    def create_domain(self, domain: int) -> None:
        if domain <= 0 or domain > 0xFFFF:
            raise ModelError("invalid_argument")
        if str(domain) in self.state["domains"]:
            raise ModelError("domain_exists")
        if len(self.state["domains"]) >= 3:
            raise ModelError("domain_limit_reached")
        next_state = json.loads(json.dumps(self.state))
        next_state["domains"][str(domain)] = {"nonce": 1}
        self._commit(next_state)

    def create_branch(self, domain: int, branch: int) -> None:
        if branch <= 0 or branch > 0xFFFF:
            raise ModelError("invalid_argument")
        if str(domain) not in self.state["domains"]:
            raise ModelError("domain_not_found")
        if str(branch) in self.state["branches"]:
            raise ModelError("branch_exists")
        if len(self.state["branches"]) >= 4:
            raise ModelError("branch_limit_reached")
        next_state = json.loads(json.dumps(self.state))
        next_state["branches"][str(branch)] = {"domain": domain, "objects": []}
        self._commit(next_state)

    def put_object(self, domain: int, branch: int, name: bytes, data: bytes) -> int:
        if not 1 <= len(name) <= 16 or len(data) > MAX_OBJECT_BYTES:
            raise ModelError("invalid_argument")
        record = self._branch(domain, branch)
        encoded_name = base64.b64encode(name).decode("ascii")
        if any(obj["name"] == encoded_name for obj in record["objects"]):
            raise ModelError("object_name_exists")
        if len(record["objects"]) >= 4:
            raise ModelError("object_limit_reached")
        next_state = json.loads(json.dumps(self.state))
        next_record = next_state["branches"][str(branch)]
        object_id = next_state["next_object_id"]
        next_state["next_object_id"] = object_id + 1
        key = _domain_key(self.master_key, domain)
        next_record["objects"].append(
            {
                "id": object_id,
                "name": encoded_name,
                "data": base64.b64encode(data).decode("ascii"),
                "tag": _object_tag(key, domain, data),
            }
        )
        self._commit(next_state)
        return object_id

    def branch_object_count(self, domain: int, branch: int) -> int:
        return len(self._branch(domain, branch)["objects"])

    def object_id_by_name(self, domain: int, branch: int, name: bytes) -> int:
        encoded_name = base64.b64encode(name).decode("ascii")
        for obj in self._branch(domain, branch)["objects"]:
            if obj["name"] == encoded_name:
                return obj["id"]
        raise ModelError("object_not_found")

    def read_object(self, domain: int, branch: int, object_id: int) -> bytes:
        for obj in self._branch(domain, branch)["objects"]:
            if obj["id"] == object_id:
                data = _validate_object_data(obj["data"], "corrupt_store")
                if not _valid_tag(obj["tag"]):
                    raise ModelError("corrupt_store", "object tag")
                key = _domain_key(self.master_key, domain)
                expected = _object_tag(key, domain, data)
                if not hmac.compare_digest(obj["tag"], expected):
                    raise ModelError("decryption_failed")
                return data
        raise ModelError("object_not_found")

    def export_branch(self, domain: int, branch: int) -> bytes:
        record = self._branch(domain, branch)
        nonce = self.state["domains"][str(domain)]["nonce"]
        payload_obj = {
            "branch": branch,
            "objects": record["objects"],
        }
        payload = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        header = bytearray(28)
        header[0:8] = EXPORT_MAGIC
        struct.pack_into("<I", header, 8, EXPORT_SCHEMA_VERSION)
        struct.pack_into("<H", header, 12, domain)
        struct.pack_into("<H", header, 14, branch)
        struct.pack_into("<Q", header, 16, nonce)
        struct.pack_into("<I", header, 24, len(payload))
        body = bytes(header) + payload
        return body + hashlib.sha256(body).digest()

    @classmethod
    def restore_into_clean(
        cls, disk: PowerDisk, master_key: bytes, export: bytes, new_branch: int
    ) -> "StorageServiceModel":
        if new_branch <= 0 or new_branch > 0xFFFF:
            raise ModelError("invalid_argument")
        if len(export) < 60:
            raise ModelError("corrupt_export", "short")
        if export[:8] != EXPORT_MAGIC:
            raise ModelError("corrupt_export", "magic")
        schema = struct.unpack_from("<I", export, 8)[0]
        if schema != EXPORT_SCHEMA_VERSION:
            raise ModelError("unsupported_export_schema")
        domain = struct.unpack_from("<H", export, 12)[0]
        header_branch = struct.unpack_from("<H", export, 14)[0]
        nonce = struct.unpack_from("<Q", export, 16)[0]
        payload_len = struct.unpack_from("<I", export, 24)[0]
        if len(export) != 28 + payload_len + 32:
            raise ModelError("corrupt_export", "length")
        body = export[: 28 + payload_len]
        if hashlib.sha256(body).digest() != export[28 + payload_len :]:
            raise ModelError("corrupt_export", "checksum")
        if domain == 0 or header_branch == 0:
            raise ModelError("corrupt_export", "header")
        try:
            payload_obj = json.loads(export[28 : 28 + payload_len].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModelError("corrupt_export", str(exc)) from exc
        if not isinstance(payload_obj, dict) or set(payload_obj.keys()) != {
            "branch",
            "objects",
        }:
            raise ModelError("corrupt_export", "payload schema")
        if (
            not _is_int(payload_obj["branch"])
            or payload_obj["branch"] != header_branch
            or not 1 <= payload_obj["branch"] <= 0xFFFF
        ):
            raise ModelError("corrupt_export", "branch")
        objects = payload_obj["objects"]
        if not isinstance(objects, list) or len(objects) > 4:
            raise ModelError("corrupt_export", "objects")
        key = _domain_key(master_key, domain)
        seen_ids: set[int] = set()
        seen_names: set[str] = set()
        max_id = 0
        for obj in objects:
            if not isinstance(obj, dict) or set(obj.keys()) != {"id", "name", "data", "tag"}:
                raise ModelError("corrupt_export", "object fields")
            if (
                not _is_int(obj["id"])
                or obj["id"] < 1
                or obj["id"] >= MASK64
                or obj["id"] in seen_ids
            ):
                raise ModelError("corrupt_export", "object id")
            seen_ids.add(obj["id"])
            max_id = max(max_id, obj["id"])
            if not isinstance(obj["name"], str) or obj["name"] in seen_names:
                raise ModelError("corrupt_export", "object name")
            _validate_object_name(obj["name"], "corrupt_export")
            seen_names.add(obj["name"])
            data = _validate_object_data(obj["data"], "corrupt_export")
            if not _valid_tag(obj["tag"]):
                raise ModelError("corrupt_export", "object tag")
            expected = _object_tag(key, domain, data)
            if not hmac.compare_digest(obj["tag"], expected):
                raise ModelError("decryption_failed")
        block = BlockServiceModel.open(disk)
        if block.root.entries:
            raise ModelError("target_not_empty")
        state = empty_storage_state()
        state["next_object_id"] = max_id + 1
        state["domains"][str(domain)] = {"nonce": max(1, nonce)}
        state["branches"][str(new_branch)] = {"domain": domain, "objects": objects}
        encoded = encode_storage_state(state)
        block.publish_entry(STATE_ENTRY_ID, encoded)
        return cls(block, master_key, state)


# ---------------------------------------------------------------------------
# Software-only A/B update activation model (services/update is not integrated)
# ---------------------------------------------------------------------------

UPDATE_SECTORS = 20
UPDATE_IMAGE_SECTORS = 8
UPDATE_IMAGE_BYTES = UPDATE_IMAGE_SECTORS * SECTOR_SIZE
UPDATE_IMAGE_MAGIC = b"AUXIMG01"
UPDATE_IMAGE_SIGNATURE_OFFSET = UPDATE_IMAGE_BYTES - 32
UPDATE_SLOT_BASES = (0, UPDATE_IMAGE_SECTORS)
UPDATE_META_SECTORS = (16, 17)
UPDATE_META_MAGIC = b"AUXBOT01"
UPDATE_META_CHECKSUM_OFFSET = 448
UPDATE_META_VERSION = 1
UPDATE_SIGNING_KEY = b"auxos-recovery-test-signing-key-v1"
UPDATE_PENDING_NONE = 0xFF


def encode_update_image(version: int, schema: int, payload: bytes) -> bytes:
    if version <= 0 or len(payload) > UPDATE_IMAGE_SIGNATURE_OFFSET - 20:
        raise ModelError("invalid_argument")
    image = bytearray(UPDATE_IMAGE_BYTES)
    image[0:8] = UPDATE_IMAGE_MAGIC
    struct.pack_into("<I", image, 8, version)
    struct.pack_into("<I", image, 12, schema)
    struct.pack_into("<I", image, 16, len(payload))
    image[20 : 20 + len(payload)] = payload
    signature = hashlib.sha256(
        UPDATE_SIGNING_KEY + image[:UPDATE_IMAGE_SIGNATURE_OFFSET]
    ).digest()
    image[UPDATE_IMAGE_SIGNATURE_OFFSET:] = signature
    return bytes(image)


def decode_update_image(image: bytes) -> dict[str, Any]:
    if len(image) != UPDATE_IMAGE_BYTES or image[:8] != UPDATE_IMAGE_MAGIC:
        raise ModelError("corrupt_image", "magic")
    version, schema, payload_len = struct.unpack_from("<III", image, 8)
    if version == 0:
        raise ModelError("corrupt_image", "version")
    if payload_len > UPDATE_IMAGE_SIGNATURE_OFFSET - 20:
        raise ModelError("corrupt_image", "length")
    if any(image[20 + payload_len : UPDATE_IMAGE_SIGNATURE_OFFSET]):
        raise ModelError("corrupt_image", "padding")
    expected_signature = hashlib.sha256(
        UPDATE_SIGNING_KEY + image[:UPDATE_IMAGE_SIGNATURE_OFFSET]
    ).digest()
    if not hmac.compare_digest(image[UPDATE_IMAGE_SIGNATURE_OFFSET:], expected_signature):
        raise ModelError("invalid_signature")
    return {
        "version": version,
        "schema": schema,
        "payload": bytes(image[20 : 20 + payload_len]),
        "sha256": hashlib.sha256(image).digest(),
    }


def encode_update_meta(
    sequence: int, active: int, pending: int, hashes: tuple[bytes, bytes]
) -> bytes:
    if (
        sequence == 0
        or active not in (0, 1)
        or pending not in (0, 1, UPDATE_PENDING_NONE)
        or (pending != UPDATE_PENDING_NONE and pending == active)
        or len(hashes[0]) != 32
        or len(hashes[1]) != 32
    ):
        raise ModelError("invalid_argument")
    sector = bytearray(SECTOR_SIZE)
    sector[0:8] = UPDATE_META_MAGIC
    struct.pack_into("<I", sector, 8, UPDATE_META_VERSION)
    struct.pack_into("<Q", sector, 12, sequence)
    sector[20] = active
    sector[21] = pending
    sector[24:56] = hashes[0]
    sector[56:88] = hashes[1]
    sector[UPDATE_META_CHECKSUM_OFFSET : UPDATE_META_CHECKSUM_OFFSET + 32] = (
        hashlib.sha256(sector[:UPDATE_META_CHECKSUM_OFFSET]).digest()
    )
    return bytes(sector)


def decode_update_meta(sector: bytes) -> dict[str, Any]:
    if len(sector) != SECTOR_SIZE or sector[0:8] != UPDATE_META_MAGIC:
        raise ModelError("corrupt_metadata", "magic")
    if hashlib.sha256(sector[:UPDATE_META_CHECKSUM_OFFSET]).digest() != sector[
        UPDATE_META_CHECKSUM_OFFSET : UPDATE_META_CHECKSUM_OFFSET + 32
    ]:
        raise ModelError("corrupt_metadata", "checksum")
    if struct.unpack_from("<I", sector, 8)[0] != UPDATE_META_VERSION:
        raise ModelError("corrupt_metadata", "version")
    sequence = struct.unpack_from("<Q", sector, 12)[0]
    if sequence == 0:
        raise ModelError("corrupt_metadata", "sequence")
    active = sector[20]
    pending = sector[21]
    if active not in (0, 1) or pending not in (0, 1, UPDATE_PENDING_NONE):
        raise ModelError("corrupt_metadata", "slots")
    if pending != UPDATE_PENDING_NONE and pending == active:
        raise ModelError("corrupt_metadata", "pending equals active")
    if sector[22:24] != b"\x00\x00":
        raise ModelError("corrupt_metadata", "reserved")
    if any(sector[88:UPDATE_META_CHECKSUM_OFFSET]) or any(
        sector[UPDATE_META_CHECKSUM_OFFSET + 32 :]
    ):
        raise ModelError("corrupt_metadata", "reserved")
    return {
        "sequence": sequence,
        "active": active,
        "pending": pending,
        "hashes": (sector[24:56], sector[56:88]),
    }


def update_slot_image(disk: PowerDisk, slot: int) -> bytes:
    base = UPDATE_SLOT_BASES[slot]
    return b"".join(disk.read_sector(base + index) for index in range(UPDATE_IMAGE_SECTORS))


def _read_update_slot(disk: PowerDisk, slot: int) -> bytes:
    return update_slot_image(disk, slot)


def _write_update_slot(disk: PowerDisk, slot: int, image: bytes) -> None:
    base = UPDATE_SLOT_BASES[slot]
    for index in range(UPDATE_IMAGE_SECTORS):
        start = index * SECTOR_SIZE
        disk.write_sector(base + index, image[start : start + SECTOR_SIZE])


def _latest_meta(disk: PowerDisk) -> tuple[int, dict[str, Any]]:
    best_slot = -1
    best: dict[str, Any] | None = None
    any_magic = False
    for slot, sector_index in enumerate(UPDATE_META_SECTORS):
        sector = disk.read_sector(sector_index)
        if sector[0:8] != UPDATE_META_MAGIC:
            continue
        any_magic = True
        try:
            meta = decode_update_meta(sector)
        except ModelError:
            continue
        if best is None or meta["sequence"] > best["sequence"]:
            best = meta
            best_slot = slot
    if best is not None:
        return best_slot, best
    if any_magic:
        raise ModelError("corrupt_metadata", "no complete metadata slot")
    raise ModelError("unformatted")


def format_update_disk() -> PowerDisk:
    disk = PowerDisk(UPDATE_SECTORS)
    image = encode_update_image(1, 1, b"base-v1")
    _write_update_slot(disk, 0, image)
    hashes = (hashlib.sha256(image).digest(), hashlib.sha256(bytes(UPDATE_IMAGE_BYTES)).digest())
    meta_sector = encode_update_meta(1, 0, UPDATE_PENDING_NONE, hashes)
    disk.write_sector(UPDATE_META_SECTORS[0], meta_sector)
    disk.flush()
    return disk


@dataclass(frozen=True)
class BootedImage:
    slot: int
    version: int
    schema: int
    payload: bytes
    meta_sequence: int
    active: int
    pending: int
    booted_pending: bool


def _slot_bootable(disk: PowerDisk, slot: int, rollback_floor: int) -> dict[str, Any] | None:
    try:
        info = decode_update_image(_read_update_slot(disk, slot))
    except ModelError:
        return None
    if info["schema"] != 1 or info["version"] < rollback_floor:
        return None
    return info


def bootable_slots(disk: PowerDisk, rollback_floor: int = 1) -> list[int]:
    return [
        slot
        for slot in (0, 1)
        if _slot_bootable(disk, slot, rollback_floor) is not None
    ]


def boot_update(disk: PowerDisk, rollback_floor: int = 1) -> BootedImage:
    _, meta = _latest_meta(disk)
    slot_bytes = [_read_update_slot(disk, slot) for slot in (0, 1)]
    slot_info: list[dict[str, Any] | None] = []
    for slot in (0, 1):
        info = _slot_bootable(disk, slot, rollback_floor)
        if info is not None and info["sha256"] != meta["hashes"][slot]:
            info = None
        slot_info.append(info)
    candidates: list[tuple[int, bool]] = []
    active = meta["active"]
    pending = meta["pending"]
    if pending != UPDATE_PENDING_NONE:
        candidates.append((pending, True))
    candidates.append((active, False))
    other = 1 - active
    if pending == UPDATE_PENDING_NONE and other != active:
        candidates.append((other, False))
    for slot, from_pending in candidates:
        info = slot_info[slot]
        if info is not None:
            return BootedImage(
                slot=slot,
                version=info["version"],
                schema=info["schema"],
                payload=info["payload"],
                meta_sequence=meta["sequence"],
                active=active,
                pending=pending,
                booted_pending=from_pending,
            )
    raise ModelError("no_bootable_slot")


class UpdateMachine:
    """Software-only A/B update activation state machine."""

    def __init__(self, disk: PowerDisk, rollback_floor: int = 1) -> None:
        self.disk = disk
        self.rollback_floor = rollback_floor
        self.meta_slot, self.meta = _latest_meta(disk)

    @classmethod
    def open(cls, disk: PowerDisk, rollback_floor: int = 1) -> "UpdateMachine":
        return cls(disk, rollback_floor)

    def _write_meta(self, slot_index: int, meta: dict[str, Any]) -> None:
        sector = encode_update_meta(
            meta["sequence"], meta["active"], meta["pending"], meta["hashes"]
        )
        self.disk.write_sector(UPDATE_META_SECTORS[slot_index], sector)

    def _active_version(self) -> int:
        active = self.meta["active"]
        info = _slot_bootable(self.disk, active, self.rollback_floor)
        if info is None:
            image = _read_update_slot(self.disk, active)
            decoded = decode_update_image(image)
            if decoded["schema"] != 1:
                raise ModelError("unsupported_schema")
            if decoded["version"] < self.rollback_floor:
                raise ModelError("rollback_floor")
            raise ModelError("no_bootable_slot")
        return info["version"]

    def apply_update(
        self,
        version: int,
        schema: int,
        payload: bytes,
        *,
        signature_valid: bool = True,
        stale: bool = False,
    ) -> dict[str, Any]:
        if stale:
            raise ModelError("stale_metadata")
        if version < self.rollback_floor:
            raise ModelError("rollback_floor")
        if schema != 1:
            raise ModelError("unsupported_schema")
        if not signature_valid:
            raise ModelError("invalid_signature")
        if version <= self._active_version():
            raise ModelError("stale_version")
        image = encode_update_image(version, schema, payload)
        new_hash = hashlib.sha256(image).digest()
        active = self.meta["active"]
        inactive = 1 - active
        _write_update_slot(self.disk, inactive, image)
        self.disk.flush()
        hashes = list(self.meta["hashes"])
        hashes[inactive] = new_hash
        candidate = {
            "sequence": self.meta["sequence"] + 1,
            "active": active,
            "pending": inactive,
            "hashes": (hashes[0], hashes[1]),
        }
        candidate_slot = 1 - self.meta_slot
        self._write_meta(candidate_slot, candidate)
        self.disk.flush()
        confirm = {
            "sequence": self.meta["sequence"] + 2,
            "active": inactive,
            "pending": UPDATE_PENDING_NONE,
            "hashes": (hashes[0], hashes[1]),
        }
        self._write_meta(self.meta_slot, confirm)
        self.disk.flush()
        self.meta = confirm
        return dict(confirm)

    def confirm(self) -> dict[str, Any] | None:
        pending = self.meta["pending"]
        if pending == UPDATE_PENDING_NONE:
            return None
        if pending not in (0, 1) or pending == self.meta["active"]:
            raise ModelError("corrupt_metadata", "pending")
        confirm = {
            "sequence": self.meta["sequence"] + 1,
            "active": pending,
            "pending": UPDATE_PENDING_NONE,
            "hashes": self.meta["hashes"],
        }
        new_slot = 1 - self.meta_slot
        self._write_meta(new_slot, confirm)
        self.disk.flush()
        self.meta_slot = new_slot
        self.meta = confirm
        return dict(confirm)

    def rollback(self, target_slot: int) -> dict[str, Any]:
        if target_slot not in (0, 1):
            raise ModelError("invalid_argument")
        if target_slot == self.meta["active"]:
            raise ModelError("invalid_argument")
        image = _read_update_slot(self.disk, target_slot)
        if hashlib.sha256(image).digest() != self.meta["hashes"][target_slot]:
            raise ModelError("target_unbootable", "metadata hash mismatch")
        try:
            info = decode_update_image(image)
        except ModelError as exc:
            raise ModelError("target_unbootable", exc.code) from exc
        if info["schema"] != 1:
            raise ModelError("unsupported_schema")
        if info["version"] < self.rollback_floor:
            raise ModelError("rollback_floor")
        rolled = {
            "sequence": self.meta["sequence"] + 1,
            "active": target_slot,
            "pending": UPDATE_PENDING_NONE,
            "hashes": self.meta["hashes"],
        }
        new_slot = 1 - self.meta_slot
        self._write_meta(new_slot, rolled)
        self.disk.flush()
        self.meta_slot = new_slot
        self.meta = rolled
        return dict(rolled)
