#!/usr/bin/env python3
"""RECOVER seeded persistence, merge, export/restore, and A/B activation drill.

Runs 10,000 deterministic seeded interruption scenarios by default:

* 9,000 power-loss scenarios against the real Rust ``services/block``,
  ``services/storage``, and ``services/memory`` crates through
  ``rust_drill.rs`` compiled into a temporary offline Cargo package.
* 1,000 A/B activation/rollback interruption scenarios against the software
  update model in ``model.py``; the real ``services/update`` crate exists in the
  workspace but is not integrated into this seeded Rust drill, so the marker is
  explicitly ``update_model=software_only services_update=not_integrated``.

It also runs the existing Rust regression tests for block/storage/memory, an
explicit corrupt-media/rejection suite, and reports physical power-interruption
critical cases as BLOCKED (no physical hardware).
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any, Callable

from model import (
    BANK_SECTORS,
    BlockServiceModel,
    CRASH_MODES,
    CrashPlan,
    MANIFEST_SECTORS,
    MASK64,
    ModelError,
    PowerDisk,
    PowerLoss,
    ROOT_SECTORS,
    SCRATCH_SECTORS,
    STATE_ENTRY_ID,
    STATE_MAGIC,
    SECTOR_SIZE,
    SplitMix64,
    StorageServiceModel,
    UPDATE_META_SECTORS,
    UPDATE_PENDING_NONE,
    UPDATE_SLOT_BASES,
    UpdateMachine,
    boot_update,
    bootable_slots,
    decode_update_image,
    format_block_disk,
    format_update_disk,
    mount_block,
    update_slot_image,
)

DEFAULT_SCENARIOS = 10_000
DEFAULT_SEED = 0x5245_434F_5645_5231
MASTER_KEY = b"\x55" * 32
WRONG_KEY = b"\x99" * 32
REPO_ROOT = Path(__file__).resolve().parents[2]
RUST_SOURCE = Path(__file__).with_name("rust_drill.rs")

PHYSICAL_CASES: tuple[dict[str, str], ...] = (
    {
        "id": "PHYS-PWR-01",
        "title": "AC/battery loss during attached NVMe write-cache flush",
        "blocker": "no physical AuxOS target or relay-switched power-cut rig",
    },
    {
        "id": "PHYS-PWR-02",
        "title": "Power loss at storage data/manifest and root commit flushes",
        "blocker": "no physical NVMe device; software SimDisk only",
    },
    {
        "id": "PHYS-PWR-03",
        "title": "Power loss during storage merge/rename and recovery follow-up",
        "blocker": "no physical supervised block driver or device pass-through",
    },
    {
        "id": "PHYS-PWR-04",
        "title": "Power loss during multi-object memory backup/export restore",
        "blocker": "no physical storage hardware; software model only",
    },
    {
        "id": "PHYS-PWR-05",
        "title": "Power loss while staging, activating, and first-booting A/B slots",
        "blocker": "no physical boot firmware/board; services/update exists as software contracts but is not integrated into this physical drill",
    },
    {
        "id": "PHYS-PWR-06",
        "title": "Repeated hardware power-cut loop with media torn sector writes",
        "blocker": "no physical hardware power-cut loop or controller fault injection",
    },
    {
        "id": "PHYS-COR-01",
        "title": "Physical media bit rot on both root slots or update slot pair",
        "blocker": "no physical media fault-injection fixture",
    },
    {
        "id": "PHYS-ROLL-01",
        "title": "Hardware rollback/freshness enforcement across power interruption",
        "blocker": "no TPM/freshness counter or verified-boot hardware; UPDATE hardware/firmware integration absent",
    },
)


class DrillError(Exception):
    """Raised when the drill harness cannot complete."""


class DrillFailure(Exception):
    """An invariant violation in a seeded scenario."""

    def __init__(self, kind: str, message: str) -> None:
        self.kind = kind
        self.message = message
        super().__init__(f"{kind}: {message}")


def _mix_seed(base_seed: int, index: int) -> int:
    mask = (1 << 64) - 1
    return (
        base_seed
        ^ ((index * 0x9E3779B97F4A7C15) & mask)
        ^ 0xA5A5A5A5A5A5A5A5
    ) & mask


def _update_slot_info(disk: PowerDisk, slot: int, floor: int = 1) -> dict[str, Any] | None:
    try:
        info = decode_update_image(update_slot_image(disk, slot))
    except ModelError:
        return None
    if info["schema"] != 1 or info["version"] < floor:
        return None
    return info


def _run_update_forward(
    index: int, rng: SplitMix64, plan: CrashPlan, baseline_v2: bool
) -> dict[str, Any]:
    disk = format_update_disk()
    if baseline_v2:
        machine = UpdateMachine.open(disk, 1)
        machine.apply_update(2, 1, f"v2-{index}".encode())
    previous = boot_update(disk, 1)
    if previous.version != (2 if baseline_v2 else 1):
        raise DrillFailure("internal_errors", "update baseline boot version mismatch")
    next_version = previous.version + 1
    next_payload = f"slot-v{next_version}-{index}".encode()
    disk.arm(plan, rng.clone())
    machine = UpdateMachine.open(disk, 1)
    try:
        machine.apply_update(next_version, 1, next_payload)
    except PowerLoss:
        pass
    except ModelError as exc:
        raise DrillFailure(
            "internal_errors", f"unexpected forward update error {exc.code}"
        ) from exc
    else:
        raise DrillFailure("internal_errors", "forward update completed despite crash")
    recovered = PowerDisk.from_durable(disk.durable_sectors())
    if not bootable_slots(recovered, 1):
        raise DrillFailure("unbootable_slot_pairs", "no bootable update slot after crash")
    try:
        booted = boot_update(recovered, 1)
    except ModelError as exc:
        raise DrillFailure(
            "unbootable_slot_pairs", f"update boot failed after crash: {exc.code}"
        ) from exc
    matches_previous = (
        booted.version == previous.version and booted.payload == previous.payload
    )
    matches_next = booted.version == next_version and booted.payload == next_payload
    if not matches_previous and not matches_next:
        raise DrillFailure(
            "partial_roots",
            f"update booted unexpected version {booted.version} in scenario {index}",
        )
    previous_info = _update_slot_info(recovered, previous.slot, 1)
    if (
        previous_info is None
        or previous_info["version"] != previous.version
        or previous_info["payload"] != previous.payload
    ):
        raise DrillFailure(
            "lost_acknowledged_writes",
            f"acknowledged update slot lost in scenario {index}",
        )
    machine = UpdateMachine.open(recovered, 1)
    if machine.meta["pending"] != UPDATE_PENDING_NONE:
        machine.confirm()
    current = boot_update(recovered, 1)
    follow_version = current.version + 1
    follow_payload = f"follow-{index}".encode()
    machine.apply_update(follow_version, 1, follow_payload)
    after = boot_update(recovered, 1)
    if after.version != follow_version or after.payload != follow_payload:
        raise DrillFailure(
            "partial_roots", f"follow-up update incomplete in scenario {index}"
        )
    return {
        "previous": matches_previous,
        "next": matches_next,
        "acknowledged_checks": 1,
        "post_commits": 1,
    }


def _run_update_rollback(index: int, rng: SplitMix64, plan: CrashPlan) -> dict[str, Any]:
    disk = format_update_disk()
    machine = UpdateMachine.open(disk, 1)
    machine.apply_update(2, 1, f"v2-{index}".encode())
    previous = boot_update(disk, 1)
    if previous.version != 2:
        raise DrillFailure("internal_errors", "rollback baseline is not version 2")
    disk.arm(plan, rng.clone())
    machine = UpdateMachine.open(disk, 1)
    try:
        machine.rollback(0)
    except PowerLoss:
        pass
    except ModelError as exc:
        raise DrillFailure(
            "internal_errors", f"unexpected rollback error {exc.code}"
        ) from exc
    else:
        raise DrillFailure("internal_errors", "rollback completed despite crash")
    recovered = PowerDisk.from_durable(disk.durable_sectors())
    if not bootable_slots(recovered, 1):
        raise DrillFailure("unbootable_slot_pairs", "no bootable slot after rollback crash")
    try:
        booted = boot_update(recovered, 1)
    except ModelError as exc:
        raise DrillFailure(
            "unbootable_slot_pairs", f"rollback boot failed after crash: {exc.code}"
        ) from exc
    previous_payload = f"v2-{index}".encode()
    matches_previous = (
        booted.version == 2 and booted.payload == previous_payload
    )
    matches_next = booted.version == 1 and booted.payload == b"base-v1"
    if not matches_previous and not matches_next:
        raise DrillFailure(
            "partial_roots",
            f"rollback booted unexpected version {booted.version} in scenario {index}",
        )
    previous_info = _update_slot_info(recovered, previous.slot, 1)
    if (
        previous_info is None
        or previous_info["version"] != 2
        or previous_info["payload"] != previous_payload
    ):
        raise DrillFailure(
            "lost_acknowledged_writes",
            f"acknowledged update slot lost after rollback in scenario {index}",
        )
    machine = UpdateMachine.open(recovered, 1)
    if machine.meta["pending"] != UPDATE_PENDING_NONE:
        machine.confirm()
    follow_version = 3
    follow_payload = f"follow-{index}".encode()
    machine.apply_update(follow_version, 1, follow_payload)
    after = boot_update(recovered, 1)
    if after.version != follow_version or after.payload != follow_payload:
        raise DrillFailure(
            "partial_roots", f"rollback follow-up update incomplete in scenario {index}"
        )
    return {
        "previous": matches_previous,
        "next": matches_next,
        "acknowledged_checks": 1,
        "post_commits": 1,
    }


def run_update_scenarios(total: int, seed: int) -> dict[str, Any]:
    counters: dict[str, Any] = {
        "scenarios": 0,
        "forward_scenarios": 0,
        "rollback_scenarios": 0,
        "previous_roots": 0,
        "next_roots": 0,
        "lost_acknowledged_writes": 0,
        "partial_roots": 0,
        "unbootable_slot_pairs": 0,
        "acknowledged_write_checks": 0,
        "post_recovery_commits": 0,
        "internal_errors": 0,
        "failures": 0,
        "failure_samples": [],
        "boundary_counts": {},
    }
    boundary_counts: Counter[str] = Counter()
    for index in range(total):
        if index % 10 != 9:
            continue
        counters["scenarios"] += 1
        q = index // 10
        rng = SplitMix64(_mix_seed(seed, index))
        is_rollback = q % 5 == 4
        if is_rollback:
            r_index = q // 5
            plan = CrashPlan(
                1,
                CRASH_MODES[r_index % 3],
                ((r_index // 3) % 2) == 1,
            )
            counters["rollback_scenarios"] += 1
        else:
            f_index = q - q // 5
            combo = f_index % 18
            plan = CrashPlan(
                1 + combo % 3,
                CRASH_MODES[(combo // 3) % 3],
                ((combo // 9) % 2) == 1,
            )
            baseline_v2 = ((f_index // 18) % 2) == 1
            counters["forward_scenarios"] += 1
        boundary_counts[f"{plan.mode}:{plan.boundary}"] += 1
        try:
            if is_rollback:
                stats = _run_update_rollback(index, rng, plan)
            else:
                stats = _run_update_forward(index, rng, plan, baseline_v2)
        except DrillFailure as exc:
            counters[exc.kind] += 1
            counters["failures"] += 1
            if len(counters["failure_samples"]) < 5:
                counters["failure_samples"].append(exc.message)
            continue
        except ModelError as exc:
            counters["internal_errors"] += 1
            counters["failures"] += 1
            if len(counters["failure_samples"]) < 5:
                counters["failure_samples"].append(f"model error {exc.code}")
            continue
        if stats["previous"]:
            counters["previous_roots"] += 1
        if stats["next"]:
            counters["next_roots"] += 1
        counters["acknowledged_write_checks"] += stats["acknowledged_checks"]
        counters["post_recovery_commits"] += stats["post_commits"]
    counters["boundary_counts"] = dict(sorted(boundary_counts.items()))
    return counters


def _flip_byte(offset: int) -> Callable[[bytearray], None]:
    def mutate(buffer: bytearray) -> None:
        buffer[offset] ^= 0xFF

    return mutate


def _modify_sector(disk: PowerDisk, sector: int, mutate: Callable[[bytearray], None]) -> PowerDisk:
    sectors = disk.durable_sectors()
    buffer = bytearray(sectors[sector])
    mutate(buffer)
    sectors[sector] = bytes(buffer)
    return PowerDisk.from_durable(sectors)


def _raw_state_record(schema: int, payload: bytes, *, corrupt_checksum: bool = False) -> bytes:
    body = STATE_MAGIC + struct.pack("<II", schema, len(payload)) + payload
    record = bytearray(body + hashlib.sha256(body).digest())
    if corrupt_checksum:
        record[-1] ^= 0xFF
    return bytes(record)


def _publish_raw_state_record(record: bytes) -> PowerDisk:
    block = BlockServiceModel.open(format_block_disk())
    block.publish_entry(STATE_ENTRY_ID, record)
    return PowerDisk.from_durable(block.disk.durable_sectors())


def _storage_export_fixture() -> bytes:
    store = StorageServiceModel.open(format_block_disk(), MASTER_KEY)
    store.create_domain(1)
    store.create_branch(1, 10)
    store.put_object(1, 10, b"a", b"alpha")
    store.put_object(1, 10, b"b", b"beta")
    return store.export_branch(1, 10)


def _confirmed_v2_update_disk() -> PowerDisk:
    disk = format_update_disk()
    UpdateMachine.open(disk, 1).apply_update(2, 1, b"base-v2")
    return disk


def run_corruption_suite() -> dict[str, Any]:
    stats: dict[str, Any] = {
        "cases": 0,
        "explicit": 0,
        "silent_mounts": 0,
        "fallback_complete": 0,
        "failures": [],
    }

    def record_error(
        label: str, operation: Callable[[], Any], allowed_codes: set[str]
    ) -> None:
        stats["cases"] += 1
        try:
            operation()
        except ModelError as exc:
            if exc.code in allowed_codes:
                stats["explicit"] += 1
            else:
                stats["failures"].append(f"{label}: unexpected code {exc.code}")
        else:
            stats["silent_mounts"] += 1
            stats["failures"].append(f"{label}: invalid media accepted")

    def record_fallback(
        label: str, operation: Callable[[], Any], check: Callable[[Any], bool]
    ) -> None:
        stats["cases"] += 1
        try:
            result = operation()
        except ModelError as exc:
            stats["failures"].append(f"{label}: fallback failed with {exc.code}")
            return
        if check(result):
            stats["explicit"] += 1
            stats["fallback_complete"] += 1
        else:
            stats["silent_mounts"] += 1
            stats["failures"].append(f"{label}: mounted wrong state instead of fallback")

    base_block = BlockServiceModel.open(format_block_disk())
    base_block.publish_entry(1, b"alpha")
    base_block.publish_entry(2, b"beta")
    active_slot = base_block.root.bank
    active_bank_base = ROOT_SECTORS + active_slot * BANK_SECTORS
    prev_expected = (2, ((1, b"alpha"),))

    def root_snapshot(root: Any) -> tuple[int, tuple[tuple[int, bytes], ...]]:
        return root.sequence, tuple((entry.entry_id, entry.data) for entry in root.entries)

    corrupt_root = _modify_sector(base_block.disk, active_slot, _flip_byte(500))
    record_fallback(
        "block-active-root-header-corrupt-fallback",
        lambda: mount_block(corrupt_root),
        lambda root: root_snapshot(root) == prev_expected,
    )
    data_entry = next(entry for entry in base_block.root.entries if entry.entry_id == 2)
    data_sector = active_bank_base + MANIFEST_SECTORS + data_entry.offset_sectors
    corrupt_data = _modify_sector(base_block.disk, data_sector, _flip_byte(0))
    record_fallback(
        "block-active-data-corrupt-fallback",
        lambda: mount_block(corrupt_data),
        lambda root: root_snapshot(root) == prev_expected,
    )
    corrupt_manifest = _modify_sector(base_block.disk, active_bank_base, _flip_byte(0))
    record_fallback(
        "block-active-manifest-corrupt-fallback",
        lambda: mount_block(corrupt_manifest),
        lambda root: root_snapshot(root) == prev_expected,
    )
    both_roots = base_block.disk.durable_sectors()
    for slot in (0, 1):
        buffer = bytearray(both_roots[slot])
        buffer[500] ^= 0xFF
        both_roots[slot] = bytes(buffer)
    record_error(
        "block-both-roots-corrupt-explicit",
        lambda: mount_block(PowerDisk.from_durable(both_roots)),
        {"corrupt_media"},
    )
    record_error(
        "block-unformatted-explicit",
        lambda: mount_block(PowerDisk(SCRATCH_SECTORS)),
        {"unformatted"},
    )
    erased_roots = base_block.disk.durable_sectors()
    for slot in (0, 1):
        erased_roots[slot] = bytes(SECTOR_SIZE)
    record_error(
        "block-erased-roots-unformatted-explicit",
        lambda: mount_block(PowerDisk.from_durable(erased_roots)),
        {"unformatted"},
    )

    record_error(
        "storage-state-magic-corrupt",
        lambda: StorageServiceModel.open(
            _publish_raw_state_record(b"garbage-not-a-state"), MASTER_KEY
        ),
        {"corrupt_store"},
    )
    record_error(
        "storage-state-schema-unknown",
        lambda: StorageServiceModel.open(
            _publish_raw_state_record(_raw_state_record(2, b"{}")), MASTER_KEY
        ),
        {"unsupported_schema"},
    )
    record_error(
        "storage-state-checksum-corrupt",
        lambda: StorageServiceModel.open(
            _publish_raw_state_record(
                _raw_state_record(1, b"{}", corrupt_checksum=True)
            ),
            MASTER_KEY,
        ),
        {"corrupt_store"},
    )

    export = _storage_export_fixture()
    checksum_export = bytearray(export)
    checksum_export[-1] ^= 0xFF
    record_error(
        "storage-export-checksum-corrupt",
        lambda: StorageServiceModel.restore_into_clean(
            format_block_disk(), MASTER_KEY, bytes(checksum_export), 50
        ),
        {"corrupt_export"},
    )
    magic_export = bytearray(export)
    magic_export[0] ^= 0xFF
    record_error(
        "storage-export-magic-corrupt",
        lambda: StorageServiceModel.restore_into_clean(
            format_block_disk(), MASTER_KEY, bytes(magic_export), 50
        ),
        {"corrupt_export"},
    )
    schema_export = bytearray(export)
    schema_export[8:12] = struct.pack("<I", 2)
    record_error(
        "storage-export-schema-unknown",
        lambda: StorageServiceModel.restore_into_clean(
            format_block_disk(), MASTER_KEY, bytes(schema_export), 50
        ),
        {"unsupported_export_schema"},
    )
    record_error(
        "storage-export-truncated",
        lambda: StorageServiceModel.restore_into_clean(
            format_block_disk(), MASTER_KEY, export[:-1], 50
        ),
        {"corrupt_export"},
    )

    def restore_wrong_key() -> None:
        target = format_block_disk()
        before = target.durable_sectors()
        try:
            StorageServiceModel.restore_into_clean(target, WRONG_KEY, export, 50)
        except ModelError:
            if target.durable_sectors() != before:
                raise ModelError("target_mutated")
            raise

    record_error(
        "storage-export-wrong-key",
        restore_wrong_key,
        {"decryption_failed"},
    )

    def restore_nonempty_target() -> None:
        restored = StorageServiceModel.restore_into_clean(
            format_block_disk(), MASTER_KEY, export, 50
        )
        target = PowerDisk.from_durable(restored.block.disk.durable_sectors())
        StorageServiceModel.restore_into_clean(target, MASTER_KEY, export, 51)

    record_error(
        "storage-restore-target-not-empty",
        restore_nonempty_target,
        {"target_not_empty"},
    )

    update_base = format_update_disk()
    both_images = update_base.durable_sectors()
    for slot in (0, 1):
        base = UPDATE_SLOT_BASES[slot]
        buffer = bytearray(both_images[base])
        buffer[0] ^= 0xFF
        both_images[base] = bytes(buffer)
    record_error(
        "update-both-images-corrupt-explicit",
        lambda: boot_update(PowerDisk.from_durable(both_images), 1),
        {"no_bootable_slot"},
    )
    v2_disk = _confirmed_v2_update_disk()
    both_meta = v2_disk.durable_sectors()
    for sector in UPDATE_META_SECTORS:
        buffer = bytearray(both_meta[sector])
        buffer[460] ^= 0xFF
        both_meta[sector] = bytes(buffer)
    record_error(
        "update-both-metadata-corrupt-explicit",
        lambda: boot_update(PowerDisk.from_durable(both_meta), 1),
        {"corrupt_metadata"},
    )
    corrupt_latest_meta = _modify_sector(
        v2_disk, UPDATE_META_SECTORS[0], _flip_byte(460)
    )
    record_fallback(
        "update-one-metadata-corrupt-fallback",
        lambda: boot_update(corrupt_latest_meta, 1),
        lambda booted: booted.version == 2 and booted.payload == b"base-v2",
    )
    active_image_sector = UPDATE_SLOT_BASES[1]
    corrupt_active_image = _modify_sector(
        v2_disk, active_image_sector, _flip_byte(0)
    )
    record_fallback(
        "update-active-image-corrupt-fallback",
        lambda: boot_update(corrupt_active_image, 1),
        lambda booted: booted.version == 1 and booted.payload == b"base-v1",
    )
    return stats


def run_update_rejection_suite() -> dict[str, Any]:
    stats: dict[str, Any] = {
        "cases": 0,
        "rejected": 0,
        "activated": 0,
        "failures": [],
    }

    def record_rejection(
        label: str,
        disk: PowerDisk,
        operation: Callable[[PowerDisk], Any],
        expected_code: str,
    ) -> None:
        stats["cases"] += 1
        before = disk.durable_sectors()
        try:
            operation(disk)
        except ModelError as exc:
            if exc.code != expected_code:
                stats["failures"].append(f"{label}: unexpected code {exc.code}")
                return
            if disk.durable_sectors() != before:
                stats["activated"] += 1
                stats["failures"].append(f"{label}: rejected update modified media")
                return
            stats["rejected"] += 1
        else:
            stats["activated"] += 1
            stats["failures"].append(f"{label}: rejected update was activated")

    fresh = format_update_disk()
    record_rejection(
        "reject-bad-signature",
        fresh,
        lambda disk: UpdateMachine.open(disk, 1).apply_update(
            3, 1, b"bad-sig", signature_valid=False
        ),
        "invalid_signature",
    )
    record_rejection(
        "reject-unsupported-schema",
        fresh,
        lambda disk: UpdateMachine.open(disk, 1).apply_update(3, 2, b"schema"),
        "unsupported_schema",
    )
    record_rejection(
        "reject-stale-metadata",
        fresh,
        lambda disk: UpdateMachine.open(disk, 1).apply_update(
            3, 1, b"stale", stale=True
        ),
        "stale_metadata",
    )
    v2 = _confirmed_v2_update_disk()
    record_rejection(
        "reject-stale-version",
        v2,
        lambda disk: UpdateMachine.open(disk, 1).apply_update(2, 1, b"same"),
        "stale_version",
    )
    record_rejection(
        "reject-rollback-below-floor",
        v2,
        lambda disk: UpdateMachine.open(disk, 2).rollback(0),
        "rollback_floor",
    )
    record_rejection(
        "reject-version-below-floor",
        v2,
        lambda disk: UpdateMachine.open(disk, 2).apply_update(1, 1, b"old"),
        "rollback_floor",
    )
    return stats


def run_rust_drill(total: int, seed: int) -> dict[str, Any]:
    if not RUST_SOURCE.is_file():
        raise DrillError(f"missing Rust drill source: {RUST_SOURCE}")
    repo = REPO_ROOT.as_posix()
    with tempfile.TemporaryDirectory(prefix="auxos-recovery-rust-") as temp:
        root = Path(temp)
        (root / "src").mkdir()
        shutil.copyfile(RUST_SOURCE, root / "src" / "main.rs")
        manifest = f"""[package]
name = "auxos-recovery-rust-drill"
version = "0.1.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
auxos-block-service = {{ path = "{repo}/services/block" }}
auxos-storage-service = {{ path = "{repo}/services/storage" }}
auxos-memory-service = {{ path = "{repo}/services/memory" }}
"""
        (root / "Cargo.toml").write_text(manifest, encoding="utf-8")
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(root / "target")
        command = [
            "cargo",
            "+stable",
            "run",
            "--offline",
            "--quiet",
            "--manifest-path",
            str(root / "Cargo.toml"),
            "--",
            "--total",
            str(total),
            "--seed",
            str(seed),
        ]
        completed = subprocess.run(
            command,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            raise DrillError(
                "Rust drill failed:\n"
                + completed.stderr[-4000:]
                + "\n"
                + completed.stdout[-2000:]
            )
        marker = None
        for line in completed.stdout.splitlines():
            if line.startswith("RECOVER_RUST_RESULT "):
                marker = line[len("RECOVER_RUST_RESULT ") :]
        if marker is None:
            raise DrillError(
                "Rust drill produced no RECOVER_RUST_RESULT marker:\n"
                + completed.stdout[-2000:]
            )
        try:
            result = json.loads(marker)
        except json.JSONDecodeError as exc:
            raise DrillError(f"invalid Rust drill result JSON: {exc}") from exc
        return result


def run_rust_regression_tests() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="auxos-recovery-tests-") as temp:
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = temp
        command = [
            "cargo",
            "+stable",
            "test",
            "-p",
            "auxos-block-service",
            "-p",
            "auxos-storage-service",
            "-p",
            "auxos-memory-service",
            "--offline",
            "--locked",
            "--",
            "--nocapture",
        ]
        completed = subprocess.run(
            command,
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        output = completed.stdout + "\n" + completed.stderr
        if completed.returncode != 0:
            raise DrillError(
                "Rust regression tests failed:\n" + output[-6000:]
            )
        markers = {
            "block": "BLOCK_RECOVERY_DRILL status=pass" in output,
            "storage": "STORE_DRILL status=pass" in output,
            "memory": "MEM_DRILL status=pass" in output,
        }
        passed = 0
        for match in re.finditer(
            r"test result: ok\. (\d+) passed; 0 failed;", output
        ):
            passed += int(match.group(1))
        if not all(markers.values()) or passed < 8:
            raise DrillError(
                f"Rust regression marker/test count mismatch: markers={markers} "
                f"passed={passed}\n{output[-4000:]}"
            )
        return {
            "status": "pass",
            "tests_passed": passed,
            "markers": markers,
        }


def physical_report() -> dict[str, Any]:
    cases = [
        {"id": case["id"], "title": case["title"], "status": "blocked", "blocker": case["blocker"]}
        for case in PHYSICAL_CASES
    ]
    return {
        "status": "blocked",
        "physical_power_interruption": "blocked",
        "causes": [
            "no physical AuxOS target hardware in this environment",
            "no supervised native NVMe/block driver, only virtual SimDisk and models",
            "services/update is not integrated into this drill, and physical verified boot/A/B bootloader activation are absent",
            "no TPM/freshness counter or rollback hardware",
            "no relay-switched power-cut or media fault-injection rig",
        ],
        "cases": cases,
        "cases_total": len(cases),
        "cases_passed": 0,
        "cases_blocked": len(cases),
    }


def _aggregate(report: dict[str, Any]) -> dict[str, int]:
    rust = report["rust_drill"]
    update = report["update_scenarios"]
    corrupt = report["corruption"]
    rejection = report["update_rejection"]
    if rust is None:
        return {
            "scenarios": update["scenarios"],
            "lost_acknowledged_writes": update["lost_acknowledged_writes"],
            "partial_roots": update["partial_roots"],
            "unbootable_slot_pairs": update["unbootable_slot_pairs"],
            "internal_errors": update["internal_errors"],
            "failures": (
                update["failures"]
                + len(corrupt["failures"])
                + len(rejection["failures"])
            ),
        }
    return {
        "scenarios": rust["scenarios"] + update["scenarios"],
        "lost_acknowledged_writes": rust["lost_acknowledged_writes"]
        + update["lost_acknowledged_writes"],
        "partial_roots": rust["partial_roots"] + update["partial_roots"],
        "unbootable_slot_pairs": rust["unbootable_slot_pairs"]
        + update["unbootable_slot_pairs"],
        "internal_errors": rust["internal_errors"] + update["internal_errors"],
        "failures": (
            rust["failures"]
            + update["failures"]
            + len(corrupt["failures"])
            + len(rejection["failures"])
        ),
    }


def _transcript_digest(report: dict[str, Any]) -> str:
    payload = {
        key: report[key]
        for key in (
            "seed",
            "scenarios_requested",
            "rust_drill",
            "rust_regression",
            "update_scenarios",
            "corruption",
            "update_rejection",
            "physical",
            "totals",
            "rust_harness",
        )
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def run_drill(
    total: int,
    seed: int,
    *,
    skip_rust: bool = False,
    run_regression: bool = True,
) -> dict[str, Any]:
    if total <= 0:
        raise DrillError("scenario count must be positive")
    if not 0 <= seed <= MASK64:
        raise DrillError("seed must fit in an unsigned 64-bit integer")
    report: dict[str, Any] = {
        "seed": seed,
        "scenarios_requested": total,
        "rust_harness": {
            "source": "verify/recovery/rust_drill.rs",
            "services": ["services/block", "services/storage", "services/memory"],
            "services_update": "not_integrated",
        },
        "rust_drill": None,
        "rust_regression": None,
        "update_scenarios": run_update_scenarios(total, seed),
        "corruption": run_corruption_suite(),
        "update_rejection": run_update_rejection_suite(),
        "physical": physical_report(),
        "update_model": "software_only",
        "services_update": "not_integrated",
    }
    if not skip_rust:
        report["rust_drill"] = run_rust_drill(total, seed)
        if run_regression:
            report["rust_regression"] = run_rust_regression_tests()
    totals = _aggregate(report)
    report["totals"] = totals
    full = (
        report["rust_drill"] is not None
        and report["rust_regression"] is not None
        and totals["failures"] == 0
        and totals["scenarios"] == total
    )
    if totals["failures"] != 0:
        report["status"] = "fail"
    elif full:
        report["status"] = "pass_seeded_software"
    else:
        report["status"] = "incomplete_rust_skipped" if skip_rust else "incomplete"
    report["transcript_sha256"] = _transcript_digest(report)
    return report


def format_markers(report: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    rust = report["rust_drill"]
    update = report["update_scenarios"]
    corrupt = report["corruption"]
    rejection = report["update_rejection"]
    physical = report["physical"]
    regression = report["rust_regression"]
    totals = report["totals"]
    if rust is not None:
        rust_status = "pass" if rust["failures"] == 0 else "fail"
        lines.append(
            "RECOVER_RUST_DRILL "
            f"status={rust_status} scenarios={rust['scenarios']} "
            f"block_scenarios={rust['block_scenarios']} "
            f"storage_scenarios={rust['storage_scenarios']} "
            f"memory_scenarios={rust['memory_scenarios']} "
            f"previous_roots={rust['previous_roots']} next_roots={rust['next_roots']} "
            f"lost_acknowledged_writes={rust['lost_acknowledged_writes']} "
            f"partial_roots={rust['partial_roots']} "
            f"unbootable_slot_pairs={rust['unbootable_slot_pairs']} "
            f"acknowledged_write_checks={rust['acknowledged_write_checks']} "
            f"post_recovery_commits={rust['post_recovery_commits']}"
        )
    else:
        lines.append("RECOVER_RUST_DRILL status=skipped reason=skip_rust")
    if regression is not None:
        markers = regression["markers"]
        lines.append(
            "RECOVER_RUST_REGRESSION "
            f"status={regression['status']} tests={regression['tests_passed']} "
            f"block={'pass' if markers['block'] else 'fail'} "
            f"storage={'pass' if markers['storage'] else 'fail'} "
            f"memory={'pass' if markers['memory'] else 'fail'} update=not_integrated"
        )
    else:
        lines.append("RECOVER_RUST_REGRESSION status=skipped")
    corrupt_ok = not corrupt["failures"] and corrupt["silent_mounts"] == 0
    lines.append(
        "RECOVER_CORRUPT_MEDIA "
        f"status={'pass' if corrupt_ok else 'fail'} "
        f"cases={corrupt['cases']} explicit={corrupt['explicit']} "
        f"silent_mounts={corrupt['silent_mounts']} "
        f"fallback_complete={corrupt['fallback_complete']} "
        f"failures={len(corrupt['failures'])}"
    )
    rejection_ok = not rejection["failures"] and rejection["activated"] == 0
    lines.append(
        "RECOVER_UPDATE_REJECTION "
        f"status={'pass' if rejection_ok else 'fail'} "
        f"cases={rejection['cases']} rejected={rejection['rejected']} "
        f"activated={rejection['activated']} failures={len(rejection['failures'])}"
    )
    lines.append(
        "RECOVER_PHYSICAL status=blocked physical_power_interruption=blocked "
        f"cases={physical['cases_total']} passed={physical['cases_passed']} "
        f"blocked={physical['cases_blocked']} reason=no_physical_hardware"
    )
    boundary_keys = set(update["boundary_counts"])
    if rust is not None:
        boundary_keys.update(rust.get("boundary_counts", {}).keys())
    lines.append(
        "RECOVER_DRILL "
        f"status={report['status']} "
        f"scenarios={totals['scenarios']} seed={report['seed']} "
        f"rust_scenarios={rust['scenarios'] if rust else 0} "
        f"update_model_scenarios={update['scenarios']} "
        f"categories=block:{rust['block_scenarios'] if rust else 0},"
        f"storage:{rust['storage_scenarios'] if rust else 0},"
        f"memory:{rust['memory_scenarios'] if rust else 0},"
        f"update_ab:{update['scenarios']} "
        f"flush_boundaries=2 activation_boundaries=3 "
        f"crash_modes=before_flush,during_flush,after_flush "
        f"boundary_combinations_covered={len(boundary_keys)} "
        f"lost_acknowledged_writes={totals['lost_acknowledged_writes']} "
        f"partial_roots={totals['partial_roots']} "
        f"unbootable_slot_pairs={totals['unbootable_slot_pairs']} "
        f"acknowledged_write_checks={update['acknowledged_write_checks'] + (rust['acknowledged_write_checks'] if rust else 0)} "
        f"post_recovery_commits={update['post_recovery_commits'] + (rust['post_recovery_commits'] if rust else 0)} "
        f"corrupt_media_cases={corrupt['cases']} corrupt_media_explicit={1 if not corrupt['failures'] and corrupt['silent_mounts'] == 0 else 0} "
        f"corrupt_media_silent_mounts={corrupt['silent_mounts']} "
        f"rejected_updates={rejection['rejected']} rejected_updates_activated={rejection['activated']} "
        f"rust_regression_tests={regression['tests_passed'] if regression else 0} "
        f"update_model={report['update_model']} services_update={report['services_update']} "
        f"physical_power_interruption=blocked "
        f"physical_critical_cases={physical['cases_total']} "
        f"physical_critical_cases_passed={physical['cases_passed']} "
        f"physical_critical_cases_blocked={physical['cases_blocked']} "
        f"transcript_sha256={report['transcript_sha256']}"
    )
    return lines


def _positive_scenarios(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("scenarios must be a positive integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("scenarios must be a positive integer")
    return parsed


def _u64_seed(value: str) -> int:
    try:
        parsed = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("seed must be an integer") from exc
    if not 0 <= parsed <= MASK64:
        raise argparse.ArgumentTypeError("seed must fit in an unsigned 64-bit integer")
    return parsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scenarios",
        type=_positive_scenarios,
        default=DEFAULT_SCENARIOS,
        help="total seeded scenarios across Rust and Python update model",
    )
    parser.add_argument(
        "--seed",
        type=_u64_seed,
        default=DEFAULT_SEED,
        help="base seed (decimal or 0x hex)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="optional JSON report path (use a temp directory)",
    )
    parser.add_argument(
        "--skip-rust",
        action="store_true",
        help="skip Rust harness and regression tests (debug only)",
    )
    args = parser.parse_args(argv)
    try:
        report = run_drill(
            args.scenarios,
            args.seed,
            skip_rust=args.skip_rust,
            run_regression=not args.skip_rust,
        )
    except DrillError as exc:
        print(f"RECOVER_DRILL status=fail error={exc}", file=sys.stderr)
        return 1
    for line in format_markers(report):
        print(line)
    if args.report is not None:
        args.report.write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
    if report["status"] == "fail":
        for line in report["update_scenarios"].get("failure_samples", []):
            print(f"update failure sample: {line}", file=sys.stderr)
        for line in report["corruption"].get("failures", []):
            print(f"corrupt failure: {line}", file=sys.stderr)
        for line in report["update_rejection"].get("failures", []):
            print(f"rejection failure: {line}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
