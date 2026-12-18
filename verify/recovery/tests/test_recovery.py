"""Unit and end-to-end checks for the RECOVER verification harness."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
RECOVERY_DIR = HERE.parent
REPO_ROOT = RECOVERY_DIR.parents[1]
sys.path.insert(0, str(RECOVERY_DIR))

import drill  # noqa: E402
import model  # noqa: E402

DRILL = RECOVERY_DIR / "drill.py"


class BlockModelTests(unittest.TestCase):
    def test_crash_boundaries_and_torn_write_invariants(self) -> None:
        disk = model.format_block_disk()
        service = model.BlockServiceModel.open(disk)
        service.publish_entry(1, b"alpha")
        service.publish_entry(2, b"beta")
        durable = service.disk.durable_sectors()
        previous_sequence = service.root.sequence
        previous_snapshot = service.snapshot()
        next_snapshot = (
            previous_sequence + 1,
            ((1, b"alpha"), (2, b"beta"), (3, b"gamma")),
        )
        for boundary in (1, 2):
            for mode in model.CRASH_MODES:
                for torn in (False, True):
                    with self.subTest(boundary=boundary, mode=mode, torn=torn):
                        crash_disk = model.PowerDisk.from_durable(durable)
                        crash_service = model.BlockServiceModel.open(crash_disk)
                        crash_service.disk.arm(
                            model.CrashPlan(boundary, mode, torn),
                            model.SplitMix64(1000 + boundary * 17),
                        )
                        with self.assertRaises(model.PowerLoss):
                            crash_service.publish_entry(3, b"gamma")
                        recovered_disk = model.PowerDisk.from_durable(
                            crash_disk.durable_sectors()
                        )
                        recovered = model.BlockServiceModel.open(recovered_disk)
                        snapshot = recovered.snapshot()
                        self.assertIn(snapshot, (previous_snapshot, next_snapshot))
                        self.assertIn(recovered.root.sequence, (previous_sequence, previous_sequence + 1))
                        recovered.verify_media()
                        receipt = recovered.publish_entry(4, b"delta")
                        self.assertEqual(receipt["sequence"], recovered.root.sequence)
                        self.assertEqual(recovered.read_entry(4), b"delta")
                        self.assertEqual(recovered.read_entry(1), b"alpha")

    def test_block_corrupt_media_and_follow_up_commit(self) -> None:
        service = model.BlockServiceModel.open(model.format_block_disk())
        service.publish_entry(1, b"alpha")
        self.assertEqual(service.read_entry(1), b"alpha")
        corrupt = drill._modify_sector(service.disk, 0, drill._flip_byte(500))
        corrupt = drill._modify_sector(corrupt, 1, drill._flip_byte(500))
        with self.assertRaises(model.ModelError) as context:
            model.mount_block(corrupt)
        self.assertEqual(context.exception.code, "corrupt_media")


class StorageModelTests(unittest.TestCase):
    def test_export_restore_and_rejection_codes(self) -> None:
        store = model.StorageServiceModel.open(model.format_block_disk(), drill.MASTER_KEY)
        store.create_domain(1)
        store.create_branch(1, 10)
        first = store.put_object(1, 10, b"notes", b"durable notes")
        second = store.put_object(1, 10, b"empty", b"")
        export = store.export_branch(1, 10)
        restored = model.StorageServiceModel.restore_into_clean(
            model.format_block_disk(), drill.MASTER_KEY, export, 50
        )
        self.assertEqual(restored.object_id_by_name(1, 50, b"notes"), first)
        self.assertEqual(restored.object_id_by_name(1, 50, b"empty"), second)
        self.assertEqual(restored.read_object(1, 50, first), b"durable notes")
        with self.assertRaises(model.ModelError) as context:
            model.StorageServiceModel.restore_into_clean(
                model.format_block_disk(), drill.WRONG_KEY, export, 50
            )
        self.assertEqual(context.exception.code, "decryption_failed")
        corrupt = bytearray(export)
        corrupt[-1] ^= 0xFF
        with self.assertRaises(model.ModelError) as context:
            model.StorageServiceModel.restore_into_clean(
                model.format_block_disk(), drill.MASTER_KEY, bytes(corrupt), 50
            )
        self.assertEqual(context.exception.code, "corrupt_export")

    def test_malformed_storage_state_is_rejected_not_crashing(self) -> None:
        name = base64.b64encode(b"a").decode("ascii")
        data = base64.b64encode(b"alpha").decode("ascii")
        valid = {
            "next_object_id": 2,
            "domains": {"1": {"nonce": 1}},
            "branches": {
                "10": {
                    "domain": 1,
                    "objects": [
                        {
                            "id": 1,
                            "name": name,
                            "data": data,
                            "tag": "0" * 64,
                        }
                    ],
                }
            },
        }

        def open_raw(state: dict[str, object]) -> str:
            payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
            body = model.STATE_MAGIC + struct.pack("<II", 1, len(payload)) + payload
            record = body + hashlib.sha256(body).digest()
            disk = drill._publish_raw_state_record(record)
            with self.assertRaises(model.ModelError) as context:
                model.StorageServiceModel.open(disk, drill.MASTER_KEY)
            return context.exception.code

        for mutate in (
            lambda state: state["domains"]["1"].__setitem__("nonce", 0),
            lambda state: state["domains"]["1"].__setitem__("nonce", True),
            lambda state: state["branches"]["10"]["objects"][0].__setitem__(
                "name", "***not-base64***"
            ),
            lambda state: state["branches"]["10"]["objects"][0].__setitem__(
                "data", "***not-base64***"
            ),
            lambda state: state["branches"]["10"]["objects"][0].__setitem__(
                "tag", "not-a-valid-hex-tag"
            ),
            lambda state: state["branches"]["10"].__setitem__("domain", "1"),
            lambda state: state.__setitem__("next_object_id", 2**64),
        ):
            candidate = json.loads(json.dumps(valid))
            mutate(candidate)
            self.assertEqual(open_raw(candidate), "corrupt_store")

    def _crafted_export(
        self,
        payload_mutator: object = None,
        header_mutator: object = None,
    ) -> bytes:
        store = model.StorageServiceModel.open(
            model.format_block_disk(), drill.MASTER_KEY
        )
        store.create_domain(1)
        store.create_branch(1, 10)
        store.put_object(1, 10, b"a", b"alpha")
        export = store.export_branch(1, 10)
        payload_len = struct.unpack_from("<I", export, 24)[0]
        payload = json.loads(export[28 : 28 + payload_len])
        if payload_mutator is not None:
            payload_mutator(payload)
        raw_payload = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        header = bytearray(export[:24])
        if header_mutator is not None:
            header_mutator(header)
        header[24:28] = struct.pack("<I", len(raw_payload))
        body = bytes(header) + raw_payload
        return body + hashlib.sha256(body).digest()

    def test_malformed_export_is_rejected_not_crashing(self) -> None:
        oversized = base64.b64encode(
            b"x" * (model.MAX_OBJECT_BYTES + 1)
        ).decode("ascii")
        cases = (
            (
                lambda payload: payload.__setitem__("branch", 99),
                None,
            ),
            (
                lambda payload: payload["objects"][0].__setitem__("name", "***"),
                None,
            ),
            (
                lambda payload: payload["objects"][0].__setitem__("data", oversized),
                None,
            ),
            (
                lambda payload: payload["objects"][0].__setitem__(
                    "tag", "\u00e9" * 64
                ),
                None,
            ),
            (
                None,
                lambda header: header.__setitem__(slice(14, 16), b"\x00\x00"),
            ),
        )
        for payload_mutator, header_mutator in cases:
            export = self._crafted_export(payload_mutator, header_mutator)
            with self.assertRaises(model.ModelError) as context:
                model.StorageServiceModel.restore_into_clean(
                    model.format_block_disk(), drill.MASTER_KEY, export, 50
                )
            self.assertEqual(context.exception.code, "corrupt_export")

        wrong_tag = self._crafted_export(
            lambda payload: payload["objects"][0].__setitem__("tag", "0" * 64)
        )
        with self.assertRaises(model.ModelError) as context:
            model.StorageServiceModel.restore_into_clean(
                model.format_block_disk(), drill.MASTER_KEY, wrong_tag, 50
            )
        self.assertEqual(context.exception.code, "decryption_failed")


class UpdateModelTests(unittest.TestCase):
    def test_update_scenarios_are_deterministic_and_clean(self) -> None:
        first = drill.run_update_scenarios(500, 0x1234)
        second = drill.run_update_scenarios(500, 0x1234)
        self.assertEqual(first, second)
        self.assertEqual(first["scenarios"], 50)
        self.assertEqual(first["failures"], 0)
        self.assertEqual(first["lost_acknowledged_writes"], 0)
        self.assertEqual(first["partial_roots"], 0)
        self.assertEqual(first["unbootable_slot_pairs"], 0)
        self.assertEqual(first["post_recovery_commits"], first["scenarios"])
        self.assertGreater(first["previous_roots"], 0)
        self.assertGreater(first["next_roots"], 0)
        self.assertIn("before_flush:1", first["boundary_counts"])
        self.assertIn("during_flush:2", first["boundary_counts"])
        self.assertIn("after_flush:3", first["boundary_counts"])
        self.assertEqual(len(first["boundary_counts"]), 9)

    def test_update_rejections_never_activate(self) -> None:
        stats = drill.run_update_rejection_suite()
        self.assertEqual(stats["cases"], stats["rejected"])
        self.assertEqual(stats["activated"], 0)
        self.assertEqual(stats["failures"], [])

    def test_update_metadata_encoder_rejects_invalid_fields(self) -> None:
        hashes = (b"\x00" * 32, b"\x00" * 32)
        for args in (
            (0, 0, model.UPDATE_PENDING_NONE, hashes),
            (1, 0, 0, hashes),
            (1, 0, model.UPDATE_PENDING_NONE, (b"\x00" * 31, b"\x00" * 32)),
        ):
            with self.assertRaises(model.ModelError) as context:
                model.encode_update_meta(*args)
            self.assertEqual(context.exception.code, "invalid_argument")


class CorruptAndPhysicalTests(unittest.TestCase):
    def test_corruption_suite_is_explicit(self) -> None:
        stats = drill.run_corruption_suite()
        self.assertEqual(stats["failures"], [])
        self.assertEqual(stats["silent_mounts"], 0)
        self.assertEqual(stats["cases"], stats["explicit"])
        self.assertGreater(stats["fallback_complete"], 0)

    def test_physical_critical_cases_are_blocked(self) -> None:
        report = drill.physical_report()
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["physical_power_interruption"], "blocked")
        self.assertEqual(report["cases_total"], 8)
        self.assertEqual(report["cases_passed"], 0)
        self.assertEqual(report["cases_blocked"], 8)
        self.assertTrue(all(case["status"] == "blocked" for case in report["cases"]))
        marker = "\n".join(
            drill.format_markers(
                {
                    "seed": 1,
                    "scenarios_requested": 10,
                    "rust_harness": {},
                    "rust_drill": None,
                    "rust_regression": None,
                    "update_scenarios": {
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
                        "boundary_counts": {},
                    },
                    "corruption": {
                        "cases": 0,
                        "explicit": 0,
                        "silent_mounts": 0,
                        "fallback_complete": 0,
                        "failures": [],
                    },
                    "update_rejection": {
                        "cases": 0,
                        "rejected": 0,
                        "activated": 0,
                        "failures": [],
                    },
                    "physical": report,
                    "update_model": "software_only",
                    "services_update": "not_integrated",
                    "totals": {
                        "scenarios": 0,
                        "lost_acknowledged_writes": 0,
                        "partial_roots": 0,
                        "unbootable_slot_pairs": 0,
                        "internal_errors": 0,
                        "failures": 0,
                    },
                    "status": "incomplete_rust_skipped",
                    "transcript_sha256": "0" * 64,
                }
            )
        )
        self.assertIn("physical_power_interruption=blocked", marker)
        self.assertIn("physical_critical_cases_passed=0", marker)


class CliEndToEndTests(unittest.TestCase):
    def test_default_scenario_count_is_ten_thousand(self) -> None:
        self.assertEqual(drill.DEFAULT_SCENARIOS, 10_000)

    def test_invalid_cli_arguments_fail_closed(self) -> None:
        for args in (
            ["--scenarios", "100", "--seed", "-1"],
            ["--scenarios", "100", "--seed", str(1 << 64)],
            ["--scenarios", "0"],
            ["--scenarios", "-5"],
        ):
            completed = subprocess.run(
                [sys.executable, "-B", str(DRILL), *args],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(completed.returncode, 0, msg=completed.stderr)
            self.assertNotIn("RECOVER_DRILL status=pass", completed.stdout)
        with self.assertRaises(drill.DrillError):
            drill.run_drill(10, -1)
        with self.assertRaises(drill.DrillError):
            drill.run_drill(0, 1)

    def test_small_full_drill_passes_and_reports_blocked_physical(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-recovery-test-") as temp:
            report_path = Path(temp) / "report.json"
            completed = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(DRILL),
                    "--scenarios",
                    "100",
                    "--seed",
                    "0x1234",
                    "--report",
                    str(report_path),
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                completed.returncode,
                0,
                msg=completed.stdout + completed.stderr,
            )
            output = completed.stdout
            self.assertIn("RECOVER_RUST_DRILL status=pass scenarios=90", output)
            self.assertIn("RECOVER_RUST_REGRESSION status=pass tests=8", output)
            self.assertIn(
                "RECOVER_DRILL status=pass_seeded_software scenarios=100",
                output,
            )
            self.assertIn("lost_acknowledged_writes=0", output)
            self.assertIn("partial_roots=0", output)
            self.assertIn("unbootable_slot_pairs=0", output)
            self.assertIn("physical_power_interruption=blocked", output)
            self.assertIn("physical_critical_cases_passed=0", output)
            self.assertIn("physical_critical_cases_blocked=8", output)
            self.assertNotIn("physical_power_interruption=pass", output)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "pass_seeded_software")
            self.assertEqual(report["totals"]["scenarios"], 100)
            self.assertEqual(report["physical"]["cases_passed"], 0)
            self.assertEqual(report["physical"]["cases_blocked"], 8)
            self.assertEqual(report["rust_drill"]["partial_roots"], 0)
            self.assertEqual(report["update_scenarios"]["failures"], 0)


if __name__ == "__main__":
    unittest.main()
