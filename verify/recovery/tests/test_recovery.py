"""Unit and end-to-end checks for the RECOVER verification harness."""

from __future__ import annotations

import json
from pathlib import Path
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
                    "services_update": "absent",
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
