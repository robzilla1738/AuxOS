"""Unit and self-tests for the AuxOS Gate G0 integration harness.

These tests exercise the deterministic report/matrix logic, the physical METAL evidence
ingestion contract, and small real subprocess/git fixtures. Synthetic dictionaries in this
file are explicitly test fixtures used to exercise the report logic; they are not real gate
evidence and never claim a physical board or 100-boot run.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
G0_DIR = HERE.parent
REPO_ROOT = G0_DIR.parents[1]
RUN_G0 = G0_DIR / "run_g0.py"
sys.path.insert(0, str(G0_DIR))

import gate  # noqa: E402


def fixture_artifacts() -> dict:
    return {
        "image": {
            "prod_loader_sha256": "a" * 64,
            "prod_kernel_sha256": "b" * 64,
            "prod_kernel_loaded_sha256": "c" * 64,
            "surface_user_elf_sha256": "d" * 64,
        },
        "build_recipe": {
            "pins_sha256": "e" * 64,
            "rune_tree_sha256": "f" * 64,
            "commands": ["fixture command"],
        },
        "model": {
            "authority_model": "auxos-authority-v1",
            "corpus_digest_fnv1a64": gate.MODEL_CORPUS_DIGEST_REQUIRED,
        },
        "seeds": {
            "seed_start": 1,
            "seed_count": 10_000,
            "steps_per_history": 64,
        },
        "host_fixture": {
            "semantic_tree_sha256": "1" * 64,
            "keyboard_script_sha256": "2" * 64,
        },
        "boot_trace": {
            "first_boot_sha256": "3" * 64,
            "trace_files": ["boots/boot-001.auxos.log"],
        },
    }


def fixture_checks(
    *,
    task: str = gate.PASS,
    block: str = gate.PASS,
    full: str = gate.INCOMPLETE,
    surface: str = gate.PASS,
    cold: str = gate.INCOMPLETE,
    model: str = gate.PASS,
    physical: str = gate.BLOCKED,
    evidence: str = gate.PASS,
) -> dict:
    statuses = {
        "release0_task_contract": task,
        "release0_block_service": block,
        "release0_full_suite": full,
        "surface_grant_demo": surface,
        "cold_vm_boots": cold,
        "model_histories_10000": model,
        "physical_metal_serial": physical,
        "gate0_evidence_bundle": evidence,
    }
    return {
        check_id: gate.make_row(check_id, status, f"fixture {check_id} {status}")
        for check_id, status in statuses.items()
    }


def fixture_report(
    checks: dict,
    *,
    boot_counts: dict | None = None,
    model_counts: dict | None = None,
    artifacts: dict | None = None,
) -> dict:
    boot_counts = boot_counts or {
        "requested": 2,
        "tested": 2,
        "passed": 2,
        "required": 100,
        "deterministic": True,
    }
    model_counts = model_counts or {
        "histories_tested": 10_000,
        "models_tested": 2,
        "disagreements": 0,
        "digest": gate.MODEL_CORPUS_DIGEST_REQUIRED,
    }
    return gate.assemble_gate_report(
        checks,
        boot_counts=boot_counts,
        model_counts=model_counts,
        command=["python3", "-B", "verify/g0/run_g0.py", "--cold-boots", "2"],
        revision="0" * 40,
        dirty_inputs=[],
        environment="qemu-emulated-x86_64 (fixture)",
        artifacts=fixture_artifacts() if artifacts is None else artifacts,
        logs=[],
    )


def valid_surface_evidence() -> dict:
    crate_counts = {crate: 1 for crate in gate.REQUIRED_RUNTIME_CRATES}
    return {
        "host_semantic_fixture": {
            "semantic_tree_sha256": "4" * 64,
            "keyboard_script_sha256": "5" * 64,
        },
        "snapshots_matched": 5,
        "steps_matched": 9,
        "granted_frame_sha256": "6" * 64,
        "revoked_frame_sha256": "7" * 64,
        "display": {"status": "pass", "frames": "10"},
        "input": {"status": "pass", "events": "9", "revoke": "1", "hardware": "1"},
        "policy": {
            "status": "pass",
            "protected_untrusted_overlap": "0",
            "synthetic_approval": "rejected",
        },
        "revoke": {
            "status": "pass",
            "document_grant": "REVOKED",
            "reads_denied": "1",
            "outcome": "AccessDenied",
            "unrelated_counter_responsive": "1",
        },
        "runtime": {
            "status": "pass",
            "unprivileged": "1",
            "host_drawing_service": "0",
            "native_rune_cpu": "1",
        },
        "kernel_line": (
            "AUXOS_SURFACE_KERNEL status=pass inspector_pid=4 peer_pid=5 "
            "entry=0x40000000 stack_pages=512 peer_exit=0 inspector_exit=0 "
            "preemptions=observed frame_leak=0"
        ),
        "peer_lines_after_revoke": ["AUXOS_SURFACE_PEER status=done"],
        "symbol_audit": {
            "defined_symbol_count": 2570,
            "undefined_symbol_count": 0,
            "forbidden_host_symbol_matches": [],
            "host_drawing_service_linked": False,
            "linked_symbols_by_crate": crate_counts,
        },
    }


class MatrixReportTests(unittest.TestCase):
    def test_blocked_physical_and_boot_subset_is_incomplete(self) -> None:
        report = fixture_report(fixture_checks())
        self.assertEqual(report["status"], gate.INCOMPLETE)
        self.assertTrue(report["gate_open"])
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["physical_serial"], gate.BLOCKED)
        self.assertTrue(
            report["marker"].startswith(
                "G0_DRILL status=incomplete physical_serial=blocked "
                "cold_boots_tested=2 cold_boots_passed=2 cold_boots_required=100 "
                "deterministic_boots=1 "
            ),
            report["marker"],
        )
        self.assertIn("surface_grant_demo=pass", report["marker"])
        self.assertIn("model_histories_10000=pass", report["marker"])
        self.assertIn("histories_tested=10000", report["marker"])
        self.assertIn("histories_disagreements=0", report["marker"])
        self.assertIn("release0_full_suite=incomplete", report["marker"])
        self.assertIn("matrix_blocked=1", report["marker"])
        self.assertIn("matrix_incomplete=2", report["marker"])
        self.assertIn("matrix_pass=5", report["marker"])
        self.assertNotIn("status=pass", report["marker"])
        blocker_ids = {entry["id"] for entry in report["blockers"]}
        self.assertIn("physical_metal_serial", blocker_ids)
        self.assertIn("cold_vm_boots", blocker_ids)
        self.assertEqual(report["summary"][gate.FAIL], 0)

    def test_100_boots_without_physical_evidence_remains_blocked(self) -> None:
        checks = fixture_checks(cold=gate.PASS, full=gate.PASS)
        report = fixture_report(
            checks,
            boot_counts={
                "requested": 100,
                "tested": 100,
                "passed": 100,
                "required": 100,
                "deterministic": True,
            },
        )
        self.assertEqual(report["status"], gate.INCOMPLETE)
        self.assertEqual(report["exit_code"], 2)
        self.assertTrue(
            report["marker"].startswith(
                "G0_DRILL status=incomplete physical_serial=blocked "
                "cold_boots_tested=100 cold_boots_passed=100 cold_boots_required=100 "
            ),
            report["marker"],
        )
        self.assertEqual(
            {entry["id"] for entry in report["blockers"]},
            {"physical_metal_serial"},
        )

    def test_synthetic_full_fixture_passes_only_when_all_requirements_met(self) -> None:
        # Synthetic report-logic self-test only; not gate evidence.
        checks = fixture_checks(cold=gate.PASS, full=gate.PASS, physical=gate.PASS)
        report = fixture_report(
            checks,
            boot_counts={
                "requested": 100,
                "tested": 100,
                "passed": 100,
                "required": 100,
                "deterministic": True,
            },
        )
        self.assertEqual(report["status"], gate.PASS)
        self.assertFalse(report["gate_open"])
        self.assertEqual(report["exit_code"], 0)
        self.assertTrue(report["marker"].startswith("G0_DRILL status=pass physical_serial=pass "))
        self.assertIn("cold_boots_tested=100 cold_boots_passed=100", report["marker"])

    def test_any_failure_dominates_blocked_and_incomplete(self) -> None:
        checks = fixture_checks(cold=gate.FAIL)
        report = fixture_report(
            checks,
            boot_counts={
                "requested": 2,
                "tested": 1,
                "passed": 0,
                "required": 100,
                "deterministic": False,
            },
            model_counts={
                "histories_tested": 0,
                "models_tested": 0,
                "disagreements": 1,
                "digest": "-",
            },
        )
        self.assertEqual(report["status"], gate.FAIL)
        self.assertEqual(report["exit_code"], 1)
        self.assertTrue(
            report["marker"].startswith(
                "G0_DRILL status=fail physical_serial=blocked cold_boots_tested=1 cold_boots_passed=0"
            ),
            report["marker"],
        )
        self.assertEqual([entry["id"] for entry in report["failures"]], ["cold_vm_boots"])
        self.assertEqual(report["summary"][gate.FAIL], 1)

    def test_missing_check_row_becomes_fail(self) -> None:
        checks = fixture_checks()
        checks.pop("physical_metal_serial")
        report = fixture_report(checks)
        self.assertEqual(report["status"], gate.FAIL)
        row = next(r for r in report["matrix"] if r["id"] == "physical_metal_serial")
        self.assertEqual(row["status"], gate.FAIL)
        self.assertIn("missing check result", row["detail"])

    def test_assembler_refuses_false_cold_boot_pass(self) -> None:
        checks = fixture_checks(cold=gate.PASS)
        bad_sets = [
            {"requested": 2, "tested": 2, "passed": 2, "deterministic": True},
            {"requested": 100, "tested": 100, "passed": 99, "deterministic": True},
            {"requested": 100, "tested": 100, "passed": 100, "deterministic": False},
        ]
        for boot_counts in bad_sets:
            with self.subTest(boot_counts=boot_counts):
                with self.assertRaises(gate.GateError):
                    fixture_report(checks, boot_counts=boot_counts)

    def test_report_write_and_matrix_lines(self) -> None:
        report = fixture_report(fixture_checks())
        with tempfile.TemporaryDirectory(prefix="auxos-g0-test-") as tmp:
            out_dir = Path(tmp)
            path = gate.write_report(out_dir, report)
            self.assertEqual(path, out_dir / "report.json")
            loaded = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(loaded, report)
        lines = gate.matrix_lines(report)
        self.assertEqual(len(lines), len(gate.CHECK_ORDER))
        self.assertTrue(lines[0].startswith("G0_MATRIX release0_task_contract=pass"))
        self.assertTrue(any("G0_MATRIX physical_metal_serial=blocked" in line for line in lines))

    def test_assembler_refuses_false_model_pass(self) -> None:
        checks = fixture_checks(
            cold=gate.PASS, full=gate.PASS, physical=gate.PASS
        )
        full_boot_counts = {
            "requested": 100,
            "tested": 100,
            "passed": 100,
            "required": 100,
            "deterministic": True,
        }
        for bad_counts in (
            {
                "histories_tested": 0,
                "models_tested": 2,
                "disagreements": 0,
                "digest": gate.MODEL_CORPUS_DIGEST_REQUIRED,
            },
            {
                "histories_tested": 10_000,
                "models_tested": 1,
                "disagreements": 0,
                "digest": gate.MODEL_CORPUS_DIGEST_REQUIRED,
            },
            {
                "histories_tested": 10_000,
                "models_tested": 2,
                "disagreements": 1,
                "digest": gate.MODEL_CORPUS_DIGEST_REQUIRED,
            },
            {
                "histories_tested": 10_000,
                "models_tested": 2,
                "disagreements": 0,
                "digest": "0" * 16,
            },
        ):
            with self.subTest(counts=bad_counts):
                with self.assertRaises(gate.GateError):
                    fixture_report(
                        checks, boot_counts=full_boot_counts, model_counts=bad_counts
                    )


class ColdBootRowTests(unittest.TestCase):
    def test_subset_is_incomplete_not_pass(self) -> None:
        row = gate.build_cold_boots_row(
            requested=2, tested=2, passed=2, deterministic=True
        )
        self.assertEqual(row["status"], gate.INCOMPLETE)
        self.assertEqual(row["counts"]["required"], 100)
        self.assertEqual(row["counts"]["tested"], 2)
        self.assertIn("2/100", row["detail"])

    def test_100_deterministic_passed_is_pass(self) -> None:
        row = gate.build_cold_boots_row(
            requested=100, tested=100, passed=100, deterministic=True
        )
        self.assertEqual(row["status"], gate.PASS)

    def test_failure_and_nondeterminism_fail(self) -> None:
        failed = gate.build_cold_boots_row(
            requested=100,
            tested=100,
            passed=99,
            deterministic=True,
            error="cold boot 100 exited 41, expected 33",
        )
        self.assertEqual(failed["status"], gate.FAIL)
        self.assertIn("expected 33", failed["detail"])
        nondet = gate.build_cold_boots_row(
            requested=100, tested=100, passed=100, deterministic=False
        )
        self.assertEqual(nondet["status"], gate.FAIL)
        zero = gate.build_cold_boots_row(
            requested=2,
            tested=0,
            passed=0,
            deterministic=False,
            error="build failed",
        )
        self.assertEqual(zero["status"], gate.FAIL)

    def test_normalize_auxos_trace_groups_concurrent_peer_records(self) -> None:
        boot_a = [
            "AUXOS_BOOT_RECORD version=1 arch=x86_64 abi=1",
            "AUXOS_SURFACE_PEER status=start",
            "AUXOS_SURFACE_FRAME step=0 sha256=aa",
            "AUXOS_SURFACE_PEER status=progress",
            "AUXOS_SURFACE_PEER status=done",
            "AUXOS_BOOT_READY status=ok",
        ]
        boot_b = [
            "AUXOS_BOOT_RECORD version=1 arch=x86_64 abi=1",
            "AUXOS_SURFACE_FRAME step=0 sha256=aa",
            "AUXOS_SURFACE_PEER status=start",
            "AUXOS_SURFACE_PEER status=progress",
            "AUXOS_BOOT_READY status=ok",
            "AUXOS_SURFACE_PEER status=done",
        ]
        self.assertEqual(
            gate.normalize_auxos_trace(boot_a), gate.normalize_auxos_trace(boot_b)
        )
        changed = list(boot_a)
        changed[2] = "AUXOS_SURFACE_FRAME step=0 sha256=bb"
        self.assertNotEqual(
            gate.normalize_auxos_trace(boot_a), gate.normalize_auxos_trace(changed)
        )
        reordered_peer = list(boot_a)
        reordered_peer[3], reordered_peer[4] = reordered_peer[4], reordered_peer[3]
        self.assertNotEqual(
            gate.normalize_auxos_trace(boot_a), gate.normalize_auxos_trace(reordered_peer)
        )

    def test_invalid_counts_rejected(self) -> None:
        with self.assertRaises(gate.GateError):
            gate.build_cold_boots_row(
                requested=0, tested=0, passed=0, deterministic=True
            )
        with self.assertRaises(gate.GateError):
            gate.build_cold_boots_row(
                requested=2, tested=3, passed=2, deterministic=True
            )
        with self.assertRaises(gate.GateError):
            gate.build_cold_boots_row(
                requested=2, tested=2, passed=3, deterministic=True
            )


class PhysicalEvidenceTests(unittest.TestCase):
    def _serial(self) -> str:
        return (
            "AUXOS_BOOT_RECORD version=1 arch=x86_64 abi=1\n"
            "AUXOS_MEMORY_SUMMARY regions=31 usable_regions=12 total_bytes=1 "
            "usable_bytes=1 acpi_bytes=1 reserved_bytes=1 kernel_bytes=1 "
            "fb_bytes=1 boot_reclaim_bytes=1\n"
            "AUXOS_BOOT_READY status=ok\n"
        )

    def _write_evidence(self, root: Path, payload: object) -> Path:
        path = root / "metal-evidence.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def _valid_payload(self) -> dict:
        serial = self._serial()
        return {
            "task": "METAL",
            "status": "PASS",
            "environment": "physical-board",
            "board_revision": "rev-A",
            "firmware_version": "fw-1.2",
            "memory_map_reconciled": True,
            "serial_output": serial,
            "serial_sha256": gate.sha256_bytes(serial.encode("utf-8")),
        }

    def test_missing_evidence_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g0-test-") as tmp:
            root = Path(tmp)
            result = gate.validate_physical_serial_evidence(None, root)
        self.assertEqual(result["status"], gate.BLOCKED)
        self.assertEqual(result["reason"], "missing_physical_serial_evidence")
        self.assertIn("physical METAL serial evidence missing", result["detail"])
        self.assertEqual(result["counts"]["cases_blocked"], 1)
        self.assertEqual(result["counts"]["cases_passed"], 0)
        row = gate.build_physical_row(result)
        self.assertEqual(row["status"], gate.BLOCKED)
        self.assertFalse(row["evidence"]["platform_bringup_present"])

    def test_valid_inline_evidence_fixture_and_output_file_fixture_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g0-test-") as tmp:
            root = Path(tmp)
            (root / "platform" / "bringup").mkdir(parents=True)
            path = self._write_evidence(root, self._valid_payload())
            result = gate.validate_physical_serial_evidence(path, root)
            self.assertEqual(result["status"], gate.PASS, result)
            self.assertEqual(result["evidence"]["board_revision"], "rev-A")
            self.assertEqual(result["evidence"]["firmware_version"], "fw-1.2")
            self.assertTrue(result["evidence"]["platform_bringup_present"])
            self.assertEqual(result["counts"]["cases_passed"], 1)

            payload = self._valid_payload()
            serial = payload.pop("serial_output")
            (root / "serial.log").write_text(serial, encoding="utf-8")
            payload["serial_output_path"] = "serial.log"
            path2 = self._write_evidence(root, payload)
            result2 = gate.validate_physical_serial_evidence(path2, root)
            self.assertEqual(result2["status"], gate.PASS, result2)
            self.assertEqual(result2["evidence"]["serial_output_file"], "serial.log")

    def test_invalid_evidence_variants_fail(self) -> None:
        cases = []
        payload = self._valid_payload()
        payload["environment"] = "qemu-emulated-x86_64"
        cases.append(("emulated_not_physical", payload))
        payload = self._valid_payload()
        payload["memory_map_reconciled"] = False
        cases.append(("memory_map_not_reconciled", payload))
        payload = self._valid_payload()
        payload["serial_sha256"] = "0" * 64
        cases.append(("serial_sha256_mismatch", payload))
        payload = self._valid_payload()
        payload["task"] = "BOOT"
        cases.append(("wrong_task", payload))
        payload = self._valid_payload()
        payload["status"] = "blocked"
        cases.append(("not_passed", payload))
        payload = self._valid_payload()
        payload["board_revision"] = ""
        cases.append(("missing_board_revision", payload))
        payload = self._valid_payload()
        payload["firmware_version"] = ""
        cases.append(("missing_firmware_version", payload))
        payload = self._valid_payload()
        payload["serial_output"] = "hello world\n"
        payload["serial_sha256"] = gate.sha256_bytes(b"hello world\n")
        cases.append(("serial_output_incomplete", payload))

        with tempfile.TemporaryDirectory(prefix="auxos-g0-test-") as tmp:
            root = Path(tmp)
            for expected_reason, candidate in cases:
                with self.subTest(reason=expected_reason):
                    path = self._write_evidence(root, candidate)
                    result = gate.validate_physical_serial_evidence(path, root)
                    self.assertEqual(result["status"], gate.FAIL)
                    self.assertEqual(result["reason"], expected_reason)
                    self.assertEqual(result["counts"]["cases_passed"], 0)
                    row = gate.build_physical_row(result)
                    self.assertEqual(row["status"], gate.FAIL)

            missing = gate.validate_physical_serial_evidence(root / "nope.json", root)
            self.assertEqual(missing["status"], gate.FAIL)
            self.assertEqual(missing["reason"], "evidence_file_missing")

            bad_json = root / "bad.json"
            bad_json.write_text("{not json", encoding="utf-8")
            bad = gate.validate_physical_serial_evidence(bad_json, root)
            self.assertEqual(bad["status"], gate.FAIL)
            self.assertEqual(bad["reason"], "evidence_json_invalid")

            list_json = self._write_evidence(root, [1, 2, 3])
            not_object = gate.validate_physical_serial_evidence(list_json, root)
            self.assertEqual(not_object["status"], gate.FAIL)
            self.assertEqual(not_object["reason"], "evidence_root_not_object")

    def test_serial_output_path_traversal_and_absolute_are_rejected(self) -> None:
        serial = self._serial()
        with tempfile.TemporaryDirectory(prefix="auxos-g0-test-") as tmp:
            root = Path(tmp)
            evidence_dir = root / "evidence"
            evidence_dir.mkdir()
            outside = root / "outside.log"
            outside.write_text(serial, encoding="utf-8")
            (evidence_dir / "nested").mkdir()
            (evidence_dir / "nested" / "serial.log").write_text(serial, encoding="utf-8")
            payload = self._valid_payload()
            payload.pop("serial_output")
            payload["serial_sha256"] = gate.sha256_bytes(serial.encode("utf-8"))

            for label, field in (
                ("parent_escape", "../outside.log"),
                ("absolute", str(outside)),
            ):
                with self.subTest(label=label):
                    candidate = dict(payload, serial_output_path=field)
                    path = self._write_evidence(evidence_dir, candidate)
                    result = gate.validate_physical_serial_evidence(path, root)
                    self.assertEqual(result["status"], gate.FAIL)
                    self.assertEqual(result["reason"], "serial_output_path_unsafe")

            symlink = evidence_dir / "linked.log"
            symlink.symlink_to(outside)
            candidate = dict(payload, serial_output_path="linked.log")
            path = self._write_evidence(evidence_dir, candidate)
            escaped = gate.validate_physical_serial_evidence(path, root)
            self.assertEqual(escaped["status"], gate.FAIL)
            self.assertEqual(escaped["reason"], "serial_output_path_unsafe")

            nested = dict(payload, serial_output_path="nested/serial.log")
            path = self._write_evidence(evidence_dir, nested)
            valid = gate.validate_physical_serial_evidence(path, root)
            self.assertEqual(valid["status"], gate.PASS, valid)


class SurfaceEvidenceTests(unittest.TestCase):
    def test_valid_fixture_passes(self) -> None:
        ok, problems = gate.validate_surface_evidence(valid_surface_evidence())
        self.assertTrue(ok, problems)
        self.assertEqual(problems, [])

    def test_mutations_are_rejected(self) -> None:
        def mutate(fn):
            evidence = valid_surface_evidence()
            fn(evidence)
            return evidence

        cases = [
            ("snapshots", lambda e: e.update(snapshots_matched=4), "snapshots"),
            ("steps", lambda e: e.update(steps_matched=8), "keyboard script"),
            ("same_frame", lambda e: e.update(revoked_frame_sha256=e["granted_frame_sha256"]), "differ"),
            ("bad_granted", lambda e: e.update(granted_frame_sha256="xyz"), "sha256"),
            ("revoke_allowed", lambda e: e["revoke"].update(outcome="Allowed"), "revoke.outcome"),
            ("revoke_respond", lambda e: e["revoke"].update(unrelated_counter_responsive="0"), "unrelated_counter_responsive"),
            ("host_draw", lambda e: e["runtime"].update(host_drawing_service="1"), "host_drawing_service"),
            ("frames", lambda e: e["display"].update(frames="9"), "display.frames"),
            ("policy", lambda e: e["policy"].update(synthetic_approval="accepted"), "synthetic_approval"),
            ("kernel", lambda e: e.update(kernel_line="AUXOS_SURFACE_KERNEL status=fail "), "AUXOS_SURFACE_KERNEL"),
            ("peer", lambda e: e.update(peer_lines_after_revoke=[]), "peer"),
            ("undefined", lambda e: e["symbol_audit"].update(undefined_symbol_count=1), "undefined"),
            ("host_link", lambda e: e["symbol_audit"].update(host_drawing_service_linked=True), "host drawing"),
            ("forbidden", lambda e: e["symbol_audit"].update(forbidden_host_symbol_matches=["system"]), "forbidden"),
            ("crate", lambda e: e["symbol_audit"]["linked_symbols_by_crate"].update(rune_core=0), "rune_core"),
            ("host_fixture", lambda e: e["host_semantic_fixture"].update(semantic_tree_sha256="bad"), "semantic_tree_sha256"),
        ]
        for label, mutation, expected_token in cases:
            with self.subTest(case=label):
                ok, problems = gate.validate_surface_evidence(mutate(mutation))
                self.assertFalse(ok, label)
                self.assertTrue(
                    any(expected_token in problem for problem in problems),
                    f"expected {expected_token!r} in {problems}",
                )


class ModelAndEvidenceTests(unittest.TestCase):
    def test_published_bounds_metadata_and_model_log_parser(self) -> None:
        bounds_sha, metadata = gate.load_model_bounds(REPO_ROOT)
        self.assertEqual(len(bounds_sha), 64)
        self.assertEqual(metadata["authority_model"], "auxos-authority-v1")
        self.assertEqual(metadata["seed_start"], 1)
        self.assertEqual(metadata["seed_count"], 10_000)
        self.assertEqual(metadata["steps_per_history"], 64)
        self.assertEqual(metadata["total_transitions"], 640_000)
        self.assertEqual(
            metadata["corpus_digest_fnv1a64"], gate.MODEL_CORPUS_DIGEST_REQUIRED
        )
        expected = "caps_seeded_corpus_10000_histories_zero_disagreements_and_zero_post_revoke"
        ok, _ = gate.parse_model_test_log(
            f"running 2 tests\n test {expected} ... ok\ntest result: ok. 2 passed; 0 failed",
            "",
            expected,
        )
        self.assertTrue(ok)
        missing, message = gate.parse_model_test_log("test result: ok. 2 passed", "", expected)
        self.assertFalse(missing)
        self.assertIn("missing", message)
        failed, _ = gate.parse_model_test_log(
            f"test {expected} ... FAILED\ntest result: FAILED. 1 passed; 1 failed", "", expected
        )
        self.assertFalse(failed)
        zero_passed, zero_message = gate.parse_model_test_log(
            f"test {expected} ... ok\ntest result: ok. 0 passed; 0 failed",
            "",
            expected,
        )
        self.assertFalse(zero_passed)
        self.assertIn("summary", zero_message)
        nonzero_failed, _ = gate.parse_model_test_log(
            f"test {expected} ... ok\ntest result: ok. 2 passed; 1 failed",
            "",
            expected,
        )
        self.assertFalse(nonzero_failed)

    def test_evidence_bundle_requires_all_published_parts(self) -> None:
        row = gate.evaluate_evidence_bundle(fixture_artifacts())
        self.assertEqual(row["status"], gate.PASS)
        for mutate, token in [
            (lambda a: a.pop("boot_trace"), "boot_trace"),
            (lambda a: a["image"].pop("surface_user_elf_sha256"), "image.surface_user_elf_sha256"),
            (lambda a: a["build_recipe"].update(commands=[]), "build_recipe.commands"),
            (lambda a: a["model"].update(corpus_digest_fnv1a64="bad"), "corpus_digest"),
            (lambda a: a["seeds"].update(seed_count=9999), "seed_count"),
            (lambda a: a["host_fixture"].update(keyboard_script_sha256="bad"), "keyboard_script_sha256"),
        ]:
            with self.subTest(token=token):
                artifacts = fixture_artifacts()
                mutate(artifacts)
                bad = gate.evaluate_evidence_bundle(artifacts)
                self.assertEqual(bad["status"], gate.FAIL)
                self.assertIn(token, bad["detail"])
        missing_files = gate.evaluate_evidence_bundle(
            fixture_artifacts(), boot_trace_files_exist=False
        )
        self.assertEqual(missing_files["status"], gate.FAIL)
        self.assertIn("boot_trace files missing", missing_files["detail"])
        for unsafe_path in ("../escape.log", "/etc/passwd"):
            artifacts = fixture_artifacts()
            artifacts["boot_trace"]["trace_files"] = [unsafe_path]
            unsafe = gate.evaluate_evidence_bundle(artifacts)
            self.assertEqual(unsafe["status"], gate.FAIL)
            self.assertIn("unsafe path", unsafe["detail"])

    def test_filter_dirty_inputs_excludes_only_gate_paths(self) -> None:
        lines = [
            "?? verify/g0/",
            "?? verify/g0/gate.py",
            " M boot/kernel/src/main.rs",
            "M  planning/state.json",
        ]
        filtered = gate.filter_dirty_inputs(lines, ("verify/g0/",))
        self.assertEqual(
            filtered,
            [" M boot/kernel/src/main.rs", "M  planning/state.json"],
        )


class RealFixtureCommandTests(unittest.TestCase):
    def test_run_command_real_small_subprocess(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g0-test-") as tmp:
            root = Path(tmp)
            log_path = root / "logs" / "fixture.log"
            result = gate.run_command(
                [sys.executable, "-B", "-c", "import sys; print('fixture-ok'); sys.exit(3)"],
                root,
                None,
                log_path,
                "fixture command",
            )
            self.assertEqual(result["exit_code"], 3)
            self.assertEqual(result["stdout"], "fixture-ok\n")
            self.assertIsNone(result["error"])
            self.assertTrue(log_path.is_file())
            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("exit_code=3", log_text)
            self.assertIn("fixture-ok", log_text)
            self.assertEqual(result["log_sha256"], gate.sha256_file(log_path))

            missing = gate.run_command(
                ["/nonexistent/auxos-g0-fixture-command"],
                root,
                None,
                root / "missing.log",
                "missing command",
            )
            self.assertIsNone(missing["exit_code"])
            self.assertIsNotNone(missing["error"])
            self.assertIn("FileNotFoundError", missing["error"])
            self.assertTrue((root / "missing.log").is_file())

    def test_cli_help_and_cold_boot_validation(self) -> None:
        help_res = subprocess.run(
            [sys.executable, "-B", str(RUN_G0), "--help"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        for token in (
            "--cold-boots",
            "--boots",
            "--physical-serial-evidence",
            "--release0-scope",
        ):
            self.assertIn(token, help_res.stdout)
        bad = subprocess.run(
            [sys.executable, "-B", str(RUN_G0), "--boots", "0"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad.returncode, 2)
        self.assertIn("must be >= 1", bad.stderr)

    def test_git_source_state_real_fixture_excludes_gate_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g0-test-") as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "base.txt").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "add", "base.txt"], cwd=root, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=robzilla1738",
                    "-c",
                    "user.email=135086771+robzilla1738@users.noreply.github.com",
                    "commit",
                    "-q",
                    "-m",
                    "fixture",
                ],
                cwd=root,
                check=True,
            )
            (root / "verify" / "g0").mkdir(parents=True)
            (root / "verify" / "g0" / "gate.py").write_text("# fixture\n", encoding="utf-8")
            state = gate.git_source_state(root)
            self.assertEqual(len(state["revision"]), 40)
            self.assertTrue(state["clean_inputs"])
            self.assertEqual(state["dirty_inputs"], [])
            (root / "boot.txt").write_text("shared edit\n", encoding="utf-8")
            dirty = gate.git_source_state(root)
            self.assertFalse(dirty["clean_inputs"])
            self.assertEqual(len(dirty["dirty_inputs"]), 1)
            self.assertIn("boot.txt", dirty["dirty_inputs"][0])


if __name__ == "__main__":
    unittest.main()
