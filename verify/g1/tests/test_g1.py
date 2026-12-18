"""Unit and focused integration checks for the G1 matrix/workflow harness."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
G1_DIR = HERE.parent
REPO_ROOT = G1_DIR.parents[1]
sys.path.insert(0, str(G1_DIR))

import drill  # noqa: E402


def sample_fixtures() -> dict[str, dict]:
    fixtures = {}
    for spec in drill.CARGO_FIXTURES:
        task = spec["task"]
        fixtures[task] = {
            "task": task,
            "status": "pass",
            "marker": f"{task}_DRILL status=pass" if task != "SMP" else None,
            "tests_passed": 1,
            "command": ["cargo", "+stable", "test", "-p", spec["package"]],
        }
    fixtures["RECOVER"] = {
        "task": "RECOVER",
        "status": "pass",
        "marker": "RECOVER_DRILL status=pass_seeded_software scenarios=10000",
        "tests_passed": None,
        "command": ["python3", "-B", "verify/recovery/drill.py"],
    }
    return fixtures


def sample_raw_workflows() -> dict:
    lines = []
    for name in drill.WORKFLOW_NAMES:
        checks = " ".join(f"{check}=1" for check in drill.WORKFLOW_REQUIRED_CHECKS[name])
        lines.append(f"G1_WORKFLOW {name} status=pass {checks}")
    lines.append("G1_WORKFLOW_DRILL status=pass workflows=3 failures=0")
    parsed = drill.parse_workflow_output("\n".join(lines))
    return {
        "status": "pass",
        "exit_code": 0,
        "workflows": parsed["workflows"],
        "marker": parsed["marker"],
        "harness": "verify/g1/workflow_drill.rs",
    }


class ParsingTests(unittest.TestCase):
    def test_marker_and_token_parser(self) -> None:
        output = "noise\nSHELL_DRILL status=pass a=1 b=two\n"
        self.assertEqual(
            drill.extract_marker_line(output, "SHELL_DRILL "),
            "SHELL_DRILL status=pass a=1 b=two",
        )
        self.assertIsNone(drill.extract_marker_line(output, "NET_DRILL "))
        self.assertEqual(
            drill.parse_kv_tokens(["status=pass", "x=1", "bare", "y=a=b"]),
            {"status": "pass", "x": "1", "y": "a=b"},
        )
        self.assertIsNone(
            drill.extract_marker_line("SHELL_DRILL status=passing x=1\n", "SHELL_DRILL status=pass")
        )

    def test_parse_test_counts_and_workflow_output(self) -> None:
        cargo_output = (
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; "
            "finished in 0.01s\n"
            "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; "
            "finished in 0.00s\n"
            "test result: FAILED. 1 passed; 1 failed;\n"
        )
        self.assertEqual(drill.parse_test_counts(cargo_output), 5)
        raw = sample_raw_workflows()
        self.assertEqual(raw["marker"], "G1_WORKFLOW_DRILL status=pass workflows=3 failures=0")
        self.assertTrue(drill._workflow_marker_ok(raw["marker"]))
        self.assertFalse(
            drill._workflow_marker_ok("G1_WORKFLOW_DRILL status=pass failures=1")
        )
        self.assertFalse(drill._workflow_marker_ok("G1_WORKFLOW_DRILL status=passed"))
        for name in drill.WORKFLOW_NAMES:
            record = raw["workflows"][name]
            self.assertEqual(record["status"], "pass")
            self.assertTrue(all(record["checks"].values()))
        malformed = drill.parse_workflow_output(
            "G1_WORKFLOW clean status=fail error=bad\n"
            "G1_WORKFLOW unknown status=pass x=1\n"
            "G1_WORKFLOW upgraded status=pass restart_preserved=0\n"
        )
        self.assertEqual(malformed["workflows"]["clean"]["status"], "fail")
        self.assertFalse(malformed["workflows"]["upgraded"]["checks"]["restart_preserved"])
        self.assertNotIn("unknown", malformed["workflows"])
        self.assertIsNone(malformed["marker"])
        duplicate = drill.parse_workflow_output(
            "G1_WORKFLOW clean status=fail error=bad\n"
            "G1_WORKFLOW clean status=pass fresh_v1_boot=1\n"
        )
        self.assertEqual(duplicate["workflows"]["clean"]["status"], "fail")
        self.assertEqual(duplicate["workflows"]["clean"]["error"], "duplicate_workflow_result")
        self.assertFalse(drill._recovery_marker_ok("RECOVER_DRILL status=pass_seeded_softwarex"))
        self.assertTrue(
            drill._recovery_marker_ok(
                "RECOVER_DRILL status=pass_seeded_software scenarios=10000"
            )
        )


class MatrixAndReportTests(unittest.TestCase):
    def test_release1_matrix_matches_graph_tasks(self) -> None:
        graph = json.loads((REPO_ROOT / "planning" / "auxos.graph.json").read_text(encoding="utf-8"))
        release1 = {
            task["id"]
            for task in graph["tasks"]
            if task.get("release") == 1
        }
        self.assertEqual(release1, set(drill.RELEASE1_TASK_ORDER))
        self.assertEqual(set(drill.RELEASE1_TASK_META), release1)
        self.assertTrue(drill.RUST_WORKFLOW_SOURCE.is_file())
        self.assertTrue((REPO_ROOT / "services/identity/verify_fixtures.py").is_file())
        self.assertTrue((REPO_ROOT / "services/update/verify_fixtures.py").is_file())
        g1 = next(task for task in graph["tasks"] if task["id"] == "G1")
        self.assertEqual(
            set(g1["requires"]),
            {"G0", "NET", "SHELL", "DIRECT", "RECOVER"},
        )

    def test_physical_and_vm_entries_are_blocked_or_missing(self) -> None:
        physical = drill.build_physical_matrix()
        self.assertEqual(len(physical), 8)
        ids = {case["id"] for case in physical}
        self.assertIn("PHYS-TARGET-01", ids)
        self.assertIn("PHYS-DISPLAY-01", ids)
        self.assertIn("PHYS-NIC-01", ids)
        for case in physical:
            self.assertEqual(case["status"], "blocked")
            self.assertEqual(case["implementation"], "missing")
            self.assertFalse(case["passed"])
            self.assertTrue(case["missing"])
            self.assertTrue(case["blocker"])
        vm_cases = drill.build_vm_matrix()
        self.assertEqual(len(vm_cases), 3)
        for case in vm_cases:
            self.assertEqual(case["status"], "missing")
            self.assertFalse(case["passed"])
            self.assertTrue(case["blocker"])

    def test_default_report_is_incomplete_but_software_complete(self) -> None:
        report = drill.build_report(
            sample_fixtures(),
            sample_raw_workflows(),
            seed=drill.DEFAULT_SEED,
            recovery_scenarios=drill.DEFAULT_RECOVERY_SCENARIOS,
            source_revision="a" * 40,
        )
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["physical_target"], "blocked")
        self.assertTrue(report["release1_matrix_complete"])
        self.assertEqual(
            [row["task"] for row in report["release1_matrix"]],
            list(drill.RELEASE1_TASK_ORDER),
        )
        self.assertEqual(report["counts"]["fixtures_required_passed"], 7)
        self.assertEqual(report["counts"]["workflows_software_passed"], 3)
        self.assertEqual(report["counts"]["physical_cases_passed"], 0)
        self.assertEqual(report["counts"]["physical_cases_blocked"], 8)
        self.assertEqual(report["counts"]["vm_workflows_missing"], 3)
        self.assertEqual(report["counts"]["failures"], 0)
        for name in drill.WORKFLOW_NAMES:
            workflow = report["workflows"][name]
            self.assertEqual(workflow["software_status"], "pass")
            self.assertEqual(workflow["physical_status"], "blocked")
            self.assertEqual(workflow["vm_status"], "missing")
            self.assertEqual(workflow["status"], "incomplete")
        dma_row = next(row for row in report["release1_matrix"] if row["task"] == "DMA")
        io_row = next(row for row in report["release1_matrix"] if row["task"] == "IO")
        for row in (dma_row, io_row):
            self.assertEqual(row["software_status"], "pass")
            self.assertEqual(row["status"], "software_pass_physical_blocked")
            self.assertTrue(row["physical_blocked"])
            self.assertTrue(row["blocker"])
            self.assertTrue(row["software_marker"])
            self.assertTrue(row["software_fixture"]["status"] == "pass")
        self.assertEqual(report["counts"]["matrix_software_passed"], 12)
        self.assertEqual(report["counts"]["matrix_software_missing"], 0)
        self.assertEqual(report["counts"]["fixtures_passed"], 12)
        self.assertEqual(report["counts"]["fixtures_total"], 12)
        self.assertEqual(report["prerequisites"]["G0"]["status"], "missing")
        marker = drill.format_marker(report)
        self.assertTrue(
            marker.startswith("G1_DRILL status=incomplete physical_target=blocked ")
        )
        self.assertIn("clean_software=pass", marker)
        self.assertIn("upgraded_software=pass", marker)
        self.assertIn("recovered_software=pass", marker)
        self.assertIn("physical_cases_passed=0", marker)
        self.assertIn("failures=0", marker)
        sha = report["transcript_sha256"]
        self.assertRegex(sha, r"^[0-9a-f]{64}$")

    def test_report_transcript_is_deterministic(self) -> None:
        first = drill.build_report(
            sample_fixtures(),
            sample_raw_workflows(),
            seed=123,
            recovery_scenarios=100,
            source_revision="a" * 40,
        )
        second = drill.build_report(
            copy.deepcopy(sample_fixtures()),
            copy.deepcopy(sample_raw_workflows()),
            seed=123,
            recovery_scenarios=100,
            source_revision="b" * 40,
        )
        self.assertEqual(first["transcript_sha256"], second["transcript_sha256"])
        self.assertEqual(drill.format_marker(first), drill.format_marker(second))
        changed_fixtures = sample_fixtures()
        changed_fixtures["NET"]["marker"] = "NET_DRILL status=pass changed=1"
        changed = drill.build_report(
            changed_fixtures,
            sample_raw_workflows(),
            seed=123,
            recovery_scenarios=100,
            source_revision="a" * 40,
        )
        self.assertNotEqual(first["transcript_sha256"], changed["transcript_sha256"])

    def test_failed_or_missing_fixture_produces_fail_status(self) -> None:
        fixtures = sample_fixtures()
        fixtures["NET"] = {**fixtures["NET"], "status": "fail", "error": "fixture failed"}
        report = drill.build_report(
            fixtures,
            sample_raw_workflows(),
            seed=1,
            recovery_scenarios=10,
            source_revision=None,
        )
        self.assertEqual(report["status"], "fail")
        self.assertTrue(report["failures"])
        self.assertTrue(drill.format_marker(report).startswith("G1_DRILL status=fail "))

        raw = sample_raw_workflows()
        raw["workflows"]["recovered"]["checks"]["restore_clean_target"] = False
        report = drill.build_report(
            sample_fixtures(),
            raw,
            seed=1,
            recovery_scenarios=10,
            source_revision=None,
        )
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["workflows"]["recovered"]["software_status"], "fail")
        self.assertEqual(report["workflows"]["recovered"]["status"], "fail")

    def test_symbolic_physical_pass_is_rejected(self) -> None:
        original = drill.PHYSICAL_CASES
        for mutated_case, expected_failure in (
            ({**original[0], "passed": True}, "physical matrix unexpectedly reported a physical pass"),
            ({**original[0], "status": "pass"}, "physical matrix unexpectedly reported a physical pass"),
        ):
            mutated = list(original)
            mutated[0] = mutated_case
            drill.PHYSICAL_CASES = tuple(mutated)
            try:
                report = drill.build_report(
                    sample_fixtures(),
                    sample_raw_workflows(),
                    seed=1,
                    recovery_scenarios=10,
                    source_revision=None,
                )
            finally:
                drill.PHYSICAL_CASES = original
            self.assertEqual(report["status"], "fail")
            self.assertIn(expected_failure, report["failures"])

    def test_marker_or_vm_status_cannot_fake_pass(self) -> None:
        raw = sample_raw_workflows()
        raw["marker"] = "G1_WORKFLOW_DRILL status=pass failures=1"
        report = drill.build_report(
            sample_fixtures(), raw, seed=1, recovery_scenarios=10, source_revision=None
        )
        self.assertEqual(report["status"], "fail")
        self.assertIn(
            "workflow drill marker did not report a valid status=pass", report["failures"]
        )

        original_vm = drill.build_vm_matrix
        drill.build_vm_matrix = lambda: [
            {**case, "status": "pass", "passed": True} for case in original_vm()
        ]
        try:
            report = drill.build_report(
                sample_fixtures(),
                sample_raw_workflows(),
                seed=1,
                recovery_scenarios=10,
                source_revision=None,
            )
        finally:
            drill.build_vm_matrix = original_vm
        self.assertEqual(report["status"], "fail")
        self.assertIn(
            "vm workflow matrix unexpectedly reported a workflow pass", report["failures"]
        )

    def test_failed_workflow_marks_g1_matrix_row_failed(self) -> None:
        raw = sample_raw_workflows()
        raw["status"] = "fail"
        raw["workflows"]["recovered"]["status"] = "fail"
        report = drill.build_report(
            sample_fixtures(), raw, seed=1, recovery_scenarios=10, source_revision=None
        )
        g1_row = next(row for row in report["release1_matrix"] if row["task"] == "G1")
        self.assertEqual(report["status"], "fail")
        self.assertEqual(g1_row["software_status"], "fail")
        self.assertEqual(g1_row["status"], "fail")


class WorkflowHarnessIntegrationTests(unittest.TestCase):
    def test_subprocess_timeout_is_reported_as_g1_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g1-test-") as temp:
            with self.assertRaises(drill.G1Error):
                drill.run_subprocess(
                    [sys.executable, "-B", "-c", "import time; time.sleep(1)"],
                    Path(temp),
                    drill.task_env(),
                    timeout=0.05,
                )

    def test_workflow_drill_clean_upgraded_recovered_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g1-test-") as temp:
            root = Path(temp)
            target_dir = root / "target"
            target_dir.mkdir()
            result = drill.run_workflow_fixture(root, target_dir, drill.task_env())
        self.assertEqual(result["status"], "pass", result.get("error"))
        self.assertEqual(
            result["marker"],
            "G1_WORKFLOW_DRILL status=pass workflows=3 failures=0",
        )
        for name in drill.WORKFLOW_NAMES:
            record = result["workflows"][name]
            self.assertEqual(record["status"], "pass")
            for check in drill.WORKFLOW_REQUIRED_CHECKS[name]:
                self.assertTrue(record["checks"].get(check), check)
        evaluated = drill.evaluate_workflows(result)
        for name in drill.WORKFLOW_NAMES:
            self.assertEqual(evaluated[name]["software_status"], "pass")
            self.assertEqual(evaluated[name]["physical_status"], "blocked")
            self.assertEqual(evaluated[name]["vm_status"], "missing")


if __name__ == "__main__":
    unittest.main()
