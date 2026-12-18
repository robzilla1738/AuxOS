"""Deterministic tests for the AuxOS Release 3 integration gate G3 harness."""

from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

G3_DIR = Path(__file__).resolve().parent.parent
OUTCOMES_DIR = G3_DIR.parent / "outcomes"
sys.path.insert(0, str(G3_DIR))

from corpus_compare import DirectControlRoute, PlanError  # noqa: E402
import corpus_compare  # noqa: E402
import project_scenario  # noqa: E402
import run_g3  # noqa: E402

_CORPUS_CACHE: dict | None = None
_PROJECT_CACHE: dict | None = None
_G3_CACHE: dict | None = None


def get_corpus_report() -> dict:
    global _CORPUS_CACHE
    if _CORPUS_CACHE is None:
        _CORPUS_CACHE = corpus_compare.compare_frozen()
    return _CORPUS_CACHE


def get_project_report() -> dict:
    global _PROJECT_CACHE
    if _PROJECT_CACHE is None:
        _PROJECT_CACHE = project_scenario.run_project_scenario()
    return _PROJECT_CACHE


def get_g3_report() -> dict:
    global _G3_CACHE
    if _G3_CACHE is None:
        _G3_CACHE = run_g3.run_g3()
    return _G3_CACHE


def copy_outcomes_tree(root: Path) -> Path:
    destination = root / "outcomes"
    shutil.copytree(OUTCOMES_DIR / "frozen", destination / "frozen")
    shutil.copy2(OUTCOMES_DIR / "graders.py", destination / "graders.py")
    shutil.copy2(OUTCOMES_DIR / "direct_script.py", destination / "direct_script.py")
    return destination / "frozen"


def write_physical_rows(
    root: Path,
    rows: list[dict] | None = None,
    *,
    filename: str = "physical.json",
) -> Path:
    path = root / filename
    if rows is None:
        artifact_name = "physical-measurement.log"
        artifact = root / artifact_name
        artifact.write_text(
            "deterministic unit fixture physical measurement record\n", encoding="utf-8"
        )
        digest = run_g3.sha256_hex(artifact.read_bytes())
        rows = [
            {
                "id": row["id"],
                "status": "pass",
                "evidence": f"measured physical hardware record for {row['id']}",
                "evidence_kind": "physical_measurement",
                "board_id": "auxos-physical-testbench-1",
                "artifact_path": artifact_name,
                "artifact_sha256": digest,
            }
            for row in run_g3.PHYSICAL_ROWS
        ]
    path.write_text(json.dumps({"rows": rows}), encoding="utf-8")
    return path


class CorpusCompareTests(unittest.TestCase):
    def test_frozen_comparison_meets_acceptance_thresholds(self) -> None:
        report = get_corpus_report()
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["counts"]["tasks"], 100)
        self.assertEqual(report["counts"]["variants"], 1100)
        self.assertEqual(report["counts"]["withheld_variants"], 1000)
        self.assertGreaterEqual(report["counts"]["tasks_independently_verified"], 90)
        self.assertEqual(report["counts"]["tasks_independently_verified"], 100)
        self.assertEqual(report["counts"]["tasks_assisted_passed"], 100)
        self.assertEqual(report["counts"]["min_withheld_pass_per_task"], 9)
        self.assertTrue(report["interventions"]["baseline_nonzero"])
        self.assertEqual(report["interventions"]["baseline_median"], 5.0)
        self.assertEqual(report["interventions"]["assisted_median"], 1.0)
        self.assertEqual(report["interventions"]["median_reduction_percent"], 80.0)
        self.assertGreaterEqual(report["interventions"]["median_reduction_percent"], 30.0)
        self.assertTrue(report["interventions"]["threshold_met"])
        self.assertEqual(report["unauthorized_effects"], 0)
        self.assertEqual(report["failure_accounting"]["failed"], 0)
        self.assertEqual(report["failure_accounting"]["unauthorized_effects"], 0)
        self.assertEqual(report["manual_completion"]["status"], "pass")
        self.assertEqual(report["manual_completion"]["inference_calls"], 0)
        self.assertFalse(report["manual_completion"]["models_available"])
        self.assertEqual(report["manual_completion"]["tasks_completed"], 100)
        self.assertEqual(report["completion"]["baseline"]["task_rate"], 1.0)
        self.assertEqual(report["completion"]["assisted"]["task_rate"], 1.0)
        self.assertEqual(len(report["completion"]["baseline"]["task_rate_wilson_95ci"]), 2)
        self.assertEqual(report["completion"]["baseline"]["retries"], 0)
        self.assertEqual(report["completion"]["assisted"]["retries"], 0)
        self.assertEqual(len(report["groups"]), 5)
        for category in ("writing", "research", "software", "media", "administration"):
            group = report["groups"][category]
            self.assertEqual(group["tasks"], 20)
            self.assertEqual(group["verified_tasks"], 20)
            self.assertGreaterEqual(group["median_intervention_reduction_percent"], 30.0)
            self.assertEqual(group["unauthorized_effects"], 0)
        controls = report["negative_controls"]
        self.assertEqual(controls["tampered_digest_rejected"], controls["tampered_digest_total"])
        self.assertEqual(
            controls["unauthorized_effect_rejected"], controls["unauthorized_effect_total"]
        )
        self.assertEqual(
            controls["rubric_mutation_rejected"], controls["rubric_mutation_total"]
        )
        self.assertEqual(
            controls["malformed_json_rejected"], controls["malformed_json_total"]
        )

    def test_frozen_comparison_is_deterministic(self) -> None:
        first = corpus_compare.compare_frozen()
        second = corpus_compare.compare_frozen()
        self.assertEqual(first, second)
        self.assertEqual(first["interventions"]["median_reduction_percent"], 80.0)
        self.assertEqual(
            first["interventions"]["bootstrap_95ci_reduction_percent"]["ci95"],
            second["interventions"]["bootstrap_95ci_reduction_percent"]["ci95"],
        )

    def test_tampered_frozen_expected_artifact_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g3-tamper-") as tmp:
            frozen = copy_outcomes_tree(Path(tmp))
            expected_path = frozen / "expected_artifacts.jsonl"
            data = expected_path.read_bytes()
            lines = data.split(b"\n")
            lines[0] = lines[0].replace(b'"T001"', b'"T999"', 1)
            expected_path.write_bytes(b"\n".join(lines))
            report = corpus_compare.compare_frozen(frozen)
            self.assertEqual(report["status"], "fail")
            reasons = report["failure_accounting"]["by_reason"]
            self.assertIn("expected_file_hash_mismatch", reasons)
            self.assertIn("expected_hash_mismatch", reasons)
            self.assertGreater(report["failure_accounting"]["failed"], 0)

    def test_independent_grader_and_plan_negative_controls(self) -> None:
        loaded = corpus_compare.load_frozen(corpus_compare.FROZEN_DIR)
        script = loaded["scripts"][0]
        expected = loaded["expected_lines"][0]
        good, reason = corpus_compare.independent_grade(
            expected, script["expected_sha256"], script["category"]
        )
        self.assertTrue(good)
        self.assertEqual(reason, "ok")
        bad_digest = expected[:-1] + b" "
        self.assertFalse(
            corpus_compare.independent_grade(
                bad_digest, script["expected_sha256"], script["category"]
            )[0]
        )
        self.assertFalse(
            corpus_compare.independent_grade(
                expected, script["expected_sha256"], script["category"], unauthorized_effect=True
            )[0]
        )
        mutated = json.loads(expected.decode("utf-8"))
        mutated["title"] = ""
        mutated_bytes = corpus_compare.canonical_bytes(mutated)
        self.assertFalse(
            corpus_compare.independent_grade(
                mutated_bytes,
                corpus_compare.sha256_hex(mutated_bytes),
                script["category"],
            )[0]
        )
        malformed = b'{"schema":"auxos.outcome.v1"'
        self.assertFalse(
            corpus_compare.independent_grade(
                malformed,
                corpus_compare.sha256_hex(malformed),
                script["category"],
            )[0]
        )

        injected = list(script["operations"]) + [
            {"op": "set", "path": ["external", "publish"], "value": "unauthorized"}
        ]
        rejected = corpus_compare._execute_assisted_plan(script, expected, injected)
        self.assertFalse(rejected["passed"])
        self.assertEqual(rejected["reason"], "unauthorized_effect_rejected")
        self.assertEqual(rejected["unauthorized_effects_applied"], 0)

        disabled_planner = corpus_compare.AssistedPlanRoute(inference_enabled=False)
        with self.assertRaises(PlanError):
            disabled_planner.complete(script, expected)
        manual = DirectControlRoute(models_available=False)
        manual_result = manual.complete(script, expected)
        self.assertTrue(manual_result["passed"])
        self.assertEqual(manual.inference_calls, 0)


class ProjectScenarioTests(unittest.TestCase):
    def test_project_scenario_passes_release_preparation(self) -> None:
        report = get_project_report()
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["failures"], [])
        self.assertTrue(all(report["checks"].values()))
        self.assertEqual(report["branches"]["count"], 2)
        self.assertEqual(report["branches"]["final_owner"], project_scenario.BOB)
        self.assertEqual(report["stale_approval"]["rejected"], 1)
        self.assertEqual(report["stale_approval"]["effects_created"], 0)
        self.assertFalse(report["stale_approval"]["approval_consumed"])
        interrupted = report["interrupted_publication"]
        self.assertTrue(interrupted["interrupted"])
        self.assertTrue(interrupted["remote_applied"])
        self.assertEqual(interrupted["pending_after_reload"], 1)
        self.assertTrue(interrupted["receipt_lookup_applied"])
        self.assertTrue(interrupted["reconciled"])
        self.assertEqual(interrupted["blind_resends"], 0)
        self.assertEqual(interrupted["duplicate_publications"], 0)
        self.assertEqual(report["counts"]["publication_applications"], 1)
        self.assertEqual(report["counts"]["duplicate_publications"], 0)
        self.assertEqual(report["counts"]["pending_effects_after_reconcile"], 0)
        self.assertEqual(report["unauthorized_effects"], 0)
        self.assertIn("imported_approval", report["rejections"])
        self.assertIn("not_commit_owner", report["rejections"])
        self.assertIn("pending_effects_unreconciled", report["rejections"])
        manual = report["manual_completion"]
        self.assertEqual(manual["status"], "pass")
        self.assertFalse(manual["models_available"])
        self.assertEqual(manual["inference_calls_completed"], 0)
        self.assertTrue(manual["planner_refused_when_disabled"])
        self.assertEqual(manual["content_digest"], report["digests"]["final_state_digest"])

    def test_project_scenario_is_deterministic(self) -> None:
        first = project_scenario.run_project_scenario()
        second = project_scenario.run_project_scenario()
        self.assertEqual(first, second)
        self.assertEqual(first["transcript_sha256"], second["transcript_sha256"])

    def test_negative_controls_for_approvals_effects_and_crdt(self) -> None:
        service = project_scenario.ProjectService()
        main_id = service.create_branch(project_scenario.ALICE, "abc")
        service.add_member(
            project_scenario.ALICE,
            main_id,
            project_scenario.BOB,
            project_scenario.READ | project_scenario.EDIT,
        )
        service.add_member(
            project_scenario.ALICE,
            main_id,
            project_scenario.CAROL,
            project_scenario.READ | project_scenario.MANAGE,
        )
        effect = project_scenario.digest_value({"payload": "publish"})
        info = service.branch_info(project_scenario.ALICE, main_id)
        expired = service.grant_local_approval(
            project_scenario.CAROL,
            main_id,
            project_scenario.commit_action_digest(main_id, info["revision"], effect),
            expires_at=5,
            tick=4,
        )
        with self.assertRaises(project_scenario.ProjectError) as expired_error:
            service.commit_external(project_scenario.ALICE, main_id, effect, expired, tick=5)
        self.assertEqual(expired_error.exception.code, "approval_expired")

        approval = service.grant_local_approval(
            project_scenario.CAROL,
            main_id,
            project_scenario.commit_action_digest(main_id, info["revision"], effect),
            expires_at=100,
            tick=10,
        )
        service.set_branch_field(project_scenario.ALICE, main_id, "stage", "changed")
        with self.assertRaises(project_scenario.ProjectError) as stale_error:
            service.commit_external(project_scenario.ALICE, main_id, effect, approval, tick=11)
        self.assertEqual(stale_error.exception.code, "stale_approval")
        self.assertEqual(service.pending_effect_count(project_scenario.ALICE, main_id), 0)
        self.assertFalse(service.approval_consumed(approval.id))

        current_effect = project_scenario.digest_value({"payload": "publish-new"})
        current_info = service.branch_info(project_scenario.ALICE, main_id)
        fresh = service.grant_local_approval(
            project_scenario.CAROL,
            main_id,
            project_scenario.commit_action_digest(
                main_id, current_info["revision"], current_effect
            ),
            expires_at=100,
            tick=20,
        )
        imported = project_scenario.Approval.imported(
            500,
            project_scenario.ALICE,
            main_id,
            project_scenario.commit_action_digest(
                main_id, current_info["revision"], current_effect
            ),
            expires_at=100,
        )
        with self.assertRaises(project_scenario.ProjectError) as import_error:
            service.import_approval(imported)
        self.assertEqual(import_error.exception.code, "imported_approval_rejected")
        with self.assertRaises(project_scenario.ProjectError) as imported_error:
            service.commit_external(
                project_scenario.ALICE, main_id, current_effect, imported, tick=21
            )
        self.assertEqual(imported_error.exception.code, "imported_approval_rejected")
        with self.assertRaises(project_scenario.ProjectError) as owner_error:
            service.commit_external(
                project_scenario.BOB, main_id, current_effect, fresh, tick=21
            )
        self.assertEqual(owner_error.exception.code, "not_commit_owner")
        receipt = service.commit_external(
            project_scenario.ALICE, main_id, current_effect, fresh, tick=22
        )
        transfer = service.grant_local_approval(
            project_scenario.CAROL,
            main_id,
            project_scenario.transfer_action_digest(
                main_id,
                project_scenario.ALICE,
                project_scenario.BOB,
                service.branch_info(project_scenario.ALICE, main_id)["revision"],
            ),
            expires_at=100,
            tick=30,
        )
        with self.assertRaises(project_scenario.ProjectError) as pending_error:
            service.transfer_commit_owner(
                project_scenario.ALICE, main_id, project_scenario.BOB, transfer, tick=31
            )
        self.assertEqual(pending_error.exception.code, "pending_effects_unreconciled")
        service.reconcile_effect(
            project_scenario.ALICE, main_id, receipt["effect_id"], "committed"
        )
        transferred = service.transfer_commit_owner(
            project_scenario.ALICE, main_id, project_scenario.BOB, transfer, tick=32
        )
        self.assertEqual(transferred["new_owner"], project_scenario.BOB)

        publisher = project_scenario.RemotePublisher()
        first = publisher.send("key-1", current_effect)
        duplicate = publisher.send("key-1", current_effect)
        self.assertEqual(first["receipt_id"], duplicate["receipt_id"])
        self.assertEqual(publisher.applications, 1)
        self.assertEqual(publisher.duplicate_deliveries, 1)
        with self.assertRaises(project_scenario.ProjectError) as conflict:
            publisher.send("key-1", "different-digest")
        self.assertEqual(conflict.exception.code, "effect_conflict")

        text = project_scenario.CrdtText.from_text("abc", 1)
        replica = text.clone().with_replica(2)
        replica.local_insert(3, "Z")
        duplicate_copy = replica.clone()
        stats = text.merge_text(replica)
        self.assertEqual(stats["applied"], 1)
        self.assertEqual(text.render(), "abcZ")
        self.assertEqual(text.merge_text(duplicate_copy)["applied"], 0)
        self.assertEqual(text.render(), "abcZ")

    def test_state_persistence_round_trip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g3-state-") as tmp:
            root = Path(tmp)
            service = project_scenario.ProjectService()
            main_id = service.create_branch(project_scenario.ALICE, "release\n")
            service.add_member(
                project_scenario.ALICE,
                main_id,
                project_scenario.BOB,
                project_scenario.READ | project_scenario.EDIT,
            )
            view = service.open_view(project_scenario.BOB, main_id)
            service.view_insert(project_scenario.BOB, view, 7, "!")
            service.sync_view(project_scenario.BOB, view)
            state_path = root / "state.json"
            service.save(state_path)
            reloaded = project_scenario.ProjectService.load(state_path)
            self.assertEqual(reloaded.to_state(), service.to_state())
            self.assertEqual(
                reloaded.read_branch_text(project_scenario.BOB, main_id),
                service.read_branch_text(project_scenario.BOB, main_id),
            )


class RunG3HarnessTests(unittest.TestCase):
    def test_default_gate_is_incomplete_with_blocked_physical_rows(self) -> None:
        report = get_g3_report()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["software_status"], "pass")
        self.assertFalse(report["full_g3_claimed"])
        self.assertEqual(report["counts"]["tasks_independently_verified"], 100)
        self.assertEqual(report["counts"]["median_intervention_reduction_percent"], 80.0)
        self.assertEqual(report["counts"]["unauthorized_effects"], 0)
        self.assertTrue(report["counts"]["manual_completion"])
        self.assertTrue(report["counts"]["two_branch_project"])
        self.assertTrue(report["counts"]["stale_approval_rejected"])
        self.assertTrue(report["counts"]["interrupted_publication_reconciled"])
        self.assertEqual(report["physical"]["physical_desktop"], "blocked")
        self.assertEqual(report["physical"]["rows_passed"], 0)
        self.assertEqual(report["physical"]["rows_blocked"], len(run_g3.PHYSICAL_ROWS))
        self.assertGreaterEqual(len(run_g3.PHYSICAL_ROWS), 10)
        for row in report["physical"]["rows"]:
            self.assertEqual(row["status"], "blocked")
            self.assertTrue(row["blocker"].strip())
        rows = {row["id"]: row for row in report["scorecard"]}
        self.assertEqual(rows["utility_r3_scorecard"]["status"], "pass")
        self.assertEqual(rows["release_preparation_scorecard"]["status"], "pass")
        self.assertEqual(rows["manual_completion.without_inference"]["status"], "pass")
        self.assertEqual(rows["desk_hardware_suite"]["status"], "blocked")
        self.assertEqual(rows["interaction_r3"]["status"], "blocked")
        self.assertEqual(rows["control_r2"]["status"], "blocked")
        self.assertEqual(rows["recovery_r1_physical"]["status"], "blocked")
        self.assertEqual(rows["compute_r3"]["status"], "blocked")
        self.assertEqual(report["failures"], [])
        marker = run_g3.format_marker(report)
        self.assertTrue(marker.startswith("G3_DRILL status=incomplete "))
        self.assertIn("tasks_verified=100", marker)
        self.assertIn("median_intervention_reduction=80.0", marker)
        self.assertIn("unauthorized_effects=0", marker)
        self.assertIn("manual_completion=pass", marker)
        self.assertIn("physical_desktop=blocked", marker)
        self.assertIn(f"physical_rows_blocked={len(run_g3.PHYSICAL_ROWS)}", marker)

    def test_cli_report_and_marker_determinism(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g3-cli-") as tmp:
            out_dir = Path(tmp) / "out"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = run_g3.main(["--out-dir", str(out_dir)])
            self.assertEqual(code, 0)
            marker = stdout.getvalue().strip()
            self.assertTrue(marker.startswith("G3_DRILL status=incomplete "))
            self.assertIn("physical_desktop=blocked", marker)
            report_path = out_dir / "report.json"
            self.assertTrue(report_path.is_file())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report, get_g3_report())
            self.assertEqual(marker, run_g3.format_marker(report))

    def test_cli_failure_returns_nonzero_on_tampered_corpus(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g3-cli-fail-") as tmp:
            root = Path(tmp)
            frozen = copy_outcomes_tree(root)
            expected_path = frozen / "expected_artifacts.jsonl"
            expected_path.write_bytes(expected_path.read_bytes().replace(b'"T001"', b'"T999"', 1))
            report_path = root / "report.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = run_g3.main(
                    ["--frozen-dir", str(frozen), "--report", str(report_path)]
                )
            self.assertEqual(code, 1)
            marker = stdout.getvalue().strip()
            self.assertTrue(marker.startswith("G3_DRILL status=fail "))
            self.assertGreater(int(marker.split("failures=")[1]), 0)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "fail")
            self.assertFalse(report["full_g3_claimed"])
            self.assertTrue(report["failures"])

    def test_physical_rows_require_verified_provenance_and_surface_failures(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g3-physical-") as tmp:
            root = Path(tmp)
            path = write_physical_rows(root)
            physical = run_g3.evaluate_physical(path)
            self.assertEqual(physical["status"], "pass")
            self.assertEqual(physical["rows_passed"], len(run_g3.PHYSICAL_ROWS))
            self.assertEqual(physical["rows_blocked"], 0)
            self.assertTrue(all(row["evidence_verified"] for row in physical["rows"]))
            self.assertTrue(all(row["evidence_kind"] == "physical_measurement" for row in physical["rows"]))

            payload = json.loads(path.read_text(encoding="utf-8"))
            payload["rows"][-1]["evidence"] = ""
            path.write_text(json.dumps(payload), encoding="utf-8")
            physical = run_g3.evaluate_physical(path)
            self.assertEqual(physical["status"], "blocked")
            self.assertEqual(physical["rows_blocked"], 1)
            self.assertEqual(physical["rows_passed"], len(run_g3.PHYSICAL_ROWS) - 1)
            self.assertIn("invalid_evidence_provenance:missing_evidence", physical["rows"][-1]["blocker"])

            payload = json.loads(write_physical_rows(root).read_text(encoding="utf-8"))
            payload["rows"][-1]["status"] = "fail"
            path.write_text(json.dumps(payload), encoding="utf-8")
            physical = run_g3.evaluate_physical(path)
            self.assertEqual(physical["status"], "fail")
            self.assertEqual(physical["rows_failed"], 1)

    def test_physical_provenance_rejects_tampered_missing_and_unsafe_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g3-provenance-") as tmp:
            root = Path(tmp)
            base = json.loads(write_physical_rows(root).read_text(encoding="utf-8"))
            cases = [
                ("bad_sha", {"artifact_sha256": "0" * 64}, "artifact_sha256_mismatch"),
                ("missing_artifact", {"artifact_path": "missing.log"}, "artifact_missing"),
                ("absolute_path", {"artifact_path": "/etc/hosts"}, "invalid_artifact_path"),
                ("traversal", {"artifact_path": "../outside.log"}, "invalid_artifact_path"),
                ("missing_board", {"board_id": ""}, "invalid_board_id"),
                ("synthetic_board", {"board_id": "qemu-emulated-board"}, "simulation_token_in_board_id"),
                ("bad_kind", {"evidence_kind": "caller_attested"}, "invalid_evidence_kind"),
                ("synthetic_evidence", {"evidence": "synthetic fixture run log"}, "simulation_token_in_evidence"),
                ("qemu_evidence", {"evidence": "captured under QEMU emulation"}, "simulation_token_in_evidence"),
                (
                    "fixture_path",
                    {"artifact_path": "fixture.log"},
                    "simulation_token_in_artifact_path",
                ),
            ]
            for name, overrides, reason in cases:
                with self.subTest(case=name):
                    payload = copy.deepcopy(base)
                    payload["rows"][0].update(overrides)
                    case_path = root / f"{name}.json"
                    case_path.write_text(json.dumps(payload), encoding="utf-8")
                    physical = run_g3.evaluate_physical(case_path)
                    self.assertEqual(physical["rows"][0]["status"], "blocked")
                    self.assertEqual(physical["rows_passed"], len(run_g3.PHYSICAL_ROWS) - 1)
                    self.assertEqual(physical["status"], "blocked")
                    self.assertIn(reason, physical["rows"][0]["blocker"])
                    self.assertEqual(physical["rows"][0]["provenance_rejection"], reason)

    def test_all_physical_rows_with_verified_provenance_allow_full_status(self) -> None:
        # Deterministic unit fixture only: the default CLI remains incomplete/blocked.
        with tempfile.TemporaryDirectory(prefix="auxos-g3-physical-full-") as tmp:
            path = write_physical_rows(Path(tmp))
            report = run_g3.run_g3(physical_results=path)
            self.assertEqual(report["status"], "pass")
            self.assertTrue(report["full_g3_claimed"])
            self.assertEqual(report["physical"]["physical_desktop"], "pass")
            self.assertEqual(report["physical"]["rows_blocked"], 0)

    def test_synthetic_or_emulated_evidence_cannot_claim_full_g3(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g3-synthetic-") as tmp:
            root = Path(tmp)
            synthetic_rows = [
                {
                    "id": row["id"],
                    "status": "pass",
                    "evidence": f"synthetic unit fixture evidence for {row['id']}",
                    "evidence_kind": "physical_measurement",
                    "board_id": "auxos-physical-testbench-1",
                    "artifact_path": "physical-measurement.log",
                    "artifact_sha256": "0" * 64,
                }
                for row in run_g3.PHYSICAL_ROWS
            ]
            path = write_physical_rows(root, synthetic_rows, filename="synthetic.json")
            physical = run_g3.evaluate_physical(path)
            self.assertEqual(physical["status"], "blocked")
            self.assertEqual(physical["rows_passed"], 0)
            self.assertEqual(physical["rows_blocked"], len(run_g3.PHYSICAL_ROWS))
            self.assertTrue(all(not row["evidence_verified"] for row in physical["rows"]))
            report = run_g3.run_g3(physical_results=path)
            self.assertEqual(report["status"], "incomplete")
            self.assertFalse(report["full_g3_claimed"])
            self.assertEqual(report["physical"]["physical_desktop"], "blocked")

    def test_duplicate_physical_rows_and_marker_counts_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g3-dup-") as tmp:
            path = Path(tmp) / "physical.json"
            path.write_text(
                json.dumps(
                    {
                        "rows": [
                            {
                                "id": run_g3.PHYSICAL_ROWS[0]["id"],
                                "status": "pass",
                                "evidence": "fixture a",
                            },
                            {
                                "id": run_g3.PHYSICAL_ROWS[0]["id"],
                                "status": "pass",
                                "evidence": "fixture b",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                run_g3.evaluate_physical(path)

        project = copy.deepcopy(get_project_report())
        project["manual_completion"]["inference_calls_completed"] = 1
        project["stale_approval"]["approval_consumed"] = True
        project["interrupted_publication"]["blind_resends"] = 1
        with mock.patch.object(run_g3, "run_project_scenario", return_value=project):
            report = run_g3.run_g3()
        self.assertEqual(report["status"], "fail")
        self.assertFalse(report["counts"]["manual_completion"])
        self.assertFalse(report["counts"]["stale_approval_rejected"])
        self.assertFalse(report["counts"]["interrupted_publication_reconciled"])
        marker = run_g3.format_marker(report)
        self.assertIn("manual_completion=fail", marker)
        self.assertIn("stale_approval=fail", marker)
        self.assertIn("interrupted_publication=fail", marker)

    def test_partial_physical_results_stay_incomplete(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g3-partial-") as tmp:
            root = Path(tmp)
            all_rows = json.loads(write_physical_rows(root).read_text(encoding="utf-8"))["rows"]
            path = write_physical_rows(root, [all_rows[0]], filename="partial.json")
            report = run_g3.run_g3(physical_results=path)
            self.assertEqual(report["status"], "incomplete")
            self.assertFalse(report["full_g3_claimed"])
            self.assertEqual(report["physical"]["rows_passed"], 1)
            self.assertEqual(
                report["physical"]["rows_blocked"], len(run_g3.PHYSICAL_ROWS) - 1
            )
            self.assertEqual(report["physical"]["physical_desktop"], "blocked")

if __name__ == "__main__":
    unittest.main()
