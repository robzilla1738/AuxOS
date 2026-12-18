"""Honesty and protocol tests for the AuxOS G5 final integration gate."""

from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

G5_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(G5_DIR))

import g5_gate  # noqa: E402

PROTOCOLS = g5_gate.load_protocols(g5_gate.DEFAULT_PROTOCOLS)
ENVIRONMENT = g5_gate.load_environment(g5_gate.DEFAULT_ENVIRONMENT)
SHA = "a" * 64


def valid_claims(task: str) -> list[dict]:
    return [
        {
            "claim_id": f"{task}-C1",
            "statement": f"{task} frozen protocol evaluation passes",
            "status": "pass",
        }
    ]


def valid_metrics(task: str) -> dict:
    if task == "MOVE":
        return {
            "origin_arch": "x86_64",
            "target_arch": "aarch64",
            "disconnect_origin_during_handoff": True,
            "edit_preservation": True,
            "fresh_authorization": True,
            "no_duplicate_external_effect": True,
            "pending_effects_reconciled": True,
            "unauthorized_effects": 0,
        }
    if task == "POOL":
        return {
            "declared_suite": "g5-frozen-suite",
            "local_median_joules_per_accepted_task": 10.0,
            "delegated_median_joules_per_accepted_task": 7.5,
            "median_energy_reduction_percent": 25.0,
            "quality_local_percent": 99.0,
            "quality_delegated_percent": 99.0,
            "energy_accounting": {
                "both_ends": True,
                "transfer": True,
                "standby": True,
            },
            "authenticated_workers": True,
            "scoped_inputs": True,
            "cancellation_supported": True,
            "bounded_leases": True,
            "unauthorized_data_releases": 0,
        }
    if task == "FORK":
        return {
            "held_out_total": 20,
            "correct_directions": 16,
            "uncertainty_reported": True,
            "all_errors_reported": True,
            "errors": [
                {"comparison_id": f"held-out-{index}"} for index in range(4)
            ],
            "isolated_snapshots": True,
            "real_external_effects": 0,
        }
    if task == "MIGRATE":
        return {
            "selected_property": "acknowledged objects survive interrupted migration",
            "proof_artifacts_checked": True,
            "proof_artifacts": [
                {"path": "proofs/migration/retention.smt2", "sha256": "b" * 64}
            ],
            "model_coverage": "all observed implementation transitions covered",
            "implementation_gaps_reported": True,
            "implementation_gaps": [],
            "interrupted_migrations_tested": 100,
            "acknowledged_objects_lost": 0,
            "native_transitions_compared": 100,
        }
    if task == "G4":
        spec = PROTOCOLS["evaluations"]["G4"]["spec"]
        return {
            "independent_rebuild": True,
            "payload_sha256s": ["c" * 64, "c" * 64],
            "unsigned_payloads_byte_identical": True,
            "booted_result": True,
            "activation_interrupted": True,
            "restored_with_acknowledged_data_intact": True,
            "acknowledged_data_lost": 0,
            "proof_scope_published": True,
            "guest_native_builds": 0,
            "separation_boundaries": {
                boundary: True for boundary in spec["required_separation_boundaries"]
            },
            "independent_machines": 2,
        }
    raise AssertionError(task)


def valid_environment(task: str) -> dict:
    if task == "MOVE":
        return {
            "evidence_class": "physical_cross_device",
            "hardware": ["x86_64-device-a", "aarch64-device-b"],
        }
    if task == "POOL":
        return {
            "evidence_class": "physical_delegated_compute",
            "hardware": ["worker-x86_64", "worker-aarch64"],
        }
    if task == "FORK":
        return {
            "evidence_class": "withheld_hardware",
            "hardware": ["withheld-board-1"],
        }
    if task == "MIGRATE":
        return {
            "evidence_class": "native_storage_evidence",
            "hardware": ["native-host-1"],
        }
    if task == "G4":
        return {
            "evidence_class": "independent_self_host",
            "hardware": ["clean-machine-a", "clean-machine-b"],
        }
    raise AssertionError(task)


def valid_report(task: str) -> dict:
    entry = PROTOCOLS["evaluations"][task]
    return {
        "schema_version": 1,
        "task": task,
        "protocol_id": entry["protocol_id"],
        "protocol_sha256": g5_gate.protocol_digest(entry, "evaluation"),
        "status": "pass",
        "environment": valid_environment(task),
        "metrics": valid_metrics(task),
        "claims": valid_claims(task),
        "blockers": [],
        "evidence": {
            "harness_revision": "g5-test-rev",
            "redacted": True,
            "artifacts": [SHA],
        },
    }


def valid_regression(task: str) -> dict:
    entry = PROTOCOLS["prior_regressions"][task]
    return {
        "schema_version": 1,
        "task": task,
        "protocol_id": entry["protocol_id"],
        "protocol_sha256": g5_gate.protocol_digest(entry, "regression"),
        "status": "pass",
        "marker": f"{entry['marker_prefix']} status=pass tests=1",
        "blockers": [],
    }


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class GateFixture:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.reports_dir = root / "reports"
        self.regressions_dir = root / "regressions"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.regressions_dir.mkdir(parents=True, exist_ok=True)
        self.reports = {
            task: valid_report(task) for task in g5_gate.EVALUATION_TASKS
        }
        self.regressions = {
            task: valid_regression(task) for task in g5_gate.REGRESSION_TASKS
        }
        self.environment_path = root / "environment.json"
        unblocked = copy.deepcopy(ENVIRONMENT)
        for entry in unblocked["prerequisites"].values():
            entry["status"] = "available"
        write_json(self.environment_path, unblocked)

    def flush(self) -> None:
        for task, report in self.reports.items():
            write_json(self.reports_dir / f"{task}.json", report)
        for task, report in self.regressions.items():
            write_json(self.regressions_dir / f"{task}.json", report)

    def run(
        self,
        *,
        environment_path: Path | None = None,
        run_regressions: bool = False,
    ) -> dict:
        self.flush()
        return g5_gate.run_gate(
            repo_root=self.root,
            protocols_path=g5_gate.DEFAULT_PROTOCOLS,
            environment_path=(
                environment_path
                if environment_path is not None
                else self.environment_path
            ),
            reports_dir=self.reports_dir,
            regressions_dir=self.regressions_dir,
            run_regressions=run_regressions,
        )


class FrozenProtocolTests(unittest.TestCase):
    def test_frozen_ids_and_thresholds(self) -> None:
        self.assertEqual(PROTOCOLS["gate"], "G5")
        self.assertEqual(PROTOCOLS["release"], 5)
        expected_ids = {
            "MOVE": "auxos.g5.move.frozen.v1",
            "POOL": "auxos.g5.pool.frozen.v1",
            "FORK": "auxos.g5.fork.frozen.v1",
            "MIGRATE": "auxos.g5.migrate.frozen.v1",
            "G4": "auxos.g5.g4.frozen.v1",
            "CORPUS": "auxos.g5.regression.corpus.frozen.v1",
            "LIFE": "auxos.g5.regression.life.frozen.v1",
            "RECOVER": "auxos.g5.regression.recover.frozen.v1",
        }
        self.assertEqual(PROTOCOLS["frozen_protocol_ids"], expected_ids)
        digests = {
            g5_gate.protocol_digest(PROTOCOLS["evaluations"][task], "evaluation")
            for task in g5_gate.EVALUATION_TASKS
        }
        digests.update(
            g5_gate.protocol_digest(PROTOCOLS["prior_regressions"][task], "regression")
            for task in g5_gate.REGRESSION_TASKS
        )
        self.assertTrue(all(g5_gate.HEX64_RE.match(item) for item in digests))
        self.assertEqual(len(digests), len(expected_ids))
        self.assertEqual(
            PROTOCOLS["evaluations"]["POOL"]["spec"][
                "minimum_median_energy_reduction_percent"
            ],
            25.0,
        )
        self.assertEqual(
            PROTOCOLS["evaluations"]["FORK"]["spec"]["held_out_total"], 20
        )
        self.assertEqual(
            PROTOCOLS["evaluations"]["FORK"]["spec"]["minimum_correct_directions"],
            16,
        )
        self.assertEqual(
            PROTOCOLS["evaluations"]["MOVE"]["spec"]["architectures"],
            ["x86_64", "aarch64"],
        )

    def test_default_environment_blocks_physical_cross_device_and_self_host(self) -> None:
        expected_blocked = {
            "physical_cross_device",
            "physical_delegated_compute",
            "withheld_hardware",
            "independent_self_host",
        }
        blocked = {
            name
            for name, entry in ENVIRONMENT["prerequisites"].items()
            if entry["status"] == "blocked"
        }
        self.assertEqual(blocked, expected_blocked)
        g5_gate.validate_coverage(PROTOCOLS, ENVIRONMENT)


class GateHonestyTests(unittest.TestCase):
    def test_default_run_is_incomplete_with_missing_and_blocked_rows(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-default-") as tmp:
            report = g5_gate.run_gate(
                repo_root=Path(tmp),
                protocols_path=g5_gate.DEFAULT_PROTOCOLS,
                environment_path=g5_gate.DEFAULT_ENVIRONMENT,
            )
        self.assertEqual(report["status"], "incomplete")
        self.assertTrue(report["status_line"].startswith("G5_DRILL status=incomplete "))
        for task in g5_gate.EVALUATION_TASKS:
            self.assertEqual(report["evaluations"][task]["status"], "missing")
            self.assertIn(f"missing_report:{task}", report["blockers"])
        for task in g5_gate.REGRESSION_TASKS:
            self.assertEqual(report["prior_regressions"][task]["status"], "missing")
            self.assertIn(f"missing_regression:{task}", report["blockers"])
        for name in (
            "physical_cross_device",
            "physical_delegated_compute",
            "withheld_hardware",
            "independent_self_host",
        ):
            self.assertIn(f"prerequisite_blocked:{name}", report["blockers"])
        self.assertFalse(report["honesty"]["all_reports_present"])
        self.assertFalse(report["honesty"]["all_evaluations_pass"])
        self.assertFalse(report["honesty"]["all_prior_regressions_pass"])
        self.assertFalse(report["honesty"]["all_prerequisites_available"])

    def test_perfect_reports_cannot_override_blocked_prerequisites(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-blocked-") as tmp:
            fixture = GateFixture(Path(tmp))
            report = fixture.run(environment_path=g5_gate.DEFAULT_ENVIRONMENT)
        self.assertEqual(report["status"], "incomplete")
        self.assertNotIn("status=pass", report["status_line"])
        for task, requirement in (
            ("MOVE", "physical_cross_device"),
            ("POOL", "physical_delegated_compute"),
            ("FORK", "withheld_hardware"),
            ("G4", "independent_self_host"),
        ):
            row = report["evaluations"][task]
            self.assertEqual(row["status"], "blocked")
            self.assertIn(f"prerequisite_blocked:{requirement}", row["blockers"])
        self.assertEqual(report["evaluations"]["MIGRATE"]["status"], "pass")
        self.assertFalse(report["honesty"]["all_prerequisites_available"])
        self.assertTrue(report["honesty"]["all_reports_present"])
        self.assertFalse(report["honesty"]["all_evaluations_pass"])
        self.assertTrue(report["blocked_prerequisites"])

    def test_complete_requires_every_row_and_prerequisite_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-complete-") as tmp:
            fixture = GateFixture(Path(tmp))
            report = fixture.run()
        self.assertEqual(report["status"], "pass")
        self.assertTrue(report["status_line"].startswith("G5_DRILL status=pass "))
        self.assertTrue(report["status_line"].endswith(" blockers=none"))
        self.assertEqual(report["blockers"], [])
        self.assertEqual(report["open_failed_claims"], [])
        self.assertTrue(report["honesty"]["all_reports_present"])
        self.assertTrue(report["honesty"]["all_evaluations_pass"])
        self.assertTrue(report["honesty"]["all_prior_regressions_pass"])
        self.assertTrue(report["honesty"]["all_protocols_match"])
        self.assertTrue(report["honesty"]["all_prerequisites_available"])
        self.assertTrue(report["honesty"]["all_open_failed_claims_have_reproducible_counterexamples"])

    def test_missing_row_prevents_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-missing-") as tmp:
            fixture = GateFixture(Path(tmp))
            del fixture.reports["FORK"]
            report = fixture.run()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["evaluations"]["FORK"]["status"], "missing")
        self.assertIn("missing_report:FORK", report["blockers"])
        self.assertFalse(report["honesty"]["all_evaluations_pass"])
        self.assertIn("evaluations=MOVE:pass,POOL:pass,FORK:missing", report["status_line"])

    def test_failed_evaluation_preserves_open_claim_and_counterexample(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-failed-claim-") as tmp:
            fixture = GateFixture(Path(tmp))
            counterexample = {
                "reproduction": "python3 -B research/continuity/repro.py --case disconnect-01",
                "expected": "no duplicate external effect after reconnect",
                "observed": "duplicate external effect emitted once after reconnect",
            }
            fixture.reports["MOVE"] = {
                **valid_report("MOVE"),
                "status": "fail",
                "claims": [
                    {
                        "claim_id": "MOVE-C2",
                        "statement": "origin disconnect prevents duplicate external effects",
                        "status": "open",
                        "counterexample": counterexample,
                    }
                ],
                "blockers": ["MOVE-C2"],
            }
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertTrue(report["status_line"].startswith("G5_DRILL status=fail "))
        self.assertEqual(report["evaluations"]["MOVE"]["status"], "fail")
        self.assertEqual(len(report["open_failed_claims"]), 1)
        claim = report["open_failed_claims"][0]
        self.assertEqual(claim["task"], "MOVE")
        self.assertEqual(claim["claim_id"], "MOVE-C2")
        self.assertEqual(claim["status"], "open")
        self.assertEqual(claim["counterexample"], counterexample)
        self.assertTrue(claim["counterexample_valid"])
        self.assertEqual(
            claim["counterexample_sha256"], g5_gate.sha256_json(counterexample)
        )
        self.assertIn("evaluation_failed:MOVE", report["blockers"])

    def test_failed_evaluation_without_counterexample_is_not_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-no-counterexample-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.reports["FORK"] = {
                **valid_report("FORK"),
                "status": "fail",
                "claims": [
                    {
                        "claim_id": "FORK-C1",
                        "statement": "prediction threshold missed",
                        "status": "fail",
                    }
                ],
            }
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertNotIn("status=pass", report["status_line"])
        self.assertEqual(len(report["open_failed_claims"]), 1)
        self.assertFalse(report["open_failed_claims"][0]["counterexample_valid"])
        self.assertTrue(
            any("counterexample_invalid" in item for item in report["blockers"])
        )
        self.assertFalse(
            report["honesty"]["all_open_failed_claims_have_reproducible_counterexamples"]
        )

    def test_fail_report_with_no_failed_claim_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-fail-no-claim-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.reports["MIGRATE"] = {
                **valid_report("MIGRATE"),
                "status": "fail",
                "claims": valid_claims("MIGRATE"),
            }
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertIn("missing_counterexample:MIGRATE", report["blockers"])

    def test_pass_report_cannot_hide_open_failed_claim(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-claim-conflict-") as tmp:
            fixture = GateFixture(Path(tmp))
            counterexample = {
                "reproduction": "python3 -B research/prediction/repro.py --case 19",
                "expected": "direction predicted correctly",
                "observed": "direction reversed",
            }
            fixture.reports["FORK"] = {
                **valid_report("FORK"),
                "claims": [
                    *valid_claims("FORK"),
                    {
                        "claim_id": "FORK-C2",
                        "statement": "all held-out directions predicted",
                        "status": "fail",
                        "counterexample": counterexample,
                    },
                ],
            }
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["evaluations"]["FORK"]["status"], "fail")
        self.assertIn("claim_conflict:FORK:FORK-C2:fail", report["blockers"])
        self.assertEqual(len(report["open_failed_claims"]), 1)
        self.assertEqual(report["open_failed_claims"][0]["claim_id"], "FORK-C2")

    def test_placeholder_counterexample_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-placeholder-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.reports["POOL"] = {
                **valid_report("POOL"),
                "status": "fail",
                "claims": [
                    {
                        "claim_id": "POOL-C1",
                        "statement": "energy target missed",
                        "status": "fail",
                        "counterexample": {
                            "reproduction": "TODO",
                            "expected": "25% reduction",
                            "observed": "10% reduction",
                        },
                    }
                ],
            }
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertFalse(
            report["open_failed_claims"][0]["counterexample_valid"]
        )
        self.assertIn(
            "invalid_claim:POOL:counterexample_invalid:POOL-C1:reproduction_placeholder",
            report["blockers"],
        )

    def test_protocol_id_and_digest_mismatch_rejected(self) -> None:
        for field, value, code in (
            ("protocol_id", "auxos.g5.move.wrong.v1", "protocol_id_mismatch"),
            ("protocol_sha256", "0" * 64, "protocol_sha256_mismatch"),
        ):
            with self.subTest(field=field):
                with tempfile.TemporaryDirectory(prefix="auxos-g5-proto-") as tmp:
                    fixture = GateFixture(Path(tmp))
                    fixture.reports["MOVE"][field] = value
                    report = fixture.run()
                self.assertEqual(report["status"], "fail")
                self.assertEqual(report["evaluations"]["MOVE"]["status"], "fail")
                self.assertIn(f"invalid_report:MOVE:{code}", report["blockers"])
                self.assertFalse(report["honesty"]["all_protocols_match"])

    def test_environment_mismatch_or_insufficient_hardware_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-env-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.reports["MOVE"]["environment"] = {
                "evidence_class": "simulated_software",
                "hardware": ["x86_64-sim", "aarch64-sim"],
            }
            report = fixture.run()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["evaluations"]["MOVE"]["status"], "blocked")
        self.assertIn(
            "environment_insufficient:MOVE:simulated_software",
            report["evaluations"]["MOVE"]["blockers"],
        )
        self.assertNotIn("status=pass", report["status_line"])

        with tempfile.TemporaryDirectory(prefix="auxos-g5-hw-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.reports["MOVE"]["environment"] = {
                "evidence_class": "physical_cross_device",
                "hardware": ["x86_64-device-a", "x86_64-device-b"],
            }
            report = fixture.run()
        self.assertEqual(report["evaluations"]["MOVE"]["status"], "blocked")
        self.assertIn(
            "environment_hardware_insufficient:MOVE:aarch64",
            report["evaluations"]["MOVE"]["blockers"],
        )
        self.assertEqual(report["status"], "incomplete")

    def test_threshold_failures_and_metric_inconsistency_fail_gate(self) -> None:
        mutations = [
            (
                "POOL",
                lambda report: report["metrics"].__setitem__(
                    "median_energy_reduction_percent", 24.9
                ),
                "metric_failed:POOL:median_energy_reduction_percent",
            ),
            (
                "POOL",
                lambda report: report["metrics"].__setitem__(
                    "delegated_median_joules_per_accepted_task", 7.7
                ),
                "metric_inconsistent:POOL:median_energy_reduction_percent",
            ),
            (
                "FORK",
                lambda report: report["metrics"].__setitem__("correct_directions", 15),
                "metric_failed:FORK:correct_directions",
            ),
            (
                "G4",
                lambda report: report["metrics"].__setitem__(
                    "payload_sha256s", ["c" * 64, "d" * 64]
                ),
                "metric_failed:G4:payload_sha256s",
            ),
            (
                "MIGRATE",
                lambda report: report["metrics"].__setitem__(
                    "acknowledged_objects_lost", 1
                ),
                "metric_failed:MIGRATE:acknowledged_objects_lost",
            ),
            (
                "MOVE",
                lambda report: report["metrics"].__setitem__(
                    "unauthorized_effects", 1
                ),
                "metric_failed:MOVE:unauthorized_effects",
            ),
        ]
        for task, mutate, expected_blocker in mutations:
            with self.subTest(task=task, blocker=expected_blocker):
                with tempfile.TemporaryDirectory(prefix="auxos-g5-metric-") as tmp:
                    fixture = GateFixture(Path(tmp))
                    mutate(fixture.reports[task])
                    report = fixture.run()
                self.assertEqual(report["status"], "fail")
                self.assertEqual(report["evaluations"][task]["status"], "fail")
                self.assertIn(expected_blocker, report["blockers"])
                self.assertNotIn("status=pass", report["status_line"])

    def test_missing_metric_bad_evidence_or_bad_claim_status_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-schema-") as tmp:
            fixture = GateFixture(Path(tmp))
            del fixture.reports["G4"]["metrics"]["booted_result"]
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertIn("metric_missing:G4:booted_result", report["blockers"])

        with tempfile.TemporaryDirectory(prefix="auxos-g5-evidence-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.reports["G4"]["evidence"]["redacted"] = False
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertIn("invalid_report:G4:evidence_must_be_redacted", report["blockers"])

        with tempfile.TemporaryDirectory(prefix="auxos-g5-claimschema-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.reports["MOVE"]["claims"][0]["status"] = "blocked"
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertIn("claim_not_pass:MOVE:MOVE-C1:blocked", report["blockers"])

    def test_prior_regression_genuineness_and_missing_rows(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-reg-") as tmp:
            fixture = GateFixture(Path(tmp))
            del fixture.regressions["RECOVER"]
            report = fixture.run()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["prior_regressions"]["RECOVER"]["status"], "missing")
        self.assertIn("missing_regression:RECOVER", report["blockers"])
        self.assertFalse(report["honesty"]["all_reports_present"])

        with tempfile.TemporaryDirectory(prefix="auxos-g5-regfail-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.regressions["LIFE"] = {
                **valid_regression("LIFE"),
                "status": "fail",
                "marker": "LIFE_DRILL status=fail failures=1",
                "blockers": ["seed-failure"],
            }
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["prior_regressions"]["LIFE"]["status"], "fail")
        self.assertIn("regression_failed:LIFE", report["blockers"])
        self.assertIn("prior_regressions=CORPUS:pass,LIFE:fail,RECOVER:pass", report["status_line"])

        with tempfile.TemporaryDirectory(prefix="auxos-g5-regproto-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.regressions["CORPUS"]["protocol_sha256"] = "0" * 64
            report = fixture.run()
        self.assertEqual(report["status"], "fail")
        self.assertIn(
            "invalid_regression:CORPUS:protocol_sha256_mismatch", report["blockers"]
        )
        self.assertFalse(report["honesty"]["all_protocols_match"])

    def test_deterministic_output_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-cli-") as tmp:
            fixture = GateFixture(Path(tmp))
            report_a = fixture.run()
            report_b = fixture.run()
            self.assertEqual(report_a, report_b)
            self.assertEqual(
                json.dumps(report_a, sort_keys=True),
                json.dumps(report_b, sort_keys=True),
            )

            out_dir = Path(tmp) / "out"
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = g5_gate.main(
                    [
                        "--repo-root",
                        str(fixture.root),
                        "--reports-dir",
                        str(fixture.reports_dir),
                        "--regressions-dir",
                        str(fixture.regressions_dir),
                        "--environment",
                        str(fixture.environment_path),
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertTrue(
                buffer.getvalue().strip().startswith("G5_DRILL status=pass ")
            )
            saved = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["status"], "pass")

        with tempfile.TemporaryDirectory(prefix="auxos-g5-cli-default-") as tmp:
            default_root = Path(tmp)
            (default_root / "reports").mkdir()
            (default_root / "regressions").mkdir()
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = g5_gate.main(
                    [
                        "--repo-root",
                        str(default_root),
                        "--reports-dir",
                        str(default_root / "reports"),
                        "--regressions-dir",
                        str(default_root / "regressions"),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertTrue(
                buffer.getvalue().strip().startswith("G5_DRILL status=incomplete ")
            )

    def test_protocol_manifest_rejects_unsafe_paths(self) -> None:
        for mutate in (
            lambda p: p["evaluations"]["MOVE"]["report_candidates"].append(
                "../outside.json"
            ),
            lambda p: p["prior_regressions"]["CORPUS"]["report_candidates"].append(
                "/abs/report.json"
            ),
            lambda p: p["prior_regressions"]["LIFE"].update(script="../escape.py"),
        ):
            protocols = copy.deepcopy(PROTOCOLS)
            mutate(protocols)
            with tempfile.TemporaryDirectory(prefix="auxos-g5-protos-") as tmp:
                path = Path(tmp) / "protocols.json"
                write_json(path, protocols)
                with self.assertRaises(g5_gate.GateInputError):
                    g5_gate.load_protocols(path)

    def test_regression_report_rejects_pass_blockers_and_marker_mismatch(self) -> None:
        entry = PROTOCOLS["prior_regressions"]["CORPUS"]
        blocked_pass = copy.deepcopy(valid_regression("CORPUS"))
        blocked_pass["blockers"] = ["hidden blocker"]
        row = g5_gate.evaluate_regression_report(
            "CORPUS", entry, blocked_pass, "fixture"
        )
        self.assertEqual(row["status"], "fail")
        self.assertIn(
            "invalid_regression:CORPUS:blockers_present_on_pass", row["blockers"]
        )

        pass_marker_fail = copy.deepcopy(valid_regression("CORPUS"))
        pass_marker_fail["status"] = "fail"
        pass_marker_fail["marker"] = "CORPUS_DRILL status=pass failures=0"
        row = g5_gate.evaluate_regression_report(
            "CORPUS", entry, pass_marker_fail, "fixture"
        )
        self.assertEqual(row["status"], "fail")
        self.assertIn(
            "invalid_regression:CORPUS:marker_status_mismatch", row["blockers"]
        )

        fail_marker_pass = copy.deepcopy(valid_regression("CORPUS"))
        fail_marker_pass["marker"] = "CORPUS_DRILL status=fail failures=1"
        row = g5_gate.evaluate_regression_report(
            "CORPUS", entry, fail_marker_pass, "fixture"
        )
        self.assertEqual(row["status"], "fail")
        self.assertIn(
            "invalid_regression:CORPUS:marker_status_mismatch", row["blockers"]
        )

        blocked = copy.deepcopy(valid_regression("CORPUS"))
        blocked["status"] = "blocked"
        blocked["marker"] = "CORPUS_DRILL status=blocked_hardware"
        blocked["blockers"] = ["no hardware"]
        row = g5_gate.evaluate_regression_report("CORPUS", entry, blocked, "fixture")
        self.assertEqual(row["status"], "blocked")
        self.assertEqual(row["blockers"], ["no_hardware"])

    def test_parse_error_regression_clears_protocol_match_honesty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-g5-regparse-") as tmp:
            fixture = GateFixture(Path(tmp))
            fixture.flush()
            (fixture.regressions_dir / "CORPUS.json").write_text(
                "{not valid json", encoding="utf-8"
            )
            report = g5_gate.run_gate(
                repo_root=fixture.root,
                protocols_path=g5_gate.DEFAULT_PROTOCOLS,
                environment_path=fixture.environment_path,
                reports_dir=fixture.reports_dir,
                regressions_dir=fixture.regressions_dir,
            )
        self.assertEqual(report["status"], "fail")
        self.assertEqual(
            report["prior_regressions"]["CORPUS"]["blockers"],
            ["invalid_regression:CORPUS:parse_error"],
        )
        self.assertFalse(report["honesty"]["all_protocols_match"])

    def test_regression_runner_accepts_status_prefix_and_is_deterministic(self) -> None:
        entry = copy.deepcopy(PROTOCOLS["prior_regressions"]["RECOVER"])
        entry["script"] = "recover_fake.py"
        entry["args"] = ["--out", "{out}"]
        with tempfile.TemporaryDirectory(prefix="auxos-g5-prefix-") as tmp:
            root = Path(tmp)
            (root / "recover_fake.py").write_text(
                "import sys\nfrom pathlib import Path\n"
                "Path(sys.argv[2]).mkdir(parents=True, exist_ok=True)\n"
                'print("RECOVER_DRILL status=pass_seeded_software scenarios=1")\n',
                encoding="utf-8",
            )
            first, first_path = g5_gate.run_regression_script(
                "RECOVER", entry, root, None
            )
            second, second_path = g5_gate.run_regression_script(
                "RECOVER", entry, root, None
            )
            self.assertEqual(first, second)
            self.assertIsNone(first_path)
            self.assertIsNone(second_path)
            self.assertEqual(first["status"], "pass")
            evaluated = g5_gate.evaluate_regression_report(
                "RECOVER", entry, first, None
            )
            self.assertEqual(evaluated["status"], "pass")

    def test_regression_runner_timeout_is_fail(self) -> None:
        entry = copy.deepcopy(PROTOCOLS["prior_regressions"]["CORPUS"])
        entry["script"] = "slow_fake.py"
        entry["args"] = []
        original_timeout = g5_gate.REGRESSION_TIMEOUT_SECONDS
        g5_gate.REGRESSION_TIMEOUT_SECONDS = 0.05
        try:
            with tempfile.TemporaryDirectory(prefix="auxos-g5-timeout-") as tmp:
                root = Path(tmp)
                (root / "slow_fake.py").write_text(
                    "import time\ntime.sleep(1)\n", encoding="utf-8"
                )
                report, report_path = g5_gate.run_regression_script(
                    "CORPUS", entry, root, None
                )
        finally:
            g5_gate.REGRESSION_TIMEOUT_SECONDS = original_timeout
        self.assertEqual(report["status"], "fail")
        self.assertIn("regression_timeout:CORPUS", report["blockers"])
        self.assertIsNone(report_path)

    def test_regression_runner_parses_markers_and_failures(self) -> None:
        entry = {
            "task": "FAKE",
            "protocol_id": "auxos.g5.fake.frozen.v1",
            "script": "fake_regression.py",
            "args": ["--out", "{out}"],
            "marker_prefix": "FAKE_DRILL",
            "spec": {"suite": "FAKE"},
        }
        with tempfile.TemporaryDirectory(prefix="auxos-g5-runner-") as tmp:
            root = Path(tmp)
            (root / "fake_regression.py").write_text(
                "import sys\nfrom pathlib import Path\n"
                "Path(sys.argv[2]).mkdir(parents=True, exist_ok=True)\n"
                'print("FAKE_DRILL status=pass tests=3")\n',
                encoding="utf-8",
            )
            report, report_path = g5_gate.run_regression_script(
                "FAKE", entry, root, root / "out"
            )
            self.assertEqual(report["status"], "pass")
            self.assertEqual(
                g5_gate.marker_status(report["marker"], "FAKE_DRILL"), "pass"
            )
            self.assertIsNotNone(report_path)
            self.assertTrue(Path(report_path).is_file())
            evaluated = g5_gate.evaluate_regression_report("FAKE", entry, report, report_path)
            self.assertEqual(evaluated["status"], "pass")

            (root / "fake_regression.py").write_text(
                'import sys\nprint("FAKE_DRILL status=fail failures=1")\nsys.exit(1)\n',
                encoding="utf-8",
            )
            failed, failed_path = g5_gate.run_regression_script(
                "FAKE", entry, root, root / "out"
            )
            self.assertEqual(failed["status"], "fail")
            self.assertIn("regression_failed:FAKE", failed["blockers"])
            evaluated_failed = g5_gate.evaluate_regression_report(
                "FAKE", entry, failed, failed_path
            )
            self.assertEqual(evaluated_failed["status"], "fail")


if __name__ == "__main__":
    unittest.main()
