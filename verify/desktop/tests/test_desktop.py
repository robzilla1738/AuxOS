"""Tests for the DESK daily-driver qualification matrix, honesty rule, and drill."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

DESKTOP_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = DESKTOP_DIR.parents[1]
DRILL = DESKTOP_DIR / "drill.py"
sys.path.insert(0, str(DESKTOP_DIR))

import drill  # noqa: E402
import matrix  # noqa: E402


def passing_probe_results() -> dict[str, dict]:
    results: dict[str, dict] = {}
    for spec in matrix.SOFTWARE_PROBES:
        results[spec["id"]] = {
            "status": "pass",
            "scope": spec["scope"],
            "simulated": spec["scope"] == "software_simulated",
            "command": " ".join(str(part) for part in spec["command"]),
            "exit_code": 0,
            "marker_status": spec["accepted_statuses"][0],
            "fields": dict(spec["required_fields"]),
            "reason": None,
        }
    return results


def physical_pass_rows(*, omit: str | None = None) -> list[dict]:
    rows = []
    for device in matrix.PHYSICAL_DEVICES:
        if device["id"] == omit:
            continue
        rows.append(
            {
                "id": device["id"],
                "status": "pass",
                "evidence_kind": "physical",
                "real_device": True,
                "device_id": f"hw-{device['id']}-01",
                "evidence_ref": f"physical-run-{device['id']}-001",
                "hardware_present": True,
            }
        )
    return rows


def marker_line(
    spec: dict,
    *,
    status: str | None = None,
    overrides: dict[str, str] | None = None,
    omit: str | None = None,
) -> str:
    fields = dict(spec["required_fields"])
    if overrides:
        fields.update(overrides)
    if omit is not None:
        fields.pop(omit, None)
    tokens = [f"{key}={value}" for key, value in fields.items()]
    chosen = status if status is not None else spec["accepted_statuses"][0]
    return f"{spec['marker']} status={chosen} " + " ".join(tokens)


class MatrixDefinitionTests(unittest.TestCase):
    def test_matrix_covers_workflows_devices_and_software_crates(self) -> None:
        self.assertEqual(matrix.CONFIGURATION_ID, "auxos-daily-driver-ref-1")
        workflow_ids = tuple(workflow["id"] for workflow in matrix.WORKFLOWS)
        self.assertEqual(workflow_ids, matrix.REQUIRED_WORKFLOW_IDS)
        self.assertEqual(
            set(workflow_ids),
            {
                "browser",
                "conferencing",
                "external_display",
                "removable_media",
                "multi_user_switching",
                "accessibility",
                "backup",
                "offline_recovery",
            },
        )
        probe_ids = [spec["id"] for spec in matrix.SOFTWARE_PROBES]
        self.assertEqual(
            probe_ids,
            ["SHELL", "ACCESS", "VIEWS", "COMPAT", "MEDIA", "POWER", "RECOVER", "STORE"],
        )
        physical_ids = set(matrix.REQUIRED_PHYSICAL_IDS)
        self.assertTrue(
            {
                "wifi",
                "audio",
                "camera",
                "resume",
                "display_reconnect",
                "removable_media",
                "restored_files",
            }.issubset(physical_ids)
        )
        covered_probes: set[str] = set()
        covered_devices: set[str] = set()
        for workflow in matrix.WORKFLOWS:
            self.assertTrue(workflow["software_probes"])
            self.assertTrue(workflow["physical_requirements"])
            for probe_id in workflow["software_probes"]:
                self.assertIn(probe_id, probe_ids)
                covered_probes.add(probe_id)
            for device_id in workflow["physical_requirements"]:
                self.assertIn(device_id, physical_ids)
                covered_devices.add(device_id)
        self.assertEqual(covered_probes, set(probe_ids))
        self.assertEqual(covered_devices, physical_ids)

        by_id = {spec["id"]: spec for spec in matrix.SOFTWARE_PROBES}
        for spec in matrix.SOFTWARE_PROBES:
            self.assertTrue((REPO_ROOT / spec["path"]).is_dir(), spec["path"])
            if spec["kind"] == "cargo":
                command = spec["command"]
                self.assertIn("--offline", command)
                self.assertIn("--locked", command)
                self.assertIn("--nocapture", command)
            else:
                script = REPO_ROOT / spec["command"][-1]
                self.assertTrue(script.is_file(), script)
        self.assertEqual(by_id["MEDIA"]["accepted_statuses"], ("pass_simulated",))
        self.assertEqual(by_id["MEDIA"]["required_fields"]["physical_media"], "blocked")
        self.assertEqual(by_id["POWER"]["accepted_statuses"], ("pass_simulated",))
        self.assertEqual(by_id["POWER"]["required_fields"]["physical_suspend"], "blocked")
        self.assertEqual(by_id["RECOVER"]["accepted_statuses"], ("pass_seeded_software",))
        self.assertEqual(
            by_id["RECOVER"]["required_fields"]["physical_power_interruption"], "blocked"
        )


class HonestyRuleTests(unittest.TestCase):
    def test_software_only_report_is_incomplete_and_blocks_claim(self) -> None:
        report = matrix.build_report(passing_probe_results())
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["physical_daily_driver"], "blocked")
        self.assertTrue(
            report["status_line"].startswith(
                "DESK_DRILL status=incomplete physical_daily_driver=blocked "
            )
        )
        self.assertEqual(report["software"]["pass"], 8)
        self.assertEqual(report["software"]["fail"], 0)
        self.assertEqual(report["devices"]["pass"], 0)
        self.assertEqual(report["devices"]["fail"], 0)
        self.assertEqual(report["devices"]["blocked"], 7)
        self.assertEqual(report["workflows"]["pass"], 0)
        self.assertEqual(report["workflows"]["fail"], 0)
        self.assertEqual(report["workflows"]["blocked"], 8)
        for row in report["devices"]["rows"]:
            self.assertEqual(row["status"], "blocked")
            self.assertEqual(row["evidence_kind"], "none")
            self.assertIs(row["real_device"], False)
            self.assertIs(row["required"], True)
            self.assertTrue(row["blocker"])
        for row in report["workflows"]["rows"]:
            self.assertEqual(row["status"], "blocked")
            self.assertEqual(row["software_status"], "pass")
            self.assertEqual(row["physical_status"], "blocked")
            self.assertTrue(row["reasons"])
        daily = report["daily_driver"]
        self.assertIs(daily["claimable"], False)
        self.assertEqual(daily["decision"], "rejected")
        self.assertEqual(daily["physical_daily_driver"], "blocked")
        self.assertEqual(daily["physical_rows_required"], 7)
        self.assertEqual(daily["physical_rows_passed"], 0)
        self.assertEqual(daily["physical_rows_blocked"], 7)
        self.assertEqual(daily["physical_rows_missing"], 0)
        self.assertEqual(daily["physical_rows_invalid_evidence"], 0)
        for device_id in matrix.REQUIRED_PHYSICAL_IDS:
            self.assertIn(f"physical_blocked:{device_id}", daily["reasons"])
            self.assertIn(f"device_{device_id}=blocked", report["status_line"])
        for workflow_id in matrix.REQUIRED_WORKFLOW_IDS:
            self.assertIn(f"workflow_not_pass:{workflow_id}:blocked", daily["reasons"])
            self.assertIn(f"workflow_{workflow_id}=blocked", report["status_line"])
        self.assertIn("daily_driver_supported=0", report["status_line"])
        self.assertIn("daily_driver_claim=rejected", report["status_line"])
        self.assertEqual(matrix.verify_honesty(report), [])
        claim = matrix.claim_daily_driver_support(report)
        self.assertIs(claim["accepted"], False)
        self.assertEqual(claim["decision"], "rejected")
        self.assertIn("physical_blocked:wifi", claim["reasons"])

    def test_honesty_rule_rejects_forged_or_missing_physical_evidence(self) -> None:
        report = matrix.build_report(passing_probe_results())
        workflows = report["workflows"]["rows"]
        base_rows = matrix.default_device_rows()

        cases = [
            (
                {
                    "status": "pass",
                    "evidence_kind": "software",
                    "real_device": True,
                    "device_id": "sw-wifi",
                    "evidence_ref": "COMPAT_DRILL",
                },
                "non_physical_evidence",
            ),
            (
                {
                    "status": "pass",
                    "evidence_kind": "physical",
                    "real_device": False,
                    "device_id": "sim-wifi",
                    "evidence_ref": "lab-run-1",
                },
                "not_real_device",
            ),
            (
                {
                    "status": "pass",
                    "evidence_kind": "physical",
                    "real_device": True,
                    "device_id": "",
                    "evidence_ref": "lab-run-1",
                },
                "missing_device_id",
            ),
            (
                {
                    "status": "pass",
                    "evidence_kind": "physical",
                    "real_device": True,
                    "device_id": "hw-wifi-01",
                    "evidence_ref": "",
                },
                "missing_evidence_ref",
            ),
        ]
        for mutation, expected_problem in cases:
            with self.subTest(problem=expected_problem):
                forged = copy.deepcopy(base_rows)
                forged[0].update(mutation)
                verdict = matrix.evaluate_daily_driver_claim(forged, workflows)
                self.assertIs(verdict["claimable"], False)
                self.assertIn(
                    f"physical_evidence_rejected:wifi:{expected_problem}",
                    verdict["reasons"],
                )
                built = matrix.build_report(passing_probe_results(), device_rows=forged)
                self.assertEqual(built["status"], "incomplete")
                self.assertEqual(built["physical_daily_driver"], "blocked")
                wifi_row = next(row for row in built["devices"]["rows"] if row["id"] == "wifi")
                self.assertEqual(wifi_row["status"], "blocked")
                self.assertEqual(wifi_row["evidence_problem"], expected_problem)
                self.assertIs(
                    matrix.claim_daily_driver_support(built)["accepted"], False
                )
                self.assertEqual(matrix.verify_honesty(built), [])

        without_audio = [row for row in base_rows if row["id"] != "audio"]
        verdict = matrix.evaluate_daily_driver_claim(without_audio, workflows)
        self.assertIs(verdict["claimable"], False)
        self.assertIn("missing_physical_row:audio", verdict["reasons"])
        self.assertEqual(verdict["physical_rows_missing"], 1)
        missing_report = matrix.build_report(
            passing_probe_results(), device_rows=without_audio
        )
        self.assertEqual(missing_report["status"], "incomplete")
        audio_row = next(
            row for row in missing_report["devices"]["rows"] if row["id"] == "audio"
        )
        self.assertEqual(audio_row["status"], "blocked")
        self.assertEqual(audio_row["evidence_problem"], "missing")
        self.assertIn("missing_physical_row:audio", missing_report["daily_driver"]["reasons"])

        forged_report = copy.deepcopy(report)
        forged_report["status"] = "pass"
        forged_report["physical_daily_driver"] = "supported"
        forged_report["daily_driver"]["claimable"] = True
        forged_report["daily_driver"]["decision"] = "supported"
        forged_report["daily_driver"]["physical_daily_driver"] = "supported"
        forged_report["status_line"] = (
            forged_report["status_line"]
            .replace("status=incomplete", "status=pass")
            .replace("physical_daily_driver=blocked", "physical_daily_driver=supported")
            .replace("daily_driver_claim=rejected", "daily_driver_claim=supported")
            .replace("daily_driver_supported=0", "daily_driver_supported=1")
        )
        violations = matrix.verify_honesty(forged_report)
        self.assertIn("unsupported_daily_driver_claim", violations)
        self.assertIn("status_pass_without_physical_evidence", violations)
        self.assertIn("marker_claims_physical_support", violations)
        self.assertIn("marker_claims_pass", violations)
        self.assertIn("marker_claims_daily_driver_supported", violations)
        self.assertEqual(matrix.claim_daily_driver_support(forged_report)["accepted"], False)
        with self.assertRaises(matrix.HonestyError):
            matrix.require_honest_report(forged_report)
        with self.assertRaises(matrix.HonestyError):
            matrix.format_marker(forged_report)

        forged_row_report = copy.deepcopy(report)
        wifi_row = forged_row_report["devices"]["rows"][0]
        wifi_row["status"] = "pass"
        wifi_row["evidence_kind"] = "software"
        wifi_row["device_id"] = "software-only"
        row_violations = matrix.verify_honesty(forged_row_report)
        self.assertIn(
            "unsupported_physical_pass:wifi:non_physical_evidence", row_violations
        )
        with self.assertRaises(matrix.HonestyError):
            matrix.format_marker(forged_row_report)

    def test_complete_physical_evidence_is_the_only_supported_path(self) -> None:
        report = matrix.build_report(
            passing_probe_results(), device_rows=physical_pass_rows()
        )
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["physical_daily_driver"], "supported")
        self.assertEqual(report["devices"]["pass"], 7)
        self.assertEqual(report["workflows"]["pass"], 8)
        self.assertIs(report["daily_driver"]["claimable"], True)
        self.assertEqual(report["daily_driver"]["decision"], "supported")
        self.assertEqual(report["daily_driver"]["physical_rows_passed"], 7)
        self.assertTrue(
            report["status_line"].startswith(
                "DESK_DRILL status=pass physical_daily_driver=supported "
            )
        )
        self.assertEqual(matrix.verify_honesty(report), [])
        claim = matrix.claim_daily_driver_support(report)
        self.assertIs(claim["accepted"], True)
        self.assertEqual(claim["decision"], "supported")

        omitted = matrix.build_report(
            passing_probe_results(), device_rows=physical_pass_rows(omit="camera")
        )
        self.assertEqual(omitted["status"], "incomplete")
        self.assertEqual(omitted["physical_daily_driver"], "blocked")
        self.assertIs(omitted["daily_driver"]["claimable"], False)
        self.assertIn("missing_physical_row:camera", omitted["daily_driver"]["reasons"])
        self.assertEqual(matrix.verify_honesty(omitted), [])

        failed_probe = passing_probe_results()
        failed_probe["STORE"] = {"status": "fail", "reason": "exit_nonzero"}
        software_failed = matrix.build_report(
            failed_probe, device_rows=physical_pass_rows()
        )
        self.assertEqual(software_failed["status"], "fail")
        self.assertEqual(software_failed["physical_daily_driver"], "blocked")
        self.assertEqual(software_failed["workflows"]["fail"], 5)
        self.assertIs(software_failed["daily_driver"]["claimable"], False)

        forged_workflow = copy.deepcopy(report)
        forged_workflow["workflows"]["rows"][0]["physical_status"] = "blocked"
        workflow_violations = matrix.verify_honesty(forged_workflow)
        self.assertIn("workflow_pass_without_components:browser", workflow_violations)
        self.assertIn("unsupported_daily_driver_claim", workflow_violations)
        with self.assertRaises(matrix.HonestyError):
            matrix.format_marker(forged_workflow)

    def test_failed_or_missing_software_probe_reports_fail(self) -> None:
        results = passing_probe_results()
        results["MEDIA"] = {"status": "fail", "reason": "exit_nonzero"}
        report = matrix.build_report(results)
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["physical_daily_driver"], "blocked")
        self.assertEqual(report["software"]["pass"], 7)
        self.assertEqual(report["software"]["fail"], 1)
        self.assertTrue(
            report["status_line"].startswith(
                "DESK_DRILL status=fail physical_daily_driver=blocked "
            )
        )
        workflows = {row["id"]: row for row in report["workflows"]["rows"]}
        self.assertEqual(workflows["conferencing"]["status"], "fail")
        self.assertEqual(workflows["accessibility"]["status"], "fail")
        self.assertEqual(workflows["browser"]["status"], "blocked")
        self.assertIn("software_fail:MEDIA", workflows["conferencing"]["reasons"])
        self.assertIs(report["daily_driver"]["claimable"], False)
        self.assertEqual(matrix.verify_honesty(report), [])

        missing = passing_probe_results()
        del missing["SHELL"]
        missing_report = matrix.build_report(missing)
        self.assertEqual(missing_report["status"], "fail")
        shell_row = next(
            row for row in missing_report["software"]["rows"] if row["id"] == "SHELL"
        )
        self.assertEqual(shell_row["status"], "fail")
        self.assertEqual(shell_row["reason"], "missing_probe_result")

    def test_tampered_counts_rows_markers_and_transcripts_fail_closed(self) -> None:
        report = matrix.build_report(passing_probe_results())

        def drop_wifi(d: dict) -> None:
            d["devices"]["rows"] = [
                row for row in d["devices"]["rows"] if row.get("id") != "wifi"
            ]

        def drop_software_shell(d: dict) -> None:
            d["software"]["rows"] = [
                row for row in d["software"]["rows"] if row.get("id") != "SHELL"
            ]

        def duplicate_software_shell(d: dict) -> None:
            d["software"]["rows"].append(copy.deepcopy(d["software"]["rows"][0]))

        def add_unknown_device(d: dict) -> None:
            d["devices"]["rows"].append(
                {"id": "phantom", "status": "pass", "evidence_kind": "physical"}
            )

        cases = [
            (lambda d: d["software"].update({"pass": 7}), "software_pass_count_mismatch"),
            (lambda d: d["devices"].update({"blocked": 0}), "devices_blocked_count_mismatch"),
            (
                lambda d: d["daily_driver"].update({"physical_rows_passed": 7}),
                "daily_driver_physical_rows_passed_mismatch",
            ),
            (
                lambda d: d["daily_driver"].update({"reasons": []}),
                "daily_driver_reasons_mismatch",
            ),
            (drop_wifi, "missing_device_row:wifi"),
            (drop_software_shell, "missing_software_row:SHELL"),
            (duplicate_software_shell, "duplicate_software_row:SHELL"),
            (add_unknown_device, "unknown_device_row:phantom"),
            (
                lambda d: d["software"].update({"rows": ["not-an-object"]}),
                "malformed_software_row",
            ),
            (
                lambda d: d.update({"devices": []}),
                "malformed_report_sections",
            ),
            (
                lambda d: d.update({"transcript_sha256": "0" * 64}),
                "transcript_sha256_mismatch",
            ),
            (
                lambda d: d.update(
                    {
                        "status_line": d["status_line"].replace(
                            "devices_blocked=7", "devices_blocked=0"
                        )
                    }
                ),
                "marker_devices_blocked_mismatch",
            ),
        ]
        for mutate, expected in cases:
            with self.subTest(expected=expected):
                forged = copy.deepcopy(report)
                mutate(forged)
                violations = matrix.verify_honesty(forged)
                self.assertIn(expected, violations)
                self.assertFalse(
                    matrix.claim_daily_driver_support(forged)["accepted"]
                )
                with self.assertRaises(matrix.HonestyError):
                    matrix.require_honest_report(forged)

        complete = matrix.build_report(
            passing_probe_results(), device_rows=physical_pass_rows()
        )
        self.assertEqual(matrix.verify_honesty(complete), [])
        downgraded = copy.deepcopy(complete)
        downgraded["status"] = "incomplete"
        self.assertIn(
            "report_status_mismatch:incomplete:expected:pass",
            matrix.verify_honesty(downgraded),
        )
        self.assertIn("malformed_report", matrix.verify_honesty(None))  # type: ignore[arg-type]
        self.assertFalse(matrix.claim_daily_driver_support(None)["accepted"])  # type: ignore[arg-type]

    def test_report_and_marker_are_deterministic(self) -> None:
        first = matrix.build_report(passing_probe_results())
        second = matrix.build_report(passing_probe_results())
        self.assertEqual(first, second)
        self.assertEqual(first["status_line"], second["status_line"])
        self.assertEqual(matrix.transcript_digest(first), first["transcript_sha256"])
        failed = passing_probe_results()
        failed["VIEWS"] = {"status": "fail", "reason": "exit_nonzero"}
        changed = matrix.build_report(failed)
        self.assertNotEqual(first["transcript_sha256"], changed["transcript_sha256"])


class ProbeParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.specs = {spec["id"]: spec for spec in matrix.SOFTWARE_PROBES}

    def test_parse_marker_ignores_noise_and_reads_required_fields(self) -> None:
        spec = self.specs["SHELL"]
        line = marker_line(spec)
        output = f"compiling...\nOTHER_DRILL status=fail\n{line}\nend"
        fields = drill.parse_marker(output, spec["marker"])
        self.assertEqual(fields, {"status": "pass", **spec["required_fields"]})
        self.assertIsNone(drill.parse_marker(output, "MISSING_DRILL"))
        ok, reason = drill.validate_marker(spec, fields)
        self.assertTrue(ok)
        self.assertIsNone(reason)

    def test_validate_marker_rejects_duplicate_fields(self) -> None:
        shell = self.specs["SHELL"]
        valid = marker_line(shell)
        duplicate = (
            f"{shell['marker']} status=fail status=pass "
            + " ".join(f"{key}={value}" for key, value in shell["required_fields"].items())
        )
        self.assertIsNone(drill.parse_marker(duplicate, shell["marker"]))
        ok, reason = drill.validate_marker(
            shell, drill.parse_marker(duplicate, shell["marker"])
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "marker_missing")
        self.assertIsNotNone(drill.parse_marker(valid, shell["marker"]))

    def test_validate_marker_enforces_status_and_required_fields(self) -> None:
        media = self.specs["MEDIA"]
        ok, reason = drill.validate_marker(
            media, drill.parse_marker(marker_line(media), media["marker"])
        )
        self.assertTrue(ok)
        self.assertIsNone(reason)
        wrong_status = drill.parse_marker(
            marker_line(media, status="pass"), media["marker"]
        )
        ok, reason = drill.validate_marker(media, wrong_status)
        self.assertFalse(ok)
        self.assertEqual(reason, "marker_status_rejected:pass")

        power = self.specs["POWER"]
        forged = dict(power["required_fields"])
        forged["physical_suspend"] = "pass"
        line = f"POWER_DRILL status={power['accepted_statuses'][0]} " + " ".join(
            f"{key}={value}" for key, value in forged.items()
        )
        ok, reason = drill.validate_marker(
            power, drill.parse_marker(line, power["marker"])
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "marker_field_mismatch:physical_suspend")

        missing_field = drill.parse_marker(
            marker_line(media, omit="physical_media"), media["marker"]
        )
        ok, reason = drill.validate_marker(media, missing_field)
        self.assertFalse(ok)
        self.assertEqual(reason, "marker_field_mismatch:physical_media")
        ok, reason = drill.validate_marker(media, None)
        self.assertFalse(ok)
        self.assertEqual(reason, "marker_missing")


class CliIntegrationTests(unittest.TestCase):
    def test_real_software_probes_and_blocked_physical_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-desk-test-") as temp:
            out_dir = Path(temp) / "out"
            completed = subprocess.run(
                [sys.executable, "-B", str(DRILL), "--out-dir", str(out_dir)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
                timeout=1200,
            )
            self.assertEqual(
                completed.returncode,
                0,
                msg=completed.stdout + completed.stderr,
            )
            output = completed.stdout.strip()
            self.assertIn(
                "DESK_DRILL status=incomplete physical_daily_driver=blocked ", output
            )
            marker = (out_dir / "marker.txt").read_text(encoding="utf-8").strip()
            self.assertEqual(output, marker)
            report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["physical_daily_driver"], "blocked")
            self.assertEqual(
                [row["id"] for row in report["software"]["rows"]],
                [spec["id"] for spec in matrix.SOFTWARE_PROBES],
            )
            for row in report["software"]["rows"]:
                self.assertEqual(row["status"], "pass", row)
                self.assertEqual(row["exit_code"], 0)
                self.assertIsNone(row["reason"])
            by_id = {row["id"]: row for row in report["software"]["rows"]}
            self.assertEqual(by_id["MEDIA"]["marker_status"], "pass_simulated")
            self.assertEqual(by_id["MEDIA"]["fields"]["physical_media"], "blocked")
            self.assertEqual(by_id["POWER"]["marker_status"], "pass_simulated")
            self.assertEqual(by_id["POWER"]["fields"]["physical_suspend"], "blocked")
            self.assertEqual(by_id["RECOVER"]["marker_status"], "pass_seeded_software")
            self.assertEqual(
                by_id["RECOVER"]["fields"]["lost_acknowledged_writes"], "0"
            )
            self.assertEqual(
                by_id["RECOVER"]["fields"]["physical_power_interruption"], "blocked"
            )
            self.assertEqual(report["devices"]["blocked"], 7)
            for row in report["devices"]["rows"]:
                self.assertEqual(row["status"], "blocked")
                self.assertEqual(row["evidence_kind"], "none")
                self.assertIs(row["real_device"], False)
            self.assertEqual(report["workflows"]["blocked"], 8)
            for row in report["workflows"]["rows"]:
                self.assertEqual(row["status"], "blocked")
                self.assertEqual(row["software_status"], "pass")
                self.assertEqual(row["physical_status"], "blocked")
            self.assertIs(report["daily_driver"]["claimable"], False)
            self.assertIn("physical_blocked:wifi", report["daily_driver"]["reasons"])
            self.assertIn("physical_blocked:camera", report["daily_driver"]["reasons"])
            self.assertEqual(
                matrix.claim_daily_driver_support(report)["accepted"], False
            )
            self.assertEqual(matrix.verify_honesty(report), [])
            logs = sorted((out_dir / "logs").glob("*.log"))
            self.assertEqual(len(logs), 8)


if __name__ == "__main__":
    unittest.main()
