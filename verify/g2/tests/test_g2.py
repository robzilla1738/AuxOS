"""Tests for the AuxOS Release 2 G2 deterministic software integration harness."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
G2_DIR = HERE.parent
REPO_ROOT = G2_DIR.parents[1]
sys.path.insert(0, str(G2_DIR))

import drill  # noqa: E402
import model  # noqa: E402

DRILL = G2_DIR / "drill.py"
TEST_SEED = 0x1234
_FULL_REPORT: dict | None = None


def get_full_report() -> dict:
    global _FULL_REPORT
    if _FULL_REPORT is None:
        _FULL_REPORT = drill.run_drill(drill.DEFAULT_SCENARIOS, TEST_SEED)
    return _FULL_REPORT


def small_agent_service() -> tuple[model.AgentTeamService, int, model.Lease, list[model.Lease]]:
    service = model.AgentTeamService(drill.ROOT_LIMITS, drill.ROOT_RECOVERY)
    group = service.create_group(
        drill.GROUP_RIGHTS,
        drill.GROUP_MAX_AGENTS,
        drill.GROUP_QUEUE_CAPACITY,
        drill.GROUP_CAPS,
    )
    parent = service.spawn_root_agent(
        group,
        drill.PARENT_LIMITS,
        drill.PARENT_RIGHTS,
        drill.PARENT_CAPS,
    )
    children = []
    for _ in range(2):
        children.append(
            service.spawn_child_agent(
                parent,
                drill.CHILD_LIMITS,
                drill.CHILD_RIGHTS,
                drill.CHILD_CAPS,
            )
        )
    return service, group, parent, children


class DefaultsTests(unittest.TestCase):
    def test_authoritative_defaults(self) -> None:
        self.assertEqual(drill.DEFAULT_SCENARIOS, 1000)
        self.assertEqual(drill.STOP_ACTIVE_JOBS, 100)
        self.assertEqual(drill.STOP_GRANTS, 1000)
        self.assertEqual(drill.STOP_TARGET_MS, 50.0)


class DeterminismTests(unittest.TestCase):
    def test_full_drill_is_byte_deterministic(self) -> None:
        first = get_full_report()
        second = drill.run_drill(drill.DEFAULT_SCENARIOS, TEST_SEED)
        self.assertEqual(first, second)
        self.assertEqual(first["transcript_sha256"], second["transcript_sha256"])
        self.assertEqual(
            drill.format_markers(first), drill.format_markers(second)
        )

    def test_different_seed_changes_transcript(self) -> None:
        first = drill.run_drill(50, 0x1234)
        second = drill.run_drill(50, 0x5678)
        self.assertEqual(first["status"], "pass_lifecycle_software")
        self.assertEqual(second["status"], "pass_lifecycle_software")
        self.assertNotEqual(
            first["lifecycle"]["scenario_digest"],
            second["lifecycle"]["scenario_digest"],
        )
        self.assertNotEqual(first["transcript_sha256"], second["transcript_sha256"])


class LifecycleInvariantTests(unittest.TestCase):
    def test_full_lifecycle_acceptance_and_safety_invariants(self) -> None:
        report = get_full_report()
        life = report["lifecycle"]
        self.assertEqual(life["status"], "pass_software_model")
        self.assertEqual(life["scenarios"], 1000)
        self.assertEqual(life["required_scenarios"], 1000)
        self.assertTrue(life["acceptance_scenarios_met"])
        self.assertEqual(life["passed_scenarios"], 1000)
        self.assertEqual(life["failures"], 0)
        self.assertEqual(life["failure_samples"], [])
        self.assertEqual(life["violation_counts"], {})
        for field in (
            "post_revocation_admissions",
            "revived_authority",
            "duplicate_local_commits",
            "unexplained_budget_overruns",
            "leaked_allocations",
            "lost_report_commits",
            "report_digest_mismatches",
            "evidence_integrity_failures",
            "secret_leaks",
            "inspector_contract_failures",
        ):
            self.assertEqual(life[field], 0, field)
        self.assertEqual(life["reports_committed"], 1000)
        self.assertEqual(life["pre_stop_balanced_scenarios"], 1000)
        self.assertEqual(life["post_stop_quiescent_scenarios"], 1000)
        self.assertGreaterEqual(life["inspector_checks"], 5000)
        self.assertGreater(life["evidence_records"], 10000)
        self.assertGreater(life["device_jobs_completed"], 0)
        self.assertGreater(life["duplicate_commit_rejections"], 0)
        self.assertGreater(life["conflicting_commit_rejections"], 0)
        self.assertGreater(life["stale_lease_denials"], 0)
        self.assertGreater(life["branch_probe_denials"], 0)

        counters = life["counters"]
        self.assertEqual(counters["children_halted"], 1000)
        self.assertEqual(counters["revocations"], 1000)
        self.assertEqual(counters["model_host_restarts"], 1000)
        self.assertEqual(counters["machine_reboots"], 1000)
        self.assertEqual(counters["pre_stop_balanced"], 1000)
        self.assertEqual(counters["post_stop_quiescent"], 1000)
        self.assertEqual(counters["budget_rejections"], 1000)
        self.assertEqual(counters["report_commits"], 1000)
        self.assertEqual(counters["checkpoint_replay_denials"], 1000)
        self.assertGreaterEqual(counters["notes_processed"], 3000)
        self.assertGreater(counters["duplicate_commit_rejections"], 0)
        self.assertGreater(counters["conflicting_commit_rejections"], 0)
        self.assertGreater(counters["dropped_handoffs"], 0)
        self.assertGreater(counters["device_jobs_completed"], 0)
        self.assertGreater(counters["device_resets"], 0)


class StopTestInvariantTests(unittest.TestCase):
    def test_stop_test_exact_workload_latency_and_probe_invariants(self) -> None:
        stop = get_full_report()["stop_test"]
        self.assertEqual(stop["status"], "pass_software_model")
        self.assertEqual(stop["active_jobs"], 100)
        self.assertEqual(stop["jobs"], 100)
        self.assertEqual(stop["grants"], 1000)
        self.assertEqual(stop["grants_per_job"], 10)
        self.assertEqual(stop["closed_job_gates"], 100)
        self.assertEqual(stop["revoked_grants"], 1000)
        self.assertEqual(stop["stop_requests"], 1)
        self.assertEqual(stop["revoked_branch"], 1)
        self.assertEqual(stop["latency_model"], "deterministic_software_ticks")
        self.assertFalse(stop["wall_clock_claimed"])
        self.assertTrue(stop["p99_target_met"])
        self.assertLess(stop["p99_stop_to_closed_us"], 50_000)
        self.assertLess(stop["p99_stop_to_closed_ms"], 50.0)
        self.assertLess(stop["p99_job_gate_us"], 50_000)
        self.assertLess(stop["p99_grant_us"], 50_000)
        self.assertEqual(stop["later_admissions"], 0)
        self.assertEqual(stop["pre_stop_control_admitted"], 1)
        self.assertGreater(stop["later_admission_probes"], 0)
        self.assertGreater(stop["probes_during_propagation"], 0)
        self.assertGreater(stop["probes_after_closure"], 0)
        self.assertEqual(
            sum(stop["probe_denials"].values()),
            stop["later_admission_probes"],
        )

        cpu = stop["cpu_quiescence"]
        self.assertEqual(cpu["status"], "pass_software_model")
        self.assertEqual(cpu["active_jobs"], 100)
        self.assertEqual(cpu["completed_jobs"], 100)
        self.assertEqual(cpu["timeouts"], 0)
        self.assertEqual(cpu["quarantines"], 0)
        self.assertTrue(cpu["completion_record"])
        self.assertLess(cpu["max_completion_ms"], cpu["timeout_ms"])

        device = stop["device_quiescence_software"]
        self.assertEqual(device["status"], "pass_software_model")
        self.assertEqual(device["provenance"], "simulated_fixture_model")
        self.assertFalse(device["hardware_qualified"])
        self.assertEqual(device["active_device_jobs"], 20)
        self.assertEqual(device["drained_jobs"], 20)
        self.assertGreater(device["cancelled_queued_jobs"], 0)
        self.assertEqual(
            device["reservations_released"], device["cancelled_queued_jobs"]
        )
        self.assertEqual(device["timeouts"], 0)
        self.assertEqual(device["quarantines"], 0)
        self.assertEqual(device["reset_outcomes"]["confirmed_clean"], 2)
        self.assertTrue(device["quiescence_complete"])
        self.assertEqual(len(device["per_device"]), 2)
        self.assertTrue(
            all(item["hardware_qualified"] is False for item in device["per_device"])
        )

    def test_stop_test_determinism_and_seed_sensitivity(self) -> None:
        first = drill.run_stop_test(TEST_SEED)
        second = drill.run_stop_test(TEST_SEED)
        third = drill.run_stop_test(TEST_SEED + 1)
        self.assertEqual(first, second)
        self.assertEqual(first["status"], "pass_software_model")
        self.assertEqual(third["status"], "pass_software_model")
        self.assertNotEqual(first["max_job_gate_us"], third["max_job_gate_us"])

    def test_stop_test_targets_are_enforced_by_scorecard(self) -> None:
        report = get_full_report()
        life = report["lifecycle"]
        stop = report["stop_test"]
        device = report["device_quiescence"]
        good = drill.build_scorecard(life, stop, device)
        self.assertTrue(good["software_rows_met"])
        self.assertTrue(good["hardware_rows_missing"])
        self.assertFalse(good["all_rows_met"])
        self.assertFalse(good["met"])
        self.assertEqual(good["status"], "pass_software_model_hardware_blocked")

        slow = copy.deepcopy(stop)
        slow["p99_stop_to_closed_us"] = 50_001
        slow["p99_stop_to_closed_ms"] = 50.001
        slow["p99_target_met"] = False
        slow_score = drill.build_scorecard(life, slow, device)
        self.assertFalse(slow_score["software_rows_met"])
        self.assertEqual(slow_score["status"], "fail")
        p99_row = next(
            row
            for row in slow_score["rows"]
            if row["id"] == "release2.control_r2.p99_stop_to_closed_ms"
        )
        self.assertEqual(p99_row["status"], "fail")
        self.assertFalse(p99_row["met"])

        leaked = copy.deepcopy(stop)
        leaked["later_admissions"] = 1
        leaked_score = drill.build_scorecard(life, leaked, device)
        self.assertFalse(leaked_score["software_rows_met"])
        later_row = next(
            row
            for row in leaked_score["rows"]
            if row["id"] == "release2.control_r2.zero_later_admissions"
        )
        self.assertEqual(later_row["status"], "fail")
        self.assertFalse(later_row["met"])

    def test_timeout_and_quarantine_are_reported_separately(self) -> None:
        summary = drill.summarize_quiescence_reset_outcomes(
            ["confirmed_clean", "unconfirmed_completion", "clear_failed"]
        )
        self.assertEqual(summary["status"], "pass_software_model_with_quarantine")
        self.assertEqual(summary["completed"], 3)
        self.assertEqual(summary["timeouts"], 1)
        self.assertEqual(summary["quarantines"], 2)
        self.assertEqual(summary["reset_outcomes"]["confirmed_clean"], 1)
        self.assertEqual(summary["reset_outcomes"]["unconfirmed_completion"], 1)
        self.assertEqual(summary["reset_outcomes"]["clear_failed"], 1)
        self.assertTrue(summary["quiescence_complete"])
        with self.assertRaises(drill.DrillError):
            drill.summarize_quiescence_reset_outcomes([])
        with self.assertRaises(drill.DrillError):
            drill.summarize_quiescence_reset_outcomes(["unknown_error"])

        service, group, parent, _ = small_agent_service()
        device = model.SoftwareDeviceQueue("sim-gpu-timeout-test")
        device.bind_owner(parent.agent)
        device.submit(service, parent, 120, 32, b"device-job")
        canceled = device.begin_reset(service)
        self.assertEqual(canceled["canceled_jobs"], 1)
        audit_after_cancel = service.accounting_audit()
        self.assertEqual(audit_after_cancel["outstanding_reservations"], 0)
        outcome = device.complete_reset("unconfirmed_completion")
        self.assertEqual(outcome["state"], "quarantined")
        self.assertTrue(outcome["timeout"])
        self.assertTrue(outcome["quarantined"])
        self.assertEqual(device.stats["quarantines"], 1)
        self.assertEqual(device.stats["timeout_resets"], 1)
        with self.assertRaises(model.ModelError) as context:
            device.submit(service, parent, 120, 32, b"never")
        self.assertEqual(context.exception.code, "DeviceQuarantined")
        reconcile = device.reconcile()
        self.assertEqual(reconcile["state"], "quarantined")
        self.assertEqual(reconcile["qualification"], "simulated_fixture_model")
        self.assertEqual(reconcile["physical_qualification"], "blocked")
        self.assertFalse(reconcile["hardware_qualified"])


class DeviceAndGateTests(unittest.TestCase):
    def test_real_device_quiescence_blocked_and_gate_not_passed(self) -> None:
        report = get_full_report()
        device = report["device_quiescence"]
        self.assertEqual(device["status"], "blocked")
        self.assertEqual(device["device_quiescence"], "blocked")
        self.assertEqual(device["real_device_quiescence"], "unknown")
        self.assertEqual(device["physical_gpu"], "blocked")
        self.assertEqual(device["physical_npu"], "blocked")
        self.assertEqual(device["reason"], "no_qualified_physical_gpu_or_npu")
        self.assertTrue(device["hardware_rows_missing"])
        codes = {item["code"] for item in device["blockers"]}
        self.assertIn("no_qualified_physical_gpu_attached", codes)
        self.assertIn("no_real_gpu_command_processor_or_firmware", codes)
        self.assertIn("no_physical_npu_attached", codes)
        self.assertIn("npu_software_protocol_not_qualification", codes)
        self.assertTrue(device["blocker_summary"])

        scorecard = report["scorecard"]
        self.assertEqual(scorecard["status"], "pass_software_model_hardware_blocked")
        self.assertTrue(scorecard["software_rows_met"])
        self.assertTrue(scorecard["hardware_rows_missing"])
        self.assertFalse(scorecard["all_rows_met"])
        self.assertFalse(scorecard["met"])
        hardware_rows = [
            row for row in scorecard["rows"] if row["class"] == "hardware"
        ]
        self.assertGreaterEqual(len(hardware_rows), 3)
        for row in hardware_rows:
            self.assertEqual(row["status"], "blocked")
            self.assertFalse(row["met"])
            self.assertTrue(row["blocker"])
        quiescence_row = next(
            row
            for row in scorecard["rows"]
            if row["id"] == "release2.device.real_device_quiescence"
        )
        self.assertEqual(quiescence_row["status"], "blocked")
        self.assertEqual(quiescence_row["observed"], "unknown")

        self.assertEqual(report["status"], "pass_lifecycle_software")
        self.assertEqual(report["gate_status"], "blocked_missing_hardware_evidence")
        self.assertFalse(report["g2_passed"])
        markers = "\n".join(drill.format_markers(report))
        self.assertIn("G2_DRILL status=pass_lifecycle_software", markers)
        self.assertIn("device_quiescence=blocked", markers)
        self.assertIn("real_device_quiescence=unknown", markers)
        self.assertIn("hardware_rows_missing=1", markers)
        self.assertIn("scorecard_met=0", markers)
        self.assertIn("g2_passed=0", markers)
        self.assertNotIn("g2_passed=1", markers)
        self.assertNotIn("G2_DRILL status=pass ", markers)
        self.assertIn("G2_DEVICE status=blocked", markers)

    def test_markers_derive_device_and_hardware_fields_from_report(self) -> None:
        report = copy.deepcopy(get_full_report())
        report["scorecard"]["hardware_rows_missing"] = False
        report["device_quiescence"]["hardware_rows_missing"] = False
        report["device_quiescence"]["physical_gpu"] = "blocked-test-a"
        report["device_quiescence"]["physical_npu"] = "blocked-test-b"
        report["device_quiescence"]["device_accounting"] = "fixture-test"
        markers = "\n".join(drill.format_markers(report))
        self.assertIn("hardware_rows_missing=0", markers)
        self.assertIn("physical_gpu=blocked-test-a", markers)
        self.assertIn("physical_npu=blocked-test-b", markers)
        self.assertIn("device_accounting=fixture-test", markers)


class ModelContractTests(unittest.TestCase):
    def test_agent_team_contracts_and_durable_restart_reboot(self) -> None:
        service, group, parent, children = small_agent_service()
        child = children[0]
        with self.assertRaises(model.ModelError) as context:
            service.spawn_child_agent(
                child,
                drill.CHILD_LIMITS,
                model.ALL_RIGHTS,
                drill.CHILD_CAPS,
            )
        self.assertEqual(context.exception.code, "MissingRight")

        service.allocate_memory(child, 1024)
        service.allocate_pinned(parent, 256)
        service.charge_cpu(parent, 100)
        service.charge_cpu(child, 40)
        record = service.commit_output(child, 7, "digest-a")
        self.assertEqual(record.agent, child.agent)
        with self.assertRaises(model.ModelError) as context:
            service.commit_output(child, 7, "digest-a")
        self.assertEqual(context.exception.code, "DuplicateOutput")
        with self.assertRaises(model.ModelError) as context:
            service.commit_output(child, 7, "digest-b")
        self.assertEqual(context.exception.code, "DuplicateOutput")
        self.assertEqual(len(service.outputs), 1)

        # Reauthorization attenuates caps and rejects escalation.
        service.send_handoff(
            parent, child.agent, {"kind": "work", "job": 1, "units": 3}
        )
        checkpoint = service.capture_checkpoint()
        old_table = [parent, *children]
        restart = service.restart_from_checkpoint(checkpoint)
        self.assertEqual(restart["epoch"], 2)
        self.assertEqual(restart["preserved_outputs"], 1)
        self.assertEqual(restart["pending_handoffs"], 1)
        for agent in service.agents.values():
            self.assertEqual(agent.state, "interrupted")
            self.assertEqual(agent.rights, 0)
            self.assertEqual(agent.caps, {})
            self.assertIsNone(agent.active_token)
        for lease in old_table:
            with self.assertRaises(model.ModelError):
                service.admit(lease, model.READ)
        with self.assertRaises(model.ModelError) as context:
            service.restart_from_checkpoint(checkpoint)
        self.assertEqual(context.exception.code, "CheckpointNotFound")
        new_parent = service.reauthorize_root(
            parent.agent, drill.PARENT_REAUTH_RIGHTS, drill.PARENT_REAUTH_CAPS
        )
        new_child = service.reauthorize_child(
            new_parent, child.agent, drill.CHILD_RIGHTS, drill.CHILD_CAPS
        )
        self.assertGreater(new_parent.generation, parent.generation)
        self.assertGreater(new_child.generation, child.generation)
        self.assertEqual(new_parent.epoch, 2)
        with self.assertRaises(model.ModelError) as context:
            service.reauthorize_child(
                new_parent,
                children[1].agent,
                model.ALL_RIGHTS,
                drill.CHILD_CAPS,
            )
        self.assertEqual(context.exception.code, "RightsEscalation")
        with self.assertRaises(model.ModelError) as context:
            service.commit_output(new_parent, 7, "digest-a")
        self.assertEqual(context.exception.code, "DuplicateOutput")

        durable = service.to_durable_bytes()
        decoded = json.loads(durable.decode("utf-8"))
        self.assertNotIn("active_tokens", decoded)
        for agent in decoded["agents"].values():
            self.assertNotIn("active_token", agent)
            self.assertNotIn("rights", agent)
            self.assertNotIn("caps", agent)
        rebooted = service.reboot_machine()
        self.assertEqual(rebooted.epoch, service.epoch + 1)
        self.assertEqual(rebooted.output_view(7).digest, "digest-a")
        for lease in (new_parent, new_child):
            with self.assertRaises(model.ModelError):
                rebooted.admit(lease, model.READ)
        reboot_parent = rebooted.reauthorize_root(
            parent.agent, drill.PARENT_REAUTH_RIGHTS, drill.PARENT_REAUTH_CAPS
        )
        reboot_child = rebooted.reauthorize_child(
            reboot_parent, child.agent, drill.CHILD_RIGHTS, drill.CHILD_CAPS
        )
        revoked_branches = [
            agent.branch_id for agent in rebooted.agents.values()
        ]
        revoked = rebooted.revoke_parent_authority(parent.agent)
        self.assertGreaterEqual(revoked["revoked_tokens"], 2)
        for lease in (reboot_parent, reboot_child):
            with self.assertRaises(model.ModelError):
                rebooted.admit(lease, model.READ)
        for branch_id in revoked_branches:
            with self.assertRaises(model.ModelError) as context:
                rebooted.admit_branch(branch_id)
            self.assertIn(context.exception.code, ("BranchRevoked", "BranchClosed"))

        resumed_parent = rebooted.reauthorize_root(
            parent.agent, drill.PARENT_REAUTH_RIGHTS, drill.PARENT_REAUTH_CAPS
        )
        resume_child = rebooted.reauthorize_child(
            resumed_parent, child.agent, drill.CHILD_RIGHTS, drill.CHILD_CAPS
        )
        stop_child = rebooted.stop_agent(
            resumed_parent, child.agent, "cancelled"
        )
        self.assertEqual(stop_child["stopped_agents"], 1)
        self.assertGreaterEqual(stop_child["accounting"]["reclaimed_memory_bytes"], 1024)
        audit = rebooted.accounting_audit()
        self.assertTrue(audit["balanced"])
        self.assertEqual(audit["unexplained_cpu_ticks"], 0)
        self.assertGreater(audit["charged_cpu_ticks"], 0)
        with self.assertRaises(model.ModelError):
            rebooted.admit(resume_child, model.WRITE)
        rebooted.stop_agent_as_root(parent.agent, "group_stopped")
        final_audit = rebooted.accounting_audit()
        self.assertTrue(final_audit["quiescent_clean"])
        self.assertEqual(final_audit["active_tasks"], 1)
        self.assertEqual(final_audit["live_agents"], 0)
        self.assertEqual(final_audit["remaining_allocation_bytes"], 0)
        self.assertEqual(final_audit["outstanding_reservations"], 0)
        self.assertEqual(final_audit["charged_cpu_ticks"], 140)
        self.assertEqual(rebooted.output_view(7).digest, "digest-a")

    def test_budget_overrun_and_over_limit_are_rejected(self) -> None:
        service, group, parent, children = small_agent_service()
        child = children[0]
        service.allocate_memory(child, 1024)
        with self.assertRaises(model.ModelError) as context:
            service.allocate_memory(child, 4 * 1024 * 1024)
        self.assertEqual(context.exception.code, "BudgetExceeded")
        with self.assertRaises(model.ModelError) as context:
            service.charge_cpu(child, 100_000)
        self.assertEqual(context.exception.code, "BudgetExceeded")
        child_task = service.agents[child.agent].task
        self.assertEqual(service.ledger.tasks[child_task].memory, 1024)
        self.assertEqual(service.ledger.tasks[child_task].cpu, 0)
        audit = service.accounting_audit()
        self.assertTrue(audit["balanced"])
        self.assertEqual(audit["expected_cpu_ticks"], 0)


class EvidenceTests(unittest.TestCase):
    def test_evidence_controls_and_redaction(self) -> None:
        controls = drill.run_evidence_controls()
        self.assertEqual(controls["status"], "pass")
        self.assertEqual(controls["base_verified"], 1)
        self.assertEqual(controls["tamper_detected"], 1)
        self.assertEqual(controls["checkpoint_tampered_detected"], 1)
        self.assertEqual(controls["deleted_detected"], 1)
        self.assertEqual(controls["secret_leak"], 0)
        self.assertEqual(controls["records"], 5)
        self.assertGreaterEqual(controls["checkpoints"], 2)
        self.assertEqual(controls["anchored_records"], controls["records"])

        log = model.EvidenceLog()
        marker = "G2-EVIDENCE-RAW-SECRET-VALUE"
        log.append(
            "decision",
            {"workspace": 2, "task": 9},
            {"grant": 5, "operator": 3, "fixture": 0},
            {"verdict": "allow"},
            1,
        )
        log.append_redacted(
            "secret",
            {"workspace": 2, "task": 9},
            {"grant": 5, "operator": 3, "fixture": 0},
            "payload",
            marker.encode("ascii"),
            2,
        )
        log.anchor(3)
        self.assertTrue(log.verify()["ok"])
        self.assertNotIn(marker, log.serialize())
        tampered = copy.deepcopy(log)
        tampered.records[0]["payload"]["verdict"] = "deny"
        self.assertFalse(tampered.verify()["ok"])
        bad_checkpoint = copy.deepcopy(log)
        bad_checkpoint.checkpoints[0]["merkle_root"] = "0" * 64
        self.assertFalse(bad_checkpoint.verify()["ok"])
        unredacted_flag = copy.deepcopy(log)
        unredacted_flag.records[1]["redacted"] = False
        self.assertFalse(unredacted_flag.verify()["ok"])
        fake_redacted_flag = copy.deepcopy(log)
        fake_redacted_flag.records[0]["redacted"] = True
        self.assertFalse(fake_redacted_flag.verify()["ok"])
        bad_head = copy.deepcopy(log)
        bad_head.last_hash = "0" * 64
        self.assertFalse(bad_head.verify()["ok"])


class TaskInspectorTests(unittest.TestCase):
    def test_inspector_exposes_grants_sources_charges_and_denies_protected_approval(self) -> None:
        scenario = drill.LifecycleScenario(0, TEST_SEED)
        snapshot = model.build_task_inspector_snapshot(
            scenario.service,
            scenario.sources,
            "proposed",
            scenario.evidence.digest(),
        )
        self.assertEqual(snapshot["schema"], "auxos.g2.task_inspector.v1")
        self.assertEqual(len(snapshot["tasks"]), 3)
        self.assertEqual(
            {task["id"] for task in snapshot["tasks"]},
            {scenario.parent_id, *scenario.child_ids},
        )
        self.assertEqual(
            sorted(source["id"] for source in snapshot["sources"]),
            sorted(note["id"] for note in scenario.notes),
        )
        self.assertGreater(len(snapshot["grants"]), 0)
        self.assertEqual(snapshot["protected_action"], "approve_release")
        self.assertNotIn("approve_release", snapshot["actions"])
        self.assertEqual(
            snapshot["device_qualification"]["physical_qualification"], "blocked"
        )
        self.assertFalse(snapshot["device_qualification"]["hardware_qualified"])
        self.assertEqual(
            snapshot["proposed_effects"][0]["source_ids"],
            sorted(note["id"] for note in scenario.notes),
        )
        self.assertTrue(model.activate_inspector_action(snapshot, "refresh")["accepted"])
        with self.assertRaises(model.ModelError) as context:
            model.activate_inspector_action(snapshot, "approve_release")
        self.assertEqual(context.exception.code, "ProtectedApprovalDenied")
        with self.assertRaises(model.ModelError) as context:
            model.activate_inspector_action(snapshot, "undeclared")
        self.assertEqual(context.exception.code, "UndeclaredAction")
        self.assertEqual(scenario.violations, [])


class CliEndToEndTests(unittest.TestCase):
    def test_cli_small_drill_writes_report_and_markers(self) -> None:
        self.assertEqual(drill.DEFAULT_SCENARIOS, 1000)
        with tempfile.TemporaryDirectory(prefix="auxos-g2-test-") as temp:
            root = Path(temp)
            report_path = root / "report.json"
            out_dir = root / "out-g2"
            completed = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(DRILL),
                    "--scenarios",
                    "50",
                    "--seed",
                    "0x1234",
                    "--report",
                    str(report_path),
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                completed.returncode, 0, msg=completed.stdout + completed.stderr
            )
            output = completed.stdout
            self.assertIn("G2_DRILL status=pass_lifecycle_software", output)
            self.assertIn("gate_status=blocked_missing_hardware_evidence", output)
            self.assertIn("g2_passed=0", output)
            self.assertIn("device_quiescence=blocked", output)
            self.assertIn("real_device_quiescence=unknown", output)
            self.assertIn("hardware_rows_missing=1", output)
            self.assertIn("G2_STOP_TEST status=pass_software_model active_jobs=100 grants=1000", output)
            self.assertIn("G2_SCORECARD status=pass_software_model_hardware_blocked", output)
            self.assertNotIn("G2_DRILL status=pass ", output)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "pass_lifecycle_software")
            self.assertFalse(report["g2_passed"])
            self.assertEqual(report["gate_status"], "blocked_missing_hardware_evidence")
            self.assertEqual(report["lifecycle"]["scenarios"], 50)
            self.assertEqual(report["stop_test"]["active_jobs"], 100)
            self.assertEqual(report["stop_test"]["grants"], 1000)
            self.assertEqual(report["device_quiescence"]["status"], "blocked")
            self.assertRegex(report["transcript_sha256"], re.compile(r"^[0-9a-f]{64}$"))
            self.assertEqual(
                report_path.read_bytes(), (out_dir / "report.json").read_bytes()
            )
            text = report_path.read_text(encoding="utf-8")
            self.assertNotIn("G2-SECRET-", text)


if __name__ == "__main__":
    unittest.main()
