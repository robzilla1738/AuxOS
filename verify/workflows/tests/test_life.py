"""Tests for the LIFE persistent workflow state machine and fault drill."""

from __future__ import annotations

import copy
from pathlib import Path
import sys
import tempfile
import unittest

WORKFLOWS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKFLOWS_DIR))

from drill import (  # noqa: E402
    GRAPH_SPEC,
    SECRET_MARKERS,
    run_life_drill,
    run_scenario,
)
from life_engine import (  # noqa: E402
    ALL_EVENT_KINDS,
    ExternalEffectService,
    FaultInjector,
    LifeConflict,
    LifeCorruption,
    LifeEngine,
    LocalCommitLedger,
    SimulatedNetwork,
    canonical_bytes,
    redact_details,
    sha256_hex,
    verify_causal_history,
)

_DRILL_CACHE: dict | None = None


def get_drill_result() -> dict:
    global _DRILL_CACHE
    if _DRILL_CACHE is None:
        _DRILL_CACHE = run_life_drill()
    return _DRILL_CACHE


def drive(engine: LifeEngine, service: ExternalEffectService, network: SimulatedNetwork) -> int:
    transitions = 0
    while engine.step(service, network):
        transitions += 1
        if transitions > 200:
            raise AssertionError("workflow did not quiesce")
    return transitions


def append_history_event(history: list[dict], **overrides: object) -> dict:
    previous = history[-1]["event_id"]
    event = {
        "schema": "auxos.life.event.v1",
        "seq": len(history) + 1,
        "prev_event_id": previous,
        "cause_id": previous,
        "kind": "task_ready",
        "scope": "task",
        "task_id": "prepare",
        "effect_id": None,
        "from_state": "PENDING",
        "to_state": "READY",
        "reason": "tampered",
        "service_epoch": 1,
        "details": {},
    }
    event.update(overrides)
    core = dict(event)
    event["event_id"] = sha256_hex(canonical_bytes(core))[:24]
    history.append(event)
    return event


CANCEL_GRAPH = {
    "graph_id": "life-cancel-test-v1",
    "tasks": [
        {
            "id": "gate",
            "kind": "external",
            "depends_on": [],
            "effect_id": "effect-gate",
            "idempotency_key": "key-gate",
            "payload": "gate payload sk-live-LIFE-DRILL-SECRET-TOKEN-7",
        },
        {
            "id": "child",
            "kind": "local",
            "depends_on": ["gate"],
            "effect_id": "effect-child",
            "commit_id": "commit-child",
            "payload": "child payload PAYLOAD-BODY-CONFIDENTIAL-42",
        },
        {
            "id": "independent",
            "kind": "local",
            "depends_on": [],
            "effect_id": "effect-independent",
            "commit_id": "commit-independent",
            "payload": "independent payload BEGIN PRIVATE KEY LIFE DRILL",
        },
    ],
}


class EngineUnitTests(unittest.TestCase):
    def test_local_commit_is_idempotent_and_rejects_conflict(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-life-local-") as tmp:
            root = Path(tmp)
            injector = FaultInjector(trace=True)
            ledger = LocalCommitLedger(root)
            first, duplicate = ledger.apply(
                "commit-a",
                "effect-a",
                "a" * 64,
                injector,
            )
            self.assertFalse(duplicate)
            second, duplicate = ledger.apply(
                "commit-a",
                "effect-a",
                "a" * 64,
                injector,
            )
            self.assertTrue(duplicate)
            self.assertEqual(first, second)
            reloaded = LocalCommitLedger(root).load()
            self.assertEqual(list(reloaded["commits"]), ["commit-a"])
            self.assertEqual(len(injector.writes), 1)
            with self.assertRaises(LifeConflict):
                ledger.apply("commit-a", "effect-a", "b" * 64, injector)
            self.assertEqual(
                len(LocalCommitLedger(root).load()["commits"]), 1
            )

    def test_remote_effect_is_idempotent_across_duplicates_and_replacement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-life-remote-") as tmp:
            root = Path(tmp)
            injector = FaultInjector(trace=True)
            service = ExternalEffectService(root)
            first, duplicate = service.apply(
                "key-a",
                "a" * 64,
                "effect-a",
                "svc-1",
                injector,
            )
            self.assertFalse(duplicate)
            second, duplicate = service.apply(
                "key-a",
                "a" * 64,
                "effect-a",
                "svc-1",
                injector,
            )
            self.assertTrue(duplicate)
            self.assertEqual(first["receipt_id"], second["receipt_id"])
            replaced = ExternalEffectService(root)
            third, duplicate = replaced.apply(
                "key-a",
                "a" * 64,
                "effect-a",
                "svc-2",
                injector,
            )
            self.assertTrue(duplicate)
            self.assertEqual(first["receipt_id"], third["receipt_id"])
            ledger = replaced.load()
            self.assertEqual(list(ledger["records"]), ["key-a"])
            self.assertEqual(ledger["duplicate_deliveries"], 2)
            self.assertEqual(ledger["records"]["key-a"]["applied_by_service"], "svc-1")
            self.assertEqual(len(injector.writes), 3)
            with self.assertRaises(LifeConflict):
                replaced.apply(
                    "key-a", "b" * 64, "effect-a", "svc-2", injector
                )
            self.assertEqual(
                len(ExternalEffectService(root).load()["records"]), 1
            )

    def test_cancel_propagates_through_reboot_and_unknown_effect_reconciles_without_resend(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-life-cancel-") as tmp:
            root = Path(tmp)
            injector = FaultInjector()
            engine = LifeEngine(root, injector)
            engine.ensure_seeded(CANCEL_GRAPH)
            network = SimulatedNetwork({"key-gate": ["response_lost"]})
            service = ExternalEffectService(root)

            steps = 0
            while engine.effect_state("effect-gate") != "UNKNOWN":
                self.assertTrue(engine.step(service, network))
                steps += 1
                self.assertLess(steps, 20)
            self.assertEqual(engine.state["effects"]["effect-gate"]["attempts"], 1)
            self.assertEqual(
                len(service.load()["records"]), 1, "remote applied before lost response"
            )

            self.assertEqual(engine.request_cancel("gate"), 2)
            self.assertEqual(engine.task_state("gate"), "CANCELLED")
            self.assertEqual(engine.task_state("child"), "CANCELLED")
            self.assertEqual(engine.task_state("independent"), "PENDING")

            # Reboot: fresh engine and service wrapper must recover from disk.
            engine = LifeEngine(root, injector)
            service = ExternalEffectService(root)
            self.assertEqual(engine.task_state("gate"), "CANCELLED")
            self.assertEqual(engine.task_state("child"), "CANCELLED")
            self.assertEqual(engine.effect_state("effect-gate"), "UNKNOWN")

            network.partitioned = True
            drive(engine, service, network)
            self.assertEqual(engine.effect_state("effect-gate"), "UNKNOWN")
            self.assertEqual(engine.state["effects"]["effect-gate"]["attempts"], 1)
            self.assertEqual(network.dispatch_counts["key-gate"], 1)
            self.assertGreaterEqual(network.lookup_blocked, 1)
            self.assertTrue(engine.task_state("independent") == "DONE")
            local_ledger = LocalCommitLedger(root).load()
            self.assertEqual(list(local_ledger["commits"]), ["commit-independent"])

            network.partitioned = False
            drive(engine, service, network)
            self.assertTrue(engine.is_complete())
            self.assertEqual(engine.effect_state("effect-gate"), "CONFIRMED")
            self.assertEqual(engine.effect_state("effect-child"), "CANCELLED")
            self.assertEqual(engine.state["effects"]["effect-gate"]["attempts"], 1)
            self.assertEqual(network.dispatch_counts["key-gate"], 1)
            self.assertEqual(len(service.load()["records"]), 1)
            check = verify_causal_history(
                engine.state["history"],
                final_state=engine.state,
                forbidden_markers=SECRET_MARKERS,
            )
            self.assertTrue(check["ok"], check["errors"])
            cancel_events = {
                event["task_id"]: event
                for event in engine.state["history"]
                if event["kind"] == "task_cancelled"
            }
            self.assertEqual(
                cancel_events["child"]["cause_id"],
                cancel_events["gate"]["event_id"],
            )
            self.assertEqual(
                cancel_events["child"]["reason"], "cancellation_propagated"
            )

    def test_redaction_allowlist_and_history_tamper_detection(self) -> None:
        redacted = redact_details(
            {
                "payload": "PAYLOAD-BODY-CONFIDENTIAL-42",
                "token": "sk-live-LIFE-DRILL-SECRET-TOKEN-7",
                "attempt": 3,
                "deduplicated": True,
                "receipt_id": "rcpt-" + "a" * 16,
                "nested": {"secret": "BEGIN PRIVATE KEY LIFE DRILL"},
            }
        )
        self.assertEqual(
            redacted,
            {
                "attempt": 3,
                "deduplicated": True,
                "receipt_id": "rcpt-" + "a" * 16,
                "redacted_fields": 3,
            },
        )
        serialized = canonical_bytes(redacted).decode("utf-8")
        for marker in SECRET_MARKERS:
            self.assertNotIn(marker, serialized)

        with tempfile.TemporaryDirectory(prefix="auxos-life-redact-") as tmp:
            root = Path(tmp)
            injector = FaultInjector()
            engine = LifeEngine(root, injector)
            engine.ensure_seeded(GRAPH_SPEC)
            check = verify_causal_history(
                engine.state["history"],
                final_state=engine.state,
                forbidden_markers=SECRET_MARKERS,
            )
            self.assertTrue(check["ok"], check["errors"])
            for path in root.iterdir():
                if path.is_file():
                    data = path.read_bytes()
                    for marker in SECRET_MARKERS:
                        self.assertNotIn(marker.encode("utf-8"), data)

            history = copy.deepcopy(engine.state["history"])
            # Tamper with a good event: hash chain must detect it.
            history[0]["reason"] = "tampered"
            broken = verify_causal_history(history, final_state=engine.state)
            self.assertFalse(broken["ok"])
            self.assertTrue(any("hash mismatch" in error for error in broken["errors"]))

            # Even re-hashed malicious events are rejected: raw marker,
            # non-allowlisted detail key, and illegal dispatch from UNKNOWN.
            malicious = copy.deepcopy(engine.state["history"])
            event = malicious[0]
            event["details"] = {
                "payload": "sk-live-LIFE-DRILL-SECRET-TOKEN-7",
                "attempt": 1,
            }
            core = {key: value for key, value in event.items() if key != "event_id"}
            event["event_id"] = sha256_hex(canonical_bytes(core))[:24]
            result = verify_causal_history(
                malicious,
                forbidden_markers=SECRET_MARKERS,
            )
            self.assertFalse(result["ok"])
            self.assertTrue(any("forbidden marker" in error for error in result["errors"]))
            self.assertTrue(any("invalid detail" in error for error in result["errors"]))

        # Illegal state transition is rejected even with a valid hash chain.
        with tempfile.TemporaryDirectory(prefix="auxos-life-illegal-") as tmp:
            root = Path(tmp)
            engine = LifeEngine(root, FaultInjector())
            engine.ensure_seeded(GRAPH_SPEC)
            history = copy.deepcopy(engine.state["history"])
            next_seq = len(history) + 1
            previous = history[-1]["event_id"]
            event = {
                "schema": "auxos.life.event.v1",
                "seq": next_seq,
                "prev_event_id": previous,
                "cause_id": previous,
                "kind": "dispatch_begin",
                "scope": "effect",
                "task_id": "publish",
                "effect_id": "effect-publish",
                "from_state": "UNKNOWN",
                "to_state": "DISPATCHING",
                "reason": "retry",
                "service_epoch": 1,
                "details": {"attempt": 1},
            }
            core = dict(event)
            event["event_id"] = sha256_hex(canonical_bytes(core))[:24]
            history.append(event)
            result = verify_causal_history(
                history,
                final_state={
                    **engine.state,
                    "tasks": {
                        **engine.state["tasks"],
                        "publish": {
                            **engine.state["tasks"]["publish"],
                            "state": "RUNNING",
                        },
                    },
                    "effects": {
                        **engine.state["effects"],
                        "effect-publish": {
                            **engine.state["effects"]["effect-publish"],
                            "state": "DISPATCHING",
                        },
                    },
                },
            )
            self.assertFalse(result["ok"])
            self.assertTrue(any("illegal effect transition" in error for error in result["errors"]))
            self.assertTrue(any("from UNKNOWN != QUEUED" in error for error in result["errors"]))

    def test_history_verifier_rejects_phantom_members_kind_and_epoch_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-life-history-") as tmp:
            root = Path(tmp)
            engine = LifeEngine(root, FaultInjector())
            engine.ensure_seeded(GRAPH_SPEC)
            base_history = engine.state["history"]
            base_state = engine.state

            def assert_rejected(
                overrides: dict,
                expected_error: str,
                *,
                final_task_state: tuple[str, str] | None = None,
                final_effect_state: tuple[str, str] | None = None,
                final_epoch: int | None = None,
            ) -> None:
                history = copy.deepcopy(base_history)
                append_history_event(history, **overrides)
                final_state = copy.deepcopy(base_state)
                if final_task_state is not None:
                    task_id, state = final_task_state
                    final_state["tasks"][task_id]["state"] = state
                if final_effect_state is not None:
                    effect_id, state = final_effect_state
                    final_state["effects"][effect_id]["state"] = state
                if final_epoch is not None:
                    final_state["service_epoch"] = final_epoch
                result = verify_causal_history(
                    history,
                    final_state=final_state,
                    forbidden_markers=SECRET_MARKERS,
                )
                self.assertFalse(result["ok"], overrides)
                self.assertTrue(
                    any(expected_error in error for error in result["errors"]),
                    result["errors"],
                )

            assert_rejected(
                {
                    "kind": "task_cancelled",
                    "task_id": "ghost",
                    "to_state": "CANCELLED",
                    "reason": "cancellation_requested",
                },
                "unknown task",
            )
            assert_rejected(
                {
                    "kind": "effect_cancelled",
                    "scope": "effect",
                    "effect_id": "effect-ghost",
                    "to_state": "CANCELLED",
                },
                "unknown effect",
            )
            assert_rejected(
                {
                    "kind": "dispatch_begin",
                    "scope": "effect",
                    "effect_id": "effect-prepare",
                    "to_state": "DISPATCHING",
                    "reason": "initial",
                    "details": {"attempt": 1},
                },
                "local effect cannot emit",
                final_effect_state=("effect-prepare", "DISPATCHING"),
            )
            assert_rejected(
                {
                    "task_id": "prepare",
                    "service_epoch": 2,
                },
                "service_epoch 2 != current 1",
                final_task_state=("prepare", "READY"),
                final_epoch=2,
            )
            assert_rejected(
                {
                    "kind": "graph_seeded",
                    "scope": "engine",
                    "task_id": None,
                    "from_state": "absent",
                    "to_state": "seeded",
                    "reason": "seed",
                    "details": {"tasks": 7, "effects": 7},
                },
                "graph_seeded must be the first event",
            )
            assert_rejected(
                {
                    "task_id": "prepare",
                    "cause_id": "genesis",
                },
                "genesis cause is only valid for the first event",
                final_task_state=("prepare", "READY"),
            )

    def test_corrupt_persisted_documents_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-life-corrupt-") as tmp:
            root = Path(tmp)
            (root / "workflow.json").write_text("[]", encoding="utf-8")
            with self.assertRaises(LifeCorruption):
                LifeEngine(root, FaultInjector())
            (root / "workflow.json").write_text(
                '{"schema":"wrong"}', encoding="utf-8"
            )
            engine = LifeEngine(root, FaultInjector())
            with self.assertRaises(LifeConflict):
                engine.ensure_seeded(GRAPH_SPEC)
            (root / "local_commits.json").write_text(
                '{"schema":"wrong","commits":{}}', encoding="utf-8"
            )
            with self.assertRaises(LifeCorruption):
                LocalCommitLedger(root).load()
            (root / "remote_effects.json").write_text(
                '{"schema":"auxos.life.remote.v1","records":{},'
                '"duplicate_deliveries":true}',
                encoding="utf-8",
            )
            with self.assertRaises(LifeCorruption):
                ExternalEffectService(root).load()

    def test_torn_temp_write_is_ignored_and_baseline_scenario_has_all_behaviors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="auxos-life-torn-") as tmp:
            root = Path(tmp)
            injector = FaultInjector()
            ledger = LocalCommitLedger(root)
            ledger.apply("commit-torn", "effect-torn", "c" * 64, injector)
            # A crash-before seed leaves a partial .tmp file; reload ignores it.
            crashing = FaultInjector(crash_at=1, crash_phase="before")
            with self.assertRaises(Exception):
                ledger.apply("commit-next", "effect-next", "d" * 64, crashing)
            self.assertTrue(
                (root / "local_commits.json.tmp").exists(),
                "torn temporary write should remain after simulated power loss",
            )
            reloaded = LocalCommitLedger(root).load()
            self.assertEqual(list(reloaded["commits"]), ["commit-torn"])

        with tempfile.TemporaryDirectory(prefix="auxos-life-baseline-") as tmp:
            root = Path(tmp)
            result = run_scenario(root, trace=True)
            state = result["state"]
            self.assertEqual(state["service_epoch"], 2)
            self.assertEqual(state["effects"]["effect-mirror"]["attempts"], 1)
            self.assertEqual(state["effects"]["effect-publish"]["attempts"], 2)
            self.assertEqual(
                state["effects"]["effect-publish"]["state"], "CONFIRMED"
            )
            ledger = result["remote_ledger"]
            self.assertEqual(ledger["duplicate_deliveries"], 1)
            self.assertEqual(
                ledger["records"]["key-mirror"]["applied_by_service"], "svc-1"
            )
            self.assertEqual(
                ledger["records"]["key-publish"]["applied_by_service"], "svc-2"
            )
            self.assertEqual(result["local_ledger"]["commits"].keys(), {
                "commit-prepare",
                "commit-record",
                "commit-archive",
            })
            self.assertEqual(result["summary"]["crashes_recovered"], 0)
            self.assertTrue(result["ctx"]["rebooted"])
            self.assertGreaterEqual(result["network"]["lookup_blocked"], 1)
            self.assertEqual(
                result["network"]["behavior_counts"],
                {
                    "response_lost": 1,
                    "partition_drop": 1,
                    "duplicate_retry": 1,
                },
            )


class DrillTests(unittest.TestCase):
    def test_exhaustive_transition_fault_seeds_and_status_marker(self) -> None:
        report = get_drill_result()
        self.assertEqual(report["status"], "pass", report["failures"])
        self.assertEqual(report["failures"], [])
        transitions = report["transitions"]
        self.assertGreater(transitions["total"], 0)
        self.assertEqual(
            set(transitions["domains"]), {"engine", "local", "remote"}
        )
        writes = transitions["writes"]
        fault_seeds = report["fault_seeds"]
        self.assertEqual(fault_seeds["total"], 2 * len(writes))
        self.assertEqual(fault_seeds["before"], len(writes))
        self.assertEqual(fault_seeds["after"], len(writes))
        self.assertEqual(fault_seeds["passed"], fault_seeds["total"])
        self.assertGreater(fault_seeds["local_commit_dedup_recovered"], 0)

        seeds = report["seeds"]
        self.assertEqual(len(seeds), 2 * len(writes))
        self.assertTrue(all(seed["ok"] for seed in seeds))
        self.assertTrue(all(seed["crashes"] == 1 for seed in seeds))
        for ordinal in range(1, len(writes) + 1):
            phases = {
                seed["phase"]
                for seed in seeds
                if seed["write"] == ordinal
            }
            self.assertEqual(phases, {"before", "after"})
        self.assertEqual(report["transition_kinds_missing"], [])
        self.assertEqual(
            set(report["transition_kinds_covered"]), ALL_EVENT_KINDS
        )

        baseline = report["baseline"]
        self.assertEqual(baseline["local_commits"], 3)
        self.assertEqual(baseline["remote_effects"], 2)
        self.assertEqual(baseline["remote_duplicate_deliveries"], 1)
        self.assertEqual(baseline["service_replacements"], 1)
        self.assertEqual(baseline["service_epoch"], 2)
        self.assertEqual(baseline["crashes_recovered"], 0)
        self.assertEqual(baseline["ctx"]["crashes"], 0)
        self.assertTrue(baseline["ctx"]["rebooted"])
        self.assertGreaterEqual(baseline["network"]["lookup_blocked"], 1)
        self.assertNotIn("sk-live", report["status_line"])

        checks = report["checks"]
        for key in (
            "single_local_commit",
            "reconciled_or_unknown",
            "no_blind_resend",
            "duplicate_retry_deduped",
            "service_replacement",
            "cancellation_propagated",
            "history_redacted",
        ):
            self.assertTrue(checks[key], key)

        # Required test marker.
        print(report["status_line"], flush=True)
        self.assertTrue(
            report["status_line"].startswith("LIFE_DRILL status=pass ")
        )
        self.assertIn("physical_power=simulated_software", report["status_line"])
        self.assertIn("physical_network=simulated_software", report["status_line"])


if __name__ == "__main__":
    unittest.main()
