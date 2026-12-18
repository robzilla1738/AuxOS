import sys
import unittest
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent.parent
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

from fork_harness import (
    BlockedEffect,
    ForkHarnessError,
    ForkManager,
    Snapshot,
    SnapshotIntegrityError,
    SnapshotStore,
    UnrecordedExternalCall,
)
from simulator import BenchmarkError, run_benchmark


def sample_snapshot_payload() -> dict:
    return {
        "workload": {
            "kind": "scheduler",
            "seed": 17,
            "tasks": 120,
            "mean_runtime_ms": 8.0,
            "io_fraction": 0.2,
            "locality": 0.6,
            "burstiness": 0.4,
        },
        "hardware": {
            "hardware_id": "hw-test-sched",
            "kind": "scheduler",
            "cpu_cores": 8,
            "clock_ghz": 3.0,
            "cache_mb": 32,
            "thermal_headroom": 0.9,
        },
        "recorded_external": {"runtime.calibration": {"factor": 1.001}},
    }


def sample_revision(affinity: float = 0.4) -> dict:
    return {
        "kind": "scheduler",
        "revision": f"sched-test-{affinity}",
        "quantum_ms": 8.0,
        "cache_affinity": affinity,
        "balance_interval_ms": 12.0,
        "preempt_cost_us": 45.0,
    }


class SnapshotImmutabilityTests(unittest.TestCase):
    def test_snapshot_is_content_addressed_and_frozen(self) -> None:
        store = SnapshotStore()
        payload = sample_snapshot_payload()
        snapshot = store.seal(payload)
        self.assertEqual(len(snapshot.snapshot_id), 64)
        self.assertEqual(store.count(), 1)
        store.verify(snapshot)
        # Re-sealing equivalent content is idempotent regardless of key order.
        reordered = {"recorded_external": payload["recorded_external"], **payload}
        self.assertEqual(store.seal(reordered).snapshot_id, snapshot.snapshot_id)
        # Nested payload access is read-only.
        with self.assertRaises(TypeError):
            snapshot.payload["workload"]["tasks"] = 999  # type: ignore[index]
        with self.assertRaises(TypeError):
            snapshot.payload["extra"] = "x"  # type: ignore[index]
        # Returned dicts are copies.
        mutable = snapshot.to_dict()
        mutable["workload"]["tasks"] = 999
        self.assertEqual(snapshot.to_dict()["workload"]["tasks"], 120)
        self.assertEqual(store.seal(payload).to_dict(), payload)

    def test_tampered_or_unregistered_snapshot_is_rejected(self) -> None:
        store = SnapshotStore()
        snapshot = store.seal(sample_snapshot_payload())
        tampered_bytes = snapshot.canonical_bytes.replace(b'"tasks":120', b'"tasks":121')
        tampered = Snapshot(
            snapshot_id=snapshot.snapshot_id,
            canonical_bytes=tampered_bytes,
            payload=snapshot.payload,
        )
        with self.assertRaises(SnapshotIntegrityError):
            store.verify(tampered)
        other_store = SnapshotStore()
        with self.assertRaises(SnapshotIntegrityError):
            other_store.verify(snapshot)
        with self.assertRaises(SnapshotIntegrityError):
            other_store.get(snapshot.snapshot_id)

    def test_tampered_snapshot_payload_with_original_bytes_is_rejected(self) -> None:
        store = SnapshotStore()
        snapshot = store.seal(sample_snapshot_payload())
        tampered_payload = snapshot.to_dict()
        tampered_payload["workload"]["tasks"] = 999
        tampered = Snapshot(
            snapshot_id=snapshot.snapshot_id,
            canonical_bytes=snapshot.canonical_bytes,
            payload=tampered_payload,
        )
        with self.assertRaises(SnapshotIntegrityError):
            store.verify(tampered)
        with self.assertRaises(SnapshotIntegrityError):
            ForkManager(store).fork(tampered, sample_revision(), label="tampered-payload")


class ForkIsolationTests(unittest.TestCase):
    def test_forks_have_distinct_ids_and_isolated_external_logs(self) -> None:
        store = SnapshotStore()
        snapshot = store.seal(sample_snapshot_payload())
        manager = ForkManager(store)
        baseline = manager.fork(snapshot, sample_revision(0.4), label="comparison:baseline")
        candidate = manager.fork(snapshot, sample_revision(0.7), label="comparison:candidate")
        self.assertNotEqual(baseline.fork_id, candidate.fork_id)
        self.assertEqual(baseline.snapshot_id, candidate.snapshot_id)
        self.assertEqual(baseline.snapshot_id, snapshot.snapshot_id)
        self.assertEqual(len(manager.records()), 2)
        with self.assertRaises(TypeError):
            baseline.revision["cache_affinity"] = 0.9  # type: ignore[index]

        response = baseline.replay_external("runtime.calibration", {"kind": "scheduler"})
        self.assertEqual(response, {"factor": 1.001})
        response["factor"] = 9.0
        self.assertEqual(
            baseline.replay_external("runtime.calibration", {"kind": "scheduler"}),
            {"factor": 1.001},
        )
        self.assertEqual(baseline.replay_counts(), {"runtime.calibration": 2})
        self.assertEqual(candidate.replay_counts(), {})
        self.assertEqual(baseline.blocked_effects, ())

        self.assertFalse(baseline.attempt_effect("telemetry.metrics.publish", {"x": 1}))
        self.assertEqual(len(baseline.blocked_effects), 1)
        self.assertIsInstance(baseline.blocked_effects[0], BlockedEffect)
        self.assertEqual(baseline.blocked_effects[0].reason, "external_effects_disabled")
        self.assertEqual(candidate.blocked_effects, ())
        with self.assertRaises(UnrecordedExternalCall):
            candidate.replay_external("unrecorded.operation", {"x": 1})
        with self.assertRaises(ForkHarnessError):
            manager.fork(snapshot, {"kind": "scheduler"})

    def test_simulation_blocks_effects_and_never_mutates_snapshot(self) -> None:
        store = SnapshotStore()
        payload = sample_snapshot_payload()
        snapshot = store.seal(payload)
        manager = ForkManager(store)
        fork = manager.fork(snapshot, sample_revision(), label="sim")
        before = snapshot.to_dict()
        result = run_benchmark(fork)
        store.verify(snapshot)
        self.assertEqual(snapshot.to_dict(), before)
        self.assertEqual(fork.replay_counts(), {"runtime.calibration": 1})
        self.assertEqual(len(fork.blocked_effects), 1)
        self.assertEqual(result.suppressed_effect_count, 1)
        self.assertEqual(result.replayed_operations, ("runtime.calibration",))
        self.assertGreater(result.primary_metric, 0.0)

    def test_missing_replay_record_fails_closed(self) -> None:
        store = SnapshotStore()
        payload = sample_snapshot_payload()
        del payload["recorded_external"]["runtime.calibration"]
        snapshot = store.seal(payload)
        fork = ForkManager(store).fork(snapshot, sample_revision(), label="missing-replay")
        with self.assertRaises(UnrecordedExternalCall):
            run_benchmark(fork)

    def test_revision_kind_mismatch_rejected(self) -> None:
        store = SnapshotStore()
        snapshot = store.seal(sample_snapshot_payload())
        wrong = {"kind": "model", "revision": "wrong-kind", "weight_bits": 8}
        fork = ForkManager(store).fork(snapshot, wrong, label="wrong")
        with self.assertRaises(BenchmarkError):
            run_benchmark(fork)


if __name__ == "__main__":
    unittest.main()
