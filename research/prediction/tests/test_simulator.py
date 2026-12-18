import sys
import unittest
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent.parent
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

from fork_harness import ForkManager, SnapshotStore
from simulator import PRIMARY_METRIC_NAMES, run_benchmark


def make_payload(kind: str) -> dict:
    if kind == "scheduler":
        workload = {
            "kind": "scheduler",
            "seed": 101,
            "tasks": 140,
            "mean_runtime_ms": 9.0,
            "io_fraction": 0.15,
            "locality": 0.65,
            "burstiness": 0.45,
        }
        hardware = {
            "hardware_id": "hw-sim-sched",
            "kind": "scheduler",
            "cpu_cores": 8,
            "clock_ghz": 3.2,
            "cache_mb": 32,
            "thermal_headroom": 0.9,
        }
    elif kind == "model":
        workload = {
            "kind": "model",
            "seed": 202,
            "requests": 28,
            "prompt_tokens": 256,
            "output_tokens": 96,
            "context_len": 2048,
            "cache_reuse": 0.4,
            "batch_size": 2,
        }
        hardware = {
            "hardware_id": "hw-sim-model",
            "kind": "model",
            "npu_tops": 30.0,
            "mem_bandwidth_gbps": 80.0,
            "sram_mb": 32,
            "power_limit_w": 45.0,
        }
    else:
        workload = {
            "kind": "desktop",
            "seed": 303,
            "frames": 130,
            "layers": 18,
            "damage_ratio": 0.25,
            "anim_complexity": 0.5,
            "windows": 4,
        }
        hardware = {
            "hardware_id": "hw-sim-desktop",
            "kind": "desktop",
            "gpu_fill_units": 45.0,
            "refresh_hz": 120,
            "cpu_ghz": 3.0,
            "compositor_cache_mb": 32,
        }
    return {
        "workload": workload,
        "hardware": hardware,
        "recorded_external": {"runtime.calibration": {"factor": 1.0}},
    }


def measure(payload: dict, revision: dict) -> float:
    store = SnapshotStore()
    snapshot = store.seal(payload)
    fork = ForkManager(store).fork(snapshot, revision, label="measure")
    return run_benchmark(fork).primary_metric


class SimulatorTests(unittest.TestCase):
    def test_primary_metric_names_declared(self) -> None:
        self.assertEqual(set(PRIMARY_METRIC_NAMES), {"scheduler", "model", "desktop"})

    def test_revision_changes_move_metrics_in_expected_direction(self) -> None:
        scheduler_base = {
            "kind": "scheduler",
            "revision": "sched-low-affinity",
            "quantum_ms": 8.0,
            "cache_affinity": 0.15,
            "balance_interval_ms": 12.0,
            "preempt_cost_us": 45.0,
        }
        scheduler_candidate = {**scheduler_base, "revision": "sched-high-affinity", "cache_affinity": 0.85}
        low = measure(make_payload("scheduler"), scheduler_base)
        high = measure(make_payload("scheduler"), scheduler_candidate)
        self.assertLess(high, low)

        model_base = {
            "kind": "model",
            "revision": "model-16bit",
            "weight_bits": 16,
            "kv_cache_retention": 0.7,
            "speculative_tokens": 0,
            "fused_kernels": 0,
        }
        model_candidate = {**model_base, "revision": "model-8bit", "weight_bits": 8}
        slow = measure(make_payload("model"), model_base)
        fast = measure(make_payload("model"), model_candidate)
        self.assertLess(fast, slow)

        desktop_base = {
            "kind": "desktop",
            "revision": "desktop-no-damage",
            "damage_tracking": 0,
            "animation_scale": 1.0,
            "present_lag_ms": 4.0,
            "direct_scanout": 0,
        }
        desktop_candidate = {**desktop_base, "revision": "desktop-damage", "damage_tracking": 1}
        without_damage = measure(make_payload("desktop"), desktop_base)
        with_damage = measure(make_payload("desktop"), desktop_candidate)
        self.assertLess(with_damage, without_damage)

    def test_simulation_is_deterministic_and_forks_reproduce(self) -> None:
        for kind in ("scheduler", "model", "desktop"):
            payload = make_payload(kind)
            revision = {
                "scheduler": {
                    "kind": "scheduler",
                    "revision": "sched-det",
                    "quantum_ms": 8.0,
                    "cache_affinity": 0.5,
                    "balance_interval_ms": 12.0,
                    "preempt_cost_us": 45.0,
                },
                "model": {
                    "kind": "model",
                    "revision": "model-det",
                    "weight_bits": 8,
                    "kv_cache_retention": 0.7,
                    "speculative_tokens": 1,
                    "fused_kernels": 0,
                },
                "desktop": {
                    "kind": "desktop",
                    "revision": "desktop-det",
                    "damage_tracking": 1,
                    "animation_scale": 0.8,
                    "present_lag_ms": 4.0,
                    "direct_scanout": 0,
                },
            }[kind]

            store_a = SnapshotStore()
            snapshot_a = store_a.seal(payload)
            fork_a = ForkManager(store_a).fork(snapshot_a, revision, label="det")
            result_a = run_benchmark(fork_a)

            store_b = SnapshotStore()
            snapshot_b = store_b.seal(payload)
            fork_b = ForkManager(store_b).fork(snapshot_b, revision, label="det")
            result_b = run_benchmark(fork_b)

            self.assertEqual(snapshot_a.snapshot_id, snapshot_b.snapshot_id)
            self.assertEqual(fork_a.fork_id, fork_b.fork_id)
            self.assertEqual(result_a, result_b)
            self.assertEqual(result_a.primary_metric_name, PRIMARY_METRIC_NAMES[kind])
            self.assertGreater(result_a.primary_metric, 0.0)
            self.assertGreater(result_a.sample_count, 0)

    def test_same_revision_on_different_workloads_differs(self) -> None:
        payload_a = make_payload("model")
        payload_b = make_payload("model")
        payload_b["workload"]["output_tokens"] = 160
        payload_b["workload"]["seed"] = 999
        revision = {
            "kind": "model",
            "revision": "model-compare",
            "weight_bits": 8,
            "kv_cache_retention": 0.7,
            "speculative_tokens": 1,
            "fused_kernels": 0,
        }
        metric_a = measure(payload_a, revision)
        metric_b = measure(payload_b, revision)
        self.assertNotEqual(metric_a, metric_b)


if __name__ == "__main__":
    unittest.main()
