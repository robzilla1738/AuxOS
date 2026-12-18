#!/usr/bin/env python3
"""Deterministically generate the fixed FORK simulated-benchmark dataset.

Run from any directory:
    python3 -B research/prediction/tools/generate_dataset.py

The script seals immutable snapshots, measures training comparisons through the
fork harness/simulator, and writes held-out comparison inputs without labels.
Held-out hardware profiles, snapshots, revisions, and comparison IDs are disjoint
from training.  Scope is explicitly simulated_benchmark.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import random
import sys
from typing import Any, Sequence

PACKAGE_DIR = Path(__file__).resolve().parent.parent
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

from dataset import (  # noqa: E402
    DATASET_DIR,
    HELDOUT_COUNT,
    PREDICTION_SCOPE,
    PROTOCOL,
    THRESHOLD_CORRECT,
)
from fork_harness import ForkManager, SnapshotStore  # noqa: E402
from simulator import PRIMARY_METRIC_NAMES, run_benchmark  # noqa: E402

DATASET_SEED = 20261218
TRAIN_PER_KIND = 24
HELDOUT_LAYOUT = {"scheduler": 7, "model": 7, "desktop": 6}
KINDS = ("scheduler", "model", "desktop")


def _round(value: float, digits: int) -> float:
    return round(value, digits)


def _hardware_profile(kind: str, split: str, index: int, rng: random.Random) -> dict[str, Any]:
    prefix = "hw-train" if split == "train" else "hw-heldout"
    profile: dict[str, Any] = {
        "hardware_id": f"{prefix}-{kind}-{index:02d}",
        "kind": kind,
    }
    if kind == "scheduler":
        profile.update(
            {
                "cpu_cores": rng.choice([4, 6, 8, 10, 12, 16]),
                "clock_ghz": _round(rng.uniform(2.2, 4.0), 2),
                "cache_mb": rng.choice([8, 12, 16, 24, 32, 48, 64]),
                "thermal_headroom": _round(rng.uniform(0.70, 1.0), 2),
            }
        )
    elif kind == "model":
        profile.update(
            {
                "npu_tops": _round(rng.uniform(8.0, 60.0), 1),
                "mem_bandwidth_gbps": _round(rng.uniform(40.0, 128.0), 1),
                "sram_mb": rng.choice([8, 12, 16, 24, 32, 48, 64]),
                "power_limit_w": _round(rng.uniform(15.0, 90.0), 1),
            }
        )
    else:
        profile.update(
            {
                "gpu_fill_units": _round(rng.uniform(20.0, 80.0), 1),
                "refresh_hz": rng.choice([60, 90, 120, 144]),
                "cpu_ghz": _round(rng.uniform(2.2, 4.0), 2),
                "compositor_cache_mb": rng.choice([16, 24, 32, 48, 64]),
            }
        )
    return profile


def _workload(kind: str, seed: int, rng: random.Random) -> dict[str, Any]:
    workload: dict[str, Any] = {"kind": kind, "seed": seed}
    if kind == "scheduler":
        workload.update(
            {
                "tasks": rng.randint(120, 240),
                "mean_runtime_ms": _round(rng.uniform(5.0, 18.0), 2),
                "io_fraction": _round(rng.uniform(0.05, 0.35), 3),
                "locality": _round(rng.uniform(0.30, 0.90), 3),
                "burstiness": _round(rng.uniform(0.20, 0.85), 3),
            }
        )
    elif kind == "model":
        workload.update(
            {
                "requests": rng.randint(24, 60),
                "prompt_tokens": rng.randint(128, 512),
                "output_tokens": rng.randint(32, 160),
                "context_len": rng.randint(512, 4096),
                "cache_reuse": _round(rng.uniform(0.10, 0.70), 3),
                "batch_size": rng.randint(1, 6),
            }
        )
    else:
        workload.update(
            {
                "frames": rng.randint(120, 240),
                "layers": rng.randint(6, 36),
                "damage_ratio": _round(rng.uniform(0.15, 0.75), 3),
                "anim_complexity": _round(rng.uniform(0.20, 0.80), 3),
                "windows": rng.randint(2, 8),
            }
        )
    return workload


def _baseline_params(kind: str, rng: random.Random) -> dict[str, Any]:
    if kind == "scheduler":
        return {
            "quantum_ms": _round(rng.uniform(3.0, 15.0), 1),
            "cache_affinity": _round(rng.uniform(0.15, 0.85), 3),
            "balance_interval_ms": _round(rng.uniform(4.0, 40.0), 1),
            "preempt_cost_us": _round(rng.uniform(20.0, 90.0), 1),
        }
    if kind == "model":
        return {
            "weight_bits": rng.choice([8, 16]),
            "kv_cache_retention": _round(rng.uniform(0.45, 0.95), 3),
            "speculative_tokens": rng.choice([0, 1, 2]),
            "fused_kernels": rng.choice([0, 1]),
        }
    return {
        "damage_tracking": rng.choice([0, 1]),
        "animation_scale": _round(rng.uniform(0.40, 1.0), 2),
        "present_lag_ms": _round(rng.uniform(1.0, 7.0), 2),
        "direct_scanout": rng.choice([0, 1]),
    }


def _mutate_param(kind: str, param: str, value: Any, rng: random.Random) -> Any:
    if kind == "scheduler":
        if param == "quantum_ms":
            updated = min(20.0, max(2.0, value * rng.uniform(0.65, 1.40)))
            updated = _round(updated, 1)
            return updated if abs(updated - value) >= 0.1 else _round(min(20.0, max(2.0, value + 1.0)), 1)
        if param == "cache_affinity":
            updated = min(0.95, max(0.05, value + rng.uniform(-0.35, 0.35)))
            updated = _round(updated, 3)
            if abs(updated - value) < 0.05:
                direction = 1.0 if value <= 0.5 else -1.0
                updated = _round(min(0.95, max(0.05, value + direction * 0.12)), 3)
            return updated
        if param == "balance_interval_ms":
            updated = min(48.0, max(3.0, value * rng.uniform(0.55, 1.60)))
            updated = _round(updated, 1)
            return updated if abs(updated - value) >= 0.2 else _round(min(48.0, max(3.0, value + 2.0)), 1)
        updated = min(120.0, max(10.0, value * rng.uniform(0.60, 1.50)))
        updated = _round(updated, 1)
        return updated if abs(updated - value) >= 0.5 else _round(min(120.0, max(10.0, value + 5.0)), 1)
    if kind == "model":
        if param == "weight_bits":
            options = [bits for bits in (4, 6, 8, 16) if bits != value]
            return rng.choice(options)
        if param == "kv_cache_retention":
            updated = min(1.0, max(0.20, value + rng.uniform(-0.30, 0.30)))
            updated = _round(updated, 3)
            if abs(updated - value) < 0.05:
                direction = 1.0 if value <= 0.5 else -1.0
                updated = _round(min(1.0, max(0.20, value + direction * 0.10)), 3)
            return updated
        if param == "speculative_tokens":
            options = [spec for spec in (0, 1, 2, 3, 4) if spec != value]
            return rng.choice(options)
        return 1 - int(value)
    if param == "damage_tracking" or param == "direct_scanout":
        return 1 - int(value)
    if param == "animation_scale":
        updated = min(1.0, max(0.25, value * rng.uniform(0.65, 1.35)))
        updated = _round(updated, 3)
        if abs(updated - value) < 0.05:
            direction = -1.0 if value >= 0.6 else 1.0
            updated = _round(min(1.0, max(0.25, value + direction * 0.12)), 3)
        return updated
    updated = min(9.0, max(0.5, value * rng.uniform(0.60, 1.50)))
    updated = _round(updated, 3)
    if abs(updated - value) < 0.1:
        updated = _round(min(9.0, max(0.5, value + (0.8 if value < 4.0 else -0.8))), 3)
    return updated


def _candidate_params(kind: str, baseline: dict[str, Any], rng: random.Random) -> dict[str, Any]:
    candidate = dict(baseline)
    params = sorted(baseline)
    mutation_count = 1 if rng.random() < 0.65 else 2
    chosen = rng.sample(params, mutation_count)
    for param in chosen:
        candidate[param] = _mutate_param(kind, param, baseline[param], rng)
    if candidate == baseline:
        candidate[params[0]] = _mutate_param(kind, params[0], baseline[params[0]], rng)
    return candidate


def _make_comparison(
    *,
    store: SnapshotStore,
    kind: str,
    split: str,
    index: int,
    hardware: dict[str, Any],
    rng: random.Random,
    workload_seed: int,
) -> dict[str, Any]:
    workload = _workload(kind, workload_seed, rng)
    calibration = _round(1.0 + rng.uniform(-0.004, 0.004), 5)
    snapshot_spec = {
        "workload": workload,
        "hardware": hardware,
        "recorded_external": {"runtime.calibration": {"factor": calibration}},
    }
    snapshot = store.seal(snapshot_spec)
    baseline_params = _baseline_params(kind, rng)
    candidate_params = _candidate_params(kind, baseline_params, rng)
    comparison_id = f"{split}-{kind}-{index + 1:02d}"
    baseline_revision = {
        "kind": kind,
        "revision": f"base-{split}-{kind}-{index + 1:02d}",
        **baseline_params,
    }
    candidate_revision = {
        "kind": kind,
        "revision": f"cand-{split}-{kind}-{index + 1:02d}",
        **candidate_params,
    }
    return {
        "comparison_id": comparison_id,
        "kind": kind,
        "snapshot_id": snapshot.snapshot_id,
        "snapshot": snapshot.to_dict(),
        "baseline_revision": baseline_revision,
        "candidate_revision": candidate_revision,
    }


def _measure_training_comparison(comparison: dict[str, Any], store: SnapshotStore) -> None:
    snapshot = store.get(comparison["snapshot_id"])
    manager = ForkManager(store)
    baseline_fork = manager.fork(
        snapshot, comparison["baseline_revision"], label=f"{comparison['comparison_id']}:baseline"
    )
    candidate_fork = manager.fork(
        snapshot, comparison["candidate_revision"], label=f"{comparison['comparison_id']}:candidate"
    )
    baseline_result = run_benchmark(baseline_fork)
    candidate_result = run_benchmark(candidate_fork)
    log_ratio = math.log(
        candidate_result.primary_metric / baseline_result.primary_metric
    )
    comparison["observed"] = {
        "primary_metric_name": baseline_result.primary_metric_name,
        "lower_is_better": True,
        "baseline_primary_metric": baseline_result.primary_metric,
        "candidate_primary_metric": candidate_result.primary_metric,
        "log_ratio": log_ratio,
        "direction": "decrease" if log_ratio < 0.0 else "increase",
        "blocked_effects": baseline_result.suppressed_effect_count
        + candidate_result.suppressed_effect_count,
    }


def _write_document(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def generate_dataset(output_dir: Path) -> dict[str, Any]:
    rng = random.Random(DATASET_SEED)
    store = SnapshotStore()

    hardware_by_split: dict[str, dict[str, list[dict[str, Any]]]] = {
        "train": {},
        "heldout": {},
    }
    for split, profile_count in (("train", 8), ("heldout", 4)):
        for kind in KINDS:
            hardware_by_split[split][kind] = [
                _hardware_profile(kind, split, index, rng)
                for index in range(profile_count)
            ]

    train_comparisons: list[dict[str, Any]] = []
    seed_counter = DATASET_SEED
    for kind in KINDS:
        for index in range(TRAIN_PER_KIND):
            seed_counter += 1
            comparison = _make_comparison(
                store=store,
                kind=kind,
                split="train",
                index=index,
                hardware=rng.choice(hardware_by_split["train"][kind]),
                rng=rng,
                workload_seed=seed_counter,
            )
            _measure_training_comparison(comparison, store)
            train_comparisons.append(comparison)

    heldout_comparisons: list[dict[str, Any]] = []
    for kind in KINDS:
        for index in range(HELDOUT_LAYOUT[kind]):
            seed_counter += 1
            comparison = _make_comparison(
                store=store,
                kind=kind,
                split="heldout",
                index=index,
                hardware=rng.choice(hardware_by_split["heldout"][kind]),
                rng=rng,
                workload_seed=seed_counter,
            )
            heldout_comparisons.append(comparison)

    if len(heldout_comparisons) != HELDOUT_COUNT:
        raise RuntimeError("held-out layout must produce 20 comparisons")

    output_dir.mkdir(parents=True, exist_ok=True)
    train_path = output_dir / "train_comparisons.json"
    heldout_path = output_dir / "heldout_comparisons.json"
    manifest_path = output_dir / "manifest.json"
    _write_document(
        train_path,
        {
            "protocol": PROTOCOL,
            "prediction_scope": PREDICTION_SCOPE,
            "split": "train",
            "comparisons": train_comparisons,
        },
    )
    _write_document(
        heldout_path,
        {
            "protocol": PROTOCOL,
            "prediction_scope": PREDICTION_SCOPE,
            "split": "heldout",
            "comparisons": heldout_comparisons,
        },
    )
    manifest = {
        "protocol": PROTOCOL,
        "prediction_scope": PREDICTION_SCOPE,
        "seed": DATASET_SEED,
        "threshold_correct": THRESHOLD_CORRECT,
        "heldout_count": HELDOUT_COUNT,
        "train_count": len(train_comparisons),
        "primary_metric_names": PRIMARY_METRIC_NAMES,
        "lower_is_better": True,
        "files": {
            train_path.name: {
                "sha256": _sha256(train_path),
                "comparisons": len(train_comparisons),
            },
            heldout_path.name: {
                "sha256": _sha256(heldout_path),
                "comparisons": len(heldout_comparisons),
            },
        },
        "split_contract": {
            "heldout_hardware_profiles_withheld": True,
            "heldout_snapshots_disjoint": True,
            "heldout_revisions_disjoint": True,
            "heldout_labels_present_in_input_file": False,
        },
    }
    _write_document(manifest_path, manifest)
    return {
        "train": len(train_comparisons),
        "heldout": len(heldout_comparisons),
        "scope": PREDICTION_SCOPE,
        "seed": DATASET_SEED,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate fixed FORK simulated dataset")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DATASET_DIR,
        help="directory for train_comparisons.json, heldout_comparisons.json, manifest.json",
    )
    args = parser.parse_args(argv)
    summary = generate_dataset(args.output_dir)
    print(
        f"generated train={summary['train']} heldout={summary['heldout']} "
        f"scope={summary['scope']} seed={summary['seed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
