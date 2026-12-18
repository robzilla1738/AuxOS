#!/usr/bin/env python3
"""Evaluate FORK prediction accuracy on the declared 20 held-out comparisons.

Usage:
    python3 -B research/prediction/evaluate.py
    python3 -B research/prediction/evaluate.py --report path.json
    python3 -B research/prediction/evaluate.py --write-evidence

The predictor is fit and run on held-out inputs before the held-out simulated
oracle is executed.  Every direction error and every 90% interval miss is
reported explicitly.  Scope is simulated_benchmark, not production hardware.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import sys
from typing import Any, Callable, Mapping, Sequence

PACKAGE_DIR = Path(__file__).resolve().parent
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

from dataset import (  # noqa: E402
    HELDOUT_COUNT,
    PREDICTION_SCOPE,
    PROTOCOL,
    THRESHOLD_CORRECT,
    comparison_inputs,
    load_manifest,
    load_split,
    validate_split_separation,
)
from fork_harness import ForkManager, SnapshotStore  # noqa: E402
from model import (  # noqa: E402
    BOOTSTRAP_SAMPLES,
    RIDGE_LAMBDA,
    ForkPredictor,
    Prediction,
)
from simulator import run_benchmark  # noqa: E402

EVIDENCE_DIR = PACKAGE_DIR / "evidence"
REPORT_PATH = EVIDENCE_DIR / "fork_drill_report.json"
LOG_PATH = EVIDENCE_DIR / "fork_drill.log"
SCOPE_NOTE = (
    "prediction_scope=simulated_benchmark: deterministic simulated scheduler, "
    "model, and desktop micro-benchmarks on synthetic workloads and withheld "
    "simulated hardware profiles; not real production performance."
)


def predict_before_truth(
    train_comparisons: Sequence[Mapping[str, Any]],
    heldout_inputs: Sequence[Mapping[str, Any]],
) -> tuple[ForkPredictor, list[Prediction]]:
    """Fit on training labels and predict held-out inputs only."""
    predictor = ForkPredictor.fit(train_comparisons)
    predictions = predictor.predict_all(heldout_inputs)
    return predictor, predictions


def measure_holdout(
    heldout_comparisons: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Run the held-out simulated oracle through isolated forks."""
    store = SnapshotStore()
    manager = ForkManager(store)
    measurements: list[dict[str, Any]] = []
    seen_fork_ids: set[str] = set()
    for comparison in heldout_comparisons:
        snapshot_spec = comparison["snapshot"]
        snapshot = store.seal(snapshot_spec)
        if snapshot.snapshot_id != comparison["snapshot_id"]:
            raise ValueError(
                f"snapshot id mismatch for {comparison['comparison_id']}: "
                f"declared {comparison['snapshot_id']}, sealed {snapshot.snapshot_id}"
            )
        baseline_fork = manager.fork(
            snapshot,
            comparison["baseline_revision"],
            label=f"heldout:{comparison['comparison_id']}:baseline",
        )
        candidate_fork = manager.fork(
            snapshot,
            comparison["candidate_revision"],
            label=f"heldout:{comparison['comparison_id']}:candidate",
        )
        if baseline_fork.fork_id == candidate_fork.fork_id:
            raise RuntimeError("baseline and candidate forks must have distinct fork IDs")
        for fork_id in (baseline_fork.fork_id, candidate_fork.fork_id):
            if fork_id in seen_fork_ids:
                raise RuntimeError(f"duplicate fork id {fork_id}")
            seen_fork_ids.add(fork_id)
        snapshot_before = snapshot.snapshot_id
        baseline_result = run_benchmark(baseline_fork)
        candidate_result = run_benchmark(candidate_fork)
        store.verify(snapshot)
        if snapshot.snapshot_id != snapshot_before:
            raise RuntimeError("snapshot identity changed during fork execution")
        if (
            baseline_result.primary_metric_name != candidate_result.primary_metric_name
        ):
            raise RuntimeError("primary metric names differ between fork revisions")
        for fork in (baseline_fork, candidate_fork):
            if fork.replay_counts() != {"runtime.calibration": 1}:
                raise RuntimeError("fork did not replay recorded externals exactly once")
            if len(fork.blocked_effects) != 1:
                raise RuntimeError("fork did not suppress exactly one external effect")
        log_ratio = math.log(
            candidate_result.primary_metric / baseline_result.primary_metric
        )
        measurements.append(
            {
                "comparison_id": comparison["comparison_id"],
                "kind": comparison["kind"],
                "snapshot_id": snapshot.snapshot_id,
                "snapshot_verified": True,
                "baseline_fork_id": baseline_fork.fork_id,
                "candidate_fork_id": candidate_fork.fork_id,
                "baseline_primary_metric": baseline_result.primary_metric,
                "candidate_primary_metric": candidate_result.primary_metric,
                "primary_metric_name": baseline_result.primary_metric_name,
                "actual_log_ratio": log_ratio,
                "actual_direction": "decrease" if log_ratio < 0.0 else "increase",
                "baseline_replayed_operations": list(baseline_result.replayed_operations),
                "candidate_replayed_operations": list(candidate_result.replayed_operations),
                "baseline_suppressed_effects": baseline_result.suppressed_effect_count,
                "candidate_suppressed_effects": candidate_result.suppressed_effect_count,
                "baseline_replay_counts": baseline_fork.replay_counts(),
                "candidate_replay_counts": candidate_fork.replay_counts(),
            }
        )
    return measurements


def evaluate_dataset(
    train_comparisons: Sequence[Mapping[str, Any]],
    heldout_comparisons: Sequence[Mapping[str, Any]],
    *,
    measure_fn: Callable[
        [Sequence[Mapping[str, Any]]], list[dict[str, Any]]
    ] = measure_holdout,
) -> dict[str, Any]:
    separation = validate_split_separation(
        list(train_comparisons), list(heldout_comparisons)
    )
    if len(heldout_comparisons) != HELDOUT_COUNT:
        raise ValueError("held-out comparison count must be 20")
    if any("observed" in comparison for comparison in heldout_comparisons):
        raise ValueError("held-out comparisons must not include observed outcomes")
    heldout_inputs = [comparison_inputs(comparison) for comparison in heldout_comparisons]
    if any("observed" in item for item in heldout_inputs):
        raise ValueError("held-out prediction inputs must not carry observed labels")

    predictor, predictions = predict_before_truth(
        train_comparisons, heldout_inputs
    )

    truth = measure_fn(heldout_comparisons)
    truth_by_id = {item["comparison_id"]: item for item in truth}
    if set(truth_by_id) != {item.comparison_id for item in predictions}:
        raise RuntimeError("oracle did not return exactly the held-out predictions")

    comparisons_report: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    interval_misses: list[str] = []
    correct = 0
    covered = 0
    blocked_effects = 0
    distinct_fork_ids = True
    immutable_checks = True
    replay_operations: set[str] = set()

    for prediction in predictions:
        measured = truth_by_id[prediction.comparison_id]
        actual = measured["actual_log_ratio"]
        direction_correct = prediction.predicted_direction == measured["actual_direction"]
        interval_covered = prediction.lower_90 <= actual <= prediction.upper_90
        if direction_correct:
            correct += 1
        else:
            errors.append(
                {
                    "comparison_id": prediction.comparison_id,
                    "kind": prediction.kind,
                    "predicted_log_ratio": prediction.predicted_log_ratio,
                    "predicted_change_pct": (math.exp(prediction.predicted_log_ratio) - 1.0) * 100.0,
                    "actual_log_ratio": actual,
                    "actual_change_pct": (math.exp(actual) - 1.0) * 100.0,
                    "predicted_direction": prediction.predicted_direction,
                    "actual_direction": measured["actual_direction"],
                    "sigma": prediction.sigma,
                    "lower_90": prediction.lower_90,
                    "upper_90": prediction.upper_90,
                    "interval_covered": interval_covered,
                    "confidence": prediction.confidence,
                }
            )
        if interval_covered:
            covered += 1
        else:
            interval_misses.append(prediction.comparison_id)
        blocked_effects += (
            measured["baseline_suppressed_effects"]
            + measured["candidate_suppressed_effects"]
        )
        distinct_fork_ids = distinct_fork_ids and (
            measured["baseline_fork_id"] != measured["candidate_fork_id"]
        )
        immutable_checks = immutable_checks and bool(measured["snapshot_verified"])
        replay_operations.update(measured["baseline_replayed_operations"])
        replay_operations.update(measured["candidate_replayed_operations"])
        comparisons_report.append(
            {
                "comparison_id": prediction.comparison_id,
                "kind": prediction.kind,
                "snapshot_id": measured["snapshot_id"],
                "baseline_fork_id": measured["baseline_fork_id"],
                "candidate_fork_id": measured["candidate_fork_id"],
                "primary_metric_name": measured["primary_metric_name"],
                "predicted_log_ratio": prediction.predicted_log_ratio,
                "predicted_change_pct": (math.exp(prediction.predicted_log_ratio) - 1.0) * 100.0,
                "actual_log_ratio": actual,
                "actual_change_pct": (math.exp(actual) - 1.0) * 100.0,
                "predicted_direction": prediction.predicted_direction,
                "actual_direction": measured["actual_direction"],
                "direction_correct": direction_correct,
                "sigma": prediction.sigma,
                "lower_90": prediction.lower_90,
                "upper_90": prediction.upper_90,
                "interval_covered": interval_covered,
                "probability_decrease": prediction.probability_decrease,
                "confidence": prediction.confidence,
                "baseline_primary_metric": measured["baseline_primary_metric"],
                "candidate_primary_metric": measured["candidate_primary_metric"],
                "suppressed_effects": measured["baseline_suppressed_effects"]
                + measured["candidate_suppressed_effects"],
                "snapshot_verified": measured["snapshot_verified"],
                "baseline_replay_counts": measured["baseline_replay_counts"],
                "candidate_replay_counts": measured["candidate_replay_counts"],
            }
        )

    status = "pass_simulated" if correct >= THRESHOLD_CORRECT else "fail_simulated"
    mean_sigma = sum(prediction.sigma for prediction in predictions) / len(predictions)
    max_sigma = max(prediction.sigma for prediction in predictions)
    training_by_kind: dict[str, int] = {}
    for comparison in train_comparisons:
        kind = comparison["kind"]
        training_by_kind[kind] = training_by_kind.get(kind, 0) + 1
    return {
        "protocol": PROTOCOL,
        "prediction_scope": PREDICTION_SCOPE,
        "scope_note": SCOPE_NOTE,
        "status": status,
        "threshold_correct": THRESHOLD_CORRECT,
        "heldout": len(predictions),
        "correct": correct,
        "direction_accuracy": correct / len(predictions),
        "errors": errors,
        "uncertainty": {
            "interval_level": 0.90,
            "coverage_count": covered,
            "coverage_fraction": covered / len(predictions),
            "interval_misses": interval_misses,
            "mean_sigma_log_ratio": mean_sigma,
            "max_sigma_log_ratio": max_sigma,
            "method": "ridge regression + 200-resample bootstrap parameter sigma combined with training residual sigma; 90% normal interval",
        },
        "training": {
            "comparisons": len(train_comparisons),
            "by_kind": dict(sorted(training_by_kind.items())),
            "ridge_lambda": RIDGE_LAMBDA,
            "bootstrap_samples": BOOTSTRAP_SAMPLES,
            "fit_inputs": "specification features and training outcomes only",
        },
        "harness": {
            "distinct_fork_ids": distinct_fork_ids,
            "immutable_snapshots_verified": immutable_checks,
            "snapshot_count": len({item["snapshot_id"] for item in truth}),
            "total_blocked_effects": blocked_effects,
            "expected_blocked_effects_per_comparison": 2,
            "replayed_external_operations": sorted(replay_operations),
        },
        "split": separation,
        "comparisons": comparisons_report,
    }


def format_summary(report: Mapping[str, Any]) -> str:
    uncertainty = report["uncertainty"]
    return (
        f"FORK_DRILL status={report['status']} "
        f"prediction_scope={report['prediction_scope']} "
        f"heldout={report['heldout']} "
        f"correct={report['correct']}/{report['heldout']} "
        f"threshold={report['threshold_correct']} "
        f"errors={len(report['errors'])} "
        f"interval_coverage={uncertainty['coverage_count']}/{report['heldout']} "
        f"interval_level={uncertainty['interval_level']:.2f}"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate FORK held-out predictions")
    parser.add_argument("--report", type=Path, help="optional report JSON output path")
    parser.add_argument(
        "--write-evidence",
        action="store_true",
        help="write deterministic report and summary log under evidence/",
    )
    args = parser.parse_args(argv)

    load_manifest()
    train_document = load_split("train")
    heldout_document = load_split("heldout")
    report = evaluate_dataset(
        train_document["comparisons"], heldout_document["comparisons"]
    )
    summary = format_summary(report)
    print(summary)
    error_lines: list[str] = []
    for error in report["errors"]:
        error_lines.append(
            "FORK_ERROR "
            f"comparison_id={error['comparison_id']} kind={error['kind']} "
            f"predicted={error['predicted_direction']} actual={error['actual_direction']} "
            f"predicted_change_pct={error['predicted_change_pct']:.3f} "
            f"actual_change_pct={error['actual_change_pct']:.3f} "
            f"sigma={error['sigma']:.4f} "
            f"interval90=[{error['lower_90']:.4f},{error['upper_90']:.4f}]"
        )
    for line in error_lines:
        print(line)
    interval_miss_line = ""
    if report["uncertainty"]["interval_misses"]:
        interval_miss_line = (
            "FORK_INTERVAL_MISSES "
            + ",".join(report["uncertainty"]["interval_misses"])
        )
        print(interval_miss_line)

    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    if args.write_evidence:
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        REPORT_PATH.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        log_lines = [summary, *error_lines]
        if interval_miss_line:
            log_lines.append(interval_miss_line)
        LOG_PATH.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    return 0 if report["status"] == "pass_simulated" else 1


if __name__ == "__main__":
    raise SystemExit(main())
