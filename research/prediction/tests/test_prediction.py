import copy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PACKAGE_DIR = Path(__file__).resolve().parent.parent
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

import dataset
import evaluate
from fork_harness import SnapshotStore
from model import ForkPredictor, Prediction, PredictionError


def load_data():
    train = dataset.load_split("train")["comparisons"]
    heldout = dataset.load_split("heldout")["comparisons"]
    return train, heldout


class DatasetIntegrityTests(unittest.TestCase):
    def test_manifest_and_fixed_holdout_contract(self) -> None:
        manifest = dataset.load_manifest()
        self.assertEqual(manifest["prediction_scope"], "simulated_benchmark")
        self.assertEqual(manifest["protocol"], "fork-drill-v1")
        self.assertEqual(manifest["heldout_count"], 20)
        self.assertEqual(manifest["threshold_correct"], 16)
        self.assertEqual(manifest["seed"], 20261218)
        self.assertTrue(manifest["lower_is_better"])
        self.assertFalse(manifest["split_contract"]["heldout_labels_present_in_input_file"])

        train, heldout = load_data()
        self.assertEqual(len(train), 72)
        self.assertEqual(len(heldout), 20)
        kinds = {}
        for comparison in heldout:
            kinds[comparison["kind"]] = kinds.get(comparison["kind"], 0) + 1
        self.assertEqual(kinds, {"scheduler": 7, "model": 7, "desktop": 6})
        heldout_text = dataset.HELDOUT_PATH.read_text(encoding="utf-8")
        self.assertNotIn('"observed"', heldout_text)
        for comparison in heldout:
            self.assertNotIn("observed", comparison)
            self.assertNotIn("observed", comparison["baseline_revision"])
            self.assertNotIn("observed", comparison["candidate_revision"])
            self.assertNotEqual(
                comparison["baseline_revision"], comparison["candidate_revision"]
            )
            self.assertNotEqual(
                comparison["baseline_revision"]["revision"],
                comparison["candidate_revision"]["revision"],
            )
        for comparison in train:
            self.assertIn("observed", comparison)
            observed = comparison["observed"]
            self.assertGreater(observed["baseline_primary_metric"], 0.0)
            self.assertGreater(observed["candidate_primary_metric"], 0.0)
            self.assertEqual(observed["blocked_effects"], 2)
            self.assertNotEqual(
                comparison["baseline_revision"], comparison["candidate_revision"]
            )

    def test_holdout_split_separation_has_zero_overlap(self) -> None:
        train, heldout = load_data()
        summary = dataset.validate_split_separation(train, heldout)
        self.assertEqual(summary["hardware_overlap"], 0)
        self.assertEqual(summary["snapshot_overlap"], 0)
        self.assertEqual(summary["comparison_overlap"], 0)
        self.assertEqual(summary["revision_overlap"], 0)
        self.assertEqual(summary["heldout_comparisons"], 20)
        self.assertGreaterEqual(summary["heldout_hardware_profiles"], 6)
        train_hardware = {
            c["snapshot"]["hardware"]["hardware_id"] for c in train
        }
        heldout_hardware = {
            c["snapshot"]["hardware"]["hardware_id"] for c in heldout
        }
        self.assertTrue(heldout_hardware.isdisjoint(train_hardware))
        self.assertEqual(len({c["snapshot_id"] for c in heldout}), 20)
        for comparison in heldout:
            sealed = SnapshotStore().seal(comparison["snapshot"])
            self.assertEqual(sealed.snapshot_id, comparison["snapshot_id"])
        for comparison in train:
            sealed = SnapshotStore().seal(comparison["snapshot"])
            self.assertEqual(sealed.snapshot_id, comparison["snapshot_id"])

    def test_generator_reproduces_checked_in_dataset(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            generator = PACKAGE_DIR / "tools" / "generate_dataset.py"
            completed = subprocess.run(
                [sys.executable, "-B", str(generator), "--output-dir", str(output)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("scope=simulated_benchmark", completed.stdout)
            for name in (
                "train_comparisons.json",
                "heldout_comparisons.json",
                "manifest.json",
            ):
                expected = (dataset.DATASET_DIR / name).read_bytes()
                actual = (output / name).read_bytes()
                self.assertEqual(actual, expected, f"non-deterministic dataset file: {name}")

    def test_manifest_detects_tampered_dataset(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            manifest = temp / "manifest.json"
            heldout = temp / "heldout_comparisons.json"
            manifest.write_text(dataset.MANIFEST_PATH.read_text(encoding="utf-8"), encoding="utf-8")
            heldout.write_text(
                dataset.HELDOUT_PATH.read_text(encoding="utf-8") + "\n", encoding="utf-8"
            )
            with mock.patch.object(dataset, "MANIFEST_PATH", manifest), mock.patch.object(
                dataset, "HELDOUT_PATH", heldout
            ):
                with self.assertRaises(dataset.DatasetError):
                    dataset.load_split("heldout")


class PredictorTests(unittest.TestCase):
    def test_predictions_have_uncertainty_and_are_deterministic(self) -> None:
        train, heldout = load_data()
        inputs = [dataset.comparison_inputs(item) for item in heldout]
        predictor_a = ForkPredictor.fit(train)
        predictor_b = ForkPredictor.fit(train)
        predictions_a = predictor_a.predict_all(inputs)
        predictions_b = predictor_b.predict_all(inputs)
        self.assertEqual(predictions_a, predictions_b)
        self.assertEqual(len(predictions_a), 20)
        for prediction in predictions_a:
            self.assertIsInstance(prediction, Prediction)
            self.assertGreater(prediction.sigma, 0.0)
            self.assertLess(prediction.lower_90, prediction.predicted_log_ratio)
            self.assertLess(prediction.predicted_log_ratio, prediction.upper_90)
            self.assertGreaterEqual(prediction.probability_decrease, 0.0)
            self.assertLessEqual(prediction.probability_decrease, 1.0)
            self.assertGreaterEqual(prediction.confidence, 0.5)
            expected_direction = (
                "decrease" if prediction.predicted_log_ratio < 0.0 else "increase"
            )
            self.assertEqual(prediction.predicted_direction, expected_direction)

    def test_predictor_ignores_observed_fields(self) -> None:
        train, heldout = load_data()
        predictor = ForkPredictor.fit(train)
        clean = dataset.comparison_inputs(heldout[0])
        poisoned = copy.deepcopy(clean)
        poisoned["observed"] = {"log_ratio": 123.0}
        first = predictor.predict(clean)
        second = predictor.predict(poisoned)
        self.assertEqual(first, second)
        with self.assertRaises(PredictionError):
            ForkPredictor.fit([{"comparison_id": "x", "kind": "scheduler"}])

    def test_prediction_path_does_not_call_holdout_oracle(self) -> None:
        train, heldout = load_data()
        inputs = [dataset.comparison_inputs(item) for item in heldout]
        with mock.patch.object(
            evaluate, "measure_holdout", side_effect=AssertionError("oracle called early")
        ):
            predictor, predictions = evaluate.predict_before_truth(train, inputs)
        self.assertEqual(len(predictions), 20)
        self.assertIn("scheduler", predictor.kinds)


class EvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.train, cls.heldout = load_data()
        cls.report = evaluate.evaluate_dataset(cls.train, cls.heldout)

    def test_fixed_holdout_acceptance_and_reports_all_errors(self) -> None:
        report = self.report
        self.assertEqual(report["prediction_scope"], "simulated_benchmark")
        self.assertIn("not real production performance", report["scope_note"])
        self.assertEqual(report["heldout"], 20)
        self.assertEqual(report["threshold_correct"], 16)
        self.assertEqual(report["status"], "pass_simulated")
        self.assertGreaterEqual(report["correct"], 16)
        self.assertLessEqual(report["correct"], 20)
        self.assertEqual(len(report["errors"]), report["heldout"] - report["correct"])
        self.assertEqual(len(report["comparisons"]), 20)
        error_ids = {error["comparison_id"] for error in report["errors"]}
        incorrect_ids = {
            item["comparison_id"]
            for item in report["comparisons"]
            if not item["direction_correct"]
        }
        self.assertEqual(error_ids, incorrect_ids)
        for comparison in report["comparisons"]:
            self.assertGreater(comparison["sigma"], 0.0)
            self.assertLess(comparison["lower_90"], comparison["predicted_log_ratio"])
            self.assertLess(comparison["predicted_log_ratio"], comparison["upper_90"])
            actual = comparison["actual_log_ratio"]
            self.assertEqual(
                comparison["interval_covered"],
                comparison["lower_90"] <= actual <= comparison["upper_90"],
            )
            self.assertEqual(
                comparison["direction_correct"],
                comparison["predicted_direction"] == comparison["actual_direction"],
            )
            self.assertEqual(comparison["suppressed_effects"], 2)
            self.assertTrue(comparison["snapshot_verified"])
            self.assertNotEqual(
                comparison["baseline_fork_id"], comparison["candidate_fork_id"]
            )
            self.assertEqual(comparison["baseline_replay_counts"], {"runtime.calibration": 1})
            self.assertEqual(comparison["candidate_replay_counts"], {"runtime.calibration": 1})
        uncertainty = report["uncertainty"]
        self.assertEqual(uncertainty["coverage_count"] + len(uncertainty["interval_misses"]), 20)
        missed_ids = {
            item["comparison_id"]
            for item in report["comparisons"]
            if not item["interval_covered"]
        }
        self.assertEqual(set(uncertainty["interval_misses"]), missed_ids)
        harness = report["harness"]
        self.assertTrue(harness["distinct_fork_ids"])
        self.assertTrue(harness["immutable_snapshots_verified"])
        self.assertEqual(harness["snapshot_count"], 20)
        self.assertEqual(harness["total_blocked_effects"], 40)
        self.assertEqual(harness["replayed_external_operations"], ["runtime.calibration"])

        summary = evaluate.format_summary(report)
        self.assertIn("FORK_DRILL status=pass_simulated", summary)
        self.assertIn("prediction_scope=simulated_benchmark", summary)
        self.assertIn("heldout=20", summary)
        self.assertIn(f"correct={report['correct']}/20", summary)
        self.assertIn("threshold=16", summary)
        self.assertIn(f"errors={len(report['errors'])}", summary)

    def test_evaluation_is_deterministic(self) -> None:
        second = evaluate.evaluate_dataset(self.train, self.heldout)
        self.assertEqual(second, self.report)

    def test_evaluation_rejects_heldout_labels(self) -> None:
        poisoned = copy.deepcopy(self.heldout)
        poisoned[0]["observed"] = {"log_ratio": 0.1}
        with self.assertRaises(ValueError):
            evaluate.evaluate_dataset(self.train, poisoned)

    def test_threshold_status_is_derived_not_hardcoded(self) -> None:
        truth = evaluate.measure_holdout(self.heldout)
        flipped = []
        for measurement in truth:
            item = dict(measurement)
            actual = -measurement["actual_log_ratio"]
            if actual == 0.0:
                actual = -1e-6
            item["actual_log_ratio"] = actual
            item["actual_direction"] = "decrease" if actual < 0.0 else "increase"
            item["baseline_primary_metric"], item["candidate_primary_metric"] = (
                measurement["candidate_primary_metric"],
                measurement["baseline_primary_metric"],
            )
            flipped.append(item)
        report = evaluate.evaluate_dataset(
            self.train, self.heldout, measure_fn=lambda _: flipped
        )
        self.assertEqual(report["status"], "fail_simulated")
        self.assertLess(report["correct"], report["threshold_correct"])
        self.assertEqual(
            len(report["errors"]), report["heldout"] - report["correct"]
        )
        self.assertIn("FORK_DRILL status=fail_simulated", evaluate.format_summary(report))


if __name__ == "__main__":
    unittest.main()
