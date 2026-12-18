"""Fixed dataset loading, manifest integrity, and split validation."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

PREDICTION_SCOPE = "simulated_benchmark"
PROTOCOL = "fork-drill-v1"
HELDOUT_COUNT = 20
THRESHOLD_CORRECT = 16

PACKAGE_DIR = Path(__file__).resolve().parent
DATASET_DIR = PACKAGE_DIR / "datasets"
MANIFEST_PATH = DATASET_DIR / "manifest.json"
TRAIN_PATH = DATASET_DIR / "train_comparisons.json"
HELDOUT_PATH = DATASET_DIR / "heldout_comparisons.json"


class DatasetError(ValueError):
    """Raised when fixed dataset files violate protocol or integrity checks."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_manifest() -> dict[str, Any]:
    try:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DatasetError(f"cannot read dataset manifest: {exc}") from exc
    required = {
        "protocol",
        "prediction_scope",
        "seed",
        "threshold_correct",
        "heldout_count",
        "train_count",
        "files",
    }
    missing = required - set(manifest)
    if missing:
        raise DatasetError(f"manifest missing keys: {sorted(missing)}")
    if manifest["protocol"] != PROTOCOL:
        raise DatasetError("manifest protocol mismatch")
    if manifest["prediction_scope"] != PREDICTION_SCOPE:
        raise DatasetError("manifest prediction_scope mismatch")
    if manifest["heldout_count"] != HELDOUT_COUNT:
        raise DatasetError("manifest heldout_count must be 20")
    if manifest["threshold_correct"] != THRESHOLD_CORRECT:
        raise DatasetError("manifest threshold_correct must be 16")
    return manifest


def _verify_file_hash(manifest: Mapping[str, Any], filename: str, path: Path) -> None:
    files = manifest["files"]
    if filename not in files:
        raise DatasetError(f"manifest does not list {filename}")
    expected = files[filename].get("sha256")
    actual = sha256_file(path)
    if expected != actual:
        raise DatasetError(f"sha256 mismatch for {filename}: expected {expected}, got {actual}")


def load_split(split: str) -> dict[str, Any]:
    if split not in {"train", "heldout"}:
        raise DatasetError(f"unknown split {split!r}")
    manifest = load_manifest()
    path = TRAIN_PATH if split == "train" else HELDOUT_PATH
    filename = path.name
    _verify_file_hash(manifest, filename, path)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DatasetError(f"cannot read {filename}: {exc}") from exc
    if document.get("protocol") != PROTOCOL:
        raise DatasetError("dataset protocol mismatch")
    if document.get("prediction_scope") != PREDICTION_SCOPE:
        raise DatasetError("dataset prediction_scope mismatch")
    if document.get("split") != split:
        raise DatasetError("dataset split mismatch")
    comparisons = document.get("comparisons")
    if not isinstance(comparisons, list):
        raise DatasetError("dataset comparisons must be a list")
    expected_count = manifest["heldout_count"] if split == "heldout" else manifest["train_count"]
    if len(comparisons) != expected_count:
        raise DatasetError(
            f"{split} comparison count is {len(comparisons)}, expected {expected_count}"
        )
    seen_ids: set[str] = set()
    for comparison in comparisons:
        _validate_comparison(comparison, split)
        comparison_id = comparison["comparison_id"]
        if comparison_id in seen_ids:
            raise DatasetError(f"duplicate comparison_id {comparison_id}")
        seen_ids.add(comparison_id)
    return document


def _validate_comparison(comparison: Mapping[str, Any], split: str) -> None:
    if not isinstance(comparison, Mapping):
        raise DatasetError("comparison must be an object")
    required = {
        "comparison_id",
        "kind",
        "snapshot_id",
        "snapshot",
        "baseline_revision",
        "candidate_revision",
    }
    missing = required - set(comparison)
    if missing:
        raise DatasetError(f"comparison missing keys: {sorted(missing)}")
    if comparison["kind"] not in {"scheduler", "model", "desktop"}:
        raise DatasetError("comparison has unknown kind")
    snapshot = comparison["snapshot"]
    if not isinstance(snapshot, Mapping):
        raise DatasetError("comparison snapshot must be an object")
    if not {"workload", "hardware", "recorded_external"} <= set(snapshot):
        raise DatasetError("snapshot must define workload, hardware, recorded_external")
    for revision_key in ("baseline_revision", "candidate_revision"):
        revision = comparison[revision_key]
        if not isinstance(revision, Mapping):
            raise DatasetError(f"{revision_key} must be an object")
        if revision.get("kind") != comparison["kind"]:
            raise DatasetError(f"{revision_key} kind mismatch")
        if not isinstance(revision.get("revision"), str):
            raise DatasetError(f"{revision_key} must include a string revision id")
    if split == "heldout" and "observed" in comparison:
        raise DatasetError("held-out comparison must not include observed outcomes")
    if split == "train":
        observed = comparison.get("observed")
        if not isinstance(observed, Mapping):
            raise DatasetError("training comparison must include observed outcomes")
        for key in ("baseline_primary_metric", "candidate_primary_metric", "log_ratio"):
            if key not in observed:
                raise DatasetError(f"training observed missing {key}")
        for key in ("baseline_primary_metric", "candidate_primary_metric"):
            if observed[key] <= 0:
                raise DatasetError("observed primary metrics must be positive")


def comparison_inputs(comparison: Mapping[str, Any]) -> dict[str, Any]:
    """Project a comparison to predictor-visible inputs, dropping any labels."""
    projected = deepcopy(dict(comparison))
    projected.pop("observed", None)
    return projected


def validate_split_separation(
    train_comparisons: list[Mapping[str, Any]],
    heldout_comparisons: list[Mapping[str, Any]],
) -> dict[str, Any]:
    train_ids = {comparison["comparison_id"] for comparison in train_comparisons}
    heldout_ids = {comparison["comparison_id"] for comparison in heldout_comparisons}
    if train_ids & heldout_ids:
        raise DatasetError("comparison IDs overlap between train and heldout")
    train_snapshots = {comparison["snapshot_id"] for comparison in train_comparisons}
    heldout_snapshots = {comparison["snapshot_id"] for comparison in heldout_comparisons}
    if train_snapshots & heldout_snapshots:
        raise DatasetError("snapshot IDs overlap between train and heldout")
    train_hardware = {
        comparison["snapshot"]["hardware"]["hardware_id"] for comparison in train_comparisons
    }
    heldout_hardware = {
        comparison["snapshot"]["hardware"]["hardware_id"] for comparison in heldout_comparisons
    }
    if train_hardware & heldout_hardware:
        raise DatasetError("hardware profiles overlap between train and heldout")
    train_revisions = {
        revision["revision"]
        for comparison in train_comparisons
        for revision in (
            comparison["baseline_revision"],
            comparison["candidate_revision"],
        )
    }
    heldout_revisions = {
        revision["revision"]
        for comparison in heldout_comparisons
        for revision in (
            comparison["baseline_revision"],
            comparison["candidate_revision"],
        )
    }
    if train_revisions & heldout_revisions:
        raise DatasetError("revision IDs overlap between train and heldout")
    return {
        "train_comparisons": len(train_comparisons),
        "heldout_comparisons": len(heldout_comparisons),
        "train_hardware_profiles": len(train_hardware),
        "heldout_hardware_profiles": len(heldout_hardware),
        "hardware_overlap": 0,
        "snapshot_overlap": 0,
        "comparison_overlap": 0,
        "revision_overlap": 0,
    }
