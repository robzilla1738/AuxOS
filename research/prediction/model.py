"""Direction predictor with explicit uncertainty for the FORK drill.

The predictor is fit only on training comparisons (specification features and
measured training outcomes).  It never reads held-out labels.  Features are
interpretable cost-sensitivity deltas built from the snapshot workload, the
hardware profile, and the baseline/candidate revision declarations.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import random
from typing import Any, Mapping, Sequence

Z90 = 1.6448536269514722
BOOTSTRAP_SAMPLES = 200
BOOTSTRAP_SEED = 20261218
RIDGE_LAMBDA = 1.0

FEATURE_NAMES: dict[str, tuple[str, ...]] = {
    "scheduler": (
        "cache_delta_loc",
        "cache_delta_loc_cache",
        "cache_delta_loc_io",
        "quantum_log_ratio",
        "quantum_log_burst",
        "quantum_response_delta",
        "switch_cost_delta",
        "switch_cost_io",
        "balance_wait_delta",
        "balance_overhead_delta",
        "balance_log_cores",
    ),
    "model": (
        "bits_delta",
        "bits_mem",
        "bits_compute",
        "bits_decode_share",
        "spec_speed_delta",
        "spec_overhead_delta",
        "kv_ret_delta_mem",
        "kv_ret_delta_compute",
        "kv_ret_delta",
        "fused_delta",
        "fused_prefill",
    ),
    "desktop": (
        "damage_dirty",
        "damage_dirty_workload",
        "damage_delta",
        "damage_delta_layers",
        "animation_delta",
        "animation_delta_layers",
        "animation_delta_anim",
        "animation_delta_anim_layers",
        "present_lag_delta",
        "scanout_delta",
        "scanout_delta_windows",
    ),
}


class PredictionError(ValueError):
    """Raised when a comparison cannot be featurized or predicted."""


def _number(mapping: Mapping[str, Any], key: str, *, positive: bool = False) -> float:
    if key not in mapping:
        raise PredictionError(f"missing required field {key!r}")
    value = mapping[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PredictionError(f"field {key!r} must be numeric")
    result = float(value)
    if not math.isfinite(result):
        raise PredictionError(f"field {key!r} must be finite")
    if positive and result <= 0.0:
        raise PredictionError(f"field {key!r} must be positive")
    return result


def _scheduler_features(
    workload: Mapping[str, Any],
    hardware: Mapping[str, Any],
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
) -> tuple[float, ...]:
    locality = _number(workload, "locality")
    burst = _number(workload, "burstiness")
    io_fraction = _number(workload, "io_fraction")
    mean_runtime = _number(workload, "mean_runtime_ms", positive=True)
    cache_norm = _number(hardware, "cache_mb", positive=True) / 64.0
    cores = _number(hardware, "cpu_cores", positive=True)
    clock_scale = _number(hardware, "clock_ghz", positive=True) / 3.0

    da = _number(candidate, "cache_affinity") - _number(baseline, "cache_affinity")
    q_b = _number(baseline, "quantum_ms", positive=True)
    q_c = _number(candidate, "quantum_ms", positive=True)
    dlogq = math.log(q_c / q_b)
    dq = q_c - q_b
    p_b = _number(baseline, "preempt_cost_us", positive=True) / 1000.0
    p_c = _number(candidate, "preempt_cost_us", positive=True) / 1000.0
    d_switch = p_c / q_c - p_b / q_b
    bi_b = _number(baseline, "balance_interval_ms", positive=True)
    bi_c = _number(candidate, "balance_interval_ms", positive=True)
    dlogbi = math.log(bi_c / bi_b)
    d_invbi = 1.0 / (bi_c + 6.0) - 1.0 / (bi_b + 6.0)

    return (
        da * locality,
        da * locality * cache_norm,
        da * locality * (1.0 - io_fraction),
        dlogq,
        dlogq * burst,
        dq * burst / mean_runtime * (1.0 + 0.015 * cores),
        d_switch / clock_scale,
        d_switch / clock_scale * (1.0 - io_fraction),
        (bi_c / (bi_c + 10.0) - bi_b / (bi_b + 10.0)) * burst * (0.85 + 0.025 * cores),
        d_invbi * (cores / 4.0),
        dlogbi * (cores / 8.0),
    )


def _model_features(
    workload: Mapping[str, Any],
    hardware: Mapping[str, Any],
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
) -> tuple[float, ...]:
    prompt = _number(workload, "prompt_tokens", positive=True)
    output = _number(workload, "output_tokens", positive=True)
    context = _number(workload, "context_len", positive=True)
    reuse = _number(workload, "cache_reuse")
    npu_scale = _number(hardware, "npu_tops", positive=True) / 30.0
    bandwidth_scale = _number(hardware, "mem_bandwidth_gbps", positive=True) / 80.0
    out_fraction = output / (output + 48.0)
    decode_share = output / (prompt + output)

    dbits = (
        _number(candidate, "weight_bits", positive=True)
        - _number(baseline, "weight_bits", positive=True)
    ) / 16.0
    spec_b = _number(baseline, "speculative_tokens")
    spec_c = _number(candidate, "speculative_tokens")
    dspec = spec_c - spec_b
    speed_b = 1.0 / (1.0 + 0.34 * spec_b * out_fraction)
    speed_c = 1.0 / (1.0 + 0.34 * spec_c * out_fraction)
    dret = (
        _number(candidate, "kv_cache_retention")
        - _number(baseline, "kv_cache_retention")
    )
    dfused = (
        _number(candidate, "fused_kernels")
        - _number(baseline, "fused_kernels")
    )
    context_scale = context / 2048.0

    return (
        dbits,
        dbits / bandwidth_scale,
        dbits / npu_scale,
        dbits * decode_share,
        speed_c - speed_b,
        dspec * (1.0 - out_fraction),
        dret * context_scale / bandwidth_scale,
        dret * context_scale * (0.5 + reuse) / npu_scale,
        dret,
        dfused,
        dfused * (1.0 - decode_share),
    )


def _desktop_features(
    workload: Mapping[str, Any],
    hardware: Mapping[str, Any],
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
) -> tuple[float, ...]:
    layers = _number(workload, "layers", positive=True)
    damage = _number(workload, "damage_ratio")
    anim = _number(workload, "anim_complexity")
    windows = _number(workload, "windows", positive=True)
    gpu_scale = _number(hardware, "gpu_fill_units", positive=True) / 40.0
    cache_scale = _number(hardware, "compositor_cache_mb", positive=True) / 32.0
    cpu_scale = _number(hardware, "cpu_ghz", positive=True) / 3.0

    dt_b = _number(baseline, "damage_tracking")
    dt_c = _number(candidate, "damage_tracking")
    dirty_b = 1.0 if dt_b < 0.5 else (0.28 + 0.72 * damage)
    dirty_c = 1.0 if dt_c < 0.5 else (0.28 + 0.72 * damage)
    ddirty = dirty_c - dirty_b
    ddt = dt_c - dt_b
    danim = _number(candidate, "animation_scale") - _number(baseline, "animation_scale")
    dlag = _number(candidate, "present_lag_ms") - _number(baseline, "present_lag_ms")
    dscan = _number(candidate, "direct_scanout") - _number(baseline, "direct_scanout")
    layer_scale = layers / 16.0

    return (
        ddirty * layer_scale * anim / (gpu_scale * (0.9 + 0.1 * cache_scale)),
        ddirty * layer_scale * anim,
        ddt,
        ddt * layer_scale,
        danim,
        danim * layer_scale,
        danim * anim,
        danim * anim * layer_scale,
        dlag,
        dscan,
        dscan * (windows / 4.0) / cpu_scale,
    )


def extract_features(comparison: Mapping[str, Any]) -> tuple[float, ...]:
    snapshot = comparison.get("snapshot")
    if not isinstance(snapshot, Mapping):
        raise PredictionError("comparison must include a snapshot object")
    workload = snapshot.get("workload")
    hardware = snapshot.get("hardware")
    baseline = comparison.get("baseline_revision")
    candidate = comparison.get("candidate_revision")
    if not all(isinstance(item, Mapping) for item in (workload, hardware, baseline, candidate)):
        raise PredictionError("comparison is missing snapshot or revision mappings")
    kind = comparison.get("kind")
    if kind == "scheduler":
        return _scheduler_features(workload, hardware, baseline, candidate)
    if kind == "model":
        return _model_features(workload, hardware, baseline, candidate)
    if kind == "desktop":
        return _desktop_features(workload, hardware, baseline, candidate)
    raise PredictionError(f"unknown comparison kind {kind!r}")


def _solve_linear(matrix: list[list[float]], rhs: list[float]) -> list[float]:
    n = len(rhs)
    augmented = [row[:] + [rhs[index]] for index, row in enumerate(matrix)]
    for column in range(n):
        pivot_row = max(range(column, n), key=lambda row: abs(augmented[row][column]))
        if abs(augmented[pivot_row][column]) < 1e-12:
            raise PredictionError("singular normal equation matrix")
        if pivot_row != column:
            augmented[column], augmented[pivot_row] = augmented[pivot_row], augmented[column]
        pivot = augmented[column][column]
        for row in range(column + 1, n):
            factor = augmented[row][column] / pivot
            if factor == 0.0:
                continue
            augmented[row][column] = 0.0
            for col in range(column + 1, n + 1):
                augmented[row][col] -= factor * augmented[column][col]
    solution = [0.0] * n
    for row in range(n - 1, -1, -1):
        total = augmented[row][n]
        for col in range(row + 1, n):
            total -= augmented[row][col] * solution[col]
        solution[row] = total / augmented[row][row]
    return solution


@dataclass(frozen=True)
class LinearFit:
    means: tuple[float, ...]
    scales: tuple[float, ...]
    weights: tuple[float, ...]
    intercept: float

    def predict(self, features: Sequence[float]) -> float:
        standardized = [
            (value - mean) / scale
            for value, mean, scale in zip(features, self.means, self.scales)
        ]
        return self.intercept + sum(
            weight * value for weight, value in zip(self.weights, standardized)
        )


def _fit_ridge(
    rows: Sequence[Sequence[float]], targets: Sequence[float], lam: float
) -> LinearFit:
    if not rows:
        raise PredictionError("cannot fit on zero rows")
    p = len(rows[0])
    n = len(rows)
    if any(len(row) != p for row in rows):
        raise PredictionError("inconsistent feature row width")
    means = [sum(row[j] for row in rows) / n for j in range(p)]
    scales: list[float] = []
    for j in range(p):
        variance = sum((row[j] - means[j]) ** 2 for row in rows) / n
        scale = math.sqrt(variance)
        scales.append(scale if scale > 1e-12 else 1.0)
    standardized = [
        [(row[j] - means[j]) / scales[j] for j in range(p)] for row in rows
    ]
    target_mean = sum(targets) / n
    centered = [target - target_mean for target in targets]
    normal = [[0.0] * p for _ in range(p)]
    rhs = [0.0] * p
    for index, row in enumerate(standardized):
        for j in range(p):
            rhs[j] += row[j] * centered[index]
            for k in range(p):
                normal[j][k] += row[j] * row[k]
    for j in range(p):
        normal[j][j] += lam
    weights = _solve_linear(normal, rhs)
    return LinearFit(
        means=tuple(means),
        scales=tuple(scales),
        weights=tuple(weights),
        intercept=target_mean,
    )


@dataclass(frozen=True)
class Prediction:
    comparison_id: str
    kind: str
    predicted_log_ratio: float
    sigma: float
    lower_90: float
    upper_90: float
    probability_decrease: float
    predicted_direction: str
    confidence: float


class KindModel:
    def __init__(
        self,
        *,
        kind: str,
        full_fit: LinearFit,
        bootstrap_fits: tuple[LinearFit, ...],
        residual_sigma: float,
        training_count: int,
    ) -> None:
        self.kind = kind
        self.full_fit = full_fit
        self.bootstrap_fits = bootstrap_fits
        self.residual_sigma = residual_sigma
        self.training_count = training_count

    def predict(self, comparison_id: str, features: Sequence[float]) -> Prediction:
        point = self.full_fit.predict(features)
        bootstrap_predictions = [fit.predict(features) for fit in self.bootstrap_fits]
        if len(bootstrap_predictions) > 1:
            mean_boot = sum(bootstrap_predictions) / len(bootstrap_predictions)
            variance_boot = sum(
                (value - mean_boot) ** 2 for value in bootstrap_predictions
            ) / (len(bootstrap_predictions) - 1)
            bootstrap_sigma = math.sqrt(variance_boot)
        else:
            bootstrap_sigma = 0.0
        sigma = math.sqrt(bootstrap_sigma**2 + self.residual_sigma**2)
        sigma = max(sigma, 1e-9)
        lower = point - Z90 * sigma
        upper = point + Z90 * sigma
        probability_decrease = 0.5 * (1.0 + math.erf((-point) / (sigma * math.sqrt(2.0))))
        probability_decrease = min(1.0, max(0.0, probability_decrease))
        direction = "decrease" if point < 0.0 else "increase"
        confidence = max(probability_decrease, 1.0 - probability_decrease)
        return Prediction(
            comparison_id=comparison_id,
            kind=self.kind,
            predicted_log_ratio=point,
            sigma=sigma,
            lower_90=lower,
            upper_90=upper,
            probability_decrease=probability_decrease,
            predicted_direction=direction,
            confidence=confidence,
        )


class ForkPredictor:
    """Ridge predictor with bootstrap parameter uncertainty, one model per kind."""

    def __init__(self, models: Mapping[str, KindModel]) -> None:
        self._models = dict(models)

    @property
    def kinds(self) -> tuple[str, ...]:
        return tuple(sorted(self._models))

    def predict(self, comparison: Mapping[str, Any]) -> Prediction:
        comparison_id = comparison.get("comparison_id")
        if not isinstance(comparison_id, str) or not comparison_id:
            raise PredictionError("comparison must have a comparison_id")
        kind = comparison.get("kind")
        if kind not in self._models:
            raise PredictionError(f"no fitted model for kind {kind!r}")
        features = extract_features(comparison)
        expected = len(FEATURE_NAMES[kind])
        if len(features) != expected:
            raise PredictionError("feature width does not match declared feature names")
        return self._models[kind].predict(comparison_id, features)

    def predict_all(
        self, comparisons: Sequence[Mapping[str, Any]]
    ) -> list[Prediction]:
        return [self.predict(comparison) for comparison in comparisons]

    @classmethod
    def fit(cls, training_comparisons: Sequence[Mapping[str, Any]]) -> "ForkPredictor":
        grouped: dict[str, list[tuple[Mapping[str, Any], float]]] = {}
        for comparison in training_comparisons:
            if "observed" not in comparison:
                raise PredictionError("training comparison is missing observed outcomes")
            observed = comparison["observed"]
            if not isinstance(observed, Mapping) or "log_ratio" not in observed:
                raise PredictionError("training comparison observed.log_ratio is required")
            log_ratio = observed["log_ratio"]
            if isinstance(log_ratio, bool) or not isinstance(log_ratio, (int, float)):
                raise PredictionError("observed.log_ratio must be numeric")
            kind = comparison.get("kind")
            if kind not in FEATURE_NAMES:
                raise PredictionError(f"unknown comparison kind {kind!r}")
            grouped.setdefault(kind, []).append((comparison, float(log_ratio)))
        if not grouped:
            raise PredictionError("no training comparisons supplied")

        models: dict[str, KindModel] = {}
        for kind, items in grouped.items():
            rows = [extract_features(comparison) for comparison, _ in items]
            targets = [target for _, target in items]
            expected = len(FEATURE_NAMES[kind])
            if any(len(row) != expected for row in rows):
                raise PredictionError("feature width does not match declared feature names")
            n = len(rows)
            p = expected
            full_fit = _fit_ridge(rows, targets, RIDGE_LAMBDA)
            residuals = [
                fit_target - full_fit.predict(row)
                for row, fit_target in zip(rows, targets)
            ]
            dof = max(1, n - p - 1)
            residual_sigma = math.sqrt(sum(value * value for value in residuals) / dof)
            rng = random.Random(BOOTSTRAP_SEED + sum(ord(ch) for ch in kind))
            bootstrap_fits: list[LinearFit] = []
            for _ in range(BOOTSTRAP_SAMPLES):
                indices = [rng.randrange(n) for _ in range(n)]
                bootstrap_rows = [rows[index] for index in indices]
                bootstrap_targets = [targets[index] for index in indices]
                bootstrap_fits.append(
                    _fit_ridge(bootstrap_rows, bootstrap_targets, RIDGE_LAMBDA)
                )
            models[kind] = KindModel(
                kind=kind,
                full_fit=full_fit,
                bootstrap_fits=tuple(bootstrap_fits),
                residual_sigma=residual_sigma,
                training_count=n,
            )
        return cls(models)
