"""Deterministic simulated benchmark oracle for FORK.

Scope label: prediction_scope=simulated_benchmark.  These are deterministic
micro-simulations over synthetic workloads and declared hardware profiles; the
numbers are not measurements from production hardware.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import random
from typing import Any, Mapping

from fork_harness import ForkMachine

PREDICTION_SCOPE = "simulated_benchmark"

PRIMARY_METRIC_NAMES = {
    "scheduler": "p50_scheduling_latency_ms",
    "model": "p50_request_latency_ms",
    "desktop": "p95_frame_latency_ms",
}

SIMULATED_NOISE_AMPLITUDE = 0.004


class BenchmarkError(ValueError):
    """Raised when a snapshot or revision cannot drive a benchmark."""


@dataclass(frozen=True)
class BenchmarkResult:
    kind: str
    revision_id: str
    primary_metric_name: str
    primary_metric: float
    sample_count: int
    calibration_factor: float
    replayed_operations: tuple[str, ...]
    suppressed_effect_count: int


def _number(mapping: Mapping[str, Any], key: str, *, positive: bool = False, minimum: float | None = None) -> float:
    if key not in mapping:
        raise BenchmarkError(f"missing required field {key!r}")
    value = mapping[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BenchmarkError(f"field {key!r} must be numeric")
    result = float(value)
    if not math.isfinite(result):
        raise BenchmarkError(f"field {key!r} must be finite")
    if positive and result <= 0.0:
        raise BenchmarkError(f"field {key!r} must be positive")
    if minimum is not None and result < minimum:
        raise BenchmarkError(f"field {key!r} must be at least {minimum}")
    return result


def _percentile(sorted_samples: list[float], fraction: float) -> float:
    if not sorted_samples:
        raise BenchmarkError("cannot take percentile of empty samples")
    if len(sorted_samples) == 1:
        return sorted_samples[0]
    position = (len(sorted_samples) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return sorted_samples[lower]
    weight = position - lower
    return sorted_samples[lower] * (1.0 - weight) + sorted_samples[upper] * weight


def _stable_noise(machine: ForkMachine, kind: str, revision_id: str) -> float:
    tag = f"{machine.snapshot_id}:{kind}:{revision_id}".encode()
    digest = hashlib.sha256(tag).digest()
    unit = int.from_bytes(digest[:8], "big") / float(2**64 - 1)
    return 1.0 + (2.0 * unit - 1.0) * SIMULATED_NOISE_AMPLITUDE


def _simulate_scheduler(
    workload: Mapping[str, Any],
    hardware: Mapping[str, Any],
    revision: Mapping[str, Any],
    calibration: float,
) -> tuple[float, int]:
    rng = random.Random(int(_number(workload, "seed")) ^ 0x5C4E_D001)
    tasks = int(_number(workload, "tasks", positive=True))
    mean_runtime = _number(workload, "mean_runtime_ms", positive=True)
    io_fraction = _number(workload, "io_fraction", minimum=0.0)
    locality = _number(workload, "locality", minimum=0.0)
    burstiness = _number(workload, "burstiness", minimum=0.0)
    cores = _number(hardware, "cpu_cores", positive=True)
    cache_mb = _number(hardware, "cache_mb", positive=True)
    clock = _number(hardware, "clock_ghz", positive=True)
    thermal_headroom = _number(hardware, "thermal_headroom", positive=True)
    quantum = _number(revision, "quantum_ms", positive=True)
    cache_affinity = _number(revision, "cache_affinity", minimum=0.0)
    balance_interval = _number(revision, "balance_interval_ms", positive=True)
    preempt_ms = _number(revision, "preempt_cost_us", positive=True) / 1000.0
    cache_norm = cache_mb / 64.0
    clock_scale = clock / 3.0
    thermal_scale = 0.92 + 0.08 * thermal_headroom
    samples: list[float] = []
    for _ in range(tasks):
        base_runtime = mean_runtime * math.exp(rng.gauss(0.0, 0.22))
        io_touch = rng.random() < io_fraction
        cache_benefit = 0.14 * cache_affinity * locality * (0.6 + 0.4 * cache_norm)
        effective_cpu = base_runtime * max(0.55, 1.0 - cache_benefit) / clock_scale * thermal_scale
        switch_overhead = (effective_cpu / quantum) * preempt_ms * 0.9
        response_delay = 0.030 * burstiness * quantum * (1.0 + 0.015 * cores)
        io_wait = base_runtime * (0.55 if io_touch else 0.0) * (0.9 + 0.2 * burstiness) / clock_scale
        balance_wait = (
            mean_runtime
            * 0.35
            * burstiness
            * (balance_interval / (balance_interval + 10.0))
            * (0.85 + 0.025 * cores)
        )
        balance_overhead = mean_runtime * 0.024 * (cores / 4.0) * (14.0 / (balance_interval + 6.0))
        latency = (
            effective_cpu
            + switch_overhead
            + response_delay
            + io_wait
            + balance_wait
            + balance_overhead
        )
        samples.append(latency)
    samples.sort()
    metric = _percentile(samples, 0.50) * calibration
    return metric, tasks


def _simulate_model(
    workload: Mapping[str, Any],
    hardware: Mapping[str, Any],
    revision: Mapping[str, Any],
    calibration: float,
) -> tuple[float, int]:
    rng = random.Random(int(_number(workload, "seed")) ^ 0x3D0E_1001)
    requests = int(_number(workload, "requests", positive=True))
    prompt_tokens = _number(workload, "prompt_tokens", positive=True)
    output_tokens = _number(workload, "output_tokens", positive=True)
    context_len = _number(workload, "context_len", positive=True)
    cache_reuse = _number(workload, "cache_reuse", minimum=0.0)
    batch_size = _number(workload, "batch_size", positive=True)
    npu_tops = _number(hardware, "npu_tops", positive=True)
    mem_bandwidth = _number(hardware, "mem_bandwidth_gbps", positive=True)
    npu_scale = npu_tops / 30.0
    bandwidth_scale = mem_bandwidth / 80.0
    weight_bits = _number(revision, "weight_bits", positive=True)
    bits_factor = weight_bits / 16.0
    kv_retention = _number(revision, "kv_cache_retention", minimum=0.0)
    speculative = _number(revision, "speculative_tokens", minimum=0.0)
    fused = _number(revision, "fused_kernels", minimum=0.0)
    batch_factor = 1.0 / (0.72 + 0.28 * math.sqrt(batch_size))
    samples: list[float] = []
    for _ in range(requests):
        prompt = prompt_tokens * math.exp(rng.gauss(0.0, 0.12))
        output = max(4.0, output_tokens * math.exp(rng.gauss(0.0, 0.15)))
        prefill = (
            (prompt / 256.0)
            * 18.0
            * (1.0 - 0.30 * cache_reuse)
            * (1.0 + 0.35 * (1.0 - kv_retention))
            / npu_scale
        )
        decode_mem = (
            (output / 64.0)
            * 16.0
            * bits_factor
            * (1.0 + 0.18 * (context_len / 4096.0) * kv_retention)
            / bandwidth_scale
        )
        decode_compute = (output / 64.0) * 6.0 * bits_factor / npu_scale
        kv_mem = (context_len / 2048.0) * 3.5 * kv_retention / bandwidth_scale
        kv_recompute = (
            (context_len / 2048.0)
            * 2.5
            * (1.0 - kv_retention)
            * (0.5 + cache_reuse)
            / npu_scale
        )
        out_fraction = output / (output + 48.0)
        speculative_speed = 1.0 + 0.34 * speculative * out_fraction
        speculative_overhead = 1.0 + 0.035 * speculative
        raw = (
            prefill + decode_mem + decode_compute + kv_mem + kv_recompute
        ) * speculative_overhead / speculative_speed
        latency = raw * (1.0 - 0.12 * fused) * batch_factor
        samples.append(latency)
    samples.sort()
    metric = _percentile(samples, 0.50) * calibration
    return metric, requests


def _simulate_desktop(
    workload: Mapping[str, Any],
    hardware: Mapping[str, Any],
    revision: Mapping[str, Any],
    calibration: float,
) -> tuple[float, int]:
    rng = random.Random(int(_number(workload, "seed")) ^ 0xD35C_7001)
    frames = int(_number(workload, "frames", positive=True))
    layers = _number(workload, "layers", positive=True)
    damage_ratio = _number(workload, "damage_ratio", minimum=0.0)
    anim_complexity = _number(workload, "anim_complexity", minimum=0.0)
    windows = _number(workload, "windows", positive=True)
    gpu_fill_units = _number(hardware, "gpu_fill_units", positive=True)
    refresh_hz = _number(hardware, "refresh_hz", positive=True)
    cpu_ghz = _number(hardware, "cpu_ghz", positive=True)
    compositor_cache_mb = _number(hardware, "compositor_cache_mb", positive=True)
    damage_tracking = _number(revision, "damage_tracking", minimum=0.0)
    animation_scale = _number(revision, "animation_scale", positive=True)
    present_lag_ms = _number(revision, "present_lag_ms", minimum=0.0)
    direct_scanout = _number(revision, "direct_scanout", minimum=0.0)
    gpu_scale = gpu_fill_units / 40.0
    cpu_scale = cpu_ghz / 3.0
    cache_scale = compositor_cache_mb / 32.0
    dirty_factor = (
        1.0 if damage_tracking < 0.5 else (0.28 + 0.72 * damage_ratio)
    )
    animation_factor = 0.35 + 0.65 * anim_complexity * animation_scale
    samples: list[float] = []
    for _ in range(frames):
        jitter = math.exp(rng.gauss(0.0, 0.12))
        render = (
            (layers / 16.0)
            * 5.2
            * dirty_factor
            * animation_factor
            * jitter
            / (gpu_scale * (0.9 + 0.1 * cache_scale))
        )
        composite = (
            (windows / 4.0)
            * 1.1
            / cpu_scale
            * (1.0 - 0.15 * direct_scanout)
            * (0.85 + 0.15 * cache_scale)
        )
        queue_sync = (
            (1000.0 / refresh_hz)
            * 0.12
            * (0.5 + 0.5 * damage_ratio)
            * (1.0 - 0.10 * damage_tracking)
        )
        present = present_lag_ms * (1.0 - 0.18 * direct_scanout)
        latency = render + composite + present + queue_sync
        samples.append(latency)
    samples.sort()
    metric = _percentile(samples, 0.95) * calibration
    return metric, frames


def run_benchmark(machine: ForkMachine) -> BenchmarkResult:
    """Run the machine's revision against its forked snapshot workload."""
    payload = machine.snapshot_payload()
    if "workload" not in payload or "hardware" not in payload:
        raise BenchmarkError("snapshot must contain workload and hardware")
    workload = payload["workload"]
    hardware = payload["hardware"]
    revision = machine.revision
    kind = workload.get("kind")
    if kind not in PRIMARY_METRIC_NAMES:
        raise BenchmarkError(f"unknown workload kind {kind!r}")
    if revision.get("kind") != kind:
        raise BenchmarkError("revision kind does not match workload kind")
    revision_id = revision.get("revision")
    if not isinstance(revision_id, str) or not revision_id:
        raise BenchmarkError("revision must have a string id")

    calibration_response = machine.replay_external(
        "runtime.calibration", {"kind": kind, "snapshot_id": machine.snapshot_id}
    )
    if not isinstance(calibration_response, Mapping):
        raise BenchmarkError("runtime.calibration response must be an object")
    calibration = _number(calibration_response, "factor", positive=True)

    if kind == "scheduler":
        metric, sample_count = _simulate_scheduler(workload, hardware, revision, calibration)
    elif kind == "model":
        metric, sample_count = _simulate_model(workload, hardware, revision, calibration)
    else:
        metric, sample_count = _simulate_desktop(workload, hardware, revision, calibration)

    metric *= _stable_noise(machine, kind, revision_id)
    metric_name = PRIMARY_METRIC_NAMES[kind]

    suppressed_before = len(machine.blocked_effects)
    machine.attempt_effect(
        "telemetry.metrics.publish",
        {
            "revision": revision_id,
            "snapshot_id": machine.snapshot_id,
            "metric": metric_name,
        },
    )
    suppressed = len(machine.blocked_effects) - suppressed_before
    replayed_operations = tuple(replay.operation for replay in machine.replays)
    return BenchmarkResult(
        kind=kind,
        revision_id=revision_id,
        primary_metric_name=metric_name,
        primary_metric=metric,
        sample_count=sample_count,
        calibration_factor=calibration,
        replayed_operations=replayed_operations,
        suppressed_effect_count=suppressed,
    )
