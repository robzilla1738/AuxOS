"""LIFE end-to-end workflow drill and exhaustive transition fault seeding.

All power interruption, service replacement, partition, retry, and reboot
scenarios are deterministic software simulations.  No physical hardware or
network is exercised.
"""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import tempfile
from typing import Any

from life_engine import (
    ALL_EVENT_KINDS,
    ExternalEffectService,
    FaultInjector,
    LifeEngine,
    LifeError,
    LocalCommitLedger,
    SimulatedCrash,
    SimulatedNetwork,
    verify_causal_history,
)

# Synthetic secret markers live only in this in-memory source payload input.
# The durable harness stores payload digests and redacted causal metadata.
SECRET_MARKERS = (
    "sk-live-LIFE-DRILL-SECRET-TOKEN-7",
    "PAYLOAD-BODY-CONFIDENTIAL-42",
    "BEGIN PRIVATE KEY LIFE DRILL",
)

GRAPH_SPEC: dict[str, Any] = {
    "graph_id": "life-full-lifecycle-v1",
    "tasks": [
        {
            "id": "prepare",
            "kind": "local",
            "depends_on": [],
            "effect_id": "effect-prepare",
            "commit_id": "commit-prepare",
            "payload": "prepare-local-plan: PAYLOAD-BODY-CONFIDENTIAL-42",
        },
        {
            "id": "record",
            "kind": "local",
            "depends_on": ["prepare"],
            "effect_id": "effect-record",
            "commit_id": "commit-record",
            "payload": "record-local-ledger: sk-live-LIFE-DRILL-SECRET-TOKEN-7",
        },
        {
            "id": "mirror",
            "kind": "external",
            "depends_on": ["record"],
            "effect_id": "effect-mirror",
            "idempotency_key": "key-mirror",
            "payload": "mirror-envelope: BEGIN PRIVATE KEY LIFE DRILL",
        },
        {
            "id": "publish",
            "kind": "external",
            "depends_on": ["record"],
            "effect_id": "effect-publish",
            "idempotency_key": "key-publish",
            "payload": "publish-envelope: PAYLOAD-BODY-CONFIDENTIAL-42",
        },
        {
            "id": "archive",
            "kind": "local",
            "depends_on": ["record"],
            "effect_id": "effect-archive",
            "commit_id": "commit-archive",
            "payload": "archive-local-index: sk-live-LIFE-DRILL-SECRET-TOKEN-7",
        },
        {
            "id": "scratch",
            "kind": "local",
            "depends_on": ["prepare"],
            "effect_id": "effect-scratch",
            "commit_id": "commit-scratch",
            "payload": "scratch-should-never-commit: PAYLOAD-BODY-CONFIDENTIAL-42",
        },
        {
            "id": "scratch-child",
            "kind": "local",
            "depends_on": ["scratch"],
            "effect_id": "effect-scratch-child",
            "commit_id": "commit-scratch-child",
            "payload": "scratch-child-should-never-commit: PAYLOAD-BODY-CONFIDENTIAL-42",
        },
    ],
}

MAIN_TASKS = ("prepare", "record", "mirror", "publish", "archive")
CANCELLED_TASKS = ("scratch", "scratch-child")
LOCAL_COMMITS = {
    "commit-prepare": ("effect-prepare", "prepare"),
    "commit-record": ("effect-record", "record"),
    "commit-archive": ("effect-archive", "archive"),
}
REMOTE_EFFECTS = {
    "key-mirror": "effect-mirror",
    "key-publish": "effect-publish",
}


def _scan_for_markers(root: Path, markers: tuple[str, ...]) -> None:
    encoded = [marker.encode("utf-8") for marker in markers]
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        data = path.read_bytes()
        for marker in encoded:
            if marker in data:
                raise LifeError(
                    f"forbidden raw secret/payload marker found in {path.name}"
                )


def _validate_scenario_result(
    root: Path,
    engine: LifeEngine,
    injector: FaultInjector,
    network: SimulatedNetwork,
    ctx: dict[str, Any],
) -> dict[str, Any]:
    state = engine.state
    if state is None:
        raise LifeError("scenario finished without workflow state")
    tasks = state["tasks"]
    effects = state["effects"]
    for task_id in MAIN_TASKS:
        if tasks[task_id]["state"] != "DONE":
            raise LifeError(f"main task {task_id} ended {tasks[task_id]['state']}")
    for task_id in CANCELLED_TASKS:
        if tasks[task_id]["state"] != "CANCELLED":
            raise LifeError(f"branch task {task_id} ended {tasks[task_id]['state']}")
    for task_id, task in tasks.items():
        if task_id in CANCELLED_TASKS:
            continue
        if task["state"] != "DONE":
            raise LifeError(f"unexpected task state for {task_id}")
    expected_effect_states = {
        "effect-prepare": "COMMITTED",
        "effect-record": "COMMITTED",
        "effect-archive": "COMMITTED",
        "effect-mirror": "CONFIRMED",
        "effect-publish": "CONFIRMED",
        "effect-scratch": "CANCELLED",
        "effect-scratch-child": "CANCELLED",
    }
    for effect_id, expected in expected_effect_states.items():
        if effects[effect_id]["state"] != expected:
            raise LifeError(
                f"effect {effect_id} ended {effects[effect_id]['state']}, expected {expected}"
            )

    local_ledger = LocalCommitLedger(root).load()
    expected_commits = set(LOCAL_COMMITS)
    if set(local_ledger["commits"]) != expected_commits:
        raise LifeError("local commit ledger does not contain exactly the expected commits")
    for commit_id, (effect_id, owner_task) in LOCAL_COMMITS.items():
        record = local_ledger["commits"][commit_id]
        effect = effects[effect_id]
        if effect["task_id"] != owner_task:
            raise LifeError(f"commit {commit_id} ownership mismatch")
        if (
            record["effect_id"] != effect_id
            or record["payload_digest"] != effect["payload_digest"]
        ):
            raise LifeError(f"commit {commit_id} record does not match effect")
    for cancelled_task in CANCELLED_TASKS:
        commit_id = f"commit-{cancelled_task}"
        if commit_id in local_ledger["commits"]:
            raise LifeError(f"cancelled task {cancelled_task} produced a local commit")

    service = ExternalEffectService(root)
    remote_ledger = service.load()
    if set(remote_ledger["records"]) != set(REMOTE_EFFECTS):
        raise LifeError("remote ledger does not contain exactly the expected effects")
    if not isinstance(remote_ledger["duplicate_deliveries"], int):
        raise LifeError("invalid duplicate delivery accounting")
    for key, effect_id in REMOTE_EFFECTS.items():
        record = remote_ledger["records"][key]
        effect = effects[effect_id]
        if (
            record["effect_id"] != effect_id
            or record["payload_digest"] != effect["payload_digest"]
            or record["receipt_id"] != effect["receipt_id"]
        ):
            raise LifeError(f"remote record {key} does not match confirmed effect")

    if state["service_epoch"] != 2 or state["service_id"] != "svc-2":
        raise LifeError("service replacement was not persisted")
    replacements = [
        event
        for event in state["history"]
        if event["kind"] == "service_replaced"
    ]
    if len(replacements) != 1:
        raise LifeError("expected exactly one service replacement transition")
    if not ctx["rebooted"] or ctx["reboots"] < 1:
        raise LifeError("explicit reboot simulation was not recorded")
    if not ctx["partition_activated"] or not ctx["healed"]:
        raise LifeError("partition phase did not complete")
    if network.lookup_blocked < 1:
        raise LifeError("partition never blocked a reconciliation lookup")
    if injector.crash_at is not None and not injector.fired:
        raise LifeError("requested fault seed was not reached")

    history_check = verify_causal_history(
        state["history"],
        final_state=state,
        forbidden_markers=SECRET_MARKERS,
    )
    if not history_check["ok"]:
        raise LifeError(
            "causal history verification failed: " + "; ".join(history_check["errors"][:5])
        )
    _scan_for_markers(root, SECRET_MARKERS)

    duplicate_commits = sum(
        1
        for event in state["history"]
        if event["kind"] == "local_commit_complete"
        and event["details"].get("deduplicated") is True
    )
    return {
        "state": state,
        "local_ledger": local_ledger,
        "remote_ledger": remote_ledger,
        "history_check": history_check,
        "ctx": dict(ctx),
        "network": network.stats(),
        "writes": list(injector.writes),
        "summary": {
            "events": len(state["history"]),
            "event_kinds": history_check["event_kinds"],
            "local_commits": len(local_ledger["commits"]),
            "local_commit_deduplicated_events": duplicate_commits,
            "remote_effects": len(remote_ledger["records"]),
            "remote_duplicate_deliveries": remote_ledger["duplicate_deliveries"],
            "service_epoch": state["service_epoch"],
            "service_replacements": len(replacements),
            "reboots": ctx["reboots"],
            "crashes_recovered": ctx["crashes"],
        },
    }


def run_scenario(
    root: Path,
    *,
    crash_at: int | None = None,
    crash_phase: str | None = None,
    trace: bool = False,
) -> dict[str, Any]:
    """Run the full lifecycle scenario, optionally crashing once at a write seed."""

    root = Path(root)
    injector = FaultInjector(
        crash_at=crash_at,
        crash_phase=crash_phase,
        trace=trace,
    )
    network = SimulatedNetwork(
        dispatch_scripts={
            "key-mirror": ["response_lost"],
            "key-publish": ["duplicate_retry"],
        }
    )
    ctx: dict[str, Any] = {
        "partition_activated": False,
        "healed": False,
        "rebooted": False,
        "reboots": 0,
        "crashes": 0,
        "service_instances": 1,
    }
    engine = LifeEngine(root, injector)
    service = ExternalEffectService(root)

    while True:
        try:
            if engine.state is None:
                engine.ensure_seeded(GRAPH_SPEC)
                continue
            if engine.state.get("graph_id") != GRAPH_SPEC["graph_id"]:
                raise LifeError("unexpected workflow graph id")
            tasks = engine.state["tasks"]
            effects = engine.state["effects"]

            if any(tasks[task_id]["state"] != "CANCELLED" for task_id in CANCELLED_TASKS):
                if engine.request_cancel("scratch"):
                    continue

            if not ctx["partition_activated"]:
                mirror_state = effects["effect-mirror"]["state"]
                if mirror_state in ("UNKNOWN", "CONFIRMED", "NOT_APPLIED"):
                    ctx["partition_activated"] = True
                    network.partitioned = True
                    continue
                if mirror_state == "DISPATCHING":
                    if engine.step(service, network):
                        continue
                    raise LifeError("could not recover mirror dispatch state")
                if engine.step(service, network):
                    continue
                raise LifeError("scenario stalled before simulated partition phase")

            if not ctx["healed"]:
                if engine.step(service, network):
                    continue
                if engine.state["service_epoch"] < 2:
                    engine.replace_service()
                    service = ExternalEffectService(root)
                    ctx["service_instances"] += 1
                    continue
                if not ctx["rebooted"]:
                    engine = LifeEngine(root, injector)
                    service = ExternalEffectService(root)
                    ctx["service_instances"] += 1
                    ctx["rebooted"] = True
                    ctx["reboots"] += 1
                    continue
                network.partitioned = False
                ctx["healed"] = True
                continue

            if engine.step(service, network):
                continue
            if engine.is_complete():
                break
            raise LifeError(
                "scenario stalled after partition heal: "
                + ", ".join(
                    f"{task_id}={task['state']}"
                    for task_id, task in engine.state["tasks"].items()
                )
            )
        except SimulatedCrash:
            ctx["crashes"] += 1
            if ctx["crashes"] > 1:
                raise LifeError("single fault seed produced more than one crash")
            engine = LifeEngine(root, injector)
            service = ExternalEffectService(root)
            ctx["service_instances"] += 1
            continue

    return _validate_scenario_result(root, engine, injector, network, ctx)


def format_status_line(report: dict[str, Any]) -> str:
    baseline = report["baseline"]
    fseeds = report["fault_seeds"]
    checks = report["checks"]
    return (
        f"LIFE_DRILL status={report['status']} "
        f"transitions={report['transitions']['total']} "
        f"fault_seeds={fseeds['total']} "
        f"crash_before={fseeds['before']} crash_after={fseeds['after']} "
        f"single_local_commit={int(checks['single_local_commit'])} "
        f"local_commit_dedup_recovered={checks['local_commit_dedup_recovered']} "
        f"reconciled_or_unknown={int(checks['reconciled_or_unknown'])} "
        f"no_blind_resend={int(checks['no_blind_resend'])} "
        f"duplicate_retry_deduped={int(checks['duplicate_retry_deduped'])} "
        f"partition=simulated_software "
        f"service_replacement={int(checks['service_replacement'])} "
        f"reboot=simulated_software "
        f"cancellation_propagated={int(checks['cancellation_propagated'])} "
        f"history_redacted={int(checks['history_redacted'])} "
        f"physical_power=simulated_software "
        f"physical_network=simulated_software "
        f"failures={len(report['failures'])}"
    )


def _safe_baseline_summary(baseline: dict[str, Any], writes: list[dict[str, Any]]) -> dict[str, Any]:
    summary = dict(baseline["summary"])
    summary["network"] = baseline["network"]
    summary["ctx"] = baseline["ctx"]
    summary["write_domains"] = dict(Counter(write["domain"] for write in writes))
    summary["write_labels"] = [write["label"] for write in writes]
    return summary


def run_life_drill(*, out_dir: Path | None = None) -> dict[str, Any]:
    """Run baseline plus a before/after crash seed at every durable transition."""

    failures: list[dict[str, Any]] = []
    seeds: list[dict[str, Any]] = []
    baseline: dict[str, Any] | None = None
    baseline_error: str | None = None
    with tempfile.TemporaryDirectory(prefix="auxos-life-drill-") as temporary:
        root = Path(temporary)
        try:
            baseline = run_scenario(root / "baseline", trace=True)
        except Exception as exc:  # noqa: BLE001 - report all failures
            baseline_error = f"{type(exc).__name__}: {exc}"
            failures.append({"seed": "baseline", "error": baseline_error})

        writes = baseline["writes"] if baseline is not None else []
        for ordinal, write in enumerate(writes, start=1):
            for phase in ("before", "after"):
                seed_number = len(seeds) + 1
                entry: dict[str, Any] = {
                    "seed": seed_number,
                    "write": ordinal,
                    "domain": write["domain"],
                    "label": write["label"],
                    "phase": phase,
                }
                try:
                    result = run_scenario(
                        root / f"seed-{ordinal}-{phase}",
                        crash_at=ordinal,
                        crash_phase=phase,
                    )
                    if result["ctx"]["crashes"] != 1:
                        raise LifeError("fault seed did not trigger exactly one crash")
                    entry.update(
                        {
                            "ok": True,
                            "crashes": result["ctx"]["crashes"],
                            "local_deduplicated": result["summary"][
                                "local_commit_deduplicated_events"
                            ]
                            > 0,
                            "event_kinds": result["summary"]["event_kinds"],
                            "remote_duplicate_deliveries": result["summary"][
                                "remote_duplicate_deliveries"
                            ],
                        }
                    )
                except Exception as exc:  # noqa: BLE001 - report all failures
                    message = f"{type(exc).__name__}: {exc}"
                    entry.update({"ok": False, "error": message})
                    failures.append(
                        {
                            "seed": seed_number,
                            "write": ordinal,
                            "domain": write["domain"],
                            "label": write["label"],
                            "phase": phase,
                            "error": message,
                        }
                    )
                seeds.append(entry)

        covered_kinds: set[str] = set()
        if baseline is not None:
            covered_kinds.update(baseline["summary"]["event_kinds"])
        for seed in seeds:
            covered_kinds.update(seed.get("event_kinds", []))
        missing_kinds = sorted(ALL_EVENT_KINDS - covered_kinds)
        if missing_kinds:
            failures.append(
                {
                    "seed": "coverage",
                    "error": f"transition kinds not covered: {missing_kinds}",
                }
            )

        write_ordinals = {write["write"] for write in writes}
        seeded_ordinals = {
            seed["write"] for seed in seeds if seed.get("ok")
        }
        if not writes or write_ordinals != seeded_ordinals:
            failures.append(
                {
                    "seed": "coverage",
                    "error": "not every baseline transition received a successful fault seed",
                }
            )
        expected_seed_count = 2 * len(writes)
        if len(seeds) != expected_seed_count:
            failures.append(
                {
                    "seed": "coverage",
                    "error": f"expected {expected_seed_count} seeds, got {len(seeds)}",
                }
            )

        local_dedup_recovered = sum(
            1 for seed in seeds if seed.get("local_deduplicated") is True
        )
        baseline_ok = baseline is not None
        baseline_reconciled = bool(
            baseline_ok
            and baseline["summary"]["remote_duplicate_deliveries"] >= 1
            and baseline["network"]["behavior_counts"].get("response_lost", 0) >= 1
            and baseline["network"]["behavior_counts"].get("partition_drop", 0) >= 1
        )
        baseline_unknown_transitions = bool(
            baseline_ok
            and {
                "dispatch_failed",
                "reconcile_confirmed",
                "reconcile_absent",
                "retry_ready",
            }.issubset(set(baseline["summary"]["event_kinds"]))
        )
        all_seeds_ok = bool(seeds) and all(seed.get("ok") for seed in seeds)
        baseline_redacted = bool(
            baseline_ok and baseline["history_check"]["ok"]
        )
        checks = {
            "single_local_commit": bool(
                baseline_ok
                and all_seeds_ok
                and baseline["summary"]["local_commits"] == 3
            ),
            "local_commit_dedup_recovered": local_dedup_recovered,
            "reconciled_or_unknown": bool(
                baseline_reconciled and baseline_unknown_transitions and all_seeds_ok
            ),
            "no_blind_resend": bool(
                baseline_ok and not missing_kinds and all_seeds_ok
            ),
            "duplicate_retry_deduped": baseline_reconciled,
            "service_replacement": bool(
                baseline_ok
                and all_seeds_ok
                and baseline["summary"]["service_replacements"] == 1
            ),
            "cancellation_propagated": bool(
                baseline_ok
                and all_seeds_ok
                and baseline["state"]["tasks"]["scratch"]["state"] == "CANCELLED"
                and baseline["state"]["tasks"]["scratch-child"]["state"] == "CANCELLED"
                and "task_cancelled" in baseline["summary"]["event_kinds"]
            ),
            "history_redacted": bool(baseline_redacted and all_seeds_ok),
        }
        if not all_seeds_ok and seeds:
            failures.append(
                {"seed": "coverage", "error": "one or more fault seeds failed"}
            )
        if local_dedup_recovered < 1:
            failures.append(
                {
                    "seed": "coverage",
                    "error": "no fault seed exercised local commit deduplication",
                }
            )
        status = "pass" if not failures else "fail"
        report: dict[str, Any] = {
            "schema": "auxos.life.drill.v1",
            "status": status,
            "scope": (
                "Deterministic software simulation of persistent task graphs, "
                "local commits, external effects, partitions, service replacement, "
                "power interruption, and reboot. No physical hardware or network."
            ),
            "transitions": {
                "total": len(writes),
                "domains": dict(Counter(write["domain"] for write in writes)),
                "writes": writes,
            },
            "fault_seeds": {
                "total": len(seeds),
                "before": sum(1 for seed in seeds if seed["phase"] == "before"),
                "after": sum(1 for seed in seeds if seed["phase"] == "after"),
                "passed": sum(1 for seed in seeds if seed.get("ok")),
                "local_commit_dedup_recovered": local_dedup_recovered,
            },
            "baseline": (
                _safe_baseline_summary(baseline, writes)
                if baseline is not None
                else {"error": baseline_error}
            ),
            "checks": checks,
            "transition_kinds_covered": sorted(covered_kinds),
            "transition_kinds_missing": missing_kinds,
            "seeds": seeds,
            "failures": failures,
        }
        report["status_line"] = format_status_line(report)
        if out_dir is not None:
            destination = Path(out_dir)
            destination.mkdir(parents=True, exist_ok=True)
            (destination / "report.json").write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        return report
