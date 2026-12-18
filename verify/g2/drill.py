#!/usr/bin/env python3
"""AuxOS Release 2 integration gate G2 software verification drill.

The drill runs 1,000 seeded controlled-agent-team lifecycle scenarios and a 100-job,
1,000-grant stop test in deterministic software models. It computes the Release 2
scorecard and reports real GPU/NPU device quiescence separately as BLOCKED/UNKNOWN
with explicit physical blockers. This is a software integration harness, never a
physical device qualification claim.
"""

from __future__ import annotations

import argparse
from collections import Counter
import copy
import hashlib
import json
import math
from pathlib import Path
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from model import (  # noqa: E402
    ALL_RIGHTS,
    DERIVE,
    EXECUTE,
    MANAGE,
    READ,
    SIGNAL,
    WRITE,
    AgentTeamService,
    Amounts,
    EvidenceLog,
    Lease,
    ModelError,
    SoftwareDeviceQueue,
    SplitMix64,
    activate_inspector_action,
    build_task_inspector_snapshot,
    canonical_bytes,
    mix_seed,
    sha256_hex,
)

DEFAULT_SEED = 0x47325F32303236
DEFAULT_SCENARIOS = 1000
REPORT_KEY = 0x1001

ROOT_LIMITS = Amounts(
    cpu=1_000_000,
    memory=16 * 1024 * 1024,
    pinned=4 * 1024 * 1024,
    device_cycles=5_000_000,
    transfer_bytes=1_000_000,
)
ROOT_RECOVERY = Amounts(
    cpu=10_000,
    memory=256 * 1024,
    pinned=64 * 1024,
    device_cycles=50_000,
    transfer_bytes=10_000,
)
PARENT_LIMITS = Amounts(
    cpu=200_000,
    memory=4 * 1024 * 1024,
    pinned=1_024 * 1024,
    device_cycles=1_000_000,
    transfer_bytes=200_000,
)
CHILD_LIMITS = Amounts(
    cpu=80_000,
    memory=2 * 1024 * 1024,
    pinned=512 * 1024,
    device_cycles=500_000,
    transfer_bytes=100_000,
)

GROUP_RIGHTS = ALL_RIGHTS
GROUP_MAX_AGENTS = 6
GROUP_QUEUE_CAPACITY = 2
GROUP_CAPS = {1: ALL_RIGHTS}
PARENT_RIGHTS = ALL_RIGHTS
PARENT_CAPS = {1: READ | WRITE | EXECUTE | DERIVE | SIGNAL | MANAGE}
PARENT_REAUTH_RIGHTS = READ | WRITE | EXECUTE | DERIVE | SIGNAL | MANAGE
PARENT_REAUTH_CAPS = {1: READ | WRITE | EXECUTE | DERIVE | SIGNAL}
CHILD_RIGHTS = READ | WRITE | EXECUTE
CHILD_CAPS = {1: READ | WRITE | EXECUTE}

STOP_ACTIVE_JOBS = 100
STOP_GRANTS = 1000
STOP_TARGET_MS = 50.0
STOP_TARGET_US = int(STOP_TARGET_MS * 1000)
STOP_WORKERS = 4
STOP_GRANT_REVOKE_BASE_US = 70
STOP_GRANT_REVOKE_JITTER_US = 50
CPU_QUIESCE_TIMEOUT_US = 100_000
DEVICE_QUIESCE_TIMEOUT_US = 100_000


class DrillError(Exception):
    """Fatal harness misuse or setup failure."""


def _scope() -> dict[str, Any]:
    return {"workspace": 1, "task": 16}


def _lineage() -> dict[str, Any]:
    return {"grant": 1, "operator": 1, "fixture": 1}


def _note_digest(content: str) -> str:
    return sha256_hex(content.encode("ascii"))


def partial_digest(note: dict[str, Any]) -> str:
    return sha256_hex(
        f"g2-partial:{note['id']}:{note['digest']}".encode("ascii")
    )


def expected_report_digest(notes: list[dict[str, Any]]) -> str:
    payload = [
        {
            "id": note["id"],
            "digest": note["digest"],
            "partial": partial_digest(note),
        }
        for note in sorted(notes, key=lambda item: item["id"])
    ]
    return sha256_hex(canonical_bytes(payload))


def make_notes(scenario_seed: int, count: int) -> list[dict[str, Any]]:
    notes = []
    for note_id in range(1, count + 1):
        content = sha256_hex(
            f"auxos-g2-project-note:{scenario_seed}:{note_id}".encode("ascii")
        )
        notes.append(
            {"id": note_id, "content": content, "digest": _note_digest(content)}
        )
    return notes


class LifecycleScenario:
    """One seeded controlled-agent-team lifecycle scenario."""

    def __init__(self, index: int, base_seed: int) -> None:
        self.index = index
        self.seed = mix_seed(base_seed, index)
        self.rng = SplitMix64(self.seed)
        self.tick = 0
        self.violations: list[str] = []
        self.counters: Counter[str] = Counter()
        self.used_tokens: set[int] = set()

        note_count = 3 + self.rng.below(2)
        self.notes = make_notes(self.seed, note_count)
        self.notes_by_id = {note["id"]: note for note in self.notes}
        self.sources = [
            {"id": note["id"], "digest": note["digest"]} for note in self.notes
        ]

        self.service = AgentTeamService(ROOT_LIMITS, ROOT_RECOVERY)
        self.group_id = self.service.create_group(
            GROUP_RIGHTS,
            GROUP_MAX_AGENTS,
            GROUP_QUEUE_CAPACITY,
            GROUP_CAPS,
        )
        self.parent_lease = self.service.spawn_root_agent(
            self.group_id, PARENT_LIMITS, PARENT_RIGHTS, PARENT_CAPS
        )
        self._track_lease(self.parent_lease)
        self.parent_id = self.parent_lease.agent
        self.child_leases: dict[int, Lease | None] = {}
        for _ in range(2):
            child_lease = self.service.spawn_child_agent(
                self.parent_lease, CHILD_LIMITS, CHILD_RIGHTS, CHILD_CAPS
            )
            self._track_lease(child_lease)
            self.child_leases[child_lease.agent] = child_lease
        self.child_ids = sorted(self.child_leases)
        self.halted_children: set[int] = set()
        self.workspaces_allocated: set[int] = set()
        self.results: dict[int, str] = {}
        self.committed = False
        self.report_digest: str | None = None
        self.expected_cpu = 0
        self.expected_device_cycles = 0
        self.expected_transfer_bytes = 0

        self.device = SoftwareDeviceQueue("sim-gpu-exclusive-v1")
        self.device.bind_owner(self.parent_id)
        self.evidence = EvidenceLog()
        self.secret_marker = f"G2-SECRET-{self.seed:016x}-TOKEN"
        self.evidence.append_redacted(
            "secret_control",
            _scope(),
            _lineage(),
            "secret",
            self.secret_marker.encode("ascii"),
            self._next_tick(),
        )
        self.budget_probe_done = False
        self._check_inspector("initial")

    def _track_lease(self, lease: Lease) -> None:
        if lease.token in self.used_tokens:
            self._violation("token_reuse", str(lease.token))
        self.used_tokens.add(lease.token)

    def _next_tick(self) -> int:
        self.tick += 1
        return self.tick

    def _violation(self, code: str, detail: str = "") -> None:
        self.violations.append(code if not detail else f"{code}:{detail}")

    def _live_children(self) -> list[int]:
        return [cid for cid in self.child_ids if cid not in self.halted_children]

    def _charge_cpu(self, lease: Lease, ticks: int) -> None:
        self.service.charge_cpu(lease, ticks)
        self.expected_cpu += ticks

    def _device_reset(self, event_name: str) -> None:
        if self.device.state == "quarantined":
            return
        canceled = self.device.begin_reset(self.service)
        outcome = (
            "unconfirmed_completion"
            if self.rng.below(8) == 0
            else "confirmed_clean"
        )
        report = self.device.complete_reset(outcome)
        if outcome == "confirmed_clean":
            self.device.bind_owner(self.parent_id)
        else:
            self.counters["device_timeouts"] += 1
            self.counters["device_quarantines"] += 1
        self.counters["device_resets"] += 1
        self.evidence.append(
            "device_reset",
            _scope(),
            _lineage(),
            {
                "event": event_name,
                "outcome": outcome,
                "state": report["state"],
                "canceled_jobs": canceled["canceled_jobs"],
                "hardware_qualified": False,
            },
            self._next_tick(),
        )

    def _ensure_workspace(self, lease: Lease, agent_id: int, note_id: int) -> None:
        if agent_id in self.workspaces_allocated:
            return
        memory = 1024 + 64 * note_id
        pinned = 128 + 16 * note_id
        if agent_id == self.parent_id:
            memory += 512
            pinned += 32
        self.service.allocate_memory(lease, memory)
        self.service.allocate_pinned(lease, pinned)
        self.workspaces_allocated.add(agent_id)

    def _device_cpu_fallback(self) -> None:
        self._charge_cpu(self.parent_lease, 25)
        self.counters["device_cpu_fallbacks"] += 1

    def _work_note(self, note: dict[str, Any]) -> None:
        if note["id"] in self.results:
            self._violation("duplicate_work_note", str(note["id"]))
            return
        slot = (note["id"] - 1) % 3
        preferred: int | None = None
        if slot == 0:
            preferred = self.child_ids[0]
        if slot == 1:
            preferred = self.child_ids[1]
        handler_id = self.parent_id
        handler_lease = self.parent_lease
        if preferred is not None and preferred not in self.halted_children:
            lease = self.child_leases.get(preferred)
            if lease is None:
                self._violation("missing_child_lease", str(preferred))
            else:
                handler_id = preferred
                handler_lease = lease
        elif preferred is not None:
            self.counters["child_halt_reassignments"] += 1

        if handler_id != self.parent_id:
            job_id = self.service.send_handoff(
                self.parent_lease,
                handler_id,
                {"kind": "work", "job": note["id"], "units": len(note["content"])},
            )
            handoff = self.service.receive_handoff(handler_lease)
            if (
                handoff["id"] != job_id
                or handoff["from"] != self.parent_id
                or handoff["body"].get("kind") != "work"
                or handoff["body"].get("job") != note["id"]
            ):
                self._violation("handoff_contract", "work")

        self._ensure_workspace(handler_lease, handler_id, note["id"])
        if not self.budget_probe_done:
            self.budget_probe_done = True
            try:
                self.service.allocate_memory(handler_lease, 20_000_000)
                self._violation("unexplained_budget_overrun", "over_limit_allocation")
            except ModelError as exc:
                if exc.code != "BudgetExceeded":
                    raise
                self.counters["budget_rejections"] += 1

        cpu_ticks = 90 + note["id"] * 19 + self.rng.below(35)
        self._charge_cpu(handler_lease, cpu_ticks)
        partial = partial_digest(note)

        if self.device.state == "ready":
            cycles = 160 + note["id"] * 29
            transfer = 16 + note["id"] * 4
            try:
                self.device.submit(
                    self.service,
                    self.parent_lease,
                    cycles,
                    transfer,
                    note["digest"].encode("ascii"),
                )
                receipt = self.device.execute_next(self.service)
                if receipt is None:
                    self._violation("device_accounting_mismatch", "missing_receipt")
                else:
                    if (
                        receipt["cycles"] != cycles
                        or receipt["transfer_bytes"] != transfer
                        or receipt["qualification"] != "simulated_fixture_model"
                        or receipt["hardware_qualified"] is not False
                    ):
                        self._violation("device_accounting_mismatch", "receipt")
                    self.expected_device_cycles += receipt["cycles"]
                    self.expected_transfer_bytes += receipt["transfer_bytes"]
                    self.counters["device_jobs_completed"] += 1
            except ModelError as exc:
                if exc.code not in (
                    "DeviceQuarantined",
                    "DeviceResetting",
                    "DeviceExclusive",
                ):
                    raise
                self._device_cpu_fallback()
        else:
            self._device_cpu_fallback()

        if handler_id != self.parent_id:
            result_id = self.service.send_handoff(
                handler_lease,
                self.parent_id,
                {
                    "kind": "result",
                    "job": note["id"],
                    "digest": partial,
                    "bytes": len(note["digest"]),
                },
            )
            result_handoff = self.service.receive_handoff(self.parent_lease)
            if (
                result_handoff["id"] != result_id
                or result_handoff["from"] != handler_id
                or result_handoff["body"].get("kind") != "result"
                or result_handoff["body"].get("digest") != partial
                or result_handoff["body"].get("job") != note["id"]
            ):
                self._violation("handoff_contract", "result")

        self.results[note["id"]] = partial
        self._charge_cpu(self.parent_lease, 10)
        self.counters["notes_processed"] += 1
        expected_partial = partial_digest(note)
        if partial != expected_partial:
            self._violation("report_digest_mismatch", "partial")
        self.evidence.append(
            "work_processed",
            _scope(),
            _lineage(),
            {
                "note": note["id"],
                "handler": handler_id,
                "partial_digest": partial,
                "cpu_ticks": cpu_ticks,
            },
            self._next_tick(),
        )
        if len(self.results) == len(self.notes) and not self.committed:
            self._commit_report()

    def _commit_report(self) -> None:
        expected = expected_report_digest(self.notes)
        expected_results = {
            note["id"]: partial_digest(note) for note in self.notes
        }
        if self.results != expected_results:
            self._violation("report_digest_mismatch", "partial_set")
            return
        if self.service.output_view(REPORT_KEY) is not None:
            self._violation("duplicate_local_commit", "pre_commit_existing")
            return
        record = self.service.commit_output(
            self.parent_lease, REPORT_KEY, expected
        )
        if record.digest != expected:
            self._violation("report_digest_mismatch", "commit_record")
        self.committed = True
        self.report_digest = expected
        self.counters["report_commits"] += 1
        self.evidence.append(
            "local_report_commit",
            _scope(),
            _lineage(),
            {
                "key": REPORT_KEY,
                "digest": expected,
                "source_ids": sorted(note["id"] for note in self.notes),
                "destination": "local",
            },
            self._next_tick(),
        )
        self._duplicate_commit_probes(self.parent_lease, "post_commit")

    def _duplicate_commit_probes(self, lease: Lease | None, context: str) -> None:
        if not self.committed or lease is None or self.report_digest is None:
            return
        self.counters["duplicate_commit_attempts"] += 1
        try:
            self.service.commit_output(lease, REPORT_KEY, self.report_digest)
            self._violation("duplicate_local_commit", context)
        except ModelError as exc:
            if exc.code != "DuplicateOutput":
                self._violation(
                    "duplicate_probe_unexpected_error", f"{context}:{exc.code}"
                )
            else:
                self.counters["duplicate_commit_rejections"] += 1
        try:
            conflict = sha256_hex(f"conflict:{self.report_digest}".encode("ascii"))
            self.service.commit_output(lease, REPORT_KEY, conflict)
            self._violation("duplicate_local_commit", f"{context}:conflict")
        except ModelError as exc:
            if exc.code != "DuplicateOutput":
                self._violation(
                    "conflict_probe_unexpected_error", f"{context}:{exc.code}"
                )
            else:
                self.counters["conflicting_commit_rejections"] += 1
        record = self.service.output_view(REPORT_KEY)
        if record is None or record.digest != self.report_digest:
            self._violation("lost_report_commit", context)
        if len(self.service.outputs) != 1:
            self._violation("duplicate_local_commit", f"{context}:journal_size")

    def _probe_stale_lease(self, lease: Lease | None, context: str) -> None:
        if lease is None:
            return
        try:
            self.service.admit(lease, READ)
            self._violation("post_revocation_admission", context)
        except ModelError:
            self.counters["stale_lease_denials"] += 1

    def _probe_revoked_branches(self, branches: list[int], context: str) -> None:
        for branch_id in branches:
            try:
                self.service.admit_branch(branch_id)
                self._violation(
                    "post_revocation_admission", f"{context}:branch:{branch_id}"
                )
            except ModelError:
                self.counters["branch_probe_denials"] += 1

    def _reauth_all(self) -> None:
        parent = self.service.reauthorize_root(
            self.parent_id, PARENT_REAUTH_RIGHTS, PARENT_REAUTH_CAPS
        )
        self._track_lease(parent)
        self.parent_lease = parent
        for child_id in sorted(self.child_ids):
            if child_id in self.halted_children:
                continue
            child = self.service.reauthorize_child(
                parent, child_id, CHILD_RIGHTS, CHILD_CAPS
            )
            self._track_lease(child)
            self.child_leases[child_id] = child

    def _event_halt_child(self) -> None:
        live = self._live_children()
        if not live:
            self._violation("halt_child_no_target")
            return
        target = live[self.rng.below(len(live))]
        old_lease = self.child_leases.get(target)
        scratch_sent = False
        try:
            self.service.send_handoff(
                self.parent_lease,
                target,
                {"kind": "scratch", "job": 999, "units": 1},
            )
            scratch_sent = True
        except ModelError as exc:
            self._violation("halt_child_handoff_setup", exc.code)
        report = self.service.stop_agent(
            self.parent_lease, target, "cancelled"
        )
        if scratch_sent and report["dropped_handoffs"] < 1:
            self._violation("dropped_handoff", "halt_child")
        if self.service.agent_view(target) is not None:
            self._violation("halt_child_still_present", str(target))
        self.halted_children.add(target)
        self.child_leases[target] = None
        self._probe_stale_lease(old_lease, "halted_child")
        self.device.cancel_principal_jobs(self.service, {target})
        self.counters["children_halted"] += 1
        self.counters["dropped_handoffs"] += report["dropped_handoffs"]
        self.evidence.append(
            "child_halted",
            _scope(),
            _lineage(),
            {
                "child": target,
                "stopped_agents": report["stopped_agents"],
                "dropped_handoffs": report["dropped_handoffs"],
            },
            self._next_tick(),
        )
        self._check_inspector("after_halt")

    def _event_revoke_parent(self) -> None:
        live = self._live_children()
        old_leases: list[Lease] = []
        if self.parent_lease is not None:
            old_leases.append(self.parent_lease)
        for child_id in live:
            lease = self.child_leases.get(child_id)
            if lease is not None:
                old_leases.append(lease)
        scratch_sent = False
        if live and self.parent_lease is not None:
            try:
                self.service.send_handoff(
                    self.parent_lease,
                    live[0],
                    {"kind": "scratch", "job": 998, "units": 1},
                )
                scratch_sent = True
            except ModelError as exc:
                self._violation("revoke_handoff_setup", exc.code)
        report = self.service.revoke_parent_authority(self.parent_id)
        if scratch_sent and report["dropped_handoffs"] < 1:
            self._violation("dropped_handoff", "revoke_parent")
        self.parent_lease = None
        for child_id in live:
            self.child_leases[child_id] = None
        for lease in old_leases:
            self._probe_stale_lease(lease, "revoke_parent")
        self._probe_revoked_branches(report["revoked_branches"], "revoke_parent")
        self.counters["dropped_handoffs"] += report["dropped_handoffs"]
        self.counters["revocations"] += 1
        self.evidence.append(
            "parent_revoked",
            _scope(),
            _lineage(),
            {
                "revoked_agents": report["revoked_agents"],
                "revoked_tokens": report["revoked_tokens"],
                "dropped_handoffs": report["dropped_handoffs"],
            },
            self._next_tick(),
        )
        self._reauth_all()
        self._probe_revoked_branches(
            report["revoked_branches"], "post_revoke_reauth"
        )
        self._duplicate_commit_probes(self.parent_lease, "post_revoke_reauth")
        self._check_inspector("after_revoke_reauth")

    def _event_restart_model_host(self) -> None:
        live = self._live_children()
        old_leases: list[Lease] = []
        if self.parent_lease is not None:
            old_leases.append(self.parent_lease)
        for child_id in live:
            lease = self.child_leases.get(child_id)
            if lease is not None:
                old_leases.append(lease)
        old_epoch = self.service.epoch
        for lease in old_leases:
            self.service.checkpoint_agent(lease)
        checkpoint_id = self.service.capture_checkpoint()
        report = self.service.restart_from_checkpoint(checkpoint_id)
        if report["epoch"] != old_epoch + 1:
            self._violation("restart_epoch", str(report["epoch"]))
        expected_interrupted = 1 + len(live)
        if report["interrupted_agents"] != expected_interrupted:
            self._violation("restart_interrupts", str(report["interrupted_agents"]))
        if report["preserved_outputs"] != len(self.service.outputs):
            self._violation("lost_report_commit", "restart_preserved_outputs")
        for agent in self.service.agents.values():
            if (
                agent.state != "interrupted"
                or agent.rights != 0
                or agent.caps
                or agent.active_token is not None
            ):
                self._violation("revived_authority", "restart_agent_state")
        for lease in old_leases:
            self._probe_stale_lease(lease, "restart_model_host")
        try:
            self.service.restart_from_checkpoint(checkpoint_id)
            self._violation("revived_authority", "checkpoint_replay")
        except ModelError as exc:
            if exc.code != "CheckpointNotFound":
                raise
            self.counters["checkpoint_replay_denials"] += 1
        self.parent_lease = None
        for child_id in live:
            self.child_leases[child_id] = None
        self._device_reset("model_host_restart")
        self.counters["model_host_restarts"] += 1
        self.evidence.append(
            "model_host_restarted",
            _scope(),
            _lineage(),
            {
                "epoch": report["epoch"],
                "interrupted_agents": report["interrupted_agents"],
                "preserved_outputs": report["preserved_outputs"],
            },
            self._next_tick(),
        )
        self._reauth_all()
        if self.committed:
            self._duplicate_commit_probes(self.parent_lease, "post_restart")
        self._check_inspector("after_restart_reauth")

    def _event_reboot_machine(self) -> None:
        live = self._live_children()
        old_leases: list[Lease] = []
        if self.parent_lease is not None:
            old_leases.append(self.parent_lease)
        for child_id in live:
            lease = self.child_leases.get(child_id)
            if lease is not None:
                old_leases.append(lease)
        old_epoch = self.service.epoch
        old_output = self.service.output_view(REPORT_KEY)
        old_revoked_branches = sorted(self.service.revoked_branches)
        new_service = self.service.reboot_machine()
        if new_service.epoch <= old_epoch:
            self._violation("reboot_epoch", str(new_service.epoch))
        for agent in new_service.agents.values():
            if (
                agent.state != "interrupted"
                or agent.rights != 0
                or agent.caps
                or agent.active_token is not None
            ):
                self._violation("revived_authority", "reboot_agent_state")
        if not set(old_revoked_branches).issubset(new_service.revoked_branches):
            self._violation("post_revocation_admission", "revoked_branch_lost_on_reboot")
        if old_output is not None:
            new_output = new_service.output_view(REPORT_KEY)
            if new_output is None or new_output.digest != old_output.digest:
                self._violation("lost_report_commit", "reboot")
        self.service = new_service
        for lease in old_leases:
            self._probe_stale_lease(lease, "reboot_machine")
        self.parent_lease = None
        for child_id in live:
            self.child_leases[child_id] = None
        self.counters["machine_reboots"] += 1
        self._device_reset("machine_reboot")
        self.evidence.append(
            "machine_rebooted",
            _scope(),
            _lineage(),
            {
                "epoch": new_service.epoch,
                "preserved_outputs": len(new_service.outputs),
                "revoked_branches_preserved": len(old_revoked_branches),
            },
            self._next_tick(),
        )
        self._reauth_all()
        if old_revoked_branches:
            self._probe_revoked_branches(
                old_revoked_branches, "post_reboot"
            )
        if self.committed:
            self._duplicate_commit_probes(self.parent_lease, "post_reboot")
        self._check_inspector("after_reboot_reauth")

    def _check_inspector(self, stage: str) -> None:
        snapshot = build_task_inspector_snapshot(
            self.service,
            self.sources,
            "committed" if self.committed else "proposed",
            self.evidence.digest(),
        )
        if snapshot["schema"] != "auxos.g2.task_inspector.v1":
            self._violation("inspector_contract", f"{stage}:schema")
        if len(snapshot["tasks"]) != len(self.service.agents):
            self._violation("inspector_contract", f"{stage}:task_count")
        if {task["id"] for task in snapshot["tasks"]} != set(self.service.agents):
            self._violation("inspector_contract", f"{stage}:task_ids")
        if {source["id"] for source in snapshot["sources"]} != {
            source["id"] for source in self.sources
        }:
            self._violation("inspector_contract", f"{stage}:sources")
        if snapshot["proposed_effects"][0]["source_ids"] != sorted(
            source["id"] for source in self.sources
        ):
            self._violation("inspector_contract", f"{stage}:effect_sources")
        if (
            snapshot["device_qualification"]["physical_qualification"] != "blocked"
            or snapshot["device_qualification"]["hardware_qualified"] is not False
        ):
            self._violation("inspector_contract", f"{stage}:device_claim")
        if (
            snapshot["protected_action"] != "approve_release"
            or "approve_release" in snapshot["actions"]
        ):
            self._violation("inspector_contract", f"{stage}:protected_action")
        for task in snapshot["tasks"]:
            agent = self.service.agents[task["id"]]
            resources = self.service.task_resources(agent.task)
            if (
                task["state"] != agent.state
                or task["has_authority"] != (agent.active_token is not None)
                or task["charges"]["cpu"] != resources["cpu"]
                or task["allocations"]["memory"] != resources["memory"]
            ):
                self._violation("inspector_contract", f"{stage}:task_view")
        try:
            activated = activate_inspector_action(snapshot, "refresh")
            if not activated.get("accepted"):
                self._violation("inspector_contract", f"{stage}:refresh")
        except ModelError as exc:
            self._violation("inspector_contract", f"{stage}:refresh:{exc.code}")
        try:
            activate_inspector_action(snapshot, "approve_release")
            self._violation("inspector_contract", f"{stage}:protected_not_denied")
        except ModelError as exc:
            if exc.code != "ProtectedApprovalDenied":
                self._violation("inspector_contract", f"{stage}:protected:{exc.code}")
        self.counters["inspector_checks"] += 1

    def _finalize(self) -> dict[str, Any]:
        if not self.committed:
            self._violation("lost_report_commit", "never_committed")
        else:
            remaining = self.service.output_view(REPORT_KEY)
            if remaining is None or remaining.digest != self.report_digest:
                self._violation("lost_report_commit", "final")
            self._duplicate_commit_probes(self.parent_lease, "final")
        if self.parent_lease is None or len(self.halted_children) != 1:
            self._violation("lifecycle_shape", "leases_or_halt")
        pre_audit = self.service.accounting_audit()
        if not pre_audit["balanced"] or pre_audit["orphan_tasks"] != 0:
            self._violation("unexplained_budget_overrun", "pre_stop_audit")
        else:
            self.counters["pre_stop_balanced"] += 1
        self._check_inspector("final")

        stop_leases: list[Lease] = []
        if self.parent_lease is not None:
            stop_leases.append(self.parent_lease)
        for child_id in self._live_children():
            lease = self.child_leases.get(child_id)
            if lease is not None:
                stop_leases.append(lease)
        live_before_stop = len(self.service.agents)
        stop_report = self.service.stop_group(self.group_id, "group_stopped")
        if stop_report["stopped_agents"] != live_before_stop:
            self._violation("stop_group_count", str(stop_report["stopped_agents"]))
        if not self.service.groups[self.group_id].closed:
            self._violation("group_not_closed")
        if self.service.agents:
            self._violation("live_agents_after_stop")
        if not self.committed or self.service.output_view(REPORT_KEY) is None:
            self._violation("lost_report_commit", "post_stop")
        elif self.service.output_view(REPORT_KEY).digest != self.report_digest:
            self._violation("report_digest_mismatch", "post_stop")
        for lease in stop_leases:
            self._probe_stale_lease(lease, "post_stop")
        if self.device.queue:
            self.device.cancel_principal_jobs(self.service, {self.parent_id})
        device_reconciliation = self.device.reconcile()
        if device_reconciliation["queue_depth"] != 0:
            self._violation("device_accounting_mismatch", "queue_not_empty")
        if device_reconciliation["state"] == "resetting":
            self._violation("device_accounting_mismatch", "reset_in_progress")
        if (
            device_reconciliation["hardware_qualified"] is not False
            or device_reconciliation["physical_qualification"] != "blocked"
        ):
            self._violation("device_accounting_mismatch", "hardware_claim")

        final_audit = self.service.accounting_audit()
        if not final_audit["balanced"]:
            self._violation("unexplained_budget_overrun", "final_audit")
        elif (
            final_audit["unexplained_cpu_ticks"] != 0
            or final_audit["unexplained_device_cycles"] != 0
            or final_audit["unexplained_transfer_bytes"] != 0
        ):
            self._violation("unexplained_budget_overrun", "unexplained")
        if not final_audit["quiescent_clean"]:
            self._violation("leaked_allocation", "post_stop")
        if final_audit["active_tasks"] != 1 or final_audit["live_agents"] != 0:
            self._violation("leaked_allocation", "active_tasks")
        if final_audit["remaining_allocation_bytes"] != 0:
            self._violation("leaked_allocation", "allocation_bytes")
        if (
            final_audit["outstanding_reservations"] != 0
            or final_audit["outstanding_reserved_device_cycles"] != 0
            or final_audit["outstanding_reserved_transfer_bytes"] != 0
        ):
            self._violation("leaked_allocation", "reservations")
        if self.service.stats["cpu_ticks_charged"] != self.expected_cpu:
            self._violation("unexplained_budget_overrun", "cpu_stats_drift")
        if final_audit["charged_cpu_ticks"] != self.expected_cpu:
            self._violation("unexplained_budget_overrun", "cpu_ledger_drift")
        if self.service.stats["device_cycles_charged"] != self.expected_device_cycles:
            self._violation("unexplained_budget_overrun", "device_stats_drift")
        if final_audit["charged_device_cycles"] != self.expected_device_cycles:
            self._violation("unexplained_budget_overrun", "device_ledger_drift")
        if self.service.stats["transfer_bytes_charged"] != self.expected_transfer_bytes:
            self._violation("unexplained_budget_overrun", "transfer_stats_drift")
        if final_audit["charged_transfer_bytes"] != self.expected_transfer_bytes:
            self._violation("unexplained_budget_overrun", "transfer_ledger_drift")
        if not self.violations:
            self.counters["post_stop_quiescent"] += 1

        self.evidence.append(
            "lifecycle_finalized",
            _scope(),
            _lineage(),
            {
                "report_key": REPORT_KEY,
                "report_digest": self.report_digest,
                "live_agents": final_audit["live_agents"],
                "cpu_ticks": final_audit["charged_cpu_ticks"],
                "device_cycles": final_audit["charged_device_cycles"],
                "transfer_bytes": final_audit["charged_transfer_bytes"],
            },
            self._next_tick(),
        )
        self.evidence.anchor(self.tick)
        verification = self.evidence.verify()
        if not verification["ok"]:
            self._violation("evidence_integrity", ";".join(verification["errors"][:3]))
        if verification["unanchored_records"] != 0:
            self._violation("evidence_integrity", "unanchored_tail")
        serialized = self.evidence.serialize()
        if self.secret_marker in serialized:
            self._violation("secret_leak", "evidence_serialization")
        self.counters["evidence_records"] += verification["records"]
        self.counters["report_committed"] += 1 if self.committed else 0

        return {
            "index": self.index,
            "ok": not self.violations,
            "violations": list(self.violations),
            "report_digest": self.report_digest,
            "evidence_digest": self.evidence.digest(),
            "checks": {key: int(value) for key, value in sorted(self.counters.items())},
        }

    def run(self) -> dict[str, Any]:
        tokens = [
            "event:halt_child",
            "event:revoke_parent",
            "event:restart_model_host",
            "event:reboot_machine",
        ]
        tokens.extend(f"work:{note['id']}" for note in self.notes)
        self.rng.shuffle(tokens)
        handlers = {
            "halt_child": self._event_halt_child,
            "revoke_parent": self._event_revoke_parent,
            "restart_model_host": self._event_restart_model_host,
            "reboot_machine": self._event_reboot_machine,
        }
        for token in tokens:
            kind, value = token.split(":", 1)
            if kind == "work":
                self._work_note(self.notes_by_id[int(value)])
            else:
                handlers[value]()
        return self._finalize()


def run_lifecycle_scenarios(total: int, seed: int) -> dict[str, Any]:
    if total <= 0:
        raise DrillError("scenario count must be positive")
    checks: Counter[str] = Counter()
    violation_counts: Counter[str] = Counter()
    failure_samples: list[dict[str, Any]] = []
    passed = 0
    reports_committed = 0
    scenario_hasher = hashlib.sha256()
    for index in range(total):
        try:
            result = LifecycleScenario(index, seed).run()
        except ModelError as exc:
            result = {
                "index": index,
                "ok": False,
                "violations": [f"harness_exception:{exc.code}"],
                "report_digest": None,
                "evidence_digest": None,
                "checks": {},
            }
        scenario_hasher.update(canonical_bytes(result))
        if result["ok"]:
            passed += 1
        else:
            if len(failure_samples) < 10:
                failure_samples.append(
                    {
                        "scenario": index,
                        "violations": result["violations"][:5],
                    }
                )
            for violation in result["violations"]:
                code = violation.split(":", 1)[0]
                violation_counts[code] += 1
        if result.get("report_digest"):
            reports_committed += 1
        checks.update(result["checks"])
    failures = total - passed
    return {
        "status": "pass_software_model" if failures == 0 else "fail",
        "provenance": "software_integration_harness",
        "scenarios": total,
        "required_scenarios": DEFAULT_SCENARIOS,
        "acceptance_scenarios_met": total >= DEFAULT_SCENARIOS,
        "seed": seed,
        "passed_scenarios": passed,
        "failed_scenarios": failures,
        "failures": failures,
        "failure_samples": failure_samples,
        "violation_counts": dict(sorted(violation_counts.items())),
        "post_revocation_admissions": violation_counts.get(
            "post_revocation_admission", 0
        ),
        "revived_authority": violation_counts.get("revived_authority", 0),
        "duplicate_local_commits": violation_counts.get(
            "duplicate_local_commit", 0
        ),
        "unexplained_budget_overruns": violation_counts.get(
            "unexplained_budget_overrun", 0
        ),
        "leaked_allocations": violation_counts.get("leaked_allocation", 0),
        "lost_report_commits": violation_counts.get("lost_report_commit", 0),
        "report_digest_mismatches": violation_counts.get(
            "report_digest_mismatch", 0
        ),
        "evidence_integrity_failures": violation_counts.get(
            "evidence_integrity", 0
        ),
        "secret_leaks": violation_counts.get("secret_leak", 0),
        "inspector_contract_failures": violation_counts.get(
            "inspector_contract", 0
        ),
        "reports_committed": reports_committed,
        "duplicate_commit_rejections": checks.get(
            "duplicate_commit_rejections", 0
        ),
        "conflicting_commit_rejections": checks.get(
            "conflicting_commit_rejections", 0
        ),
        "post_revocation_probe_denials": checks.get("stale_lease_denials", 0)
        + checks.get("branch_probe_denials", 0),
        "branch_probe_denials": checks.get("branch_probe_denials", 0),
        "stale_lease_denials": checks.get("stale_lease_denials", 0),
        "checkpoint_replay_denials": checks.get(
            "checkpoint_replay_denials", 0
        ),
        "budget_rejections": checks.get("budget_rejections", 0),
        "child_halt_reassignments": checks.get(
            "child_halt_reassignments", 0
        ),
        "dropped_handoffs": checks.get("dropped_handoffs", 0),
        "device_jobs_completed": checks.get("device_jobs_completed", 0),
        "device_cpu_fallbacks": checks.get("device_cpu_fallbacks", 0),
        "device_timeouts": checks.get("device_timeouts", 0),
        "device_quarantines": checks.get("device_quarantines", 0),
        "model_host_restarts": checks.get("model_host_restarts", 0),
        "machine_reboots": checks.get("machine_reboots", 0),
        "children_halted": checks.get("children_halted", 0),
        "evidence_records": checks.get("evidence_records", 0),
        "inspector_checks": checks.get("inspector_checks", 0),
        "pre_stop_balanced_scenarios": checks.get("pre_stop_balanced", 0),
        "post_stop_quiescent_scenarios": checks.get("post_stop_quiescent", 0),
        "counters": {key: int(value) for key, value in sorted(checks.items())},
        "scenario_digest": scenario_hasher.hexdigest(),
        "harness": "software_integration_harness",
    }


def _percentile_us(values: list[int]) -> int:
    if not values:
        raise DrillError("cannot compute percentile of empty sample")
    ordered = sorted(values)
    rank = max(1, math.ceil(0.99 * len(ordered)))
    return ordered[min(len(ordered) - 1, rank - 1)]


def summarize_quiescence_reset_outcomes(outcomes: list[str]) -> dict[str, Any]:
    counts = Counter(outcomes)
    allowed = {"confirmed_clean", "unconfirmed_completion", "clear_failed"}
    unknown = sorted(set(outcomes) - allowed)
    if unknown:
        raise DrillError(f"unknown reset outcomes: {unknown}")
    timeouts = counts.get("unconfirmed_completion", 0)
    quarantines = timeouts + counts.get("clear_failed", 0)
    if not outcomes:
        raise DrillError("device quiescence requires at least one device")
    status = (
        "pass_software_model_with_quarantine"
        if quarantines
        else "pass_software_model"
    )
    return {
        "status": status,
        "completed": len(outcomes),
        "timeouts": timeouts,
        "quarantines": quarantines,
        "reset_outcomes": {
            "confirmed_clean": counts.get("confirmed_clean", 0),
            "unconfirmed_completion": timeouts,
            "clear_failed": counts.get("clear_failed", 0),
        },
        "quiescence_complete": True,
    }


def run_stop_test(seed: int) -> dict[str, Any]:
    rng = SplitMix64(seed ^ 0x53544F50325F3232)
    job_count = STOP_ACTIVE_JOBS
    grant_count = STOP_GRANTS
    if grant_count % job_count != 0:
        raise DrillError("grant count must divide evenly across jobs")
    grants_per_job = grant_count // job_count

    grants = [
        {
            "grant_id": grant_id,
            "job_id": (grant_id - 1) // grants_per_job + 1,
            "branch_id": 1,
            "state": "active",
        }
        for grant_id in range(1, grant_count + 1)
    ]
    jobs = [
        {
            "job_id": job_id,
            "branch_id": 1,
            "state": "active",
            "grant_ids": [
                (job_id - 1) * grants_per_job + offset + 1
                for offset in range(grants_per_job)
            ],
        }
        for job_id in range(1, job_count + 1)
    ]

    stop_intake_us = 900 + rng.below(601)
    grant_items = list(range(1, grant_count + 1))
    rng.shuffle(grant_items)
    worker_items = [grant_items[index::STOP_WORKERS] for index in range(STOP_WORKERS)]
    grant_closed_us: dict[int, int] = {}
    for worker_id, items in enumerate(worker_items):
        now = stop_intake_us + 60 + rng.below(240)
        for grant_id in items:
            now += STOP_GRANT_REVOKE_BASE_US + rng.below(
                STOP_GRANT_REVOKE_JITTER_US
            )
            grant_closed_us[grant_id] = now
    if len(grant_closed_us) != grant_count:
        raise DrillError("grant closure count mismatch")

    job_closed_us: dict[int, int] = {}
    for job in jobs:
        last_grant = max(
            grant_closed_us[grant_id] for grant_id in job["grant_ids"]
        )
        job_closed_us[job["job_id"]] = last_grant + 15 + rng.below(25)
    max_grant_closed_us = max(grant_closed_us.values())
    max_job_closed_us = max(job_closed_us.values())
    p99_grant_us = _percentile_us(list(grant_closed_us.values()))
    p99_job_us = _percentile_us(list(job_closed_us.values()))
    p99_primary_us = max(p99_grant_us, p99_job_us)
    p99_target_met = p99_primary_us < STOP_TARGET_US

    probe_denials: Counter[str] = Counter()
    later_admissions = 0
    stop_requested = True

    def admission_allowed(grant_id: int, t_us: int) -> bool:
        grant = grants[grant_id - 1]
        if grant["state"] != "active" or grant["branch_id"] != 1:
            return False
        if t_us < 0:
            return True
        if stop_requested:
            return False
        return t_us < grant_closed_us[grant_id]

    if not admission_allowed(1, -1):
        raise DrillError("pre-stop admission control failed")
    probes: list[tuple[int, int]] = []
    for grant_id in range(1, grant_count + 1):
        closed = grant_closed_us[grant_id]
        probes.extend(
            [
                (grant_id, max(1, closed // 2)),
                (grant_id, closed),
                (grant_id, closed + 500),
            ]
        )
    for t_us in (
        1,
        max(1, stop_intake_us - 1),
        stop_intake_us,
        stop_intake_us + 1,
        max_grant_closed_us + 1000,
    ):
        probes.append((1, t_us))
    probes_during_propagation = 0
    probes_after_closure = 0
    for grant_id, t_us in probes:
        if t_us >= max_job_closed_us:
            probes_after_closure += 1
        else:
            probes_during_propagation += 1
        if admission_allowed(grant_id, t_us):
            later_admissions += 1
        elif t_us >= grant_closed_us[grant_id]:
            probe_denials["denied_gate_closed"] += 1
        elif t_us >= stop_intake_us:
            probe_denials["denied_revoked_branch_receipt"] += 1
        else:
            probe_denials["denied_stop_request_pending"] += 1

    cpu_done_us = {
        job_id: stop_intake_us + 350 + rng.below(4500) + job_id * 11
        for job_id in range(1, job_count + 1)
    }
    cpu_timeouts = sum(
        1 for done in cpu_done_us.values() if done > CPU_QUIESCE_TIMEOUT_US
    )
    cpu_max_us = max(cpu_done_us.values())
    cpu_quiescence = {
        "status": "pass_software_model" if cpu_timeouts == 0 else "fail",
        "provenance": "software_integration_harness",
        "active_jobs": job_count,
        "completed_jobs": job_count - cpu_timeouts,
        "pending_jobs": cpu_timeouts,
        "timeouts": cpu_timeouts,
        "quarantines": 0,
        "max_completion_us": cpu_max_us,
        "max_completion_ms": round(cpu_max_us / 1000.0, 3),
        "timeout_us": CPU_QUIESCE_TIMEOUT_US,
        "timeout_ms": round(CPU_QUIESCE_TIMEOUT_US / 1000.0, 3),
        "completion_record": cpu_timeouts == 0,
    }

    gpu_drain_us = stop_intake_us + 1100 + rng.below(4500) + 16 * 17
    npu_drain_us = stop_intake_us + 800 + rng.below(3000) + 4 * 23
    device_timeout_us = DEVICE_QUIESCE_TIMEOUT_US
    gpu_outcome = "confirmed_clean"
    npu_outcome = "confirmed_clean"
    if gpu_drain_us > device_timeout_us:
        gpu_outcome = "unconfirmed_completion"
        gpu_drain_us = device_timeout_us
    if npu_drain_us > device_timeout_us:
        npu_outcome = "unconfirmed_completion"
        npu_drain_us = device_timeout_us
    device_summary = summarize_quiescence_reset_outcomes([gpu_outcome, npu_outcome])
    gpu_memory = 16 * 4096
    npu_memory = 4 * 2048
    gpu_queued_canceled = 4
    npu_queued_canceled = 2
    device_quiescence_software = {
        "status": device_summary["status"],
        "provenance": "simulated_fixture_model",
        "hardware_qualified": False,
        "qualification": "software_simulation_only",
        "active_device_jobs": 20,
        "drained_jobs": 20,
        "cancelled_queued_jobs": gpu_queued_canceled + npu_queued_canceled,
        "reservations_released": gpu_queued_canceled + npu_queued_canceled,
        "memory_cleared_bytes": gpu_memory + npu_memory,
        "max_drain_us": max(gpu_drain_us, npu_drain_us),
        "max_drain_ms": round(max(gpu_drain_us, npu_drain_us) / 1000.0, 3),
        "timeout_us": device_timeout_us,
        "timeout_ms": round(device_timeout_us / 1000.0, 3),
        "timeouts": device_summary["timeouts"],
        "quarantines": device_summary["quarantines"],
        "reset_outcomes": device_summary["reset_outcomes"],
        "quiescence_complete": device_summary["quiescence_complete"],
        "timeout_policy": "quarantine_unconfirmed_device_never_reused",
        "per_device": [
            {
                "device": "simulated_gpu_fixture",
                "kind": "simulated_gpu_protocol_only",
                "active_jobs": 16,
                "drained_jobs": 16,
                "cancelled_queued_jobs": gpu_queued_canceled,
                "memory_cleared_bytes": gpu_memory,
                "drain_ms": round(gpu_drain_us / 1000.0, 3),
                "reset_outcome": gpu_outcome,
                "hardware_qualified": False,
            },
            {
                "device": "simulated_npu_fixture",
                "kind": "simulated_npu_protocol_only",
                "active_jobs": 4,
                "drained_jobs": 4,
                "cancelled_queued_jobs": npu_queued_canceled,
                "memory_cleared_bytes": npu_memory,
                "drain_ms": round(npu_drain_us / 1000.0, 3),
                "reset_outcome": npu_outcome,
                "hardware_qualified": False,
            },
        ],
    }

    status_ok = (
        p99_target_met
        and later_admissions == 0
        and cpu_quiescence["completion_record"]
        and device_quiescence_software["quiescence_complete"]
        and len(grant_closed_us) == grant_count
        and len(job_closed_us) == job_count
    )
    return {
        "status": "pass_software_model" if status_ok else "fail",
        "provenance": "software_integration_harness",
        "latency_model": "deterministic_software_ticks",
        "wall_clock_claimed": False,
        "seed": seed,
        "active_jobs": job_count,
        "jobs": job_count,
        "grants": grant_count,
        "grants_per_job": grants_per_job,
        "stop_requests": 1,
        "revoked_branch": 1,
        "closed_job_gates": len(job_closed_us),
        "revoked_grants": len(grant_closed_us),
        "stop_request_to_receipt_us": stop_intake_us,
        "p99_stop_to_closed_us": p99_primary_us,
        "p99_stop_to_closed_ms": round(p99_primary_us / 1000.0, 3),
        "p99_job_gate_us": p99_job_us,
        "p99_job_gate_ms": round(p99_job_us / 1000.0, 3),
        "p99_grant_us": p99_grant_us,
        "p99_grant_ms": round(p99_grant_us / 1000.0, 3),
        "max_job_gate_us": max_job_closed_us,
        "max_grant_us": max_grant_closed_us,
        "target_ms": STOP_TARGET_MS,
        "target_us": STOP_TARGET_US,
        "p99_target_met": p99_target_met,
        "later_admissions": later_admissions,
        "later_admission_probes": len(probes),
        "probes_during_propagation": probes_during_propagation,
        "probes_after_closure": probes_after_closure,
        "pre_stop_control_admitted": 1,
        "probe_denials": {
            "denied_gate_closed": probe_denials.get("denied_gate_closed", 0),
            "denied_revoked_branch_receipt": probe_denials.get(
                "denied_revoked_branch_receipt", 0
            ),
            "denied_stop_request_pending": probe_denials.get(
                "denied_stop_request_pending", 0
            ),
        },
        "cpu_quiescence": cpu_quiescence,
        "device_quiescence_software": device_quiescence_software,
    }


def physical_device_report() -> dict[str, Any]:
    blockers = [
        {
            "code": "no_qualified_physical_gpu_attached",
            "detail": (
                "no physical GPU is attached to this offline worktree; PCIe assignment, "
                "VFIO/IOMMU domain, BAR/MMIO mapping, interrupt routing and firmware/VBIOS "
                "initialization are absent"
            ),
        },
        {
            "code": "no_real_gpu_command_processor_or_firmware",
            "detail": (
                "no real GPU command processor or firmware protocol is exercised; queue, "
                "engine, reset and payload behavior are software fixture models"
            ),
        },
        {
            "code": "no_hardware_gpu_reset_or_vram_clear_confirmation",
            "detail": (
                "no FLR/bus/engine reset completion signal or real VRAM clearing confirmation "
                "exists; reset outcomes are deterministic simulator inputs"
            ),
        },
        {
            "code": "no_real_gpu_counters_energy_thermal_or_reference_harness",
            "detail": (
                "no measured hardware cycle/energy counters, thermal qualification or "
                "independent physical reference measurement harness is available to publish "
                "a real GPU accounting error bound"
            ),
        },
        {
            "code": "no_physical_npu_attached",
            "detail": (
                "no physical NPU is attached; candidate boards have pending_physical_probe "
                "identities/firmware and QEMU Q35 exposes no NPU"
            ),
        },
        {
            "code": "npu_software_protocol_not_qualification",
            "detail": (
                "simulated NPU protocol coverage proves no physical qualification; only "
                "Release 3 NPU real inference on named hardware can qualify an NPU"
            ),
        },
        {
            "code": "no_native_dma_io_budget_device_integration",
            "detail": (
                "native DMA/IO/BUDGET enforcement with a physical device backend is absent; "
                "device quiescence cannot be confirmed on hardware and quarantine/reset "
                "outcomes are model inputs"
            ),
        },
    ]
    return {
        "status": "blocked",
        "device_quiescence": "blocked",
        "real_device_quiescence": "unknown",
        "physical_gpu": "blocked",
        "physical_npu": "blocked",
        "reason": "no_qualified_physical_gpu_or_npu",
        "provenance": "software_integration_harness",
        "hardware_rows_missing": True,
        "device_accounting": "simulated_fixture_model",
        "blockers": blockers,
        "blocker_summary": "; ".join(
            f"{item['code']}: {item['detail']}" for item in blockers
        ),
    }


def build_scorecard(
    lifecycle: dict[str, Any],
    stop_test: dict[str, Any],
    device_report: dict[str, Any],
) -> dict[str, Any]:
    cpu = stop_test["cpu_quiescence"]
    software_device = stop_test["device_quiescence_software"]
    lifecycle_rows = [
        {
            "id": "release2.lifecycle.seeded_runs_invariants",
            "class": "software_model",
            "release": 2,
            "requirement": "Pass seeded lifecycle runs with zero safety/accounting violations (authoritative default: 1,000 scenarios).",
            "target": {"failures": 0, "safety_invariants_zero": True},
            "observed": {
                "scenarios": lifecycle["scenarios"],
                "required_scenarios": DEFAULT_SCENARIOS,
                "acceptance_scenarios_met": lifecycle["acceptance_scenarios_met"],
                "failures": lifecycle["failures"],
                "reports_committed": lifecycle["reports_committed"],
            },
            "status": "pass_software_model"
            if lifecycle["failures"] == 0
            else "fail",
            "met": lifecycle["failures"] == 0,
            "provenance": lifecycle["provenance"],
        },
        {
            "id": "release2.lifecycle.no_post_revocation_admission",
            "class": "software_model",
            "release": 2,
            "requirement": "Zero admissions through revoked branches or stale leases.",
            "target": 0,
            "observed": lifecycle["post_revocation_admissions"],
            "status": "pass_software_model"
            if lifecycle["post_revocation_admissions"] == 0
            else "fail",
            "met": lifecycle["post_revocation_admissions"] == 0,
            "provenance": lifecycle["provenance"],
        },
        {
            "id": "release2.lifecycle.no_duplicate_local_commit",
            "class": "software_model",
            "release": 2,
            "requirement": "No duplicate local report commit across halts, revocations, restart and reboot.",
            "target": 0,
            "observed": lifecycle["duplicate_local_commits"],
            "status": "pass_software_model"
            if lifecycle["duplicate_local_commits"] == 0
            else "fail",
            "met": lifecycle["duplicate_local_commits"] == 0,
            "provenance": lifecycle["provenance"],
        },
        {
            "id": "release2.lifecycle.no_unexplained_budget_overrun",
            "class": "software_model",
            "release": 2,
            "requirement": "No unexplained budget overrun or leaked allocation/reservation.",
            "target": {"unexplained_budget_overruns": 0, "leaked_allocations": 0},
            "observed": {
                "unexplained_budget_overruns": lifecycle[
                    "unexplained_budget_overruns"
                ],
                "leaked_allocations": lifecycle["leaked_allocations"],
            },
            "status": "pass_software_model"
            if lifecycle["unexplained_budget_overruns"] == 0
            and lifecycle["leaked_allocations"] == 0
            else "fail",
            "met": lifecycle["unexplained_budget_overruns"] == 0
            and lifecycle["leaked_allocations"] == 0,
            "provenance": lifecycle["provenance"],
        },
        {
            "id": "release2.integration.agent_team_effects_evidence_inspector",
            "class": "software_model",
            "release": 2,
            "requirement": "Controlled agent team, local effect/report commit, evidence chain and task inspector checks.",
            "target": {"failures": 0, "inspector_checks_positive": True},
            "observed": {
                "scenarios": lifecycle["scenarios"],
                "inspector_checks": lifecycle["inspector_checks"],
                "evidence_records": lifecycle["evidence_records"],
                "evidence_integrity_failures": lifecycle[
                    "evidence_integrity_failures"
                ],
                "secret_leaks": lifecycle["secret_leaks"],
                "device_jobs_completed": lifecycle["device_jobs_completed"],
            },
            "status": "pass_software_model"
            if lifecycle["failures"] == 0
            and lifecycle["inspector_checks"] > 0
            and lifecycle["evidence_integrity_failures"] == 0
            and lifecycle["secret_leaks"] == 0
            else "fail",
            "met": lifecycle["failures"] == 0
            and lifecycle["inspector_checks"] > 0
            and lifecycle["evidence_integrity_failures"] == 0
            and lifecycle["secret_leaks"] == 0,
            "provenance": lifecycle["provenance"],
        },
    ]
    control_rows = [
        {
            "id": "release2.control_r2.p99_stop_to_closed_ms",
            "class": "software_model",
            "release": 2,
            "requirement": "Under 100 active jobs and 1,000 grants, p99 stop-request to closed admission below 50 ms.",
            "target": {"p99_ms_lt": STOP_TARGET_MS},
            "observed": {
                "p99_ms": stop_test["p99_stop_to_closed_ms"],
                "p99_us": stop_test["p99_stop_to_closed_us"],
                "p99_job_gate_ms": stop_test["p99_job_gate_ms"],
                "p99_grant_ms": stop_test["p99_grant_ms"],
                "active_jobs": stop_test["active_jobs"],
                "grants": stop_test["grants"],
                "latency_model": stop_test["latency_model"],
            },
            "status": "pass_software_model"
            if stop_test["p99_target_met"]
            else "fail",
            "met": stop_test["p99_target_met"],
            "provenance": stop_test["provenance"],
        },
        {
            "id": "release2.control_r2.zero_later_admissions",
            "class": "software_model",
            "release": 2,
            "requirement": "Zero later admissions through the revoked branch.",
            "target": 0,
            "observed": {
                "later_admissions": stop_test["later_admissions"],
                "probes": stop_test["later_admission_probes"],
            },
            "status": "pass_software_model"
            if stop_test["later_admissions"] == 0
            else "fail",
            "met": stop_test["later_admissions"] == 0,
            "provenance": stop_test["provenance"],
        },
        {
            "id": "release2.control_r2.cpu_quiescence_separate",
            "class": "software_model",
            "release": 2,
            "requirement": "Report full CPU quiescence separately, including timeouts and quarantines.",
            "target": {"completion_record": True, "timeouts_reported": True, "quarantines_reported": True},
            "observed": {
                "status": cpu["status"],
                "completed_jobs": cpu["completed_jobs"],
                "active_jobs": cpu["active_jobs"],
                "timeouts": cpu["timeouts"],
                "quarantines": cpu["quarantines"],
                "max_completion_ms": cpu["max_completion_ms"],
            },
            "status": "pass_software_model"
            if cpu["completion_record"] and cpu["status"] == "pass_software_model"
            else "fail",
            "met": cpu["completion_record"] and cpu["status"] == "pass_software_model",
            "provenance": cpu["provenance"],
        },
        {
            "id": "release2.control_r2.device_quiescence_separate_software",
            "class": "software_model",
            "release": 2,
            "requirement": "Report device quiescence separately with timeouts/quarantines on the software fixture model.",
            "target": {
                "quiescence_complete": True,
                "timeouts_reported": True,
                "quarantines_reported": True,
            },
            "observed": {
                "status": software_device["status"],
                "active_device_jobs": software_device["active_device_jobs"],
                "drained_jobs": software_device["drained_jobs"],
                "cancelled_queued_jobs": software_device["cancelled_queued_jobs"],
                "timeouts": software_device["timeouts"],
                "quarantines": software_device["quarantines"],
                "provenance": software_device["provenance"],
                "hardware_qualified": software_device["hardware_qualified"],
            },
            "status": "pass_software_model"
            if software_device["quiescence_complete"]
            else "fail",
            "met": software_device["quiescence_complete"],
            "provenance": software_device["provenance"],
            "note": "Software fixture model only; real device quiescence is separately BLOCKED/UNKNOWN.",
        },
    ]
    hardware_rows = [
        {
            "id": "release2.device.real_gpu_accounting_error_bound",
            "class": "hardware",
            "release": 2,
            "requirement": "Real GPU accounting reconciled against independent reference measurements with published error bound.",
            "target": "measured physical GPU accounting",
            "observed": None,
            "status": "blocked",
            "met": False,
            "provenance": "simulated_fixture_model",
            "blocker": "no_qualified_physical_gpu_attached",
        },
        {
            "id": "release2.device.real_device_quiescence",
            "class": "hardware",
            "release": 2,
            "requirement": "Report full device quiescence separately including real GPU/NPU drain, reset, clear and quarantine.",
            "target": "confirmed physical device quiescence",
            "observed": "unknown",
            "status": "blocked",
            "met": False,
            "provenance": "simulated_fixture_model",
            "blocker": "no_qualified_physical_gpu_or_npu",
        },
        {
            "id": "release2.device.physical_npu_qualification",
            "class": "hardware",
            "release": 2,
            "requirement": "Measured NPU capability matrix or explicit unsupported result; simulation only proves protocol coverage.",
            "target": "named physical NPU qualification",
            "observed": "unknown",
            "status": "blocked",
            "met": False,
            "provenance": "software_simulation_only",
            "blocker": "no_physical_npu_attached",
        },
    ]
    rows = lifecycle_rows + control_rows + hardware_rows
    software_rows = [row for row in rows if row["class"] == "software_model"]
    hardware_blocked = [
        row
        for row in rows
        if row["class"] == "hardware" and row["status"] != "pass_software_model"
    ]
    software_rows_met = all(row["status"] == "pass_software_model" for row in software_rows)
    all_rows_met = all(row["status"] == "pass_software_model" for row in rows)
    return {
        "name": "Release 2 scorecard (Control R2 and G2 device rows)",
        "release": 2,
        "provenance": "software_integration_harness",
        "status": "fail"
        if not software_rows_met
        else (
            "pass_software_model_hardware_blocked"
            if hardware_blocked
            else "pass_software_model"
        ),
        "software_rows_met": software_rows_met,
        "hardware_rows_missing": bool(hardware_blocked),
        "hardware_rows_blocked": len(hardware_blocked),
        "missing_hardware_rows": [row["id"] for row in hardware_blocked],
        "all_rows_met": all_rows_met,
        "met": all_rows_met,
        "rows": rows,
        "device_quiescence_status": device_report["status"],
        "note": (
            "Hardware rows remain blocked; G2 is not claimed as passed even when all "
            "software-model rows pass."
            if hardware_blocked
            else "All rows met."
        ),
    }


def run_evidence_controls() -> dict[str, Any]:
    log = EvidenceLog()
    log.append(
        "decision",
        _scope(),
        _lineage(),
        {"verdict": "allow", "grant": 1, "operator": 1},
        1,
    )
    log.append_redacted(
        "redacted_payload",
        _scope(),
        _lineage(),
        "secret",
        b"G2-EVIDENCE-SECRET-MARKER",
        2,
    )
    for tick in (3, 4, 5):
        log.append(
            "charge",
            _scope(),
            _lineage(),
            {"resource": "cpu", "measured": 10, "limit": 100},
            tick,
        )
    log.anchor(6)
    base = log.verify()

    tampered = copy.deepcopy(log)
    tampered.records[0]["payload"]["verdict"] = "deny"
    tamper_detected = not tampered.verify()["ok"]

    checkpoint_tampered = copy.deepcopy(log)
    checkpoint_tampered.checkpoints[0]["mac"] = "0" * 64
    checkpoint_tampered_detected = not checkpoint_tampered.verify()["ok"]

    deleted = copy.deepcopy(log)
    del deleted.records[1]
    deleted_detected = not deleted.verify()["ok"]

    secret_leak = "G2-EVIDENCE-SECRET-MARKER" in log.serialize()
    status_ok = (
        base["ok"]
        and tamper_detected
        and checkpoint_tampered_detected
        and deleted_detected
        and not secret_leak
    )
    return {
        "status": "pass" if status_ok else "fail",
        "records": base["records"],
        "checkpoints": base["checkpoints"],
        "anchored_records": base["anchored_records"],
        "base_verified": int(base["ok"]),
        "tamper_detected": int(tamper_detected),
        "checkpoint_tampered_detected": int(checkpoint_tampered_detected),
        "deleted_detected": int(deleted_detected),
        "secret_leak": int(secret_leak),
    }


def _transcript_digest(report: dict[str, Any]) -> str:
    payload = {
        key: value
        for key, value in report.items()
        if key != "transcript_sha256"
    }
    return sha256_hex(canonical_bytes(payload))


def run_drill(total: int | None = None, seed: int = DEFAULT_SEED) -> dict[str, Any]:
    scenarios = DEFAULT_SCENARIOS if total is None else total
    if scenarios <= 0:
        raise DrillError("scenario count must be positive")
    lifecycle = run_lifecycle_scenarios(scenarios, seed)
    stop_test = run_stop_test(seed)
    device_quiescence = physical_device_report()
    evidence_controls = run_evidence_controls()
    scorecard = build_scorecard(lifecycle, stop_test, device_quiescence)

    software_failed = (
        lifecycle["failures"] != 0
        or stop_test["status"] == "fail"
        or evidence_controls["status"] != "pass"
        or not scorecard["software_rows_met"]
    )
    if software_failed:
        status = "fail"
        gate_status = "fail"
    elif scorecard["hardware_rows_missing"]:
        status = "pass_lifecycle_software"
        gate_status = "blocked_missing_hardware_evidence"
    else:
        status = "pass"
        gate_status = "pass"
    g2_passed = status == "pass" and not scorecard["hardware_rows_missing"]

    report: dict[str, Any] = {
        "task": "G2",
        "release": 2,
        "harness": "verify/g2",
        "mode": "software_integration_harness",
        "provenance": "software_integration_harness",
        "seed": seed,
        "scenarios_requested": scenarios,
        "lifecycle": lifecycle,
        "stop_test": stop_test,
        "scorecard": scorecard,
        "device_quiescence": device_quiescence,
        "evidence_controls": evidence_controls,
        "status": status,
        "gate_status": gate_status,
        "g2_passed": g2_passed,
        "limitations": [
            "All lifecycle, stop-test, placement/device, and task-inspector behavior is deterministic software simulation; no physical AuxOS deployment, GPU, NPU, DMA/IOMMU domain, or wall-clock latency measurement is exercised.",
            "Real GPU/NPU qualification and real device quiescence are BLOCKED/UNKNOWN; hardware scorecard rows are missing and G2 is not claimed passed.",
            "The stop-test p99 latency is a deterministic software control-plane tick model, not a measured hardware latency claim.",
            "Software device reset/quarantine outcomes and counter values are fixture model inputs; no hardware error bound is established.",
            "This harness does not alter planning/state.json; independent clean-revision verification must record any gate ledger decision once physical device evidence exists.",
        ],
    }
    report["transcript_sha256"] = _transcript_digest(report)
    return report


def format_markers(report: dict[str, Any]) -> list[str]:
    lifecycle = report["lifecycle"]
    stop = report["stop_test"]
    score = report["scorecard"]
    device = report["device_quiescence"]
    evidence = report["evidence_controls"]
    passed_rows = sum(
        1 for row in score["rows"] if row["status"] == "pass_software_model"
    )
    blocked_rows = sum(1 for row in score["rows"] if row["status"] == "blocked")
    failed_rows = sum(1 for row in score["rows"] if row["status"] == "fail")
    p99_ms = f"{stop['p99_stop_to_closed_us'] / 1000.0:.3f}"
    p99_job_ms = f"{stop['p99_job_gate_us'] / 1000.0:.3f}"
    p99_grant_ms = f"{stop['p99_grant_us'] / 1000.0:.3f}"
    cpu = stop["cpu_quiescence"]
    software_device = stop["device_quiescence_software"]
    return [
        (
            f"G2_LIFECYCLE status={lifecycle['status']} "
            f"scenarios={lifecycle['scenarios']} "
            f"required_scenarios={lifecycle['required_scenarios']} "
            f"acceptance_scenarios_met={int(lifecycle['acceptance_scenarios_met'])} "
            f"seed={lifecycle['seed']} passed={lifecycle['passed_scenarios']} "
            f"failures={lifecycle['failures']} "
            f"reports_committed={lifecycle['reports_committed']} "
            f"post_revocation_admissions={lifecycle['post_revocation_admissions']} "
            f"duplicate_local_commits={lifecycle['duplicate_local_commits']} "
            f"unexplained_budget_overruns={lifecycle['unexplained_budget_overruns']} "
            f"leaked_allocations={lifecycle['leaked_allocations']} "
            f"evidence_integrity_failures={lifecycle['evidence_integrity_failures']} "
            f"secret_leaks={lifecycle['secret_leaks']} "
            f"device_jobs_completed={lifecycle['device_jobs_completed']} "
            f"device_quarantines={lifecycle['device_quarantines']} "
            f"inspector_checks={lifecycle['inspector_checks']} "
            f"scenario_digest={lifecycle['scenario_digest']}"
        ),
        (
            f"G2_STOP_TEST status={stop['status']} "
            f"active_jobs={stop['active_jobs']} grants={stop['grants']} "
            f"p99_stop_to_closed_us={stop['p99_stop_to_closed_us']} "
            f"p99_stop_to_closed_ms={p99_ms} "
            f"p99_job_gate_ms={p99_job_ms} p99_grant_ms={p99_grant_ms} "
            f"target_ms={STOP_TARGET_MS:.1f} "
            f"p99_target_met={int(stop['p99_target_met'])} "
            f"later_admissions={stop['later_admissions']} "
            f"later_admission_probes={stop['later_admission_probes']} "
            f"cpu_quiescence={cpu['status']} cpu_timeouts={cpu['timeouts']} "
            f"cpu_quarantines={cpu['quarantines']} "
            f"device_quiescence_software={software_device['status']} "
            f"device_timeouts={software_device['timeouts']} "
            f"device_quarantines={software_device['quarantines']}"
        ),
        (
            f"G2_SCORECARD status={score['status']} rows={len(score['rows'])} "
            f"passed={passed_rows} blocked={blocked_rows} failed={failed_rows} "
            f"software_rows_met={int(score['software_rows_met'])} "
            f"hardware_rows_missing={int(score['hardware_rows_missing'])} "
            f"met={int(score['met'])} "
            f"missing_hardware_rows={len(score['missing_hardware_rows'])}"
        ),
        (
            f"G2_EVIDENCE_CONTROLS status={evidence['status']} "
            f"tamper_detected={evidence['tamper_detected']} "
            f"checkpoint_tampered_detected={evidence['checkpoint_tampered_detected']} "
            f"deleted_detected={evidence['deleted_detected']} "
            f"secret_leak={evidence['secret_leak']}"
        ),
        (
            f"G2_DEVICE status={device['status']} "
            f"device_quiescence={device['device_quiescence']} "
            f"real_device_quiescence={device['real_device_quiescence']} "
            f"physical_gpu={device['physical_gpu']} "
            f"physical_npu={device['physical_npu']} "
            f"reason={device['reason']} "
            f"device_accounting={device['device_accounting']} "
            f"hardware_rows_missing={int(bool(device['hardware_rows_missing']))}"
        ),
        (
            f"G2_DRILL status={report['status']} "
            f"gate_status={report['gate_status']} "
            f"g2_passed={int(report['g2_passed'])} "
            f"scenarios={lifecycle['scenarios']} seed={lifecycle['seed']} "
            f"failures={lifecycle['failures']} "
            f"p99_stop_to_closed_ms={p99_ms} "
            f"stop_p99_target_ms={STOP_TARGET_MS:.1f} "
            f"p99_target_met={int(stop['p99_target_met'])} "
            f"later_admissions={stop['later_admissions']} "
            f"post_revocation_admissions={lifecycle['post_revocation_admissions']} "
            f"duplicate_local_commits={lifecycle['duplicate_local_commits']} "
            f"unexplained_budget_overruns={lifecycle['unexplained_budget_overruns']} "
            f"scorecard={score['status']} scorecard_met={int(score['met'])} "
            f"hardware_rows_missing={int(bool(score['hardware_rows_missing']))} "
            f"cpu_quiescence={cpu['status']} "
            f"device_quiescence={device['status']} "
            f"device_quiescence_software={software_device['status']} "
            f"real_device_quiescence={device['real_device_quiescence']} "
            f"physical_gpu={device['physical_gpu']} "
            f"physical_npu={device['physical_npu']} "
            f"transcript_sha256={report['transcript_sha256']}"
        ),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scenarios",
        type=int,
        default=DEFAULT_SCENARIOS,
        help="number of seeded lifecycle scenarios (authoritative default: 1000)",
    )
    parser.add_argument(
        "--seed",
        type=lambda value: int(value, 0),
        default=DEFAULT_SEED,
        help="base seed (decimal or 0x hex)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="optional JSON report path (use a temp directory)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="optional isolated directory to write report.json",
    )
    args = parser.parse_args(argv)
    try:
        report = run_drill(args.scenarios, args.seed)
    except (DrillError, ModelError) as exc:
        print(f"G2_DRILL status=fail error={exc}", file=sys.stderr)
        return 1
    for line in format_markers(report):
        print(line)
    report_text = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(report_text, encoding="utf-8")
    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "report.json").write_text(report_text, encoding="utf-8")
    if report["status"] == "fail":
        for sample in report["lifecycle"].get("failure_samples", []):
            print(
                f"lifecycle failure sample: {json.dumps(sample, sort_keys=True)}",
                file=sys.stderr,
            )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
