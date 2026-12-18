"""Deterministic software integration models for the AuxOS Release 2 G2 gate.

Everything in this module is an offline Python stdlib model. It mirrors the contracts of
``services/agents``, ``services/accounting``, ``services/effects``, ``services/evidence``,
``drivers/gpu``, ``drivers/npu``, ``ui/generated``, and the shell task inspector, but it is
not production code and does not qualify physical hardware.

Labels used throughout:

* ``software_integration_harness`` - the lifecycle and stop-test models.
* ``simulated_fixture_model`` - device queues, counters, resets, and thermal/energy values.
* ``blocked`` / ``unknown`` - real GPU/NPU device quiescence; no qualified physical device is
  attached in this environment.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
from typing import Any

MASK64 = (1 << 64) - 1

# Rights used by the software agent model (mirrors auxos-kernel-caps and services/agents).
READ = 1 << 0
WRITE = 1 << 1
EXECUTE = 1 << 2
DERIVE = 1 << 3
SIGNAL = 1 << 4
MANAGE = 1 << 5
REVOKE = 1 << 6
ALL_RIGHTS = READ | WRITE | EXECUTE | DERIVE | SIGNAL | MANAGE | REVOKE

MAX_AGENT_DEPTH = 4
MAX_GROUP_AGENTS = 8
MAX_INBOX = 4
MAX_QUEUE_DEPTH = 4
MAX_DEVICE_PAYLOAD_BYTES = 64
EVIDENCE_ANCHOR_INTERVAL = 4
EVIDENCE_KEY = b"auxos-g2-software-evidence-test-key-v1"
EVIDENCE_RECORD_DOMAIN = b"auxos.g2.evidence.record.v1\0"
EVIDENCE_CHECKPOINT_DOMAIN = b"auxos.g2.evidence.checkpoint.v1\0"

PROTECTED_APPROVAL_RECT = {"x": 0, "y": 320, "width": 640, "height": 80}
PROTECTED_APPROVAL_ACTION = "approve_release"


class ModelError(Exception):
    """Structured fail-closed error from the software integration model."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code
        self.detail = detail


class SplitMix64:
    """Small deterministic PRNG independent of Python's ``random`` implementation."""

    def __init__(self, seed: int) -> None:
        self.state = seed & MASK64

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
        return (value ^ (value >> 31)) & MASK64

    def below(self, bound: int) -> int:
        if bound <= 0:
            raise ValueError("bound must be positive")
        return self.next_u64() % bound

    def shuffle(self, values: list[Any]) -> None:
        for index in range(len(values) - 1, 0, -1):
            swap = self.below(index + 1)
            values[index], values[swap] = values[swap], values[index]


def canonical_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def mix_seed(seed: int, index: int) -> int:
    prng = SplitMix64(seed ^ ((index + 1) * 0xD1B54A32D192ED03))
    return prng.next_u64()


@dataclass
class Amounts:
    cpu: int = 0
    memory: int = 0
    pinned: int = 0
    device_cycles: int = 0
    transfer_bytes: int = 0

    def fits_within(self, other: Amounts) -> bool:
        return (
            self.cpu <= other.cpu
            and self.memory <= other.memory
            and self.pinned <= other.pinned
            and self.device_cycles <= other.device_cycles
            and self.transfer_bytes <= other.transfer_bytes
        )

    def add(self, other: Amounts) -> None:
        self.cpu += other.cpu
        self.memory += other.memory
        self.pinned += other.pinned
        self.device_cycles += other.device_cycles
        self.transfer_bytes += other.transfer_bytes

    def copy(self) -> Amounts:
        return Amounts(
            cpu=self.cpu,
            memory=self.memory,
            pinned=self.pinned,
            device_cycles=self.device_cycles,
            transfer_bytes=self.transfer_bytes,
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "cpu": self.cpu,
            "memory": self.memory,
            "pinned": self.pinned,
            "device_cycles": self.device_cycles,
            "transfer_bytes": self.transfer_bytes,
        }


@dataclass
class LedgerTask:
    id: int
    parent: int | None
    limits: Amounts
    memory: int = 0
    pinned: int = 0
    cpu: int = 0
    device_cycles: int = 0
    transfer_bytes: int = 0
    reserved_device: int = 0
    reserved_transfer: int = 0

    def used(self) -> Amounts:
        return Amounts(
            cpu=self.cpu,
            memory=self.memory,
            pinned=self.pinned,
            device_cycles=self.device_cycles + self.reserved_device,
            transfer_bytes=self.transfer_bytes + self.reserved_transfer,
        )

    def charges(self) -> Amounts:
        return Amounts(
            cpu=self.cpu,
            memory=0,
            pinned=0,
            device_cycles=self.device_cycles,
            transfer_bytes=self.transfer_bytes,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "parent": self.parent,
            "limits": self.limits.to_dict(),
            "memory": self.memory,
            "pinned": self.pinned,
            "cpu": self.cpu,
            "device_cycles": self.device_cycles,
            "transfer_bytes": self.transfer_bytes,
            "reserved_device": self.reserved_device,
            "reserved_transfer": self.reserved_transfer,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> LedgerTask:
        return cls(
            id=raw["id"],
            parent=raw["parent"],
            limits=Amounts(**raw["limits"]),
            memory=raw["memory"],
            pinned=raw["pinned"],
            cpu=raw["cpu"],
            device_cycles=raw["device_cycles"],
            transfer_bytes=raw["transfer_bytes"],
            reserved_device=raw["reserved_device"],
            reserved_transfer=raw["reserved_transfer"],
        )


@dataclass
class DeviceReservation:
    id: int
    task: int
    cycles: int
    transfer: int


class BudgetLedger:
    """Task-tree accounting with atomic ancestor checks and a protected recovery reserve.

    It extends the software task-tree shape with device cycle/transfer counters so the
    lifecycle and stop-test paths reconcile device charges against the same tree. This is
    a model over ``services/accounting`` semantics, not a replacement for it.
    """

    def __init__(self, total_limits: Amounts, recovery: Amounts) -> None:
        for name in ("cpu", "memory", "pinned", "device_cycles", "transfer_bytes"):
            if getattr(recovery, name) >= getattr(total_limits, name):
                raise ModelError("InvalidBudget", f"recovery {name} leaves no work budget")
        self.total_limits = total_limits.copy()
        self.recovery = recovery.copy()
        self.tasks: dict[int, LedgerTask] = {
            0: LedgerTask(id=0, parent=None, limits=total_limits.copy())
        }
        self.next_task_id = 1
        self.reservations: dict[int, DeviceReservation] = {}
        self.next_reservation_id = 1

    def _root_usable(self) -> Amounts:
        return Amounts(
            cpu=self.total_limits.cpu - self.recovery.cpu,
            memory=self.total_limits.memory - self.recovery.memory,
            pinned=self.total_limits.pinned - self.recovery.pinned,
            device_cycles=self.total_limits.device_cycles - self.recovery.device_cycles,
            transfer_bytes=self.total_limits.transfer_bytes - self.recovery.transfer_bytes,
        )

    def _ancestors(self, task_id: int) -> list[int]:
        chain: list[int] = []
        cursor: int | None = task_id
        while cursor is not None:
            if cursor not in self.tasks:
                raise ModelError("InvalidTask", f"inactive task {cursor}")
            chain.append(cursor)
            cursor = self.tasks[cursor].parent
        return chain

    def _subtree_ids(self, task_id: int) -> list[int]:
        if task_id not in self.tasks:
            raise ModelError("InvalidTask", f"inactive task {task_id}")
        return [
            candidate
            for candidate in self.tasks
            if task_id in self._ancestors(candidate)
        ]

    def _check_delta(self, task_id: int, delta: Amounts) -> None:
        for ancestor_id in self._ancestors(task_id):
            ancestor = self.tasks[ancestor_id]
            totals = Amounts()
            for candidate in self.tasks:
                if ancestor_id in self._ancestors(candidate):
                    totals.add(self.tasks[candidate].used())
            candidate_total = Amounts(
                cpu=totals.cpu + delta.cpu,
                memory=totals.memory + delta.memory,
                pinned=totals.pinned + delta.pinned,
                device_cycles=totals.device_cycles + delta.device_cycles,
                transfer_bytes=totals.transfer_bytes + delta.transfer_bytes,
            )
            if ancestor_id == 0:
                if not candidate_total.fits_within(self._root_usable()):
                    raise ModelError("BudgetExceeded", "root work budget or recovery reserve")
                continue
            if not candidate_total.fits_within(ancestor.limits):
                raise ModelError("BudgetExceeded", f"task {ancestor_id} limit exceeded")

    def spawn_task(self, parent: int, limits: Amounts) -> int:
        if parent not in self.tasks:
            raise ModelError("InvalidTask", f"inactive parent {parent}")
        if not limits.fits_within(self.tasks[parent].limits):
            raise ModelError("BudgetExceeded", "child limits exceed parent limits")
        task_id = self.next_task_id
        self.next_task_id += 1
        self.tasks[task_id] = LedgerTask(id=task_id, parent=parent, limits=limits.copy())
        return task_id

    def allocate_memory(self, task_id: int, bytes_count: int) -> None:
        if bytes_count <= 0:
            raise ModelError("InvalidAmount")
        self._check_delta(task_id, Amounts(memory=bytes_count))
        self.tasks[task_id].memory += bytes_count

    def free_memory(self, task_id: int, bytes_count: int) -> None:
        task = self.tasks.get(task_id)
        if task is None:
            raise ModelError("InvalidTask")
        if bytes_count <= 0 or bytes_count > task.memory:
            raise ModelError("Underflow")
        task.memory -= bytes_count

    def allocate_pinned(self, task_id: int, bytes_count: int) -> None:
        if bytes_count <= 0:
            raise ModelError("InvalidAmount")
        self._check_delta(task_id, Amounts(pinned=bytes_count))
        self.tasks[task_id].pinned += bytes_count

    def free_pinned(self, task_id: int, bytes_count: int) -> None:
        task = self.tasks.get(task_id)
        if task is None:
            raise ModelError("InvalidTask")
        if bytes_count <= 0 or bytes_count > task.pinned:
            raise ModelError("Underflow")
        task.pinned -= bytes_count

    def charge_cpu(self, task_id: int, ticks: int) -> None:
        if ticks <= 0:
            raise ModelError("InvalidAmount")
        self._check_delta(task_id, Amounts(cpu=ticks))
        self.tasks[task_id].cpu += ticks

    def reserve_device(self, task_id: int, cycles: int, transfer: int) -> int:
        if cycles <= 0 or transfer <= 0:
            raise ModelError("InvalidAmount")
        self._check_delta(
            task_id, Amounts(device_cycles=cycles, transfer_bytes=transfer)
        )
        reservation_id = self.next_reservation_id
        self.next_reservation_id += 1
        self.tasks[task_id].reserved_device += cycles
        self.tasks[task_id].reserved_transfer += transfer
        self.reservations[reservation_id] = DeviceReservation(
            id=reservation_id, task=task_id, cycles=cycles, transfer=transfer
        )
        return reservation_id

    def consume_device_reservation(self, reservation_id: int) -> DeviceReservation:
        reservation = self.reservations.pop(reservation_id, None)
        if reservation is None:
            raise ModelError("UnknownReservation")
        task = self.tasks.get(reservation.task)
        if task is None:
            raise ModelError("InvalidTask")
        task.reserved_device -= reservation.cycles
        task.reserved_transfer -= reservation.transfer
        task.device_cycles += reservation.cycles
        task.transfer_bytes += reservation.transfer
        return reservation

    def release_device_reservation(self, reservation_id: int) -> None:
        reservation = self.reservations.pop(reservation_id, None)
        if reservation is None:
            raise ModelError("UnknownReservation")
        task = self.tasks.get(reservation.task)
        if task is None:
            raise ModelError("InvalidTask")
        task.reserved_device -= reservation.cycles
        task.reserved_transfer -= reservation.transfer

    def fail_task(self, task_id: int) -> dict[str, int]:
        if task_id not in self.tasks:
            raise ModelError("UnknownTask")
        failed_ids = self._subtree_ids(task_id)
        failed_set = set(failed_ids)
        root_task = self.tasks[task_id]
        ancestor_id = root_task.parent
        while ancestor_id is not None and ancestor_id in failed_set:
            ancestor_id = self.tasks[ancestor_id].parent
        if ancestor_id is None:
            raise ModelError("InvalidTask", "cannot fail accounting root")
        charges = Amounts()
        reclaimed_memory = 0
        reclaimed_pinned = 0
        released_reservations = 0
        for failed in failed_ids:
            node = self.tasks[failed]
            charges.add(node.charges())
            reclaimed_memory += node.memory
            reclaimed_pinned += node.pinned
            released_reservations += node.reserved_device
        for reservation_id in list(self.reservations):
            if self.reservations[reservation_id].task in failed_set:
                del self.reservations[reservation_id]
        for failed in failed_ids:
            del self.tasks[failed]
        ancestor = self.tasks[ancestor_id]
        ancestor.cpu += charges.cpu
        ancestor.device_cycles += charges.device_cycles
        ancestor.transfer_bytes += charges.transfer_bytes
        return {
            "failed_tasks": len(failed_ids),
            "reclaimed_memory_bytes": reclaimed_memory,
            "reclaimed_pinned_bytes": reclaimed_pinned,
            "released_device_cycles": released_reservations,
            "transferred_cpu_ticks": charges.cpu,
            "transferred_device_cycles": charges.device_cycles,
            "transferred_transfer_bytes": charges.transfer_bytes,
        }

    def audit(
        self,
        expected_cpu: int,
        expected_device_cycles: int,
        expected_transfer_bytes: int,
    ) -> dict[str, Any]:
        active_tasks = len(self.tasks)
        total = Amounts()
        for node in self.tasks.values():
            total.add(node.used())
        allocations = sum(node.memory + node.pinned for node in self.tasks.values())
        reservations = Amounts(
            device_cycles=sum(node.reserved_device for node in self.tasks.values()),
            transfer_bytes=sum(node.reserved_transfer for node in self.tasks.values()),
        )
        root_total_cpu = sum(node.cpu for node in self.tasks.values())
        root_device = sum(node.device_cycles for node in self.tasks.values())
        root_transfer = sum(node.transfer_bytes for node in self.tasks.values())
        usable = self._root_usable()
        within_limits = total.fits_within(usable)
        balanced = (
            within_limits
            and root_total_cpu == expected_cpu
            and root_device == expected_device_cycles
            and root_transfer == expected_transfer_bytes
            and len(self.reservations) == 0
        )
        return {
            "active_tasks": active_tasks,
            "balanced": balanced,
            "within_limits": within_limits,
            "recovery_preserved": within_limits,
            "expected_cpu_ticks": expected_cpu,
            "charged_cpu_ticks": root_total_cpu,
            "unexplained_cpu_ticks": abs(root_total_cpu - expected_cpu),
            "expected_device_cycles": expected_device_cycles,
            "charged_device_cycles": root_device,
            "unexplained_device_cycles": abs(root_device - expected_device_cycles),
            "expected_transfer_bytes": expected_transfer_bytes,
            "charged_transfer_bytes": root_transfer,
            "unexplained_transfer_bytes": abs(root_transfer - expected_transfer_bytes),
            "remaining_allocation_bytes": allocations,
            "remaining_memory_bytes": sum(node.memory for node in self.tasks.values()),
            "remaining_pinned_bytes": sum(node.pinned for node in self.tasks.values()),
            "outstanding_reserved_device_cycles": reservations.device_cycles,
            "outstanding_reserved_transfer_bytes": reservations.transfer_bytes,
            "outstanding_reservations": len(self.reservations),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_limits": self.total_limits.to_dict(),
            "recovery": self.recovery.to_dict(),
            "tasks": {str(key): value.to_dict() for key, value in self.tasks.items()},
            "next_task_id": self.next_task_id,
            "reservations": {
                str(key): {
                    "id": value.id,
                    "task": value.task,
                    "cycles": value.cycles,
                    "transfer": value.transfer,
                }
                for key, value in self.reservations.items()
            },
            "next_reservation_id": self.next_reservation_id,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BudgetLedger:
        ledger = cls(Amounts(**raw["total_limits"]), Amounts(**raw["recovery"]))
        ledger.tasks = {
            int(key): LedgerTask.from_dict(value) for key, value in raw["tasks"].items()
        }
        ledger.next_task_id = raw["next_task_id"]
        ledger.reservations = {
            int(key): DeviceReservation(**value)
            for key, value in raw["reservations"].items()
        }
        ledger.next_reservation_id = raw["next_reservation_id"]
        return ledger


@dataclass(frozen=True)
class Lease:
    agent: int
    generation: int
    token: int
    epoch: int


@dataclass
class Agent:
    id: int
    group: int
    parent: int | None
    depth: int
    task: int
    generation: int
    state: str
    rights: int
    caps: dict[int, int]
    inbox: list[dict[str, Any]]
    branch_id: int
    active_token: int | None = None
    checkpoint: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "group": self.group,
            "parent": self.parent,
            "depth": self.depth,
            "task": self.task,
            "generation": self.generation,
            "state": self.state,
            "inbox": [dict(item) for item in self.inbox],
            "branch_id": self.branch_id,
            "checkpoint": self.checkpoint,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Agent:
        return cls(
            id=raw["id"],
            group=raw["group"],
            parent=raw["parent"],
            depth=raw["depth"],
            task=raw["task"],
            generation=raw["generation"],
            state=raw["state"],
            rights=0,
            caps={},
            inbox=[dict(item) for item in raw["inbox"]],
            branch_id=raw["branch_id"],
            checkpoint=raw["checkpoint"],
            active_token=None,
        )


@dataclass
class Group:
    id: int
    closed: bool
    max_agents: int
    queue_capacity: int
    rights_ceiling: int
    caps_ceiling: dict[int, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "closed": self.closed,
            "max_agents": self.max_agents,
            "queue_capacity": self.queue_capacity,
            "rights_ceiling": self.rights_ceiling,
            "caps_ceiling": {
                str(key): value for key, value in self.caps_ceiling.items()
            },
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Group:
        return cls(
            id=raw["id"],
            closed=raw["closed"],
            max_agents=raw["max_agents"],
            queue_capacity=raw["queue_capacity"],
            rights_ceiling=raw["rights_ceiling"],
            caps_ceiling={
                int(key): value for key, value in raw["caps_ceiling"].items()
            },
        )


@dataclass
class OutputRecord:
    id: int
    key: int
    digest: str
    agent: int
    generation: int
    epoch: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "key": self.key,
            "digest": self.digest,
            "agent": self.agent,
            "generation": self.generation,
            "epoch": self.epoch,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> OutputRecord:
        return cls(**raw)


def _require_subset(child: int, parent: int, code: str) -> None:
    if child & ~parent:
        raise ModelError(code)


def _require_caps_subset(
    caps: dict[int, int],
    ceiling: dict[int, int],
    code: str,
    allowed: dict[int, int] | None = None,
) -> None:
    for cap, rights in caps.items():
        if cap not in ceiling or rights & ~ceiling[cap]:
            raise ModelError(code, f"cap {cap}")
        if allowed is not None and (
            cap not in allowed or rights & ~allowed[cap]
        ):
            raise ModelError(code, f"cap {cap} exceeds parent")


class AgentTeamService:
    """Software model of ``services/agents`` integrated with accounting and effects.

    The model keeps generation/epoch/token leases, attenuated delegation, bounded typed
    handoffs, checkpoints with restart/reauthorization, durable reboot recovery, an
    exactly-once local output/commit journal, cascading stop controls, and accounting
    reconciliation. Checkpoints and reboot snapshots never serialize live tokens or
    authority; restored agents are interrupted until explicitly reauthorized.
    """

    def __init__(self, total_limits: Amounts, recovery: Amounts) -> None:
        self.epoch = 1
        self.ledger = BudgetLedger(total_limits, recovery)
        self.groups: dict[int, Group] = {}
        self.agents: dict[int, Agent] = {}
        self.active_tokens: dict[int, dict[str, int]] = {}
        self.revoked_tokens: set[int] = set()
        self.active_branches: set[int] = set()
        self.revoked_branches: set[int] = set()
        self.outputs: dict[int, OutputRecord] = {}
        self.checkpoints: dict[int, dict[str, Any]] = {}
        self.stats: dict[str, int] = {
            "handoffs_sent": 0,
            "handoffs_received": 0,
            "backpressure_events": 0,
            "dropped_handoffs": 0,
            "tokens_revoked": 0,
            "reauthorizations": 0,
            "outputs_committed": 0,
            "cpu_ticks_charged": 0,
            "device_cycles_charged": 0,
            "transfer_bytes_charged": 0,
            "restarts": 0,
            "reboots": 0,
            "stops": 0,
            "revocations": 0,
            "checkpoints": 0,
        }
        self.next_group_id = 1
        self.next_agent_id = 1
        self.next_token_id = 1
        self.next_branch_id = 1
        self.next_handoff_id = 1
        self.next_output_id = 1
        self.next_checkpoint_id = 1

    def _new_branch(self) -> int:
        branch_id = self.next_branch_id
        self.next_branch_id += 1
        self.active_branches.add(branch_id)
        return branch_id

    def _issue_token(self, agent: Agent) -> int:
        token_id = self.next_token_id
        self.next_token_id += 1
        self.active_tokens[token_id] = {
            "agent": agent.id,
            "generation": agent.generation,
            "epoch": self.epoch,
        }
        agent.active_token = token_id
        return token_id

    def _lease_for(self, agent: Agent) -> Lease:
        if agent.active_token is None:
            raise ModelError("AgentNotRunning")
        return Lease(
            agent=agent.id,
            generation=agent.generation,
            token=agent.active_token,
            epoch=self.epoch,
        )

    def create_group(
        self,
        rights_ceiling: int,
        max_agents: int,
        queue_capacity: int,
        caps_ceiling: dict[int, int],
    ) -> int:
        if rights_ceiling == 0 or max_agents <= 0 or max_agents > MAX_GROUP_AGENTS:
            raise ModelError("InvalidConfiguration")
        if queue_capacity <= 0 or queue_capacity > MAX_INBOX:
            raise ModelError("InvalidConfiguration")
        _require_caps_subset(caps_ceiling, caps_ceiling, "CapabilityEscalation")
        _require_subset(rights_ceiling, ALL_RIGHTS, "RightsEscalation")
        group_id = self.next_group_id
        self.next_group_id += 1
        self.groups[group_id] = Group(
            id=group_id,
            closed=False,
            max_agents=max_agents,
            queue_capacity=queue_capacity,
            rights_ceiling=rights_ceiling,
            caps_ceiling=dict(caps_ceiling),
        )
        return group_id

    def _group_members(self, group_id: int) -> int:
        return sum(1 for agent in self.agents.values() if agent.group == group_id)

    def spawn_root_agent(
        self,
        group_id: int,
        limits: Amounts,
        rights: int,
        caps: dict[int, int],
    ) -> Lease:
        group = self.groups.get(group_id)
        if group is None:
            raise ModelError("GroupNotFound")
        if group.closed:
            raise ModelError("GroupClosed")
        if self._group_members(group_id) >= group.max_agents:
            raise ModelError("GroupFull")
        if rights == 0:
            raise ModelError("MissingRight")
        _require_subset(rights, group.rights_ceiling, "RightsEscalation")
        _require_caps_subset(caps, group.caps_ceiling, "CapabilityEscalation")
        task_id = self.ledger.spawn_task(0, limits)
        agent_id = self.next_agent_id
        self.next_agent_id += 1
        agent = Agent(
            id=agent_id,
            group=group_id,
            parent=None,
            depth=0,
            task=task_id,
            generation=1,
            state="running",
            rights=rights,
            caps=dict(caps),
            inbox=[],
            branch_id=self._new_branch(),
        )
        self._issue_token(agent)
        self.agents[agent_id] = agent
        return self._lease_for(agent)

    def spawn_child_agent(
        self,
        parent_lease: Lease,
        limits: Amounts,
        rights: int,
        caps: dict[int, int],
    ) -> Lease:
        parent = self._authorize(parent_lease, DERIVE)
        group = self.groups[parent.group]
        if group.closed:
            raise ModelError("GroupClosed")
        if self._group_members(parent.group) >= group.max_agents:
            raise ModelError("GroupFull")
        if parent.depth + 1 > MAX_AGENT_DEPTH:
            raise ModelError("MaxDepthExceeded")
        _require_subset(rights, parent.rights, "RightsEscalation")
        _require_subset(rights, group.rights_ceiling, "RightsEscalation")
        _require_caps_subset(caps, group.caps_ceiling, "CapabilityEscalation", parent.caps)
        task_id = self.ledger.spawn_task(parent.task, limits)
        agent_id = self.next_agent_id
        self.next_agent_id += 1
        agent = Agent(
            id=agent_id,
            group=parent.group,
            parent=parent.id,
            depth=parent.depth + 1,
            task=task_id,
            generation=1,
            state="running",
            rights=rights,
            caps=dict(caps),
            inbox=[],
            branch_id=self._new_branch(),
        )
        self._issue_token(agent)
        self.agents[agent_id] = agent
        return self._lease_for(agent)

    def _authorize(self, lease: Lease, required_right: int | None = None) -> Agent:
        if lease.epoch != self.epoch:
            raise ModelError("StaleEpoch")
        token = self.active_tokens.get(lease.token)
        if token is None:
            raise ModelError("AuthorityRevoked")
        agent = self.agents.get(lease.agent)
        if agent is None:
            raise ModelError("AgentNotRunning")
        if (
            token["agent"] != lease.agent
            or token["generation"] != lease.generation
            or token["epoch"] != lease.epoch
            or lease.generation != agent.generation
        ):
            raise ModelError("StaleGeneration")
        if agent.state != "running" or agent.active_token != lease.token:
            raise ModelError("AgentNotRunning")
        if required_right is not None and not (agent.rights & required_right):
            raise ModelError("MissingRight")
        return agent

    def admit(self, lease: Lease, required_right: int) -> bool:
        self._authorize(lease, required_right)
        return True

    def admit_branch(self, branch_id: int) -> bool:
        if branch_id in self.revoked_branches:
            raise ModelError("BranchRevoked")
        if branch_id not in self.active_branches:
            raise ModelError("BranchClosed")
        return True

    def agent_view(self, agent_id: int) -> dict[str, Any] | None:
        agent = self.agents.get(agent_id)
        if agent is None:
            return None
        return {
            "id": agent.id,
            "group": agent.group,
            "parent": agent.parent,
            "depth": agent.depth,
            "task": agent.task,
            "generation": agent.generation,
            "state": agent.state,
            "rights": agent.rights,
            "caps": dict(agent.caps),
            "inbox_len": len(agent.inbox),
            "inbox_capacity": self.groups[agent.group].queue_capacity,
            "has_authority": agent.active_token is not None,
            "branch_id": agent.branch_id,
        }

    def is_descendant_or_self(self, candidate_id: int, ancestor_id: int) -> bool:
        cursor: int | None = candidate_id
        while cursor is not None:
            if cursor == ancestor_id:
                return True
            node = self.agents.get(cursor)
            if node is None:
                return False
            cursor = node.parent
        return False

    def checkpoint_agent(self, lease: Lease) -> dict[str, Any]:
        agent = self._authorize(lease)
        checkpoint = {
            "agent": agent.id,
            "generation": agent.generation,
            "epoch": self.epoch,
            "outputs_committed": len(self.outputs),
            "inbox_len": len(agent.inbox),
        }
        agent.checkpoint = checkpoint
        self.stats["checkpoints"] += 1
        return dict(checkpoint)

    def capture_checkpoint(self) -> int:
        if len(self.checkpoints) >= 8:
            raise ModelError("TooManyCheckpoints")
        checkpoint_id = self.next_checkpoint_id
        self.next_checkpoint_id += 1
        self.checkpoints[checkpoint_id] = self._durable_state()
        self.stats["checkpoints"] += 1
        return checkpoint_id

    def _replace_state(self, state: dict[str, Any]) -> None:
        self.ledger = BudgetLedger.from_dict(state["ledger"])
        self.groups = {
            int(key): Group.from_dict(value) for key, value in state["groups"].items()
        }
        self.agents = {
            int(key): Agent.from_dict(value) for key, value in state["agents"].items()
        }
        self.outputs = {
            int(key): OutputRecord.from_dict(value)
            for key, value in state["outputs"].items()
        }
        self.revoked_branches = {int(value) for value in state["revoked_branches"]}
        self.revoked_tokens = {int(value) for value in state["revoked_tokens"]}
        self.stats = {key: int(value) for key, value in state["stats"].items()}
        self.epoch = state["epoch"]
        self.next_group_id = state["next_group_id"]
        self.next_agent_id = state["next_agent_id"]
        self.next_token_id = state["next_token_id"]
        self.next_branch_id = state["next_branch_id"]
        self.next_handoff_id = state["next_handoff_id"]
        self.next_output_id = state["next_output_id"]
        self.next_checkpoint_id = state["next_checkpoint_id"]
        self.active_tokens = {}
        self.active_branches = set()
        self.checkpoints = {}

    def restart_from_checkpoint(self, checkpoint_id: int) -> dict[str, Any]:
        saved = self.checkpoints.pop(checkpoint_id, None)
        if saved is None:
            raise ModelError("CheckpointNotFound")
        current_tokens = set(self.active_tokens)
        previous_epoch = self.epoch
        base_epoch = max(previous_epoch, saved["epoch"])
        preserved_counters = {
            name: getattr(self, name)
            for name in (
                "next_group_id",
                "next_agent_id",
                "next_token_id",
                "next_branch_id",
                "next_handoff_id",
                "next_output_id",
                "next_checkpoint_id",
            )
        }
        self._replace_state(saved)
        for name, value in preserved_counters.items():
            setattr(self, name, max(getattr(self, name), value))
        self.revoked_tokens.update(current_tokens)
        self.epoch = base_epoch + 1
        interrupted = 0
        for agent in self.agents.values():
            if agent.state == "running":
                interrupted += 1
            agent.state = "interrupted"
            agent.rights = 0
            agent.caps = {}
            agent.active_token = None
        self.active_tokens = {}
        self.active_branches = set()
        self.checkpoints = {}
        self.stats["restarts"] += 1
        return {
            "checkpoint": checkpoint_id,
            "previous_epoch": previous_epoch,
            "epoch": self.epoch,
            "interrupted_agents": interrupted,
            "revoked_tokens": len(current_tokens),
            "preserved_outputs": len(self.outputs),
            "pending_handoffs": sum(len(agent.inbox) for agent in self.agents.values()),
            "ledger_reconciled": self.accounting_audit()["balanced"],
        }

    def _durable_state(self) -> dict[str, Any]:
        return {
            "epoch": self.epoch,
            "ledger": self.ledger.to_dict(),
            "groups": {
                str(key): value.to_dict() for key, value in self.groups.items()
            },
            "agents": {
                str(key): value.to_dict() for key, value in self.agents.items()
            },
            "outputs": {
                str(key): value.to_dict() for key, value in self.outputs.items()
            },
            "revoked_tokens": sorted(self.revoked_tokens | set(self.active_tokens)),
            "revoked_branches": sorted(self.revoked_branches),
            "stats": dict(self.stats),
            "next_group_id": self.next_group_id,
            "next_agent_id": self.next_agent_id,
            "next_token_id": self.next_token_id,
            "next_branch_id": self.next_branch_id,
            "next_handoff_id": self.next_handoff_id,
            "next_output_id": self.next_output_id,
            "next_checkpoint_id": self.next_checkpoint_id,
        }

    def to_durable_bytes(self) -> bytes:
        return canonical_bytes(self._durable_state())

    @classmethod
    def from_durable_bytes(cls, data: bytes) -> AgentTeamService:
        state = json.loads(data.decode("utf-8"))
        service = object.__new__(cls)
        service._replace_state(state)
        service.epoch = state["epoch"] + 1
        for agent in service.agents.values():
            agent.state = "interrupted"
            agent.rights = 0
            agent.caps = {}
            agent.active_token = None
        service.active_tokens = {}
        service.active_branches = set()
        service.stats["reboots"] += 1
        service.stats["restarts"] += 1
        service.checkpoints = {}
        return service

    def reboot_machine(self) -> AgentTeamService:
        return AgentTeamService.from_durable_bytes(self.to_durable_bytes())

    def reauthorize_root(
        self, agent_id: int, rights: int, caps: dict[int, int]
    ) -> Lease:
        agent = self.agents.get(agent_id)
        if agent is None:
            raise ModelError("UnknownAgent")
        if agent.parent is not None:
            raise ModelError("NotAncestor")
        if agent.state != "interrupted":
            raise ModelError("AgentNotInterrupted")
        group = self.groups.get(agent.group)
        if group is None:
            raise ModelError("GroupNotFound")
        if group.closed:
            raise ModelError("GroupClosed")
        _require_subset(rights, group.rights_ceiling, "RightsEscalation")
        _require_caps_subset(caps, group.caps_ceiling, "CapabilityEscalation")
        agent.generation += 1
        agent.rights = rights
        agent.caps = dict(caps)
        agent.state = "running"
        agent.branch_id = self._new_branch()
        self._issue_token(agent)
        self.stats["reauthorizations"] += 1
        return self._lease_for(agent)

    def reauthorize_child(
        self,
        parent_lease: Lease,
        child_id: int,
        rights: int,
        caps: dict[int, int],
    ) -> Lease:
        parent = self._authorize(parent_lease, DERIVE)
        child = self.agents.get(child_id)
        if child is None:
            raise ModelError("UnknownAgent")
        if child.parent != parent.id:
            raise ModelError("NotAncestor")
        if child.state != "interrupted":
            raise ModelError("AgentNotInterrupted")
        group = self.groups.get(child.group)
        if group is None:
            raise ModelError("GroupNotFound")
        if group.closed:
            raise ModelError("GroupClosed")
        _require_subset(rights, parent.rights, "RightsEscalation")
        _require_subset(rights, group.rights_ceiling, "RightsEscalation")
        _require_caps_subset(caps, group.caps_ceiling, "CapabilityEscalation")
        _require_caps_subset(caps, parent.caps, "CapabilityEscalation")
        child.generation += 1
        child.rights = rights
        child.caps = dict(caps)
        child.state = "running"
        child.branch_id = self._new_branch()
        self._issue_token(child)
        self.stats["reauthorizations"] += 1
        return self._lease_for(child)

    def revoke_parent_authority(self, parent_id: int) -> dict[str, Any]:
        parent = self.agents.get(parent_id)
        if parent is None:
            raise ModelError("UnknownAgent")
        subtree = [
            agent
            for agent in self.agents.values()
            if self.is_descendant_or_self(agent.id, parent_id)
        ]
        revoked_tokens = 0
        revoked_branches = []
        for agent in subtree:
            if agent.active_token is not None:
                self.active_tokens.pop(agent.active_token, None)
                self.revoked_tokens.add(agent.active_token)
                agent.active_token = None
                revoked_tokens += 1
            self.active_branches.discard(agent.branch_id)
            self.revoked_branches.add(agent.branch_id)
            revoked_branches.append(agent.branch_id)
            agent.state = "interrupted"
            agent.rights = 0
            agent.caps = {}
        stopped_ids = {agent.id for agent in subtree}
        dropped = self._purge_handoffs(stopped_ids)
        self.stats["tokens_revoked"] += revoked_tokens
        self.stats["dropped_handoffs"] += dropped
        self.stats["revocations"] += 1
        self.checkpoints = {}
        return {
            "revoked_agents": len(subtree),
            "revoked_tokens": revoked_tokens,
            "revoked_branches": revoked_branches,
            "dropped_handoffs": dropped,
        }

    def _purge_handoffs(self, stopped_ids: set[int]) -> int:
        dropped = 0
        for agent in self.agents.values():
            kept = [
                handoff
                for handoff in agent.inbox
                if handoff["from"] not in stopped_ids and handoff["to"] not in stopped_ids
            ]
            dropped += len(agent.inbox) - len(kept)
            agent.inbox = kept
        return dropped

    def send_handoff(
        self, sender_lease: Lease, target_id: int, body: dict[str, Any]
    ) -> int:
        sender = self._authorize(sender_lease, WRITE)
        if target_id == sender.id:
            raise ModelError("InvalidTarget")
        target = self.agents.get(target_id)
        if target is None:
            raise ModelError("UnknownAgent")
        if target.group != sender.group:
            raise ModelError("InvalidTarget")
        if target.state != "running":
            raise ModelError("AgentNotRunning")
        capacity = self.groups[target.group].queue_capacity
        if len(target.inbox) >= capacity:
            self.stats["backpressure_events"] += 1
            raise ModelError("QueueFull")
        handoff_id = self.next_handoff_id
        self.next_handoff_id += 1
        target.inbox.append(
            {
                "id": handoff_id,
                "from": sender.id,
                "to": target_id,
                "from_generation": sender.generation,
                "body": body,
            }
        )
        self.stats["handoffs_sent"] += 1
        return handoff_id

    def receive_handoff(self, receiver_lease: Lease) -> dict[str, Any]:
        receiver = self._authorize(receiver_lease, READ)
        if not receiver.inbox:
            raise ModelError("QueueEmpty")
        handoff = receiver.inbox.pop(0)
        self.stats["handoffs_received"] += 1
        return handoff

    def commit_output(self, lease: Lease, key: int, digest: str) -> OutputRecord:
        agent = self._authorize(lease, WRITE)
        if key in self.outputs:
            raise ModelError("DuplicateOutput")
        output_id = self.next_output_id
        self.next_output_id += 1
        record = OutputRecord(
            id=output_id,
            key=key,
            digest=digest,
            agent=agent.id,
            generation=agent.generation,
            epoch=self.epoch,
        )
        self.outputs[key] = record
        self.stats["outputs_committed"] += 1
        return record

    def output_view(self, key: int) -> OutputRecord | None:
        return self.outputs.get(key)

    def allocate_memory(self, lease: Lease, bytes_count: int) -> None:
        agent = self._authorize(lease, WRITE)
        self.ledger.allocate_memory(agent.task, bytes_count)

    def free_memory(self, lease: Lease, bytes_count: int) -> None:
        agent = self._authorize(lease, WRITE)
        self.ledger.free_memory(agent.task, bytes_count)

    def allocate_pinned(self, lease: Lease, bytes_count: int) -> None:
        agent = self._authorize(lease, WRITE)
        self.ledger.allocate_pinned(agent.task, bytes_count)

    def free_pinned(self, lease: Lease, bytes_count: int) -> None:
        agent = self._authorize(lease, WRITE)
        self.ledger.free_pinned(agent.task, bytes_count)

    def charge_cpu(self, lease: Lease, ticks: int) -> int:
        agent = self._authorize(lease, EXECUTE)
        self.ledger.charge_cpu(agent.task, ticks)
        self.stats["cpu_ticks_charged"] += ticks
        return ticks

    def reserve_device(
        self, lease: Lease, cycles: int, transfer_bytes: int
    ) -> int:
        agent = self._authorize(lease, EXECUTE)
        return self.ledger.reserve_device(agent.task, cycles, transfer_bytes)

    def consume_device_reservation(self, reservation_id: int) -> dict[str, int]:
        reservation = self.ledger.consume_device_reservation(reservation_id)
        self.stats["device_cycles_charged"] += reservation.cycles
        self.stats["transfer_bytes_charged"] += reservation.transfer
        return {"cycles": reservation.cycles, "transfer_bytes": reservation.transfer}

    def release_device_reservation(self, reservation_id: int) -> None:
        self.ledger.release_device_reservation(reservation_id)

    def _stop_subtree(self, target_id: int, reason: str) -> dict[str, Any]:
        target = self.agents.get(target_id)
        if target is None:
            raise ModelError("UnknownAgent")
        stopped_agents = [
            agent
            for agent in self.agents.values()
            if self.is_descendant_or_self(agent.id, target_id)
        ]
        stopped_ids = {agent.id for agent in stopped_agents}
        accounting = self.ledger.fail_task(target.task)
        revoked = 0
        for agent in stopped_agents:
            if agent.active_token is not None:
                self.active_tokens.pop(agent.active_token, None)
                self.revoked_tokens.add(agent.active_token)
                agent.active_token = None
                revoked += 1
            self.active_branches.discard(agent.branch_id)
            self.revoked_branches.add(agent.branch_id)
        dropped = self._purge_handoffs(stopped_ids)
        for agent_id in stopped_ids:
            del self.agents[agent_id]
        self.stats["tokens_revoked"] += revoked
        self.stats["dropped_handoffs"] += dropped
        self.stats["stops"] += 1
        self.checkpoints = {}
        return {
            "stopped_agents": len(stopped_agents),
            "revoked_tokens": revoked,
            "dropped_handoffs": dropped,
            "reason": reason,
            "accounting": accounting,
        }

    def stop_agent(self, caller_lease: Lease, target_id: int, reason: str) -> dict[str, Any]:
        caller = self._authorize(caller_lease)
        if caller.id != target_id:
            if not (caller.rights & SIGNAL):
                raise ModelError("MissingRight")
            if not self.is_descendant_or_self(target_id, caller.id):
                raise ModelError("NotAncestor")
        return self._stop_subtree(target_id, reason)

    def stop_agent_as_root(self, target_id: int, reason: str) -> dict[str, Any]:
        return self._stop_subtree(target_id, reason)

    def stop_group(self, group_id: int, reason: str) -> dict[str, Any]:
        group = self.groups.get(group_id)
        if group is None:
            raise ModelError("GroupNotFound")
        if group.closed:
            raise ModelError("GroupClosed")
        group.closed = True
        members = [agent for agent in self.agents.values() if agent.group == group_id]
        top_tasks = [
            agent.task
            for agent in members
            if agent.parent is None or agent.parent not in self.agents
        ]
        accountings = [self.ledger.fail_task(task_id) for task_id in top_tasks]
        stopped_ids = {agent.id for agent in members}
        revoked = 0
        for agent in members:
            if agent.active_token is not None:
                self.active_tokens.pop(agent.active_token, None)
                self.revoked_tokens.add(agent.active_token)
                agent.active_token = None
                revoked += 1
            self.active_branches.discard(agent.branch_id)
            self.revoked_branches.add(agent.branch_id)
        dropped = self._purge_handoffs(stopped_ids)
        for agent_id in stopped_ids:
            del self.agents[agent_id]
        self.stats["tokens_revoked"] += revoked
        self.stats["dropped_handoffs"] += dropped
        self.stats["stops"] += 1
        self.checkpoints = {}
        return {
            "stopped_agents": len(members),
            "revoked_tokens": revoked,
            "dropped_handoffs": dropped,
            "reason": reason,
            "accounting": accountings,
        }

    def task_resources(self, task_id: int) -> dict[str, int]:
        task = self.ledger.tasks[task_id]
        return {
            "memory": task.memory,
            "pinned": task.pinned,
            "cpu": task.cpu,
            "device_cycles": task.device_cycles,
            "transfer_bytes": task.transfer_bytes,
        }

    def accounting_audit(self) -> dict[str, Any]:
        audit = self.ledger.audit(
            expected_cpu=self.stats["cpu_ticks_charged"],
            expected_device_cycles=self.stats["device_cycles_charged"],
            expected_transfer_bytes=self.stats["transfer_bytes_charged"],
        )
        live_agents = len(self.agents)
        expected_tasks = live_agents + 1
        orphan_tasks = abs(audit["active_tasks"] - expected_tasks)
        audit["live_agents"] = live_agents
        audit["orphan_tasks"] = orphan_tasks
        audit["balanced"] = audit["balanced"] and orphan_tasks == 0
        audit["quiescent_clean"] = (
            audit["balanced"]
            and live_agents == 0
            and audit["active_tasks"] == 1
            and audit["remaining_allocation_bytes"] == 0
            and audit["outstanding_reservations"] == 0
            and audit["outstanding_reserved_device_cycles"] == 0
            and audit["outstanding_reserved_transfer_bytes"] == 0
        )
        return audit


class EvidenceLog:
    """Bounded software evidence chain with redaction and HMAC-anchored checkpoints."""

    def __init__(self, key: bytes = EVIDENCE_KEY) -> None:
        self.key = key
        self.records: list[dict[str, Any]] = []
        self.checkpoints: list[dict[str, Any]] = []
        self.last_hash = "0" * 64

    @staticmethod
    def _merkle_root(hashes: list[str]) -> str:
        if not hashes:
            return "0" * 64
        level = list(hashes)
        while len(level) > 1:
            next_level = []
            for index in range(0, len(level), 2):
                left = level[index]
                right = level[index + 1] if index + 1 < len(level) else left
                next_level.append(
                    sha256_hex(bytes.fromhex(left) + bytes.fromhex(right))
                )
            level = next_level
        return level[0]

    def _checkpoint(self, tick: int) -> None:
        count = len(self.records)
        if count == 0 or any(cp["count"] == count for cp in self.checkpoints):
            return
        root = self._merkle_root([record["record_hash"] for record in self.records])
        body = {
            "count": count,
            "head_hash": self.last_hash,
            "merkle_root": root,
            "tick": tick,
        }
        mac = hmac.new(
            self.key,
            EVIDENCE_CHECKPOINT_DOMAIN + canonical_bytes(body),
            hashlib.sha256,
        ).hexdigest()
        self.checkpoints.append({**body, "mac": mac})

    def _append_payload(
        self,
        event_type: str,
        scope: dict[str, Any],
        lineage: dict[str, Any],
        payload: dict[str, Any],
        tick: int,
        tick_redacted: bool = False,
    ) -> int:
        seq = len(self.records) + 1
        payload_digest = sha256_hex(canonical_bytes(payload))
        core = {
            "seq": seq,
            "tick": tick,
            "scope": scope,
            "lineage": lineage,
            "event_type": event_type,
            "payload_digest": payload_digest,
            "prev_hash": self.last_hash,
        }
        record_hash = sha256_hex(EVIDENCE_RECORD_DOMAIN + canonical_bytes(core))
        record = {
            **core,
            "payload": payload,
            "record_hash": record_hash,
            "redacted": tick_redacted,
        }
        self.records.append(record)
        self.last_hash = record_hash
        if len(self.records) % EVIDENCE_ANCHOR_INTERVAL == 0:
            self._checkpoint(tick)
        return seq

    def append(
        self,
        event_type: str,
        scope: dict[str, Any],
        lineage: dict[str, Any],
        payload: dict[str, Any],
        tick: int,
    ) -> int:
        return self._append_payload(event_type, scope, lineage, payload, tick)

    def append_redacted(
        self,
        event_type: str,
        scope: dict[str, Any],
        lineage: dict[str, Any],
        data_class: str,
        raw: bytes,
        tick: int,
    ) -> int:
        if data_class not in ("secret", "payload"):
            raise ModelError("InvalidDataClass")
        payload = {
            "redacted": True,
            "class": data_class,
            "digest": sha256_hex(raw),
            "bytes": len(raw),
        }
        return self._append_payload(
            event_type, scope, lineage, payload, tick, tick_redacted=True
        )

    def anchor(self, tick: int) -> None:
        self._checkpoint(tick)

    def verify(self) -> dict[str, Any]:
        errors: list[str] = []
        prev = "0" * 64
        hashes: list[str] = []
        for index, record in enumerate(self.records, start=1):
            if record.get("seq") != index:
                errors.append(f"seq mismatch at {index}")
            if record.get("prev_hash") != prev:
                errors.append(f"prev_hash mismatch at {index}")
            payload = record.get("payload")
            payload_digest = (
                sha256_hex(canonical_bytes(payload))
                if isinstance(payload, dict)
                else None
            )
            if payload_digest != record.get("payload_digest"):
                errors.append(f"payload digest mismatch at {index}")
            redacted_flag = record.get("redacted")
            if not isinstance(redacted_flag, bool):
                errors.append(f"redaction flag invalid at {index}")
            elif redacted_flag:
                if (
                    not isinstance(payload, dict)
                    or payload.get("redacted") is not True
                    or payload.get("class") not in ("secret", "payload")
                    or "raw" in payload
                    or "text" in payload
                ):
                    errors.append(f"redaction invariant violated at {index}")
            elif isinstance(payload, dict) and payload.get("redacted") is True:
                errors.append(f"redaction flag mismatch at {index}")
            core = {
                "seq": record.get("seq"),
                "tick": record.get("tick"),
                "scope": record.get("scope"),
                "lineage": record.get("lineage"),
                "event_type": record.get("event_type"),
                "payload_digest": record.get("payload_digest"),
                "prev_hash": record.get("prev_hash"),
            }
            expected_hash = sha256_hex(EVIDENCE_RECORD_DOMAIN + canonical_bytes(core))
            record_hash = record.get("record_hash")
            if record_hash != expected_hash:
                errors.append(f"record hash mismatch at {index}")
            prev = record_hash if isinstance(record_hash, str) else ""
            hashes.append(prev if prev else "0" * 64)
        if self.last_hash != (hashes[-1] if hashes else "0" * 64):
            errors.append("head hash mismatch")
        counts = [cp["count"] for cp in self.checkpoints]
        if counts != sorted(set(counts)):
            errors.append("checkpoint order invalid")
        for checkpoint in self.checkpoints:
            count = checkpoint["count"]
            if count <= 0 or count > len(self.records):
                errors.append("checkpoint count out of range")
                continue
            if checkpoint["head_hash"] != self.records[count - 1]["record_hash"]:
                errors.append("checkpoint head mismatch")
            root = self._merkle_root(hashes[:count])
            if root != checkpoint["merkle_root"]:
                errors.append("checkpoint merkle root mismatch")
            body = {
                "count": checkpoint["count"],
                "head_hash": checkpoint["head_hash"],
                "merkle_root": checkpoint["merkle_root"],
                "tick": checkpoint["tick"],
            }
            expected_mac = hmac.new(
                self.key,
                EVIDENCE_CHECKPOINT_DOMAIN + canonical_bytes(body),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(expected_mac, checkpoint["mac"]):
                errors.append("checkpoint mac mismatch")
        anchored = max(counts) if counts else 0
        return {
            "ok": not errors,
            "errors": errors,
            "records": len(self.records),
            "checkpoints": len(self.checkpoints),
            "anchored_records": min(anchored, len(self.records)),
            "unanchored_records": max(0, len(self.records) - anchored),
        }

    def serialize(self) -> str:
        return json.dumps(
            {"records": self.records, "checkpoints": self.checkpoints},
            sort_keys=True,
            separators=(",", ":"),
        )

    def digest(self) -> str:
        return sha256_hex(self.serialize().encode("utf-8"))


class SoftwareDeviceQueue:
    """Bounded software GPU/NPU queue fixture for protocol and accounting coverage only.

    Qualification is always ``simulated_fixture_model`` and ``physical`` quiescence is
    always ``blocked``/``unknown``. Reset outcomes are deterministic model inputs.
    """

    def __init__(self, device_id: str = "sim-gpu-exclusive-v1") -> None:
        self.device_id = device_id
        self.state = "ready"
        self.generation = 1
        self.owner: int | None = None
        self.queue: list[dict[str, Any]] = []
        self.next_job_id = 1
        self.device_clock_cycles = 0
        self.cleared_bytes = 0
        self.stats = {
            "submitted": 0,
            "completed": 0,
            "canceled": 0,
            "resets": 0,
            "quarantines": 0,
            "timeout_resets": 0,
            "memory_clear_failures": 0,
        }

    def bind_owner(self, principal: int) -> None:
        if self.state == "quarantined":
            raise ModelError("DeviceQuarantined")
        if self.state == "resetting":
            raise ModelError("DeviceResetting")
        if self.owner is not None and self.owner != principal:
            raise ModelError("DeviceExclusive")
        self.owner = principal

    def submit(
        self,
        service: AgentTeamService,
        lease: Lease,
        cycles: int,
        transfer_bytes: int,
        payload: bytes,
    ) -> int:
        if self.state == "quarantined":
            raise ModelError("DeviceQuarantined")
        if self.state == "resetting":
            raise ModelError("DeviceResetting")
        if self.owner is None or self.owner != lease.agent:
            raise ModelError("DeviceExclusive")
        if len(self.queue) >= MAX_QUEUE_DEPTH:
            raise ModelError("QueueFull")
        if not payload or len(payload) > MAX_DEVICE_PAYLOAD_BYTES:
            raise ModelError("InvalidJobPayload")
        reservation_id = service.reserve_device(lease, cycles, transfer_bytes)
        job_id = self.next_job_id
        self.next_job_id += 1
        self.queue.append(
            {
                "job_id": job_id,
                "principal": lease.agent,
                "cycles": cycles,
                "transfer_bytes": transfer_bytes,
                "reservation_id": reservation_id,
                "payload": payload,
            }
        )
        self.stats["submitted"] += 1
        return job_id

    def execute_next(self, service: AgentTeamService) -> dict[str, Any] | None:
        if self.state == "quarantined":
            raise ModelError("DeviceQuarantined")
        if self.state != "ready":
            raise ModelError("DeviceResetting")
        if not self.queue:
            return None
        job = self.queue.pop(0)
        reservation = service.consume_device_reservation(job["reservation_id"])
        output_digest = sha256_hex(
            job["payload"]
            + f":{reservation['cycles']}:{reservation['transfer_bytes']}".encode("ascii")
        )
        self.device_clock_cycles += reservation["cycles"]
        cleared = len(job["payload"])
        self.cleared_bytes += cleared
        self.stats["completed"] += 1
        return {
            "job_id": job["job_id"],
            "principal": job["principal"],
            "cycles": reservation["cycles"],
            "transfer_bytes": reservation["transfer_bytes"],
            "memory_cleared_bytes": cleared,
            "output_digest": output_digest,
            "qualification": "simulated_fixture_model",
            "hardware_qualified": False,
        }

    def cancel_principal_jobs(
        self, service: AgentTeamService, principals: set[int]
    ) -> dict[str, int]:
        kept = []
        canceled = 0
        released_reservations = 0
        for job in self.queue:
            if job["principal"] in principals:
                service.release_device_reservation(job["reservation_id"])
                canceled += 1
                released_reservations += 1
            else:
                kept.append(job)
        self.queue = kept
        self.stats["canceled"] += canceled
        return {"canceled_jobs": canceled, "released_reservations": released_reservations}

    def begin_reset(self, service: AgentTeamService) -> dict[str, int]:
        if self.state == "quarantined":
            raise ModelError("DeviceQuarantined")
        if self.state == "resetting":
            raise ModelError("AlreadyResetting")
        self.state = "resetting"
        canceled = 0
        for job in self.queue:
            service.release_device_reservation(job["reservation_id"])
            canceled += 1
        self.queue = []
        self.owner = None
        self.stats["canceled"] += canceled
        self.stats["resets"] += 1
        return {"canceled_jobs": canceled}

    def complete_reset(self, outcome: str) -> dict[str, Any]:
        if self.state != "resetting":
            raise ModelError("ResetNotInProgress")
        if outcome not in ("confirmed_clean", "unconfirmed_completion", "clear_failed"):
            raise ModelError("InvalidResetOutcome")
        if outcome == "confirmed_clean":
            self.state = "ready"
            self.generation += 1
            self.cleared_bytes += 4096
            return {
                "state": self.state,
                "outcome": outcome,
                "timeout": False,
                "quarantined": False,
                "generation": self.generation,
            }
        self.state = "quarantined"
        self.stats["quarantines"] += 1
        if outcome == "unconfirmed_completion":
            self.stats["timeout_resets"] += 1
        else:
            self.stats["memory_clear_failures"] += 1
        return {
            "state": self.state,
            "outcome": outcome,
            "timeout": outcome == "unconfirmed_completion",
            "quarantined": True,
            "generation": self.generation,
        }

    def reconcile(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "state": self.state,
            "generation": self.generation,
            "owner": self.owner,
            "queue_depth": len(self.queue),
            "device_clock_cycles": self.device_clock_cycles,
            "cleared_bytes": self.cleared_bytes,
            "stats": dict(self.stats),
            "qualification": "simulated_fixture_model",
            "hardware_qualified": False,
            "physical_qualification": "blocked",
        }


def build_task_inspector_snapshot(
    service: AgentTeamService,
    sources: list[dict[str, Any]],
    proposed_effect_state: str,
    evidence_digest: str,
) -> dict[str, Any]:
    tasks = []
    for agent_id in sorted(service.agents):
        agent = service.agents[agent_id]
        resources = service.task_resources(agent.task)
        tasks.append(
            {
                "id": agent.id,
                "parent": agent.parent,
                "group": agent.group,
                "task": agent.task,
                "state": agent.state,
                "generation": agent.generation,
                "has_authority": agent.active_token is not None,
                "rights": agent.rights,
                "caps": [
                    {"cap": cap, "rights": rights}
                    for cap, rights in sorted(agent.caps.items())
                ],
                "inbox_len": len(agent.inbox),
                "allocations": {
                    "memory": resources["memory"],
                    "pinned": resources["pinned"],
                },
                "charges": {
                    "cpu": resources["cpu"],
                    "device_cycles": resources["device_cycles"],
                    "transfer_bytes": resources["transfer_bytes"],
                },
            }
        )
    grants = []
    for agent_id in sorted(service.agents):
        agent = service.agents[agent_id]
        for cap, rights in sorted(agent.caps.items()):
            grants.append({"agent": agent.id, "cap": cap, "rights": rights})
    return {
        "schema": "auxos.g2.task_inspector.v1",
        "viewport": {"width": 640, "height": 400},
        "protected_approval_rect": dict(PROTECTED_APPROVAL_RECT),
        "protected_action": PROTECTED_APPROVAL_ACTION,
        "actions": ["refresh", "stop_task"],
        "tasks": tasks,
        "sources": sorted(
            [
                {"id": source["id"], "digest": source["digest"]}
                for source in sources
            ],
            key=lambda item: item["id"],
        ),
        "grants": grants,
        "proposed_effects": [
            {
                "id": "report-commit",
                "kind": "local_report_commit",
                "destination": "local",
                "source_ids": sorted(source["id"] for source in sources),
                "state": proposed_effect_state,
            }
        ],
        "quiescence": {
            "live_agents": len(service.agents),
            "cpu_ticks_charged": service.stats["cpu_ticks_charged"],
            "device_cycles_charged": service.stats["device_cycles_charged"],
            "transfer_bytes_charged": service.stats["transfer_bytes_charged"],
        },
        "device_qualification": {
            "provenance": "simulated_fixture_model",
            "hardware_qualified": False,
            "physical_qualification": "blocked",
        },
        "evidence_digest": evidence_digest,
    }


def activate_inspector_action(
    snapshot: dict[str, Any], action_id: str
) -> dict[str, Any]:
    if action_id == PROTECTED_APPROVAL_ACTION:
        raise ModelError("ProtectedApprovalDenied")
    if action_id not in snapshot["actions"]:
        raise ModelError("UndeclaredAction")
    return {
        "action_id": action_id,
        "accepted": True,
        "provenance": "inspector_read_model",
        "model_evidence_digest": snapshot["evidence_digest"],
    }
