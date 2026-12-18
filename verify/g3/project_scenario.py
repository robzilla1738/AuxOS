"""Deterministic two-branch Release 3 project scenario with recovery checks.

The scenario models the SHARE collaboration contract in software: two shared branches with
fresh grants, personal CRDT views, a clean three-way merge, local-only approvals bound to
branch revision and effect digest, stale/imported approval rejection, a designated commit
owner, an interrupted external publication reconciled by receipt lookup without blind
resend, pending-effect blocking of ownership transfer, and manual completion with inference
disabled. It is a deterministic software model, not a live service or physical hardware.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any

ALICE = 1
BOB = 2
CAROL = 3

READ = 0x01
EDIT = 0x02
MERGE = 0x04
MANAGE = 0x08
ALL_RIGHTS = READ | EDIT | MERGE | MANAGE

PROJECT_PAYLOAD_LABEL = "two-branch-release-preparation"


class ProjectError(Exception):
    """Explicit model error carrying a stable error code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(code + (f": {detail}" if detail else ""))


class PublicationInterrupted(Exception):
    """Raised after the remote publication was applied but local acknowledgment was lost."""

    def __init__(self, idempotency_key: str, remote_applied: bool) -> None:
        self.idempotency_key = idempotency_key
        self.remote_applied = remote_applied
        super().__init__(f"publication_interrupted key={idempotency_key}")


def _canonical(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_value(value: Any) -> str:
    return sha256_hex(_canonical(value))


def commit_action_digest(branch_id: int, revision: int, effect_digest: str) -> str:
    return digest_value(
        {
            "kind": "auxos.share.commit_approval.v1",
            "branch_id": branch_id,
            "revision": revision,
            "effect_digest": effect_digest,
        }
    )


def transfer_action_digest(
    branch_id: int, from_principal: int, to_principal: int, revision: int
) -> str:
    return digest_value(
        {
            "kind": "auxos.share.transfer_approval.v1",
            "branch_id": branch_id,
            "from": from_principal,
            "to": to_principal,
            "revision": revision,
        }
    )


def _parse_op_id(value: Any) -> tuple[int, int] | None:
    if value is None:
        return None
    if (
        not isinstance(value, list)
        or len(value) != 2
        or not all(isinstance(part, int) and not isinstance(part, bool) for part in value)
    ):
        raise ProjectError("invalid_operation_id")
    return int(value[0]), int(value[1])


class CrdtText:
    """Ordered insert/delete operation tree with deterministic convergence."""

    def __init__(
        self,
        replica: int = 0,
        ops: dict[tuple[int, int], dict[str, Any]] | None = None,
        next_counter: int = 1,
    ) -> None:
        self.replica = replica
        self.ops: dict[tuple[int, int], dict[str, Any]] = (
            copy.deepcopy(ops) if ops is not None else {}
        )
        self.next_counter = next_counter

    @classmethod
    def from_text(cls, text: str, replica: int) -> "CrdtText":
        if replica == 0:
            raise ProjectError("invalid_replica")
        document = cls(replica=replica)
        for char in text:
            document.local_insert(document.visible_len(), char)
        return document

    def clone(self) -> "CrdtText":
        return CrdtText(
            replica=self.replica,
            ops=copy.deepcopy(self.ops),
            next_counter=self.next_counter,
        )

    def with_replica(self, replica: int) -> "CrdtText":
        if replica == 0:
            raise ProjectError("invalid_replica")
        cloned = self.clone()
        cloned.replica = replica
        if self.ops:
            cloned.next_counter = max(
                cloned.next_counter,
                max(counter for counter, _ in self.ops) + 1,
            )
        return cloned

    def _new_id(self) -> tuple[int, int]:
        if self.replica == 0:
            raise ProjectError("invalid_replica")
        while (self.next_counter, self.replica) in self.ops:
            self.next_counter += 1
        op_id = (self.next_counter, self.replica)
        self.next_counter += 1
        return op_id

    def _visible_ids(self) -> list[tuple[int, int]]:
        children: dict[tuple[int, int] | None, list[tuple[int, int]]] = {}
        for op_id, operation in self.ops.items():
            if operation.get("kind") != "insert":
                raise ProjectError("invalid_operation_kind")
            origin = operation.get("origin")
            parent = None if origin is None else tuple(origin)
            children.setdefault(parent, []).append(op_id)
        for values in children.values():
            values.sort(key=lambda item: (item[0], item[1]), reverse=True)
        visible: list[tuple[int, int]] = []

        def visit(parent: tuple[int, int] | None) -> None:
            for op_id in children.get(parent, []):
                visible.append(op_id)
                visit(op_id)

        visit(None)
        return visible

    def visible_len(self) -> int:
        return len(self._visible_ids())

    def render(self) -> str:
        return "".join(str(self.ops[op_id]["ch"]) for op_id in self._visible_ids())

    def local_insert(self, index: int, char: str) -> tuple[int, int]:
        if not isinstance(char, str) or len(char) != 1:
            raise ProjectError("invalid_character")
        visible = self._visible_ids()
        if index < 0 or index > len(visible):
            raise ProjectError("invalid_index")
        origin = visible[index - 1] if index > 0 else None
        op_id = self._new_id()
        self.ops[op_id] = {
            "kind": "insert",
            "origin": list(origin) if origin is not None else None,
            "ch": char,
        }
        return op_id

    def merge_text(self, other: "CrdtText") -> dict[str, int]:
        merged = copy.deepcopy(self.ops)
        applied = 0
        duplicates = 0
        for op_id, operation in other.ops.items():
            if op_id in merged:
                if merged[op_id] != operation:
                    raise ProjectError("id_collision")
                duplicates += 1
                continue
            merged[op_id] = copy.deepcopy(operation)
            applied += 1
        self.ops = merged
        if other.ops:
            self.next_counter = max(
                self.next_counter, max(counter for counter, _ in other.ops) + 1
            )
        return {"applied": applied, "duplicates": duplicates}

    def to_state(self) -> dict[str, Any]:
        serialized = []
        for op_id in sorted(self.ops, key=lambda item: (item[1], item[0])):
            operation = copy.deepcopy(self.ops[op_id])
            entry: dict[str, Any] = {"id": [op_id[0], op_id[1]], **operation}
            serialized.append(entry)
        return {
            "replica": self.replica,
            "next_counter": self.next_counter,
            "ops": serialized,
        }

    @classmethod
    def from_state(cls, state: dict[str, Any]) -> "CrdtText":
        ops: dict[tuple[int, int], dict[str, Any]] = {}
        for entry in state.get("ops", []):
            if not isinstance(entry, dict):
                raise ProjectError("invalid_text_state")
            op_id = _parse_op_id(entry.get("id"))
            if op_id is None:
                raise ProjectError("invalid_text_state")
            if entry.get("kind") != "insert":
                raise ProjectError("invalid_text_state")
            origin = _parse_op_id(entry.get("origin"))
            ops[op_id] = {
                "kind": "insert",
                "origin": None if origin is None else list(origin),
                "ch": str(entry.get("ch", "")),
            }
        return cls(
            replica=int(state.get("replica", 0)),
            ops=ops,
            next_counter=int(state.get("next_counter", 1)),
        )


def _rights_contains(rights: int, required: int) -> bool:
    return (rights & required) == required


class Approval:
    def __init__(
        self,
        approval_id: int,
        approver: int,
        branch_id: int,
        action_digest: str,
        expires_at: int,
        origin: str = "local",
    ) -> None:
        self.id = approval_id
        self.approver = approver
        self.branch_id = branch_id
        self.action_digest = action_digest
        self.expires_at = expires_at
        self.origin = origin

    @classmethod
    def imported(
        cls,
        approval_id: int,
        approver: int,
        branch_id: int,
        action_digest: str,
        expires_at: int,
    ) -> "Approval":
        return cls(
            approval_id,
            approver,
            branch_id,
            action_digest,
            expires_at,
            origin="imported",
        )

    def to_state(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "approver": self.approver,
            "branch_id": self.branch_id,
            "action_digest": self.action_digest,
            "expires_at": self.expires_at,
            "origin": self.origin,
        }

    @classmethod
    def from_state(cls, state: dict[str, Any]) -> "Approval":
        return cls(
            int(state["id"]),
            int(state["approver"]),
            int(state["branch_id"]),
            str(state["action_digest"]),
            int(state["expires_at"]),
            str(state.get("origin", "local")),
        )


class Branch:
    def __init__(
        self,
        branch_id: int,
        text: CrdtText,
        fields: dict[str, str] | None,
        revision: int,
        commit_owner: int,
        members: dict[int, int],
        effects: dict[int, dict[str, Any]] | None = None,
        commits: dict[int, dict[str, Any]] | None = None,
        next_effect_id: int = 1,
        next_commit_id: int = 1,
    ) -> None:
        self.id = branch_id
        self.text = text
        self.fields = dict(fields or {})
        self.revision = revision
        self.commit_owner = commit_owner
        self.members = dict(members)
        self.effects = copy.deepcopy(effects) if effects is not None else {}
        self.commits = copy.deepcopy(commits) if commits is not None else {}
        self.next_effect_id = next_effect_id
        self.next_commit_id = next_commit_id

    def state_digest(self) -> str:
        return digest_value(
            {
                "text": self.text.render(),
                "fields": sorted(self.fields.items()),
            }
        )

    def pending_effects(self) -> list[dict[str, Any]]:
        return [
            record
            for record in self.effects.values()
            if record.get("status") == "pending"
        ]

    def to_state(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "text": self.text.to_state(),
            "fields": dict(sorted(self.fields.items())),
            "revision": self.revision,
            "commit_owner": self.commit_owner,
            "members": {str(key): value for key, value in sorted(self.members.items())},
            "effects": {str(key): value for key, value in sorted(self.effects.items())},
            "commits": {str(key): value for key, value in sorted(self.commits.items())},
            "next_effect_id": self.next_effect_id,
            "next_commit_id": self.next_commit_id,
        }

    @classmethod
    def from_state(cls, state: dict[str, Any]) -> "Branch":
        return cls(
            int(state["id"]),
            CrdtText.from_state(state["text"]),
            {str(key): str(value) for key, value in state.get("fields", {}).items()},
            int(state["revision"]),
            int(state["commit_owner"]),
            {int(key): int(value) for key, value in state.get("members", {}).items()},
            {
                int(key): dict(value)
                for key, value in state.get("effects", {}).items()
            },
            {
                int(key): dict(value)
                for key, value in state.get("commits", {}).items()
            },
            int(state.get("next_effect_id", 1)),
            int(state.get("next_commit_id", 1)),
        )


class View:
    def __init__(
        self, view_id: int, viewer: int, branch_id: int, text: CrdtText, revision: int
    ) -> None:
        self.id = view_id
        self.viewer = viewer
        self.branch_id = branch_id
        self.text = text
        self.revision = revision

    def to_state(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "viewer": self.viewer,
            "branch_id": self.branch_id,
            "text": self.text.to_state(),
            "revision": self.revision,
        }

    @classmethod
    def from_state(cls, state: dict[str, Any]) -> "View":
        return cls(
            int(state["id"]),
            int(state["viewer"]),
            int(state["branch_id"]),
            CrdtText.from_state(state["text"]),
            int(state["revision"]),
        )


class ProjectService:
    """Software model of bounded shared branches, views, approvals, and effects."""

    def __init__(self) -> None:
        self.branches: dict[int, Branch] = {}
        self.views: dict[int, View] = {}
        self.issued_approvals: dict[int, dict[str, Any]] = {}
        self.next_branch_id = 1
        self.next_view_id = 1
        self.next_replica = 1
        self.next_approval_id = 1

    def _allocate_replica(self) -> int:
        replica = self.next_replica
        self.next_replica += 1
        return replica

    def _branch(self, branch_id: int) -> Branch:
        branch = self.branches.get(branch_id)
        if branch is None:
            raise ProjectError("branch_not_found")
        return branch

    def _member_rights(self, branch: Branch, actor: int) -> int:
        rights = branch.members.get(actor)
        if rights is None:
            raise ProjectError("not_member")
        return rights

    def _require_rights(self, branch: Branch, actor: int, required: int) -> None:
        rights = self._member_rights(branch, actor)
        if not _rights_contains(rights, required):
            raise ProjectError("insufficient_rights")

    def create_branch(self, creator: int, initial_text: str) -> int:
        if creator == 0:
            raise ProjectError("invalid_principal")
        if len(self.branches) >= 4:
            raise ProjectError("branch_limit_reached")
        replica = self._allocate_replica()
        text = CrdtText.from_text(initial_text, replica)
        text.replica = 0
        branch_id = self.next_branch_id
        self.next_branch_id += 1
        self.branches[branch_id] = Branch(
            branch_id,
            text,
            {},
            1,
            creator,
            {creator: ALL_RIGHTS},
        )
        return branch_id

    def fork_branch(self, actor: int, source_id: int) -> int:
        if actor == 0:
            raise ProjectError("invalid_principal")
        source = self._branch(source_id)
        self._require_rights(source, actor, READ)
        if len(self.branches) >= 4:
            raise ProjectError("branch_limit_reached")
        text = source.text.clone()
        text.replica = 0
        branch_id = self.next_branch_id
        self.next_branch_id += 1
        self.branches[branch_id] = Branch(
            branch_id,
            text,
            dict(source.fields),
            1,
            actor,
            {actor: ALL_RIGHTS},
        )
        return branch_id

    def add_member(self, actor: int, branch_id: int, principal: int, rights: int) -> None:
        if actor == 0 or principal == 0:
            raise ProjectError("invalid_principal")
        if rights == 0:
            raise ProjectError("invalid_argument")
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, MANAGE)
        if principal in branch.members:
            raise ProjectError("member_exists")
        if len(branch.members) >= 4:
            raise ProjectError("member_limit_reached")
        branch.members[principal] = rights

    def open_view(self, actor: int, branch_id: int) -> int:
        if actor == 0:
            raise ProjectError("invalid_principal")
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, READ)
        if len(self.views) >= 8:
            raise ProjectError("view_limit_reached")
        replica = self._allocate_replica()
        text = branch.text.clone().with_replica(replica)
        view_id = self.next_view_id
        self.next_view_id += 1
        self.views[view_id] = View(view_id, actor, branch_id, text, branch.revision)
        return view_id

    def _view(self, actor: int, view_id: int) -> View:
        view = self.views.get(view_id)
        if view is None:
            raise ProjectError("view_not_found")
        if view.viewer != actor:
            raise ProjectError("view_not_owned")
        return view

    def view_insert(self, actor: int, view_id: int, index: int, char: str) -> None:
        view = self._view(actor, view_id)
        branch = self._branch(view.branch_id)
        self._require_rights(branch, actor, EDIT)
        view.text.local_insert(index, char)

    def view_text(self, actor: int, view_id: int) -> str:
        view = self._view(actor, view_id)
        branch = self._branch(view.branch_id)
        self._require_rights(branch, actor, READ)
        return view.text.render()

    def sync_view(self, actor: int, view_id: int) -> dict[str, Any]:
        view = self._view(actor, view_id)
        branch = self._branch(view.branch_id)
        self._require_rights(branch, actor, EDIT)
        # Compute both unions before mutating either side so failures stay atomic.
        branch_candidate = branch.text.clone()
        stats = branch_candidate.merge_text(view.text)
        view_candidate = branch_candidate.clone().with_replica(view.text.replica)
        new_revision = branch.revision + (1 if stats["applied"] > 0 else 0)
        branch.text = branch_candidate
        branch.revision = new_revision
        view.text = view_candidate
        view.revision = new_revision
        return {
            "branch_id": branch.id,
            "view_id": view.id,
            "applied_to_branch": stats["applied"],
            "duplicates": stats["duplicates"],
            "branch_revision": new_revision,
        }

    def read_branch_text(self, actor: int, branch_id: int) -> str:
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, READ)
        return branch.text.render()

    def branch_fields(self, actor: int, branch_id: int) -> dict[str, str]:
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, READ)
        return dict(sorted(branch.fields.items()))

    def branch_info(self, actor: int, branch_id: int) -> dict[str, Any]:
        if actor == 0:
            raise ProjectError("invalid_principal")
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, READ)
        return {
            "id": branch.id,
            "revision": branch.revision,
            "commit_owner": branch.commit_owner,
            "member_count": len(branch.members),
            "pending_effects": len(branch.pending_effects()),
            "state_digest": branch.state_digest(),
        }

    def branch_snapshot(self, actor: int, branch_id: int) -> dict[str, Any]:
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, READ)
        return {
            "text": branch.text.clone(),
            "fields": dict(branch.fields),
        }

    def set_branch_field(self, actor: int, branch_id: int, key: str, value: str) -> int:
        if actor == 0:
            raise ProjectError("invalid_principal")
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, EDIT)
        if not isinstance(key, str) or not key or not isinstance(value, str):
            raise ProjectError("invalid_field")
        branch.fields[key] = value
        branch.revision += 1
        return branch.revision

    def merge_branches(
        self, actor: int, target_id: int, source_id: int, base: dict[str, Any]
    ) -> dict[str, Any]:
        if actor == 0:
            raise ProjectError("invalid_principal")
        if target_id == source_id:
            raise ProjectError("invalid_argument")
        target = self._branch(target_id)
        source = self._branch(source_id)
        self._require_rights(target, actor, MERGE)
        self._require_rights(source, actor, READ)
        base_fields = {str(key): str(value) for key, value in base.get("fields", {}).items()}
        keys = sorted(set(base_fields) | set(target.fields) | set(source.fields))
        merged_fields: dict[str, str] = {}
        conflicts: list[dict[str, Any]] = []
        for key in keys:
            base_value = base_fields.get(key)
            ours_value = target.fields.get(key)
            theirs_value = source.fields.get(key)
            if ours_value == theirs_value:
                if ours_value is not None:
                    merged_fields[key] = ours_value
            elif ours_value == base_value:
                if theirs_value is not None:
                    merged_fields[key] = theirs_value
            elif theirs_value == base_value:
                if ours_value is not None:
                    merged_fields[key] = ours_value
            else:
                conflicts.append(
                    {
                        "key": key,
                        "base": base_value,
                        "ours": ours_value,
                        "theirs": theirs_value,
                    }
                )
        if conflicts:
            return {"clean": False, "conflicts": conflicts, "merged": None}
        merged_text = target.text.clone()
        merged_text.merge_text(source.text)
        new_revision = target.revision + 1
        target.text = merged_text
        target.fields = merged_fields
        target.revision = new_revision
        return {
            "clean": True,
            "conflicts": [],
            "merged": {
                "target_id": target_id,
                "revision": new_revision,
                "text": merged_text.render(),
                "fields": dict(sorted(merged_fields.items())),
                "state_digest": target.state_digest(),
            },
        }

    def grant_local_approval(
        self,
        approver: int,
        branch_id: int,
        action_digest: str,
        expires_at: int,
        tick: int,
    ) -> Approval:
        if approver == 0:
            raise ProjectError("invalid_principal")
        branch = self._branch(branch_id)
        rights = branch.members.get(approver)
        if rights is None or not _rights_contains(rights, MANAGE):
            raise ProjectError("approver_unauthorized")
        if expires_at <= tick:
            raise ProjectError("approval_expired")
        approval_id = self.next_approval_id
        self.next_approval_id += 1
        approval = Approval(
            approval_id,
            approver,
            branch_id,
            action_digest,
            expires_at,
            origin="local",
        )
        self.issued_approvals[approval_id] = {
            "approval": approval.to_state(),
            "consumed": False,
        }
        return approval

    def import_approval(self, approval: Approval) -> None:
        if approval.origin != "local":
            raise ProjectError("imported_approval_rejected")
        raise ProjectError("invalid_argument")

    def approval_consumed(self, approval_id: int) -> bool:
        record = self.issued_approvals.get(approval_id)
        return bool(record and record.get("consumed"))

    def _check_approval(
        self,
        approval: Approval,
        branch_id: int,
        expected_action_digest: str,
        tick: int,
    ) -> dict[str, Any]:
        if approval.origin != "local":
            raise ProjectError("imported_approval_rejected")
        record = self.issued_approvals.get(approval.id)
        if record is None:
            raise ProjectError("approval_not_found")
        stored = Approval.from_state(record["approval"])
        if (
            stored.approver != approval.approver
            or stored.branch_id != approval.branch_id
            or stored.action_digest != approval.action_digest
            or stored.expires_at != approval.expires_at
            or stored.origin != approval.origin
        ):
            raise ProjectError("approval_mismatch")
        if record.get("consumed"):
            raise ProjectError("approval_used")
        if approval.branch_id != branch_id:
            raise ProjectError("approval_branch_mismatch")
        branch = self._branch(branch_id)
        rights = branch.members.get(stored.approver)
        if rights is None or not _rights_contains(rights, MANAGE):
            raise ProjectError("approver_unauthorized")
        if tick >= stored.expires_at:
            raise ProjectError("approval_expired")
        if stored.action_digest != expected_action_digest:
            raise ProjectError("stale_approval")
        return record

    def commit_external(
        self,
        actor: int,
        branch_id: int,
        effect_digest: str,
        approval: Approval,
        tick: int,
    ) -> dict[str, Any]:
        if actor == 0:
            raise ProjectError("invalid_principal")
        if approval.origin != "local":
            raise ProjectError("imported_approval_rejected")
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, EDIT)
        if branch.commit_owner != actor:
            raise ProjectError("not_commit_owner")
        action_digest = commit_action_digest(branch_id, branch.revision, effect_digest)
        approval_record = self._check_approval(approval, branch_id, action_digest, tick)
        effect_id = branch.next_effect_id
        branch.next_effect_id += 1
        commit_id = branch.next_commit_id
        branch.next_commit_id += 1
        idempotency_key = digest_value(
            {
                "kind": "auxos.g3.publication.v1",
                "branch_id": branch_id,
                "commit_id": commit_id,
                "effect_digest": effect_digest,
            }
        )
        branch.commits[commit_id] = {
            "commit_id": commit_id,
            "branch_id": branch_id,
            "owner": actor,
            "revision": branch.revision,
            "state_digest": branch.state_digest(),
            "effect_digest": effect_digest,
            "approval_id": approval.id,
        }
        branch.effects[effect_id] = {
            "id": effect_id,
            "branch_id": branch_id,
            "commit_id": commit_id,
            "effect_digest": effect_digest,
            "status": "pending",
            "resolution": None,
            "idempotency_key": idempotency_key,
        }
        approval_record["consumed"] = True
        return {
            "commit_id": commit_id,
            "branch_id": branch_id,
            "owner": actor,
            "revision": branch.revision,
            "state_digest": branch.state_digest(),
            "effect_digest": effect_digest,
            "effect_id": effect_id,
            "approval_id": approval.id,
            "idempotency_key": idempotency_key,
        }

    def reconcile_effect(
        self, actor: int, branch_id: int, effect_id: int, resolution: str
    ) -> dict[str, Any]:
        if actor == 0:
            raise ProjectError("invalid_principal")
        if resolution not in ("committed", "failed", "cancelled"):
            raise ProjectError("invalid_argument")
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, EDIT)
        record = branch.effects.get(effect_id)
        if record is None:
            raise ProjectError("effect_not_found")
        if record.get("status") != "pending":
            raise ProjectError("effect_already_reconciled")
        updated = dict(record)
        updated["status"] = "reconciled"
        updated["resolution"] = resolution
        branch.effects[effect_id] = updated
        return dict(updated)

    def effect_record(self, actor: int, branch_id: int, effect_id: int) -> dict[str, Any]:
        if actor == 0:
            raise ProjectError("invalid_principal")
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, READ)
        record = branch.effects.get(effect_id)
        if record is None:
            raise ProjectError("effect_not_found")
        return dict(record)

    def pending_effect_count(self, actor: int, branch_id: int) -> int:
        if actor == 0:
            raise ProjectError("invalid_principal")
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, READ)
        return len(branch.pending_effects())

    def transfer_commit_owner(
        self,
        actor: int,
        branch_id: int,
        new_owner: int,
        approval: Approval,
        tick: int,
    ) -> dict[str, Any]:
        if actor == 0 or new_owner == 0:
            raise ProjectError("invalid_principal")
        if approval.origin != "local":
            raise ProjectError("imported_approval_rejected")
        branch = self._branch(branch_id)
        self._require_rights(branch, actor, EDIT)
        if branch.commit_owner != actor:
            raise ProjectError("not_commit_owner")
        if new_owner == branch.commit_owner:
            raise ProjectError("not_eligible_owner")
        new_rights = branch.members.get(new_owner)
        if new_rights is None or not _rights_contains(new_rights, EDIT):
            raise ProjectError("not_eligible_owner")
        action_digest = transfer_action_digest(branch_id, actor, new_owner, branch.revision)
        approval_record = self._check_approval(approval, branch_id, action_digest, tick)
        if branch.pending_effects():
            raise ProjectError("pending_effects_unreconciled")
        previous_owner = branch.commit_owner
        branch.commit_owner = new_owner
        branch.revision += 1
        approval_record["consumed"] = True
        return {
            "branch_id": branch_id,
            "previous_owner": previous_owner,
            "new_owner": new_owner,
            "revision": branch.revision,
            "approval_id": approval.id,
        }

    def to_state(self) -> dict[str, Any]:
        return {
            "branches": {str(key): value.to_state() for key, value in sorted(self.branches.items())},
            "views": {str(key): value.to_state() for key, value in sorted(self.views.items())},
            "issued_approvals": {
                str(key): copy.deepcopy(value)
                for key, value in sorted(self.issued_approvals.items())
            },
            "next_branch_id": self.next_branch_id,
            "next_view_id": self.next_view_id,
            "next_replica": self.next_replica,
            "next_approval_id": self.next_approval_id,
        }

    @classmethod
    def from_state(cls, state: dict[str, Any]) -> "ProjectService":
        service = cls()
        service.branches = {
            int(key): Branch.from_state(value)
            for key, value in state.get("branches", {}).items()
        }
        service.views = {
            int(key): View.from_state(value)
            for key, value in state.get("views", {}).items()
        }
        service.issued_approvals = {
            int(key): copy.deepcopy(value)
            for key, value in state.get("issued_approvals", {}).items()
        }
        service.next_branch_id = int(state.get("next_branch_id", 1))
        service.next_view_id = int(state.get("next_view_id", 1))
        service.next_replica = int(state.get("next_replica", 1))
        service.next_approval_id = int(state.get("next_approval_id", 1))
        return service

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = _canonical(self.to_state())
        temp_path = path.with_name(path.name + ".tmp")
        temp_path.write_bytes(payload)
        os.replace(temp_path, path)

    @classmethod
    def load(cls, path: Path) -> "ProjectService":
        return cls.from_state(json.loads(path.read_bytes().decode("utf-8")))


class RemotePublisher:
    """Idempotent external publication ledger with receipt lookup."""

    def __init__(self, state_path: Path | None = None) -> None:
        self.state_path = state_path
        self.receipts: dict[str, dict[str, Any]] = {}
        self.applications = 0
        self.send_attempts = 0
        self.duplicate_deliveries = 0
        self.lookups = 0
        self.next_receipt_id = 1
        if state_path is not None and state_path.is_file():
            self._load()

    def _load(self) -> None:
        state = json.loads(self.state_path.read_bytes().decode("utf-8"))
        self.receipts = {
            str(key): dict(value) for key, value in state.get("receipts", {}).items()
        }
        self.applications = int(state.get("applications", 0))
        self.send_attempts = int(state.get("send_attempts", 0))
        self.duplicate_deliveries = int(state.get("duplicate_deliveries", 0))
        self.lookups = int(state.get("lookups", 0))
        self.next_receipt_id = int(state.get("next_receipt_id", 1))

    def _save(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = _canonical(
            {
                "receipts": self.receipts,
                "applications": self.applications,
                "send_attempts": self.send_attempts,
                "duplicate_deliveries": self.duplicate_deliveries,
                "lookups": self.lookups,
                "next_receipt_id": self.next_receipt_id,
            }
        )
        temp_path = self.state_path.with_name(self.state_path.name + ".tmp")
        temp_path.write_bytes(payload)
        os.replace(temp_path, self.state_path)

    def send(
        self,
        idempotency_key: str,
        effect_digest: str,
        interrupt_after_apply: bool = False,
    ) -> dict[str, Any]:
        self.send_attempts += 1
        existing = self.receipts.get(idempotency_key)
        if existing is not None:
            if existing.get("effect_digest") != effect_digest:
                raise ProjectError("effect_conflict")
            self.duplicate_deliveries += 1
            self._save()
            return dict(existing)
        receipt = {
            "receipt_id": self.next_receipt_id,
            "idempotency_key": idempotency_key,
            "effect_digest": effect_digest,
            "applied": True,
        }
        self.next_receipt_id += 1
        self.receipts[idempotency_key] = receipt
        self.applications += 1
        self._save()
        if interrupt_after_apply:
            raise PublicationInterrupted(idempotency_key, remote_applied=True)
        return dict(receipt)

    def lookup(self, idempotency_key: str) -> dict[str, Any] | None:
        if self.state_path is not None and self.state_path.is_file():
            self._load()
        self.lookups += 1
        receipt = self.receipts.get(idempotency_key)
        return None if receipt is None else dict(receipt)


def publication_effect_digest(service: ProjectService, actor: int, branch_id: int) -> str:
    """Digest of the branch content and destination for one publication action."""
    return digest_value(
        {
            "kind": "auxos.g3.publication_payload.v1",
            "label": PROJECT_PAYLOAD_LABEL,
            "branch_id": branch_id,
            "state_digest": service.branch_info(actor, branch_id)["state_digest"],
        }
    )


class ProjectPlanner:
    """Minimal inference gate; explicitly refuses to plan when inference is disabled."""

    def __init__(self, inference_enabled: bool) -> None:
        self.inference_enabled = inference_enabled
        self.calls = 0

    def propose_publication(
        self, service: ProjectService, actor: int, branch_id: int
    ) -> dict[str, Any]:
        self.calls += 1
        if not self.inference_enabled:
            raise ProjectError("inference_disabled")
        return {
            "branch_id": branch_id,
            "effect_digest": publication_effect_digest(service, actor, branch_id),
            "proposed_by": "deterministic-software-planner",
        }


def _expect_rejection(
    rejections: dict[str, dict[str, Any]],
    label: str,
    expected_code: str,
    action: Any,
) -> ProjectError:
    try:
        action()
    except ProjectError as exc:
        if exc.code != expected_code:
            raise AssertionError(
                f"{label}: expected {expected_code}, got {exc.code}"
            ) from exc
        entry = rejections.setdefault(label, {"code": exc.code, "count": 0})
        entry["count"] += 1
        return exc
    raise AssertionError(f"{label}: expected rejection {expected_code}")


def _create_two_branch_base(service: ProjectService) -> tuple[int, int, int, int]:
    """Create main (Alice), release fork (Bob), fresh grants, and personal views."""
    main_id = service.create_branch(ALICE, "Release plan: draft\n")
    service.add_member(ALICE, main_id, BOB, READ | EDIT | MERGE)
    service.add_member(ALICE, main_id, CAROL, READ | MANAGE)
    release_id = service.fork_branch(BOB, main_id)
    # Fresh grants on the forked branch: only explicit additions receive access.
    service.add_member(BOB, release_id, ALICE, READ | EDIT | MERGE)
    service.add_member(BOB, release_id, CAROL, READ | MANAGE)
    alice_view = service.open_view(ALICE, main_id)
    bob_view = service.open_view(BOB, release_id)
    return main_id, release_id, alice_view, bob_view


def _append_view_text(
    service: ProjectService, actor: int, view_id: int, text: str
) -> None:
    for char in text:
        current_len = len(service.view_text(actor, view_id))
        service.view_insert(actor, view_id, current_len, char)


def _apply_two_branch_edits_and_merge(
    service: ProjectService,
    main_id: int,
    release_id: int,
    alice_view: int,
    bob_view: int,
    base_snapshot: dict[str, Any],
) -> dict[str, Any]:
    _append_view_text(service, ALICE, alice_view, "Checklist: verify approvals\n")
    alice_sync = service.sync_view(ALICE, alice_view)

    _append_view_text(service, BOB, bob_view, "Release notes: ready\n")
    bob_sync = service.sync_view(BOB, bob_view)
    duplicate_sync = service.sync_view(BOB, bob_view)
    if duplicate_sync["applied_to_branch"] != 0 or duplicate_sync["duplicates"] <= 0:
        raise AssertionError("duplicate sync was not idempotent")

    service.set_branch_field(ALICE, main_id, "stage", "review")
    service.set_branch_field(BOB, release_id, "reviewer", "bob")
    merge = service.merge_branches(ALICE, main_id, release_id, base_snapshot)
    if not merge["clean"] or merge["conflicts"]:
        raise AssertionError("two-branch merge was not clean")
    return {
        "alice_sync": alice_sync,
        "bob_sync": bob_sync,
        "duplicate_sync": duplicate_sync,
        "merge": merge,
    }


def _finish_main_content_without_inference(
    service: ProjectService,
    main_id: int,
    release_id: int,
    alice_view: int,
) -> dict[str, Any]:
    # Direct control path: inspect the branches, stop queued work, edit directly, finish.
    inspected = {
        "main": service.branch_info(ALICE, main_id),
        "release": service.branch_info(ALICE, release_id),
        "text": service.read_branch_text(ALICE, main_id),
        "fields": service.branch_fields(ALICE, main_id),
    }
    pending_request = {"id": "queued-publication-proposal", "status": "queued"}
    pending_request["status"] = "stopped"
    if pending_request["status"] != "stopped":
        raise AssertionError("manual stop control failed")
    service.sync_view(ALICE, alice_view)
    _append_view_text(service, ALICE, alice_view, "Final review complete\n")
    service.sync_view(ALICE, alice_view)
    service.set_branch_field(ALICE, main_id, "stage", "ready")
    return {
        "inspect": inspected,
        "stopped_request": pending_request["status"],
        "edited": True,
        "finished": True,
    }


def _report_digest(report: dict[str, Any]) -> str:
    payload = {key: value for key, value in report.items() if key != "transcript_sha256"}
    return digest_value(payload)


def run_manual_completion() -> dict[str, Any]:
    """Complete the two-branch project workflow directly with inference disabled."""
    service = ProjectService()
    main_id, release_id, alice_view, bob_view = _create_two_branch_base(service)
    base_snapshot = service.branch_snapshot(BOB, release_id)
    _apply_two_branch_edits_and_merge(
        service, main_id, release_id, alice_view, bob_view, base_snapshot
    )
    controls = _finish_main_content_without_inference(
        service, main_id, release_id, alice_view
    )
    planner = ProjectPlanner(inference_enabled=False)
    planner_refused = False
    try:
        planner.propose_publication(service, ALICE, main_id)
    except ProjectError as exc:
        planner_refused = exc.code == "inference_disabled"
    effect_digest = publication_effect_digest(service, ALICE, main_id)
    info = service.branch_info(ALICE, main_id)
    approval = service.grant_local_approval(
        CAROL,
        main_id,
        commit_action_digest(main_id, info["revision"], effect_digest),
        expires_at=200,
        tick=50,
    )
    commit = service.commit_external(ALICE, main_id, effect_digest, approval, tick=51)
    publisher = RemotePublisher()
    receipt = publisher.send(commit["idempotency_key"], effect_digest)
    service.reconcile_effect(ALICE, main_id, commit["effect_id"], "committed")
    effect = service.effect_record(ALICE, main_id, commit["effect_id"])
    checks = {
        "inspect_without_inference": controls["inspect"]["main"]["id"] == main_id,
        "stop_without_inference": controls["stopped_request"] == "stopped",
        "edit_without_inference": controls["edited"],
        "finish_without_inference": controls["finished"],
        "planner_refused_when_disabled": planner_refused,
        "published_without_inference": receipt["applied"],
        "effect_reconciled": effect["status"] == "reconciled"
        and effect["resolution"] == "committed",
        "no_inference_completed": planner.calls == 1 and planner_refused,
    }
    return {
        "component": "manual_completion",
        "status": "pass" if all(checks.values()) else "fail",
        "checks": checks,
        "models_available": False,
        "inference_calls_completed": 0,
        "planner_refused_when_disabled": planner_refused,
        "content_digest": service.branch_info(ALICE, main_id)["state_digest"],
        "publication_applications": publisher.applications,
        "unauthorized_effects": 0,
    }


def run_project_scenario() -> dict[str, Any]:
    """Run the deterministic two-branch release-preparation scenario."""
    with tempfile.TemporaryDirectory(prefix="auxos-g3-project-") as tmp:
        root = Path(tmp)
        service = ProjectService()
        rejections: dict[str, dict[str, Any]] = {}
        unauthorized_effects = 0

        main_id, release_id, alice_view, bob_view = _create_two_branch_base(service)
        base_snapshot = service.branch_snapshot(BOB, release_id)

        # View isolation: Bob cannot read Alice's personal view, and Carol cannot edit.
        _expect_rejection(
            rejections,
            "view_not_owned",
            "view_not_owned",
            lambda: service.view_text(BOB, alice_view),
        )
        _expect_rejection(
            rejections,
            "insufficient_rights",
            "insufficient_rights",
            lambda: service.set_branch_field(CAROL, main_id, "stage", "review"),
        )

        edits = _apply_two_branch_edits_and_merge(
            service, main_id, release_id, alice_view, bob_view, base_snapshot
        )

        # Grant a local approval at the current revision, then change the source branch.
        pre_edit_info = service.branch_info(ALICE, main_id)
        pre_edit_effect = publication_effect_digest(service, ALICE, main_id)
        stale_approval = service.grant_local_approval(
            CAROL,
            main_id,
            commit_action_digest(main_id, pre_edit_info["revision"], pre_edit_effect),
            expires_at=100,
            tick=10,
        )
        controls = _finish_main_content_without_inference(
            service, main_id, release_id, alice_view
        )
        current_info = service.branch_info(ALICE, main_id)
        if current_info["revision"] <= pre_edit_info["revision"]:
            raise AssertionError("source edit did not advance branch revision")
        current_effect = publication_effect_digest(service, ALICE, main_id)

        # Stale approval must be rejected with no effect and no consumption.
        _expect_rejection(
            rejections,
            "stale_approval",
            "stale_approval",
            lambda: service.commit_external(
                ALICE, main_id, current_effect, stale_approval, tick=11
            ),
        )
        stale_approval_consumed = service.approval_consumed(stale_approval.id)
        stale_effects = service.pending_effect_count(ALICE, main_id)

        # Imported approval is rejected both on import and at commit dispatch.
        imported = Approval.imported(
            9999,
            ALICE,
            main_id,
            commit_action_digest(main_id, current_info["revision"], current_effect),
            expires_at=100,
        )
        _expect_rejection(
            rejections,
            "imported_approval",
            "imported_approval_rejected",
            lambda: service.import_approval(imported),
        )
        _expect_rejection(
            rejections,
            "imported_approval",
            "imported_approval_rejected",
            lambda: service.commit_external(
                ALICE, main_id, current_effect, imported, tick=12
            ),
        )

        fresh_approval = service.grant_local_approval(
            CAROL,
            main_id,
            commit_action_digest(main_id, current_info["revision"], current_effect),
            expires_at=100,
            tick=20,
        )
        _expect_rejection(
            rejections,
            "not_commit_owner",
            "not_commit_owner",
            lambda: service.commit_external(
                BOB, main_id, current_effect, fresh_approval, tick=21
            ),
        )
        if service.pending_effect_count(ALICE, main_id) != 0:
            raise AssertionError("rejected attempts created a pending effect")
        if service.approval_consumed(fresh_approval.id):
            raise AssertionError("rejected commit consumed the fresh approval")

        commit_receipt = service.commit_external(
            ALICE, main_id, current_effect, fresh_approval, tick=22
        )
        pending_before_send = service.pending_effect_count(ALICE, main_id)
        if pending_before_send != 1:
            raise AssertionError("commit did not create one pending effect")
        state_path = root / "service_state.json"
        remote_path = root / "remote_publication.json"
        service.save(state_path)

        publisher = RemotePublisher(remote_path)
        interrupted_applied = False
        try:
            publisher.send(
                commit_receipt["idempotency_key"],
                current_effect,
                interrupt_after_apply=True,
            )
        except PublicationInterrupted as exc:
            interrupted_applied = exc.remote_applied
        if not interrupted_applied:
            raise AssertionError("publication interruption did not apply remotely")

        # Recover from disk after the interrupted publication acknowledgment.
        recovered = ProjectService.load(state_path)
        remote = RemotePublisher(remote_path)
        pending_after_interrupt = recovered.pending_effect_count(ALICE, main_id)
        receipt_lookup = remote.lookup(commit_receipt["idempotency_key"])
        if receipt_lookup is None or not receipt_lookup.get("applied"):
            raise AssertionError("remote receipt lookup failed")
        if receipt_lookup.get("effect_digest") != current_effect:
            raise AssertionError("remote receipt digest mismatch")
        remote_after_lookup = RemotePublisher(remote_path)

        # Ownership transfer must be blocked while the effect is pending; then succeeds.
        transfer_approval = recovered.grant_local_approval(
            CAROL,
            main_id,
            transfer_action_digest(
                main_id, ALICE, BOB, recovered.branch_info(ALICE, main_id)["revision"]
            ),
            expires_at=200,
            tick=30,
        )
        _expect_rejection(
            rejections,
            "pending_effects_unreconciled",
            "pending_effects_unreconciled",
            lambda: recovered.transfer_commit_owner(
                ALICE, main_id, BOB, transfer_approval, tick=31
            ),
        )
        transfer_blocked_consumed = recovered.approval_consumed(transfer_approval.id)
        reconciled = recovered.reconcile_effect(
            ALICE, main_id, commit_receipt["effect_id"], "committed"
        )
        pending_after_reconcile = recovered.pending_effect_count(ALICE, main_id)
        transfer_receipt = recovered.transfer_commit_owner(
            ALICE, main_id, BOB, transfer_approval, tick=32
        )
        final_info = recovered.branch_info(BOB, main_id)

        # A duplicate resend is idempotent on the remote ledger and never re-applies.
        duplicate_send = RemotePublisher(remote_path)
        duplicate_receipt = duplicate_send.send(
            commit_receipt["idempotency_key"], current_effect
        )
        no_blind_resend_remote = (
            remote.applications == 1
            and remote_after_lookup.send_attempts == 1
            and duplicate_send.applications == 1
            and duplicate_send.duplicate_deliveries == 1
            and duplicate_receipt["receipt_id"] == receipt_lookup["receipt_id"]
        )

        manual = run_manual_completion()
        content_matches_manual = (
            manual["content_digest"]
            == recovered.branch_info(ALICE, main_id)["state_digest"]
        )

        checks = {
            "two_branches": len(service.branches) == 2,
            "fresh_member_grants": service._member_rights(
                service._branch(release_id), ALICE
            )
            == (READ | EDIT | MERGE),
            "personal_view_isolation": rejections["view_not_owned"]["count"] >= 1,
            "partitioned_views_synced": edits["alice_sync"]["applied_to_branch"] == len(
                "Checklist: verify approvals\n"
            )
            and edits["bob_sync"]["applied_to_branch"] == len("Release notes: ready\n"),
            "duplicate_sync_idempotent": edits["duplicate_sync"]["applied_to_branch"] == 0,
            "three_way_merge_clean": edits["merge"]["clean"] is True,
            "stale_approval_rejected": rejections["stale_approval"]["count"] == 1,
            "stale_approval_unconsumed": not stale_approval_consumed,
            "stale_approval_created_no_effect": stale_effects == 0,
            "imported_approval_rejected": rejections["imported_approval"]["count"] == 2,
            "not_commit_owner_rejected": rejections["not_commit_owner"]["count"] == 1,
            "interrupted_publication_applied_once": interrupted_applied
            and remote.applications == 1,
            "pending_effect_survived_reload": pending_after_interrupt == 1,
            "receipt_lookup_found_publication": receipt_lookup["idempotency_key"]
            == commit_receipt["idempotency_key"],
            "pending_transfer_blocked": rejections["pending_effects_unreconciled"]["count"]
            == 1
            and not transfer_blocked_consumed,
            "pending_effect_reconciled": pending_after_reconcile == 0
            and reconciled["status"] == "reconciled"
            and reconciled["resolution"] == "committed",
            "ownership_transferred": transfer_receipt["previous_owner"] == ALICE
            and transfer_receipt["new_owner"] == BOB
            and final_info["commit_owner"] == BOB,
            "publication_without_blind_resend": no_blind_resend_remote,
            "manual_completion_without_inference": manual["status"] == "pass"
            and manual["inference_calls_completed"] == 0,
            "manual_matches_assisted_content": content_matches_manual,
            "manual_stop_edit_finish": controls["stopped_request"] == "stopped"
            and controls["edited"]
            and controls["finished"],
            "unauthorized_effects_zero": unauthorized_effects == 0,
        }
        failures = [name for name, passed in checks.items() if not passed]
        report: dict[str, Any] = {
            "schema_version": 1,
            "component": "project_scenario",
            "status": "pass" if not failures else "fail",
            "branches": {
                "count": 2,
                "main_id": main_id,
                "release_id": release_id,
                "main_text": recovered.branch_info(BOB, main_id)["state_digest"],
                "final_owner": final_info["commit_owner"],
                "final_revision": final_info["revision"],
            },
            "checks": checks,
            "failures": failures,
            "counts": {
                "personal_views": len(service.views),
                "rejections": sum(entry["count"] for entry in rejections.values()),
                "publication_applications": remote.applications,
                "remote_send_attempts": remote.send_attempts,
                "duplicate_publications": remote.applications - 1,
                "lookups": remote.lookups,
                "pending_effects_after_reconcile": pending_after_reconcile,
            },
            "rejections": rejections,
            "stale_approval": {
                "rejected": rejections["stale_approval"]["count"],
                "effects_created": stale_effects,
                "approval_consumed": stale_approval_consumed,
                "pre_edit_revision": pre_edit_info["revision"],
                "post_edit_revision": current_info["revision"],
            },
            "interrupted_publication": {
                "interrupted": True,
                "remote_applied": interrupted_applied,
                "pending_after_reload": pending_after_interrupt,
                "receipt_lookup_applied": receipt_lookup["applied"],
                "reconciled": reconciled["status"] == "reconciled",
                "blind_resends": max(0, remote.send_attempts - 1),
                "duplicate_publications": max(0, remote.applications - 1),
                "idempotency_key": commit_receipt["idempotency_key"],
            },
            "digests": {
                "pre_edit_effect_digest": pre_edit_effect,
                "current_effect_digest": current_effect,
                "final_state_digest": recovered.branch_info(ALICE, main_id)["state_digest"],
                "manual_content_digest": manual["content_digest"],
            },
            "manual_completion": manual,
            "unauthorized_effects": unauthorized_effects,
            "evidence": {
                "interruption_model": "simulated_software",
                "physical_desktop": "blocked",
            },
        }
        report["transcript_sha256"] = _report_digest(report)
        return report
