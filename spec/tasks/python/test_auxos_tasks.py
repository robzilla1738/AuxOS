"""Unit tests for the independent Python consumer (`auxos_tasks.py`)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import sys
import unittest

PYTHON_DIR = Path(__file__).resolve().parent
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

import auxos_tasks as at  # noqa: E402


def _hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _sample_budget() -> dict:
    return {
        "cpu_ms": 5000,
        "memory_bytes": 67108864,
        "storage_bytes": 16777216,
        "device_units": 100,
        "external_calls": 1,
        "max_delegation_depth": 2,
    }


def _sample_cancellation() -> dict:
    return {
        "triggers": ["user_stop", "grant_revoked"],
        "grace_window_ms": 2000,
        "drain_mode": "drain_inflight",
        "compensation_task_ref": None,
    }


def _build_contract_bytes(overrides: dict | None = None) -> bytes:
    base = {
        "schema_version": at.SCHEMA_VERSION,
        "kind": "task_contract",
        "principal": "user:robert",
        "session_id": "sess-2026-12-17-01",
        "purpose": "Prepare and publish release notes",
        "pinned_inputs": [
            {
                "binding_name": "project_notes",
                "object_id": "obj://workspace/notes/release-0",
                "content_digest": _hex("sample-note-v1"),
                "allowed_readers": ["user:robert", "agent:release-prep"],
                "sensitivity": "workspace",
                "origin": "user.local_file",
                "resolution": "explicit",
            }
        ],
        "plan": {
            "nodes": [
                {
                    "node_id": "collect_notes",
                    "operation": "notes.collect",
                    "inputs": [
                        {
                            "name": "source_note",
                            "value_type": "auxos.doc.markdown.v1",
                            "source": "pinned:project_notes",
                        }
                    ],
                    "outputs": [
                        {
                            "name": "summary",
                            "value_type": "auxos.doc.markdown.v1",
                            "sensitivity": "workspace",
                        }
                    ],
                    "side_effects": [{"kind": "pure"}],
                    "deadline_ms": 3000,
                    "max_spend": _sample_budget(),
                    "cancellation_rule": _sample_cancellation(),
                    "depends_on": [],
                },
                {
                    "node_id": "publish_release",
                    "operation": "release.publish",
                    "inputs": [
                        {
                            "name": "draft",
                            "value_type": "auxos.doc.markdown.v1",
                            "source": "node:collect_notes.summary",
                        }
                    ],
                    "outputs": [
                        {
                            "name": "receipt",
                            "value_type": "auxos.receipt.v1",
                            "sensitivity": "workspace",
                        }
                    ],
                    "side_effects": [
                        {
                            "kind": "external_dispatch",
                            "destination_identity": "https://releases.auxos.example/v1/publish",
                            "deduplication_mode": "idempotency_key",
                            "requires_approval": True,
                        }
                    ],
                    "deadline_ms": 4000,
                    "max_spend": _sample_budget(),
                    "cancellation_rule": _sample_cancellation(),
                    "depends_on": ["collect_notes"],
                },
            ],
            "supervised_loops": [],
        },
        "budget": _sample_budget(),
        "cancellation": _sample_cancellation(),
        "created_epoch_ms": 1797546000000,
    }
    if overrides:
        base.update(overrides)
    body = {k: v for k, v in base.items() if k != "task_id"}
    task_id = at.domain_sha256_hex(
        "auxos.task.v1.task_id", at.to_canonical_json(body).encode("utf-8")
    )
    base["task_id"] = base.get("task_id", task_id)
    return at.to_canonical_json(base).encode("utf-8")


class TestAuxOSTasks(unittest.TestCase):
    def test_canonical_unicode_code_point_key_order(self) -> None:
        raw = '{"z":1,"\U0001f600":2,"\ue000":3,"a":4}'.encode("utf-8")
        parsed = at.parse_strict_json(raw)
        self.assertEqual(
            at.to_canonical_json(parsed),
            '{"a":4,"z":1,"\ue000":3,"\U0001f600":2}',
        )

    def test_strict_json_rejections(self) -> None:
        for bad in (
            b'{"a":1,"a":2}',
            b'{"a":1.0}',
            b'{"a":1e3}',
            b'{"a":-0}',
            b'{"a":NaN}',
            b'{"a":"\\uD800"}',
        ):
            with self.assertRaises(at.TaskError) as ctx:
                at.parse_strict_json(bad)
            self.assertEqual(ctx.exception.code, at.ErrorCode.INVALID_SCHEMA)

    def test_task_contract_and_approval_drift(self) -> None:
        raw = _build_contract_bytes()
        doc = at.parse_and_validate(raw)
        self.assertEqual(doc.kind, "task_contract")
        self.assertEqual(doc.canonical_json().encode("utf-8"), raw)
        assert isinstance(doc.value, at.TaskContract)

        payload_digest = _hex("release-payload-v1")
        ctx = at.approval_context_from_contract(
            doc.value,
            "publish_release",
            payload_digest,
            1797546100000,
            "auxos.policy.2026-12-17.v1",
        )
        draft_binding = at.ApprovalBinding(
            approval_id="",
            approver_principal="user:robert",
            canonical_plan_digest=ctx.canonical_plan_digest,
            payload_digest=ctx.payload_digest,
            destination_identity=ctx.destination_identity,
            pinned_input_versions=ctx.pinned_input_versions,
            expiry_epoch_ms=1797546600000,
            policy_version=ctx.policy_version,
        )
        binding = at.ApprovalBinding(
            approval_id=draft_binding.derive_approval_id(),
            approver_principal=draft_binding.approver_principal,
            canonical_plan_digest=draft_binding.canonical_plan_digest,
            payload_digest=draft_binding.payload_digest,
            destination_identity=draft_binding.destination_identity,
            pinned_input_versions=draft_binding.pinned_input_versions,
            expiry_epoch_ms=draft_binding.expiry_epoch_ms,
            policy_version=draft_binding.policy_version,
        )
        at.verify_approval_binding(binding, ctx)

        mutations = [
            at.ApprovalDispatchContext(
                canonical_plan_digest=_hex("other-plan"),
                payload_digest=ctx.payload_digest,
                destination_identity=ctx.destination_identity,
                pinned_input_versions=ctx.pinned_input_versions,
                current_epoch_ms=ctx.current_epoch_ms,
                policy_version=ctx.policy_version,
            ),
            at.ApprovalDispatchContext(
                canonical_plan_digest=ctx.canonical_plan_digest,
                payload_digest=_hex("other-payload"),
                destination_identity=ctx.destination_identity,
                pinned_input_versions=ctx.pinned_input_versions,
                current_epoch_ms=ctx.current_epoch_ms,
                policy_version=ctx.policy_version,
            ),
            at.ApprovalDispatchContext(
                canonical_plan_digest=ctx.canonical_plan_digest,
                payload_digest=ctx.payload_digest,
                destination_identity="https://other.example/publish",
                pinned_input_versions=ctx.pinned_input_versions,
                current_epoch_ms=ctx.current_epoch_ms,
                policy_version=ctx.policy_version,
            ),
            at.ApprovalDispatchContext(
                canonical_plan_digest=ctx.canonical_plan_digest,
                payload_digest=ctx.payload_digest,
                destination_identity=ctx.destination_identity,
                pinned_input_versions=[
                    at.PinnedInputVersion(
                        object_id=ctx.pinned_input_versions[0].object_id,
                        content_digest=_hex("mutated-note"),
                    )
                ],
                current_epoch_ms=ctx.current_epoch_ms,
                policy_version=ctx.policy_version,
            ),
            at.ApprovalDispatchContext(
                canonical_plan_digest=ctx.canonical_plan_digest,
                payload_digest=ctx.payload_digest,
                destination_identity=ctx.destination_identity,
                pinned_input_versions=ctx.pinned_input_versions,
                current_epoch_ms=binding.expiry_epoch_ms,
                policy_version=ctx.policy_version,
            ),
            at.ApprovalDispatchContext(
                canonical_plan_digest=ctx.canonical_plan_digest,
                payload_digest=ctx.payload_digest,
                destination_identity=ctx.destination_identity,
                pinned_input_versions=ctx.pinned_input_versions,
                current_epoch_ms=ctx.current_epoch_ms,
                policy_version="auxos.policy.2026-12-18.v2",
            ),
        ]
        for mutated in mutations:
            with self.assertRaises(at.TaskError) as exc:
                at.verify_approval_binding(binding, mutated)
            self.assertEqual(exc.exception.code, at.ErrorCode.STALE_APPROVAL)

    def test_rejects_ambiguous_target_cycle_and_unknown_required_field(self) -> None:
        raw_wildcard = _build_contract_bytes(
            {
                "pinned_inputs": [
                    {
                        "binding_name": "project_notes",
                        "object_id": "obj://workspace/notes/*.md",
                        "content_digest": _hex("sample-note-v1"),
                        "allowed_readers": ["user:robert"],
                        "sensitivity": "workspace",
                        "origin": "user.local_file",
                        "resolution": "explicit",
                    }
                ]
            }
        )
        with self.assertRaises(at.TaskError) as exc:
            at.parse_and_validate(raw_wildcard)
        self.assertEqual(exc.exception.code, at.ErrorCode.AMBIGUOUS_TARGET)

        unknown_ext = (
            b'{"schema_version":"auxos.task.v1","kind":"budget","must_understand":["v2_ext"],'
            b'"cpu_ms":100,"memory_bytes":1024,"storage_bytes":0,"device_units":0,'
            b'"external_calls":0,"max_delegation_depth":0}'
        )
        with self.assertRaises(at.TaskError) as exc:
            at.parse_and_validate(unknown_ext)
        self.assertEqual(exc.exception.code, at.ErrorCode.UNKNOWN_REQUIRED_FIELD)

    def test_fixtures_directory_if_present(self) -> None:
        fixtures_dir = PYTHON_DIR.parent / "fixtures" / "v1"
        valid_dir = fixtures_dir / "valid"
        manifest_path = fixtures_dir / "invalid" / "manifest.json"
        if not valid_dir.exists() or not manifest_path.exists():
            return
        for path in sorted(valid_dir.glob("*.json")):
            doc = at.parse_and_validate(path.read_bytes())
            reparsed = at.parse_and_validate(doc.canonical_json().encode("utf-8"))
            self.assertEqual(doc.canonical_json(), reparsed.canonical_json())
            self.assertEqual(doc.stable_id(), reparsed.stable_id())
        manifest = at.parse_strict_json(manifest_path.read_bytes())
        for entry in manifest["cases"]:
            case_path = fixtures_dir / "invalid" / entry["file"]
            expected = at.ErrorCode(entry["expected_error"])
            with self.assertRaises(at.TaskError, msg=entry["file"]) as exc:
                if entry["command"] == "verify-approval":
                    at.parse_and_verify_approval_bundle(case_path.read_bytes())
                else:
                    at.parse_and_validate(case_path.read_bytes())
            self.assertEqual(exc.exception.code, expected, msg=entry["file"])

    def test_differential_parity_regressions(self) -> None:
        # B1: ASCII separators U+001C..=U+001F rejected consistently as blank strings.
        for esc in ("\\u001c", "\\u001d", "\\u001e", "\\u001f"):
            raw = (
                '{"schema_version":"auxos.task.v1","kind":"error_record","code":"InvalidSchema",'
                f'"message":"{esc}","field_path":null,"task_id":null,"node_id":null,'
                '"retryable":false,"recorded_epoch_ms":0}'
            ).encode("utf-8")
            with self.assertRaises(at.TaskError) as exc:
                at.parse_and_validate(raw)
            self.assertEqual(exc.exception.code, at.ErrorCode.INVALID_SCHEMA)

        # B2: Kelvin sign U+212A is NOT folded to ASCII 'k' for alias prefix matching.
        raw_kelvin = _build_contract_bytes(
            {
                "pinned_inputs": [
                    {
                        "binding_name": "project_notes",
                        "object_id": "pic\u212a:notes",
                        "content_digest": _hex("sample-note-v1"),
                        "allowed_readers": ["user:robert"],
                        "sensitivity": "workspace",
                        "origin": "user.local_file",
                        "resolution": "explicit",
                    }
                ]
            }
        )
        doc = at.parse_and_validate(raw_kelvin)
        self.assertEqual(doc.kind, "task_contract")

        # B3: >4300-digit JSON integer returns TaskError(InvalidSchema) instead of ValueError.
        huge = "9" * 5000
        raw_huge = (
            '{"schema_version":"auxos.task.v1","kind":"error_record","code":"InvalidSchema",'
            '"message":"ok","field_path":null,"task_id":null,"node_id":null,'
            f'"retryable":false,"recorded_epoch_ms":{huge}}}'
        ).encode("utf-8")
        with self.assertRaises(at.TaskError) as exc:
            at.parse_and_validate(raw_huge)
        self.assertEqual(exc.exception.code, at.ErrorCode.INVALID_SCHEMA)

        # M1: Shared (object_id, content_digest) under two bindings deduplicates in from_contract.
        raw_dup = _build_contract_bytes(
            {
                "pinned_inputs": [
                    {
                        "binding_name": "project_notes",
                        "object_id": "obj://workspace/notes/release-0",
                        "content_digest": _hex("sample-note-v1"),
                        "allowed_readers": ["user:robert"],
                        "sensitivity": "workspace",
                        "origin": "user.local_file",
                        "resolution": "explicit",
                    },
                    {
                        "binding_name": "project_notes_copy",
                        "object_id": "obj://workspace/notes/release-0",
                        "content_digest": _hex("sample-note-v1"),
                        "allowed_readers": ["user:robert"],
                        "sensitivity": "workspace",
                        "origin": "user.local_file",
                        "resolution": "explicit",
                    },
                ]
            }
        )
        dup_doc = at.parse_and_validate(raw_dup)
        assert isinstance(dup_doc.value, at.TaskContract)
        ctx = at.approval_context_from_contract(
            dup_doc.value,
            "publish_release",
            _hex("release-payload-v1"),
            1797546100000,
            "auxos.policy.2026-12-17.v1",
        )
        self.assertEqual(len(ctx.pinned_input_versions), 1)


if __name__ == "__main__":
    unittest.main()
