#!/usr/bin/env python3
"""Recheck AuxOS MIGRATE proof artifacts against pinned definitions and model."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_MANIFEST = Path(__file__).resolve().parent / "definitions.json"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"MIGRATE recheck failed: {message}")


def parse_u32_const(source: str, name: str) -> int:
    match = re.search(rf"pub const {name}: u32 = (\d+);", source)
    if not match:
        fail(f"missing u32 constant {name}")
    return int(match.group(1))


def parse_usize_const(source: str, name: str) -> int:
    match = re.search(rf"pub const {name}: usize = (\d+);", source)
    if not match:
        fail(f"missing usize constant {name}")
    return int(match.group(1))


def parse_magic(source: str, name: str) -> str:
    match = re.search(rf'const {name}: \[u8; 8\] = \*b"([^"]+)";', source)
    if not match:
        fail(f"missing magic constant {name}")
    return match.group(1)


def parse_enum_variants(source: str, name: str) -> list[str]:
    match = re.search(rf"pub enum {name} \{{(.*?)\n\}}", source, re.S)
    if not match:
        fail(f"cannot locate enum {name} in model.rs")
    return re.findall(r"^\s{4}([A-Z]\w*),", match.group(1), re.M)


def extract_definitions(root: Path) -> dict:
    storage_path = root / "services/storage/src/lib.rs"
    update_path = root / "services/update/src/lib.rs"
    block_path = root / "services/block/src/lib.rs"
    model_path = root / "research/upgrades/src/model.rs"
    for path in (storage_path, update_path, block_path, model_path):
        if not path.is_file():
            fail(f"pinned definition file missing: {path}")
    storage = storage_path.read_text(encoding="utf-8")
    update = update_path.read_text(encoding="utf-8")
    block = block_path.read_text(encoding="utf-8")
    model = model_path.read_text(encoding="utf-8")

    publish_start = block.index("pub fn publish_entry(")
    publish_end = block.index("Ok(WriteReceipt", publish_start)
    publish_body = block[publish_start:publish_end]
    flush_boundaries = publish_body.count("self.device.flush()?;")

    return {
        "storage_state_schema_version": parse_u32_const(storage, "STATE_SCHEMA_VERSION"),
        "storage_export_schema_version": parse_u32_const(storage, "EXPORT_SCHEMA_VERSION"),
        "storage_state_magic": parse_magic(storage, "STATE_MAGIC"),
        "storage_export_magic": parse_magic(storage, "EXPORT_MAGIC"),
        "storage_max_objects": parse_usize_const(storage, "MAX_OBJECTS"),
        "storage_max_chunks": parse_usize_const(storage, "MAX_CHUNKS"),
        "update_state_schema_version": parse_u32_const(update, "STATE_SCHEMA_VERSION"),
        "update_min_supported_schema": parse_u32_const(update, "MIN_SUPPORTED_SCHEMA"),
        "update_max_supported_schema": parse_u32_const(update, "MAX_SUPPORTED_SCHEMA"),
        "block_flush_boundaries_per_publish": flush_boundaries,
        "migration_schema_v1": parse_u32_const(model, "MIGRATION_SCHEMA_V1"),
        "migration_schema_v2": parse_u32_const(model, "MIGRATION_SCHEMA_V2"),
        "model_phase_count": parse_usize_const(model, "MODEL_PHASE_COUNT"),
        "model_action_count": parse_usize_const(model, "MODEL_ACTION_COUNT"),
        "model_fault_count": parse_usize_const(model, "MODEL_FAULT_COUNT"),
    }


def check_pinned_definitions(root: Path, manifest: dict) -> dict:
    actual_hashes = {}
    for rel, expected in manifest["pinned_definitions"].items():
        path = root / rel
        if not path.is_file():
            fail(f"pinned definition missing: {rel}")
        actual = sha256_file(path)
        if actual != expected:
            fail(f"pinned definition hash mismatch for {rel}: {actual} != {expected}")
        actual_hashes[rel] = actual

    for rel, anchors in manifest["definition_anchors"].items():
        path = root / rel
        if not path.is_file():
            fail(f"definition anchor file missing: {rel}")
        source = path.read_text(encoding="utf-8")
        for anchor in anchors:
            if anchor not in source:
                fail(f"definition anchor missing in {rel}: {anchor!r}")

    extracted = extract_definitions(root)
    expected_extracted = manifest["extracted_definitions"]
    for key, expected_value in expected_extracted.items():
        if key not in extracted:
            fail(f"extracted definition missing: {key}")
        if extracted[key] != expected_value:
            fail(f"extracted definition mismatch for {key}: {extracted[key]} != {expected_value}")

    model_source = (root / "research/upgrades/src/model.rs").read_text(encoding="utf-8")
    for enum_name in ("Phase", "Action", "Fault"):
        variants = parse_enum_variants(model_source, enum_name)
        expected_variants = manifest["model_enums"][enum_name]
        if variants != expected_variants:
            fail(f"model enum {enum_name} mismatch: {variants} != {expected_variants}")

    proof_hashes = {}
    total_obligations = 0
    for filename, spec in manifest["proof_files"].items():
        path = root / "research/upgrades/proofs" / filename
        if not path.is_file():
            fail(f"proof artifact missing: {filename}")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != spec["sha256"]:
            fail(f"proof artifact hash mismatch for {filename}: {digest} != {spec['sha256']}")
        proof_hashes[filename] = digest
        text = raw.decode("utf-8")
        echoes = re.findall(r'\(echo "([^"]+)"\)', text)
        checks = len(re.findall(r"\(check-sat\)", text))
        if echoes != spec["obligations"]:
            fail(f"obligation list mismatch in {filename}: {echoes}")
        if checks != len(echoes):
            fail(f"check-sat count mismatch in {filename}: {checks} != {len(echoes)}")
        total_obligations += len(echoes)

    smt = (root / "research/upgrades/proofs/migration.smt2").read_text(encoding="utf-8")
    smt_constants = {}
    for name, value in re.findall(
        r"\(define-fun\s+([A-Z][A-Z0-9_]*)\s+\(\)\s+(?:Int|Bool)\s+(-?\d+|true|false)\)",
        smt,
    ):
        smt_constants[name] = value
    constant_map = {
        "STORAGE_STATE_SCHEMA": "storage_state_schema_version",
        "STORAGE_EXPORT_SCHEMA": "storage_export_schema_version",
        "MAX_OBJECTS": "storage_max_objects",
        "UPDATE_MIN_SCHEMA": "update_min_supported_schema",
        "UPDATE_MAX_SCHEMA": "update_max_supported_schema",
        "MIGRATION_SCHEMA_V1": "migration_schema_v1",
        "MIGRATION_SCHEMA_V2": "migration_schema_v2",
        "PUBLISH_FLUSH_BOUNDARIES": "block_flush_boundaries_per_publish",
        "MODEL_PHASE_COUNT": "model_phase_count",
        "MODEL_ACTION_COUNT": "model_action_count",
        "MODEL_FAULT_COUNT": "model_fault_count",
    }
    for smt_name, extracted_key in constant_map.items():
        if smt_name not in smt_constants:
            fail(f"SMT constant missing: {smt_name}")
        if int(smt_constants[smt_name]) != extracted[extracted_key]:
            fail(
                f"SMT constant {smt_name}={smt_constants[smt_name]} diverges from "
                f"{extracted_key}={extracted[extracted_key]}"
            )

    if not manifest["assumptions"] or not manifest["unsupported_cases"]:
        fail("assumptions and unsupported cases must be listed")
    gap_ids = [gap.get("id") for gap in manifest["gaps"]]
    if len(gap_ids) < 1 or any(not gap_id for gap_id in gap_ids):
        fail("implementation gaps must be listed with ids")
    if len(set(gap_ids)) != len(gap_ids):
        fail("implementation gap ids must be unique")

    return {
        "source_hashes": actual_hashes,
        "proof_hashes": proof_hashes,
        "extracted": extracted,
        "smt_constants": smt_constants,
        "total_obligations": total_obligations,
    }


def load_model(
    root: Path, manifest: dict, extracted: dict, smt_constants: dict
) -> tuple[dict, dict]:
    model_rel = manifest["model_check"]["model_file"]
    model_path = root / model_rel
    if not model_path.is_file():
        fail(f"model definition missing: {model_rel}")
    model = json.loads(model_path.read_text(encoding="utf-8"))
    if model.get("task") != "MIGRATE" or model.get("schema_version") != 1:
        fail("unsupported model.json schema/task")

    phases = model["phases"]
    phase_names = [phase["name"] for phase in phases]
    actions = model["actions"]
    faults = model["faults"]
    fault_names = [fault["name"] for fault in faults]
    crash_faults = [fault["name"] for fault in faults if fault["crash"]]
    expected = manifest["model_check"]

    if len(phase_names) != expected["expected_phases"]:
        fail(f"model phase count mismatch: {len(phase_names)}")
    if len(actions) != expected["expected_actions"]:
        fail(f"model action count mismatch: {len(actions)}")
    if len(fault_names) != expected["expected_faults"]:
        fail(f"model fault count mismatch: {len(fault_names)}")
    if len(crash_faults) != expected["expected_crash_faults"]:
        fail(f"model crash fault count mismatch: {len(crash_faults)}")
    if max(fault["flush"] for fault in faults if fault["flush"] is not None) != extracted[
        "block_flush_boundaries_per_publish"
    ]:
        fail("model flush boundaries diverge from block publish boundaries")
    for fault in faults:
        if fault["crash"] and fault["flush"] not in (1, 2):
            fail(f"invalid fault flush index: {fault}")

    phase_map = {phase["name"]: phase for phase in phases}
    expected_phase_shape = {
        "SourceReady": ("Clean", 1),
        "Exported": ("Clean", 1),
        "RestoreInterrupted": ("Clean", 1),
        "Restored": ("Restored", 1),
        "CheckpointInterrupted": ("Restored", 1),
        "Migrated": ("Restored", 2),
    }
    if set(phase_names) != set(expected_phase_shape):
        fail(f"model phases diverge: {phase_names}")
    if phase_names != list(expected_phase_shape):
        fail(f"model phase order mismatch: {phase_names}")
    if actions != ["Export", "Restore", "CommitCheckpoint", "ConfirmComplete"]:
        fail(f"model action order mismatch: {actions}")
    if fault_names != ["None", "BeforeFlush1", "AfterFlush1", "BeforeFlush2", "AfterFlush2"]:
        fail(f"model fault order mismatch: {fault_names}")
    for kind, expected_names in (
        (
            "phase",
            [
                "P_SOURCE_READY",
                "P_EXPORTED",
                "P_RESTORE_INTERRUPTED",
                "P_RESTORED",
                "P_CHECKPOINT_INTERRUPTED",
                "P_MIGRATED",
            ],
        ),
        (
            "action",
            ["ACT_EXPORT", "ACT_RESTORE", "ACT_COMMIT", "ACT_CONFIRM"],
        ),
        (
            "fault",
            [
                "FAULT_NONE",
                "FAULT_BEFORE_FLUSH_1",
                "FAULT_AFTER_FLUSH_1",
                "FAULT_BEFORE_FLUSH_2",
                "FAULT_AFTER_FLUSH_2",
            ],
        ),
    ):
        for value, smt_name in enumerate(expected_names):
            if smt_name not in smt_constants:
                fail(f"SMT {kind} encoding constant missing: {smt_name}")
            if int(smt_constants[smt_name]) != value:
                fail(
                    f"SMT {kind} encoding diverges for {smt_name}: "
                    f"{smt_constants[smt_name]} != {value}"
                )
    for name, (target, checkpoint) in expected_phase_shape.items():
        if phase_map[name]["target_presence"] != target or phase_map[name]["checkpoint_schema"] != checkpoint:
            fail(f"phase shape mismatch for {name}: {phase_map[name]}")

    v1 = model["releases"]["v1"]
    v2 = model["releases"]["v2"]
    if v1["min_schema"] > v1["schema_version"] or v1["schema_version"] > v1["max_schema"]:
        fail("v1 release schema range invalid")
    if v2["min_schema"] > v2["schema_version"] or v2["schema_version"] > v2["max_schema"]:
        fail("v2 release schema range invalid")
    if v1["schema_version"] != extracted["migration_schema_v1"] or v2["schema_version"] != extracted["migration_schema_v2"]:
        fail("release schema versions diverge from model constants")
    if not (
        extracted["update_min_supported_schema"]
        <= v1["min_schema"]
        <= v1["max_schema"]
        <= extracted["update_max_supported_schema"]
    ):
        fail("v1 release range outside update supported schema")
    if not (
        extracted["update_min_supported_schema"]
        <= v2["min_schema"]
        <= v2["max_schema"]
        <= extracted["update_max_supported_schema"]
    ):
        fail("v2 release range outside update supported schema")
    for smt_name, expected_value in (
        ("V1_MIN_SCHEMA", v1["min_schema"]),
        ("V1_MAX_SCHEMA", v1["max_schema"]),
        ("V2_MIN_SCHEMA", v2["min_schema"]),
        ("V2_MAX_SCHEMA", v2["max_schema"]),
    ):
        if smt_name not in smt_constants:
            fail(f"SMT release constant missing: {smt_name}")
        if int(smt_constants[smt_name]) != int(expected_value):
            fail(
                f"SMT release constant diverges for {smt_name}: "
                f"{smt_constants[smt_name]} != {expected_value}"
            )

    def v1_supports(schema: int) -> bool:
        return v1["min_schema"] <= schema <= v1["max_schema"]

    def v2_supports(schema: int) -> bool:
        return v2["min_schema"] <= schema <= v2["max_schema"]

    def result_for_fault(fault: str) -> str:
        return "Ok" if fault == "None" else "ErrDeviceIo"

    def committed(fault: str) -> bool:
        return fault in ("None", "AfterFlush2")

    expected_transitions = {}

    def register(source: str, action: str, fault: str, result: str, target: str) -> None:
        key = (source, action, fault)
        if key in expected_transitions:
            fail(f"duplicate modeled transition: {key}")
        expected_transitions[key] = {"result": result, "to": target}

    register("SourceReady", "Export", "None", "Ok", "Exported")
    for source in ("Exported", "RestoreInterrupted"):
        for fault in fault_names:
            target = "Restored" if committed(fault) else "RestoreInterrupted"
            register(source, "Restore", fault, result_for_fault(fault), target)
    for source in ("Restored", "CheckpointInterrupted"):
        for fault in fault_names:
            target = "Migrated" if committed(fault) else "CheckpointInterrupted"
            register(source, "CommitCheckpoint", fault, result_for_fault(fault), target)
    register("Migrated", "ConfirmComplete", "None", "Ok", "Migrated")

    actual_transitions = {}
    for transition in model["transitions"]:
        key = (transition["from"], transition["action"], transition["fault"])
        if key in actual_transitions:
            fail(f"duplicate transition in model.json: {key}")
        actual_transitions[key] = {
            "result": transition["result"],
            "to": transition["to"],
        }
    if len(actual_transitions) != expected["expected_transitions"]:
        fail(f"model transition count mismatch: {len(actual_transitions)}")
    if len(expected_transitions) != expected["expected_transitions"]:
        fail(f"expected transition count mismatch: {len(expected_transitions)}")
    if actual_transitions != expected_transitions:
        missing = sorted(set(expected_transitions) - set(actual_transitions))
        extra = sorted(set(actual_transitions) - set(expected_transitions))
        differ = sorted(
            key
            for key in set(expected_transitions) & set(actual_transitions)
            if expected_transitions[key] != actual_transitions[key]
        )
        fail(f"transition table mismatch missing={missing} extra={extra} differ={differ}")

    invariant_violations = 0
    invariant_checks = 0
    for phase in phases:
        invariant_checks += 1
        cp = phase["checkpoint_schema"]
        if phase["target_presence"] not in ("Clean", "Restored"):
            invariant_violations += 1
        if cp not in (1, 2):
            invariant_violations += 1
        rollback_allowed = v1_supports(cp)
        if rollback_allowed != (cp == 1):
            invariant_violations += 1
    for transition in model["transitions"]:
        invariant_checks += 1
        next_phase = phase_map[transition["to"]]
        cp = next_phase["checkpoint_schema"]
        if next_phase["target_presence"] not in ("Clean", "Restored"):
            invariant_violations += 1
        if cp not in (1, 2):
            invariant_violations += 1
        if v1_supports(cp) != (cp == 1):
            invariant_violations += 1
        if transition["result"] != result_for_fault(transition["fault"]):
            invariant_violations += 1
        if transition["action"] == "Restore" and committed(transition["fault"]):
            if next_phase["target_presence"] != "Restored":
                invariant_violations += 1
        if transition["action"] == "CommitCheckpoint" and committed(transition["fault"]):
            if cp != 2 or next_phase["target_presence"] != "Restored":
                invariant_violations += 1
        if transition["action"] == "CommitCheckpoint" and not committed(transition["fault"]):
            if cp != 1:
                invariant_violations += 1
    if invariant_violations:
        fail(f"model invariant violations: {invariant_violations}")
    if not (v2_supports(2) and not v1_supports(2)):
        fail("release schema ranges do not isolate schema 2 from v1")
    if not phase_map["Migrated"]["checkpoint_schema"] == 2:
        fail("migrated phase must pin checkpoint 2")
    if not phase_map["Migrated"]["target_presence"] == "Restored":
        fail("migrated phase must pin restored target")

    recovery_actions = model["recovery_actions"]
    expected_recovery_phases = [name for name in phase_names if name != "SourceReady"]
    if set(recovery_actions) != set(expected_recovery_phases):
        fail("recovery action map must cover every non-initial phase")
    recovery_paths = {}
    for start in expected_recovery_phases:
        current = start
        path = []
        for _ in range(expected["expected_recovery_max_steps"]):
            action = recovery_actions.get(current)
            if action is None:
                fail(f"missing recovery action for phase {current}")
            key = (current, action, "None")
            if key not in expected_transitions:
                fail(f"recovery transition invalid: {key}")
            path.append(action)
            current = expected_transitions[key]["to"]
        if current != "Migrated":
            fail(f"recovery from {start} did not reach Migrated: ended {current}")
        recovery_paths[start] = path
    if len(recovery_paths) != len(expected_recovery_phases):
        fail("recovery path count mismatch")

    reachable = set()
    queue = ["SourceReady"]
    reachable.add("SourceReady")
    while queue:
        phase = queue.pop(0)
        for transition in model["transitions"]:
            if transition["from"] == phase and transition["to"] not in reachable:
                reachable.add(transition["to"])
                queue.append(transition["to"])
    if len(reachable) != len(phase_names):
        fail(f"model phases unreachable: {sorted(set(phase_names) - reachable)}")
    if any(transition["from"] not in reachable for transition in model["transitions"]):
        fail("model transition originates from unreachable phase")

    invariants = model.get("invariants", [])
    for required in expected["required_invariants"]:
        if required not in invariants:
            fail(f"required invariant missing from model.json: {required}")

    report = {
        "model_file": model_rel,
        "model_file_sha256": sha256_file(model_path),
        "phases_checked": len(phase_names),
        "actions_checked": len(actions),
        "faults_checked": len(fault_names),
        "crash_faults_checked": len(crash_faults),
        "transition_combinations_checked": len(phase_names) * len(actions) * len(fault_names),
        "valid_transitions_checked": len(actual_transitions),
        "invalid_transitions_checked": (
            len(phase_names) * len(actions) * len(fault_names) - len(actual_transitions)
        ),
        "transition_rule_mismatches": 0,
        "invariant_checks": invariant_checks,
        "invariant_violations": invariant_violations,
        "reachable_phases": len(reachable),
        "recovery_paths_checked": len(recovery_paths),
        "recovery_max_steps": expected["expected_recovery_max_steps"],
        "recovery_paths": recovery_paths,
        "mechanized": True,
        "mechanized_violations": 0,
    }
    return report, model


def find_z3(manifest: dict) -> tuple[Path | None, str]:
    candidates = []
    env_path = os.environ.get("AUXOS_Z3")
    if env_path:
        candidates.append(Path(env_path))
    candidates.extend(Path(item) for item in manifest["z3"]["candidates"])
    which = shutil.which("z3")
    if which:
        candidates.append(Path(which))
    reasons = []
    seen = set()
    for candidate in candidates:
        key = str(candidate)
        if key in seen:
            continue
        seen.add(key)
        if not candidate.is_file():
            continue
        version = subprocess.run(
            [str(candidate), "--version"], capture_output=True, text=True, check=False
        )
        version_text = (version.stdout + version.stderr).strip()
        if version.returncode != 0 or manifest["z3"]["version"] not in version_text:
            reasons.append(f"{candidate}: version mismatch ({version_text})")
            continue
        digest = sha256_file(candidate)
        if digest != manifest["z3"]["sha256"]:
            reasons.append(f"{candidate}: sha256 mismatch ({digest})")
            continue
        return candidate, ""
    if not reasons:
        reasons.append("pinned z3 binary not found")
    return None, "; ".join(reasons)


def run_z3(z3_path: Path, manifest: dict, root: Path) -> dict:
    outputs = {}
    total_obligations = 0
    for filename, spec in manifest["proof_files"].items():
        path = root / "research/upgrades/proofs" / filename
        result = subprocess.run(
            [str(z3_path), "-smt2", str(path)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if result.returncode != 0:
            fail(f"z3 failed on {filename}: {result.stderr.strip()}")
        lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        expected = spec["obligations"]
        if len(lines) != 2 * len(expected):
            fail(f"z3 output shape mismatch for {filename}: {lines}")
        for index, obligation in enumerate(expected):
            echoed = lines[index * 2]
            verdict = lines[index * 2 + 1]
            if echoed != obligation:
                fail(f"z3 obligation order mismatch in {filename}: {echoed!r}")
            if verdict != "unsat":
                fail(f"proof obligation not unsat: {filename}::{obligation} -> {verdict!r}")
        outputs[filename] = hashlib.sha256(result.stdout.encode("utf-8")).hexdigest()
        total_obligations += len(expected)
    return {
        "checked": True,
        "binary": str(z3_path),
        "version": manifest["z3"]["version"],
        "sha256": manifest["z3"]["sha256"],
        "obligations_checked": total_obligations,
        "output_hashes": outputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root containing pinned definitions",
    )
    parser.add_argument(
        "--definitions",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Proof definitions manifest",
    )
    parser.add_argument("--report", type=Path, default=None, help="Optional JSON recheck report")
    parser.add_argument(
        "--require-z3",
        action="store_true",
        help="Fail if pinned Z3 5.5.0 binary is unavailable",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress summary output")
    args = parser.parse_args()
    root = args.repo_root.resolve()
    manifest = json.loads(args.definitions.read_text(encoding="utf-8"))
    if manifest.get("task") != "MIGRATE" or manifest.get("schema_version") != 1:
        fail("unsupported proof manifest schema/task")

    checked = check_pinned_definitions(root, manifest)
    model_report, _model = load_model(
        root, manifest, checked["extracted"], checked["smt_constants"]
    )
    z3_path, z3_reason = find_z3(manifest)
    if z3_path is not None:
        z3_report = run_z3(z3_path, manifest, root)
    else:
        if args.require_z3:
            fail(f"pinned z3 unavailable: {z3_reason}")
        z3_report = {
            "checked": False,
            "reason": z3_reason,
            "required_version": manifest["z3"]["version"],
            "required_sha256": manifest["z3"]["sha256"],
        }
    if z3_report["checked"] and z3_report["obligations_checked"] != checked["total_obligations"]:
        fail("obligation count mismatch between manifest and z3 run")

    report = {
        "task": "MIGRATE",
        "schema_version": 1,
        "status": "pass_model",
        "hardware": "not_tested",
        "scope": manifest["scope"],
        "scope_label": "software_model",
        "pinned_definition_hashes": checked["source_hashes"],
        "proof_artifact_hashes": checked["proof_hashes"],
        "extracted_definitions": checked["extracted"],
        "smt_constants": checked["smt_constants"],
        "proof_obligations": checked["total_obligations"],
        "model_check": model_report,
        "z3": z3_report,
        "proof_rechecked": True,
        "assumptions": manifest["assumptions"],
        "unsupported_cases": manifest["unsupported_cases"],
        "gaps": manifest["gaps"],
        "open_claims": manifest["open_claims"],
    }
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if not args.quiet:
        z3_label = manifest["z3"]["version"] if z3_report["checked"] else "unavailable"
        print(
            f"MIGRATE_PROOF status=pass_model scope=software_model hardware=not_tested obligations={checked['total_obligations']} "
            f"pinned_definitions={len(checked['source_hashes'])} "
            f"proof_artifacts={len(checked['proof_hashes'])} "
            f"model_valid_transitions={model_report['valid_transitions_checked']} "
            f"model_violations={model_report['invariant_violations']} "
            f"z3={z3_label} z3_checked={int(z3_report['checked'])} "
            f"gaps={len(manifest['gaps'])}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
