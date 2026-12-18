#!/usr/bin/env python3
"""Deterministic software harness for the AuxOS Release 4 integration gate G4.

G4 requires self-hosting the next release on AuxOS, repeating the build/boot on an
independent clean machine, rerunning prior gates on declared configurations, comparing
byte-identical declared unsigned payloads, booting the result, interrupting activation
and restoring the previous version with acknowledged data intact, and publishing the
PROOF scope.

This harness executes only the software-verifiable parts available offline: manifest
digest verification, optional byte-for-byte comparison of two isolated unsigned payload
directories, PROOF scope verification/publication, prior-report aggregation, and a
software A/B activation interruption/restore rehearsal over the existing RECOVER update
model. Hardware, self-hosted AuxOS rebuilds, clean-machine repeat runs, and physical
boot remain explicit blockers; the gate therefore reports ``incomplete`` rather than
claiming a pass.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[2]
DECLARED_CONFIGS_REL = Path("verify/g4/declared_configs.json")
SIGNATURE_SUFFIXES = (".sig", ".sign", ".asc", ".p7s", ".pgp")
QEMU_REPORT_TASKS = ("BOOT", "CAPS", "IPC", "PORT", "SMP", "SURFACE", "VM")
PRIOR_GATE_IDS = ("G0", "G1", "G2", "G3")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

ACTIVATION_SCENARIOS = 18
ROLLBACK_SCENARIOS = 6
USER_DATA_SECTORS = 6
RECOVERY_MODEL_NAME = "auxos_g4_recovery_model"


class RehearsalFailure(Exception):
    """A deterministic invariant failure in an activation/restore rehearsal."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _resolve_contained_path(
    base: Path, relative: Any, label: str
) -> tuple[Path | None, str | None]:
    """Resolve a manifest-supplied relative path without escaping ``base``."""
    if not isinstance(relative, str) or not relative.strip():
        return None, f"{label} path missing or invalid"
    candidate_rel = Path(relative)
    if candidate_rel.is_absolute() or ".." in candidate_rel.parts:
        return None, f"{label} path escapes base directory: {relative}"
    base_resolved = base.resolve()
    candidate = (base_resolved / candidate_rel).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError:
        return None, f"{label} path escapes base directory: {relative}"
    return candidate, None


def check_declared_configs(repo_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    try:
        document = _read_json(repo_root / DECLARED_CONFIGS_REL)
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": "fail",
            "configurations": [],
            "failures": [f"declared configurations unreadable: {type(exc).__name__}"],
        }

    if not isinstance(document, dict):
        failures.append("declared configurations root is not an object")
        document = {}
    if document.get("schema_version") != 1:
        failures.append("declared configurations schema_version must be 1")
    if document.get("task") != "G4":
        failures.append("declared configurations task must be G4")

    raw_configs = document.get("configurations")
    if not isinstance(raw_configs, list) or not raw_configs:
        failures.append("declared configurations list is missing or empty")
        raw_configs = []

    configurations: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for entry in raw_configs:
        if not isinstance(entry, dict):
            failures.append("declared configuration entry is not an object")
            continue
        config_id = entry.get("id")
        role = entry.get("role")
        status = entry.get("status")
        target = entry.get("target")
        if not all(isinstance(value, str) and value for value in (config_id, role, status, target)):
            failures.append("declared configuration entry is missing id/role/status/target")
            continue
        if config_id in seen_ids:
            failures.append(f"duplicate declared configuration id: {config_id}")
            continue
        seen_ids.add(config_id)
        if status not in ("available", "blocked", "emulated_declared"):
            failures.append(f"unknown declared configuration status: {config_id}:{status}")
        configurations.append(dict(entry))

    try:
        registry = _read_json(repo_root / "platform/boards/registry.json")
        board_ids = {
            board["id"]
            for board in registry.get("boards", [])
            if isinstance(board, dict) and isinstance(board.get("id"), str)
        }
    except (OSError, json.JSONDecodeError, AttributeError):
        board_ids = set()
        failures.append("platform board registry unreadable")

    declared_board_ids = {
        entry.get("board_id")
        for entry in configurations
        if entry.get("declared_board") is True and isinstance(entry.get("board_id"), str)
    }
    if board_ids:
        missing_boards = sorted(declared_board_ids - board_ids)
        if missing_boards:
            failures.append(
                "declared board ids missing from platform registry: "
                + ", ".join(missing_boards)
            )
        unreferenced_boards = sorted(board_ids - declared_board_ids)
        if unreferenced_boards:
            failures.append(
                "platform registry boards missing from declared configurations: "
                + ", ".join(unreferenced_boards)
            )

    try:
        pins = _read_json(repo_root / "build/pins.lock.json")
        pinned_host = pins["rust_host"]["host"]
    except (OSError, json.JSONDecodeError, KeyError, TypeError):
        pinned_host = None
    host_configs = [entry for entry in configurations if entry.get("status") == "available"]
    if len(host_configs) != 1:
        failures.append("exactly one available host configuration is required")
    elif pinned_host is not None and host_configs[0].get("target") != pinned_host:
        failures.append(
            "available host configuration target does not match pinned rust_host.host"
        )

    return {
        "status": "pass" if not failures else "fail",
        "configurations": configurations,
        "failures": failures,
    }


def verify_manifest_digests(repo_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    try:
        pins = _read_json(repo_root / "build/pins.lock.json")
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": "fail",
            "mode": "manifest_digests",
            "failures": [f"pins manifest unreadable: {type(exc).__name__}"],
        }
    if not isinstance(pins, dict):
        return {
            "status": "fail",
            "mode": "manifest_digests",
            "failures": ["pins manifest root is not an object"],
        }

    pins_path = repo_root / "build/pins.lock.json"
    pins_sha = sha256_file(pins_path)
    if pins.get("schema_version") != 1:
        failures.append("pins schema_version must be 1")

    handoff = pins.get("handoff") if isinstance(pins.get("handoff"), dict) else {}
    graph_rel = handoff.get("graph_path", "planning/auxos.graph.json")
    roadmap_rel = handoff.get("roadmap_path", "planning/AuxOS-Roadmap.md")
    cargo_deps = (
        pins.get("cargo_dependencies")
        if isinstance(pins.get("cargo_dependencies"), dict)
        else {}
    )
    lock_rel = cargo_deps.get("lockfile", "Cargo.lock")
    definitions_rel = "proofs/authority/definitions.json"

    declared_paths = {
        "graph": (graph_rel, handoff.get("graph_sha256")),
        "roadmap": (roadmap_rel, handoff.get("roadmap_sha256")),
        "cargo_lock": (lock_rel, cargo_deps.get("lockfile_sha256")),
    }
    payload_digests: dict[str, str | None] = {}
    checks: dict[str, bool] = {}
    for label, (relative, expected) in sorted(declared_paths.items()):
        path, path_error = _resolve_contained_path(
            repo_root, relative, f"declared payload {label}"
        )
        if path_error is not None or path is None:
            failures.append(path_error or f"declared payload invalid: {relative}")
            payload_digests[str(relative)] = None
            checks[f"{label}_digest_matches"] = False
            continue
        if not path.is_file():
            failures.append(f"declared payload missing: {relative}")
            payload_digests[str(relative)] = None
            checks[f"{label}_digest_matches"] = False
            continue
        actual = sha256_file(path)
        payload_digests[str(relative)] = actual
        if not isinstance(expected, str) or not HEX64_RE.match(expected):
            failures.append(f"pins digest missing or malformed for {label}")
            checks[f"{label}_digest_matches"] = False
            continue
        digest_ok = actual == expected
        checks[f"{label}_digest_matches"] = digest_ok
        if not digest_ok:
            failures.append(f"declared digest mismatch for {label}")

    offline_ok = cargo_deps.get("offline") is True
    external_ok = cargo_deps.get("external_crates_allowed") == 0
    checks["cargo_offline"] = offline_ok
    checks["zero_external_crates"] = external_ok
    if not offline_ok:
        failures.append("pins cargo_dependencies.offline must be true")
    if not external_ok:
        failures.append("pins cargo_dependencies.external_crates_allowed must be 0")

    definitions_path = repo_root / definitions_rel
    definitions_sha: str | None = None
    if definitions_path.is_file():
        definitions_sha = sha256_file(definitions_path)
        payload_digests[definitions_rel] = definitions_sha
    else:
        failures.append("declared payload missing: proofs/authority/definitions.json")
        payload_digests[definitions_rel] = None

    payload_digests["build/pins.lock.json"] = pins_sha
    manifest_sha = sha256_bytes(canonical_json(payload_digests))

    return {
        "status": "pass" if not failures else "fail",
        "mode": "manifest_digests",
        "pins_manifest_sha256": pins_sha,
        "proof_definitions_sha256": definitions_sha,
        "declared_payload_digests": payload_digests,
        "declared_manifest_sha256": manifest_sha,
        "checks": checks,
        "failures": failures,
    }


def _collect_payload_files(root: Path) -> tuple[dict[str, Path], list[str], list[str]]:
    files: dict[str, Path] = {}
    signatures: list[str] = []
    symlinks: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current = Path(dirpath)
        for dirname in list(dirnames):
            path = current / dirname
            if path.is_symlink():
                symlinks.append(path.relative_to(root).as_posix())
                dirnames.remove(dirname)
        for filename in filenames:
            path = current / filename
            if path.is_symlink():
                symlinks.append(path.relative_to(root).as_posix())
                continue
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            if relative.lower().endswith(SIGNATURE_SUFFIXES):
                signatures.append(relative)
                continue
            files[relative] = path
    return files, signatures, symlinks


def _payload_manifest(files: dict[str, Path]) -> dict[str, Any]:
    entries = []
    for relative in sorted(files):
        data = files[relative].read_bytes()
        entries.append(
            {"path": relative, "size": len(data), "sha256": sha256_bytes(data)}
        )
    return {"schema_version": 1, "kind": "declared_unsigned_payloads", "files": entries}


def compare_unsigned_builds(build_a: Path, build_b: Path) -> dict[str, Any]:
    build_a = Path(build_a)
    build_b = Path(build_b)
    failures: list[str] = []
    mismatches: list[dict[str, Any]] = []
    if not build_a.is_dir() or not build_b.is_dir():
        missing = [
            label
            for label, path in (("build_a", build_a), ("build_b", build_b))
            if not path.is_dir()
        ]
        return {
            "status": "fail",
            "mode": "two_isolated_builds",
            "byte_identical": False,
            "unsigned": False,
            "payload_count": 0,
            "mismatches": [],
            "failures": [f"payload directory unavailable: {label}" for label in missing],
        }
    if build_a.resolve() == build_b.resolve():
        return {
            "status": "fail",
            "mode": "two_isolated_builds",
            "byte_identical": False,
            "unsigned": False,
            "payload_count": 0,
            "mismatches": [],
            "failures": ["build_a and build_b resolve to the same directory"],
        }

    files_a, signatures_a, symlinks_a = _collect_payload_files(build_a)
    files_b, signatures_b, symlinks_b = _collect_payload_files(build_b)
    signatures = sorted(set(signatures_a) | set(signatures_b))
    symlinks = sorted(set(symlinks_a) | set(symlinks_b))
    if signatures:
        failures.append(
            "unsigned payload bundle contains signature sidecars: "
            + ", ".join(signatures)
        )
    if symlinks:
        failures.append("unsigned payload bundle contains symlinks: " + ", ".join(symlinks))
    if not files_a or not files_b:
        failures.append("unsigned payload bundle is empty")

    manifest_a = _payload_manifest(files_a)
    manifest_b = _payload_manifest(files_b)
    manifest_a_bytes = canonical_json(manifest_a)
    manifest_b_bytes = canonical_json(manifest_b)
    manifest_a_sha = sha256_bytes(manifest_a_bytes)
    manifest_b_sha = sha256_bytes(manifest_b_bytes)

    for relative in sorted(set(files_a) | set(files_b)):
        if relative not in files_a:
            mismatches.append({"path": relative, "kind": "missing_on_a"})
            continue
        if relative not in files_b:
            mismatches.append({"path": relative, "kind": "missing_on_b"})
            continue
        try:
            data_a = files_a[relative].read_bytes()
            data_b = files_b[relative].read_bytes()
        except OSError as exc:
            mismatches.append(
                {"path": relative, "kind": "unreadable", "detail": type(exc).__name__}
            )
            continue
        if data_a != data_b:
            mismatches.append(
                {
                    "path": relative,
                    "kind": "content_mismatch",
                    "size_a": len(data_a),
                    "size_b": len(data_b),
                    "sha256_a": sha256_bytes(data_a),
                    "sha256_b": sha256_bytes(data_b),
                }
            )

    if manifest_a_bytes != manifest_b_bytes:
        failures.append("canonical unsigned payload manifests differ")
    if mismatches:
        failures.append(f"unsigned payload files differ: {len(mismatches)}")

    byte_identical = not failures and not mismatches
    return {
        "status": "pass" if byte_identical else "fail",
        "mode": "two_isolated_builds",
        "byte_identical": byte_identical,
        "unsigned": not signatures and not symlinks,
        "payload_count": len(files_a),
        "manifest_sha256": manifest_a_sha if byte_identical else None,
        "manifest_sha256_a": manifest_a_sha,
        "manifest_sha256_b": manifest_b_sha,
        "mismatches": mismatches,
        "failures": failures,
    }


def _verify_recorded_proof_evidence(
    repo_root: Path,
    failures: list[str],
    actual_proof: dict[str, str],
    actual_pinned: dict[str, str],
    total_obligations: int,
    open_concurrency_count: int,
    definitions: dict[str, Any],
) -> dict[str, Any]:
    evidence_dir = repo_root / "planning/evidence/PROOF"
    report_path = evidence_dir / "report.json"
    if not report_path.is_file():
        return {"status": "absent"}
    before = len(failures)
    try:
        report = _read_json(report_path)
    except (OSError, json.JSONDecodeError) as exc:
        failures.append(f"recorded PROOF report unreadable: {type(exc).__name__}")
        return {"status": "invalid"}
    if not isinstance(report, dict):
        failures.append("recorded PROOF report root is not an object")
        return {"status": "invalid"}
    if report.get("task") != "PROOF" or report.get("status") not in ("passed", "pass"):
        failures.append("recorded PROOF report task/status is not passed")

    artifacts = report.get("artifacts")
    if not isinstance(artifacts, dict):
        failures.append("recorded PROOF report artifacts missing")
        return {"status": "invalid"}
    if artifacts.get("obligations_checked") != total_obligations:
        failures.append("recorded PROOF obligations count mismatch")
    if artifacts.get("proof_artifact_hashes") != actual_proof:
        failures.append("recorded PROOF artifact hashes mismatch")
    if artifacts.get("pinned_definition_hashes") != actual_pinned:
        failures.append("recorded PROOF pinned definition hashes mismatch")
    if artifacts.get("open_concurrency_claims") != open_concurrency_count:
        failures.append("recorded PROOF open concurrency claim count mismatch")
    assumptions_value = definitions.get("assumptions")
    if not isinstance(assumptions_value, list):
        assumptions_value = []
    unsupported_value = definitions.get("unsupported_cases")
    if not isinstance(unsupported_value, list):
        unsupported_value = []
    if artifacts.get("assumptions_count") != len(assumptions_value):
        failures.append("recorded PROOF assumptions count mismatch")
    if artifacts.get("unsupported_cases_count") != len(unsupported_value):
        failures.append("recorded PROOF unsupported cases count mismatch")

    recheck_rel = artifacts.get("recheck_report")
    recheck_sha = artifacts.get("recheck_report_sha256")
    recheck_info: dict[str, Any] = {"report_sha256": sha256_file(report_path)}
    if not isinstance(recheck_rel, str):
        failures.append("recorded PROOF recheck report path missing")
    else:
        recheck_path, recheck_path_error = _resolve_contained_path(
            evidence_dir, recheck_rel, "recorded PROOF recheck report"
        )
        if recheck_path_error is not None or recheck_path is None:
            failures.append(recheck_path_error or "recorded PROOF recheck report invalid")
        elif not recheck_path.is_file():
            failures.append("recorded PROOF recheck report missing")
        else:
            actual_recheck_sha = sha256_file(recheck_path)
            recheck_info["recheck_report_sha256"] = actual_recheck_sha
            if actual_recheck_sha != recheck_sha:
                failures.append("recorded PROOF recheck report digest mismatch")
            try:
                recheck = _read_json(recheck_path)
            except (OSError, json.JSONDecodeError) as exc:
                failures.append(f"recorded PROOF recheck unreadable: {type(exc).__name__}")
                recheck = {}
            if not isinstance(recheck, dict):
                failures.append("recorded PROOF recheck root is not an object")
                recheck = {}
            if recheck.get("task") != "PROOF" or str(recheck.get("status", "")).upper() != "PASS":
                failures.append("recorded PROOF recheck task/status is not PASS")
            if recheck.get("obligations_checked") != total_obligations:
                failures.append("recorded PROOF recheck obligation count mismatch")
            if recheck.get("total_obligations") != total_obligations:
                failures.append("recorded PROOF recheck total obligation mismatch")
            if recheck.get("proof_artifact_hashes") != actual_proof:
                failures.append("recorded PROOF recheck artifact hashes mismatch")
            if recheck.get("pinned_definition_hashes") != actual_pinned:
                failures.append("recorded PROOF recheck pinned definition hashes mismatch")
            if recheck.get("open_concurrency_claims") != open_concurrency_count:
                failures.append("recorded PROOF recheck open concurrency count mismatch")
            if recheck.get("scope") != definitions.get("scope"):
                failures.append("recorded PROOF recheck scope mismatch")
            if recheck.get("unsupported_cases") != definitions.get("unsupported_cases"):
                failures.append("recorded PROOF recheck unsupported cases mismatch")
            if recheck.get("open_claims") != definitions.get("open_claims"):
                failures.append("recorded PROOF recheck open claims mismatch")

    recheck_info["status"] = "verified" if len(failures) == before else "invalid"
    return recheck_info


def check_proof_scope(repo_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    definitions_path = repo_root / "proofs/authority/definitions.json"
    try:
        definitions = _read_json(definitions_path)
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": "fail",
            "published": False,
            "proof_artifacts": 0,
            "obligations_checked": 0,
            "pinned_definitions": 0,
            "open_claims": 0,
            "open_concurrency_claims": 0,
            "scope_sha256": None,
            "publication": {},
            "failures": [f"proof definitions unreadable: {type(exc).__name__}"],
        }
    if not isinstance(definitions, dict):
        return {
            "status": "fail",
            "published": False,
            "proof_artifacts": 0,
            "obligations_checked": 0,
            "pinned_definitions": 0,
            "open_claims": 0,
            "open_concurrency_claims": 0,
            "scope_sha256": None,
            "publication": {},
            "failures": ["proof definitions root is not an object"],
        }
    if definitions.get("task") != "PROOF":
        failures.append("proof definitions task must be PROOF")

    pinned = definitions.get("pinned_definitions")
    actual_pinned: dict[str, str] = {}
    if not isinstance(pinned, dict) or not pinned:
        failures.append("proof pinned_definitions missing or empty")
        pinned = {}
    for relative, expected in sorted(pinned.items()):
        path, path_error = _resolve_contained_path(
            repo_root, relative, f"pinned definition {relative}"
        )
        if path_error is not None or path is None:
            failures.append(path_error or f"pinned definition invalid: {relative}")
            continue
        if not path.is_file():
            failures.append(f"pinned definition missing: {relative}")
            continue
        actual = sha256_file(path)
        actual_pinned[str(relative)] = actual
        if actual != expected:
            failures.append(f"pinned definition digest mismatch: {relative}")

    proof_specs = definitions.get("proof_files")
    actual_proof: dict[str, str] = {}
    obligations: dict[str, list[str]] = {}
    total_obligations = 0
    if not isinstance(proof_specs, dict) or not proof_specs:
        failures.append("proof proof_files missing or empty")
        proof_specs = {}
    for filename, spec in sorted(proof_specs.items()):
        path, path_error = _resolve_contained_path(
            repo_root / "proofs/authority",
            filename,
            f"proof artifact {filename}",
        )
        if path_error is not None or path is None:
            failures.append(path_error or f"proof artifact invalid: {filename}")
            continue
        if not path.is_file():
            failures.append(f"proof artifact missing: {filename}")
            continue
        raw = path.read_bytes()
        actual_proof[filename] = sha256_bytes(raw)
        expected_hashes = spec.get("sha256") if isinstance(spec, dict) else None
        if actual_proof[filename] != expected_hashes:
            failures.append(f"proof artifact digest mismatch: {filename}")
        text = raw.decode("utf-8", errors="replace")
        echoes = re.findall(r'\(echo "([^"]+)"\)', text)
        check_sats = len(re.findall(r"\(check-sat\)", text))
        expected_echoes = spec.get("obligations", []) if isinstance(spec, dict) else []
        if echoes != expected_echoes:
            failures.append(f"proof obligation list mismatch: {filename}")
        if check_sats != len(expected_echoes):
            failures.append(f"proof check-sat count mismatch: {filename}")
        obligations[filename] = echoes
        total_obligations += len(echoes)

    assumptions = definitions.get("assumptions")
    if not isinstance(assumptions, list) or not assumptions:
        failures.append("proof assumptions missing or empty")
        assumptions = []
    unsupported = definitions.get("unsupported_cases")
    if not isinstance(unsupported, list) or not unsupported:
        failures.append("proof unsupported_cases missing or empty")
        unsupported = []

    scope = definitions.get("scope")
    if not isinstance(scope, dict):
        failures.append("proof scope missing")
        scope = {}
    for field in ("abstract_model", "build_flags", "concrete_refinement", "concurrent_extension"):
        if not isinstance(scope.get(field), str) or not scope[field].strip():
            failures.append(f"proof scope missing {field}")
    if scope.get("machine_features") != []:
        failures.append("proof scope machine_features must be an empty list")

    open_claims = definitions.get("open_claims")
    if not isinstance(open_claims, list) or not open_claims:
        failures.append("proof open_claims missing or empty")
        open_claims = []
    seen_claim_ids: set[str] = set()
    for index, claim in enumerate(open_claims):
        if (
            not isinstance(claim, dict)
            or not all(
                isinstance(claim.get(field), str) and claim.get(field, "").strip()
                for field in ("id", "claim", "status")
            )
        ):
            failures.append(f"proof open_claim malformed at index {index}")
            continue
        if claim["id"] in seen_claim_ids:
            failures.append(f"proof open_claim duplicate id: {claim['id']}")
        seen_claim_ids.add(claim["id"])
    open_concurrency = [
        claim
        for claim in open_claims
        if isinstance(claim, dict)
        and claim.get("status") == "open"
        and "concurren" in str(claim.get("id", "")).lower()
    ]
    required_claim = next(
        (
            claim
            for claim in open_claims
            if isinstance(claim, dict)
            and claim.get("id") == "concurrent_transfer_weak_memory_refinement"
        ),
        None,
    )
    if required_claim is None or required_claim.get("status") != "open":
        failures.append(
            "open concurrency claim concurrent_transfer_weak_memory_refinement must remain open"
        )

    z3 = definitions.get("z3")
    if (
        not isinstance(z3, dict)
        or not isinstance(z3.get("version"), str)
        or not z3.get("version", "").strip()
        or not HEX64_RE.match(str(z3.get("sha256", "")))
    ):
        failures.append("proof z3 pin missing or malformed")
        z3 = {}

    recorded = _verify_recorded_proof_evidence(
        repo_root,
        failures,
        actual_proof,
        actual_pinned,
        total_obligations,
        len(open_concurrency),
        definitions,
    )

    publication = {
        "schema_version": 1,
        "task": "G4",
        "proof_task": "PROOF",
        "scope": scope,
        "obligations_checked": total_obligations,
        "proof_artifacts": actual_proof,
        "proof_obligations": obligations,
        "pinned_definitions": actual_pinned,
        "assumptions": assumptions,
        "unsupported_cases": unsupported,
        "open_claims": open_claims,
        "z3_pin": z3,
        "recorded_evidence": recorded,
    }
    scope_sha = sha256_bytes(canonical_json(publication))
    status = "pass" if not failures else "fail"
    return {
        "status": status,
        "published": status == "pass",
        "proof_artifacts": len(actual_proof),
        "obligations_checked": total_obligations,
        "pinned_definitions": len(actual_pinned),
        "open_claims": len(open_claims),
        "open_concurrency_claims": len(open_concurrency),
        "scope_sha256": scope_sha,
        "publication": publication,
        "failures": failures,
    }


def _load_recovery_model(repo_root: Path) -> Any:
    model_path = repo_root / "verify/recovery/model.py"
    if not model_path.is_file():
        raise FileNotFoundError(f"recovery model missing: {model_path}")
    module_name = f"{RECOVERY_MODEL_NAME}_{sha256_file(model_path)[:16]}"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, model_path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load recovery model spec")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_name, None)
        raise
    return module


def _user_sector(model: Any, label: str) -> bytes:
    digest = hashlib.sha256(f"auxos-g4-user-data:{label}".encode("utf-8")).digest()
    return (digest * ((model.SECTOR_SIZE + len(digest) - 1) // len(digest)))[
        : model.SECTOR_SIZE
    ]


def _extend_update_disk(model: Any, disk: Any) -> Any:
    sectors = disk.durable_sectors()
    if len(sectors) != model.UPDATE_SECTORS:
        raise RehearsalFailure("update_disk_shape", "unexpected formatted sector count")
    return model.PowerDisk.from_durable(
        sectors + [bytes(model.SECTOR_SIZE)] * USER_DATA_SECTORS
    )


def _write_user_data(model: Any, disk: Any, entries: dict[int, bytes]) -> None:
    for offset, data in entries.items():
        disk.write_sector(model.UPDATE_SECTORS + offset, data)
    disk.flush()


def _check_user_data(model: Any, disk: Any, expected: dict[int, bytes]) -> int:
    for offset, data in expected.items():
        actual = disk.read_sector(model.UPDATE_SECTORS + offset)
        if actual != data:
            raise RehearsalFailure(
                "acknowledged_data_lost", f"user data sector {offset} differed"
            )
    return len(expected)


def _complete_boot(
    model: Any, disk: Any, expected: dict[int, bytes], allowed: dict[int, bytes], phase: str
) -> tuple[Any, int]:
    booted = model.boot_update(disk, 1)
    if booted.version not in allowed or booted.payload != allowed[booted.version]:
        raise RehearsalFailure(
            "partial_roots",
            f"{phase}: booted unexpected version {booted.version}",
        )
    return booted, _check_user_data(model, disk, expected)


def _run_activation_case(model: Any, combo: int) -> dict[str, int]:
    boundary = 1 + combo % 3
    mode = model.CRASH_MODES[(combo // 3) % 3]
    torn = ((combo // 9) % 2) == 1
    plan = model.CrashPlan(boundary, mode, torn)
    seed = 0x4734_0001 + combo * 7919

    disk = _extend_update_disk(model, model.format_update_disk())
    expected = {
        offset: _user_sector(model, f"activation-{combo}-pre-{offset}")
        for offset in range(4)
    }
    _write_user_data(model, disk, expected)
    disk.arm(plan, model.SplitMix64(seed))
    v2_payload = f"g4-v2-payload-{combo}".encode("utf-8")

    machine = model.UpdateMachine.open(disk, 1)
    try:
        machine.apply_update(2, 1, v2_payload)
    except model.PowerLoss:
        pass
    else:
        raise RehearsalFailure("activation_not_interrupted", f"combo {combo}")

    recovered = model.PowerDisk.from_durable(disk.durable_sectors())
    checks = {"acknowledged_sector_checks": 0, "previous_roots": 0, "next_roots": 0}
    booted, checked = _complete_boot(
        model,
        recovered,
        expected,
        {1: b"base-v1", 2: v2_payload},
        f"activation-{combo}-post-crash",
    )
    checks["acknowledged_sector_checks"] += checked
    if booted.version == 1:
        checks["previous_roots"] += 1
    else:
        checks["next_roots"] += 1

    machine = model.UpdateMachine.open(recovered, 1)
    if machine.meta["pending"] != model.UPDATE_PENDING_NONE:
        machine.confirm()
    settled, checked = _complete_boot(
        model,
        recovered,
        expected,
        {1: b"base-v1", 2: v2_payload},
        f"activation-{combo}-settled",
    )
    checks["acknowledged_sector_checks"] += checked

    machine = model.UpdateMachine.open(recovered, 1)
    if settled.version == 2:
        machine.rollback(1 - machine.meta["active"])
        checks["rollback_restored"] = 1
    else:
        checks["rollback_restored"] = 0
    restored, checked = _complete_boot(
        model,
        recovered,
        expected,
        {1: b"base-v1"},
        f"activation-{combo}-restore-previous",
    )
    checks["acknowledged_sector_checks"] += checked
    if restored.version != 1:
        raise RehearsalFailure("previous_restore_mismatch", f"activation-{combo}")

    post = {
        offset: _user_sector(model, f"activation-{combo}-post-{offset}")
        for offset in (4, 5)
    }
    all_expected = dict(expected)
    all_expected.update(post)
    _write_user_data(model, recovered, post)
    machine = model.UpdateMachine.open(recovered, 1)
    v3_payload = f"g4-v3-payload-{combo}".encode("utf-8")
    machine.apply_update(3, 1, v3_payload)
    final, checked = _complete_boot(
        model,
        recovered,
        all_expected,
        {3: v3_payload},
        f"activation-{combo}-followup",
    )
    if final.version != 3:
        raise RehearsalFailure("followup_update_mismatch", f"activation-{combo}")
    checks["acknowledged_sector_checks"] += checked
    checks["followup_updates"] = 1
    return checks


def _run_rollback_case(model: Any, combo: int) -> dict[str, int]:
    mode = model.CRASH_MODES[combo % 3]
    torn = ((combo // 3) % 2) == 1
    plan = model.CrashPlan(1, mode, torn)
    seed = 0x4734_1001 + combo * 7919

    disk = _extend_update_disk(model, model.format_update_disk())
    v2_payload = f"g4-rollback-v2-{combo}".encode("utf-8")
    model.UpdateMachine.open(disk, 1).apply_update(2, 1, v2_payload)
    expected = {
        offset: _user_sector(model, f"rollback-{combo}-pre-{offset}")
        for offset in range(4)
    }
    _write_user_data(model, disk, expected)
    disk.arm(plan, model.SplitMix64(seed))

    machine = model.UpdateMachine.open(disk, 1)
    target = 1 - machine.meta["active"]
    try:
        machine.rollback(target)
    except model.PowerLoss:
        pass
    else:
        raise RehearsalFailure("rollback_not_interrupted", f"combo {combo}")

    recovered = model.PowerDisk.from_durable(disk.durable_sectors())
    checks = {
        "acknowledged_sector_checks": 0,
        "previous_roots": 0,
        "next_roots": 0,
        "rollback_restored": 0,
        "followup_updates": 0,
    }
    booted, checked = _complete_boot(
        model,
        recovered,
        expected,
        {1: b"base-v1", 2: v2_payload},
        f"rollback-{combo}-post-crash",
    )
    checks["acknowledged_sector_checks"] += checked
    if booted.version == 1:
        checks["previous_roots"] += 1
    else:
        checks["next_roots"] += 1

    machine = model.UpdateMachine.open(recovered, 1)
    if machine.meta["pending"] != model.UPDATE_PENDING_NONE:
        machine.confirm()
    settled, checked = _complete_boot(
        model,
        recovered,
        expected,
        {1: b"base-v1", 2: v2_payload},
        f"rollback-{combo}-settled",
    )
    checks["acknowledged_sector_checks"] += checked

    machine = model.UpdateMachine.open(recovered, 1)
    if settled.version == 2:
        machine.rollback(1 - machine.meta["active"])
        checks["rollback_restored"] = 1
    restored, checked = _complete_boot(
        model,
        recovered,
        expected,
        {1: b"base-v1"},
        f"rollback-{combo}-restore-previous",
    )
    checks["acknowledged_sector_checks"] += checked
    if restored.version != 1:
        raise RehearsalFailure("previous_restore_mismatch", f"rollback-{combo}")

    post = {
        offset: _user_sector(model, f"rollback-{combo}-post-{offset}")
        for offset in (4, 5)
    }
    all_expected = dict(expected)
    all_expected.update(post)
    _write_user_data(model, recovered, post)
    machine = model.UpdateMachine.open(recovered, 1)
    v3_payload = f"g4-rollback-v3-{combo}".encode("utf-8")
    machine.apply_update(3, 1, v3_payload)
    final, checked = _complete_boot(
        model,
        recovered,
        all_expected,
        {3: v3_payload},
        f"rollback-{combo}-followup",
    )
    if final.version != 3:
        raise RehearsalFailure("followup_update_mismatch", f"rollback-{combo}")
    checks["acknowledged_sector_checks"] += checked
    checks["followup_updates"] = 1
    return checks


def _run_rejection_cases(model: Any) -> dict[str, Any]:
    disk = _extend_update_disk(model, model.format_update_disk())
    expected = {0: _user_sector(model, "rejections")}
    _write_user_data(model, disk, expected)
    cases = (
        ("stale_metadata", "stale_metadata", lambda m: m.apply_update(2, 1, b"x", stale=True)),
        (
            "invalid_signature",
            "invalid_signature",
            lambda m: m.apply_update(2, 1, b"x", signature_valid=False),
        ),
        ("stale_version", "stale_version", lambda m: m.apply_update(1, 1, b"x")),
        (
            "rollback_to_active",
            "invalid_argument",
            lambda m: m.rollback(m.meta["active"]),
        ),
    )
    rejected = 0
    never_active = 0
    failures: list[str] = []
    for label, expected_code, operation in cases:
        machine = model.UpdateMachine.open(disk, 1)
        try:
            operation(machine)
        except model.ModelError as exc:
            if exc.code != expected_code:
                failures.append(
                    f"{label}: expected {expected_code}, got {exc.code}"
                )
                continue
            rejected += 1
        else:
            failures.append(f"{label}: rejected version was accepted")
            continue
        try:
            booted = model.boot_update(disk, 1)
        except model.ModelError as exc:
            failures.append(f"{label}: boot failed after rejection ({exc.code})")
            continue
        if booted.version != 1 or booted.payload != b"base-v1":
            failures.append(f"{label}: rejected version became active")
            continue
        try:
            _check_user_data(model, disk, expected)
        except RehearsalFailure as exc:
            failures.append(f"{label}: {exc}")
            continue
        never_active += 1
    return {
        "cases": len(cases),
        "rejected": rejected,
        "never_active": never_active,
        "failures": failures,
    }


def check_update_fixture(repo_root: Path) -> dict[str, Any]:
    fixture_path = repo_root / "services/update/fixtures/test_update_keys.json"
    failures: list[str] = []
    try:
        document = _read_json(fixture_path)
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": "fail",
            "classification": None,
            "keys": 0,
            "failures": [f"update test fixture unreadable: {type(exc).__name__}"],
        }
    if not isinstance(document, dict):
        return {
            "status": "fail",
            "classification": None,
            "keys": 0,
            "failures": ["update test fixture root is not an object"],
        }
    classification = document.get("classification")
    if classification != "TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION":
        failures.append("update test fixture has wrong classification")
    purpose = document.get("purpose")
    if (
        not isinstance(purpose, str)
        or "test" not in purpose.lower()
        or "never" not in purpose.lower()
    ):
        failures.append("update test fixture purpose lacks test-only warning")
    keys = document.get("keys")
    if not isinstance(keys, list) or len(keys) != 3:
        failures.append("update test fixture must contain exactly 3 test keys")
        keys = []
    seen_ids: set[int] = set()
    seen_secrets: set[str] = set()
    for entry in keys:
        if not isinstance(entry, dict):
            failures.append("update test fixture key is not an object")
            continue
        key_id = entry.get("id")
        if not isinstance(key_id, int) or key_id <= 0 or key_id in seen_ids:
            failures.append("update test fixture key id invalid or duplicated")
            continue
        seen_ids.add(key_id)
        secret = entry.get("secret_hex")
        if (
            not isinstance(secret, str)
            or len(secret) != 64
            or not all(character in "0123456789abcdef" for character in secret)
        ):
            failures.append("update test fixture key secret is not 64 lowercase hex")
            continue
        if set(secret) == {"0"} or secret in seen_secrets:
            failures.append("update test fixture key secret is zero or duplicated")
            continue
        seen_secrets.add(secret)
        role = entry.get("role")
        if not isinstance(role, str) or "test" not in role.lower():
            failures.append("update test fixture key role lacks test label")
    return {
        "status": "pass" if not failures else "fail",
        "classification": classification,
        "keys": len(keys),
        "failures": failures,
    }


def run_activation_rehearsal(repo_root: Path) -> dict[str, Any]:
    fixture = check_update_fixture(repo_root)
    failures: list[str] = [f"update_fixture: {detail}" for detail in fixture["failures"]]
    try:
        model = _load_recovery_model(repo_root)
    except (OSError, ImportError, AttributeError) as exc:
        return {
            "status": "fail",
            "software_only": True,
            "scenarios": 0,
            "activation_scenarios": ACTIVATION_SCENARIOS,
            "rollback_scenarios": ROLLBACK_SCENARIOS,
            "power_loss_injected": 0,
            "boot_complete": 0,
            "acknowledged_data_intact": False,
            "acknowledged_sector_checks": 0,
            "activation": {},
            "rollback": {},
            "rejections": {"cases": 0, "rejected": 0, "never_active": 0, "failures": []},
            "update_fixture": fixture,
            "failures": failures + [f"recovery_model: {type(exc).__name__}"],
        }

    counters = {
        "scenarios": 0,
        "activation": {
            "scenarios": 0,
            "power_loss_injected": 0,
            "previous_roots": 0,
            "next_roots": 0,
            "rollback_restored": 0,
            "followup_updates": 0,
        },
        "rollback": {
            "scenarios": 0,
            "power_loss_injected": 0,
            "previous_roots": 0,
            "next_roots": 0,
            "rollback_restored": 0,
            "followup_updates": 0,
        },
        "acknowledged_sector_checks": 0,
    }

    def record(phase: str, stats: dict[str, int]) -> None:
        counters["scenarios"] += 1
        bucket = counters[phase]
        bucket["scenarios"] += 1
        bucket["power_loss_injected"] += 1
        for key in ("previous_roots", "next_roots", "rollback_restored", "followup_updates"):
            bucket[key] += stats.get(key, 0)
        counters["acknowledged_sector_checks"] += stats.get(
            "acknowledged_sector_checks", 0
        )

    for combo in range(ACTIVATION_SCENARIOS):
        try:
            stats = _run_activation_case(model, combo)
        except (RehearsalFailure, model.ModelError) as exc:
            failures.append(f"activation-{combo}: {type(exc).__name__}: {exc}")
            continue
        record("activation", stats)
    for combo in range(ROLLBACK_SCENARIOS):
        try:
            stats = _run_rollback_case(model, combo)
        except (RehearsalFailure, model.ModelError) as exc:
            failures.append(f"rollback-{combo}: {type(exc).__name__}: {exc}")
            continue
        record("rollback", stats)

    rejections = _run_rejection_cases(model)
    failures.extend(f"rejections: {detail}" for detail in rejections["failures"])

    expected_scenarios = ACTIVATION_SCENARIOS + ROLLBACK_SCENARIOS
    if counters["scenarios"] != expected_scenarios:
        failures.append(
            f"scenario count mismatch: {counters['scenarios']} != {expected_scenarios}"
        )
    acknowledged_intact = not failures and counters["scenarios"] == expected_scenarios
    return {
        "status": "pass_software_only" if acknowledged_intact else "fail",
        "software_only": True,
        "model": "verify/recovery/model.py software A/B update model",
        "scenarios": counters["scenarios"],
        "activation_scenarios": counters["activation"]["scenarios"],
        "rollback_scenarios": counters["rollback"]["scenarios"],
        "power_loss_injected": counters["scenarios"],
        "boot_complete": counters["scenarios"],
        "acknowledged_data_intact": acknowledged_intact,
        "acknowledged_sector_checks": counters["acknowledged_sector_checks"],
        "activation": counters["activation"],
        "rollback": counters["rollback"],
        "rejections": rejections,
        "update_fixture": fixture,
        "failures": failures,
    }


def aggregate_prior_gates(
    repo_root: Path, state_path: Path | None = None
) -> dict[str, Any]:
    failures: list[str] = []
    state_file = Path(state_path) if state_path is not None else repo_root / "planning/state.json"
    try:
        state = _read_json(state_file)
    except (OSError, json.JSONDecodeError) as exc:
        state = {}
        failures.append(f"state ledger unreadable: {type(exc).__name__}")
    if not isinstance(state, dict):
        state = {}
        failures.append("state ledger root is not an object")
    try:
        graph = _read_json(repo_root / "planning/auxos.graph.json")
    except (OSError, json.JSONDecodeError) as exc:
        graph = {}
        failures.append(f"task graph unreadable: {type(exc).__name__}")
    if not isinstance(graph, dict):
        graph = {}
        failures.append("task graph root is not an object")

    graph_sha = (
        sha256_file(repo_root / "planning/auxos.graph.json")
        if (repo_root / "planning/auxos.graph.json").is_file()
        else None
    )
    roadmap_path = repo_root / "planning/AuxOS-Roadmap.md"
    roadmap_sha = sha256_file(roadmap_path) if roadmap_path.is_file() else None
    lock_path = repo_root / "Cargo.lock"
    lock_sha = sha256_file(lock_path) if lock_path.is_file() else None
    pins_path = repo_root / "build/pins.lock.json"
    pins_sha = sha256_file(pins_path) if pins_path.is_file() else None

    if graph_sha is not None and state.get("graph_sha256") != graph_sha:
        failures.append("state graph_sha256 does not match planning/auxos.graph.json")
    if roadmap_sha is not None and state.get("roadmap_sha256") != roadmap_sha:
        failures.append("state roadmap_sha256 does not match planning/AuxOS-Roadmap.md")

    raw_tasks = graph.get("tasks")
    task_map = (
        {
            task["id"]: task
            for task in raw_tasks
            if isinstance(task, dict) and isinstance(task.get("id"), str)
        }
        if isinstance(raw_tasks, list)
        else {}
    )
    passed = state.get("passed")
    if not isinstance(passed, dict):
        passed = {}
        failures.append("state passed ledger is missing or invalid")

    rows: list[dict[str, Any]] = []
    for task_id in sorted(passed):
        record = passed[task_id]
        row: dict[str, Any] = {
            "task": task_id,
            "artifact": None,
            "ledger_sha256": None,
            "report_sha256": None,
            "sha_matches_ledger": False,
            "report_status": None,
            "pins_fresh": False,
            "verified": False,
        }
        if not isinstance(record, dict):
            failures.append(f"state ledger entry for {task_id} is not an object")
            rows.append(row)
            continue
        artifact = record.get("artifact")
        ledger_sha = record.get("sha256")
        row["ledger_sha256"] = ledger_sha if isinstance(ledger_sha, str) else None
        if not isinstance(artifact, str) or not artifact:
            failures.append(f"state ledger entry for {task_id} lacks artifact path")
            rows.append(row)
            continue
        row["artifact"] = artifact
        artifact_path, path_error = _resolve_contained_path(
            state_file.parent, artifact, f"prior evidence artifact for {task_id}"
        )
        if path_error is not None or artifact_path is None:
            failures.append(path_error or f"prior evidence artifact invalid for {task_id}")
            rows.append(row)
            continue
        if not artifact_path.is_file():
            failures.append(f"prior evidence report missing for {task_id}: {artifact}")
            rows.append(row)
            continue
        report_sha = sha256_file(artifact_path)
        row["report_sha256"] = report_sha
        row["sha_matches_ledger"] = report_sha == ledger_sha
        if not row["sha_matches_ledger"]:
            failures.append(f"prior evidence report sha256 mismatch for {task_id}")
        try:
            report = _read_json(artifact_path)
        except (OSError, json.JSONDecodeError) as exc:
            failures.append(f"prior evidence report unreadable for {task_id}: {type(exc).__name__}")
            rows.append(row)
            continue
        if not isinstance(report, dict):
            failures.append(f"prior evidence report root is not an object for {task_id}")
            rows.append(row)
            continue
        row["report_status"] = report.get("status")
        report_task_ok = report.get("task") == task_id
        status_ok = report.get("status") in ("passed", "pass")
        clean_ok = report.get("clean_inputs") is True
        dirty_ok = report.get("dirty_inputs") == []
        if not report_task_ok:
            failures.append(f"prior report task mismatch for {task_id}")
        if not status_ok:
            failures.append(f"prior report status is not passed for {task_id}")
        if not clean_ok:
            failures.append(f"prior report clean_inputs is not true for {task_id}")
        if not dirty_ok:
            failures.append(f"prior report dirty_inputs is not empty for {task_id}")

        pins = report.get("pins") if isinstance(report.get("pins"), dict) else {}
        handoff_pins = (
            pins.get("handoff_sha256")
            if isinstance(pins.get("handoff_sha256"), dict)
            else {}
        )
        cargo_pins = (
            pins.get("cargo_dependencies")
            if isinstance(pins.get("cargo_dependencies"), dict)
            else {}
        )
        row["pins_fresh"] = bool(
            handoff_pins.get("graph") == graph_sha
            and handoff_pins.get("roadmap") == roadmap_sha
            and cargo_pins.get("lockfile_sha256") == lock_sha
            and pins.get("pins_manifest_sha256") == pins_sha
        )
        row["verified"] = all(
            (
                row["sha_matches_ledger"],
                report_task_ok,
                status_ok,
                clean_ok,
                dirty_ok,
            )
        )
        rows.append(row)

    verified_tasks = sorted(row["task"] for row in rows if row["verified"])
    verified_set = set(verified_tasks)
    pins_fresh_count = sum(1 for row in rows if row["verified"] and row["pins_fresh"])

    def closure(start: str) -> set[str]:
        reached: set[str] = set()
        stack = [start]
        while stack:
            task_id = stack.pop()
            if task_id in reached:
                continue
            reached.add(task_id)
            requires = task_map.get(task_id, {}).get("requires", [])
            if isinstance(requires, list):
                stack.extend(
                    item for item in requires if isinstance(item, str)
                )
        return reached

    g4_task = task_map.get("G4", {})
    g4_requires = g4_task.get("requires", [])
    if not isinstance(g4_requires, list):
        g4_requires = []
    missing_prerequisites = sorted(
        task_id
        for task_id in closure("G4") - {"G4"}
        if task_id not in verified_set
    )

    direct_requirements = {}
    for task_id in sorted(set(g4_requires) | {"G3", "PATCH", "PROOF", "REGISTRY", "FLEET", "LIFE"}):
        item = {
            "passed_report_verified": task_id in verified_set,
            "status": "passed_report_verified" if task_id in verified_set else "missing",
        }
        if task_id not in verified_set and task_id in task_map:
            item["task_release"] = task_map[task_id].get("release")
        direct_requirements[task_id] = item

    prior_gates = {}
    for gate_id in PRIOR_GATE_IDS:
        gate_closure = closure(gate_id) - {gate_id}
        missing_for_gate = sorted(
            task_id for task_id in gate_closure if task_id not in verified_set
        )
        prior_gates[gate_id] = {
            "status": "passed_report_verified" if gate_id in verified_set else "missing",
            "passed_report_verified": gate_id in verified_set,
            "harness_present": (repo_root / "verify" / gate_id.lower()).is_dir(),
            "missing_prerequisite_tasks": missing_for_gate,
        }

    aggregate_sha = sha256_bytes(
        canonical_json(
            [
                {
                    "task": row["task"],
                    "artifact": row["artifact"],
                    "report_sha256": row["report_sha256"],
                    "ledger_sha256": row["ledger_sha256"],
                    "verified": row["verified"],
                }
                for row in rows
            ]
        )
    )
    integrity = "pass" if not failures else "fail"
    return {
        "status": "incomplete",
        "evidence_integrity": integrity,
        "passed_ledger_count": len(passed),
        "verified_report_count": len(verified_tasks),
        "verified_tasks": verified_tasks,
        "pins_fresh_count": pins_fresh_count,
        "pins_stale_count": len(verified_tasks) - pins_fresh_count,
        "aggregate_sha256": aggregate_sha,
        "tasks": rows,
        "direct_requirements": direct_requirements,
        "prior_gates": prior_gates,
        "qemu_report_tasks": [
            task_id for task_id in QEMU_REPORT_TASKS if task_id in verified_set
        ],
        "missing_prerequisites": missing_prerequisites,
        "rerun_performed": False,
        "failures": failures,
    }


def _declared_config_results(
    configs: dict[str, Any], prior: dict[str, Any]
) -> dict[str, Any]:
    results: dict[str, Any] = {}
    verified_count = prior["verified_report_count"]
    for entry in configs["configurations"]:
        config_id = entry["id"]
        status = entry["status"]
        result: dict[str, Any] = {
            "id": config_id,
            "role": entry["role"],
            "target": entry["target"],
            "status": status,
            "physical_hardware": bool(entry.get("physical_hardware", False)),
            "auxos_native": bool(entry.get("auxos_native", False)),
            "rerun_performed": False,
        }
        if status == "available":
            result["evidence_scope"] = "manifest_and_aggregated_host_evidence"
            result["prior_report_count"] = verified_count
        elif config_id == "qemu-q35-reference":
            result["evidence_scope"] = "emulated_reports_declared_not_booted"
            result["prior_report_tasks"] = prior["qemu_report_tasks"]
            result["prior_report_count"] = len(prior["qemu_report_tasks"])
        else:
            result["evidence_scope"] = "blocked_no_evidence"
            result["prior_report_count"] = 0
        if isinstance(entry.get("blocker"), str):
            result["blocker"] = entry["blocker"]
        if isinstance(entry.get("notes"), str):
            result["notes"] = entry["notes"]
        results[config_id] = result
    return results


def _build_blockers(
    configs: dict[str, Any],
    prior: dict[str, Any],
    build_compare: dict[str, Any],
) -> list[dict[str, str]]:
    blockers: list[dict[str, str]] = []
    config_by_id = {entry["id"]: entry for entry in configs["configurations"]}

    for config_id, blocker_id, marker in (
        ("self-host-auxos", "SELF_HOST", "self_host=blocked"),
        ("self-host-auxos", "AUXOS_NATIVE_REBUILD", "auxos_native_rebuild=blocked"),
        ("clean-machine", "CLEAN_MACHINE", "clean_machine=blocked"),
    ):
        entry = config_by_id.get(config_id)
        if entry is not None and entry.get("status") == "blocked":
            blockers.append(
                {
                    "id": blocker_id,
                    "marker": marker,
                    "status": "blocked",
                    "requirement": (
                        "Self-host the next release on AuxOS"
                        if blocker_id != "CLEAN_MACHINE"
                        else "Repeat the build and boot on an independent clean machine"
                    ),
                    "detail": entry.get("blocker", "declared configuration blocked"),
                }
            )

    blocked_boards = [
        entry
        for entry in configs["configurations"]
        if entry.get("status") == "blocked" and entry.get("physical_hardware") is True
    ]
    if blocked_boards:
        blockers.append(
            {
                "id": "PHYSICAL_MACHINE",
                "marker": "physical_machine=blocked",
                "status": "blocked",
                "requirement": (
                    "Boot the result, interrupt activation, and restore the previous "
                    "release with acknowledged data intact on declared physical hardware"
                ),
                "detail": "; ".join(
                    f"{entry['id']}: {entry.get('blocker', 'no physical hardware')}"
                    for entry in blocked_boards
                ),
            }
        )

    if prior["missing_prerequisites"] or prior["failures"]:
        missing = ", ".join(prior["missing_prerequisites"]) or "invalid prior evidence"
        blockers.append(
            {
                "id": "PRIOR_GATES_INCOMPLETE",
                "marker": "prior_gates=blocked",
                "status": "blocked",
                "requirement": "Rerun all prior gates on declared configurations",
                "detail": f"missing or unverified prerequisite evidence: {missing}",
            }
        )
    blockers.append(
        {
            "id": "PRIOR_GATES_RERUN_MISSING",
            "marker": "prior_gates=blocked",
            "status": "blocked",
            "requirement": "Rerun all prior gates on declared configurations",
            "detail": (
                f"prior gates were aggregated only from existing ledger reports; "
                f"{prior['pins_stale_count']} of {prior['verified_report_count']} "
                "verified reports predate the current Cargo.lock/pin manifest and no "
                "current-pin rerun on host, emulated, self-hosted, clean-machine, or "
                "physical configurations was performed"
            ),
        }
    )

    if build_compare.get("mode") != "two_isolated_builds" or build_compare.get("status") == "unavailable":
        blockers.append(
            {
                "id": "ISOLATED_UNSIGNED_BUILD_COMPARE",
                "marker": "unsigned_build_compare=unavailable",
                "status": "blocked",
                "requirement": "Compare byte-identical declared unsigned payloads across two isolated builds",
                "detail": (
                    "no two isolated next-release build directories were provided; "
                    "declared manifest digests were verified but no byte-for-byte "
                    "unsigned payload comparison was executed"
                ),
            }
        )

    blockers.append(
        {
            "id": "BOOT_RESULT_SOFTWARE_ONLY",
            "marker": "boot_result=software_rehearsed_only",
            "status": "blocked",
            "requirement": "Boot the next-release result and interrupt activation",
            "detail": (
                "no next-release AuxOS image exists or was booted; boot and "
                "activation/restore were rehearsed only against verify/recovery/model.py "
                "with test-only update keys"
            ),
        }
    )
    return blockers


def run_g4(
    repo_root: Path | str = DEFAULT_REPO_ROOT,
    *,
    build_a: Path | str | None = None,
    build_b: Path | str | None = None,
    state_path: Path | str | None = None,
) -> dict[str, Any]:
    repo_root = Path(repo_root)
    failures: list[str] = []

    configs = check_declared_configs(repo_root)
    manifest_digests = verify_manifest_digests(repo_root)

    if (build_a is None) != (build_b is None):
        build_compare: dict[str, Any] = {
            "status": "fail",
            "mode": "invalid_arguments",
            "byte_identical": False,
            "unsigned": False,
            "payload_count": 0,
            "mismatches": [],
            "failures": ["both build_a and build_b are required for isolated comparison"],
        }
    elif build_a is not None and build_b is not None:
        build_compare = compare_unsigned_builds(Path(build_a), Path(build_b))
    else:
        build_compare = {
            "status": "unavailable",
            "mode": "not_provided",
            "byte_identical": False,
            "unsigned": None,
            "payload_count": 0,
            "failures": [],
        }

    proof_scope = check_proof_scope(repo_root)
    activation = run_activation_rehearsal(repo_root)
    prior = aggregate_prior_gates(
        repo_root, Path(state_path) if state_path is not None else None
    )

    for component, result in (
        ("declared_configs", configs),
        ("manifest_digests", manifest_digests),
        ("proof_scope", proof_scope),
        ("activation_rehearsal", activation),
        ("prior_gates", prior),
    ):
        failures.extend(f"{component}: {detail}" for detail in result["failures"])
    failures.extend(
        f"unsigned_build_compare: {detail}"
        for detail in build_compare.get("failures", [])
        if build_compare.get("mode") != "not_provided"
    )

    manifest_ok = manifest_digests["status"] == "pass"
    isolated_ok = (
        build_compare["status"] == "pass"
        if build_compare["mode"] == "two_isolated_builds"
        else None
    )
    if isolated_ok is False:
        unsigned_acceptance = "fail"
    elif isolated_ok is True and manifest_ok:
        unsigned_acceptance = "byte_identical"
    elif manifest_ok:
        unsigned_acceptance = "manifest_digests_only"
    else:
        unsigned_acceptance = "fail"

    config_results = _declared_config_results(configs, prior)
    blockers = _build_blockers(configs, prior, build_compare)

    software_checks = {
        "declared_configs": configs["status"],
        "manifest_digests": manifest_digests["status"],
        "isolated_unsigned_build_compare": build_compare["status"],
        "proof_scope": proof_scope["status"],
        "activation_rehearsal": activation["status"],
        "prior_evidence_integrity": prior["evidence_integrity"],
        "update_test_fixture": activation["update_fixture"]["status"],
    }

    if failures:
        status = "fail"
    elif blockers:
        status = "incomplete"
    else:
        status = "pass"

    report: dict[str, Any] = {
        "schema_version": 1,
        "task": "G4",
        "status": status,
        "complete": status == "pass",
        "software_checks": software_checks,
        "acceptance": {
            "self_host_next_release": {
                "status": "blocked"
                if any(blocker["id"] == "SELF_HOST" for blocker in blockers)
                else "ok",
                "evidence": "host software checks only; no AuxOS-native build ran",
            },
            "independent_clean_machine": {
                "status": "blocked"
                if any(blocker["id"] == "CLEAN_MACHINE" for blocker in blockers)
                else "ok",
                "evidence": "no independent second clean machine attached",
            },
            "prior_gates_rerun": {
                "status": "blocked"
                if any(
                    blocker["id"].startswith("PRIOR_GATES")
                    for blocker in blockers
                )
                else "ok",
                "rerun_performed": False,
                "missing_prerequisites": prior["missing_prerequisites"],
                "verified_report_count": prior["verified_report_count"],
                "pins_fresh_count": prior["pins_fresh_count"],
                "pins_stale_count": prior["pins_stale_count"],
            },
            "unsigned_payload_compare": {
                "status": unsigned_acceptance,
                "manifest_digests": manifest_digests["status"],
                "manifest_sha256": manifest_digests.get("declared_manifest_sha256"),
                "isolated_build_compare": build_compare["status"],
                "byte_identical_unsigned_payloads": bool(
                    build_compare.get("byte_identical")
                ),
            },
            "boot_result": {
                "status": "software_rehearsed_only"
                if activation["status"] == "pass_software_only"
                else "fail",
                "physical_hardware_boot": "blocked",
                "software_model": activation.get("model"),
                "scenarios": activation["scenarios"],
            },
            "activation_interruption_restore": {
                "status": activation["status"],
                "software_only": True,
                "acknowledged_data_intact": activation["acknowledged_data_intact"],
                "scenarios": activation["scenarios"],
                "rollback_restored": activation["activation"].get("rollback_restored", 0)
                + activation["rollback"].get("rollback_restored", 0),
            },
            "proof_scope": {
                "status": proof_scope["status"],
                "published": proof_scope["published"],
                "scope_sha256": proof_scope["scope_sha256"],
                "proof_artifacts": proof_scope["proof_artifacts"],
                "obligations_checked": proof_scope["obligations_checked"],
                "open_claims": proof_scope["open_claims"],
            },
        },
        "declared_configs": {
            "status": configs["status"],
            "configurations": configs["configurations"],
            "results": config_results,
            "failures": configs["failures"],
        },
        "unsigned_payloads": {
            "manifest_digests": manifest_digests,
            "isolated_build_compare": build_compare,
            "acceptance": unsigned_acceptance,
        },
        "proof_scope": proof_scope,
        "activation_rehearsal": activation,
        "prior_gates": prior,
        "blockers": blockers,
        "failures": failures,
    }
    report["transcript_sha256"] = sha256_bytes(
        canonical_json(report)
    )
    return report


def format_marker(report: dict[str, Any]) -> str:
    blocker_ids = {blocker["id"] for blocker in report["blockers"]}

    def blocked(blocker_id: str) -> str:
        return "blocked" if blocker_id in blocker_ids else "ok"

    unsigned = report["unsigned_payloads"]
    build_compare = unsigned["isolated_build_compare"]
    if build_compare["mode"] == "two_isolated_builds" and build_compare["status"] == "pass":
        build_state = "byte_identical"
    elif build_compare["mode"] == "two_isolated_builds" and build_compare["status"] == "fail":
        build_state = "fail"
    else:
        build_state = "unavailable"
    if unsigned["manifest_digests"]["status"] == "fail" or build_state == "fail":
        payload_state = "fail"
    elif build_state == "byte_identical":
        payload_state = "byte_identical"
    else:
        payload_state = "manifest_digests_match"

    activation = report["activation_rehearsal"]
    proof = report["proof_scope"]
    prior = report["prior_gates"]
    activation_state = (
        "software_rehearsed_ok"
        if activation["status"] == "pass_software_only"
        else "fail"
    )
    prior_state = (
        "blocked"
        if any(
            blocker_id.startswith("PRIOR_GATES") for blocker_id in blocker_ids
        )
        else "aggregated"
    )
    proof_state = "published" if proof["published"] else "failed"
    boot_state = (
        "software_rehearsed"
        if activation["status"] == "pass_software_only"
        else "fail"
    )
    return (
        f"G4_DRILL status={report['status']} "
        f"self_host={blocked('SELF_HOST')} "
        f"auxos_native_rebuild={blocked('AUXOS_NATIVE_REBUILD')} "
        f"clean_machine={blocked('CLEAN_MACHINE')} "
        f"physical_machine={blocked('PHYSICAL_MACHINE')} "
        f"prior_gates={prior_state} "
        f"unsigned_payloads={payload_state} "
        f"unsigned_build_compare={build_state} "
        f"boot_result={boot_state} "
        f"activation_interruption={activation_state} "
        f"acknowledged_data_intact={int(bool(activation['acknowledged_data_intact']))} "
        f"proof_scope={proof_state} "
        f"proof_artifacts={proof['proof_artifacts']} "
        f"obligations_checked={proof['obligations_checked']} "
        f"open_claims={proof['open_claims']} "
        f"prior_reports={prior['verified_report_count']} "
        f"prior_missing={len(prior['missing_prerequisites'])} "
        f"activation_scenarios={activation['scenarios']} "
        f"rejections={activation['rejections']['rejected']} "
        f"failures={len(report['failures'])} "
        f"transcript_sha256={report['transcript_sha256']}"
    )


def render_proof_scope_markdown(proof_scope: dict[str, Any]) -> str:
    publication = proof_scope.get("publication", {})
    scope = publication.get("scope", {})
    lines = [
        "# AuxOS G4 — Published Proof Scope",
        "",
        "Published scope of the pinned authority proofs rechecked for G4. This publication",
        "covers only the abstract model, the concrete `Admit` refinement, and bounded",
        "atomic-linearization concurrent-transfer properties. It does not claim physical",
        "hardware, self-hosted AuxOS builds, or the open weak-memory concurrency claim.",
        "",
        f"- Status: {proof_scope.get('status')}",
        f"- Scope SHA-256: {proof_scope.get('scope_sha256')}",
        f"- Proof artifacts: {proof_scope.get('proof_artifacts')}",
        f"- Obligations checked: {proof_scope.get('obligations_checked')}",
        f"- Pinned definitions: {proof_scope.get('pinned_definitions')}",
        f"- Open claims: {proof_scope.get('open_claims')}",
        f"- Recorded recheck evidence: {publication.get('recorded_evidence', {}).get('status')}",
        "",
        "## Scope",
    ]
    for field in sorted(scope):
        lines.append(f"- `{field}`: {scope[field]}")
    lines.extend(["", "## Proof Artifacts"])
    obligations = publication.get("proof_obligations", {})
    for filename, digest in sorted(publication.get("proof_artifacts", {}).items()):
        count = len(obligations.get(filename, []))
        lines.append(f"- `{filename}` — {count} obligations — `{digest}`")
    lines.extend(["", "## Assumptions"])
    for assumption in publication.get("assumptions", []):
        lines.append(f"- {assumption}")
    lines.extend(["", "## Unsupported Cases"])
    for case in publication.get("unsupported_cases", []):
        lines.append(f"- {case}")
    lines.extend(["", "## Open Claims"])
    for claim in publication.get("open_claims", []):
        lines.append(
            f"- `{claim.get('id')}` — status: {claim.get('status')} — {claim.get('claim')}"
        )
        if claim.get("detail"):
            lines.append(f"  Detail: {claim.get('detail')}")
    z3 = publication.get("z3_pin", {})
    lines.extend(
        [
            "",
            "## Z3 Pin",
            f"- Version: {z3.get('version')}",
            f"- SHA-256: {z3.get('sha256')}",
            "",
        ]
    )
    return "\n".join(lines)


def write_outputs(report: dict[str, Any], out_dir: Path) -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "proof-scope.md").write_text(
        render_proof_scope_markdown(report["proof_scope"]), encoding="utf-8"
    )
