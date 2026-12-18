#!/usr/bin/env python3
"""Recheck AuxOS PROOF artifacts against pinned model definitions and pinned Z3."""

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

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = Path(__file__).resolve().parent / "definitions.json"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"PROOF recheck failed: {message}")


def parse_rights(source: str) -> dict[str, str]:
    matches = re.findall(r"pub const (\w+): Self = Self\(1 << (\d+)\);", source)
    return {name: hex(1 << int(bit)) for name, bit in matches}


def parse_slot_states(source: str) -> list[str]:
    match = re.search(r"pub enum SlotState \{(.*?)\n\}", source, re.S)
    if not match:
        fail("cannot locate SlotState enum in spec state.rs")
    return re.findall(r"^\s{4}([A-Z]\w*)", match.group(1), re.M)


def parse_model_errors(source: str) -> list[str]:
    match = re.search(r"pub enum ModelError \{(.*?)\n\}", source, re.S)
    if not match:
        fail("cannot locate ModelError enum")
    return re.findall(r"^\s{4}([A-Z]\w*),", match.group(1), re.M)


def find_z3(manifest: dict) -> Path:
    candidates = []
    env_path = os.environ.get("AUXOS_Z3")
    if env_path:
        candidates.append(Path(env_path))
    candidates.extend(Path(item) for item in manifest["z3"]["candidates"])
    which = shutil.which("z3")
    if which:
        candidates.append(Path(which))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    fail("pinned z3 binary not found (set AUXOS_Z3 or install pinned z3)")
    raise AssertionError("unreachable")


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

    rights_source = (root / "spec/authority/src/types.rs").read_text(encoding="utf-8")
    state_source = (root / "spec/authority/src/state.rs").read_text(encoding="utf-8")
    kernel_types = (root / "kernel/ipc/src/types.rs").read_text(encoding="utf-8")
    rights = parse_rights(rights_source)
    if rights != manifest["extracted_definitions"]["rights_bits"]:
        fail(f"rights extraction mismatch: {rights}")
    slots = parse_slot_states(state_source)
    if slots != manifest["extracted_definitions"]["slot_states"]:
        fail(f"slot state extraction mismatch: {slots}")
    spec_errors = parse_model_errors(rights_source)
    kernel_errors = parse_model_errors(kernel_types)
    if spec_errors != kernel_errors:
        fail("spec and kernel ModelError variants diverge")
    expected_errors = manifest["extracted_definitions"]["model_errors"]
    if spec_errors != expected_errors:
        fail(f"model error extraction mismatch: {spec_errors}")

    for rel, anchors in manifest["definition_anchors"].items():
        path = root / rel
        if not path.is_file():
            fail(f"definition anchor file missing: {rel}")
        source = path.read_text(encoding="utf-8")
        for anchor in anchors:
            if anchor not in source:
                fail(f"pinned definition anchor missing in {rel}: {anchor!r}")

    proof_hashes = {}
    total_obligations = 0
    for filename, spec in manifest["proof_files"].items():
        path = root / "proofs/authority" / filename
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

    # The attenuation proof's rights constants must match the pinned model extraction.
    attenuation = (root / "proofs/authority/attenuation.smt2").read_text(encoding="utf-8")
    smt_rights = dict(
        re.findall(r"\(define-fun R_(\w+)\s+\(\) \(_ BitVec 8\) #x([0-9A-Fa-f]{2})\)", attenuation)
    )
    mapped = {name: f"0x{value}" for name, value in smt_rights.items()}
    for name, value in rights.items():
        if name not in mapped or int(mapped[name], 16) != int(value, 16):
            fail(f"SMT rights constants diverge from pinned Rights: {mapped} != {rights}")
    if "ALL" not in mapped or int(mapped["ALL"], 16) != 0xFF:
        fail(f"SMT ALL rights mask mismatch: {mapped}")

    open_claims = manifest["open_claims"]
    concurrency_open = [
        claim
        for claim in open_claims
        if claim.get("status") == "open" and "concurren" in claim.get("id", "").lower()
    ]
    if not concurrency_open:
        fail("an explicit open concurrency claim is required")
    if not manifest["assumptions"] or not manifest["unsupported_cases"]:
        fail("assumptions and unsupported cases must be listed")

    return {
        "source_hashes": actual_hashes,
        "proof_hashes": proof_hashes,
        "rights_bits": rights,
        "slot_states": slots,
        "model_errors": spec_errors,
        "total_obligations": total_obligations,
        "open_claims": open_claims,
    }


def run_z3(z3_path: Path, manifest: dict, root: Path) -> dict:
    version = subprocess.run(
        [str(z3_path), "--version"], capture_output=True, text=True, check=False
    )
    if version.returncode != 0 or manifest["z3"]["version"] not in (
        version.stdout + version.stderr
    ):
        fail(f"z3 version mismatch: {(version.stdout + version.stderr).strip()}")
    digest = sha256_file(z3_path)
    if digest != manifest["z3"]["sha256"]:
        fail(f"z3 binary hash mismatch: {digest} != {manifest['z3']['sha256']}")
    outputs = {}
    total_obligations = 0
    for filename, spec in manifest["proof_files"].items():
        path = root / "proofs/authority" / filename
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
        if "sat" in result.stdout.split() and "unsat" not in result.stdout:
            fail(f"sat result present in {filename}")
    return {
        "binary": str(z3_path),
        "version": manifest["z3"]["version"],
        "sha256": manifest["z3"]["sha256"],
        "obligations_checked": total_obligations,
        "output_hashes": outputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root", type=Path, default=REPO_ROOT, help="Repository root containing pinned definitions"
    )
    parser.add_argument(
        "--definitions", type=Path, default=DEFAULT_MANIFEST, help="Proof definitions manifest"
    )
    parser.add_argument("--report", type=Path, default=None, help="Optional JSON recheck report")
    parser.add_argument("--quiet", action="store_true", help="Suppress summary output")
    args = parser.parse_args()
    root = args.repo_root.resolve()
    manifest = json.loads(args.definitions.read_text(encoding="utf-8"))
    if manifest.get("task") != "PROOF" or manifest.get("schema_version") != 1:
        fail("unsupported proof manifest schema/task")

    checked = check_pinned_definitions(root, manifest)
    z3_path = find_z3(manifest)
    z3_result = run_z3(z3_path, manifest, root)
    if checked["total_obligations"] != z3_result["obligations_checked"]:
        fail("obligation count mismatch between manifest and z3 run")
    report = {
        "task": "PROOF",
        "status": "PASS",
        "scope": manifest["scope"],
        "pinned_definition_hashes": checked["source_hashes"],
        "proof_artifact_hashes": checked["proof_hashes"],
        "extracted": {
            "rights_bits": checked["rights_bits"],
            "slot_states": checked["slot_states"],
            "model_errors": checked["model_errors"],
        },
        "assumptions": manifest["assumptions"],
        "unsupported_cases": manifest["unsupported_cases"],
        "open_claims": checked["open_claims"],
        "open_concurrency_claims": len(
            [c for c in checked["open_claims"] if c.get("status") == "open"]
        ),
        "z3": z3_result,
        "obligations_checked": checked["total_obligations"],
        "total_obligations": checked["total_obligations"],
    }
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if not args.quiet:
        print(
            f"PROOF_DRILL status=pass obligations_checked={checked['total_obligations']} "
            f"pinned_definitions={len(checked['source_hashes'])} "
            f"proof_artifacts={len(checked['proof_hashes'])} "
            f"z3={manifest['z3']['version']} "
            f"open_concurrency_claims={report['open_concurrency_claims']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
