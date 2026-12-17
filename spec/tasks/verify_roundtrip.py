#!/usr/bin/env python3
"""Cross-consumer round-trip verification for AuxOS `auxos.task.v1` schemas.

Verifies two completely independent consumers:
  - Consumer A: Rust stdlib-only binary (`auxos-task-cli`)
  - Consumer B: Python 3.10+ stdlib-only CLI (`python/auxos_tasks.py`)

Checks:
  1. Bidirectional round-trip on every `fixtures/v1/valid/*.json`:
       - Rust -> canonical -> Python -> canonical -> Rust
       - Python -> canonical -> Rust -> canonical -> Python
     Asserts byte-for-byte identical canonical UTF-8 bytes AND identical SHA-256 stable IDs.
  2. Approval binding positive verification against `task_contract_external_dispatch.json`
     through both consumers.
  3. Negative rejection parity on every fixture listed in `fixtures/v1/invalid/manifest.json`:
     Asserts BOTH consumers exit non-zero and emit the exact matching structured `ErrorRecord.code`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

SPEC_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = SPEC_DIR / "fixtures" / "v1"
PY_CLI = SPEC_DIR / "python" / "auxos_tasks.py"
DEFAULT_TARGET_DIR = Path("/tmp/auxos-task-target")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_cmd(cmd: list[str], stdin_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, input=stdin_bytes, capture_output=True, check=False)


def build_rust_cli(target_dir: Path) -> Path:
    cmd = [
        "cargo",
        "build",
        "--offline",
        "--locked",
        "--manifest-path",
        str(SPEC_DIR / "Cargo.toml"),
        "--target-dir",
        str(target_dir),
        "--bin",
        "auxos-task-cli",
    ]
    res = run_cmd(cmd)
    if res.returncode != 0:
        sys.stderr.write(res.stderr.decode("utf-8", errors="replace"))
        raise RuntimeError(f"cargo build failed with exit code {res.returncode}")
    binary = target_dir / "debug" / "auxos-task-cli"
    if not binary.exists():
        raise RuntimeError(f"expected Rust CLI binary at {binary}")
    return binary


def canonicalize(cli_cmd: list[str], raw_bytes: bytes) -> bytes:
    res = run_cmd([*cli_cmd, "canonicalize", "-"], stdin_bytes=raw_bytes)
    if res.returncode != 0:
        raise AssertionError(
            f"{cli_cmd} canonicalize failed (rc={res.returncode}): "
            f"{res.stderr.decode('utf-8', errors='replace')}"
        )
    return res.stdout


def stable_id(cli_cmd: list[str], raw_bytes: bytes) -> str:
    res = run_cmd([*cli_cmd, "stable-id", "-"], stdin_bytes=raw_bytes)
    if res.returncode != 0:
        raise AssertionError(
            f"{cli_cmd} stable-id failed (rc={res.returncode}): "
            f"{res.stderr.decode('utf-8', errors='replace')}"
        )
    digest = res.stdout.decode("utf-8").strip()
    check(len(digest) == 64, f"unexpected stable_id length: {digest!r}")
    return digest


def verify_valid_fixtures(rust_cmd: list[str], py_cmd: list[str]) -> list[dict[str, str]]:
    valid_files = sorted((FIXTURES_DIR / "valid").glob("*.json"))
    if not valid_files:
        raise RuntimeError("no valid fixtures found")

    results: list[dict[str, str]] = []
    for path in valid_files:
        raw = path.read_bytes()

        # Path 1: Rust -> Python -> Rust
        r1 = canonicalize(rust_cmd, raw)
        p1 = canonicalize(py_cmd, r1)
        r2 = canonicalize(rust_cmd, p1)

        # Path 2: Python -> Rust -> Python
        p_init = canonicalize(py_cmd, raw)
        r_mid = canonicalize(rust_cmd, p_init)
        p_final = canonicalize(py_cmd, r_mid)

        check(
            r1 == p1 == r2 == p_init == r_mid == p_final,
            f"canonical byte mismatch on {path.name}:\n  rust:   {r1!r}\n  python: {p_init!r}",
        )

        rust_id = stable_id(rust_cmd, raw)
        py_id = stable_id(py_cmd, raw)
        rust_id_canon = stable_id(rust_cmd, p_final)
        py_id_canon = stable_id(py_cmd, r2)
        check(
            rust_id == py_id == rust_id_canon == py_id_canon,
            f"stable_id mismatch on {path.name}: rust={rust_id} py={py_id}",
        )

        results.append(
            {
                "file": path.name,
                "canonical_sha256": hashlib.sha256(r1).hexdigest(),
                "stable_id": rust_id,
            }
        )
    return results


def verify_positive_approval(rust_cmd: list[str], py_cmd: list[str]) -> None:
    contract_path = FIXTURES_DIR / "valid" / "task_contract_external_dispatch.json"
    binding_path = FIXTURES_DIR / "valid" / "approval_binding_valid.json"

    rust_plan = run_cmd([*rust_cmd, "plan-digest", str(contract_path)])
    py_plan = run_cmd([*py_cmd, "plan-digest", str(contract_path)])
    check(rust_plan.returncode == 0 and py_plan.returncode == 0, "plan-digest command failed")
    plan_digest = rust_plan.stdout.decode("utf-8").strip()
    check(plan_digest == py_plan.stdout.decode("utf-8").strip(), "plan-digest mismatch")

    binding_data = json.loads(binding_path.read_text(encoding="utf-8"))
    check(
        binding_data["canonical_plan_digest"] == plan_digest,
        "approval_binding_valid.json plan digest mismatch",
    )

    valid_bundle = json.dumps(
        {
            "schema_version": "auxos.task.v1",
            "binding": binding_data,
            "context": {
                "canonical_plan_digest": binding_data["canonical_plan_digest"],
                "payload_digest": binding_data["payload_digest"],
                "destination_identity": binding_data["destination_identity"],
                "pinned_input_versions": binding_data["pinned_input_versions"],
                "current_epoch_ms": binding_data["expiry_epoch_ms"] - 60_000,
                "policy_version": binding_data["policy_version"],
            },
        }
    ).encode("utf-8")

    for label, cli in (("rust", rust_cmd), ("python", py_cmd)):
        res = run_cmd([*cli, "verify-approval", "-"], stdin_bytes=valid_bundle)
        check(
            res.returncode == 0,
            f"{label} rejected valid approval bundle: {res.stderr.decode('utf-8', errors='replace')}",
        )


def verify_invalid_fixtures(rust_cmd: list[str], py_cmd: list[str]) -> int:
    manifest_path = FIXTURES_DIR / "invalid" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    check(manifest["schema_version"] == "auxos.task.v1", "manifest schema_version mismatch")

    cases = manifest["cases"]
    listed_files = {case["file"] for case in cases}
    actual_files = {
        p.name for p in (FIXTURES_DIR / "invalid").glob("*.json") if p.name != "manifest.json"
    }
    check(
        listed_files == actual_files,
        f"invalid fixture manifest mismatch: unlisted={actual_files - listed_files}, "
        f"missing={listed_files - actual_files}",
    )

    for case in cases:
        fixture_path = FIXTURES_DIR / "invalid" / case["file"]
        expected_code = case["expected_error"]
        subcommand = case["command"]

        codes: dict[str, str] = {}
        for label, cli in (("rust", rust_cmd), ("python", py_cmd)):
            res = run_cmd([*cli, subcommand, str(fixture_path)])
            check(res.returncode != 0, f"{label} unexpectedly accepted {case['file']}")
            stderr_text = res.stderr.decode("utf-8").strip()
            err_record = json.loads(stderr_text)
            check(err_record["schema_version"] == "auxos.task.v1", "error schema_version mismatch")
            check(err_record["kind"] == "error_record", "error kind mismatch")
            codes[label] = err_record["code"]
            check(
                err_record["code"] == expected_code,
                f"{label} returned {err_record['code']} for {case['file']}, "
                f"expected {expected_code}: {err_record['message']}",
            )
        check(codes["rust"] == codes["python"] == expected_code, "rust/python error code mismatch")

    return len(cases)


def verify_cli_arity_parity(rust_cmd: list[str], py_cmd: list[str]) -> None:
    sample = str(FIXTURES_DIR / "valid" / "budget_standard.json")
    bad_invocations = [
        ["validate"],
        ["validate", sample, "extra"],
        ["canonicalize", sample, "extra"],
        ["stable-id"],
        ["plan-digest", sample, "extra"],
        ["verify-approval"],
        ["verify-approval", sample, sample, "extra"],
        ["unknown-subcommand"],
    ]
    for argv in bad_invocations:
        r = run_cmd([*rust_cmd, *argv])
        p = run_cmd([*py_cmd, *argv])
        check(
            r.returncode == 2 and p.returncode == 2,
            f"CLI arity parity mismatch for {argv}: rust={r.returncode} python={p.returncode}",
        )
        check(bool(r.stderr.strip()) and bool(p.stderr.strip()), f"missing usage stderr for {argv}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Rust <-> Python canonical round-trips.")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=DEFAULT_TARGET_DIR,
        help="Cargo target directory (default: /tmp/auxos-task-target)",
    )
    args = parser.parse_args()

    rust_bin = build_rust_cli(args.target_dir)
    rust_cmd = [str(rust_bin)]
    py_cmd = [sys.executable, str(PY_CLI)]

    valid_results = verify_valid_fixtures(rust_cmd, py_cmd)
    verify_positive_approval(rust_cmd, py_cmd)
    invalid_count = verify_invalid_fixtures(rust_cmd, py_cmd)
    verify_cli_arity_parity(rust_cmd, py_cmd)

    print(
        json.dumps(
            {
                "ok": True,
                "schema_version": "auxos.task.v1",
                "valid_roundtrip_count": len(valid_results),
                "invalid_parity_count": invalid_count,
                "valid_fixtures": valid_results,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
