#!/usr/bin/env python3
"""Run the DESK daily-driver qualification drill.

Executes the available software evidence crates/probes (SHELL, ACCESS, VIEWS,
COMPAT, MEDIA, POWER, RECOVER, STORE), records every physical device row as
explicitly blocked, and refuses any daily-driver support claim without a
complete successful physical configuration.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
sys.path.insert(0, str(SCRIPT_DIR))

from matrix import (  # noqa: E402
    HonestyError,
    SOFTWARE_PROBES,
    build_report,
    claim_daily_driver_support,
    require_honest_report,
)

DEFAULT_TIMEOUT_SECONDS = 900


def parse_marker(output: str, marker: str) -> dict[str, str] | None:
    """Return the fields of the last ``MARKER key=value ...`` line."""
    found: dict[str, str] | None = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line == marker or line.startswith(marker + " "):
            fields: dict[str, str] = {}
            for token in line.split()[1:]:
                if "=" in token:
                    key, value = token.split("=", 1)
                    if key in fields:
                        return None
                    fields[key] = value
            found = fields
    return found


def validate_marker(
    spec: dict[str, Any], fields: dict[str, str] | None
) -> tuple[bool, str | None]:
    if fields is None:
        return False, "marker_missing"
    status = fields.get("status")
    if status not in spec["accepted_statuses"]:
        return False, f"marker_status_rejected:{status or 'absent'}"
    for key, expected in spec["required_fields"].items():
        if fields.get(key) != expected:
            return False, f"marker_field_mismatch:{key}"
    return True, None


def _decode_output(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    return ""


def run_probe(
    spec: dict[str, Any],
    repo_root: Path = REPO_ROOT,
    cargo_target_dir: Path | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[dict[str, Any], str]:
    """Run one software probe and return its deterministic result plus raw log."""
    command = [str(part) for part in spec["command"]]
    if spec["kind"] == "python_script":
        command[0] = sys.executable
    env = os.environ.copy()
    if cargo_target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(Path(cargo_target_dir).resolve())
    display_command = " ".join(str(part) for part in spec["command"])
    output = ""
    exit_code: int | None = None
    reason: str | None = None
    fields: dict[str, str] | None = None
    try:
        completed = subprocess.run(
            command,
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        output = _decode_output(exc.stdout) + "\n" + _decode_output(exc.stderr)
        reason = "timeout"
    except OSError:
        reason = "spawn_error"
    else:
        exit_code = completed.returncode
        output = completed.stdout + "\n" + completed.stderr
        fields = parse_marker(output, spec["marker"])
        marker_ok, marker_reason = validate_marker(spec, fields)
        if exit_code != 0:
            reason = "exit_nonzero" if marker_ok else f"exit_nonzero:{marker_reason}"
        elif not marker_ok:
            reason = marker_reason

    if reason is None:
        status = "pass"
    else:
        status = "fail"
        if fields is None and exit_code is not None:
            fields = parse_marker(output, spec["marker"])
    marker_status = fields.get("status") if fields is not None else None
    result = {
        "id": spec["id"],
        "status": status,
        "scope": spec["scope"],
        "simulated": spec["scope"] == "software_simulated",
        "command": display_command,
        "exit_code": exit_code,
        "marker": spec["marker"],
        "marker_status": marker_status,
        "fields": fields or {},
        "reason": reason,
    }
    return result, output


def run_software_probes(
    repo_root: Path = REPO_ROOT,
    cargo_target_dir: Path | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    log_dir: Path | None = None,
) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for spec in SOFTWARE_PROBES:
        result, output = run_probe(spec, repo_root, cargo_target_dir, timeout)
        results[spec["id"]] = result
        if log_dir is not None:
            log_dir.mkdir(parents=True, exist_ok=True)
            log_text = (
                f"# command: {result['command']}\n"
                f"# exit_code: {result['exit_code']}\n"
                f"# status: {result['status']}\n"
                f"# reason: {result['reason']}\n"
                f"{output}\n"
            )
            (log_dir / f"{spec['id']}.log").write_text(log_text, encoding="utf-8")
    return results


def run_drill(
    out_dir: Path | None = None,
    cargo_target_dir: Path | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    out_path = Path(out_dir) if out_dir is not None else None
    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    if cargo_target_dir is not None:
        target_path = Path(cargo_target_dir)
        target_path.mkdir(parents=True, exist_ok=True)
    else:
        temp_dir = tempfile.TemporaryDirectory(prefix="auxos-desk-cargo-")
        target_path = Path(temp_dir.name)
    try:
        log_dir = out_path / "logs" if out_path is not None else None
        results = run_software_probes(
            repo_root=repo_root,
            cargo_target_dir=target_path,
            timeout=timeout,
            log_dir=log_dir,
        )
        report = build_report(results)
        require_honest_report(report)
        if out_path is not None:
            out_path.mkdir(parents=True, exist_ok=True)
            (out_path / "report.json").write_text(
                json.dumps(report, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
            (out_path / "marker.txt").write_text(
                report["status_line"] + "\n", encoding="utf-8"
            )
        return report
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="optional isolated directory for report.json, marker.txt, and probe logs",
    )
    parser.add_argument(
        "--cargo-target-dir",
        type=Path,
        default=None,
        help="optional Cargo target directory (defaults to a temporary directory)",
    )
    parser.add_argument(
        "--probe-timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="per-probe timeout in seconds",
    )
    parser.add_argument(
        "--claim-daily-driver",
        action="store_true",
        help="request daily-driver support and exit 2 when honesty rule rejects it",
    )
    args = parser.parse_args(argv)
    try:
        report = run_drill(
            out_dir=args.out_dir,
            cargo_target_dir=args.cargo_target_dir,
            timeout=args.probe_timeout,
        )
    except HonestyError:
        print("DESK_DRILL status=fail honesty_violation=1", file=sys.stderr)
        return 3
    print(report["status_line"])
    if args.claim_daily_driver:
        claim = claim_daily_driver_support(report)
        if not claim["accepted"]:
            reasons = ",".join(claim["reasons"])
            print(f"DESK_CLAIM status=rejected reasons={reasons}")
            return 2
        print("DESK_CLAIM status=supported")
    if report["status"] == "fail":
        for row in report["software"]["rows"]:
            if row["status"] == "fail":
                print(
                    f"DESK_PROBE id={row['id']} status=fail reason={row['reason']}",
                    file=sys.stderr,
                )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
