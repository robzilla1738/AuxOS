#!/usr/bin/env python3
"""Run the deterministic AuxOS G4 software gate harness and print its marker."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
sys.path.insert(0, str(SCRIPT_DIR))

from gate import format_marker, run_g4, write_outputs  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="optional isolated directory for report.json and proof-scope.md",
    )
    parser.add_argument(
        "--build-a",
        type=Path,
        default=None,
        help="first isolated build directory for byte-identical unsigned payload comparison",
    )
    parser.add_argument(
        "--build-b",
        type=Path,
        default=None,
        help="second isolated build directory for byte-identical unsigned payload comparison",
    )
    parser.add_argument(
        "--state",
        type=Path,
        default=None,
        help="optional alternative planning state ledger path",
    )
    args = parser.parse_args(argv)
    if (args.build_a is None) != (args.build_b is None):
        parser.error("--build-a and --build-b must be provided together")

    report = run_g4(
        REPO_ROOT,
        build_a=args.build_a,
        build_b=args.build_b,
        state_path=args.state,
    )
    if args.out_dir is not None:
        write_outputs(report, args.out_dir)
    print(format_marker(report))
    for failure in report["failures"]:
        print(f"G4_FAILURE {failure}", file=sys.stderr)
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
