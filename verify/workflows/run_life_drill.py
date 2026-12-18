#!/usr/bin/env python3
"""Run the AuxOS LIFE persistent-workflow fault-injection drill."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from drill import run_life_drill  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="optional isolated directory to write report.json",
    )
    args = parser.parse_args(argv)
    report = run_life_drill(out_dir=args.out_dir)
    print(report["status_line"])
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
