#!/usr/bin/env python3
"""Run the AuxOS FLEET portable-board qualification matrix drill."""

from __future__ import annotations

from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from qualification import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
