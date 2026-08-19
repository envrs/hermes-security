"""Lightweight test runner.

Delegates to pytest (the project's standard test runner) so tests using fixtures
work correctly while keeping the simple `python tools/run_tests.py` entry point.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    args = sys.argv[1:] or ["tests"]
    return pytest.main(args)


if __name__ == "__main__":
    raise SystemExit(main())
