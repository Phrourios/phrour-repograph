"""The version string must match packaging metadata. No hardcoded drift."""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from phrour_repograph import __version__  # noqa: E402


def test_version_matches_pyproject():
    expected = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert __version__ == expected, (
        f"__version__={__version__!r} but pyproject says {expected!r}"
    )


def test_cli_version_reports_the_same():
    out = subprocess.run(
        [sys.executable, "-m", "phrour_repograph.cli", "--version"],
        capture_output=True, text=True, env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"},
    )
    assert out.stdout.strip() == f"phrour-repograph {__version__}"
