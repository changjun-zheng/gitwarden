"""Smoke tests for the package skeleton."""

from __future__ import annotations

import subprocess
import sys

import gitwarden


def test_version_is_exposed() -> None:
    assert isinstance(gitwarden.__version__, str)
    assert gitwarden.__version__


def test_module_help_exits_zero() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "gitwarden", "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert result.returncode == 0
    assert "gitwarden" in result.stdout.lower()


def test_module_version_flag() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "gitwarden", "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert result.returncode == 0
    assert gitwarden.__version__ in result.stdout
