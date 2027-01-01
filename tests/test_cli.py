"""Tests for the CLI argument parser and command dispatch."""

from __future__ import annotations

import pytest

from gitwarden.cli import EXIT_FAILURE, EXIT_OK, EXIT_USAGE, build_parser, main
from gitwarden.doctor import STATUS_FAIL, STATUS_OK, CheckResult


def test_no_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == EXIT_OK
    out = capsys.readouterr().out
    assert "usage: gitwarden" in out
    for command in ("init", "audit", "status", "doctor", "uninstall"):
        assert command in out


def test_init_parses_local_flag() -> None:
    args = build_parser().parse_args(["init", "--local"])
    assert args.command == "init"
    assert args.local is True


def test_init_defaults_local_false() -> None:
    args = build_parser().parse_args(["init"])
    assert args.local is False


def test_audit_parses_flags() -> None:
    args = build_parser().parse_args(["audit", "--local", "--history", "--json"])
    assert args.command == "audit"
    assert args.local is True
    assert args.history is True
    assert args.json is True


def test_audit_flag_defaults() -> None:
    args = build_parser().parse_args(["audit"])
    assert args.local is False
    assert args.history is False
    assert args.json is False


@pytest.mark.parametrize("command", ["status", "doctor", "uninstall"])
def test_simple_commands_parse(command: str) -> None:
    args = build_parser().parse_args([command])
    assert args.command == command


def test_unknown_command_exits_with_usage_error() -> None:
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(["bogus"])
    assert excinfo.value.code == 2


@pytest.mark.parametrize("command", ["audit", "status", "uninstall"])
def test_repository_commands_outside_repo_return_usage(
    command: str, tmp_path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main([command]) == EXIT_USAGE
    captured = capsys.readouterr()
    assert "not inside a Git repository" in captured.err


def test_doctor_command_prints_results_and_returns_ok(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        "gitwarden.cli.run_doctor",
        lambda: [CheckResult("python", STATUS_OK, "Python 3.13.0")],
    )
    assert main(["doctor"]) == EXIT_OK
    assert "[OK] python: Python 3.13.0" in capsys.readouterr().out


def test_doctor_command_returns_failure_on_blocking_check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        "gitwarden.cli.run_doctor",
        lambda: [
            CheckResult("python", STATUS_OK, "Python 3.13.0"),
            CheckResult("launcher", STATUS_FAIL, "launcher missing"),
        ],
    )
    assert main(["doctor"]) == EXIT_FAILURE
    out = capsys.readouterr().out
    assert "[OK] python: Python 3.13.0" in out
    assert "[FAIL] launcher: launcher missing" in out
