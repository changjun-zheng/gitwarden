"""Acceptance tests for the Agent-first CLI and packaging features."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from gitwarden import hooks
from gitwarden.cli import EXIT_FAILURE, EXIT_OK, main
from gitwarden.doctor import STATUS_FAIL, STATUS_OK, CheckResult


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    (repo / ".gitwarden.toml").write_text(
        "[project]\n"
        'name = "demo"\n'
        'visibility = "public"\n'
        "[paths]\n"
        'allow = [".gitwarden.toml", "README.md"]\n',
        encoding="utf-8",
    )
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    return repo


def test_acceptance_30_status_and_doctor_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    monkeypatch.chdir(repo)

    assert main(["status", "--json"]) == EXIT_OK
    status_payload = json.loads(capsys.readouterr().out)
    assert status_payload["schema_version"] == 1
    assert status_payload["command"] == "status"
    assert status_payload["config"] == {"present": True, "valid": True, "error": None}
    assert status_payload["hooks"]["mode"] == "local"
    assert status_payload["hooks"]["present"] == ["pre-commit", "pre-push"]
    assert status_payload["hooks"]["missing"] == []
    assert status_payload["bypass"] == {"count": 0, "latest": None}

    monkeypatch.setattr(
        "gitwarden.cli.run_doctor",
        lambda: [CheckResult("python", STATUS_OK, "Python 3.11.0")],
    )
    assert main(["doctor"]) == EXIT_OK
    assert "[OK] python: Python 3.11.0" in capsys.readouterr().out

    assert main(["doctor", "--json"]) == EXIT_OK
    doctor_payload = json.loads(capsys.readouterr().out)
    assert doctor_payload["schema_version"] == 1
    assert doctor_payload["command"] == "doctor"
    assert doctor_payload["ok"] is True
    assert doctor_payload["exit_code"] == 0
    assert doctor_payload["summary"] == {"ok": 1, "warn": 0, "info": 0, "fail": 0}

    monkeypatch.setattr(
        "gitwarden.cli.run_doctor",
        lambda: [CheckResult("launcher", STATUS_FAIL, "launcher missing")],
    )
    assert main(["doctor", "--json"]) == EXIT_FAILURE
    failure_payload = json.loads(capsys.readouterr().out)
    assert failure_payload["ok"] is False
    assert failure_payload["exit_code"] == 1
    assert failure_payload["summary"]["fail"] == 1
