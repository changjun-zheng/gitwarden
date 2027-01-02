"""Acceptance tests for M5: standard internal-artifact guard, commit emails, and guidance."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from gitwarden import doctor, hooks
from gitwarden.cli import main

TEST_EMAIL = "dev" + "@" + "example.invalid"
PERSONAL_EMAIL = "dev" + "@" + "acme.com"


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _git_ok(repo: Path, *args: str) -> str:
    completed = _git(repo, *args)
    if completed.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {completed.stderr}")
    return completed.stdout.strip()


def _require_posix_shell() -> None:
    if doctor.find_posix_shell() is None:
        raise AssertionError("POSIX shell required for Git hooks")


def _write_home(level: str) -> None:
    config_dir = Path.home() / ".config" / "gitwarden"
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "identifiers.txt").write_text("", encoding="utf-8")
    (config_dir / "policy.toml").write_text(f'[guard]\nlevel = "{level}"\n', encoding="utf-8")


def test_acceptance_28_standard_blocks_internal_artifact_and_reports_commit_email(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _require_posix_shell()
    _write_home("standard")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git_ok(repo, "init", "-q", "-b", "main")
    _git_ok(repo, "config", "user.name", "dev")
    _git_ok(repo, "config", "user.email", PERSONAL_EMAIL)
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)

    (repo / "AGENTS.md").write_text("internal agent notes\n", encoding="utf-8")
    _git_ok(repo, "add", "-A")
    blocked = _git(repo, "commit", "-q", "-m", "add agent notes")
    assert blocked.returncode != 0
    assert "GitWarden pre-commit: blocked" in blocked.stderr
    assert "path.internal-artifact" in blocked.stderr

    _git_ok(repo, "rm", "-f", "--cached", "AGENTS.md")
    (repo / "AGENTS.md").unlink()
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    _git_ok(repo, "add", "-A")
    committed = _git(repo, "commit", "-q", "-m", "docs")
    assert committed.returncode == 0, committed.stderr

    monkeypatch.chdir(repo)
    code = main(["audit", "--history", "--json"])
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert code == 1
    assert data["ok"] is False
    rules = {item["rule"] for item in data["findings"]}
    assert "privacy.commit-email" in rules
    assert data["next_steps"]
    assert any("noreply" in step.lower() for step in data["next_steps"])
    assert PERSONAL_EMAIL not in captured.out
