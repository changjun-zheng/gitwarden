"""Acceptance tests for policy levels, discovery, and audited level changes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from gitwarden import doctor, engine, hooks, policy
from gitwarden.cli import main
from gitwarden.config import ConfigError

TEST_EMAIL = "dev" + "@" + "example.invalid"
PRIVATE_KEY_LINE = "-----BEGIN " + "PRIVATE KEY-----"


def _git(
    repo: Path, *args: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
    )


def _git_ok(repo: Path, *args: str) -> str:
    completed = _git(repo, *args)
    if completed.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {completed.stderr}")
    return completed.stdout.strip()


def _make_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    _git_ok(repo, "init", "-q", "-b", "main")
    _git_ok(repo, "config", "user.name", "dev")
    _git_ok(repo, "config", "user.email", "dev" + "@" + "example.invalid")
    _git_ok(repo, "config", "commit.gpgsign", "false")
    return repo


def _write_user_policy(level: str) -> None:
    path = Path.home() / ".config" / "gitwarden" / "policy.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'[guard]\nlevel = "{level}"\n', encoding="utf-8")


def _write_identifiers() -> None:
    path = Path.home() / ".config" / "gitwarden" / "identifiers.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")


def _write_repo_config(repo: Path, allow: list[str]) -> None:
    allow_text = ", ".join(f'"{entry}"' for entry in allow)
    (repo / ".gitwarden.toml").write_text(
        "[project]\n"
        'name = "acceptance"\n'
        'visibility = "public"\n'
        "[paths]\n"
        f"allow = [{allow_text}]\n"
        "[secrets]\n"
        'gitleaks = "off"\n',
        encoding="utf-8",
    )


def _require_posix_shell() -> None:
    if doctor.find_posix_shell() is None:
        pytest.skip("POSIX shell required for Git hooks")


def test_acceptance_24_user_default_standard_protects_unconfigured_repo(tmp_path: Path) -> None:
    _require_posix_shell()
    _write_user_policy("standard")
    _write_identifiers()
    repo = _make_repo(tmp_path)
    hooks.install_hooks(repo, local=False, python_executable=sys.executable)

    (repo / "notes.txt").write_text(f"contact {TEST_EMAIL}\n", encoding="utf-8")
    _git_ok(repo, "add", "-A")
    allowed = _git(repo, "commit", "-q", "-m", "notes")
    assert allowed.returncode == 0, allowed.stderr

    (repo / "leak.txt").write_text(f"{PRIVATE_KEY_LINE}\n", encoding="utf-8")
    _git_ok(repo, "add", "-A")
    blocked = _git(repo, "commit", "-q", "-m", "leak")
    assert blocked.returncode != 0
    assert "GitWarden pre-commit: blocked" in blocked.stderr
    assert "secrets.private-key" in blocked.stderr


def test_acceptance_25_level_command_disables_and_records_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _require_posix_shell()
    _write_identifiers()
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, [".gitwarden.toml", "README.md"])
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("internal plan\n", encoding="utf-8")

    _git_ok(repo, "add", "-A")
    assert _git(repo, "commit", "-q", "-m", "initial").returncode != 0

    monkeypatch.chdir(repo)
    reason = "user asked the agent to stop using this"
    assert main(["level", "off", "--reason", reason]) == 0
    out = capsys.readouterr().out
    assert "off" in out
    assert reason in out

    overrides = Path.home() / ".config" / "gitwarden" / "overrides.toml"
    assert overrides.is_file()
    log = Path.home() / ".config" / "gitwarden" / "levels.log"
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert entries[-1]["new_level"] == "off"
    assert entries[-1]["reason"] == reason
    assert entries[-1]["repo"] == repo.resolve().as_posix()

    assert _git(repo, "commit", "-q", "-m", "now allowed").returncode == 0

    assert main(["status"]) == 0
    status_out = capsys.readouterr().out
    assert "Policy: off (local override)" in status_out
    assert reason in status_out

    report = engine.check_pre_commit(repo)
    assert report.protected is False
    assert report.level == "off"


def test_acceptance_26_discover_cli_reports_repo_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_user_policy("standard")
    root = Path.home() / "projects"
    root.mkdir(parents=True)
    plain = _make_repo(root, "plain")
    configured = _make_repo(root, "configured")
    (configured / ".gitwarden.toml").write_text(
        '[paths]\nallow = ["README.md"]\n[guard]\nlevel = "strict"\n',
        encoding="utf-8",
    )
    _git_ok(configured, "config", "--local", "core.hooksPath", "scripts/git-hooks")

    monkeypatch.chdir(tmp_path)
    assert main(["discover", str(root), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    by_name = {Path(item["path"]).name: item for item in payload["repositories"]}
    assert by_name["plain"]["policy_level"] == "standard"
    assert by_name["plain"]["policy_source"] == policy.SOURCE_USER_DEFAULT
    assert by_name["configured"]["policy_level"] == "strict"
    assert by_name["configured"]["policy_source"] == policy.SOURCE_REPOSITORY_CONFIG
    assert "scripts/git-hooks" in by_name["configured"]["hooks_problem"]
    assert by_name["plain"]["path"] == str(plain.resolve())


def test_acceptance_27_invalid_user_policy_fails_closed(tmp_path: Path) -> None:
    policy_path = Path.home() / ".config" / "gitwarden" / "policy.toml"
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    policy_path.write_text('[guard]\nlevel = "bogus"\n', encoding="utf-8")
    repo = _make_repo(tmp_path)
    with pytest.raises(ConfigError, match="guard.level"):
        engine.check_pre_commit(repo)

    _require_posix_shell()
    hooks.install_hooks(repo, local=False, python_executable=sys.executable)
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    _git_ok(repo, "add", "-A")
    blocked = _git(repo, "commit", "-q", "-m", "blocked")
    assert blocked.returncode != 0
    assert "invalid configuration" in blocked.stderr
    assert "fail closed" in blocked.stderr
