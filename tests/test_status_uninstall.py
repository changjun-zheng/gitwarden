"""Tests for status and uninstall CLI commands."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from gitwarden import bypass, hooks, locations, status
from gitwarden.cli import main


def _git(
    repo: Path,
    *args: str,
    env_extra: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
    )
    if check and completed.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {completed.stderr}")
    return completed


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "dev")
    _git(repo, "config", "user.email", "dev" + "@" + "example.invalid")
    return repo


def _write_config(repo: Path, *, gitleaks: str = "auto") -> None:
    (repo / ".gitwarden.toml").write_text(
        "[project]\n"
        'name = "demo"\n'
        'visibility = "public"\n'
        "[paths]\n"
        'allow = [".gitwarden.toml", "README.md"]\n'
        "[secrets]\n"
        f'gitleaks = "{gitleaks}"\n',
        encoding="utf-8",
    )


def _write_identifiers(tmp_path: Path, content: str = "SecretName\n") -> Path:
    path = tmp_path / "user-home" / ".config" / "gitwarden" / "identifiers.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_status_reports_missing_configuration_and_hooks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    monkeypatch.setattr("gitwarden.status.shutil.which", lambda _name: None)
    report = status.build_status(repo)
    assert not report.config_present
    assert not report.config_valid
    assert report.install.mode == "none"
    assert report.identifiers_summary.startswith("unknown")
    text = status.format_status(report)
    assert "Configuration: missing" in text
    assert "Hooks: not installed" in text
    assert "Bypass records: none" in text

    monkeypatch.chdir(repo)
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert "GitWarden status:" in out
    assert "Configuration: missing" in out


def test_status_reports_valid_installed_state_and_bypass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo)
    identifiers = _write_identifiers(tmp_path)
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    bypass.record_bypass(repo, "pre-commit", "first")
    bypass.record_bypass(repo, "pre-push", "latest reason")

    monkeypatch.setattr(
        "gitwarden.status.shutil.which",
        lambda name: f"/tools/{name}" if name == "gitleaks" else None,
    )
    report = status.build_status(repo)
    assert report.config_valid
    assert report.install.mode == "local"
    assert report.install.missing_hooks == ()
    assert str(identifiers) in report.identifiers_summary
    assert "1 entries" in report.identifiers_summary
    assert "available" in report.gitleaks_summary
    assert report.bypass_count == 2
    assert report.latest_bypass is not None
    assert report.latest_bypass["reason"] == "latest reason"
    text = status.format_status(report)
    assert "Configuration: valid" in text
    assert "Hooks: local" in text
    assert "Launcher: valid" in text
    assert "latest" in text
    assert "pre-push: latest reason" in text


def test_status_reports_invalid_config_and_disabled_gitleaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    (repo / ".gitwarden.toml").write_text("[paths]\nallow = [\n", encoding="utf-8")
    report = status.build_status(repo)
    assert report.config_present
    assert not report.config_valid
    assert report.config_error
    text = status.format_status(report)
    assert "Configuration: invalid" in text

    _write_config(repo, gitleaks="off")
    report = status.build_status(repo)
    assert "disabled by config" in report.gitleaks_summary
    assert "identifiers file missing" in report.identifiers_summary or (
        "missing" in report.identifiers_summary
    )


def test_status_json_reports_structured_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo)
    _write_identifiers(tmp_path)
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    bypass.record_bypass(repo, "pre-push", "latest reason")
    monkeypatch.chdir(repo)
    monkeypatch.setattr("gitwarden.status.shutil.which", lambda _name: None)
    assert main(["status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["command"] == "status"
    assert payload["repo"] == str(repo)
    assert payload["config"] == {"present": True, "valid": True, "error": None}
    assert payload["policy"]["summary"] == "strict (repository config)"
    assert payload["hooks"]["mode"] == "local"
    assert payload["hooks"]["present"] == ["pre-commit", "pre-push"]
    assert payload["hooks"]["missing"] == []
    assert payload["hooks"]["launcher"]["valid"] is True
    assert payload["bypass"]["count"] == 1
    assert payload["bypass"]["latest"]["reason"] == "latest reason"
    assert "present (1 entries)" in payload["identifiers"]


def test_uninstall_cli_none_is_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert main(["uninstall"]) == 0
    assert "not installed" in capsys.readouterr().out


def test_uninstall_cli_global_restores_previous_hooks_path_and_preserves_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo)
    identifiers = _write_identifiers(tmp_path)
    old_hooks = tmp_path / "old-hooks"
    old_hooks.mkdir()
    old_hook = old_hooks / "pre-commit"
    old_hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    _git(repo, "config", "--global", "core.hooksPath", old_hooks.as_posix())
    hooks.install_hooks(repo, local=False, python_executable=sys.executable)
    assert hooks.global_hooks_path() == locations.hooks_dir().as_posix()

    monkeypatch.chdir(repo)
    assert main(["uninstall"]) == 0
    out = capsys.readouterr().out
    assert "global installation" in out
    assert "Restored core.hooksPath" in out
    assert hooks.global_hooks_path() == old_hooks.as_posix()
    assert old_hook.exists()
    assert old_hook.read_text(encoding="utf-8") == "#!/bin/sh\nexit 0\n"
    assert (repo / ".gitwarden.toml").exists()
    assert identifiers.exists()
    assert not locations.hooks_dir().exists()


def test_uninstall_cli_local_preserves_config_and_restores_repo_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo)
    identifiers = _write_identifiers(tmp_path)
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    assert (repo / ".git" / "hooks" / "pre-commit").exists()

    monkeypatch.chdir(repo)
    assert main(["uninstall"]) == 0
    out = capsys.readouterr().out
    assert "local installation" in out
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()
    assert not (repo / ".git" / "hooks" / "pre-push").exists()
    assert _git(repo, "config", "--local", "--get", "core.hooksPath", check=False).returncode != 0
    assert (repo / ".gitwarden.toml").exists()
    assert identifiers.exists()
