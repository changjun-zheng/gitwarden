"""Tests for gitwarden audit (local, history, JSON, bypass log)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from gitwarden import audit, bypass, hooks
from gitwarden.cli import main


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {completed.stderr}")
    return completed


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "dev")
    _git(repo, "config", "user.email", "dev" + "@" + "example.invalid")
    return repo


def _write_identifiers(tmp_path: Path, content: str = "") -> None:
    path = tmp_path / "user-home" / ".config" / "gitwarden" / "identifiers.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_config(repo: Path, allow: list[str]) -> None:
    allow_lines = "\n".join(f'  "{entry}",' for entry in allow)
    (repo / ".gitwarden.toml").write_text(
        "[project]\n"
        'name = "demo"\n'
        'visibility = "public"\n\n'
        "[paths]\n"
        f"allow = [\n{allow_lines}\n]\n\n"
        "[privacy]\n"
        "block_identifiers = true\n"
        "block_emails = true\n"
        "block_local_paths = true\n\n"
        "[secrets]\n"
        "builtin = true\n"
        'gitleaks = "off"\n',
        encoding="utf-8",
    )


def _commit(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def test_audit_missing_config_reports_blocking_finding(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    report = audit.run_audit(repo, local=True)
    assert not report.ok
    assert report.exit_code == 1
    assert [finding.rule for finding in report.findings] == ["config.missing"]


def test_audit_invalid_config_reports_blocking_finding(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    (repo / ".gitwarden.toml").write_text("[paths]\nallow = [\n", encoding="utf-8")
    report = audit.run_audit(repo, local=True)
    assert not report.ok
    assert [finding.rule for finding in report.findings] == ["config.invalid"]


def test_audit_local_clean_repository_passes(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _commit(repo, "initial")
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    report = audit.run_audit(repo, local=True)
    assert report.ok, [finding.message for finding in report.findings]
    assert report.exit_code == 0
    text = audit.format_report(report)
    assert "no findings" in text
    assert "passed" in text


def test_audit_local_detects_path_email_and_bypass(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text(
        "contact: " + "person" + "@" + "example.com\n", encoding="utf-8"
    )
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("internal\n", encoding="utf-8")
    _git(repo, "add", "-A")
    bypass.record_bypass(repo, "pre-commit", "hotfix")
    report = audit.run_audit(repo, local=True)
    assert not report.ok
    rules = {finding.rule for finding in report.findings}
    assert "path.not-allowed" in rules
    assert "privacy.email" in rules
    assert "install.not-installed" in rules
    assert "bypass.recorded" in rules
    assert len(report.bypasses) == 1
    assert report.bypasses[0]["reason"] == "hotfix"
    email_finding = next(f for f in report.findings if f.rule == "privacy.email")
    assert email_finding.path == "README.md"
    assert email_finding.line == 1
    assert ("person" + "@" + "example.com") not in email_finding.message
    assert "install.not-installed" in rules


def test_audit_local_detects_missing_hook_and_launcher_problems(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml"])
    _commit(repo, "initial")
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    pre_commit = repo / ".git" / "hooks" / "pre-commit"
    pre_commit.unlink()
    report = audit.run_audit(repo, local=True)
    assert any(f.rule == "install.hooks-missing" for f in report.findings)
    assert "pre-commit" in next(
        f.message for f in report.findings if f.rule == "install.hooks-missing"
    )


def test_audit_history_finds_removed_internal_file_and_reports_commit(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _commit(repo, "initial")
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("secret plan\n", encoding="utf-8")
    bad_sha = _commit(repo, "add internal plan")
    (repo / "docs" / "plan.md").unlink()
    _commit(repo, "remove plan")
    report = audit.run_audit(repo, local=False, history=True)
    assert not report.ok
    assert report.mode == "history"
    matches = [
        f for f in report.findings if f.rule == "path.not-allowed" and f.path == "docs/plan.md"
    ]
    assert matches
    assert all(f.commit == bad_sha for f in matches)
    assert not any(f.rule == "install.not-installed" for f in report.findings)


def test_audit_history_scans_added_lines_for_privacy(tmp_path: Path) -> None:
    _write_identifiers(tmp_path, "SecretName\n")
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _commit(repo, "initial")
    (repo / "README.md").write_text("demo\nSecretName\n", encoding="utf-8")
    bad_sha = _commit(repo, "add identifier")
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _commit(repo, "remove identifier")
    report = audit.run_audit(repo, local=False, history=True)
    assert not report.ok
    id_findings = [f for f in report.findings if f.rule == "privacy.identifier"]
    assert id_findings
    assert all(f.commit == bad_sha for f in id_findings)
    assert all("SecretName" not in f.message for f in id_findings)


def test_audit_json_output_is_valid_and_has_contract(tmp_path: Path, monkeypatch, capsys) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("internal\n", encoding="utf-8")
    _git(repo, "add", "-A")
    monkeypatch.chdir(repo)
    code = main(["audit", "--json"])
    assert code == 1
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["command"] == "audit"
    assert data["ok"] is False
    assert data["exit_code"] == 1
    assert isinstance(data["findings"], list) and data["findings"]
    finding = data["findings"][0]
    assert {"rule", "severity", "message", "path", "line", "commit"} <= set(finding)
    summary = data["summary"]
    assert summary["blocking"] >= 1
    assert summary["total"] == len(data["findings"])
    assert "rules" in summary
    assert isinstance(data["bypasses"], list)


def test_audit_cli_human_output_and_exit_code(tmp_path: Path, monkeypatch, capsys) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _commit(repo, "initial")
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    monkeypatch.chdir(repo)
    code = main(["audit"])
    captured = capsys.readouterr()
    assert code == 0
    assert "GitWarden audit (local):" in captured.out
    assert "no findings" in captured.out


def test_audit_cli_outside_repository_returns_usage(tmp_path: Path, monkeypatch, capsys) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(outside)
    assert main(["audit"]) == 2
    assert "not inside a Git repository" in capsys.readouterr().err
