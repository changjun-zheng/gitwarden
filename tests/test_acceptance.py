"""End-to-end acceptance tests for the MVP acceptance criteria (requirements §6)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from gitwarden import bypass, doctor, hooks, secrets
from gitwarden.cli import main
from gitwarden.config import SecretsConfig, load_config


def _git(
    repo: Path,
    *args: str,
    env_extra: dict[str, str] | None = None,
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
    return completed


def _git_ok(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> str:
    completed = _git(repo, *args, env_extra=env_extra)
    if completed.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {completed.stderr}")
    return completed.stdout.strip()


def _make_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    _git_ok(repo, "init", "-q", "-b", "main")
    _git_ok(repo, "config", "user.name", "dev")
    _git_ok(repo, "config", "user.email", "dev" + "@" + "example.invalid")
    return repo


def _write_identifiers(tmp_path: Path, content: str = "") -> Path:
    path = tmp_path / "user-home" / ".config" / "gitwarden" / "identifiers.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _write_config(
    repo: Path,
    allow: list[str],
    *,
    pre_push: list[str] | None = None,
    block_identifiers: bool = True,
) -> None:
    allow_lines = "\n".join(f'  "{entry}",' for entry in allow)
    checks = ""
    if pre_push is not None:
        items = ", ".join(f'"{item}"' for item in pre_push)
        checks = f"\n[checks]\npre_push = [{items}]\n"
    (repo / ".gitwarden.toml").write_text(
        "[project]\n"
        'name = "acceptance"\n'
        'visibility = "public"\n\n'
        "[paths]\n"
        f"allow = [\n{allow_lines}\n]\n\n"
        "[privacy]\n"
        f"block_identifiers = {'true' if block_identifiers else 'false'}\n"
        "block_emails = true\n"
        "block_local_paths = true\n\n"
        "[secrets]\n"
        "builtin = true\n"
        'gitleaks = "off"\n'
        f"{checks}",
        encoding="utf-8",
    )


def _commit(repo: Path, message: str, *, env_extra: dict[str, str] | None = None) -> str:
    _git_ok(repo, "add", "-A", env_extra=env_extra)
    _git_ok(repo, "commit", "-q", "-m", message, env_extra=env_extra)
    return _git_ok(repo, "rev-parse", "HEAD")


def _require_posix_shell() -> None:
    if doctor.find_posix_shell() is None:
        pytest.skip("POSIX shell required for Git hooks")


def _setup_protected_repo(
    tmp_path: Path, allow: list[str] | None = None, *, block_identifiers: bool = True
) -> Path:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(
        repo, allow or [".gitwarden.toml", "README.md"], block_identifiers=block_identifiers
    )
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    return repo


def test_acceptance_01_disallowed_staged_file_blocks_commit(tmp_path: Path) -> None:
    _require_posix_shell()
    repo = _setup_protected_repo(tmp_path)
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("internal\n", encoding="utf-8")
    blocked = _git(repo, "add", "-A")
    assert blocked.returncode == 0
    commit = _git(repo, "commit", "-m", "internal plan")
    assert commit.returncode != 0
    assert "GitWarden pre-commit" in commit.stderr
    assert "docs/plan.md" in commit.stderr
    assert _git(repo, "rev-parse", "--verify", "HEAD").returncode != 0


def test_acceptance_02_email_in_staged_file_blocks_commit(tmp_path: Path) -> None:
    _require_posix_shell()
    repo = _setup_protected_repo(tmp_path, [".gitwarden.toml", "src/**"])
    (repo / "src").mkdir()
    (repo / "src" / "contact.txt").write_text(
        "mail: " + "person" + "@" + "example.com\n", encoding="utf-8"
    )
    _git_ok(repo, "add", "-A")
    commit = _git(repo, "commit", "-m", "contact")
    assert commit.returncode != 0
    assert "privacy.email" in commit.stderr
    assert "src/contact.txt" in commit.stderr


def test_acceptance_03_placeholder_local_path_is_not_flagged(tmp_path: Path) -> None:
    _require_posix_shell()
    repo = _setup_protected_repo(tmp_path, [".gitwarden.toml", "src/**"])
    (repo / "src").mkdir()
    (repo / "src" / "doc.md").write_text(
        "example path: C:/Users/me/project/file.txt\n", encoding="utf-8"
    )
    commit = _commit(repo, "placeholder path")
    assert len(commit) == 40


def test_acceptance_04_allowed_file_commit_passes(tmp_path: Path) -> None:
    _require_posix_shell()
    repo = _setup_protected_repo(tmp_path)
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    sha = _commit(repo, "readme")
    assert len(sha) == 40


def test_acceptance_05_pre_push_checks_block_failure_and_missing_command(tmp_path: Path) -> None:
    _require_posix_shell()
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(
        repo,
        [".gitwarden.toml", "README.md"],
        pre_push=["git rev-parse --verify refs/heads/gitwarden-missing"],
    )
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _commit(repo, "initial")
    remote = tmp_path / "remote.git"
    _git_ok(tmp_path, "init", "--bare", "-q", str(remote))
    _git_ok(repo, "remote", "add", "origin", str(remote))

    failed = _git(repo, "push", "-q", "-u", "origin", "main")
    assert failed.returncode != 0
    assert "GitWarden pre-push" in failed.stderr
    assert "checks.pre-push-failed" in failed.stderr

    _write_config(
        repo,
        [".gitwarden.toml", "README.md"],
        pre_push=["definitely-not-a-real-command-gitwarden"],
    )
    _commit(repo, "missing command config")
    missing = _git(repo, "push", "-q", "origin", "main")
    assert missing.returncode != 0
    assert "could not be executed" in missing.stderr
    assert "GitWarden pre-push" in missing.stderr


def test_acceptance_06_fresh_clone_still_blocked_by_global_hooks(tmp_path: Path) -> None:
    _require_posix_shell()
    _write_identifiers(tmp_path)
    source = _make_repo(tmp_path, "source")
    _write_config(source, [".gitwarden.toml", "README.md"])
    (source / "README.md").write_text("hello\n", encoding="utf-8")
    _commit(source, "initial")
    remote = tmp_path / "remote.git"
    _git_ok(tmp_path, "init", "--bare", "-q", "-b", "main", str(remote))
    _git_ok(source, "remote", "add", "origin", str(remote))
    _git_ok(source, "push", "-q", "-u", "origin", "main")

    hooks.install_hooks(source, local=False, python_executable=sys.executable)
    clone = tmp_path / "clone"
    _git_ok(tmp_path, "clone", "-q", str(remote), str(clone))
    _git_ok(clone, "config", "user.name", "dev")
    _git_ok(clone, "config", "user.email", "dev" + "@" + "example.invalid")
    assert not (clone / ".git" / "hooks" / "pre-commit.gitwarden-orig").exists()
    (clone / "docs").mkdir()
    (clone / "docs" / "plan.md").write_text("internal\n", encoding="utf-8")
    _git_ok(clone, "add", "-A")
    blocked = _git(clone, "commit", "-m", "internal plan")
    assert blocked.returncode != 0
    assert "GitWarden pre-commit" in blocked.stderr
    assert "docs/plan.md" in blocked.stderr


def test_acceptance_07_audit_history_reports_internal_file_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _commit(repo, "initial")
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("internal\n", encoding="utf-8")
    bad_sha = _commit(repo, "add internal plan")
    (repo / "docs" / "plan.md").unlink()
    _commit(repo, "remove internal plan")

    monkeypatch.chdir(repo)
    code = main(["audit", "--history", "--json"])
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    matches = [
        item
        for item in data["findings"]
        if item["rule"] == "path.not-allowed" and item["path"] == "docs/plan.md"
    ]
    assert matches
    assert any(item["commit"] == bad_sha for item in matches)


def test_acceptance_08_init_excludes_builtin_internal_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    for relative in (
        "README.md",
        "src/app.py",
        "openspec/spec.md",
        "AGENTS.md",
        "CLAUDE.md",
        ".idea/misc.xml",
        "project.iml",
        ".cursor/rules.json",
    ):
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("content\n", encoding="utf-8")
    _commit(repo, "track files including internal artifacts")

    monkeypatch.chdir(repo)
    assert main(["init", "--local", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "AGENTS.md" in out or "openspec" in out

    config = load_config(repo / ".gitwarden.toml")
    allow = set(config.paths.allow)
    assert "README.md" in allow
    assert "src/app.py" in allow
    assert ".gitwarden.toml" in allow
    assert "openspec/spec.md" not in allow
    assert "AGENTS.md" not in allow
    assert "CLAUDE.md" not in allow
    assert not any(entry.startswith(".idea/") for entry in allow)
    assert "project.iml" not in allow
    assert not any(entry.startswith(".cursor/") for entry in allow)


def test_acceptance_09_identifiers_missing_blocks_unless_disabled(tmp_path: Path) -> None:
    _require_posix_shell()
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"], block_identifiers=True)
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    (repo / "README.md").write_text("clean\n", encoding="utf-8")
    _git_ok(repo, "add", "-A")
    blocked = _git(repo, "commit", "-m", "clean file")
    assert blocked.returncode != 0
    assert "privacy.identifiers-missing" in blocked.stderr

    _write_config(repo, [".gitwarden.toml", "README.md"], block_identifiers=False)
    _git_ok(repo, "add", "-A")
    commit = _git(repo, "commit", "-m", "disable identifiers")
    assert commit.returncode == 0, commit.stderr


def test_acceptance_10_gitleaks_modes_and_builtin_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secrets.shutil, "which", lambda _name: None)
    snapshot = {"src/app.py": b"print('hello')\n"}
    assert secrets.run_gitleaks_snapshot(snapshot, SecretsConfig(gitleaks="auto")) == []
    findings = secrets.run_gitleaks_snapshot(snapshot, SecretsConfig(gitleaks="required"))
    assert any(finding.rule == "secrets.gitleaks-missing" for finding in findings)

    token = "ghp_" + "A" * 36
    builtin = secrets.scan_builtin_secrets(f"token = {token}\n", path="src/app.py")
    assert any(finding.rule == "secrets.github-token" for finding in builtin)
    assert all(token not in finding.message for finding in builtin)


def test_acceptance_11_bypass_is_logged_and_visible_to_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _require_posix_shell()
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml"])
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    (repo / "secret.txt").write_text("internal\n", encoding="utf-8")
    _git_ok(repo, "add", "-A")

    empty_reason = _git(repo, "commit", "-m", "should fail", env_extra={"GITWARDEN_BYPASS": ""})
    assert empty_reason.returncode != 0

    bypassed = _git(repo, "commit", "-q", "-m", "hotfix", env_extra={"GITWARDEN_BYPASS": "hotfix"})
    assert bypassed.returncode == 0, bypassed.stderr
    log_path = repo / ".git" / "gitwarden" / "bypass.log"
    assert log_path.is_file()
    entries = bypass.read_bypass_log(repo)
    assert entries[-1]["reason"] == "hotfix"
    assert entries[-1]["hook"] == "pre-commit"
    tracked = _git_ok(repo, "ls-files")
    assert "bypass.log" not in tracked

    monkeypatch.chdir(repo)
    code = main(["audit", "--json"])
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    assert data["bypasses"][-1]["reason"] == "hotfix"
    assert any(item["rule"] == "bypass.recorded" for item in data["findings"])


def test_acceptance_12_unprotected_repo_passes_but_chains_old_hooks(tmp_path: Path) -> None:
    _require_posix_shell()
    repo = _make_repo(tmp_path)
    old_hooks = tmp_path / "old-hooks"
    old_hooks.mkdir()
    marker = tmp_path / "old-hook.log"
    old_pre_commit = old_hooks / "pre-commit"
    old_pre_commit.write_text(
        '#!/bin/sh\necho old-hook-ran >> "$GW_OLD_HOOK_LOG"\nexit 0\n', encoding="utf-8"
    )
    os.chmod(old_pre_commit, 0o755)
    _git_ok(repo, "config", "--global", "core.hooksPath", old_hooks.as_posix())
    hooks.install_hooks(repo, local=False, python_executable=sys.executable)

    (repo / "notes.txt").write_text("no config means unprotected\n", encoding="utf-8")
    _git_ok(repo, "add", "-A")
    commit = _git(
        repo, "commit", "-q", "-m", "unprotected", env_extra={"GW_OLD_HOOK_LOG": str(marker)}
    )
    assert commit.returncode == 0, commit.stderr
    assert "old-hook-ran" in marker.read_text(encoding="utf-8")


def test_acceptance_13_uninstall_restores_previous_hooks_path_and_keeps_old_hooks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    identifiers = _write_identifiers(tmp_path)
    old_hooks = tmp_path / "old-hooks"
    old_hooks.mkdir()
    old_pre_commit = old_hooks / "pre-commit"
    old_content = "#!/bin/sh\nexit 0\n"
    old_pre_commit.write_text(old_content, encoding="utf-8")
    _git_ok(repo, "config", "--global", "core.hooksPath", old_hooks.as_posix())
    hooks.install_hooks(repo, local=False, python_executable=sys.executable)

    monkeypatch.chdir(repo)
    assert main(["uninstall"]) == 0
    capsys.readouterr()
    assert hooks.global_hooks_path() == old_hooks.as_posix()
    assert old_pre_commit.read_text(encoding="utf-8") == old_content
    assert old_hooks.is_dir()
    assert (repo / ".gitwarden.toml").is_file()
    assert identifiers.is_file()


def test_acceptance_14_local_init_blocks_violation_without_global_hooks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _require_posix_shell()
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    assert hooks.global_hooks_path() is None

    monkeypatch.chdir(repo)
    assert main(["init", "--local", "--yes"]) == 0
    capsys.readouterr()
    assert hooks.global_hooks_path() is None

    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("internal\n", encoding="utf-8")
    _git_ok(repo, "add", "-A")
    blocked = _git(repo, "commit", "-m", "internal plan")
    assert blocked.returncode != 0
    assert "GitWarden pre-commit" in blocked.stderr
    assert "docs/plan.md" in blocked.stderr


def test_acceptance_15_audit_json_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text(
        "contact: " + "person" + "@" + "example.com\n", encoding="utf-8"
    )
    _git_ok(repo, "add", "-A")
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)

    monkeypatch.chdir(repo)
    code = main(["audit", "--json"])
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    assert set(data) >= {
        "schema_version",
        "command",
        "mode",
        "ok",
        "exit_code",
        "findings",
        "summary",
        "bypasses",
    }
    assert data["exit_code"] == 1
    assert data["ok"] is False
    finding = next(item for item in data["findings"] if item["rule"] == "privacy.email")
    assert finding["severity"] == "error"
    assert finding["path"] == "README.md"
    assert finding["line"] == 1
    assert "person" + "@" + "example.com" not in finding["message"]
    assert data["summary"]["errors"] >= 1
    assert data["summary"]["blocking"] >= 1
    assert "privacy.email" in data["summary"]["rules"]
