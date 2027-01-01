"""Tests for hook entry points, engine scans, bypass logging, and real Git integration."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from gitwarden import bypass, doctor, engine, hooks


def _git(
    repo: Path, *args: str, check: bool = True, env_extra: dict[str, str] | None = None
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


def _make_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "dev")
    _git(repo, "config", "user.email", ("dev" + "@" + "example.invalid"))
    return repo


def _write_identifiers(tmp_path: Path, content: str = "") -> Path:
    path = tmp_path / "user-home" / ".config" / "gitwarden" / "identifiers.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _config(allow: list[str], *, extra: str = "", identifiers: bool = True) -> str:
    lines = [
        "[project]",
        'name = "demo"',
        'visibility = "public"',
        "",
        "[paths]",
        "allow = [",
        *[f'  "{entry}",' for entry in allow],
        "]",
        "",
        "[privacy]",
        f"block_identifiers = {'true' if identifiers else 'false'}",
        "block_emails = true",
        "block_local_paths = true",
        "",
        "[secrets]",
        "builtin = true",
        'gitleaks = "off"',
        "",
        "[checks]",
        "pre_push = []" if not extra else "",
    ]
    if extra:
        lines.append(extra)
    return "\n".join(line for line in lines if line is not None) + "\n"


def _write_config(
    repo: Path, allow: list[str], *, extra: str = "", identifiers: bool = True
) -> None:
    (repo / ".gitwarden.toml").write_text(
        _config(allow, extra=extra, identifiers=identifiers), encoding="utf-8"
    )


def _run_hook(repo: Path, hook: str, stdin: str = "", env_extra: dict[str, str] | None = None):
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "gitwarden.hook_entry", hook],
        cwd=repo,
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
    )


def test_usage_error_returns_two(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    completed = _run_hook(repo, "bogus")
    assert completed.returncode == 2
    assert "usage" in completed.stderr


def test_unprotected_repository_passes(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    (repo / "anything.txt").write_text(
        "contact: " + "person" + "@" + "example.com\n", encoding="utf-8"
    )
    _git(repo, "add", "-A")
    completed = _run_hook(repo, "pre-commit")
    assert completed.returncode == 0, completed.stderr


def test_pre_commit_blocks_disallowed_path(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "src/**"])
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "-A")
    completed = _run_hook(repo, "pre-commit")
    assert completed.returncode == 1
    assert "path.not-allowed" in completed.stderr or "not allowed" in completed.stderr.lower()
    assert "docs/plan.md" in completed.stderr


def test_pre_commit_blocks_email_and_masks_value(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "src/**"])
    (repo / "src").mkdir()
    (repo / "src" / "contact.txt").write_text(
        "mail: " + "alice" + "@" + "example.com\n", encoding="utf-8"
    )
    _git(repo, "add", "-A")
    completed = _run_hook(repo, "pre-commit")
    assert completed.returncode == 1
    assert "privacy.email" in completed.stderr
    assert ("alice" + "@" + "example.com") not in completed.stderr
    assert "src/contact.txt:1" in completed.stderr


def test_pre_commit_allows_placeholder_local_path(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "src/**"])
    (repo / "src").mkdir()
    (repo / "src" / "doc.md").write_text(
        "example: C:/Users/me/project/file.txt\n", encoding="utf-8"
    )
    _git(repo, "add", "-A")
    completed = _run_hook(repo, "pre-commit")
    assert completed.returncode == 0, completed.stderr


def test_pre_commit_identifiers_missing_blocks_unless_disabled(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "src/**"])
    (repo / "src").mkdir()
    (repo / "src" / "a.txt").write_text("clean\n", encoding="utf-8")
    _git(repo, "add", "-A")
    completed = _run_hook(repo, "pre-commit")
    assert completed.returncode == 1
    assert "privacy.identifiers-missing" in completed.stderr

    _write_config(repo, [".gitwarden.toml", "src/**"], identifiers=False)
    _git(repo, "add", "-A")
    completed = _run_hook(repo, "pre-commit")
    assert completed.returncode == 0, completed.stderr


def test_pre_commit_bypass_records_reason_and_empty_value_does_not_bypass(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml"])
    (repo / "secret.txt").write_text("clean\n", encoding="utf-8")
    _git(repo, "add", "-A")

    blocked = _run_hook(repo, "pre-commit", env_extra={"GITWARDEN_BYPASS": "   "})
    assert blocked.returncode == 1

    bypassed = _run_hook(repo, "pre-commit", env_extra={"GITWARDEN_BYPASS": "hotfix needed"})
    assert bypassed.returncode == 0, bypassed.stderr
    entries = bypass.read_bypass_log(repo)
    assert len(entries) == 1
    assert entries[0]["hook"] == "pre-commit"
    assert entries[0]["reason"] == "hotfix needed"
    assert "timestamp" in entries[0]
    raw = (repo / ".git" / "gitwarden" / "bypass.log").read_text(encoding="utf-8")
    assert json.loads(raw.strip())["reason"] == "hotfix needed"


def _commit(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def test_pre_push_checks_paths_added_lines_and_checks(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "src/**", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    base = _commit(repo, "base")

    (repo / "src").mkdir()
    (repo / "src" / "a.txt").write_text("hello\n", encoding="utf-8")
    good = _commit(repo, "good change")
    line = f"refs/heads/main {good} refs/heads/main {base}\n"
    report = engine.check_pre_push(repo, line)
    assert report.ok, [f.message for f in report.findings]

    (repo / "src" / "a.txt").write_text(
        "hello\ncontact: " + "bob" + "@" + "example.com\n", encoding="utf-8"
    )
    email_commit = _commit(repo, "email change")
    line_email = f"refs/heads/main {email_commit} refs/heads/main {good}\n"
    report = engine.check_pre_push(repo, line_email)
    assert not report.ok
    assert any(f.rule == "privacy.email" and f.commit == email_commit for f in report.findings)

    _git(repo, "reset", "--hard", good, "--quiet")
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("plan\n", encoding="utf-8")
    bad_path = _commit(repo, "bad path")
    report = engine.check_pre_push(repo, f"refs/heads/main {bad_path} refs/heads/main {good}\n")
    assert not report.ok
    assert any(f.rule.startswith("path.") and f.path == "docs/plan.md" for f in report.findings)


def test_pre_push_runs_configured_checks_and_fails_closed(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    (repo / "check.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    _write_config(
        repo,
        [".gitwarden.toml", "README.md", "check.py"],
        extra=f'pre_push = ["{Path(sys.executable).as_posix()} check.py"]',
    )
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    base = _commit(repo, "base")
    (repo / "README.md").write_text("demo\nmore\n", encoding="utf-8")
    good = _commit(repo, "change")
    line = f"refs/heads/main {good} refs/heads/main {base}\n"
    report = engine.check_pre_push(repo, line)
    assert report.ok, [f.message for f in report.findings]

    _write_config(
        repo,
        [".gitwarden.toml", "README.md", "check.py"],
        extra='pre_push = ["definitely-not-a-real-command-gitwarden"]',
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "configure checks")
    bad = _git(repo, "rev-parse", "HEAD").stdout.strip()
    report = engine.check_pre_push(repo, f"refs/heads/main {bad} refs/heads/main {good}\n")
    assert not report.ok
    assert any(f.rule == "checks.pre-push-failed" for f in report.findings)

    (repo / "check.py").write_text("import sys\nsys.exit(3)\n", encoding="utf-8")
    _write_config(
        repo,
        [".gitwarden.toml", "README.md", "check.py"],
        extra=f'pre_push = ["{Path(sys.executable).as_posix()} check.py"]',
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "failing check")
    failing = _git(repo, "rev-parse", "HEAD").stdout.strip()
    report = engine.check_pre_push(repo, f"refs/heads/main {failing} refs/heads/main {good}\n")
    assert not report.ok
    assert any("exit code 3" in f.message for f in report.findings)


def test_pre_push_bypass_via_hook_entry(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    base = _commit(repo, "base")
    (repo / "README.md").write_text("demo\nmore\n", encoding="utf-8")
    good = _commit(repo, "change")
    line = f"refs/heads/main {good} refs/heads/main {base}\n"
    completed = _run_hook(
        repo, "pre-push", stdin=line, env_extra={"GITWARDEN_BYPASS": "publish hotfix"}
    )
    assert completed.returncode == 0, completed.stderr
    assert bypass.read_bypass_log(repo)[-1]["hook"] == "pre-push"


def test_hook_entry_pre_push_passes_stdin(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    base = _commit(repo, "base")
    (repo / "README.md").write_text("demo\nmore\n", encoding="utf-8")
    good = _commit(repo, "change")
    line = f"refs/heads/main {good} refs/heads/main {base}\n"
    completed = _run_hook(repo, "pre-push", stdin=line)
    assert completed.returncode == 0, completed.stderr


def test_render_pre_push_script_buffers_stdin(tmp_path: Path) -> None:
    script = hooks.render_hook_script("pre-push", launcher=tmp_path / "launcher")
    assert "GITWARDEN_STDIN_FILE" in script
    assert 'cat > "$gitwarden_stdin"' in script
    assert '"$LAUNCHER" pre-push "$@" < "$gitwarden_stdin"' in script


@pytest.mark.skipif(doctor.find_posix_shell() is None, reason="POSIX shell required for hooks")
def test_real_git_commit_and_push_use_installed_hooks(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    (repo / "secret.txt").write_text("not allowed\n", encoding="utf-8")
    _git(repo, "add", "-A")

    hooks.install_hooks(repo, local=True, python_executable=sys.executable)

    blocked = _git(repo, "commit", "-m", "bad path", check=False)
    assert blocked.returncode != 0
    assert "GitWarden pre-commit" in blocked.stderr

    _git(repo, "reset", "-q")
    (repo / "secret.txt").unlink()
    _git(repo, "add", "-A")
    ok_commit = _git(repo, "commit", "-q", "-m", "initial", check=False)
    assert ok_commit.returncode == 0, ok_commit.stderr

    remote = tmp_path / "remote.git"
    _git(tmp_path, "init", "--bare", "-q", str(remote))
    _git(repo, "remote", "add", "origin", str(remote))
    pushed = _git(repo, "push", "-q", "-u", "origin", "main", check=False)
    assert pushed.returncode == 0, pushed.stderr


@pytest.mark.skipif(doctor.find_posix_shell() is None, reason="POSIX shell required for hooks")
def test_real_git_push_chains_original_hook_and_blocks_bad_push(tmp_path: Path) -> None:
    _write_identifiers(tmp_path)
    repo = _make_repo(tmp_path)
    _write_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _git(repo, "add", "-A")
    original_push = repo / ".git" / "hooks" / "pre-push"
    original_push.write_text(
        "#!/bin/sh\n"
        'echo "original-pre-push-ran" >> "$GW_CHAIN_LOG"\n'
        'cat >> "$GW_CHAIN_LOG"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    os.chmod(original_push, 0o755)
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    _git(repo, "add", "-A")
    first = _git(repo, "commit", "-q", "-m", "initial", check=False)
    assert first.returncode == 0, first.stderr

    remote = tmp_path / "remote.git"
    _git(tmp_path, "init", "--bare", "-q", str(remote))
    _git(repo, "remote", "add", "origin", str(remote))
    log = tmp_path / "chain.log"
    env = {"GW_CHAIN_LOG": str(log)}
    pushed = _git(repo, "push", "-q", "-u", "origin", "main", check=False, env_extra=env)
    assert pushed.returncode == 0, pushed.stderr
    assert "original-pre-push-ran" in log.read_text(encoding="utf-8")
    assert "refs/heads/main" in log.read_text(encoding="utf-8")

    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("plan\n", encoding="utf-8")
    _git(repo, "add", "-A")
    bad_commit = _git(
        repo,
        "commit",
        "-q",
        "-m",
        "internal plan",
        check=False,
        env_extra={"GITWARDEN_BYPASS": "test fixture setup"},
    )
    assert bad_commit.returncode == 0, bad_commit.stderr
    bad_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

    log.write_text("", encoding="utf-8")
    blocked = _git(repo, "push", "-q", "origin", "main", check=False, env_extra=env)
    assert blocked.returncode != 0
    assert "GitWarden pre-push" in blocked.stderr
    assert "docs/plan.md" in blocked.stderr
    assert bad_sha not in blocked.stdout
    remote_head = _git(remote, "rev-parse", "refs/heads/main").stdout.strip()
    assert remote_head != bad_sha
    assert "original-pre-push-ran" in log.read_text(encoding="utf-8")
