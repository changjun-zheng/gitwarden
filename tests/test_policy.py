"""Tests for user-level policy defaults, enforcement levels, and overrides."""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from gitwarden import audit, engine, hooks, policy
from gitwarden.cli import EXIT_OK, EXIT_USAGE, main
from gitwarden.config import CONFIG_FILENAME, ConfigError, parse_config
from gitwarden.findings import SEVERITY_ERROR, SEVERITY_INFO, SEVERITY_WARNING, Finding
from gitwarden.git import ZERO_SHA

TEST_EMAIL = "dev" + "@" + "example.invalid"
PRIVATE_KEY_LINE = "-----BEGIN " + "PRIVATE KEY-----"


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert completed.returncode == 0, f"git {args} failed: {completed.stderr}"
    return completed.stdout.strip()


def _make_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "dev")
    _git(repo, "config", "user.email", "dev" + "@" + "example.invalid")
    return repo


def _write_user_policy(level: str) -> Path:
    path = Path.home() / ".config" / "gitwarden" / "policy.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'[guard]\nlevel = "{level}"\n', encoding="utf-8")
    return path


def _write_identifiers() -> Path:
    path = Path.home() / ".config" / "gitwarden" / "identifiers.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")
    return path


def _write_repo_config(
    repo: Path,
    *,
    allow: list[str] | None = None,
    guard_level: str | None = None,
    pre_push: list[str] | None = None,
) -> None:
    lines = [
        "[project]",
        'name = "demo"',
        'visibility = "public"',
        "",
    ]
    if guard_level is not None:
        lines.extend(["[guard]", f'level = "{guard_level}"', ""])
    allow_entries = allow or [".gitwarden.toml", "README.md"]
    lines.append("[paths]")
    lines.append("allow = [" + ", ".join(f'"{entry}"' for entry in allow_entries) + "]")
    lines.extend(["", "[secrets]", "builtin = true", 'gitleaks = "off"', ""])
    if pre_push is not None:
        items = ", ".join(f'"{item}"' for item in pre_push)
        lines.extend(["[checks]", f"pre_push = [{items}]", ""])
    (repo / CONFIG_FILENAME).write_text("\n".join(lines), encoding="utf-8")


def test_guard_config_defaults_to_strict_and_accepts_all_levels() -> None:
    assert parse_config({"paths": {"allow": ["README.md"]}}).guard.level == "strict"
    for level in policy.POLICY_LEVELS:
        config = parse_config({"paths": {"allow": ["README.md"]}, "guard": {"level": level}})
        assert config.guard.level == level


def test_guard_config_rejects_invalid_level_and_unknown_keys() -> None:
    with pytest.raises(ConfigError, match=r"guard\.level must be one of"):
        parse_config({"paths": {"allow": ["README.md"]}, "guard": {"level": "lenient"}})
    with pytest.raises(ConfigError, match=r"unknown key\(s\) in \[guard\]"):
        parse_config({"paths": {"allow": ["README.md"]}, "guard": {"mode": "x"}})


def test_global_policy_file_defaults_and_validation(tmp_path: Path) -> None:
    assert policy.load_global_default_level() is None

    path = _write_user_policy("standard")
    assert policy.load_global_default_level() == "standard"

    path.write_text('[guard]\nlevel = "off"\n', encoding="utf-8")
    assert policy.load_global_default_level() == "off"

    path.write_text('[guard]\nlevel = "strict"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="strict requires a repository"):
        policy.load_global_default_level()

    path.write_text('[guard]\nlevel = "bogus"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="guard.level must be one of"):
        policy.load_global_default_level()

    path.write_text('[guard]\nlevel = "standard"\nunknown = true\n', encoding="utf-8")
    with pytest.raises(ConfigError, match=r"unknown key\(s\) in \[guard\]"):
        policy.load_global_default_level()


def test_policy_precedence_override_then_repo_config_then_user_default(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    assert policy.resolve_policy(repo) is None

    _write_user_policy("standard")
    effective = policy.resolve_policy(repo)
    assert effective is not None
    assert (effective.level, effective.source) == ("standard", policy.SOURCE_USER_DEFAULT)

    repo_config = parse_config({"paths": {"allow": ["README.md"]}, "guard": {"level": "advisory"}})
    effective = policy.resolve_policy(repo, repo_config)
    assert effective is not None
    assert (effective.level, effective.source) == (
        "advisory",
        policy.SOURCE_REPOSITORY_CONFIG,
    )

    policy.set_repo_level(repo, "off", "user asked to disable")
    effective = policy.resolve_policy(repo, repo_config)
    assert effective is not None
    assert (effective.level, effective.source) == ("off", policy.SOURCE_LOCAL_OVERRIDE)


def test_set_repo_level_requires_reason_and_validation(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    with pytest.raises(ConfigError, match="reason"):
        policy.set_repo_level(repo, "advisory", "   ")
    with pytest.raises(ConfigError, match="strict requires a repository"):
        policy.set_repo_level(repo, "strict", "want strict")

    _write_repo_config(repo)
    change = policy.set_repo_level(repo, "strict", "public repository")
    assert change.new_level == "strict"
    assert change.old_level == "strict"
    assert change.old_source == policy.SOURCE_REPOSITORY_CONFIG
    assert change.reason == "public repository"


def test_set_repo_level_persists_override_and_writes_log(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    first = policy.set_repo_level(repo, "advisory", "first")
    second = policy.set_repo_level(repo, "off", "second")

    overrides_path = Path.home() / ".config" / "gitwarden" / "overrides.toml"
    parsed = tomllib.loads(overrides_path.read_text(encoding="utf-8"))
    assert parsed["overrides"][repo.resolve().as_posix()]["level"] == "off"

    log_path = Path.home() / ".config" / "gitwarden" / "levels.log"
    entries = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(entries) == 2
    assert entries[0]["old_level"] == "none"
    assert entries[0]["new_level"] == "advisory"
    assert entries[0]["reason"] == "first"
    assert entries[1]["old_level"] == "advisory"
    assert entries[1]["new_level"] == "off"
    assert entries[1]["reason"] == "second"
    assert first.repo == second.repo == repo.resolve().as_posix()

    changes = policy.read_level_log(repo)
    assert [entry["new_level"] for entry in changes] == ["advisory", "off"]


def test_level_cli_requires_reason_and_shows_effective_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert main(["level"]) == EXIT_OK
    assert "Effective level: unprotected" in capsys.readouterr().out

    assert main(["level", "advisory"]) == EXIT_USAGE
    assert "--reason" in capsys.readouterr().err

    assert main(["level", "advisory", "--reason", "legacy private repo"]) == EXIT_OK
    assert "none -> advisory" in capsys.readouterr().out

    assert main(["level"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Effective level: advisory (local override)" in out
    assert "legacy private repo" in out


def test_malformed_overrides_fail_closed(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    overrides_path = Path.home() / ".config" / "gitwarden" / "overrides.toml"
    overrides_path.parent.mkdir(parents=True, exist_ok=True)
    overrides_path.write_text("not toml ===", encoding="utf-8")
    with pytest.raises(ConfigError, match="overrides"):
        policy.resolve_policy(repo)


def test_apply_level_downgrades_non_secret_and_non_git_findings() -> None:
    findings = [
        Finding(rule="privacy.email", severity=SEVERITY_ERROR, message="email"),
        Finding(rule="ai.review", severity=SEVERITY_ERROR, message="ai"),
        Finding(rule="path.not-allowed", severity=SEVERITY_ERROR, message="path"),
        Finding(rule="secrets.github-token", severity=SEVERITY_ERROR, message="secret"),
        Finding(rule="git.pre-push-input", severity=SEVERITY_ERROR, message="git"),
        Finding(rule="ai.review", severity=SEVERITY_WARNING, message="warn"),
        Finding(rule="bypass.recorded", severity=SEVERITY_INFO, message="info"),
    ]

    strict = policy.apply_level(findings, "strict")
    assert strict == findings

    standard = policy.apply_level(findings, "standard")
    by_rule = {finding.rule: finding for finding in standard if finding.rule != "ai.review"}
    assert by_rule["secrets.github-token"].severity == SEVERITY_ERROR
    assert by_rule["git.pre-push-input"].severity == SEVERITY_ERROR
    assert by_rule["privacy.email"].severity == SEVERITY_WARNING
    assert by_rule["privacy.email"].message.startswith("[standard] ")
    assert by_rule["path.not-allowed"].severity == SEVERITY_WARNING

    advisory = policy.apply_level(findings, "advisory")
    assert all(finding.severity != SEVERITY_ERROR for finding in advisory)
    assert advisory[0].message.startswith("[advisory] ")
    assert policy.apply_level(findings, "off") == []


def test_standard_unconfigured_repo_blocks_secret_but_not_email(tmp_path: Path) -> None:
    _write_user_policy("standard")
    _write_identifiers()
    repo = _make_repo(tmp_path)
    (repo / "notes.txt").write_text(f"contact {TEST_EMAIL}\n", encoding="utf-8")
    _git(repo, "add", "-A")

    report = engine.check_pre_commit(repo)
    assert report.protected is True
    assert report.ok is True
    assert report.level == "standard"
    assert [finding.rule for finding in report.findings] == ["privacy.email"]
    assert report.findings[0].severity == SEVERITY_WARNING

    (repo / "config.py").write_text('TOKEN = "' + "ghp_" + "a" * 24 + '"\n', encoding="utf-8")
    _git(repo, "add", "-A")
    report = engine.check_pre_commit(repo)
    assert report.protected is True
    assert report.ok is False
    secret_findings = [f for f in report.findings if f.rule == "secrets.github-token"]
    assert secret_findings and secret_findings[0].blocking


def test_advisory_level_never_blocks_secret(tmp_path: Path) -> None:
    _write_user_policy("advisory")
    _write_identifiers()
    repo = _make_repo(tmp_path)
    (repo / "config.py").write_text('TOKEN = "' + "ghp_" + "b" * 24 + '"\n', encoding="utf-8")
    _git(repo, "add", "-A")
    report = engine.check_pre_commit(repo)
    assert report.protected is True
    assert report.ok is True
    assert any(
        f.rule == "secrets.github-token" and f.severity == SEVERITY_WARNING for f in report.findings
    )


def test_off_override_skips_gitwarden_checks_for_configured_repo(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, allow=["README.md"])
    (repo / "notes.txt").write_text(f"contact {TEST_EMAIL}\n", encoding="utf-8")
    _git(repo, "add", "-A")

    strict_report = engine.check_pre_commit(repo)
    assert strict_report.protected is True
    assert strict_report.ok is False
    assert any(f.rule == "path.not-allowed" for f in strict_report.findings)

    policy.set_repo_level(repo, "off", "user asked to disable")
    report = engine.check_pre_commit(repo)
    assert report.protected is False
    assert report.ok is True
    assert report.findings == ()
    assert report.level == "off"


def test_off_override_skips_checks_even_with_invalid_repo_config(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    (repo / CONFIG_FILENAME).write_text("broken toml ===\n", encoding="utf-8")
    (repo / "notes.txt").write_text("internal\n", encoding="utf-8")
    _git(repo, "add", "-A")
    with pytest.raises(ConfigError):
        engine.check_pre_commit(repo)

    policy.set_repo_level(repo, "off", "config is broken")
    report = engine.check_pre_commit(repo)
    assert report.protected is False
    assert report.ok is True
    assert report.level == "off"


def test_audit_honors_standard_and_off_levels(tmp_path: Path) -> None:
    _write_user_policy("standard")
    _write_identifiers()
    repo = _make_repo(tmp_path)
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    (repo / "README.md").write_text(f"contact {TEST_EMAIL}\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")

    report = audit.run_audit(repo, local=True)
    assert report.ok is True
    assert any(
        f.rule == "privacy.email" and f.severity == SEVERITY_WARNING for f in report.findings
    )

    policy.set_repo_level(repo, "off", "disable this repo")
    report = audit.run_audit(repo, local=True)
    assert report.ok is True
    assert [f.rule for f in report.findings] == ["policy.disabled"]
    assert report.findings[0].severity == SEVERITY_INFO


def test_standard_override_skips_path_allowlist_and_blocks_secret(tmp_path: Path) -> None:
    _write_identifiers()
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, allow=["README.md"])
    policy.set_repo_level(repo, "standard", "lower for legacy repo")
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text(f"contact {TEST_EMAIL}\n", encoding="utf-8")
    _git(repo, "add", "-A")

    report = engine.check_pre_commit(repo)
    assert report.protected is True
    assert report.ok is True
    assert not any(f.rule == "path.not-allowed" for f in report.findings)
    assert any(
        f.rule == "privacy.email" and f.severity == SEVERITY_WARNING for f in report.findings
    )

    (repo / "leak.txt").write_text(f"{PRIVATE_KEY_LINE}\n", encoding="utf-8")
    _git(repo, "add", "-A")
    report = engine.check_pre_commit(repo)
    assert report.ok is False
    assert any(f.rule == "secrets.private-key" and f.blocking for f in report.findings)


def test_pre_push_standard_skips_configured_commands_but_blocks_new_secret(tmp_path: Path) -> None:
    _write_identifiers()
    repo = _make_repo(tmp_path)
    _write_repo_config(
        repo,
        allow=["README.md"],
        pre_push=["python -c 'raise SystemExit(1)'"],
    )
    policy.set_repo_level(repo, "standard", "lower for legacy repo")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")

    (repo / "notes.txt").write_text(f"contact {TEST_EMAIL}\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "notes")
    sha = _git(repo, "rev-parse", "HEAD")
    stdin = f"refs/heads/main {sha} refs/heads/main {ZERO_SHA}\n"
    report = engine.check_pre_push(repo, stdin)
    assert report.ok is True
    assert any(
        f.rule == "privacy.email" and f.severity == SEVERITY_WARNING for f in report.findings
    )
    assert not any(f.rule == "checks.pre-push-failed" for f in report.findings)

    (repo / "leak.txt").write_text(f"{PRIVATE_KEY_LINE}\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "leak")
    sha = _git(repo, "rev-parse", "HEAD")
    report = engine.check_pre_push(repo, f"refs/heads/main {sha} refs/heads/main {ZERO_SHA}\n")
    assert report.ok is False
    assert any(f.rule == "secrets.private-key" and f.blocking for f in report.findings)
