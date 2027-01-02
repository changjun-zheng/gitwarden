"""Tests for built-in internal-artifact guards, commit identities, and audit guidance."""

from __future__ import annotations

import subprocess
from pathlib import Path

from gitwarden import audit, engine, privacy
from gitwarden.config import parse_config
from gitwarden.findings import SEVERITY_ERROR, SEVERITY_WARNING, Finding

PERSONAL_EMAIL = "dev" + "@" + "acme.com"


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


def _make_repo(
    tmp_path: Path, *, name: str = "repo", email: str = "dev" + "@" + "example.invalid"
) -> Path:
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "dev")
    _git(repo, "config", "user.email", email)
    return repo


def _write_home_files(level: str | None = None) -> None:
    config_dir = Path.home() / ".config" / "gitwarden"
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "identifiers.txt").write_text("", encoding="utf-8")
    if level is not None:
        (config_dir / "policy.toml").write_text(f'[guard]\nlevel = "{level}"\n', encoding="utf-8")


def _write_repo_config(repo: Path, *, allow: list[str], level: str = "strict") -> None:
    allow_text = ", ".join(f'"{entry}"' for entry in allow)
    (repo / ".gitwarden.toml").write_text(
        "[paths]\n"
        f"allow = [{allow_text}]\n"
        "[guard]\n"
        f'level = "{level}"\n'
        "[privacy]\n"
        "block_identifiers = false\n"
        "block_emails = false\n"
        "block_local_paths = false\n"
        "[secrets]\n"
        "builtin = false\n"
        'gitleaks = "off"\n',
        encoding="utf-8",
    )


def _run_audit_history(repo: Path) -> audit.AuditReport:
    return audit.run_audit(repo, local=False, history=True)


def test_standard_keeps_internal_artifact_findings_blocking() -> None:
    finding = Finding(
        rule="path.internal-artifact",
        severity=SEVERITY_ERROR,
        path="AGENTS.md",
        message="internal artifact",
    )
    standard = engine.policy.apply_level([finding], "standard")
    assert standard[0].severity == SEVERITY_ERROR
    assert standard[0].blocking is True
    advisory = engine.policy.apply_level([finding], "advisory")
    assert advisory[0].severity == SEVERITY_WARNING
    assert advisory[0].blocking is False
    assert advisory[0].message.startswith("[advisory] ")


def test_standard_pre_commit_blocks_agents_md_in_unconfigured_repo(tmp_path: Path) -> None:
    _write_home_files("standard")
    repo = _make_repo(tmp_path)
    (repo / "AGENTS.md").write_text("internal agent instructions\n", encoding="utf-8")
    _git(repo, "add", "-A")

    report = engine.check_pre_commit(repo)
    assert not report.ok
    assert report.level == "standard"
    assert any(finding.rule == "path.internal-artifact" for finding in report.findings)
    finding = next(f for f in report.findings if f.rule == "path.internal-artifact")
    assert finding.path == "AGENTS.md"
    assert finding.blocking


def test_advisory_warns_but_allows_internal_artifact(tmp_path: Path) -> None:
    _write_home_files("advisory")
    repo = _make_repo(tmp_path)
    (repo / "CLAUDE.md").write_text("local instructions\n", encoding="utf-8")
    _git(repo, "add", "-A")

    report = engine.check_pre_commit(repo)
    assert report.ok
    finding = next(f for f in report.findings if f.rule == "path.internal-artifact")
    assert finding.severity == SEVERITY_WARNING
    assert "[advisory]" in finding.message


def test_explicit_allow_permits_internal_artifact_at_standard(tmp_path: Path) -> None:
    _write_home_files()
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, allow=[".gitwarden.toml", "AGENTS.md"], level="standard")
    (repo / "AGENTS.md").write_text("public example\n", encoding="utf-8")
    _git(repo, "add", "-A")

    report = engine.check_pre_commit(repo)
    assert report.ok


def test_standard_audit_history_reports_internal_artifact(tmp_path: Path) -> None:
    _write_home_files()
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, allow=[".gitwarden.toml", "README.md"], level="standard")
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    (repo / "openspec").mkdir()
    (repo / "openspec" / "notes.md").write_text("plan\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "internal spec")
    bad_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

    report = _run_audit_history(repo)
    assert not report.ok
    matches = [f for f in report.findings if f.rule == "path.internal-artifact"]
    assert matches
    assert any(f.path == "openspec/notes.md" and f.commit == bad_sha for f in matches)


def test_privacy_config_defaults_cover_commit_emails() -> None:
    config = parse_config({"paths": {"allow": ["README.md"]}})
    assert config.privacy.block_commit_emails is True


def test_scan_commit_identities_flags_personal_email_with_masking() -> None:
    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "privacy": {
                "block_identifiers": False,
                "block_local_paths": False,
                "block_emails": False,
            },
        }
    )
    findings = privacy.scan_commit_identities(
        "a" * 40, PERSONAL_EMAIL, PERSONAL_EMAIL, config.privacy
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "privacy.commit-email"
    assert finding.severity == SEVERITY_ERROR
    assert finding.commit == "a" * 40
    assert PERSONAL_EMAIL not in finding.message
    assert "GitHub noreply" in finding.message


def test_scan_commit_identities_allows_noreply_placeholder_and_allowlist() -> None:
    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "privacy": {
                "block_identifiers": False,
                "block_local_paths": False,
                "block_emails": False,
            },
        }
    )
    for email in (
        "123456+developer" + "@" + "users.noreply.github.com",
        "developer" + "@" + "users.noreply.github.com",
        "noreply" + "@" + "github.com",
        "dev" + "@" + "example.invalid",
        "dev" + "@" + "example.com",
        "dev" + "@" + "acme.com",
    ):
        allowlist = (email,) if email.endswith("acme.com") else ()
        findings = privacy.scan_commit_identities(
            "b" * 40, email, email, config.privacy, allowlist=allowlist
        )
        assert findings == [], email


def test_scan_commit_identities_reports_distinct_committer_email() -> None:
    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "privacy": {
                "block_identifiers": False,
                "block_local_paths": False,
                "block_emails": False,
            },
        }
    )
    findings = privacy.scan_commit_identities(
        "c" * 40,
        "dev" + "@" + "users.noreply.github.com",
        PERSONAL_EMAIL,
        config.privacy,
    )
    assert len(findings) == 1
    assert findings[0].rule == "privacy.commit-email"
    assert "committer" in findings[0].message


def test_audit_history_detects_personal_commit_email(tmp_path: Path) -> None:
    _write_home_files()
    repo = _make_repo(tmp_path, email=PERSONAL_EMAIL)
    _write_repo_config(repo, allow=[".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

    report = _run_audit_history(repo)
    assert not report.ok
    matches = [f for f in report.findings if f.rule == "privacy.commit-email"]
    assert matches
    assert all(f.commit == sha for f in matches)
    assert all(PERSONAL_EMAIL not in f.message for f in matches)


def test_pre_push_standard_blocks_personal_commit_email(tmp_path: Path) -> None:
    _write_home_files()
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, allow=[".gitwarden.toml", "README.md"], level="standard")
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    base = _git(repo, "rev-parse", "HEAD").stdout.strip()
    _git(repo, "config", "user.email", PERSONAL_EMAIL)
    (repo / "README.md").write_text("demo\nupdate\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "update")
    new = _git(repo, "rev-parse", "HEAD").stdout.strip()

    report = engine.check_pre_push(repo, f"refs/heads/main {new} refs/heads/main {base}\n")
    assert not report.ok
    assert any(
        finding.rule == "privacy.commit-email" and finding.commit == new
        for finding in report.findings
    )


def test_audit_next_steps_explain_history_and_secret_remediation(tmp_path: Path) -> None:
    _write_home_files()
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, allow=[".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("internal plan\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add internal plan")
    _git(repo, "rm", "-r", "-q", "docs")
    _git(repo, "commit", "-q", "-m", "remove internal plan")

    report = _run_audit_history(repo)
    steps = report.next_steps
    assert steps
    joined = " ".join(steps).lower()
    assert "history" in joined and "rewrite" in joined
    data = report.to_dict()
    assert data["next_steps"] == list(steps)
    text = audit.format_report(report)
    assert "Next steps:" in text
    assert steps[0] in text

    secret_report = audit.AuditReport(
        mode="local",
        findings=(
            Finding(
                rule="secrets.api-key",
                severity=SEVERITY_ERROR,
                path="README.md",
                message="secret matched",
            ),
        ),
    )
    assert any("rotate" in step.lower() for step in secret_report.next_steps)
