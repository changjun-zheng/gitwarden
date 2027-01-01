"""Tests for built-in secret scanning and the gitleaks adapter."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from gitwarden import secrets
from gitwarden.config import parse_config
from gitwarden.secrets import (
    run_gitleaks_history,
    run_gitleaks_snapshot,
    scan_builtin_secrets,
)


def _token(prefix: str, body: str = "A" * 24) -> str:
    return prefix + body


def _github_token() -> str:
    return "ghp" + "_" + "A" * 36


def _github_fine_grained_token() -> str:
    return "github" + "_pat_" + "A" * 24


def _api_key() -> str:
    return "sk" + "-" + "A" * 24


def _aws_key() -> str:
    return "AKIA" + "0123456789ABCDEF"


def _private_key_header() -> str:
    return "-----BEGIN RSA " + "PRIVATE KEY-----"


def _completed(
    args: list[str], returncode: int = 0, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args, returncode, stdout=stdout, stderr=stderr)


def _secrets_config(**overrides: object) -> object:
    secrets_table: dict[str, object] = dict(overrides)
    return parse_config({"paths": {"allow": ["README.md"]}, "secrets": secrets_table}).secrets


def test_builtin_private_key_detected() -> None:
    header = _private_key_header()
    findings = scan_builtin_secrets(f"key:\n{header}\n", path="deploy/key.txt")
    assert len(findings) == 1
    assert findings[0].rule == "secrets.private-key"
    assert findings[0].line == 2
    assert header not in findings[0].message


@pytest.mark.parametrize(
    ("factory", "rule"),
    [
        (_github_token, "secrets.github-token"),
        (_github_fine_grained_token, "secrets.github-token"),
        (_api_key, "secrets.api-key"),
        (_aws_key, "secrets.aws-access-key"),
    ],
)
def test_builtin_token_patterns(factory: object, rule: str) -> None:
    token = factory()  # type: ignore[operator]
    findings = scan_builtin_secrets(f"value = {token}\n", path="config.txt")
    assert len(findings) == 1
    assert findings[0].rule == rule
    assert token not in findings[0].message
    assert findings[0].blocking is True


def test_all_github_prefixes_detected() -> None:
    for prefix in ("ghp", "gho", "ghu", "ghs", "ghr"):
        token = _token(prefix + "_")
        findings = scan_builtin_secrets(token)
        assert [f.rule for f in findings] == ["secrets.github-token"]


def test_builtin_secret_allowlist_exact_match() -> None:
    token = _aws_key()
    assert scan_builtin_secrets(f"example {token}", allowlist=[token]) == []


def test_builtin_scan_ignores_short_or_benign_values() -> None:
    text = "\n".join(
        [
            "sk-short",
            "AKIA123",
            "ghp_short",
            "BEGIN PRIVATE KEY without dashes",
            "regular documentation line",
        ]
    )
    assert scan_builtin_secrets(text) == []


def test_gitleaks_off_never_checks_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    def _unexpected(_name: str) -> str:
        raise AssertionError("shutil.which should not be called when gitleaks is off")

    monkeypatch.setattr(secrets.shutil, "which", _unexpected)
    config = _secrets_config(gitleaks="off")
    assert run_gitleaks_snapshot({"a.txt": b"data"}, config) == []  # type: ignore[arg-type]


def test_gitleaks_auto_missing_is_not_blocking(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secrets.shutil, "which", lambda _name: None)
    config = _secrets_config(gitleaks="auto")
    assert run_gitleaks_snapshot({"a.txt": b"data"}, config) == []  # type: ignore[arg-type]


def test_gitleaks_required_missing_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secrets.shutil, "which", lambda _name: None)
    config = _secrets_config(gitleaks="required")
    findings = run_gitleaks_snapshot({"a.txt": b"data"}, config)  # type: ignore[arg-type]
    assert len(findings) == 1
    assert findings[0].rule == "secrets.gitleaks-missing"
    assert findings[0].blocking is True


def test_gitleaks_snapshot_parses_report(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_run(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        captured["args"] = args
        captured["cwd"] = cwd
        report = (
            '[{"RuleID": "aws-access-token", "File": "src/app.py", '
            '"StartLine": 3, "Secret": "REDACTED", "Match": "REDACTED"}]'
        )
        return _completed(args, stdout=report)

    monkeypatch.setattr(secrets.shutil, "which", lambda _name: "gitleaks")
    monkeypatch.setattr(secrets, "_run_gitleaks", fake_run)
    config = _secrets_config(gitleaks="auto")
    findings = run_gitleaks_snapshot(
        {"src/app.py": b"value\nline2\nline3\n"},
        config,  # type: ignore[arg-type]
    )
    args = captured["args"]
    assert isinstance(args, list)
    assert args[:2] == ["gitleaks", "dir"]
    assert "--report-path" in args and args[args.index("--report-path") + 1] == "-"
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "secrets.gitleaks"
    assert finding.path == "src/app.py"
    assert finding.line == 3
    assert "aws-access-token" in finding.message
    assert "rotate" in finding.message


def test_gitleaks_snapshot_filters_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    allowed_value = _aws_key()
    report = (
        '[{"RuleID": "aws-access-token", "File": "docs/example.md", '
        '"StartLine": 2, "Secret": "REDACTED", "Match": "' + allowed_value + '"}]'
    )
    monkeypatch.setattr(secrets.shutil, "which", lambda _name: "gitleaks")
    monkeypatch.setattr(
        secrets, "_run_gitleaks", lambda args, cwd=None: _completed(args, stdout=report)
    )
    config = _secrets_config(gitleaks="auto", allowlist=[allowed_value])
    assert run_gitleaks_snapshot({}, config) == []  # type: ignore[arg-type]


def test_gitleaks_failure_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secrets.shutil, "which", lambda _name: "gitleaks")
    monkeypatch.setattr(
        secrets,
        "_run_gitleaks",
        lambda args, cwd=None: _completed(args, returncode=2, stderr="boom\n"),
    )
    config = _secrets_config()
    findings = run_gitleaks_snapshot({}, config)  # type: ignore[arg-type]
    assert len(findings) == 1
    assert findings[0].rule == "secrets.gitleaks-failed"
    assert "boom" in findings[0].message
    assert findings[0].blocking is True


def test_gitleaks_invalid_json_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secrets.shutil, "which", lambda _name: "gitleaks")
    monkeypatch.setattr(
        secrets, "_run_gitleaks", lambda args, cwd=None: _completed(args, stdout="not json")
    )
    findings = run_gitleaks_snapshot({}, _secrets_config())  # type: ignore[arg-type]
    assert [f.rule for f in findings] == ["secrets.gitleaks-failed"]


def test_gitleaks_history_attaches_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    report = (
        '[{"RuleID": "generic-api-key", "File": "old.txt", "StartLine": 1, '
        '"Commit": "abc123def456", "Secret": "REDACTED", "Match": "REDACTED"}]'
    )
    captured: dict[str, object] = {}

    def fake_run(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        captured["args"] = args
        return _completed(args, stdout=report)

    monkeypatch.setattr(secrets.shutil, "which", lambda _name: "gitleaks")
    monkeypatch.setattr(secrets, "_run_gitleaks", fake_run)
    findings = run_gitleaks_history(Path("."), _secrets_config())  # type: ignore[arg-type]
    args = captured["args"]
    assert isinstance(args, list) and args[:2] == ["gitleaks", "git"]
    assert len(findings) == 1
    assert findings[0].commit == "abc123def456"
    assert findings[0].path == "old.txt"
