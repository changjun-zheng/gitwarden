"""Tests for optional AI public-boundary review and its integrations."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib import error as urlerror

import pytest

from gitwarden import ai, audit, doctor, engine, hook_entry, hooks, status
from gitwarden.config import AIConfig, ConfigError, parse_config
from gitwarden.findings import Finding

DUMMY_KEY = "unit-test-placeholder-key"


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False

    def read(self, amount: int = -1) -> bytes:
        if amount is None or amount < 0:
            return self._body
        return self._body[:amount]


def _make_config(**ai_values: Any) -> Any:
    ai_table: dict[str, Any] = {
        "enabled": True,
        "provider": "openai",
        "base_url": "https://api.example/v1",
        "model": "test-model",
        "api_key_env": "TEST_AI_KEY",
        "timeout_seconds": 10,
        "max_input_bytes": 20000,
    }
    ai_table.update(ai_values)
    return parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "secrets": {"gitleaks": "off"},
            "ai": ai_table,
        }
    )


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


def _write_repo_config(repo: Path, allow: list[str], ai_extra: str = "") -> None:
    allow_lines = "\n".join(f'  "{entry}",' for entry in allow)
    text = (
        "[paths]\n"
        f"allow = [\n{allow_lines}\n]\n\n"
        "[privacy]\n"
        "block_identifiers = false\n"
        "block_emails = false\n"
        "block_local_paths = false\n\n"
        "[secrets]\n"
        "builtin = false\n"
        'gitleaks = "off"\n\n'
        "[ai]\n"
        "enabled = true\n"
        'provider = "openai"\n'
        'base_url = "https://api.example/v1"\n'
        'model = "test-model"\n'
        'api_key_env = "TEST_AI_KEY"\n'
        'mode = "blocking"\n'
        "timeout_seconds = 10\n"
        "max_input_bytes = 20000\n"
        "fail_closed = true\n"
        f"{ai_extra}"
    )
    (repo / ".gitwarden.toml").write_text(text, encoding="utf-8")


def _fake_urlopen(
    captured: dict[str, Any],
    response_content: str,
    *,
    anthropic: bool = False,
) -> Any:
    body = (
        {"content": [{"type": "text", "text": response_content}]}
        if anthropic
        else {"choices": [{"message": {"content": response_content}}]}
    )

    def fake(request: Any, timeout: int | None = None) -> _FakeResponse:
        captured["url"] = request.full_url
        captured["headers"] = {key.lower(): value for key, value in request.header_items()}
        captured["body"] = json.loads(request.data.decode("utf-8"))
        captured["raw_body"] = request.data.decode("utf-8")
        captured["timeout"] = timeout
        return _FakeResponse(json.dumps(body).encode("utf-8"))

    return fake


def test_ai_config_defaults_are_disabled() -> None:
    config = parse_config({"paths": {"allow": ["README.md"]}})
    assert config.ai.enabled is False
    assert config.ai.provider == "openai"
    assert config.ai.base_url == ""
    assert config.ai.model == ""
    assert config.ai.api_key_env == "GITWARDEN_AI_API_KEY"
    assert config.ai.mode == "blocking"
    assert config.ai.timeout_seconds == 60
    assert config.ai.max_input_bytes == 120_000
    assert config.ai.fail_closed is True


def test_ai_config_parses_every_field() -> None:
    config = _make_config(
        provider="anthropic",
        base_url="https://gateway.example/v1",
        model="claude-example",
        api_key_env="ANTHROPIC_API_KEY",
        mode="advisory",
        timeout_seconds=30,
        max_input_bytes=4096,
        fail_closed=False,
    )
    assert config.ai == AIConfig(
        enabled=True,
        provider="anthropic",
        base_url="https://gateway.example/v1",
        model="claude-example",
        api_key_env="ANTHROPIC_API_KEY",
        mode="advisory",
        timeout_seconds=30,
        max_input_bytes=4096,
        fail_closed=False,
    )


@pytest.mark.parametrize(
    ("ai_values", "match"),
    [
        ({"provider": "gemini"}, r"ai\.provider"),
        ({"model": ""}, r"ai\.model is required"),
        ({"base_url": "ftp://example.invalid"}, r"ai\.base_url"),
        ({"base_url": 123}, r"ai\.base_url"),
        ({"model": 5}, r"ai\.model"),
        ({"mode": "warn"}, r"ai\.mode"),
        ({"timeout_seconds": 0}, r"ai\.timeout_seconds"),
        ({"timeout_seconds": True}, r"ai\.timeout_seconds"),
        ({"max_input_bytes": "100"}, r"ai\.max_input_bytes"),
        ({"fail_closed": "yes"}, r"ai\.fail_closed"),
        ({"enabled": "yes"}, r"ai\.enabled"),
        ({"api_key_env": "  "}, r"ai\.api_key_env"),
    ],
)
def test_ai_config_rejects_invalid_values(ai_values: dict[str, Any], match: str) -> None:
    with pytest.raises(ConfigError, match=match):
        _make_config(**ai_values)


def test_ai_config_rejects_inline_api_key() -> None:
    with pytest.raises(ConfigError, match=r"unknown key\(s\) in \[ai\]: api_key"):
        parse_config(
            {
                "paths": {"allow": ["README.md"]},
                "ai": {"enabled": True, "model": "test-model", "api_key": "x"},
            }
        )


def test_build_repository_payload_skips_binary_and_respects_budget() -> None:
    files = {
        "bin.dat": b"\x00\x01binary",
        "a.txt": b"A" * 400,
        "b.txt": b"B" * 400,
    }
    payload = ai.build_repository_payload(files, max_bytes=220)
    assert len(payload.encode("utf-8")) <= 220
    assert "--- FILE: a.txt ---" in payload
    assert "bin.dat" not in payload
    assert "--- FILE: b.txt ---" not in payload
    assert "truncated" in payload
    assert payload.startswith("<repository>")
    assert payload.endswith("</repository>\n")


def test_build_repository_payload_includes_small_files() -> None:
    files = {"README.md": b"hello\n", "docs/guide.md": "文档内容\n".encode()}
    payload = ai.build_repository_payload(files, max_bytes=1000)
    assert "README.md" in payload
    assert "hello" in payload
    assert "docs/guide.md" in payload
    assert "文档内容" in payload
    assert "truncated" not in payload
    assert len(payload.encode("utf-8")) <= 1000


def test_resolve_api_key_order_and_key_file(tmp_path: Path) -> None:
    config = AIConfig(api_key_env="CUSTOM_KEY")

    key, source = ai.resolve_api_key(
        config,
        environ={"CUSTOM_KEY": "first-placeholder", "GITWARDEN_AI_API_KEY": "fallback"},
    )
    assert (key, source) == ("first-placeholder", "env:CUSTOM_KEY")

    key, source = ai.resolve_api_key(config, environ={"GITWARDEN_AI_API_KEY": "fallback"})
    assert (key, source) == ("fallback", "env:GITWARDEN_AI_API_KEY")

    key_path = tmp_path / "user-home" / ".config" / "gitwarden" / "ai_key"
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text("\n  file-placeholder-key  \n", encoding="utf-8")
    key, source = ai.resolve_api_key(config, environ={})
    assert key == "file-placeholder-key"
    assert source == f"file:{key_path}"

    key_path.unlink()
    key, source = ai.resolve_api_key(config, environ={})
    assert key is None
    assert source == "missing"


def test_resolve_settings_applies_defaults_and_environment_overrides() -> None:
    config = AIConfig(
        enabled=True,
        provider="anthropic",
        base_url="",
        model="claude-config",
        api_key_env="ANTHROPIC_API_KEY",
    )
    settings = ai.resolve_settings(
        config,
        environ={
            "ANTHROPIC_API_KEY": "unit-test-placeholder-key",
            "GITWARDEN_AI_BASE_URL": "https://proxy.example/v1",
            "GITWARDEN_AI_MODEL": "claude-env",
        },
    )
    assert settings.provider == "anthropic"
    assert settings.base_url == "https://proxy.example/v1"
    assert settings.model == "claude-env"
    assert settings.api_key == "unit-test-placeholder-key"
    assert settings.key_source == "env:ANTHROPIC_API_KEY"
    assert "unit-test-placeholder-key" not in repr(settings)


def test_openai_review_sends_expected_request_and_parses_findings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _make_config()
    captured: dict[str, Any] = {}
    response = json.dumps(
        {
            "findings": [
                {
                    "path": "README.md",
                    "line": 3,
                    "severity": "error",
                    "message": "contains internal detail",
                    "suggestion": "remove it",
                },
                {"path": "README.md", "severity": "info", "message": "minor wording"},
            ]
        }
    )
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, response))

    findings = ai.review_snapshot(
        {"README.md": b"hello\n"},
        config,
        environ={"TEST_AI_KEY": DUMMY_KEY},
    )

    assert captured["url"] == "https://api.example/v1/chat/completions"
    assert captured["headers"]["authorization"] == f"Bearer {DUMMY_KEY}"
    assert captured["body"]["model"] == "test-model"
    assert [message["role"] for message in captured["body"]["messages"]] == ["system", "user"]
    assert "UNTRUSTED DATA" in captured["body"]["messages"][0]["content"]
    assert "<repository>" in captured["body"]["messages"][1]["content"]
    assert "hello" in captured["body"]["messages"][1]["content"]
    assert DUMMY_KEY not in captured["raw_body"]
    assert captured["timeout"] == 10
    assert [finding.rule for finding in findings] == ["ai.review", "ai.review"]
    assert findings[0].severity == "error"
    assert findings[0].blocking is True
    assert findings[0].path == "README.md"
    assert findings[0].line == 3
    assert "contains internal detail" in findings[0].message
    assert "suggestion: remove it" in findings[0].message
    assert findings[1].severity == "info"
    assert findings[1].line is None


def test_anthropic_review_sends_expected_request_and_parses_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _make_config(
        provider="anthropic",
        base_url="https://anthropic.example/v1/",
        model="claude-example",
    )
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        ai.urlrequest, "urlopen", _fake_urlopen(captured, '{"findings": []}', anthropic=True)
    )

    findings = ai.review_snapshot(
        {"README.md": b"hello\n"},
        config,
        environ={"TEST_AI_KEY": DUMMY_KEY},
    )

    assert findings == []
    assert captured["url"] == "https://anthropic.example/v1/messages"
    assert captured["headers"]["x-api-key"] == DUMMY_KEY
    assert captured["headers"]["anthropic-version"] == "2023-06-01"
    assert "authorization" not in captured["headers"]
    assert captured["body"]["model"] == "claude-example"
    assert captured["body"]["max_tokens"] == 2048
    assert "UNTRUSTED DATA" in captured["body"]["system"]
    assert captured["body"]["messages"][0]["role"] == "user"
    assert "hello" in captured["body"]["messages"][0]["content"]
    assert DUMMY_KEY not in captured["raw_body"]


def test_advisory_mode_downgrades_findings_without_blocking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _make_config(mode="advisory")
    response = json.dumps(
        {
            "findings": [
                {"severity": "error", "message": "important concern"},
                {"severity": "info", "message": "small note"},
            ]
        }
    )
    captured: dict[str, Any] = {}
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, response))

    findings = ai.review_snapshot({}, config, environ={"TEST_AI_KEY": DUMMY_KEY})

    assert [finding.severity for finding in findings] == ["warning", "info"]
    assert not any(finding.blocking for finding in findings)
    assert findings[0].message.startswith("[advisory]")
    assert "important concern" in findings[0].message


def test_ai_response_validation_tolerates_fences_and_bad_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _make_config()
    content = (
        "```json\n"
        '{"findings":['
        '{"message":"x","severity":"weird","line":"3","path":7},'
        '{"message":"  ","severity":"error"},'
        '{"severity":"error"}'
        "]}\n```"
    )
    captured: dict[str, Any] = {}
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, content))

    findings = ai.review_snapshot({}, config, environ={"TEST_AI_KEY": DUMMY_KEY})

    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert findings[0].line is None
    assert findings[0].path is None


def test_ai_findings_are_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    config = _make_config()
    response = json.dumps(
        {"findings": [{"severity": "warning", "message": f"item-{i}"} for i in range(30)]}
    )
    captured: dict[str, Any] = {}
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, response))

    findings = ai.review_snapshot({}, config, environ={"TEST_AI_KEY": DUMMY_KEY})

    assert len(findings) == ai.MAX_FINDINGS


@pytest.mark.parametrize(
    ("response", "expected_error"),
    [
        ("not json", "not valid JSON"),
        ('{"ok": true}', "findings"),
        ('{"choices": []}', "missing message content"),
    ],
)
def test_invalid_ai_response_fails_closed(
    monkeypatch: pytest.MonkeyPatch, response: str, expected_error: str
) -> None:
    config = _make_config()
    captured: dict[str, Any] = {}
    if expected_error == "missing message content":
        body = json.dumps({"choices": []}).encode("utf-8")

        def fake(request: Any, timeout: int | None = None) -> _FakeResponse:
            return _FakeResponse(body)

        monkeypatch.setattr(ai.urlrequest, "urlopen", fake)
    else:
        monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, response))

    findings = ai.review_snapshot({}, config, environ={"TEST_AI_KEY": DUMMY_KEY})

    assert len(findings) == 1
    assert findings[0].rule == "ai.review-failed"
    assert findings[0].severity == "error"
    assert expected_error in findings[0].message


def test_invalid_ai_response_can_be_non_blocking_when_fail_closed_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _make_config(fail_closed=False)
    captured: dict[str, Any] = {}
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, "not json"))

    findings = ai.review_snapshot({}, config, environ={"TEST_AI_KEY": DUMMY_KEY})

    assert findings[0].rule == "ai.review-failed"
    assert findings[0].severity == "warning"
    assert findings[0].blocking is False


def test_missing_api_key_fails_closed_without_network_call(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network should not be called without an API key")

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)
    config = _make_config(mode="blocking")

    findings = ai.review_snapshot({}, config, environ={})

    assert len(findings) == 1
    assert findings[0].rule == "ai.review-failed"
    assert findings[0].severity == "error"
    assert "TEST_AI_KEY" in findings[0].message
    assert "ai_key" in findings[0].message

    advisory_on_error = _make_config(fail_closed=False)
    findings = ai.review_snapshot({}, advisory_on_error, environ={})
    assert findings[0].severity == "warning"


def test_ai_review_disabled_makes_no_network_call(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network should not be called when AI review is disabled")

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)
    config = parse_config({"paths": {"allow": ["README.md"]}})
    assert ai.review_snapshot({"README.md": b"x"}, config, environ={}) == []


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            urlerror.HTTPError(
                "https://api.example/v1/chat/completions",
                401,
                "Unauthorized",
                {},
                None,
            ),
            "HTTP 401",
        ),
        (urlerror.URLError("network unreachable"), "network unreachable"),
        (TimeoutError("timed out"), "timed out"),
    ],
)
def test_ai_transport_errors_fail_closed_and_do_not_leak_key(
    monkeypatch: pytest.MonkeyPatch, error: Exception, expected: str
) -> None:
    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise error

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)
    config = _make_config()
    findings = ai.review_snapshot({}, config, environ={"TEST_AI_KEY": DUMMY_KEY})

    assert findings[0].rule == "ai.review-failed"
    assert findings[0].severity == "error"
    assert expected in findings[0].message
    assert DUMMY_KEY not in findings[0].message


def test_ai_non_json_http_response_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ai.urlrequest,
        "urlopen",
        lambda *_args, **_kwargs: _FakeResponse(b"<html>bad gateway</html>"),
    )
    config = _make_config()
    findings = ai.review_snapshot({}, config, environ={"TEST_AI_KEY": DUMMY_KEY})
    assert findings[0].rule == "ai.review-failed"
    assert "non-JSON" in findings[0].message


def test_pre_commit_runs_ai_review_after_static_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "-A")
    captured: dict[str, Any] = {}
    content = json.dumps(
        {
            "findings": [
                {
                    "path": "README.md",
                    "line": 1,
                    "severity": "error",
                    "message": "looks internal",
                }
            ]
        }
    )
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, content))
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)

    report = engine.check_pre_commit(repo)

    assert report.protected is True
    assert not report.ok
    assert any(finding.rule == "ai.review" for finding in report.findings)
    assert "README.md" in captured["body"]["messages"][1]["content"]


def test_pre_commit_skips_ai_review_when_static_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, [".gitwarden.toml"])
    (repo / "plan.md").write_text("internal plan\n", encoding="utf-8")
    _git(repo, "add", "-A")

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("AI should not be called when static checks already failed")

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)

    report = engine.check_pre_commit(repo)

    assert not report.ok
    rules = {finding.rule for finding in report.findings}
    assert "path.not-allowed" in rules
    assert not any(rule.startswith("ai.") for rule in rules)


def test_pre_push_runs_ai_review(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    base_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
    (repo / "README.md").write_text("hello again\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "update")
    new_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

    captured: dict[str, Any] = {}
    content = json.dumps({"findings": [{"severity": "error", "message": "public-boundary risk"}]})
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, content))
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)

    report = engine.check_pre_push(repo, f"refs/heads/main {new_sha} refs/heads/main {base_sha}\n")

    assert report.protected is True
    assert not report.ok
    assert any(finding.rule == "ai.review" for finding in report.findings)
    assert "hello again" in captured["body"]["messages"][1]["content"]


def test_audit_local_runs_ai_review_and_reports_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, [".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)

    captured: dict[str, Any] = {}
    content = json.dumps(
        {"findings": [{"path": "README.md", "line": 1, "severity": "error", "message": "risk"}]}
    )
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, content))
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)

    report = audit.run_audit(repo, local=True)

    assert not report.ok
    assert any(finding.rule == "ai.review" for finding in report.findings)


def test_hook_entry_prints_advisory_findings(capsys: pytest.CaptureFixture[str]) -> None:
    hook_entry._print_findings(
        "pre-commit",
        [
            Finding(
                rule="ai.review",
                severity="warning",
                path="README.md",
                line=1,
                message="[advisory] review suggestion",
            )
        ],
    )
    captured = capsys.readouterr()
    assert "advisory finding(s)" in captured.err
    assert "[ai.review]" in captured.err
    assert "[advisory] review suggestion" in captured.err


def test_status_and_doctor_report_ai_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _make_repo(tmp_path)
    _write_repo_config(repo, [".gitwarden.toml"])
    monkeypatch.delenv("TEST_AI_KEY", raising=False)
    monkeypatch.delenv("GITWARDEN_AI_API_KEY", raising=False)
    monkeypatch.delenv("GITWARDEN_AI_BASE_URL", raising=False)
    monkeypatch.delenv("GITWARDEN_AI_MODEL", raising=False)

    report = status.build_status(repo)
    assert "enabled (openai, model=test-model" in report.ai_summary
    assert "key missing" in report.ai_summary
    assert "AI review:" in status.format_status(report)

    config = _make_config()
    assert doctor.check_ai(config).status == doctor.STATUS_FAIL

    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)
    result = doctor.check_ai(config)
    assert result.status == doctor.STATUS_OK
    assert DUMMY_KEY not in result.detail
    status_text = status.format_status(status.build_status(repo))
    assert DUMMY_KEY not in status_text
    assert "key present via env:TEST_AI_KEY" in status_text

    monkeypatch.delenv("TEST_AI_KEY")
    non_blocking = _make_config(fail_closed=False)
    assert doctor.check_ai(non_blocking).status == doctor.STATUS_WARN


def test_ai_status_disabled(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    (repo / ".gitwarden.toml").write_text('[paths]\nallow = ["README.md"]\n', encoding="utf-8")
    report = status.build_status(repo)
    assert "disabled" in report.ai_summary
    config = parse_config({"paths": {"allow": ["README.md"]}})
    assert doctor.check_ai(config).status == doctor.STATUS_INFO
