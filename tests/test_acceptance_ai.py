"""Acceptance tests for the M2 optional AI review criteria (requirements §6)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib import error as urlerror

import pytest

from gitwarden import ai, audit, doctor, engine, hooks, status
from gitwarden.config import ConfigError, parse_config

DUMMY_KEY = "acceptance-test-placeholder-key"


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False

    def read(self, amount: int = -1) -> bytes:
        return self._body if amount is None or amount < 0 else self._body[:amount]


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


def _write_ai_config(
    repo: Path,
    *,
    allow: list[str],
    provider: str = "openai",
    base_url: str = "https://api.example/v1",
    model: str = "test-model",
    mode: str = "blocking",
    fail_closed: bool = True,
    extra_ai: str = "",
) -> None:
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
        f'provider = "{provider}"\n'
        f'base_url = "{base_url}"\n'
        f'model = "{model}"\n'
        'api_key_env = "TEST_AI_KEY"\n'
        f'mode = "{mode}"\n'
        "timeout_seconds = 10\n"
        "max_input_bytes = 20000\n"
        f"fail_closed = {'true' if fail_closed else 'false'}\n"
        f"{extra_ai}"
    )
    (repo / ".gitwarden.toml").write_text(text, encoding="utf-8")


def _install_fake_urlopen(
    monkeypatch: pytest.MonkeyPatch,
    captured: list[dict[str, Any]],
    content: str,
    *,
    anthropic: bool = False,
) -> None:
    body = (
        {"content": [{"type": "text", "text": content}]}
        if anthropic
        else {"choices": [{"message": {"content": content}}]}
    )

    def fake(request: Any, timeout: int | None = None) -> _FakeResponse:
        captured.append(
            {
                "url": request.full_url,
                "headers": {k.lower(): v for k, v in request.header_items()},
                "raw_body": request.data.decode("utf-8"),
                "body": json.loads(request.data.decode("utf-8")),
                "timeout": timeout,
            }
        )
        return _FakeResponse(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr(ai.urlrequest, "urlopen", fake)


def test_acceptance_16_dual_review_runs_in_pre_commit_pre_push_and_audit_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_ai_config(repo, allow=[".gitwarden.toml", "README.md"])
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "-A")
    captured: list[dict[str, Any]] = []
    content = json.dumps(
        {
            "findings": [
                {
                    "path": "README.md",
                    "line": 1,
                    "severity": "error",
                    "message": "public-boundary risk",
                }
            ]
        }
    )
    _install_fake_urlopen(monkeypatch, captured, content)
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)

    pre_commit = engine.check_pre_commit(repo)
    assert not pre_commit.ok
    assert any(finding.rule == "ai.review" for finding in pre_commit.findings)

    _git(repo, "commit", "-q", "-m", "initial")
    base = _git(repo, "rev-parse", "HEAD").stdout.strip()
    (repo / "README.md").write_text("hello again\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "update")
    new = _git(repo, "rev-parse", "HEAD").stdout.strip()
    pre_push = engine.check_pre_push(repo, f"refs/heads/main {new} refs/heads/main {base}\n")
    assert not pre_push.ok
    assert any(finding.rule == "ai.review" for finding in pre_push.findings)

    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    local = audit.run_audit(repo, local=True)
    assert not local.ok
    assert any(finding.rule == "ai.review" for finding in local.findings)
    assert len(captured) == 3
    assert all(item["url"].endswith("/chat/completions") for item in captured)


def test_acceptance_17_anthropic_custom_base_key_file_and_no_inline_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_ai_config(
        repo,
        allow=[".gitwarden.toml", "README.md"],
        provider="anthropic",
        base_url="https://anthropic.example/v1",
        model="claude-example",
    )
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "-A")
    key_path = tmp_path / "user-home" / ".config" / "gitwarden" / "ai_key"
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(DUMMY_KEY + "\n", encoding="utf-8")
    captured: list[dict[str, Any]] = []
    _install_fake_urlopen(monkeypatch, captured, '{"findings": []}', anthropic=True)
    monkeypatch.delenv("TEST_AI_KEY", raising=False)
    monkeypatch.delenv("GITWARDEN_AI_API_KEY", raising=False)

    report = engine.check_pre_commit(repo)
    assert report.ok, [finding.message for finding in report.findings]
    assert captured[0]["url"] == "https://anthropic.example/v1/messages"
    assert captured[0]["headers"]["x-api-key"] == DUMMY_KEY
    assert captured[0]["headers"]["anthropic-version"] == "2023-06-01"
    assert DUMMY_KEY not in captured[0]["raw_body"]

    with pytest.raises(ConfigError, match=r"unknown key\(s\) in \[ai\]: api_key"):
        parse_config(
            {
                "paths": {"allow": ["README.md"]},
                "ai": {"enabled": True, "model": "m", "api_key": "x"},
            }
        )

    summary = status.format_status(status.build_status(repo))
    assert "enabled (anthropic, model=claude-example" in summary
    assert "key present via file:" in summary
    assert DUMMY_KEY not in summary


def test_acceptance_18_advisory_mode_and_static_short_circuit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_ai_config(
        repo,
        allow=[".gitwarden.toml", "README.md"],
        mode="advisory",
    )
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "-A")
    captured: list[dict[str, Any]] = []
    content = json.dumps({"findings": [{"severity": "error", "message": "concern"}]})
    _install_fake_urlopen(monkeypatch, captured, content)
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)

    report = engine.check_pre_commit(repo)
    assert report.ok is True
    ai_finding = next(finding for finding in report.findings if finding.rule == "ai.review")
    assert ai_finding.severity == "warning"
    assert ai_finding.blocking is False
    assert ai_finding.message.startswith("[advisory]")

    (repo / "plan.md").write_text("internal\n", encoding="utf-8")
    _git(repo, "add", "-A")
    captured.clear()

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("AI must not be called when static checks fail")

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)
    blocked = engine.check_pre_commit(repo)
    assert not blocked.ok
    assert any(finding.rule == "path.not-allowed" for finding in blocked.findings)
    assert not any(finding.rule == "ai.review" for finding in blocked.findings)


def test_acceptance_19_ai_failures_fail_closed_and_can_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class HTTPFailure:
        def __call__(self, *_args: Any, **_kwargs: Any) -> Any:
            raise urlerror.HTTPError(
                "https://api.example/v1/chat/completions", 401, "Unauthorized", {}, None
            )

    def bad_json(*_args: Any, **_kwargs: Any) -> _FakeResponse:
        return _FakeResponse(b"not json")

    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "ai": {
                "enabled": True,
                "base_url": "https://api.example/v1",
                "model": "test-model",
                "api_key_env": "TEST_AI_KEY",
                "fail_closed": True,
            },
        }
    )
    missing = ai.review_snapshot({}, config, environ={})
    assert missing[0].rule == "ai.review-failed"
    assert missing[0].severity == "error"

    for fake in (HTTPFailure(), bad_json):
        monkeypatch.setattr(ai.urlrequest, "urlopen", fake)
        findings = ai.review_snapshot({}, config, environ={"TEST_AI_KEY": DUMMY_KEY})
        assert findings[0].rule == "ai.review-failed"
        assert findings[0].severity == "error"

    lenient = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "ai": {
                "enabled": True,
                "base_url": "https://api.example/v1",
                "model": "test-model",
                "api_key_env": "TEST_AI_KEY",
                "fail_closed": False,
            },
        }
    )
    monkeypatch.setattr(ai.urlrequest, "urlopen", bad_json)
    downgraded = ai.review_snapshot({}, lenient, environ={"TEST_AI_KEY": DUMMY_KEY})
    assert downgraded[0].severity == "warning"
    assert downgraded[0].blocking is False


def test_acceptance_20_status_and_doctor_show_ai_readiness_without_network_or_key_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_ai_config(repo, allow=[".gitwarden.toml"])
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)
    monkeypatch.delenv("GITWARDEN_AI_BASE_URL", raising=False)
    monkeypatch.delenv("GITWARDEN_AI_MODEL", raising=False)

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("status/doctor must not call the model endpoint")

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)

    status_text = status.format_status(status.build_status(repo))
    assert "AI review: enabled (openai, model=test-model" in status_text
    assert "base_url=https://api.example/v1" in status_text
    assert "mode=blocking" in status_text
    assert DUMMY_KEY not in status_text

    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "ai": {
                "enabled": True,
                "base_url": "https://api.example/v1",
                "model": "test-model",
                "api_key_env": "TEST_AI_KEY",
            },
        }
    )
    result = doctor.check_ai(config)
    assert result.status == doctor.STATUS_OK
    assert "model=test-model" in result.detail
    assert DUMMY_KEY not in result.detail

    monkeypatch.delenv("TEST_AI_KEY")
    missing = doctor.check_ai(config)
    assert missing.status == doctor.STATUS_FAIL
    assert "TEST_AI_KEY" in missing.detail


def test_acceptance_21_builtin_review_templates_switch_prompt_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    captured: list[dict[str, Any]] = []
    _install_fake_urlopen(monkeypatch, captured, '{"findings": []}')
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)

    expected_phrases = {
        "public-boundary": "public open-source repository",
        "privacy": "personal-data exposure",
        "security": "security risks",
        "code-quality": "code quality",
    }
    for template, phrase in expected_phrases.items():
        _write_ai_config(
            repo,
            allow=[".gitwarden.toml", "README.md"],
            extra_ai=f'template = "{template}"\n',
        )
        _git(repo, "add", "-A")
        report = engine.check_pre_commit(repo)
        assert report.ok, [finding.message for finding in report.findings]
        system_prompt = captured[-1]["body"]["messages"][0]["content"]
        normalized_prompt = " ".join(system_prompt.split())
        assert f"Review template: {template}" in system_prompt
        assert phrase in normalized_prompt
        assert "UNTRUSTED DATA" in system_prompt
        assert '"findings"' in system_prompt

    with pytest.raises(ConfigError, match=r"ai\.template"):
        parse_config(
            {
                "paths": {"allow": ["README.md"]},
                "ai": {"enabled": True, "model": "test-model", "template": "unknown"},
            }
        )


def test_acceptance_22_custom_prompt_file_and_project_requirements(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    (repo / "prompts").mkdir()
    (repo / "prompts" / "review.md").write_text(
        "Check only for proprietary algorithm names and internal codenames.\n",
        encoding="utf-8",
    )
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _write_ai_config(
        repo,
        allow=[".gitwarden.toml", "README.md", "prompts/review.md"],
        extra_ai=(
            'template = "privacy"\n'
            'prompt_file = "prompts/review.md"\n'
            'extra_instructions = "Never publish customer names."\n'
        ),
    )
    _git(repo, "add", "-A")
    captured: list[dict[str, Any]] = []
    _install_fake_urlopen(monkeypatch, captured, '{"findings": []}')
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)

    report = engine.check_pre_commit(repo)
    assert report.ok, [finding.message for finding in report.findings]
    system_prompt = captured[0]["body"]["messages"][0]["content"]
    assert "Check only for proprietary algorithm names and internal codenames." in system_prompt
    assert "Never publish customer names." in system_prompt
    assert "Review template: custom" in system_prompt
    assert "Review template: privacy" not in system_prompt
    assert "UNTRUSTED DATA" in system_prompt
    assert '"findings"' in system_prompt
    assert DUMMY_KEY not in system_prompt

    (repo / "prompts" / "review.md").unlink()
    captured_before_failure = len(captured)

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("AI must not be called when prompt file loading fails")

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)
    failed = engine.check_pre_commit(repo)
    assert not failed.ok
    assert any(finding.rule == "ai.review-failed" for finding in failed.findings)
    assert len(captured) == captured_before_failure

    with pytest.raises(ConfigError, match=r"ai\.prompt_file"):
        parse_config(
            {
                "paths": {"allow": ["README.md"]},
                "ai": {"enabled": True, "model": "test-model", "prompt_file": "../outside.md"},
            }
        )


def test_acceptance_23_status_and_doctor_show_prompt_customization_without_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    (repo / "prompts").mkdir()
    prompt_text = "Sensitive custom prompt text that must not appear in status output."
    (repo / "prompts" / "review.md").write_text(prompt_text + "\n", encoding="utf-8")
    extra_text = "Internal project requirement text."
    _write_ai_config(
        repo,
        allow=[".gitwarden.toml", "prompts/review.md"],
        extra_ai=(
            'template = "privacy"\n'
            'prompt_file = "prompts/review.md"\n'
            f'extra_instructions = "{extra_text}"\n'
        ),
    )
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)
    monkeypatch.delenv("GITWARDEN_AI_BASE_URL", raising=False)
    monkeypatch.delenv("GITWARDEN_AI_MODEL", raising=False)

    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("status/doctor must not call the model endpoint")

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)

    status_text = status.format_status(status.build_status(repo))
    assert "template=privacy" in status_text
    assert "prompt_file=prompts/review.md" in status_text
    assert "extra_instructions=configured" in status_text
    assert prompt_text not in status_text
    assert extra_text not in status_text
    assert DUMMY_KEY not in status_text

    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "ai": {
                "enabled": True,
                "base_url": "https://api.example/v1",
                "model": "test-model",
                "api_key_env": "TEST_AI_KEY",
                "template": "privacy",
                "prompt_file": "prompts/review.md",
                "extra_instructions": extra_text,
            },
        }
    )
    result = doctor.check_ai(config, repo_root=repo)
    assert result.status == doctor.STATUS_OK
    assert "template=privacy" in result.detail
    assert "prompt_file=prompts/review.md" in result.detail
    assert "extra_instructions=configured" in result.detail
    assert prompt_text not in result.detail
    assert extra_text not in result.detail
    assert DUMMY_KEY not in result.detail

    (repo / "prompts" / "review.md").unlink()
    missing = doctor.check_ai(config, repo_root=repo)
    assert missing.status == doctor.STATUS_FAIL
    assert "prompt file" in missing.detail.lower()
    assert prompt_text not in missing.detail
