"""Tests for ``gitwarden guide``: AI open-source boundary advice."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from gitwarden import ai, guide
from gitwarden.config import parse_config

DUMMY_KEY = "unit-test-placeholder-key"

VALID_ADVICE = {
    "summary": "A small command-line todo manager written in Python.",
    "similar_projects": [
        "Taskwarrior - CLI task manager; publishes source, docs site, and release notes",
        "Click - Python CLI framework; publishes package source, tests, and examples",
    ],
    "typical_public_layout": ["README.md", "LICENSE", "pyproject.toml", "src/", "tests/"],
    "suggestions": [
        {
            "path": "README.md",
            "recommendation": "public",
            "reason": "Entry point explaining installation and usage.",
            "action": "Keep and expand usage examples.",
        },
        {
            "path": "docs/",
            "recommendation": "keep-local",
            "reason": "Contains planning notes and internal requirements.",
            "action": "Move to a private notes repository or publish only user docs.",
        },
    ],
    "readme_suggestions": ["Add an installation section and a short usage example."],
}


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


def _fake_urlopen(captured: dict[str, Any], response_content: str) -> Any:
    body = {"choices": [{"message": {"content": response_content}}]}

    def fake(request: Any, timeout: int | None = None) -> _FakeResponse:
        captured["url"] = request.full_url
        captured["headers"] = {key.lower(): value for key, value in request.header_items()}
        captured["body"] = json.loads(request.data.decode("utf-8"))
        captured["raw_body"] = request.data.decode("utf-8")
        captured["timeout"] = timeout
        return _FakeResponse(json.dumps(body).encode("utf-8"))

    return fake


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


def _write_config(
    repo: Path,
    *,
    ai_enabled: bool = True,
    block_emails: bool = False,
    paths_allow: list[str] | None = None,
) -> None:
    allow = paths_allow if paths_allow is not None else ["README.md"]
    allow_text = ", ".join(f'"{entry}"' for entry in allow)
    (repo / ".gitwarden.toml").write_text(
        "[paths]\n"
        f"allow = [{allow_text}]\n"
        "[privacy]\n"
        "block_identifiers = false\n"
        f"block_emails = {'true' if block_emails else 'false'}\n"
        "block_local_paths = false\n"
        "block_commit_emails = false\n"
        "[secrets]\n"
        "builtin = false\n"
        'gitleaks = "off"\n'
        "[ai]\n"
        f"enabled = {'true' if ai_enabled else 'false'}\n"
        'provider = "openai"\n'
        'base_url = "https://api.example/v1"\n'
        'model = "test-model"\n'
        'api_key_env = "TEST_AI_KEY"\n'
        "timeout_seconds = 10\n"
        "max_input_bytes = 20000\n",
        encoding="utf-8",
    )


def _track(repo: Path, files: dict[str, str]) -> None:
    for relative, content in files.items():
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")


def test_generate_guide_calls_ai_and_parses_advice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo, paths_allow=["README.md"])
    _track(repo, {"README.md": "# Todo CLI\n", "docs/plan.md": "internal plan\n"})
    captured: dict[str, Any] = {}
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, json.dumps(VALID_ADVICE)))

    report = guide.generate_guide(repo, environ={"TEST_AI_KEY": DUMMY_KEY})

    assert report.ok
    assert report.advice is not None
    assert report.advice.summary.startswith("A small command-line")
    assert report.advice.similar_projects[0].startswith("Taskwarrior")
    assert report.advice.typical_public_layout == (
        "README.md",
        "LICENSE",
        "pyproject.toml",
        "src/",
        "tests/",
    )
    assert [s.recommendation for s in report.advice.suggestions] == ["public", "keep-local"]
    assert report.advice.suggestions[1].path == "docs/"
    assert report.advice.readme_suggestions
    assert report.blocked_by == ()

    system_prompt = captured["body"]["messages"][0]["content"]
    user_prompt = captured["body"]["messages"][1]["content"]
    assert "UNTRUSTED DATA" in system_prompt
    assert "similar" in system_prompt.lower()
    assert "keep-local" in system_prompt
    assert "readme_suggestions" in system_prompt
    assert "Review template" not in system_prompt
    assert "--- FILE: README.md ---" in user_prompt
    assert "--- FILE: docs/plan.md ---" in user_prompt
    assert DUMMY_KEY not in captured["raw_body"]


def test_generate_guide_static_preflight_blocks_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo, block_emails=True)
    leaked = "contact: " + "person" + "@" + "example.com"
    _track(repo, {"README.md": leaked})

    def fail(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network must not be called when static preflight blocks")

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)
    report = guide.generate_guide(repo, environ={"TEST_AI_KEY": DUMMY_KEY})

    assert not report.ok
    assert report.advice is None
    assert any(f.rule == "privacy.email" for f in report.blocked_by)
    text = guide.format_guide(report)
    assert "Static preflight" in text
    assert leaked not in text
    assert "person" + "@" + "example.com" not in text


def test_generate_guide_requires_enabled_ai(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo, ai_enabled=False)
    _track(repo, {"README.md": "# demo\n"})
    with pytest.raises(guide.GuideError, match="enabled"):
        guide.generate_guide(repo, environ={})


def test_generate_guide_wraps_missing_key_error(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo)
    _track(repo, {"README.md": "# demo\n"})
    with pytest.raises(guide.GuideError, match="API key"):
        guide.generate_guide(repo, environ={})


def test_generate_guide_rejects_missing_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path)
    _write_config(repo)
    _track(repo, {"README.md": "# demo\n"})
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        ai.urlrequest,
        "urlopen",
        _fake_urlopen(captured, json.dumps({"suggestions": []})),
    )
    with pytest.raises(guide.GuideError, match="summary"):
        guide.generate_guide(repo, environ={"TEST_AI_KEY": DUMMY_KEY})


def test_format_guide_shows_actionable_sections() -> None:
    advice = guide.parse_guide_advice(json.dumps(VALID_ADVICE))
    report = guide.GuideReport(ok=True, advice=advice, blocked_by=())
    text = guide.format_guide(report)
    assert "Project summary:" in text
    assert "Similar open-source projects:" in text
    assert "Typical public layout:" in text
    assert "[public] README.md" in text
    assert "[keep-local] docs/" in text
    assert "README suggestions:" in text
    data = report.to_dict()
    assert data["command"] == "guide"
    assert data["schema_version"] == 1
    assert data["ok"] is True
    assert data["suggestions"][1]["recommendation"] == "keep-local"


def test_parse_guide_advice_normalizes_and_bounds_items() -> None:
    payload = {
        "summary": "  project  ",
        "similar_projects": ["A", "B", 3],
        "typical_public_layout": ["src/"],
        "suggestions": [
            {
                "path": " src/ ",
                "recommendation": "PUBLIC",
                "reason": "source code",
                "action": "keep",
            },
            {"path": "", "recommendation": "public", "reason": "skip"},
            {"path": "x", "recommendation": "bogus", "reason": "skip"},
            "not a dict",
        ],
        "readme_suggestions": ["Add usage"],
    }
    advice = guide.parse_guide_advice(json.dumps(payload))
    assert advice.summary == "project"
    assert advice.similar_projects == ("A", "B")
    assert len(advice.suggestions) == 1
    assert advice.suggestions[0].path == "src/"
    assert advice.suggestions[0].recommendation == "public"


def test_config_parse_still_supports_guide_ai_settings() -> None:
    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "ai": {
                "enabled": True,
                "provider": "anthropic",
                "model": "claude-test",
                "max_input_bytes": 5000,
            },
        }
    )
    assert config.ai.enabled
    assert config.ai.provider == "anthropic"
