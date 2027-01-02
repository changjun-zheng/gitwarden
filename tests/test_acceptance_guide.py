"""Acceptance test 29 for ``gitwarden guide``."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from gitwarden import ai
from gitwarden.cli import main

DUMMY_KEY = "unit-test-placeholder-key"

ADVICE = {
    "summary": "A small CLI todo manager.",
    "similar_projects": ["Taskwarrior - CLI task manager"],
    "typical_public_layout": ["README.md", "src/", "tests/"],
    "suggestions": [
        {
            "path": "docs/",
            "recommendation": "keep-local",
            "reason": "Internal planning notes.",
            "action": "Move to a private notes repository.",
        }
    ],
    "readme_suggestions": ["Add installation instructions."],
}


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False

    def read(self, amount: int = -1) -> bytes:
        return self._body if amount is None or amount < 0 else self._body[:amount]


def _fake_urlopen(captured: dict[str, Any], content: str) -> Any:
    body = {"choices": [{"message": {"content": content}}]}

    def fake(request: Any, timeout: int | None = None) -> _FakeResponse:
        captured["url"] = request.full_url
        captured["body"] = json.loads(request.data.decode("utf-8"))
        captured["raw_body"] = request.data.decode("utf-8")
        return _FakeResponse(json.dumps(body).encode("utf-8"))

    return fake


def _git(repo: Path, *args: str) -> None:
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


def _make_repo(tmp_path: Path, *, block_emails: bool = False) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "dev")
    _git(repo, "config", "user.email", "dev" + "@" + "example.invalid")
    (repo / ".gitwarden.toml").write_text(
        '[paths]\nallow = ["README.md"]\n'
        "[privacy]\nblock_identifiers = false\n"
        f"block_emails = {'true' if block_emails else 'false'}\n"
        "block_local_paths = false\nblock_commit_emails = false\n"
        '[secrets]\nbuiltin = false\ngitleaks = "off"\n'
        '[ai]\nenabled = true\nprovider = "openai"\n'
        'base_url = "https://api.example/v1"\nmodel = "test-model"\n'
        'api_key_env = "TEST_AI_KEY"\ntimeout_seconds = 10\nmax_input_bytes = 20000\n',
        encoding="utf-8",
    )
    return repo


def test_acceptance_29_guide_cli_reports_advice_and_blocks_static_risks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_repo(tmp_path)
    (repo / "docs").mkdir()
    (repo / "docs" / "plan.md").write_text("internal plan\n", encoding="utf-8")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")

    captured: dict[str, Any] = {}
    monkeypatch.setattr(ai.urlrequest, "urlopen", _fake_urlopen(captured, json.dumps(ADVICE)))
    monkeypatch.setenv("TEST_AI_KEY", DUMMY_KEY)
    monkeypatch.chdir(repo)

    code = main(["guide", "--json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert code == 0
    assert data["command"] == "guide"
    assert data["ok"] is True
    assert data["suggestions"][0]["recommendation"] == "keep-local"
    assert data["summary"] == "A small CLI todo manager."
    assert DUMMY_KEY not in out
    assert "docs/" in captured["body"]["messages"][1]["content"]

    risky = _make_repo(tmp_path / "risky", block_emails=True)
    risky_file = "contact: " + "person" + "@" + "example.com"
    (risky / "README.md").write_text(risky_file, encoding="utf-8")
    _git(risky, "add", "-A")
    _git(risky, "commit", "-q", "-m", "initial")

    def fail(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("static preflight should block before calling the model")

    monkeypatch.setattr(ai.urlrequest, "urlopen", fail)
    monkeypatch.chdir(risky)
    code = main(["guide", "--json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert code == 1
    assert data["ok"] is False
    assert data["blocked_by"]
    assert risky_file not in out
