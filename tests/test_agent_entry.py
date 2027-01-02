"""Acceptance tests for public Agent-first entry files (acceptance 31)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def test_acceptance_31_public_agent_entry_files() -> None:
    skill = _read("skills/gitwarden/SKILL.md")
    assert skill.startswith("---\nname: gitwarden\n")
    assert (
        "uvx --from git+https://github.com/changjun-zheng/gitwarden.git gitwarden --help" in skill
    )
    assert "gitwarden status --json" in skill
    assert "gitwarden doctor --json" in skill
    assert "gitwarden audit --local --history --json" in skill
    assert "gitwarden guide --json" in skill
    assert "Never use `git commit --no-verify`" in skill
    assert (
        "Exit codes: `0` pass, `1` violations or failed checks, `2` usage or environment error."
        in skill
    )

    llms = _read("llms.txt")
    assert "skills/gitwarden/SKILL.md" in llms
    assert "docs/for-agents.md" in llms
    assert "gitwarden status --json" in llms

    agent_docs = _read("docs/for-agents.md")
    for name in ("Workbuddy", "豆包工作", "Claude Code", "Codex"):
        assert name in agent_docs
    assert "gitwarden init --local --yes" in agent_docs
    assert "--no-verify" in agent_docs

    readme_en = _read("README.md")
    readme_zh = _read("README.zh-CN.md")
    for readme in (readme_en, readme_zh):
        assert "(skills/gitwarden/SKILL.md)" in readme
        assert "(docs/for-agents.md)" in readme
        assert "(llms.txt)" in readme
    assert "## AI agent quickstart" in readme_en
    assert "## AI Agent 快速开始" in readme_zh

    config = _read(".gitwarden.toml")
    for allowed in ('"llms.txt"', '"docs/for-agents.md"', '"skills/**/*.md"'):
        assert allowed in config
    ignore = _read(".gitignore")
    assert "AGENTS.md" in ignore
    assert "CLAUDE.md" in ignore
