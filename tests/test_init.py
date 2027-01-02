"""Tests for the ``gitwarden init`` workflow."""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from gitwarden import hooks, locations
from gitwarden.config import CONFIG_FILENAME, load_config, parse_config
from gitwarden.init import (
    InitError,
    generate_allow_candidates,
    init_repository,
    is_builtin_excluded,
    render_config,
)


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


def _make_repo(tmp_path: Path, *, tracked: dict[str, str] | None = None) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test" + "@" + "example.invalid")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "config", "core.autocrlf", "false")
    if tracked:
        for relative, content in tracked.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode("utf-8"))
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "initial")
    return repo


@pytest.mark.parametrize(
    ("path", "excluded"),
    [
        ("openspec/plan.md", True),
        ("docs/openspec/plan.md", True),
        ("AGENTS.md", True),
        ("docs/AGENTS.md", True),
        ("CLAUDE.md", True),
        (".cursor/rules.md", True),
        (".idea/workspace.xml", True),
        ("src/app.iml", True),
        ("src/app.py", False),
        ("docs/README.md", False),
        ("openspecs/readme.md", False),
        (".gitwarden.toml", False),
    ],
)
def test_is_builtin_excluded(path: str, excluded: bool) -> None:
    assert is_builtin_excluded(path) is excluded


def test_generate_allow_candidates_filters_builtin_exclusions() -> None:
    tracked = [
        "README.md",
        "src/app.py",
        "openspec/plan.md",
        "AGENTS.md",
        "CLAUDE.md",
        ".cursor/rules",
        ".idea/workspace.xml",
        "tool.iml",
        "src/app.py",
    ]
    candidates, excluded = generate_allow_candidates(tracked)
    assert candidates == [".gitwarden.toml", "README.md", "src/app.py"]
    assert excluded == [
        ".cursor/rules",
        ".idea/workspace.xml",
        "AGENTS.md",
        "CLAUDE.md",
        "openspec/plan.md",
        "tool.iml",
    ]


def test_generate_allow_candidates_does_not_duplicate_config() -> None:
    candidates, excluded = generate_allow_candidates([".gitwarden.toml", "README.md"])
    assert candidates == [".gitwarden.toml", "README.md"]
    assert excluded == []


def test_render_config_roundtrips_through_parser() -> None:
    weird_path = 'docs/quote"name.md'
    content = render_config("my-project", ["README.md", weird_path])
    parsed = tomllib.loads(content)
    config = parse_config(parsed)
    assert config.project.name == "my-project"
    assert config.paths.allow == ("README.md", weird_path)
    assert config.privacy.block_identifiers is True
    assert config.privacy.block_emails is True
    assert config.privacy.block_local_paths is True
    assert config.secrets.builtin is True
    assert config.secrets.gitleaks == "auto"
    assert config.checks.pre_push == ()
    assert config.ai.template == "public-boundary"
    assert config.ai.prompt_file == ""
    assert config.ai.extra_instructions == ""


def test_init_local_creates_config_template_and_hooks(tmp_path: Path) -> None:
    repo = _make_repo(
        tmp_path,
        tracked={
            "README.md": "# demo\n",
            "AGENTS.md": "internal\n",
            "openspec/plan.md": "plan\n",
        },
    )
    messages: list[str] = []
    result = init_repository(repo, local=True, assume_yes=True, echo=messages.append)

    assert result.created_config is True
    assert result.config_path == repo / CONFIG_FILENAME
    assert result.allow == (".gitwarden.toml", "README.md")
    assert result.excluded_tracked == ("AGENTS.md", "openspec/plan.md")
    config = load_config(result.config_path)
    assert config.paths.allow == (".gitwarden.toml", "README.md")
    assert result.identifiers_created is True
    identifiers_path = Path.home() / ".config" / "gitwarden" / "identifiers.txt"
    assert result.identifiers_file == identifiers_path
    assert identifiers_path.is_file()
    assert "# GitWarden personal identifiers" in identifiers_path.read_text(encoding="utf-8")

    assert result.hook_result.mode == "local"
    assert result.hook_result.hooks_dir == repo.resolve() / ".git" / "hooks"
    for hook_name in ("pre-commit", "pre-push"):
        hook_file = result.hook_result.hooks_dir / hook_name
        assert hook_file.is_file()
        assert hooks.is_managed_hook(hook_file)
    assert hooks.global_hooks_path() is None
    assert (
        "core.hooksPath"
        not in subprocess.run(
            ["git", "config", "--global", "--list"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=False,
        ).stdout
    )
    assert hooks.launcher_problem() is None
    assert result.messages


def test_init_cancelled_by_user_writes_nothing(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, tracked={"README.md": "# demo\n"})
    with pytest.raises(InitError, match="cancelled"):
        init_repository(
            repo,
            local=True,
            confirm=lambda _prompt: False,
            echo=lambda _line: None,
        )
    assert not (repo / CONFIG_FILENAME).exists()
    assert not locations.launcher_path().exists()
    assert not (Path.home() / ".config" / "gitwarden" / "identifiers.txt").exists()


def test_init_keeps_existing_config(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    custom = (
        "[paths]\n"
        'allow = ["README.md"]\n\n'
        "[privacy]\n"
        "block_identifiers = false\n"
        'identifiers_file = "~/custom-identifiers.txt"\n'
    )
    (repo / CONFIG_FILENAME).write_text(custom, encoding="utf-8")
    result = init_repository(repo, local=True, assume_yes=True, echo=lambda _line: None)
    assert result.created_config is False
    assert (repo / CONFIG_FILENAME).read_text(encoding="utf-8") == custom
    assert result.identifiers_file == (Path.home() / "custom-identifiers.txt").resolve()
    assert result.identifiers_file.is_file()


def test_init_backs_up_existing_local_hook(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    hooks_dir = repo / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    original_hook = hooks_dir / "pre-commit"
    original_content = "#!/bin/sh\necho original-hook\n"
    original_hook.write_text(original_content, encoding="utf-8")
    result = init_repository(repo, local=True, assume_yes=True, echo=lambda _line: None)
    backup = hooks_dir / "pre-commit.gitwarden-orig"
    assert backup.is_file()
    assert backup.read_text(encoding="utf-8") == original_content
    content = original_hook.read_text(encoding="utf-8")
    assert hooks.MANAGED_MARKER in content
    assert backup.as_posix() in content
    assert result.hook_result.mode == "local"


def test_init_reports_excluded_tracked_files(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, tracked={"README.md": "ok\n", "AGENTS.md": "agent\n"})
    echoed: list[str] = []
    init_repository(
        repo,
        local=True,
        assume_yes=False,
        confirm=lambda _prompt: True,
        echo=echoed.append,
    )
    joined = "\n".join(echoed)
    assert "AGENTS.md" in joined
    assert "built-in exclusion list" in joined
    assert "README.md" in joined


def test_cli_init_local_yes_in_temp_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gitwarden.cli import EXIT_OK, main

    repo = _make_repo(tmp_path, tracked={"README.md": "ok\n"})
    monkeypatch.chdir(repo)
    assert main(["init", "--local", "--yes"]) == EXIT_OK
    assert (repo / CONFIG_FILENAME).is_file()
    assert hooks.inspect_install(repo).mode == "local"


def test_cli_init_outside_repo_returns_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from gitwarden.cli import EXIT_USAGE, main

    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(outside)
    assert main(["init", "--yes"]) == EXIT_USAGE
    assert "not inside a Git repository" in capsys.readouterr().err


def test_cli_init_yes_flag_defaults_false() -> None:
    from gitwarden.cli import build_parser

    args = build_parser().parse_args(["init"])
    assert args.yes is False
    assert args.local is False


def test_init_python_executable_is_written_to_launcher(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    result = init_repository(repo, local=True, assume_yes=True, echo=lambda _line: None)
    assert (
        hooks.parse_launcher_python(result.hook_result.launcher) == Path(sys.executable).as_posix()
    )
