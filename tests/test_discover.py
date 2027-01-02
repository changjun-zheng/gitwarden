"""Tests for repository discovery and policy classification."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from gitwarden import discover, hooks, policy
from gitwarden.cli import EXIT_OK, EXIT_USAGE, main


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


def _make_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q", "-b", "main")
    _git(path, "config", "user.name", "dev")
    _git(path, "config", "user.email", "dev" + "@" + "example.invalid")
    return path


def _write_user_policy(level: str) -> None:
    path = Path.home() / ".config" / "gitwarden" / "policy.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'[guard]\nlevel = "{level}"\n', encoding="utf-8")


def _write_repo_config(repo: Path, level: str) -> None:
    (repo / ".gitwarden.toml").write_text(
        "[project]\n"
        'name = "demo"\n'
        'visibility = "public"\n'
        "[guard]\n"
        f'level = "{level}"\n'
        "[paths]\n"
        'allow = ["README.md"]\n',
        encoding="utf-8",
    )


def test_discover_finds_repos_skips_heavy_dirs_and_respects_depth(tmp_path: Path) -> None:
    root = tmp_path / "home"
    alpha = _make_repo(root / "alpha")
    beta = _make_repo(root / "group" / "beta")
    gamma = _make_repo(root / "group" / "deep" / "gamma")
    skipped_node = _make_repo(root / "node_modules" / "pkg")
    skipped_venv = _make_repo(root / ".venv" / "lib")
    (root / "plain").mkdir(parents=True)

    report = discover.scan_repositories(root)
    found = {item.path.resolve() for item in report.repositories}
    assert alpha.resolve() in found
    assert beta.resolve() in found
    assert gamma.resolve() in found
    assert skipped_node.resolve() not in found
    assert skipped_venv.resolve() not in found

    shallow = discover.scan_repositories(root, max_depth=2)
    found_shallow = {item.path.resolve() for item in shallow.repositories}
    assert alpha.resolve() in found_shallow
    assert beta.resolve() in found_shallow
    assert gamma.resolve() not in found_shallow

    with pytest.raises(discover.DiscoverError, match="max-depth"):
        discover.scan_repositories(root, max_depth=-1)
    with pytest.raises(discover.DiscoverError, match="not a directory"):
        discover.scan_repositories(root / "missing")


def test_discover_does_not_follow_symlinked_directories(tmp_path: Path) -> None:
    root = tmp_path / "home"
    root.mkdir()
    outside = _make_repo(tmp_path / "outside")
    link = root / "linked"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not available on this platform")
    report = discover.scan_repositories(root)
    assert all(item.path.resolve() != outside.resolve() for item in report.repositories)


def test_discover_classifies_levels_hooks_and_invalid_config(tmp_path: Path) -> None:
    _write_user_policy("standard")
    root = tmp_path / "home"
    root.mkdir()

    _make_repo(root / "uncovered")

    configured = _make_repo(root / "configured")
    _write_repo_config(configured, "advisory")
    hooks.install_hooks(configured, local=True, python_executable=sys.executable)

    overridden = _make_repo(root / "overridden")
    policy.set_repo_level(overridden, "off", "test override")

    invalid = _make_repo(root / "invalid")
    (invalid / ".gitwarden.toml").write_text("[paths]\nallow = [\n", encoding="utf-8")

    local_hook_override = _make_repo(root / "custom-hooks")
    _git(local_hook_override, "config", "--local", "core.hooksPath", "scripts/git-hooks")

    report = discover.scan_repositories(root)
    by_name = {item.path.name: item for item in report.repositories}

    assert report.global_default == "standard"
    assert report.global_policy_error is None

    item = by_name["uncovered"]
    assert item.policy_level == "standard"
    assert item.policy_source == policy.SOURCE_USER_DEFAULT
    assert item.hooks_mode == "none"
    assert item.hooks_problem == "GitWarden hooks not installed"
    assert item.protected is False

    item = by_name["configured"]
    assert item.policy_level == "advisory"
    assert item.policy_source == policy.SOURCE_REPOSITORY_CONFIG
    assert item.hooks_mode == "local"
    assert item.hooks_problem is None
    assert item.protected is True

    item = by_name["overridden"]
    assert item.policy_level == "off"
    assert item.policy_source == policy.SOURCE_LOCAL_OVERRIDE
    assert item.protected is False

    item = by_name["invalid"]
    assert item.policy_level == "invalid"
    assert item.config_present is True
    assert item.config_valid is False
    assert item.config_error
    assert item.protected is False

    item = by_name["custom-hooks"]
    assert item.policy_level == "standard"
    assert item.hooks_mode == "none"
    assert item.hooks_problem
    assert "scripts/git-hooks" in item.hooks_problem
    assert item.protected is False


def test_discover_report_format_json_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_user_policy("standard")
    root = tmp_path / "home"
    root.mkdir()
    _make_repo(root / "demo")

    report = discover.scan_repositories(root)
    text = discover.format_report(report)
    assert "GitWarden discover" in text
    assert "Global default: standard" in text
    assert "Found 1 repository" in text
    assert "demo" in text
    assert "standard (user default)" in text

    data = report.to_dict()
    assert data["schema_version"] == 1
    assert data["command"] == "discover"
    assert data["global_default"] == "standard"
    assert len(data["repositories"]) == 1
    assert data["summary"]["total"] == 1
    assert data["summary"]["levels"]["standard"] == 1

    assert main(["discover", str(root), "--json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["command"] == "discover"
    assert payload["repositories"][0]["path"].endswith("demo")

    assert main(["discover", str(root)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "GitWarden discover" in out

    assert main(["discover", str(tmp_path / "missing")]) == EXIT_USAGE
    assert "not a directory" in capsys.readouterr().err


def test_discover_reports_invalid_global_policy(tmp_path: Path) -> None:
    policy_path = Path.home() / ".config" / "gitwarden" / "policy.toml"
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    policy_path.write_text("not toml ===\n", encoding="utf-8")
    root = tmp_path / "home"
    root.mkdir()
    repo = _make_repo(root / "demo")

    report = discover.scan_repositories(root)
    assert report.global_default is None
    assert report.global_policy_error
    item = report.repositories[0]
    assert item.path.resolve() == repo.resolve()
    assert item.policy_level == "invalid"
    assert item.protected is False
