"""Tests for hook installation, chaining scripts, and uninstallation."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from gitwarden import hooks, locations


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert _git(repo, "init", "-b", "main").returncode == 0
    assert _git(repo, "config", "user.name", "Test User").returncode == 0
    assert _git(repo, "config", "user.email", "test" + "@" + "example.invalid").returncode == 0
    return repo


def _set_global_hooks_path(value: str) -> None:
    completed = subprocess.run(
        ["git", "config", "--global", "core.hooksPath", value], capture_output=True, text=True
    )
    assert completed.returncode == 0, completed.stderr


def test_shell_quote_escapes_single_quotes() -> None:
    assert hooks.shell_quote("plain") == "'plain'"
    assert hooks.shell_quote("it's") == "'it'\"'\"'s'"


def test_launcher_roundtrip_and_validation(tmp_path: Path) -> None:
    launcher_path = locations.launcher_path()
    assert hooks.launcher_problem(launcher_path) is not None
    assert "missing" in (hooks.launcher_problem(launcher_path) or "")

    launcher_path.parent.mkdir(parents=True)
    launcher_path.write_text("not a launcher\n", encoding="utf-8")
    assert "invalid" in (hooks.launcher_problem(launcher_path) or "")

    missing_python = tmp_path / "missing-python"
    launcher_path.write_text(hooks.render_launcher(str(missing_python)), encoding="utf-8")
    assert "not found" in (hooks.launcher_problem(launcher_path) or "")

    written = hooks.install_launcher()
    assert written == launcher_path
    parsed = hooks.parse_launcher_python(launcher_path)
    assert parsed is not None
    assert Path(parsed).resolve() == Path(sys.executable).resolve()
    assert hooks.launcher_problem(launcher_path) is None


def test_render_hook_script_chains_before_launcher(tmp_path: Path) -> None:
    static_hook = tmp_path / "old" / "pre-commit"
    launcher = tmp_path / "launcher"
    script = hooks.render_hook_script(
        "pre-commit",
        launcher=launcher,
        chain_static_hooks=[static_hook],
        chain_repo_local=True,
    )
    assert hooks.MANAGED_MARKER in script
    static_index = script.index(static_hook.as_posix())
    repo_index = script.index("hooks/pre-commit")
    launcher_index = script.index('exec "$LAUNCHER" pre-commit')
    assert static_index < repo_index < launcher_index


def test_install_global_records_previous_hooks_path(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    old_hooks_dir = tmp_path / "old-hooks"
    old_hooks_dir.mkdir()
    old_pre_commit = old_hooks_dir / "pre-commit"
    old_pre_commit.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    _set_global_hooks_path(old_hooks_dir.as_posix())

    result = hooks.install_hooks(repo)
    assert result.mode == "global"
    assert result.hooks_dir == locations.hooks_dir()
    assert hooks.global_hooks_path() == locations.hooks_dir().as_posix()
    state = json.loads(locations.state_path().read_text(encoding="utf-8"))
    assert state["mode"] == "global"
    assert state["previous_hooks_path"] == old_hooks_dir.as_posix()
    for hook_name in ("pre-commit", "pre-push"):
        script = (result.hooks_dir / hook_name).read_text(encoding="utf-8")
        assert hooks.MANAGED_MARKER in script
        assert old_hooks_dir.as_posix() in script
        assert "repo_git_dir=$(git rev-parse --git-common-dir" in script
    assert old_pre_commit.read_text(encoding="utf-8") == "#!/bin/sh\nexit 0\n"

    again = hooks.install_hooks(repo)
    assert again.mode == "global"
    state_again = json.loads(locations.state_path().read_text(encoding="utf-8"))
    assert state_again["previous_hooks_path"] == old_hooks_dir.as_posix()


def test_uninstall_global_restores_previous_hooks_path(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    old_hooks_dir = tmp_path / "old-hooks"
    old_hooks_dir.mkdir()
    old_hook = old_hooks_dir / "pre-commit"
    original = "#!/bin/sh\necho old\n"
    old_hook.write_text(original, encoding="utf-8")
    _set_global_hooks_path(old_hooks_dir.as_posix())
    hooks.install_hooks(repo)

    result = hooks.uninstall_hooks(repo)
    assert result.mode == "global"
    assert result.restored_hooks_path == old_hooks_dir.as_posix()
    assert hooks.global_hooks_path() == old_hooks_dir.as_posix()
    assert not locations.launcher_path().exists()
    assert not locations.state_path().exists()
    assert old_hook.read_text(encoding="utf-8") == original


def test_uninstall_global_unsets_when_no_previous_path(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    assert hooks.global_hooks_path() is None
    hooks.install_hooks(repo)
    result = hooks.uninstall_hooks(repo)
    assert result.restored_hooks_path is None
    assert hooks.global_hooks_path() is None


def test_install_local_does_not_touch_global_config(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    custom_global = tmp_path / "custom-global"
    custom_global.mkdir()
    _set_global_hooks_path(custom_global.as_posix())
    local_hooks_dir = repo / ".git" / "hooks"
    local_hooks_dir.mkdir(parents=True, exist_ok=True)
    original_hook = local_hooks_dir / "pre-commit"
    original_content = "#!/bin/sh\necho original\n"
    original_hook.write_text(original_content, encoding="utf-8")

    result = hooks.install_hooks(repo, local=True)
    assert result.mode == "local"
    assert hooks.global_hooks_path() == custom_global.as_posix()
    backup = local_hooks_dir / "pre-commit.gitwarden-orig"
    assert backup.read_text(encoding="utf-8") == original_content
    script = original_hook.read_text(encoding="utf-8")
    assert hooks.MANAGED_MARKER in script
    assert backup.as_posix() in script
    local_setting = _git(repo, "config", "--local", "--get", "core.hooksPath")
    assert local_setting.returncode == 0
    assert Path(local_setting.stdout.strip()) == local_hooks_dir.resolve()

    uninstall = hooks.uninstall_hooks(repo)
    assert uninstall.mode == "local"
    assert original_hook.read_text(encoding="utf-8") == original_content
    assert not backup.exists()
    assert _git(repo, "config", "--local", "--get", "core.hooksPath").returncode != 0
    assert hooks.global_hooks_path() == custom_global.as_posix()


def test_install_global_replaces_local_install(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    hooks.install_hooks(repo, local=True)
    assert hooks.inspect_install(repo).mode == "local"
    result = hooks.install_hooks(repo)
    assert result.mode == "global"
    assert result.notes
    assert not (repo / ".git" / "gitwarden" / "local_state.json").exists()
    assert hooks.inspect_install(repo).mode == "global"


def test_inspect_install_modes(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    initial = hooks.inspect_install(repo)
    assert initial.mode == "none"
    assert initial.hooks_dir is None

    hooks.install_hooks(repo, local=True)
    local = hooks.inspect_install(repo)
    assert local.mode == "local"
    assert set(local.present_hooks) == {"pre-commit", "pre-push"}
    assert local.missing_hooks == ()
    assert local.launcher_problem is None

    hooks.uninstall_hooks(repo)
    hooks.install_hooks(repo)
    global_status = hooks.inspect_install(repo)
    assert global_status.mode == "global"
    assert set(global_status.present_hooks) == {"pre-commit", "pre-push"}
    assert global_status.missing_hooks == ()


def test_inspect_reports_missing_hook_file(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    hooks.install_hooks(repo, local=True)
    (repo / ".git" / "hooks" / "pre-push").unlink()
    status = hooks.inspect_install(repo)
    assert status.mode == "local"
    assert status.missing_hooks == ("pre-push",)


def test_uninstall_when_not_installed(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    result = hooks.uninstall_hooks(repo)
    assert result.mode == "none"
    assert result.removed_files == ()
