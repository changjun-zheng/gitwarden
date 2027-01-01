"""Tests for environment and installation diagnostics (``gitwarden doctor``)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from gitwarden import doctor, hooks
from gitwarden.config import parse_config
from gitwarden.doctor import (
    STATUS_FAIL,
    STATUS_INFO,
    STATUS_OK,
    STATUS_WARN,
    CheckResult,
    check_git,
    check_gitleaks,
    check_hooks,
    check_identifiers,
    check_launcher,
    check_python,
    check_shell,
    find_posix_shell,
    find_repo_root,
    format_result,
    run_doctor,
)


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point ``Path.home()`` at an empty temporary directory."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


def _completed(
    args: list[str], returncode: int = 0, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args, returncode, stdout=stdout, stderr=stderr)


def _by_name(results: list[CheckResult]) -> dict[str, CheckResult]:
    return {result.name: result for result in results}


def _stub_base_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        doctor, "check_python", lambda: CheckResult("python", STATUS_OK, "Python 3.13.0")
    )
    monkeypatch.setattr(
        doctor, "check_git", lambda: CheckResult("git", STATUS_OK, "git version test")
    )
    monkeypatch.setattr(
        doctor, "check_shell", lambda: CheckResult("shell", STATUS_OK, "POSIX shell: /bin/sh")
    )


def _write_project_files(
    isolated_home: Path, *, config_text: str = '[paths]\nallow = ["README.md"]\n'
) -> Path:
    repo = isolated_home.parent / "repo"
    repo.mkdir(exist_ok=True)
    (repo / ".gitwarden.toml").write_text(config_text, encoding="utf-8")
    base = isolated_home / ".config" / "gitwarden"
    base.mkdir(parents=True, exist_ok=True)
    (base / "identifiers.txt").write_text("Alice Secretname\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    hooks.install_hooks(repo, local=True, python_executable=sys.executable)
    return repo


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (STATUS_OK, False),
        (STATUS_WARN, False),
        (STATUS_INFO, False),
        (STATUS_FAIL, True),
    ],
)
def test_check_result_failed_property(status: str, expected: bool) -> None:
    assert CheckResult("sample", status, "detail").failed is expected


def test_format_result() -> None:
    assert format_result(CheckResult("git", STATUS_OK, "git version 2.56.1")) == (
        "[OK] git: git version 2.56.1"
    )


def test_check_python_reports_ok_for_supported_interpreter() -> None:
    result = check_python()
    assert result.status == STATUS_OK
    assert result.detail.startswith("Python ")


def test_check_python_fails_on_old_interpreter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "version_info", (3, 10, 12))
    result = check_python()
    assert result.status == STATUS_FAIL
    assert "3.11+" in result.detail


def test_check_git_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    result = check_git()
    assert result.status == STATUS_FAIL
    assert "not found" in result.detail


def test_check_git_reports_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: "git")
    monkeypatch.setattr(
        doctor,
        "_run_command",
        lambda args, cwd=None: _completed(args, stdout="git version 2.56.1\n"),
    )
    result = check_git()
    assert result.status == STATUS_OK
    assert result.detail == "git version 2.56.1"


def test_check_git_unrunnable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: "/usr/bin/git")
    monkeypatch.setattr(doctor, "_run_command", lambda args, cwd=None: None)
    result = check_git()
    assert result.status == STATUS_FAIL
    assert "failed to run" in result.detail


def test_find_posix_shell_uses_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        doctor.shutil, "which", lambda name: "/usr/bin/sh" if name == "sh" else None
    )
    assert find_posix_shell() == "/usr/bin/sh"


def test_find_posix_shell_returns_none_outside_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.sys, "platform", "linux")
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    assert find_posix_shell() is None


def test_find_posix_shell_finds_git_bash_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "Git"
    (root / "cmd").mkdir(parents=True)
    (root / "bin").mkdir()
    git_exe = root / "cmd" / "git.exe"
    git_exe.write_text("", encoding="utf-8")
    sh_exe = root / "bin" / "sh.exe"
    sh_exe.write_text("", encoding="utf-8")
    monkeypatch.setattr(doctor.sys, "platform", "win32")
    monkeypatch.setattr(
        doctor.shutil, "which", lambda name: str(git_exe) if name == "git" else None
    )
    assert find_posix_shell() == str(sh_exe)


def test_find_posix_shell_none_on_windows_without_git(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.sys, "platform", "win32")
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    assert find_posix_shell() is None


def test_check_shell_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.sys, "platform", "linux")
    monkeypatch.setattr(
        doctor.shutil, "which", lambda name: "/usr/bin/sh" if name == "sh" else None
    )
    result = check_shell()
    assert result.status == STATUS_OK
    assert "/usr/bin/sh" in result.detail


def test_check_shell_missing_explains_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.sys, "platform", "win32")
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    result = check_shell()
    assert result.status == STATUS_FAIL
    assert "Git Bash" in result.detail


def test_check_gitleaks_missing_is_info_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    result = check_gitleaks(required=False)
    assert result.status == STATUS_INFO
    assert "optional" in result.detail


def test_check_gitleaks_missing_is_fail_when_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    result = check_gitleaks(required=True)
    assert result.status == STATUS_FAIL
    assert "required" in result.detail


def test_check_gitleaks_reports_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: "gitleaks")
    monkeypatch.setattr(
        doctor, "_run_command", lambda args, cwd=None: _completed(args, stdout="8.30.1\n")
    )
    result = check_gitleaks(required=False)
    assert result.status == STATUS_OK
    assert "8.30.1" in result.detail


def test_check_identifiers_ok(isolated_home: Path) -> None:
    path = isolated_home / ".config" / "gitwarden" / "identifiers.txt"
    path.parent.mkdir(parents=True)
    path.write_text("# comment\n\nAlice Secretname\nBob\n", encoding="utf-8")
    result = check_identifiers(parse_config({"paths": {"allow": ["README.md"]}}))
    assert result.status == STATUS_OK
    assert "2 identifier" in result.detail


def test_check_identifiers_missing_fails(isolated_home: Path) -> None:
    result = check_identifiers(parse_config({"paths": {"allow": ["README.md"]}}))
    assert result.status == STATUS_FAIL
    assert "missing" in result.detail


def test_check_identifiers_empty_template_warns(isolated_home: Path) -> None:
    path = isolated_home / ".config" / "gitwarden" / "identifiers.txt"
    path.parent.mkdir(parents=True)
    path.write_text("# add identifiers here\n", encoding="utf-8")
    result = check_identifiers(parse_config({"paths": {"allow": ["README.md"]}}))
    assert result.status == STATUS_WARN
    assert "no entries" in result.detail


def test_check_identifiers_disabled_is_info(isolated_home: Path) -> None:
    config = parse_config(
        {"paths": {"allow": ["README.md"]}, "privacy": {"block_identifiers": False}}
    )
    result = check_identifiers(config)
    assert result.status == STATUS_INFO
    assert "disabled" in result.detail


def test_check_launcher_missing_fails(isolated_home: Path) -> None:
    result = check_launcher()
    assert result.status == STATUS_FAIL
    assert "missing" in result.detail


def test_check_launcher_present_ok(isolated_home: Path) -> None:
    launcher = isolated_home / ".config" / "gitwarden" / "launcher"
    launcher.parent.mkdir(parents=True)
    launcher.write_text(hooks.render_launcher(sys.executable), encoding="utf-8")
    result = check_launcher()
    assert result.status == STATUS_OK


def test_check_launcher_invalid_content_fails(isolated_home: Path) -> None:
    launcher = isolated_home / ".config" / "gitwarden" / "launcher"
    launcher.parent.mkdir(parents=True)
    launcher.write_text("#!/bin/sh\n", encoding="utf-8")
    result = check_launcher()
    assert result.status == STATUS_FAIL
    assert "invalid" in result.detail


def test_check_launcher_missing_interpreter_fails(isolated_home: Path) -> None:
    launcher = isolated_home / ".config" / "gitwarden" / "launcher"
    launcher.parent.mkdir(parents=True)
    launcher.write_text(hooks.render_launcher("/nonexistent/python-gitwarden"), encoding="utf-8")
    result = check_launcher()
    assert result.status == STATUS_FAIL
    assert "interpreter not found" in result.detail


def test_check_hooks_missing_fails(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    result = check_hooks(repo)
    assert result.status == STATUS_FAIL
    assert "not installed" in result.detail


def test_check_hooks_missing_file_fails(isolated_home: Path, tmp_path: Path) -> None:
    repo = _write_project_files(isolated_home)
    (repo / ".git" / "hooks" / "pre-commit").unlink()
    result = check_hooks(repo)
    assert result.status == STATUS_FAIL
    assert "pre-commit" in result.detail


def test_check_hooks_installed_ok(isolated_home: Path) -> None:
    repo = _write_project_files(isolated_home)
    result = check_hooks(repo)
    assert result.status == STATUS_OK
    assert "local hooks installed" in result.detail


def test_find_repo_root_parses_git_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        doctor, "_run_command", lambda args, cwd=None: _completed(args, stdout=f"{tmp_path}\n")
    )
    assert find_repo_root() == tmp_path


def test_find_repo_root_returns_none_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        doctor, "_run_command", lambda args, cwd=None: _completed(args, returncode=128)
    )
    assert find_repo_root() is None


def test_find_repo_root_returns_none_when_git_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor, "_run_command", lambda args, cwd=None: None)
    assert find_repo_root() is None


def test_find_repo_root_in_real_git_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    root = find_repo_root(repo)
    assert root is not None
    assert root.resolve() == repo.resolve()


def test_run_doctor_outside_repo(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_base_checks(monkeypatch)
    monkeypatch.setattr(doctor, "find_repo_root", lambda cwd=None: None)
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    results = _by_name(run_doctor())
    assert results["repository"].status == STATUS_INFO
    assert "not inside" in results["repository"].detail
    assert results["gitleaks"].status == STATUS_INFO
    assert "config" not in results
    assert not any(result.failed for result in results.values())


def test_run_doctor_uninitialized_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_base_checks(monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(doctor, "find_repo_root", lambda cwd=None: repo)
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    results = _by_name(run_doctor())
    assert results["repository"].status == STATUS_OK
    assert results["config"].status == STATUS_INFO
    assert "not initialized" in results["config"].detail
    assert "identifiers" not in results
    assert "launcher" not in results


def test_run_doctor_invalid_config_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_base_checks(monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".gitwarden.toml").write_text("[paths]\nallow = []\n", encoding="utf-8")
    monkeypatch.setattr(doctor, "find_repo_root", lambda cwd=None: repo)
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    results = _by_name(run_doctor())
    assert results["config"].status == STATUS_FAIL
    assert "identifiers" not in results
    assert "launcher" not in results
    assert any(result.failed for result in results.values())


def test_run_doctor_valid_config_reports_all_checks(
    isolated_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_base_checks(monkeypatch)
    repo = _write_project_files(isolated_home)
    monkeypatch.setattr(doctor, "find_repo_root", lambda cwd=None: repo)
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    results = _by_name(run_doctor())
    assert results["config"].status == STATUS_OK
    assert results["identifiers"].status == STATUS_OK
    assert results["launcher"].status == STATUS_OK
    assert results["gitleaks"].status == STATUS_INFO
    assert not any(result.failed for result in results.values())


def test_run_doctor_missing_identifiers_fails(
    isolated_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_base_checks(monkeypatch)
    repo = _write_project_files(isolated_home)
    (isolated_home / ".config" / "gitwarden" / "identifiers.txt").unlink()
    monkeypatch.setattr(doctor, "find_repo_root", lambda cwd=None: repo)
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    results = _by_name(run_doctor())
    assert results["identifiers"].status == STATUS_FAIL
    assert any(result.failed for result in results.values())


def test_run_doctor_requires_gitleaks_when_configured(
    isolated_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_base_checks(monkeypatch)
    repo = _write_project_files(
        isolated_home,
        config_text='[paths]\nallow = ["README.md"]\n\n[secrets]\ngitleaks = "required"\n',
    )
    monkeypatch.setattr(doctor, "find_repo_root", lambda cwd=None: repo)
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    results = _by_name(run_doctor())
    assert results["gitleaks"].status == STATUS_FAIL
    assert any(result.failed for result in results.values())
