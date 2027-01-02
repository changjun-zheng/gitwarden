"""Environment and installation diagnostics for ``gitwarden doctor``."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gitwarden import ai, hooks, locations, policy
from gitwarden import config as config_module

STATUS_OK = "OK"
STATUS_WARN = "WARN"
STATUS_FAIL = "FAIL"
STATUS_INFO = "INFO"
DOCTOR_SCHEMA_VERSION = 1

MIN_PYTHON = (3, 11)


@dataclass(frozen=True)
class CheckResult:
    """Outcome of a single diagnostic check."""

    name: str
    status: str
    detail: str

    @property
    def failed(self) -> bool:
        """Whether this result blocks GitWarden from running."""
        return self.status == STATUS_FAIL

    def to_dict(self) -> dict[str, Any]:
        """Convert the check result to a JSON-serializable dictionary."""
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "failed": self.failed,
        }


def report_to_dict(results: Sequence[CheckResult]) -> dict[str, Any]:
    """Build the stable JSON report emitted by ``gitwarden doctor --json``."""
    counts = {
        "ok": sum(result.status == STATUS_OK for result in results),
        "warn": sum(result.status == STATUS_WARN for result in results),
        "info": sum(result.status == STATUS_INFO for result in results),
        "fail": sum(result.status == STATUS_FAIL for result in results),
    }
    ok = counts["fail"] == 0
    return {
        "schema_version": DOCTOR_SCHEMA_VERSION,
        "command": "doctor",
        "ok": ok,
        "exit_code": 0 if ok else 1,
        "checks": [result.to_dict() for result in results],
        "summary": counts,
    }


def format_result(result: CheckResult) -> str:
    """Format a diagnostic result for terminal output."""
    return f"[{result.status}] {result.name}: {result.detail}"


def _run_command(
    args: list[str], cwd: Path | None = None
) -> subprocess.CompletedProcess[str] | None:
    """Run a subprocess, returning ``None`` when it cannot be started."""
    try:
        return subprocess.run(
            args,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError:
        return None


def find_repo_root(cwd: Path | None = None) -> Path | None:
    """Return the current Git repository root, or ``None`` outside a repository."""
    result = _run_command(["git", "rev-parse", "--show-toplevel"], cwd=cwd)
    if result is None or result.returncode != 0:
        return None
    path_text = result.stdout.strip()
    return Path(path_text) if path_text else None


def check_python() -> CheckResult:
    """Check that the running Python interpreter meets the minimum version."""
    version = ".".join(str(part) for part in sys.version_info[:3])
    if sys.version_info[:2] >= MIN_PYTHON:
        return CheckResult("python", STATUS_OK, f"Python {version}")
    required = ".".join(str(part) for part in MIN_PYTHON)
    return CheckResult("python", STATUS_FAIL, f"Python {version} found; {required}+ is required")


def check_git() -> CheckResult:
    """Check that ``git`` is available on ``PATH`` and runnable."""
    git_path = shutil.which("git")
    if git_path is None:
        return CheckResult("git", STATUS_FAIL, "git not found on PATH")
    result = _run_command([git_path, "--version"])
    if result is None or result.returncode != 0:
        return CheckResult("git", STATUS_FAIL, f"failed to run {git_path}")
    return CheckResult("git", STATUS_OK, result.stdout.strip())


def find_posix_shell() -> str | None:
    """Locate a POSIX shell used to execute Git hook scripts.

    Returns:
        The path to ``sh`` (or ``sh.exe`` from Git for Windows), or ``None``.
    """
    found = shutil.which("sh")
    if found:
        return found
    if sys.platform != "win32":
        return None
    git_path = shutil.which("git")
    if git_path is None:
        return None
    git_exe = Path(git_path).resolve()
    root_candidates = [git_exe.parent.parent, git_exe.parent.parent.parent]
    relatives = (Path("bin") / "sh.exe", Path("usr") / "bin" / "sh.exe")
    for root in root_candidates:
        for relative in relatives:
            candidate = root / relative
            if candidate.is_file():
                return str(candidate)
    return None


def check_shell() -> CheckResult:
    """Check that a POSIX shell is available for running hook scripts."""
    shell = find_posix_shell()
    if shell:
        return CheckResult("shell", STATUS_OK, f"POSIX shell: {shell}")
    if sys.platform == "win32":
        return CheckResult(
            "shell", STATUS_FAIL, "POSIX shell not found; install Git for Windows (Git Bash)"
        )
    return CheckResult("shell", STATUS_FAIL, "POSIX shell (sh) not found on PATH")


def check_gitleaks(*, required: bool) -> CheckResult:
    """Report whether the optional gitleaks scanner is installed.

    Args:
        required: Whether the repository configuration requires gitleaks.
    """
    gitleaks_path = shutil.which("gitleaks")
    if gitleaks_path:
        result = _run_command([gitleaks_path, "version"])
        version = result.stdout.strip() if result is not None and result.returncode == 0 else None
        detail = f"gitleaks available ({version})" if version else "gitleaks available"
        return CheckResult("gitleaks", STATUS_OK, detail)
    if required:
        return CheckResult(
            "gitleaks", STATUS_FAIL, "gitleaks is required by config but not found on PATH"
        )
    return CheckResult(
        "gitleaks", STATUS_INFO, "gitleaks not found (optional; built-in patterns still active)"
    )


def check_identifiers(config: config_module.Config) -> CheckResult:
    """Check the privacy identifiers file referenced by the configuration."""
    if not config.privacy.block_identifiers:
        return CheckResult(
            "identifiers", STATUS_INFO, "disabled by config (privacy.block_identifiers = false)"
        )
    path = locations.expand(config.privacy.identifiers_file)
    if not path.is_file():
        return CheckResult(
            "identifiers", STATUS_FAIL, f"identifiers file missing: {path} (run gitwarden init)"
        )
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        return CheckResult(
            "identifiers", STATUS_FAIL, f"cannot read identifiers file {path}: {exc}"
        )
    entries = [
        line.strip()
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not entries:
        return CheckResult(
            "identifiers", STATUS_WARN, f"identifiers file has no entries yet: {path}"
        )
    return CheckResult("identifiers", STATUS_OK, f"{len(entries)} identifier(s) loaded from {path}")


def check_launcher() -> CheckResult:
    """Check that the global launcher script exists and points at a valid interpreter."""
    path = locations.launcher_path()
    problem = hooks.launcher_problem(path)
    if problem is not None:
        return CheckResult("launcher", STATUS_FAIL, problem)
    python_executable = hooks.parse_launcher_python(path)
    return CheckResult("launcher", STATUS_OK, f"launcher valid: {path} -> {python_executable}")


def check_hooks(repo_root: Path) -> CheckResult:
    """Check that GitWarden hooks are installed and present for the repository."""
    install = hooks.inspect_install(repo_root)
    if install.mode == "none" or install.hooks_dir is None:
        return CheckResult(
            "hooks",
            STATUS_FAIL,
            "GitWarden hooks are not installed for this repository (run gitwarden init)",
        )
    if install.missing_hooks:
        return CheckResult(
            "hooks",
            STATUS_FAIL,
            f"{install.mode} hook file(s) missing: {', '.join(install.missing_hooks)} "
            "(run gitwarden init)",
        )
    return CheckResult(
        "hooks",
        STATUS_OK,
        f"{install.mode} hooks installed: {', '.join(install.present_hooks)}",
    )


def check_policy(repo_root: Path, config: config_module.Config | None = None) -> CheckResult:
    """Check which enforcement level applies to the repository.

    Args:
        repo_root: Repository root.
        config: Validated repository configuration, if present.

    Returns:
        A diagnostic result describing the effective policy level and source.
    """
    try:
        if config is not None:
            effective = policy.resolve_policy(repo_root, config)
        else:
            guard = policy.resolve_guard(repo_root)
            effective = guard.effective if guard is not None else None
    except config_module.ConfigError as exc:
        return CheckResult("policy", STATUS_FAIL, f"invalid policy configuration: {exc}")
    if effective is None:
        return CheckResult(
            "policy",
            STATUS_INFO,
            "no policy applies (run gitwarden init or configure the user default policy)",
        )
    if effective.level == "off":
        return CheckResult(
            "policy",
            STATUS_INFO,
            f"level off ({effective.source}) — GitWarden checks are skipped",
        )
    return CheckResult(
        "policy",
        STATUS_OK,
        f"level {effective.level} ({effective.source})",
    )


def check_ai(config: config_module.Config, *, repo_root: Path | None = None) -> CheckResult:
    """Check optional AI review settings, prompt file, and API key availability.

    The check is local only; it does not make a network request or spend tokens.

    Args:
        config: Validated repository configuration.
        repo_root: Optional repository root used to validate ``ai.prompt_file``.

    Returns:
        A diagnostic result describing whether AI review is ready to run.
    """
    if not config.ai.enabled:
        return CheckResult(
            "ai",
            STATUS_INFO,
            "AI review disabled (configure [ai] in .gitwarden.toml to enable)",
        )
    try:
        settings = ai.resolve_settings(config.ai, require_key=False)
    except ai.AIError as exc:
        return CheckResult("ai", STATUS_FAIL, f"invalid AI review settings: {exc}")
    if config.ai.template not in ai.REVIEW_TEMPLATES:
        templates = ", ".join(ai.REVIEW_TEMPLATES)
        return CheckResult(
            "ai",
            STATUS_FAIL,
            f"invalid AI review settings: ai.template must be one of: {templates}",
        )
    if config.ai.prompt_file:
        try:
            ai.load_prompt_file(config.ai.prompt_file, repo_root=repo_root)
        except ai.AIError as exc:
            return CheckResult("ai", STATUS_FAIL, f"invalid AI prompt file: {exc}")
    extras: list[str] = []
    if config.ai.prompt_file:
        extras.append(f"prompt_file={config.ai.prompt_file}")
    if config.ai.extra_instructions:
        extras.append("extra_instructions=configured")
    extra_suffix = f", {', '.join(extras)}" if extras else ""
    context = (
        f"enabled ({settings.provider}, model={settings.model}, base_url={settings.base_url}, "
        f"mode={settings.mode}, template={config.ai.template}{extra_suffix}"
    )
    if not settings.api_key:
        status = STATUS_FAIL if config.ai.fail_closed else STATUS_WARN
        return CheckResult(
            "ai",
            status,
            f"{context}) but no API key found — "
            f"set {config.ai.api_key_env} or write the key to {locations.ai_key_path()}",
        )
    return CheckResult(
        "ai",
        STATUS_OK,
        f"{context}, key via {settings.key_source})",
    )


def run_doctor(cwd: Path | None = None) -> list[CheckResult]:
    """Run all environment and installation checks.

    Args:
        cwd: Optional working directory for repository discovery.

    Returns:
        Ordered check results. Any result with ``status == "FAIL"`` is blocking.
    """
    results = [check_python(), check_git(), check_shell()]
    repo_root = find_repo_root(cwd)
    if repo_root is None:
        results.append(CheckResult("repository", STATUS_INFO, "not inside a Git repository"))
        results.append(check_gitleaks(required=False))
        return results

    results.append(CheckResult("repository", STATUS_OK, str(repo_root)))
    config_path = repo_root / config_module.CONFIG_FILENAME
    if not config_path.is_file():
        results.append(
            CheckResult(
                "config",
                STATUS_INFO,
                f"{config_module.CONFIG_FILENAME} not found (repository is not initialized)",
            )
        )
        results.append(check_policy(repo_root))
        results.append(check_gitleaks(required=False))
        return results

    try:
        config = config_module.load_config(config_path)
    except config_module.ConfigError as exc:
        results.append(CheckResult("config", STATUS_FAIL, str(exc)))
        results.append(check_gitleaks(required=False))
        return results

    results.append(CheckResult("config", STATUS_OK, f"valid: {config_path}"))
    results.append(check_policy(repo_root, config))
    results.append(check_identifiers(config))
    results.append(check_ai(config, repo_root=repo_root))
    results.append(check_launcher())
    results.append(check_hooks(repo_root))
    results.append(check_gitleaks(required=config.secrets.gitleaks == "required"))
    return results
