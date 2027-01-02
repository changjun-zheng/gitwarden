"""Discover local Git repositories and report their GitWarden coverage."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gitwarden import git, hooks, policy
from gitwarden.config import CONFIG_FILENAME, POLICY_LEVELS, ConfigError, load_repo_config

DEFAULT_MAX_DEPTH = 6
SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".cache",
        ".npm",
        ".pnpm-store",
        ".yarn",
        ".cargo",
        ".rustup",
        "appdata",
        "library",
        "applications",
        ".trash",
        "site-packages",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)


class DiscoverError(Exception):
    """Raised when a discovery request has invalid inputs."""


@dataclass(frozen=True)
class RepositoryInfo:
    """Policy and hook coverage for one discovered repository."""

    path: Path
    policy_level: str
    policy_source: str
    config_present: bool
    config_valid: bool
    config_error: str | None
    hooks_mode: str
    hooks_problem: str | None
    protected: bool

    def to_dict(self) -> dict[str, Any]:
        """Convert the record to a JSON-serializable dictionary."""
        return {
            "path": str(self.path),
            "policy_level": self.policy_level,
            "policy_source": self.policy_source,
            "config_present": self.config_present,
            "config_valid": self.config_valid,
            "config_error": self.config_error,
            "hooks_mode": self.hooks_mode,
            "hooks_problem": self.hooks_problem,
            "protected": self.protected,
        }


@dataclass(frozen=True)
class DiscoveryReport:
    """Result of scanning a directory tree for Git repositories."""

    root: Path
    global_default: str | None
    global_policy_error: str | None
    repositories: tuple[RepositoryInfo, ...]
    warnings: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        """Return aggregate counts for reporting."""
        levels = {level: 0 for level in POLICY_LEVELS}
        levels["invalid"] = 0
        levels["unprotected"] = 0
        protected = 0
        hooks_problems = 0
        for repo in self.repositories:
            if repo.policy_level in levels:
                levels[repo.policy_level] += 1
            if repo.protected:
                protected += 1
            if repo.hooks_problem is not None:
                hooks_problems += 1
        return {
            "total": len(self.repositories),
            "protected": protected,
            "levels": levels,
            "hooks_problems": hooks_problems,
        }

    def to_dict(self) -> dict[str, Any]:
        """Convert the report to the stable JSON schema used by ``--json``."""
        return {
            "schema_version": 1,
            "command": "discover",
            "root": str(self.root),
            "global_default": self.global_default,
            "global_policy_error": self.global_policy_error,
            "repositories": [repo.to_dict() for repo in self.repositories],
            "warnings": list(self.warnings),
            "summary": self.summary(),
        }


def _inspect_repo(repo: Path) -> RepositoryInfo:
    config_present = (repo / CONFIG_FILENAME).is_file()
    repo_config = None
    config_valid = True
    config_error: str | None = None
    if config_present:
        try:
            repo_config = load_repo_config(repo)
        except ConfigError as exc:
            config_valid = False
            config_error = str(exc)

    policy_level = "unprotected"
    policy_source = policy.SOURCE_NONE
    if config_present and not config_valid:
        policy_level = "invalid"
        policy_source = policy.SOURCE_REPOSITORY_CONFIG
    else:
        try:
            effective = policy.resolve_policy(repo, repo_config)
        except ConfigError as exc:
            policy_level = "invalid"
            policy_source = "user policy"
            config_error = config_error or str(exc)
        else:
            if effective is not None:
                policy_level = effective.level
                policy_source = effective.source
                if effective.level == "strict" and repo_config is None:
                    policy_level = "invalid"
                    config_error = (
                        f"strict requires a repository {CONFIG_FILENAME} — run 'gitwarden init'"
                    )

    hooks_mode = "none"
    hooks_problem: str | None = None
    try:
        install = hooks.inspect_install(repo)
        if install.mode != "none" and install.hooks_dir is not None:
            hooks_mode = install.mode
            problems: list[str] = []
            if install.missing_hooks:
                problems.append(f"missing hook(s): {', '.join(install.missing_hooks)}")
            if install.launcher_problem:
                problems.append(install.launcher_problem)
            hooks_problem = "; ".join(problems) or None
        else:
            local_path = hooks.repo_local_hooks_path(repo)
            if local_path:
                hooks_problem = f"local core.hooksPath overrides global hooks: {local_path}"
            else:
                hooks_problem = "GitWarden hooks not installed"
    except (git.GitError, OSError) as exc:
        hooks_problem = f"cannot inspect GitWarden hooks: {exc}"

    protected = (
        hooks_mode in {"global", "local"}
        and hooks_problem is None
        and policy_level in {"strict", "standard", "advisory"}
    )
    return RepositoryInfo(
        path=repo,
        policy_level=policy_level,
        policy_source=policy_source,
        config_present=config_present,
        config_valid=config_valid,
        config_error=config_error,
        hooks_mode=hooks_mode,
        hooks_problem=hooks_problem,
        protected=protected,
    )


def _find_repo_roots(root: Path, max_depth: int) -> tuple[list[Path], list[str]]:
    repos: list[Path] = []
    warnings: list[str] = []
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        try:
            with os.scandir(current) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name.lower())
        except OSError as exc:
            reason = exc.strerror or str(exc)
            warnings.append(f"{current}: cannot scan ({reason})")
            continue
        if any(entry.name == ".git" for entry in entries):
            repos.append(current)
            continue
        if depth >= max_depth:
            continue
        children: list[Path] = []
        for entry in entries:
            if entry.name.lower() in SKIP_DIR_NAMES:
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    children.append(Path(entry.path))
            except OSError:
                continue
        for child in reversed(children):
            stack.append((child, depth + 1))
    repos.sort(key=lambda item: str(item).lower())
    return repos, warnings


def scan_repositories(root: Path, *, max_depth: int = DEFAULT_MAX_DEPTH) -> DiscoveryReport:
    """Scan a directory tree for Git repositories without modifying anything.

    Heavy directories (dependency, cache, and application-data folders) are
    skipped, symlinked directories are not followed, and detected repositories
    are not descended into further.

    Args:
        root: Directory to scan, typically the user's home directory.
        max_depth: Maximum directory depth below ``root`` (must be >= 0).

    Returns:
        A report with per-repository policy and hook coverage.

    Raises:
        DiscoverError: If ``root`` is not a directory or ``max_depth`` is negative.
    """
    if max_depth < 0:
        raise DiscoverError("max-depth must be >= 0")
    root_path = Path(root).expanduser()
    if not root_path.is_dir():
        raise DiscoverError(f"not a directory: {root_path}")
    root_path = root_path.resolve()

    try:
        global_default: str | None = policy.load_global_default_level()
        global_policy_error: str | None = None
    except ConfigError as exc:
        global_default = None
        global_policy_error = str(exc)

    repo_roots, warnings = _find_repo_roots(root_path, max_depth)
    repositories = tuple(_inspect_repo(repo) for repo in repo_roots)
    return DiscoveryReport(
        root=root_path,
        global_default=global_default,
        global_policy_error=global_policy_error,
        repositories=repositories,
        warnings=tuple(warnings),
    )


def format_report(report: DiscoveryReport) -> str:
    """Format a discovery report for human-readable CLI output."""
    count = len(report.repositories)
    noun = "repository" if count == 1 else "repositories"
    lines = [
        f"GitWarden discover (root: {report.root})",
        f"Global default: {report.global_default or 'none'}",
    ]
    if report.global_policy_error:
        lines.append(f"Global policy error: {report.global_policy_error}")
    lines.append(f"Found {count} {noun}:")
    for item in report.repositories:
        config_state = "present" if item.config_present else "missing"
        if item.config_present and not item.config_valid:
            config_state = "invalid"
        hooks_state = item.hooks_mode
        if item.hooks_problem is not None:
            hooks_state = f"{item.hooks_mode}; {item.hooks_problem}"
        lines.append(
            f"  {item.path} — level={item.policy_level} ({item.policy_source}); "
            f"hooks={hooks_state}; config={config_state}"
        )
    summary = report.summary()
    level_bits = ", ".join(f"{level}={count}" for level, count in summary["levels"].items())
    lines.append(
        f"Summary: {summary['total']} {noun}; {summary['protected']} protected; "
        f"{level_bits}; hooks problems={summary['hooks_problems']}"
    )
    for warning in report.warnings:
        lines.append(f"Warning: {warning}")
    return "\n".join(lines)
