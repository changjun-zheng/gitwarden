"""Protection status overview for a repository."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gitwarden import ai, bypass, hooks, locations, policy, privacy
from gitwarden.config import CONFIG_FILENAME, Config, ConfigError, load_config
from gitwarden.locations import expand

STATUS_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class StatusReport:
    """Observed protection status for one repository."""

    repo: Path
    config_present: bool
    config_valid: bool
    config_error: str | None
    install: hooks.InstallStatus
    identifiers_summary: str
    gitleaks_summary: str
    ai_summary: str
    bypass_count: int
    latest_bypass: dict[str, object] | None
    policy_summary: str
    level_changes_summary: str

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-serializable status report."""
        install = self.install
        return {
            "schema_version": STATUS_SCHEMA_VERSION,
            "command": "status",
            "repo": str(self.repo),
            "config": {
                "present": self.config_present,
                "valid": self.config_valid,
                "error": self.config_error,
            },
            "policy": {"summary": self.policy_summary},
            "level_changes": self.level_changes_summary,
            "hooks": {
                "mode": install.mode,
                "hooks_dir": str(install.hooks_dir) if install.hooks_dir is not None else None,
                "present": list(install.present_hooks),
                "missing": list(install.missing_hooks),
                "launcher": {
                    "valid": install.launcher_problem is None,
                    "python": install.launcher_python,
                    "problem": install.launcher_problem,
                },
            },
            "identifiers": self.identifiers_summary,
            "gitleaks": self.gitleaks_summary,
            "ai_review": self.ai_summary,
            "bypass": {
                "count": self.bypass_count,
                "latest": dict(self.latest_bypass) if self.latest_bypass is not None else None,
            },
        }


def _identifiers_summary(config: Config | None) -> str:
    if config is None:
        return "unknown (configuration unavailable)"
    if not config.privacy.block_identifiers:
        return "disabled by config (privacy.block_identifiers = false)"
    path = expand(config.privacy.identifiers_file)
    if not path.is_file():
        return f"missing: {path} (run gitwarden init)"
    try:
        entries = privacy.load_identifiers(config.privacy)
    except privacy.IdentifiersFileError as exc:
        return str(exc)
    if not entries:
        return f"present but empty: {path}"
    return f"present ({len(entries)} entries): {path}"


def _gitleaks_summary(config: Config | None) -> str:
    if config is not None and config.secrets.gitleaks == "off":
        return "disabled by config (secrets.gitleaks = off)"
    executable = shutil.which("gitleaks")
    if executable is None:
        if config is not None and config.secrets.gitleaks == "required":
            return "not found (required by config)"
        return "not found (optional; built-in patterns still active)"
    mode = config.secrets.gitleaks if config is not None else "auto"
    return f"available: {executable} (mode: {mode})"


def _ai_summary(config: Config | None) -> str:
    if config is None:
        return "unknown (configuration unavailable)"
    if not config.ai.enabled:
        return "disabled (configure [ai] in .gitwarden.toml to enable)"
    try:
        settings = ai.resolve_settings(config.ai, require_key=False)
    except ai.AIError as exc:
        return f"misconfigured ({exc})"
    if settings.api_key:
        key_state = f"key present via {settings.key_source}"
    else:
        key_state = f"key missing (set {config.ai.api_key_env} or save {locations.ai_key_path()})"
    extras: list[str] = []
    if config.ai.prompt_file:
        extras.append(f"prompt_file={config.ai.prompt_file}")
    if config.ai.extra_instructions:
        extras.append("extra_instructions=configured")
    extra_suffix = f", {', '.join(extras)}" if extras else ""
    return (
        f"enabled ({settings.provider}, model={settings.model}, "
        f"base_url={settings.base_url}, mode={settings.mode}, "
        f"template={config.ai.template}{extra_suffix}, {key_state})"
    )


def _policy_summary(repo: Path, config: Config | None, config_error: str | None) -> str:
    try:
        override = policy.local_override_level(repo)
    except ConfigError as exc:
        return f"invalid ({exc})"
    if override is not None:
        return f"{override} ({policy.SOURCE_LOCAL_OVERRIDE})"
    if config_error is not None:
        return f"unknown (repository configuration invalid: {config_error})"
    try:
        effective = policy.resolve_policy(repo, config)
    except ConfigError as exc:
        return f"invalid ({exc})"
    if effective is None:
        return "unprotected (no repository config or user default; run gitwarden init)"
    return f"{effective.level} ({effective.source})"


def _level_changes_summary(repo: Path) -> str:
    entries = policy.read_level_log(repo)
    if not entries:
        return "none"
    latest = entries[-1]
    return (
        f"{len(entries)} recorded; latest {latest.get('timestamp', '?')} "
        f"{latest.get('old_level', '?')} -> {latest.get('new_level', '?')}: "
        f"{latest.get('reason', '')}"
    )


def build_status(repo: Path) -> StatusReport:
    """Collect configuration, installation, tool, and bypass status for a repo."""
    config_path = repo / CONFIG_FILENAME
    config_present = config_path.is_file()
    config_valid = False
    config_error: str | None = None
    config: Config | None = None
    if config_present:
        try:
            config = load_config(config_path)
            config_valid = True
        except ConfigError as exc:
            config_error = str(exc)
    install = hooks.inspect_install(repo)
    bypass_entries = bypass.read_bypass_log(repo)
    latest = bypass_entries[-1] if bypass_entries else None
    return StatusReport(
        repo=repo,
        config_present=config_present,
        config_valid=config_valid,
        config_error=config_error,
        install=install,
        identifiers_summary=_identifiers_summary(config),
        gitleaks_summary=_gitleaks_summary(config),
        ai_summary=_ai_summary(config),
        bypass_count=len(bypass_entries),
        latest_bypass=latest,
        policy_summary=_policy_summary(repo, config, config_error),
        level_changes_summary=_level_changes_summary(repo),
    )


def format_status(report: StatusReport) -> str:
    """Format a status report for human-readable CLI output."""
    if not report.config_present:
        config_line = f"missing ({CONFIG_FILENAME}; run gitwarden init)"
    elif report.config_valid:
        config_line = f"valid ({CONFIG_FILENAME})"
    else:
        config_line = f"invalid ({report.config_error})"

    install = report.install
    if install.mode == "none" or install.hooks_dir is None:
        hooks_line = "not installed (run gitwarden init or gitwarden init --local)"
    else:
        hooks_line = (
            f"{install.mode} ({install.hooks_dir}); present: "
            f"{', '.join(install.present_hooks) or 'none'}; missing: "
            f"{', '.join(install.missing_hooks) or 'none'}"
        )
    if install.launcher_problem:
        launcher_line = f"invalid ({install.launcher_problem})"
    else:
        launcher_line = f"valid (python: {install.launcher_python or 'unknown'})"

    if report.bypass_count == 0 or report.latest_bypass is None:
        bypass_line = "none"
    else:
        latest = report.latest_bypass
        bypass_line = (
            f"{report.bypass_count} recorded; latest {latest.get('timestamp', '?')} "
            f"{latest.get('hook', '?')}: {latest.get('reason', '')}"
        )

    lines = [
        "GitWarden status:",
        f"Repository: {report.repo}",
        f"Configuration: {config_line}",
        f"Policy: {report.policy_summary}",
        f"Level changes: {report.level_changes_summary}",
        f"Hooks: {hooks_line}",
        f"Launcher: {launcher_line}",
        f"Identifiers: {report.identifiers_summary}",
        f"gitleaks: {report.gitleaks_summary}",
        f"AI review: {report.ai_summary}",
        f"Bypass records: {bypass_line}",
    ]
    return "\n".join(lines)
