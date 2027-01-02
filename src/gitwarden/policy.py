"""User-level policy defaults, per-repository overrides, and enforcement levels."""

from __future__ import annotations

import json
import os
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gitwarden import locations
from gitwarden.config import (
    CONFIG_FILENAME,
    GLOBAL_POLICY_LEVELS,
    POLICY_LEVELS,
    AIConfig,
    ChecksConfig,
    Config,
    ConfigError,
    GuardConfig,
    PathsConfig,
    PrivacyConfig,
    ProjectConfig,
    SecretsConfig,
    load_repo_config,
)
from gitwarden.findings import SEVERITY_ERROR, SEVERITY_WARNING, Finding

DEFAULT_GLOBAL_LEVEL = "standard"
SOURCE_LOCAL_OVERRIDE = "local override"
SOURCE_REPOSITORY_CONFIG = "repository config"
SOURCE_USER_DEFAULT = "user default"
SOURCE_NONE = "none"
MAX_REASON_CHARS = 500


@dataclass(frozen=True)
class EffectivePolicy:
    """Resolved enforcement level for one repository."""

    level: str
    source: str


@dataclass(frozen=True)
class ResolvedGuard:
    """Configuration and effective policy used by hooks and audits."""

    config: Config
    effective: EffectivePolicy


@dataclass(frozen=True)
class LevelChange:
    """Result of changing a repository's local policy override."""

    repo: str
    old_level: str
    old_source: str
    new_level: str
    reason: str
    timestamp: str


@dataclass(frozen=True)
class RepoPolicyInfo:
    """Human-readable policy resolution details for the current repository."""

    repo: Path
    effective: EffectivePolicy | None
    global_default: str | None
    repo_config_level: str | None
    latest_change: dict[str, object] | None


def default_runtime_config() -> Config:
    """Return the baseline configuration used for repositories without a config file."""
    return Config(
        project=ProjectConfig(),
        guard=GuardConfig(),
        paths=PathsConfig(allow=()),
        privacy=PrivacyConfig(),
        secrets=SecretsConfig(),
        checks=ChecksConfig(),
        ai=AIConfig(),
    )


def _toml_quote(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _canonical_repo_key(repo: Path) -> str:
    try:
        resolved = repo.resolve()
    except OSError:
        resolved = repo.absolute()
    return resolved.as_posix()


def _read_toml(path: Path, label: str) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read {label} {path}: {exc}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{label} is not valid UTF-8: {path}") from exc
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {label} {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{label} root must be a table: {path}")
    return data


def load_global_default_level(path: Path | None = None) -> str | None:
    """Load the optional user-level default enforcement level.

    Args:
        path: Optional policy file path (defaults to ``~/.config/gitwarden/policy.toml``).

    Returns:
        The configured default level, or ``None`` when the file does not exist.

    Raises:
        ConfigError: If the policy file is malformed or contains an invalid level.
    """
    policy_file = path or locations.policy_path()
    if not policy_file.is_file():
        return None
    data = _read_toml(policy_file, "user policy")
    unknown_top = sorted(set(data) - {"guard"})
    if unknown_top:
        raise ConfigError(f"unknown key(s) in user policy: {', '.join(unknown_top)}")
    guard = data.get("guard")
    if guard is None:
        raise ConfigError(f"missing [guard] table in user policy {policy_file}")
    if not isinstance(guard, dict):
        raise ConfigError("[guard] must be a table in user policy")
    unknown_guard = sorted(set(guard) - {"level"})
    if unknown_guard:
        raise ConfigError(f"unknown key(s) in [guard]: {', '.join(unknown_guard)}")
    level = guard.get("level")
    if not isinstance(level, str) or level not in POLICY_LEVELS:
        levels = ", ".join(POLICY_LEVELS)
        raise ConfigError(f"guard.level must be one of: {levels}")
    if level not in GLOBAL_POLICY_LEVELS:
        allowed = ", ".join(GLOBAL_POLICY_LEVELS)
        raise ConfigError(
            f"strict requires a repository {CONFIG_FILENAME}; "
            f"use one of: {allowed} as the user default"
        )
    return level


def load_overrides(path: Path | None = None) -> dict[str, str]:
    """Load per-repository local overrides.

    Args:
        path: Optional overrides file path (defaults to ``overrides.toml``).

    Returns:
        Mapping of canonical repository path to enforcement level.

    Raises:
        ConfigError: If the file is malformed or contains invalid entries.
    """
    overrides_file = path or locations.overrides_path()
    if not overrides_file.is_file():
        return {}
    data = _read_toml(overrides_file, "overrides")
    unknown_top = sorted(set(data) - {"overrides"})
    if unknown_top:
        raise ConfigError(f"unknown key(s) in overrides: {', '.join(unknown_top)}")
    table = data.get("overrides", {})
    if not isinstance(table, dict):
        raise ConfigError("overrides table must be a table")
    result: dict[str, str] = {}
    for key, entry in table.items():
        if not isinstance(entry, dict):
            raise ConfigError(f"overrides entry for {key!r} must be a table")
        unknown_entry = sorted(set(entry) - {"level"})
        if unknown_entry:
            raise ConfigError(
                f"unknown key(s) in overrides entry for {key!r}: {', '.join(unknown_entry)}"
            )
        level = entry.get("level")
        if not isinstance(level, str) or level not in POLICY_LEVELS:
            levels = ", ".join(POLICY_LEVELS)
            raise ConfigError(f"overrides level for {key!r} must be one of: {levels}")
        result[str(key)] = level
    return result


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        temporary.write_text(text, encoding="utf-8")
        temporary.replace(path)
    finally:
        if temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass


def write_overrides(overrides: dict[str, str], path: Path | None = None) -> Path:
    """Persist per-repository local overrides in deterministic TOML order.

    Args:
        overrides: Mapping of repository path to enforcement level.
        path: Optional overrides file path.

    Returns:
        The path written.
    """
    overrides_file = path or locations.overrides_path()
    lines = [
        "# GitWarden per-repository local overrides. Managed by `gitwarden level`.",
        "",
    ]
    for key in sorted(overrides):
        lines.extend(
            [
                f"[overrides.{_toml_quote(key)}]",
                f"level = {_toml_quote(overrides[key])}",
                "",
            ]
        )
    _atomic_write_text(overrides_file, "\n".join(lines))
    return overrides_file


def _lookup_override(overrides: dict[str, str], key: str) -> str | None:
    if key in overrides:
        return overrides[key]
    if os.name == "nt":
        folded = key.casefold()
        for stored_key, level in overrides.items():
            if stored_key.casefold() == folded:
                return level
    return None


def resolve_policy(
    repo: Path,
    repo_config: Config | None = None,
    *,
    policy_path: Path | None = None,
    overrides_path: Path | None = None,
) -> EffectivePolicy | None:
    """Resolve the effective policy for a repository.

    Precedence: local per-repository override > repository ``.gitwarden.toml`` >
    user-level default policy. Returns ``None`` when no policy applies so legacy
    repositories without configuration remain untouched.

    Args:
        repo: Repository root.
        repo_config: Parsed repository configuration, if present.
        policy_path: Optional user policy path.
        overrides_path: Optional overrides path.

    Returns:
        The effective policy, or ``None`` when the repository is unprotected.

    Raises:
        ConfigError: If user policy or override files are malformed.
    """
    overrides = load_overrides(overrides_path)
    override_level = _lookup_override(overrides, _canonical_repo_key(repo))
    if override_level is not None:
        return EffectivePolicy(level=override_level, source=SOURCE_LOCAL_OVERRIDE)
    if repo_config is not None:
        return EffectivePolicy(level=repo_config.guard.level, source=SOURCE_REPOSITORY_CONFIG)
    global_default = load_global_default_level(policy_path)
    if global_default is not None:
        return EffectivePolicy(level=global_default, source=SOURCE_USER_DEFAULT)
    return None


def local_override_level(repo: Path, *, overrides_path: Path | None = None) -> str | None:
    """Return the local per-repository override level, if one is configured.

    Args:
        repo: Repository root.
        overrides_path: Optional overrides file path.

    Returns:
        The override level, or ``None`` when no local override exists.

    Raises:
        ConfigError: If the overrides file is malformed.
    """
    overrides = load_overrides(overrides_path)
    return _lookup_override(overrides, _canonical_repo_key(repo))


def resolve_guard(
    repo: Path,
    *,
    policy_path: Path | None = None,
    overrides_path: Path | None = None,
) -> ResolvedGuard | None:
    """Load repository configuration and resolve the enforcement guard.

    Args:
        repo: Repository root.
        policy_path: Optional user policy path.
        overrides_path: Optional overrides path.

    Returns:
        A resolved guard, or ``None`` when no policy applies.

    Raises:
        ConfigError: If repository, user policy, or override configuration is invalid.
    """
    override_level = local_override_level(repo, overrides_path=overrides_path)
    config_path = repo / CONFIG_FILENAME
    if override_level == "off":
        return ResolvedGuard(
            config=default_runtime_config(),
            effective=EffectivePolicy(level="off", source=SOURCE_LOCAL_OVERRIDE),
        )
    repo_config = load_repo_config(repo) if config_path.is_file() else None
    if override_level is not None:
        if override_level == "strict" and repo_config is None:
            raise ConfigError(
                f"strict requires a repository {CONFIG_FILENAME} — run 'gitwarden init' first"
            )
        return ResolvedGuard(
            config=repo_config or default_runtime_config(),
            effective=EffectivePolicy(level=override_level, source=SOURCE_LOCAL_OVERRIDE),
        )
    if repo_config is not None:
        return ResolvedGuard(
            config=repo_config,
            effective=EffectivePolicy(
                level=repo_config.guard.level, source=SOURCE_REPOSITORY_CONFIG
            ),
        )
    global_default = load_global_default_level(policy_path)
    if global_default is None:
        return None
    return ResolvedGuard(
        config=default_runtime_config(),
        effective=EffectivePolicy(level=global_default, source=SOURCE_USER_DEFAULT),
    )


def _blocks_in_standard(finding: Finding) -> bool:
    """Return whether a finding keeps blocking at the ``standard`` level."""
    if finding.rule.startswith(("secrets.", "git.")):
        return True
    return finding.rule in {"path.internal-artifact", "privacy.commit-email"}


def apply_level(findings: Sequence[Finding], level: str) -> list[Finding]:
    """Apply an enforcement level's blocking policy to scan findings.

    Args:
        findings: Findings produced by static or AI checks.
        level: One of ``strict``, ``standard``, ``advisory``, or ``off``.

    Returns:
        Findings with severities and messages adjusted for the level. ``off``
        returns an empty list.

    Raises:
        ValueError: If the level is unknown.
    """
    if level not in POLICY_LEVELS:
        raise ValueError(f"unknown policy level: {level}")
    if level == "strict":
        return list(findings)
    if level == "off":
        return []
    adjusted: list[Finding] = []
    for finding in findings:
        if level == "standard":
            if finding.severity == SEVERITY_ERROR and not _blocks_in_standard(finding):
                adjusted.append(
                    replace(
                        finding,
                        severity=SEVERITY_WARNING,
                        message=f"[standard] {finding.message}",
                    )
                )
            else:
                adjusted.append(finding)
        elif finding.severity == SEVERITY_ERROR:
            message = finding.message
            if not message.startswith("[advisory]"):
                message = f"[advisory] {message}"
            adjusted.append(replace(finding, severity=SEVERITY_WARNING, message=message))
        else:
            adjusted.append(finding)
    return adjusted


def _validate_reason(reason: str) -> str:
    cleaned = reason.strip()
    if not cleaned:
        raise ConfigError("--reason must be a non-empty string")
    if len(cleaned) > MAX_REASON_CHARS:
        raise ConfigError(f"--reason must be <= {MAX_REASON_CHARS} characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ConfigError("--reason must not contain control characters")
    return cleaned


def set_repo_level(
    repo: Path,
    level: str,
    reason: str,
    *,
    overrides_path: Path | None = None,
    log_path: Path | None = None,
) -> LevelChange:
    """Set a local per-repository override and append an audit log entry.

    Args:
        repo: Repository root.
        level: Target enforcement level.
        reason: Non-empty reason recorded in the audit trail.
        overrides_path: Optional overrides file path.
        log_path: Optional level change log path.

    Returns:
        Details of the recorded change.

    Raises:
        ConfigError: If the level or reason is invalid, an unconfigured repository
            is set to ``strict``, or files cannot be read/written.
    """
    if level not in POLICY_LEVELS:
        raise ConfigError(f"level must be one of: {', '.join(POLICY_LEVELS)}")
    cleaned_reason = _validate_reason(reason)
    if level == "strict" and not (repo / CONFIG_FILENAME).is_file():
        raise ConfigError(
            f"strict requires a repository {CONFIG_FILENAME} — run 'gitwarden init' first"
        )

    key = _canonical_repo_key(repo)
    overrides = load_overrides(overrides_path)
    old_level = "none"
    old_source = SOURCE_NONE
    try:
        repo_config = load_repo_config(repo) if (repo / CONFIG_FILENAME).is_file() else None
        old_effective = resolve_policy(
            repo,
            repo_config,
            overrides_path=overrides_path,
        )
        if old_effective is not None:
            old_level, old_source = old_effective.level, old_effective.source
    except ConfigError:
        old_level, old_source = "invalid", "invalid config"

    overrides[key] = level
    write_overrides(overrides, overrides_path)
    timestamp = datetime.now(UTC).isoformat(timespec="seconds")
    record: dict[str, object] = {
        "timestamp": timestamp,
        "repo": key,
        "old_level": old_level,
        "old_source": old_source,
        "new_level": level,
        "reason": cleaned_reason,
    }
    log_file = log_path or locations.level_log_path()
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with log_file.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError as exc:
        raise ConfigError(f"cannot write level log {log_file}: {exc}") from exc
    return LevelChange(
        repo=key,
        old_level=old_level,
        old_source=old_source,
        new_level=level,
        reason=cleaned_reason,
        timestamp=timestamp,
    )


def read_level_log(
    repo: Path | None = None,
    *,
    limit: int | None = None,
    log_path: Path | None = None,
) -> list[dict[str, object]]:
    """Read recorded level changes, optionally filtered to one repository.

    Args:
        repo: Optional repository root used to filter entries.
        limit: Optional maximum number of most recent entries to return.
        log_path: Optional level change log path.

    Returns:
        Parsed log entries in chronological order; malformed lines are skipped.
    """
    log_file = log_path or locations.level_log_path()
    try:
        lines = log_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    target: str | None = None
    if repo is not None:
        target = _canonical_repo_key(repo)
        if os.name == "nt":
            target = target.casefold()
    entries: list[dict[str, object]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        if target is not None:
            repo_value = parsed.get("repo")
            if not isinstance(repo_value, str):
                continue
            normalized = repo_value.casefold() if os.name == "nt" else repo_value
            if normalized != target:
                continue
        entries.append(parsed)
    if limit is not None and limit >= 0:
        entries = entries[-limit:] if limit else []
    return entries


def describe_repo_policy(repo: Path) -> RepoPolicyInfo:
    """Resolve policy details for CLI display.

    Args:
        repo: Repository root.

    Returns:
        Effective policy, configured defaults, and the latest recorded change.

    Raises:
        ConfigError: If applicable configuration is invalid.
    """
    config_path = repo / CONFIG_FILENAME
    override_level = local_override_level(repo)
    repo_config = None
    if config_path.is_file():
        try:
            repo_config = load_repo_config(repo)
        except ConfigError:
            if override_level is None:
                raise
    if override_level == "off":
        effective: EffectivePolicy | None = EffectivePolicy(
            level="off", source=SOURCE_LOCAL_OVERRIDE
        )
    else:
        effective = resolve_policy(repo, repo_config)
    try:
        global_default = load_global_default_level()
    except ConfigError:
        global_default = None
    changes = read_level_log(repo, limit=1)
    return RepoPolicyInfo(
        repo=repo,
        effective=effective,
        global_default=global_default,
        repo_config_level=repo_config.guard.level if repo_config is not None else None,
        latest_change=changes[-1] if changes else None,
    )
