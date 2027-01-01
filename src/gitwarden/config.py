"""Loading and validation for ``.gitwarden.toml`` configuration files."""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CONFIG_FILENAME = ".gitwarden.toml"
DEFAULT_IDENTIFIERS_FILE = "~/.config/gitwarden/identifiers.txt"
DEFAULT_PLACEHOLDER_USERS: tuple[str, ...] = ("me", "user", "username", "yourname")
GITLEAKS_MODES: tuple[str, ...] = ("auto", "required", "off")
SUPPORTED_VISIBILITIES: tuple[str, ...] = ("public",)

_ALLOWED_TOP_LEVEL = frozenset({"project", "paths", "privacy", "secrets", "checks", "github"})
_PROJECT_KEYS = frozenset({"name", "visibility"})
_PATHS_KEYS = frozenset({"allow"})
_PRIVACY_KEYS = frozenset(
    {
        "block_identifiers",
        "identifiers_file",
        "block_emails",
        "block_local_paths",
        "allow_placeholder_users",
        "identifiers_allowlist",
        "emails_allowlist",
        "local_paths_allowlist",
    }
)
_SECRETS_KEYS = frozenset({"builtin", "gitleaks", "allowlist"})
_CHECKS_KEYS = frozenset({"pre_push"})


class ConfigError(Exception):
    """Raised when a configuration file is missing, malformed, or invalid."""


@dataclass(frozen=True)
class ProjectConfig:
    """Project metadata from the ``[project]`` table."""

    name: str = ""
    visibility: str = "public"


@dataclass(frozen=True)
class PathsConfig:
    """Path allowlist settings from the ``[paths]`` table."""

    allow: tuple[str, ...]


@dataclass(frozen=True)
class PrivacyConfig:
    """Privacy scanning settings from the ``[privacy]`` table."""

    block_identifiers: bool = True
    identifiers_file: str = DEFAULT_IDENTIFIERS_FILE
    block_emails: bool = True
    block_local_paths: bool = True
    allow_placeholder_users: tuple[str, ...] = DEFAULT_PLACEHOLDER_USERS
    identifiers_allowlist: tuple[str, ...] = ()
    emails_allowlist: tuple[str, ...] = ()
    local_paths_allowlist: tuple[str, ...] = ()


@dataclass(frozen=True)
class SecretsConfig:
    """Secret scanning settings from the ``[secrets]`` table."""

    builtin: bool = True
    gitleaks: str = "auto"
    allowlist: tuple[str, ...] = ()


@dataclass(frozen=True)
class ChecksConfig:
    """Pre-push check settings from the ``[checks]`` table."""

    pre_push: tuple[str, ...] = ()


@dataclass(frozen=True)
class Config:
    """Validated GitWarden configuration."""

    project: ProjectConfig
    paths: PathsConfig
    privacy: PrivacyConfig
    secrets: SecretsConfig
    checks: ChecksConfig


def _get_table(data: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    """Return a TOML table, defaulting to an empty mapping when absent.

    Args:
        data: Parent mapping.
        name: Table name.

    Returns:
        The nested table mapping.

    Raises:
        ConfigError: If the value exists but is not a table.
    """
    value = data.get(name, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{name}] must be a table")
    return value


def _reject_unknown_keys(
    table: Mapping[str, Any], allowed: frozenset[str], table_name: str
) -> None:
    """Raise when a table contains keys outside the allowed schema.

    Args:
        table: Table mapping to check.
        allowed: Allowed key names.
        table_name: Table name used in error messages.

    Raises:
        ConfigError: If unknown keys are present.
    """
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"unknown key(s) in [{table_name}]: {', '.join(unknown)}")


def _expect_bool(value: Any, key: str) -> bool:
    """Validate a boolean option.

    Args:
        value: Raw value.
        key: Option name used in error messages.

    Returns:
        The validated boolean.

    Raises:
        ConfigError: If the value is not a boolean.
    """
    if not isinstance(value, bool):
        raise ConfigError(f"{key} must be a boolean")
    return value


def _expect_string(value: Any, key: str) -> str:
    """Validate a non-empty string option.

    Args:
        value: Raw value.
        key: Option name used in error messages.

    Returns:
        The trimmed string.

    Raises:
        ConfigError: If the value is not a non-empty string.
    """
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{key} must be a non-empty string")
    return value.strip()


def _expect_string_list(value: Any, key: str, *, allow_empty: bool) -> tuple[str, ...]:
    """Validate an array of non-empty strings.

    Args:
        value: Raw value.
        key: Option name used in error messages.
        allow_empty: Whether an empty array is accepted.

    Returns:
        The validated tuple of trimmed strings.

    Raises:
        ConfigError: If the value is not an array of non-empty strings.
    """
    if not isinstance(value, list):
        raise ConfigError(f"{key} must be an array of strings")
    items: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"{key}[{index}] must be a non-empty string")
        items.append(item.strip())
    if not items and not allow_empty:
        raise ConfigError(f"{key} must not be empty")
    return tuple(items)


def parse_config(data: Mapping[str, Any]) -> Config:
    """Validate parsed TOML data and build a configuration object.

    Args:
        data: Parsed TOML mapping.

    Returns:
        The validated configuration.

    Raises:
        ConfigError: If any required field is missing or any value is invalid.
    """
    if not isinstance(data, Mapping):
        raise ConfigError("configuration root must be a table")

    unknown_top = sorted(set(data) - _ALLOWED_TOP_LEVEL)
    if unknown_top:
        raise ConfigError(f"unknown top-level key(s): {', '.join(unknown_top)}")

    project_data = _get_table(data, "project")
    _reject_unknown_keys(project_data, _PROJECT_KEYS, "project")
    name = project_data.get("name", "")
    if not isinstance(name, str):
        raise ConfigError("project.name must be a string")
    if "name" in project_data and not name.strip():
        raise ConfigError("project.name must not be empty")
    visibility = project_data.get("visibility", "public")
    if not isinstance(visibility, str) or visibility not in SUPPORTED_VISIBILITIES:
        raise ConfigError("project.visibility must be 'public' in this MVP")

    paths_data = _get_table(data, "paths")
    _reject_unknown_keys(paths_data, _PATHS_KEYS, "paths")
    if "allow" not in paths_data:
        raise ConfigError("[paths] allow is required")
    allow = _expect_string_list(paths_data["allow"], "paths.allow", allow_empty=False)

    privacy_data = _get_table(data, "privacy")
    _reject_unknown_keys(privacy_data, _PRIVACY_KEYS, "privacy")
    block_identifiers = _expect_bool(
        privacy_data.get("block_identifiers", True), "privacy.block_identifiers"
    )
    identifiers_file = _expect_string(
        privacy_data.get("identifiers_file", DEFAULT_IDENTIFIERS_FILE),
        "privacy.identifiers_file",
    )
    block_emails = _expect_bool(privacy_data.get("block_emails", True), "privacy.block_emails")
    block_local_paths = _expect_bool(
        privacy_data.get("block_local_paths", True), "privacy.block_local_paths"
    )
    placeholder_users = _expect_string_list(
        privacy_data.get("allow_placeholder_users", list(DEFAULT_PLACEHOLDER_USERS)),
        "privacy.allow_placeholder_users",
        allow_empty=True,
    )
    identifiers_allowlist = _expect_string_list(
        privacy_data.get("identifiers_allowlist", []),
        "privacy.identifiers_allowlist",
        allow_empty=True,
    )
    emails_allowlist = _expect_string_list(
        privacy_data.get("emails_allowlist", []), "privacy.emails_allowlist", allow_empty=True
    )
    local_paths_allowlist = _expect_string_list(
        privacy_data.get("local_paths_allowlist", []),
        "privacy.local_paths_allowlist",
        allow_empty=True,
    )

    secrets_data = _get_table(data, "secrets")
    _reject_unknown_keys(secrets_data, _SECRETS_KEYS, "secrets")
    builtin = _expect_bool(secrets_data.get("builtin", True), "secrets.builtin")
    gitleaks = secrets_data.get("gitleaks", "auto")
    if not isinstance(gitleaks, str) or gitleaks not in GITLEAKS_MODES:
        raise ConfigError("secrets.gitleaks must be one of: auto, required, off")
    secrets_allowlist = _expect_string_list(
        secrets_data.get("allowlist", []),
        "secrets.allowlist",  # gitleaks:allow
        allow_empty=True,
    )

    checks_data = _get_table(data, "checks")
    _reject_unknown_keys(checks_data, _CHECKS_KEYS, "checks")
    pre_push = _expect_string_list(
        checks_data.get("pre_push", []), "checks.pre_push", allow_empty=True
    )

    # The [github] table is reserved for the P1 server-side protection milestone.
    _get_table(data, "github")

    return Config(
        project=ProjectConfig(name=name.strip(), visibility=visibility),
        paths=PathsConfig(allow=allow),
        privacy=PrivacyConfig(
            block_identifiers=block_identifiers,
            identifiers_file=identifiers_file,
            block_emails=block_emails,
            block_local_paths=block_local_paths,
            allow_placeholder_users=placeholder_users,
            identifiers_allowlist=identifiers_allowlist,
            emails_allowlist=emails_allowlist,
            local_paths_allowlist=local_paths_allowlist,
        ),
        secrets=SecretsConfig(builtin=builtin, gitleaks=gitleaks, allowlist=secrets_allowlist),
        checks=ChecksConfig(pre_push=pre_push),
    )


def load_config(path: Path) -> Config:
    """Load and validate a ``.gitwarden.toml`` file.

    Args:
        path: Path to the TOML configuration file.

    Returns:
        The validated configuration.

    Raises:
        ConfigError: If the file is missing, unreadable, malformed, or invalid.
    """
    try:
        raw = path.read_bytes()
    except FileNotFoundError as exc:
        raise ConfigError(f"configuration file not found: {path}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {path}: {exc}") from exc

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"configuration file is not valid UTF-8: {path}") from exc

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {path}: {exc}") from exc

    return parse_config(data)


def load_repo_config(repo_root: Path) -> Config:
    """Load ``.gitwarden.toml`` from a repository root.

    Args:
        repo_root: Repository root directory.

    Returns:
        The validated configuration.

    Raises:
        ConfigError: If the file is missing, malformed, or invalid.
    """
    return load_config(repo_root / CONFIG_FILENAME)
