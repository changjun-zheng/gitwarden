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
POLICY_LEVELS: tuple[str, ...] = ("strict", "standard", "advisory", "off")
GLOBAL_POLICY_LEVELS: tuple[str, ...] = ("standard", "advisory", "off")
DEFAULT_REPO_POLICY_LEVEL = "strict"
AI_PROVIDERS: tuple[str, ...] = ("openai", "anthropic")
AI_MODES: tuple[str, ...] = ("blocking", "advisory")
AI_TEMPLATES: tuple[str, ...] = ("public-boundary", "privacy", "security", "code-quality")
DEFAULT_AI_TEMPLATE = "public-boundary"
DEFAULT_AI_API_KEY_ENV = "GITWARDEN_AI_API_KEY"
DEFAULT_AI_TIMEOUT_SECONDS = 60
DEFAULT_AI_MAX_INPUT_BYTES = 120_000
MAX_AI_PROMPT_FILE_BYTES = 32_768
MAX_AI_EXTRA_INSTRUCTIONS_CHARS = 4_000
DEFAULT_AI_BASE_URLS: dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
}

_ALLOWED_TOP_LEVEL = frozenset(
    {"project", "guard", "paths", "privacy", "secrets", "checks", "github", "ai"}
)
_PROJECT_KEYS = frozenset({"name", "visibility"})
_GUARD_KEYS = frozenset({"level"})
_PATHS_KEYS = frozenset({"allow"})
_PRIVACY_KEYS = frozenset(
    {
        "block_identifiers",
        "identifiers_file",
        "block_emails",
        "block_local_paths",
        "block_commit_emails",
        "allow_placeholder_users",
        "identifiers_allowlist",
        "emails_allowlist",
        "local_paths_allowlist",
    }
)
_SECRETS_KEYS = frozenset({"builtin", "gitleaks", "allowlist"})
_CHECKS_KEYS = frozenset({"pre_push"})
_AI_KEYS = frozenset(
    {
        "enabled",
        "provider",
        "base_url",
        "model",
        "api_key_env",
        "mode",
        "template",
        "prompt_file",
        "extra_instructions",
        "timeout_seconds",
        "max_input_bytes",
        "fail_closed",
    }
)


class ConfigError(Exception):
    """Raised when a configuration file is missing, malformed, or invalid."""


@dataclass(frozen=True)
class ProjectConfig:
    """Project metadata from the ``[project]`` table."""

    name: str = ""
    visibility: str = "public"


@dataclass(frozen=True)
class GuardConfig:
    """Enforcement level settings from the ``[guard]`` table."""

    level: str = DEFAULT_REPO_POLICY_LEVEL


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
    block_commit_emails: bool = True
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
class AIConfig:
    """Optional AI review settings from the ``[ai]`` table.

    API keys are deliberately not part of this table; they are resolved from
    an environment variable or the per-user key file at runtime.
    """

    enabled: bool = False
    provider: str = "openai"
    base_url: str = ""
    model: str = ""
    api_key_env: str = DEFAULT_AI_API_KEY_ENV
    mode: str = "blocking"
    template: str = DEFAULT_AI_TEMPLATE
    prompt_file: str = ""
    extra_instructions: str = ""
    timeout_seconds: int = DEFAULT_AI_TIMEOUT_SECONDS
    max_input_bytes: int = DEFAULT_AI_MAX_INPUT_BYTES
    fail_closed: bool = True


@dataclass(frozen=True)
class Config:
    """Validated GitWarden configuration."""

    project: ProjectConfig
    paths: PathsConfig
    privacy: PrivacyConfig
    secrets: SecretsConfig
    checks: ChecksConfig
    ai: AIConfig = AIConfig()
    guard: GuardConfig = GuardConfig()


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


def _expect_int(value: Any, key: str, *, minimum: int) -> int:
    """Validate an integer option.

    Args:
        value: Raw value.
        key: Option name used in error messages.
        minimum: Smallest accepted value.

    Returns:
        The validated integer.

    Raises:
        ConfigError: If the value is not an integer or is below the minimum.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{key} must be an integer")
    if value < minimum:
        raise ConfigError(f"{key} must be >= {minimum}")
    return value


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


def _validate_prompt_file(value: Any, key: str) -> str:
    """Validate and normalize an optional repository-relative prompt file path.

    Args:
        value: Raw TOML value.
        key: Option name used in error messages.

    Returns:
        A normalized POSIX relative path, or ``""`` when unset.

    Raises:
        ConfigError: If the value is not a string or escapes the repository.
    """
    if not isinstance(value, str):
        raise ConfigError(f"{key} must be a string")
    raw = value.strip()
    if not raw:
        return ""
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise ConfigError(f"{key} must be a relative path inside the repository")
    normalized = raw.replace("\\", "/")
    if normalized.startswith(("/", "~")):
        raise ConfigError(f"{key} must be a relative path inside the repository")
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        raise ConfigError(f"{key} must be a relative path inside the repository")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise ConfigError(f"{key} must be a relative path inside the repository")
    return "/".join(parts)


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

    guard_data = _get_table(data, "guard")
    _reject_unknown_keys(guard_data, _GUARD_KEYS, "guard")
    guard_level = guard_data.get("level", DEFAULT_REPO_POLICY_LEVEL)
    if not isinstance(guard_level, str) or guard_level not in POLICY_LEVELS:
        levels = ", ".join(POLICY_LEVELS)
        raise ConfigError(f"guard.level must be one of: {levels}")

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
    block_commit_emails = _expect_bool(
        privacy_data.get("block_commit_emails", True), "privacy.block_commit_emails"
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

    ai_data = _get_table(data, "ai")
    _reject_unknown_keys(ai_data, _AI_KEYS, "ai")
    ai_enabled = _expect_bool(ai_data.get("enabled", False), "ai.enabled")
    ai_provider = ai_data.get("provider", "openai")
    if not isinstance(ai_provider, str) or ai_provider not in AI_PROVIDERS:
        raise ConfigError("ai.provider must be one of: openai, anthropic")
    raw_base_url = ai_data.get("base_url", "")
    if not isinstance(raw_base_url, str):
        raise ConfigError("ai.base_url must be a string")
    ai_base_url = raw_base_url.strip()
    if ai_base_url and not ai_base_url.startswith(("http://", "https://")):
        raise ConfigError("ai.base_url must start with http:// or https://")
    raw_model = ai_data.get("model", "")
    if not isinstance(raw_model, str):
        raise ConfigError("ai.model must be a string")
    ai_model = raw_model.strip()
    if ai_enabled and not ai_model:
        raise ConfigError("ai.model is required when ai.enabled = true")
    ai_api_key_env = _expect_string(
        ai_data.get("api_key_env", DEFAULT_AI_API_KEY_ENV), "ai.api_key_env"
    )
    ai_mode = ai_data.get("mode", "blocking")
    if not isinstance(ai_mode, str) or ai_mode not in AI_MODES:
        raise ConfigError("ai.mode must be one of: blocking, advisory")
    ai_template_raw = ai_data.get("template", DEFAULT_AI_TEMPLATE)
    if not isinstance(ai_template_raw, str):
        raise ConfigError(
            "ai.template must be one of: public-boundary, privacy, security, code-quality"
        )
    ai_template = ai_template_raw.strip()
    if ai_template not in AI_TEMPLATES:
        raise ConfigError(
            "ai.template must be one of: public-boundary, privacy, security, code-quality"
        )
    ai_prompt_file = _validate_prompt_file(ai_data.get("prompt_file", ""), "ai.prompt_file")
    raw_extra = ai_data.get("extra_instructions", "")
    if not isinstance(raw_extra, str):
        raise ConfigError("ai.extra_instructions must be a string")
    ai_extra = raw_extra.strip()
    if len(ai_extra) > MAX_AI_EXTRA_INSTRUCTIONS_CHARS:
        raise ConfigError(
            f"ai.extra_instructions must be <= {MAX_AI_EXTRA_INSTRUCTIONS_CHARS} characters"
        )
    ai_timeout = _expect_int(
        ai_data.get("timeout_seconds", DEFAULT_AI_TIMEOUT_SECONDS),
        "ai.timeout_seconds",
        minimum=1,
    )
    ai_max_input = _expect_int(
        ai_data.get("max_input_bytes", DEFAULT_AI_MAX_INPUT_BYTES),
        "ai.max_input_bytes",
        minimum=1,
    )
    ai_fail_closed = _expect_bool(ai_data.get("fail_closed", True), "ai.fail_closed")

    return Config(
        project=ProjectConfig(name=name.strip(), visibility=visibility),
        guard=GuardConfig(level=guard_level),
        paths=PathsConfig(allow=allow),
        privacy=PrivacyConfig(
            block_identifiers=block_identifiers,
            identifiers_file=identifiers_file,
            block_emails=block_emails,
            block_local_paths=block_local_paths,
            block_commit_emails=block_commit_emails,
            allow_placeholder_users=placeholder_users,
            identifiers_allowlist=identifiers_allowlist,
            emails_allowlist=emails_allowlist,
            local_paths_allowlist=local_paths_allowlist,
        ),
        secrets=SecretsConfig(builtin=builtin, gitleaks=gitleaks, allowlist=secrets_allowlist),
        checks=ChecksConfig(pre_push=pre_push),
        ai=AIConfig(
            enabled=ai_enabled,
            provider=ai_provider,
            base_url=ai_base_url,
            model=ai_model,
            api_key_env=ai_api_key_env,
            mode=ai_mode,
            template=ai_template,
            prompt_file=ai_prompt_file,
            extra_instructions=ai_extra,
            timeout_seconds=ai_timeout,
            max_input_bytes=ai_max_input,
            fail_closed=ai_fail_closed,
        ),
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
