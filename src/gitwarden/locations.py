"""Well-known filesystem locations used by GitWarden."""

from __future__ import annotations

from pathlib import Path

APP_DIR_NAME = "gitwarden"
LAUNCHER_FILENAME = "launcher"
HOOKS_DIR_NAME = "hooks"
STATE_FILENAME = "state.json"
AI_KEY_FILENAME = "ai_key"
POLICY_FILENAME = "policy.toml"
OVERRIDES_FILENAME = "overrides.toml"
LEVEL_LOG_FILENAME = "levels.log"


def config_dir() -> Path:
    """Return the per-user GitWarden configuration directory."""
    return Path.home() / ".config" / APP_DIR_NAME


def launcher_path() -> Path:
    """Return the path of the global launcher script."""
    return config_dir() / LAUNCHER_FILENAME


def hooks_dir() -> Path:
    """Return the path of the GitWarden-managed hooks directory."""
    return config_dir() / HOOKS_DIR_NAME


def state_path() -> Path:
    """Return the path of the global installation state file."""
    return config_dir() / STATE_FILENAME


def ai_key_path() -> Path:
    """Return the path of the optional per-user AI API key file."""
    return config_dir() / AI_KEY_FILENAME


def policy_path() -> Path:
    """Return the path of the optional user-level default policy file."""
    return config_dir() / POLICY_FILENAME


def overrides_path() -> Path:
    """Return the path of the per-repository local override file."""
    return config_dir() / OVERRIDES_FILENAME


def level_log_path() -> Path:
    """Return the path of the local policy level change log."""
    return config_dir() / LEVEL_LOG_FILENAME


def expand(path: str) -> Path:
    """Expand a user path from configuration into an absolute path."""
    return Path(path).expanduser()
