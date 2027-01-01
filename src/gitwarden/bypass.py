"""Bypass channel: explicit reason plus an in-repository audit log."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

from gitwarden import git

BYPASS_ENV = "GITWARDEN_BYPASS"
BYPASS_LOG_DIRNAME = "gitwarden"
BYPASS_LOG_FILENAME = "bypass.log"


def bypass_reason(environ: dict[str, str] | os._Environ[str] | None = None) -> str | None:
    """Return the bypass reason from the environment, or ``None`` when inactive.

    An unset, empty, or whitespace-only value never bypasses the guard.
    """
    env = os.environ if environ is None else environ
    raw = env.get(BYPASS_ENV, "")
    reason = raw.strip()
    return reason or None


def bypass_log_path(repo: Path) -> Path:
    """Return the repository-local bypass log path (never tracked by Git)."""
    return git.git_dir(repo) / BYPASS_LOG_DIRNAME / BYPASS_LOG_FILENAME


def record_bypass(
    repo: Path,
    hook: str,
    reason: str,
    *,
    timestamp: str | None = None,
) -> Path:
    """Append a JSON Lines bypass record to the repository-local log.

    Args:
        repo: Repository root.
        hook: Hook name (``pre-commit`` or ``pre-push``).
        reason: Non-empty bypass reason.
        timestamp: Optional ISO-8601 timestamp override for tests.

    Returns:
        Path to the bypass log.
    """
    path = bypass_log_path(repo)
    path.parent.mkdir(parents=True, exist_ok=True)
    moment = timestamp or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = {"timestamp": moment, "hook": hook, "reason": reason}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return path


def read_bypass_log(repo: Path) -> list[dict[str, object]]:
    """Read recorded bypass entries, skipping malformed lines."""
    path = bypass_log_path(repo)
    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        return []
    entries: list[dict[str, object]] = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            entries.append(parsed)
    return entries
