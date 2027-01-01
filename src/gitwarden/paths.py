"""Path normalization and allowlist matching."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache


def normalize_path(path: str) -> str:
    """Normalize a repository-relative path to Git POSIX style.

    Args:
        path: Raw path using either ``/`` or ``\\`` separators.

    Returns:
        A POSIX-style path without leading ``./`` or repeated slashes.
    """
    text = path.replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    text = re.sub(r"/+", "/", text)
    if text != "/":
        text = text.rstrip("/")
    return text


@lru_cache(maxsize=2048)
def _glob_regex(pattern: str) -> re.Pattern[str]:
    """Compile a glob pattern where ``*`` is single-segment and ``**`` is recursive."""
    parts: list[str] = []
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "*":
            if index + 1 < length and pattern[index + 1] == "*":
                if index + 2 < length and pattern[index + 2] == "/":
                    parts.append("(?:.*/)?")
                    index += 3
                else:
                    parts.append(".*")
                    index += 2
                continue
            parts.append("[^/]*")
        elif char == "?":
            parts.append("[^/]")
        else:
            parts.append(re.escape(char))
        index += 1
    return re.compile("".join(parts))


@dataclass(frozen=True)
class PathPolicy:
    """Allowlist policy evaluated against normalized POSIX paths."""

    patterns: tuple[str, ...]

    @classmethod
    def from_patterns(cls, patterns: Iterable[str]) -> PathPolicy:
        """Build a policy from raw allow patterns.

        Args:
            patterns: Allow patterns from ``[paths] allow``.

        Returns:
            A policy with normalized patterns.
        """
        normalized = tuple(normalize_path(pattern) for pattern in patterns if pattern.strip())
        return cls(patterns=normalized)

    def is_allowed(self, path: str) -> bool:
        """Return whether a path matches an explicit allow rule.

        Args:
            path: Repository-relative path.

        Returns:
            ``True`` when the path is allowed.
        """
        normalized = normalize_path(path)
        if not normalized:
            return False
        for pattern in self.patterns:
            if normalized == pattern:
                return True
            if "*" not in pattern and "?" not in pattern and normalized.startswith(pattern + "/"):
                return True
            if _glob_regex(pattern).fullmatch(normalized) is not None:
                return True
        return False

    def disallowed(self, paths: Iterable[str], *, deleted: Iterable[str] = ()) -> list[str]:
        """Return paths that violate the allowlist.

        Args:
            paths: Paths to check.
            deleted: Paths that are being deleted and therefore allowed through.

        Returns:
            De-duplicated normalized paths outside the allowlist.
        """
        deleted_paths = {normalize_path(item) for item in deleted}
        result: list[str] = []
        seen: set[str] = set()
        for raw in paths:
            normalized = normalize_path(raw)
            if not normalized or normalized in seen or normalized in deleted_paths:
                continue
            seen.add(normalized)
            if not self.is_allowed(normalized):
                result.append(normalized)
        return result
