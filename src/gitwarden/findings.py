"""Shared finding model, formatting, and masking helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"


@dataclass(frozen=True)
class Finding:
    """A single violation or noteworthy observation."""

    rule: str
    severity: str
    message: str
    path: str | None = None
    line: int | None = None
    commit: str | None = None

    @property
    def blocking(self) -> bool:
        """Whether this finding should fail a check or audit."""
        return self.severity == SEVERITY_ERROR

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-serializable representation."""
        return {
            "rule": self.rule,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "commit": self.commit,
            "message": self.message,
        }


def format_finding(finding: Finding) -> str:
    """Format a finding for human-readable output."""
    location = finding.path or "<repository>"
    if finding.line is not None:
        location = f"{location}:{finding.line}"
    if finding.commit:
        location = f"{finding.commit[:12]} {location}"
    return f"{location}: [{finding.rule}] {finding.message}"


def mask_value(value: str) -> str:
    """Mask a sensitive value, keeping only a short prefix and suffix.

    Args:
        value: Raw sensitive value.

    Returns:
        A masked representation that never contains the full value.
    """
    text = value.strip()
    if not text:
        return "***"
    if len(text) <= 4:
        return f"{text[:1]}***"
    return f"{text[:2]}***{text[-2:]}"
