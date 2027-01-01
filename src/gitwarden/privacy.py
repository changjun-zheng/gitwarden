"""Privacy scanners: personal identifiers, email addresses, and local paths."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from gitwarden import locations
from gitwarden.config import PrivacyConfig
from gitwarden.findings import SEVERITY_ERROR, Finding, mask_value

EMAIL_PATTERN = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![\w.-])")

_LOCAL_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b[A-Za-z]:[\\/]+Users[\\/]+([^\\/\s\"'<>|]+)"),
    re.compile(r"(?i)(?<![\w.:/-])/(?:home|users)/([^/\s\"'<>|]+)"),
)


class IdentifiersFileError(Exception):
    """Raised when the personal identifiers file is missing or unreadable."""


def load_identifiers(config: PrivacyConfig) -> list[str]:
    """Load personal identifiers from the configured file.

    Blank lines and lines starting with ``#`` are ignored.

    Args:
        config: Privacy configuration section.

    Returns:
        The list of identifier terms.

    Raises:
        IdentifiersFileError: If the file is missing or cannot be read.
    """
    path = locations.expand(config.identifiers_file)
    try:
        content = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise IdentifiersFileError(
            f"identifiers file missing: {path} — run 'gitwarden init', add entries, "
            "or set privacy.block_identifiers = false"
        ) from exc
    except OSError as exc:
        raise IdentifiersFileError(f"cannot read identifiers file {path}: {exc}") from exc
    entries: list[str] = []
    for line in content.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            entries.append(stripped)
    return entries


def scan_identifiers(
    text: str,
    identifiers: Sequence[str],
    *,
    allowlist: Iterable[str] = (),
    path: str | None = None,
) -> list[Finding]:
    """Scan text for personal identifier terms (case-insensitive substring match)."""
    allowed = {entry.casefold() for entry in allowlist}
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        folded_line = line.casefold()
        for term in identifiers:
            if not term or term.casefold() not in folded_line:
                continue
            if term.casefold() in allowed:
                continue
            key = (line_number, term.casefold())
            if key in seen:
                continue
            seen.add(key)
            masked = mask_value(term)
            findings.append(
                Finding(
                    rule="privacy.identifier",
                    severity=SEVERITY_ERROR,
                    path=path,
                    line=line_number,
                    message=(
                        f'personal identifier "{masked}" matched — remove it, add it to '
                        "privacy.identifiers_allowlist, or disable privacy.block_identifiers"
                    ),
                )
            )
    return findings


def scan_emails(
    text: str,
    *,
    allowlist: Iterable[str] = (),
    path: str | None = None,
) -> list[Finding]:
    """Scan text for email addresses, skipping configured allowlist entries."""
    allowed = {entry.casefold() for entry in allowlist}
    findings: list[Finding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        for match in EMAIL_PATTERN.finditer(line):
            value = match.group(0)
            if value.casefold() in allowed:
                continue
            masked = mask_value(value)
            findings.append(
                Finding(
                    rule="privacy.email",
                    severity=SEVERITY_ERROR,
                    path=path,
                    line=line_number,
                    message=(
                        f'email address "{masked}" matched — remove it or use a placeholder, '
                        "add it to privacy.emails_allowlist, or disable privacy.block_emails"
                    ),
                )
            )
    return findings


def scan_local_paths(
    text: str,
    *,
    placeholder_users: Iterable[str] = (),
    allowlist: Iterable[str] = (),
    path: str | None = None,
) -> list[Finding]:
    """Scan text for real machine user-directory paths.

    Paths whose username is in ``placeholder_users`` (for example ``C:/Users/me/...``)
    are ignored, as are paths starting with an allowlist entry.
    """
    placeholders = {user.casefold() for user in placeholder_users}
    allowed = [entry.casefold() for entry in allowlist if entry.strip()]
    findings: list[Finding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        seen_spans: set[tuple[int, int]] = set()
        for pattern in _LOCAL_PATH_PATTERNS:
            for match in pattern.finditer(line):
                if match.span() in seen_spans:
                    continue
                seen_spans.add(match.span())
                username = match.group(1).rstrip(".,;:")
                if username.casefold() in placeholders:
                    continue
                value = match.group(0)
                if any(value.casefold().startswith(entry) for entry in allowed):
                    continue
                masked = mask_value(value)
                findings.append(
                    Finding(
                        rule="privacy.local-path",
                        severity=SEVERITY_ERROR,
                        path=path,
                        line=line_number,
                        message=(
                            f'local machine path "{masked}" matched — replace it with a '
                            "placeholder path, add it to privacy.local_paths_allowlist, "
                            "or disable privacy.block_local_paths"
                        ),
                    )
                )
    return findings


def scan_privacy(
    text: str,
    config: PrivacyConfig,
    *,
    identifiers: Sequence[str] = (),
    path: str | None = None,
) -> list[Finding]:
    """Run all enabled privacy scans over text.

    Args:
        text: File content to scan.
        config: Privacy configuration section.
        identifiers: Pre-loaded personal identifier terms.
        path: Repository-relative path attached to findings.

    Returns:
        All privacy findings in line order per category.
    """
    findings: list[Finding] = []
    if config.block_identifiers:
        findings.extend(
            scan_identifiers(text, identifiers, allowlist=config.identifiers_allowlist, path=path)
        )
    if config.block_emails:
        findings.extend(scan_emails(text, allowlist=config.emails_allowlist, path=path))
    if config.block_local_paths:
        findings.extend(
            scan_local_paths(
                text,
                placeholder_users=config.allow_placeholder_users,
                allowlist=config.local_paths_allowlist,
                path=path,
            )
        )
    return findings
