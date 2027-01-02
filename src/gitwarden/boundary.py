"""Built-in internal-artifact path guards shared by init, hooks, and audit."""

from __future__ import annotations

from collections.abc import Iterable

from gitwarden.findings import SEVERITY_ERROR, Finding
from gitwarden.paths import PathPolicy, normalize_path

EXCLUDED_DIR_NAMES = frozenset({"openspec", ".cursor", ".idea"})
EXCLUDED_FILENAMES = frozenset({"AGENTS.md", "CLAUDE.md"})
EXCLUDED_SUFFIXES: tuple[str, ...] = (".iml",)


def is_builtin_excluded(path: str) -> bool:
    """Return whether a path matches the built-in internal-artifact exclusions.

    Args:
        path: Repository-relative path.

    Returns:
        ``True`` when the path is an internal artifact that should stay local
        unless it is explicitly allowed by the repository configuration.
    """
    normalized = normalize_path(path)
    if not normalized:
        return False
    parts = normalized.split("/")
    if any(part in EXCLUDED_DIR_NAMES for part in parts[:-1]):
        return True
    filename = parts[-1]
    if filename in EXCLUDED_FILENAMES:
        return True
    return any(filename.endswith(suffix) for suffix in EXCLUDED_SUFFIXES)


def _internal_artifact_finding(path: str, *, commit: str | None = None) -> Finding:
    return Finding(
        rule="path.internal-artifact",
        severity=SEVERITY_ERROR,
        path=path,
        commit=commit,
        message=(
            f'internal artifact "{path}" should stay local, not in a public repository — '
            "move it outside the repository and remove it from Git history, or add it "
            "explicitly to [paths] allow if publishing it is intentional"
        ),
    )


def internal_artifact_findings(
    candidates: Iterable[str],
    *,
    allow_patterns: Iterable[str] = (),
    deleted: Iterable[str] = (),
    commit: str | None = None,
) -> list[Finding]:
    """Return findings for built-in internal artifacts that are not explicitly allowed.

    Args:
        candidates: Repository-relative paths to inspect.
        allow_patterns: Optional explicit allow patterns that override the built-in list.
        deleted: Paths being deleted and therefore allowed through.
        commit: Optional commit SHA attached to the finding.

    Returns:
        Findings with rule ``path.internal-artifact`` in input order, de-duplicated.
    """
    patterns = tuple(allow_patterns)
    allow_policy = PathPolicy.from_patterns(patterns) if patterns else None
    deleted_paths = {normalize_path(item) for item in deleted}
    findings: list[Finding] = []
    seen: set[str] = set()
    for raw in candidates:
        normalized = normalize_path(raw)
        if not normalized or normalized in seen or normalized in deleted_paths:
            continue
        seen.add(normalized)
        if not is_builtin_excluded(normalized):
            continue
        if allow_policy is not None and allow_policy.is_allowed(normalized):
            continue
        findings.append(_internal_artifact_finding(normalized, commit=commit))
    return findings


def path_policy_findings(
    policy: PathPolicy,
    candidates: Iterable[str],
    *,
    deleted: Iterable[str] = (),
    commit: str | None = None,
) -> list[Finding]:
    """Return strict allowlist findings, using a specific rule for internal artifacts.

    Args:
        policy: Strict allowlist policy.
        candidates: Repository-relative paths to inspect.
        deleted: Paths being deleted and therefore allowed through.
        commit: Optional commit SHA attached to findings.

    Returns:
        Findings in input order, de-duplicated. Built-in internal artifacts that are
        not explicitly allowed use ``path.internal-artifact``; other disallowed
        paths use ``path.not-allowed``.
    """
    deleted_paths = {normalize_path(item) for item in deleted}
    findings: list[Finding] = []
    seen: set[str] = set()
    for raw in candidates:
        normalized = normalize_path(raw)
        if not normalized or normalized in seen or normalized in deleted_paths:
            continue
        seen.add(normalized)
        if policy.is_allowed(normalized):
            continue
        if is_builtin_excluded(normalized):
            findings.append(_internal_artifact_finding(normalized, commit=commit))
        else:
            findings.append(
                Finding(
                    rule="path.not-allowed",
                    severity=SEVERITY_ERROR,
                    path=normalized,
                    commit=commit,
                    message=(
                        f'path "{normalized}" is not allowed by [paths] allow — '
                        "move it outside the repository, remove it, or add a narrow allow rule"
                    ),
                )
            )
    return findings
