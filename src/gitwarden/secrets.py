"""Built-in secret patterns and the optional gitleaks adapter."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from gitwarden.config import SecretsConfig
from gitwarden.findings import SEVERITY_ERROR, Finding, mask_value
from gitwarden.paths import normalize_path

BUILTIN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "secrets.private-key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----"),
    ),
    (
        "secrets.github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("secrets.api-key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("secrets.aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
)


class GitleaksError(Exception):
    """Raised when gitleaks fails or produces an unusable report."""


def scan_builtin_secrets(
    text: str,
    *,
    allowlist: Iterable[str] = (),
    path: str | None = None,
) -> list[Finding]:
    """Scan text with built-in secret patterns.

    Args:
        text: File content to scan.
        allowlist: Exact matched values to ignore.
        path: Repository-relative path attached to findings.

    Returns:
        Findings for each matched secret pattern.
    """
    allowed = {entry for entry in allowlist if entry}
    findings: list[Finding] = []
    seen: set[tuple[int, str, str]] = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in BUILTIN_SECRET_PATTERNS:
            for match in pattern.finditer(line):
                value = match.group(0)
                if value in allowed:
                    continue
                key = (line_number, rule, value)
                if key in seen:
                    continue
                seen.add(key)
                masked = mask_value(value)
                findings.append(
                    Finding(
                        rule=rule,
                        severity=SEVERITY_ERROR,
                        path=path,
                        line=line_number,
                        message=(
                            f'possible secret "{masked}" matched — remove it and rotate the '
                            "credential if it was real, or add an exact entry to "
                            "[secrets] allowlist"
                        ),
                    )
                )
    return findings


def _run_gitleaks(
    args: list[str], *, cwd: Path | None = None
) -> subprocess.CompletedProcess[str] | None:
    """Run gitleaks, returning ``None`` when it cannot be executed."""
    try:
        return subprocess.run(
            args,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError:
        return None


def _first_entry(entry: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in entry and entry[key] is not None:
            return entry[key]
    return None


def _relative_report_path(raw_path: str, root: Path | None) -> str:
    text = raw_path.replace("\\", "/")
    if root is not None:
        root_posix = root.resolve().as_posix().rstrip("/")
        if text.startswith(root_posix + "/"):
            text = text[len(root_posix) + 1 :]
    while text.startswith("./"):
        text = text[2:]
    return normalize_path(text)


def _parse_gitleaks_report(
    stdout: str,
    *,
    root: Path | None = None,
    allowlist: Iterable[str] = (),
) -> list[Finding]:
    text = stdout.strip()
    if not text or text == "null":
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise GitleaksError(f"gitleaks returned invalid JSON report: {exc}") from exc
    if not isinstance(parsed, list):
        raise GitleaksError("gitleaks report must be a JSON array")

    allowed = [entry for entry in allowlist if entry]
    findings: list[Finding] = []
    for entry in parsed:
        if not isinstance(entry, dict):
            continue
        serialized = json.dumps(entry, ensure_ascii=False)
        if any(item in serialized for item in allowed):
            continue
        rule_id = str(_first_entry(entry, "RuleID", "ruleId") or "unknown")
        raw_file = str(_first_entry(entry, "File", "file") or "")
        file_path = _relative_report_path(raw_file, root) if raw_file else None
        start_line = _first_entry(entry, "StartLine", "startLine")
        line_number = int(start_line) if isinstance(start_line, int) and start_line > 0 else None
        commit = _first_entry(entry, "Commit", "commit")
        commit_sha = str(commit) if commit else None
        findings.append(
            Finding(
                rule="secrets.gitleaks",
                severity=SEVERITY_ERROR,
                path=file_path,
                line=line_number,
                commit=commit_sha,
                message=(
                    f'gitleaks rule "{rule_id}" matched — remove the secret and rotate the '
                    "credential if it was real"
                ),
            )
        )
    return findings


def _gitleaks_command(gitleaks_path: str, subcommand: str, target: str) -> list[str]:
    return [
        gitleaks_path,
        subcommand,
        "--no-banner",
        "--redact",
        "--exit-code",
        "0",
        "--report-format",
        "json",
        "--report-path",
        "-",
        "--log-level",
        "error",
        target,
    ]


def _execution_error(message: str) -> Finding:
    return Finding(
        rule="secrets.gitleaks-failed",
        severity=SEVERITY_ERROR,
        message=f'{message} — fail closed; fix gitleaks or set secrets.gitleaks = "off"',
    )


def _missing_required_error() -> Finding:
    return Finding(
        rule="secrets.gitleaks-missing",
        severity=SEVERITY_ERROR,
        message=(
            'gitleaks is required by [secrets] gitleaks = "required" but was not found on '
            "PATH — install gitleaks or change secrets.gitleaks"
        ),
    )


def _run_gitleaks_command(
    gitleaks_path: str,
    subcommand: str,
    target: str,
    *,
    root: Path | None,
    config: SecretsConfig,
) -> list[Finding]:
    result = _run_gitleaks(_gitleaks_command(gitleaks_path, subcommand, target), cwd=root)
    if result is None:
        return [_execution_error("failed to execute gitleaks")]
    if result.returncode != 0:
        detail = result.stderr.strip().splitlines()
        reason = detail[-1] if detail else f"exit code {result.returncode}"
        return [_execution_error(f"gitleaks failed: {reason}")]
    try:
        return _parse_gitleaks_report(result.stdout, root=root, allowlist=config.allowlist)
    except GitleaksError as exc:
        return [_execution_error(str(exc))]


def _gitleaks_executable(config: SecretsConfig) -> tuple[str | None, list[Finding]]:
    if config.gitleaks == "off":
        return None, []
    executable = shutil.which("gitleaks")
    if executable:
        return executable, []
    if config.gitleaks == "required":
        return None, [_missing_required_error()]
    return None, []


def _safe_snapshot_path(relative_path: str) -> Path | None:
    normalized = normalize_path(relative_path)
    if not normalized or normalized.startswith("/") or ":" in normalized:
        return None
    parts = normalized.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return Path(*parts)


def run_gitleaks_snapshot(files: Mapping[str, bytes], config: SecretsConfig) -> list[Finding]:
    """Run gitleaks over an in-memory snapshot of repository files.

    Args:
        files: Mapping of repository-relative POSIX paths to raw file bytes.
        config: Secrets configuration section.

    Returns:
        Gitleaks findings, or a fail-closed finding when required but unavailable/failing.
    """
    executable, early_findings = _gitleaks_executable(config)
    if early_findings or executable is None:
        return early_findings
    with tempfile.TemporaryDirectory(prefix="gitwarden-snapshot-") as temp_name:
        root = Path(temp_name)
        for relative_path, content in files.items():
            safe_path = _safe_snapshot_path(relative_path)
            if safe_path is None:
                continue
            destination = root / safe_path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
        return _run_gitleaks_command(executable, "dir", str(root), root=root, config=config)


def run_gitleaks_history(repo: Path, config: SecretsConfig) -> list[Finding]:
    """Run gitleaks over the full Git history of a repository.

    Args:
        repo: Repository root.
        config: Secrets configuration section.

    Returns:
        Gitleaks findings, or a fail-closed finding when required but unavailable/failing.
    """
    executable, early_findings = _gitleaks_executable(config)
    if early_findings or executable is None:
        return early_findings
    return _run_gitleaks_command(executable, "git", str(repo), root=repo, config=config)
