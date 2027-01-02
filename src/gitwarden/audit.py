"""Repository auditing: local state, hook installation, history, and bypass log."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gitwarden import ai, bypass, engine, git, hooks, paths, privacy, secrets
from gitwarden.config import CONFIG_FILENAME, Config, ConfigError, load_repo_config
from gitwarden.findings import (
    SEVERITY_ERROR,
    SEVERITY_INFO,
    SEVERITY_WARNING,
    Finding,
    format_finding,
)

AUDIT_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class AuditReport:
    """Complete result of an audit run."""

    mode: str
    findings: tuple[Finding, ...]
    bypasses: tuple[dict[str, object], ...] = ()

    @property
    def blocking(self) -> tuple[Finding, ...]:
        """Findings that fail the audit."""
        return tuple(finding for finding in self.findings if finding.blocking)

    @property
    def ok(self) -> bool:
        """Whether no blocking findings were found."""
        return not self.blocking

    @property
    def exit_code(self) -> int:
        """CLI exit code semantics for this audit."""
        return 0 if self.ok else 1

    def summary(self) -> dict[str, Any]:
        """Return summary statistics for reports and JSON output."""
        counts = Counter(finding.severity for finding in self.findings)
        rules = Counter(finding.rule for finding in self.findings)
        return {
            "total": len(self.findings),
            "errors": counts.get(SEVERITY_ERROR, 0),
            "warnings": counts.get(SEVERITY_WARNING, 0),
            "infos": counts.get(SEVERITY_INFO, 0),
            "blocking": len(self.blocking),
            "rules": dict(sorted(rules.items())),
        }

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-serializable report."""
        return {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "command": "audit",
            "mode": self.mode,
            "ok": self.ok,
            "exit_code": self.exit_code,
            "findings": [finding.to_dict() for finding in self.findings],
            "summary": self.summary(),
            "bypasses": [dict(entry) for entry in self.bypasses],
        }


def format_report(report: AuditReport) -> str:
    """Format a human-readable audit report."""
    lines = [f"GitWarden audit ({report.mode}):"]
    if not report.findings:
        lines.append("  no findings")
    else:
        for finding in report.findings:
            lines.append(f"  {format_finding(finding)}")
    stats = report.summary()
    lines.append(
        "Summary: "
        f"{stats['errors']} error(s), {stats['warnings']} warning(s), "
        f"{stats['infos']} info(s) — "
        + ("passed" if report.ok else "blocked")
        + f" (exit {report.exit_code})"
    )
    return "\n".join(lines)


def _path_findings(policy: paths.PathPolicy, candidates: list[str]) -> list[Finding]:
    return [
        Finding(
            rule="path.not-allowed",
            severity=SEVERITY_ERROR,
            path=path,
            message=(
                f'path "{path}" is not allowed by [paths] allow — move it, remove it, '
                "or add an allow rule"
            ),
        )
        for path in policy.disallowed(candidates)
    ]


def _audit_local(repo: Path, config: Config) -> tuple[list[Finding], list[dict[str, object]]]:
    findings: list[Finding] = []
    tracked = git.tracked_paths(repo)
    policy = paths.PathPolicy.from_patterns(config.paths.allow)
    findings.extend(_path_findings(policy, tracked))

    worktree_files = git.read_worktree_files(repo, tracked)
    identifiers = engine.load_identifiers_with_findings(config, findings)
    for path, content in worktree_files.items():
        if b"\x00" in content[: engine.BINARY_PROBE_BYTES]:
            continue
        text = content.decode("utf-8", errors="replace")
        findings.extend(
            privacy.scan_privacy(text, config.privacy, identifiers=identifiers, path=path)
        )
        if config.secrets.builtin:
            findings.extend(
                secrets.scan_builtin_secrets(text, allowlist=config.secrets.allowlist, path=path)
            )
    findings.extend(secrets.run_gitleaks_snapshot(worktree_files, config.secrets))
    if config.ai.enabled and worktree_files and not any(finding.blocking for finding in findings):
        findings.extend(ai.review_snapshot(worktree_files, config, repo_root=repo))

    install = hooks.inspect_install(repo)
    if install.mode == "none":
        findings.append(
            Finding(
                rule="install.not-installed",
                severity=SEVERITY_ERROR,
                message=(
                    "GitWarden hooks are not installed for this repository — "
                    "run 'gitwarden init' or 'gitwarden init --local'"
                ),
            )
        )
    else:
        if install.missing_hooks:
            findings.append(
                Finding(
                    rule="install.hooks-missing",
                    severity=SEVERITY_ERROR,
                    message=(
                        "missing GitWarden hook file(s): "
                        + ", ".join(install.missing_hooks)
                        + " — run 'gitwarden init' to reinstall"
                    ),
                )
            )
        if install.launcher_problem:
            findings.append(
                Finding(
                    rule="install.launcher-invalid",
                    severity=SEVERITY_ERROR,
                    message=f"{install.launcher_problem} — run 'gitwarden init' to refresh",
                )
            )

    bypass_entries = bypass.read_bypass_log(repo)
    for entry in bypass_entries:
        timestamp = entry.get("timestamp", "unknown time")
        hook = entry.get("hook", "unknown hook")
        reason = entry.get("reason", "")
        findings.append(
            Finding(
                rule="bypass.recorded",
                severity=SEVERITY_INFO,
                message=f"bypassed {hook} at {timestamp}: {reason}",
            )
        )
    return findings, bypass_entries


def _audit_history(repo: Path, config: Config) -> list[Finding]:
    findings: list[Finding] = []
    identifiers = engine.load_identifiers_with_findings(config, findings)
    policy = paths.PathPolicy.from_patterns(config.paths.allow)
    for commit in git.all_commits(repo):
        changes = git.changed_paths(repo, commit)
        deleted = [change.path for change in changes if change.status == "D"]
        for path in policy.disallowed([change.path for change in changes], deleted=deleted):
            findings.append(
                Finding(
                    rule="path.not-allowed",
                    severity=SEVERITY_ERROR,
                    path=path,
                    commit=commit,
                    message=(
                        f'path "{path}" is not allowed by [paths] allow — remove it from '
                        "history or rewrite history before publishing"
                    ),
                )
            )
        for added in git.added_lines(repo, commit):
            for finding in engine.scan_added_line(added, config, identifiers):
                findings.append(
                    Finding(
                        rule=finding.rule,
                        severity=finding.severity,
                        path=finding.path,
                        line=finding.line,
                        commit=commit,
                        message=finding.message,
                    )
                )
    findings.extend(secrets.run_gitleaks_history(repo, config.secrets))
    return findings


def run_audit(
    repo: Path,
    *,
    local: bool = True,
    history: bool = False,
) -> AuditReport:
    """Audit a repository.

    Args:
        repo: Repository root.
        local: Audit the tracked tree, local installation, and bypass log.
        history: Audit every commit in history.

    Returns:
        An audit report; configuration problems are reported as blocking findings.
    """
    modes: list[str] = []
    if local:
        modes.append("local")
    if history:
        modes.append("history")
    mode = "+".join(modes) if modes else "local"

    config_path = repo / CONFIG_FILENAME
    if not config_path.exists():
        finding = Finding(
            rule="config.missing",
            severity=SEVERITY_ERROR,
            message=".gitwarden.toml not found — run 'gitwarden init' to create one",
        )
        return AuditReport(mode=mode, findings=(finding,))
    try:
        config = load_repo_config(repo)
    except ConfigError as exc:
        finding = Finding(
            rule="config.invalid",
            severity=SEVERITY_ERROR,
            message=f"invalid configuration — fix .gitwarden.toml: {exc}",
        )
        return AuditReport(mode=mode, findings=(finding,))

    findings: list[Finding] = []
    bypass_entries: list[dict[str, object]] = []
    if local:
        local_findings, bypass_entries = _audit_local(repo, config)
        findings.extend(local_findings)
    if history:
        findings.extend(_audit_history(repo, config))
    return AuditReport(
        mode=mode,
        findings=tuple(findings),
        bypasses=tuple(bypass_entries),
    )
