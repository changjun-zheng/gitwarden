"""Repository auditing: local state, hook installation, history, and bypass log."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gitwarden import ai, boundary, bypass, engine, git, hooks, paths, policy, privacy, secrets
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

    @property
    def next_steps(self) -> tuple[str, ...]:
        """Actionable remediation guidance derived from the findings."""
        return build_next_steps(self.findings)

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
            "next_steps": list(self.next_steps),
            "bypasses": [dict(entry) for entry in self.bypasses],
        }


def build_next_steps(findings: tuple[Finding, ...] | list[Finding]) -> tuple[str, ...]:
    """Build beginner-friendly remediation guidance from audit findings.

    Args:
        findings: Findings produced by an audit or review.

    Returns:
        Ordered, de-duplicated next-step sentences.
    """
    steps: list[str] = []

    def add(step: str) -> None:
        if step not in steps:
            steps.append(step)

    rules = [finding.rule for finding in findings]
    if any(rule.startswith("secrets.") for rule in rules):
        add(
            "Rotate any exposed credential first, then remove it from the files and "
            "rewrite Git history before pushing."
        )
    if any(
        finding.rule in {"path.not-allowed", "path.internal-artifact"} and finding.commit
        for finding in findings
    ):
        add(
            "Disallowed or internal files exist in Git history: deleting them from the "
            "current tree is not enough — rewrite history or rebuild the repository "
            "before publishing."
        )
    if any(
        finding.rule in {"path.not-allowed", "path.internal-artifact"} and not finding.commit
        for finding in findings
    ):
        add(
            "Move disallowed or internal files outside the repository, or add a narrow "
            "[paths] allow rule if they are safe to publish."
        )
    if "privacy.commit-email" in rules:
        add(
            "Replace personal commit emails with a GitHub noreply address and rewrite "
            "existing commits before publishing (for example with git filter-repo --mailmap)."
        )
    if "privacy.identifiers-missing" in rules:
        add(
            "Create the local identifiers file (run 'gitwarden init') or set "
            "privacy.block_identifiers = false, then re-run the check."
        )
    if any(
        finding.rule.startswith("privacy.")
        and finding.rule != "privacy.commit-email"
        and finding.commit
        for finding in findings
    ):
        add(
            "Personal data exists in Git history: replace it with placeholders and rewrite "
            "history before publishing."
        )
    if any(
        finding.rule.startswith("privacy.")
        and finding.rule not in {"privacy.commit-email", "privacy.identifiers-missing"}
        and not finding.commit
        for finding in findings
    ):
        add(
            "Replace personal values with placeholders such as C:/Users/me/... and example "
            "email addresses, then re-run 'gitwarden audit'."
        )
    if any(rule.startswith(("config.", "policy.")) for rule in rules):
        add("Fix the configuration or policy error listed above, then re-run 'gitwarden audit'.")
    if any(rule.startswith("install.") for rule in rules):
        add("Run 'gitwarden init' (or 'gitwarden init --local') to repair hook installation.")
    if "ai.review-failed" in rules:
        add("Check [ai] configuration, API key, and network access, then re-run the check.")
    if "ai.review" in rules:
        add(
            "Review the AI findings above carefully; AI review can miss or misclassify "
            "issues and does not replace the static checks."
        )
    return tuple(steps)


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
    steps = report.next_steps
    if steps:
        lines.append("Next steps:")
        lines.extend(f"  - {step}" for step in steps)
    return "\n".join(lines)


def _audit_local(
    repo: Path, config: Config, *, level: str = "strict"
) -> tuple[list[Finding], list[dict[str, object]]]:
    scan_findings: list[Finding] = []
    tracked = git.tracked_paths(repo)
    if level == "strict":
        path_policy = paths.PathPolicy.from_patterns(config.paths.allow)
        scan_findings.extend(boundary.path_policy_findings(path_policy, tracked))
    elif level in {"standard", "advisory"}:
        scan_findings.extend(
            boundary.internal_artifact_findings(tracked, allow_patterns=config.paths.allow)
        )

    worktree_files = git.read_worktree_files(repo, tracked)
    identifiers = engine.load_identifiers_with_findings(config, scan_findings)
    for path, content in worktree_files.items():
        if b"\x00" in content[: engine.BINARY_PROBE_BYTES]:
            continue
        text = content.decode("utf-8", errors="replace")
        scan_findings.extend(
            privacy.scan_privacy(text, config.privacy, identifiers=identifiers, path=path)
        )
        if config.secrets.builtin:
            scan_findings.extend(
                secrets.scan_builtin_secrets(text, allowlist=config.secrets.allowlist, path=path)
            )
    scan_findings.extend(secrets.run_gitleaks_snapshot(worktree_files, config.secrets))
    scan_findings = policy.apply_level(scan_findings, level)
    findings: list[Finding] = list(scan_findings)
    if config.ai.enabled and worktree_files and not any(f.blocking for f in scan_findings):
        ai_findings = ai.review_snapshot(worktree_files, config, repo_root=repo)
        findings.extend(policy.apply_level(ai_findings, level))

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


def _audit_history(repo: Path, config: Config, *, level: str = "strict") -> list[Finding]:
    scan_findings: list[Finding] = []
    identifiers = engine.load_identifiers_with_findings(config, scan_findings)
    path_policy = paths.PathPolicy.from_patterns(config.paths.allow)
    for commit in git.all_commits(repo):
        changes = git.changed_paths(repo, commit)
        candidates = [change.path for change in changes]
        deleted = [change.path for change in changes if change.status == "D"]
        if level == "strict":
            scan_findings.extend(
                boundary.path_policy_findings(
                    path_policy, candidates, deleted=deleted, commit=commit
                )
            )
        elif level in {"standard", "advisory"}:
            scan_findings.extend(
                boundary.internal_artifact_findings(
                    candidates,
                    allow_patterns=config.paths.allow,
                    deleted=deleted,
                    commit=commit,
                )
            )
        identity = git.commit_identity(repo, commit)
        scan_findings.extend(
            privacy.scan_commit_identities(
                commit,
                identity.author_email,
                identity.committer_email,
                config.privacy,
            )
        )
        for added in git.added_lines(repo, commit):
            for finding in engine.scan_added_line(added, config, identifiers):
                scan_findings.append(
                    Finding(
                        rule=finding.rule,
                        severity=finding.severity,
                        path=finding.path,
                        line=finding.line,
                        commit=commit,
                        message=finding.message,
                    )
                )
    scan_findings.extend(secrets.run_gitleaks_history(repo, config.secrets))
    return policy.apply_level(scan_findings, level)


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
    repo_config: Config | None = None
    try:
        override_level = policy.local_override_level(repo)
    except ConfigError as exc:
        finding = Finding(
            rule="policy.invalid",
            severity=SEVERITY_ERROR,
            message=f"invalid user policy or overrides — fix them: {exc}",
        )
        return AuditReport(mode=mode, findings=(finding,))
    if override_level == "off":
        finding = Finding(
            rule="policy.disabled",
            severity=SEVERITY_INFO,
            message=(
                "GitWarden is disabled for this repository "
                f"(level=off, source={policy.SOURCE_LOCAL_OVERRIDE})"
            ),
        )
        return AuditReport(
            mode=mode,
            findings=(finding,),
            bypasses=tuple(bypass.read_bypass_log(repo)),
        )
    if config_path.exists():
        try:
            repo_config = load_repo_config(repo)
        except ConfigError as exc:
            finding = Finding(
                rule="config.invalid",
                severity=SEVERITY_ERROR,
                message=f"invalid configuration — fix .gitwarden.toml: {exc}",
            )
            return AuditReport(mode=mode, findings=(finding,))
    try:
        effective = policy.resolve_policy(repo, repo_config)
    except ConfigError as exc:
        finding = Finding(
            rule="policy.invalid",
            severity=SEVERITY_ERROR,
            message=f"invalid user policy or overrides — fix them: {exc}",
        )
        return AuditReport(mode=mode, findings=(finding,))
    if effective is None:
        finding = Finding(
            rule="config.missing",
            severity=SEVERITY_ERROR,
            message=".gitwarden.toml not found — run 'gitwarden init' to create one",
        )
        return AuditReport(mode=mode, findings=(finding,))
    if effective.level == "strict" and repo_config is None:
        finding = Finding(
            rule="policy.invalid",
            severity=SEVERITY_ERROR,
            message=(
                "strict requires a repository .gitwarden.toml — run 'gitwarden init' "
                "or lower the level"
            ),
        )
        return AuditReport(mode=mode, findings=(finding,))
    if effective.level == "off":
        finding = Finding(
            rule="policy.disabled",
            severity=SEVERITY_INFO,
            message=(
                f"GitWarden is disabled for this repository (level=off, source={effective.source})"
            ),
        )
        return AuditReport(
            mode=mode,
            findings=(finding,),
            bypasses=tuple(bypass.read_bypass_log(repo)),
        )

    config = repo_config or policy.default_runtime_config()
    findings: list[Finding] = []
    bypass_entries: list[dict[str, object]] = []
    if local:
        local_findings, bypass_entries = _audit_local(repo, config, level=effective.level)
        findings.extend(local_findings)
    if history:
        findings.extend(_audit_history(repo, config, level=effective.level))
    return AuditReport(
        mode=mode,
        findings=tuple(findings),
        bypasses=tuple(bypass_entries),
    )
