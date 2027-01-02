"""Scanning engine shared by hooks and audit."""

from __future__ import annotations

import shlex
import subprocess
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from gitwarden import ai, boundary, git, paths, policy, privacy, secrets
from gitwarden.config import Config
from gitwarden.findings import SEVERITY_ERROR, Finding

BINARY_PROBE_BYTES = 8192


@dataclass(frozen=True)
class HookReport:
    """Result of a hook evaluation."""

    protected: bool
    findings: tuple[Finding, ...]
    level: str | None = None
    level_source: str | None = None

    @property
    def ok(self) -> bool:
        """Whether no blocking finding was produced."""
        return not any(finding.blocking for finding in self.findings)


def _looks_binary(content: bytes) -> bool:
    return b"\x00" in content[:BINARY_PROBE_BYTES]


def load_identifiers_with_findings(config: Config, findings: list[Finding]) -> list[str]:
    """Load the identifiers list, appending a fail-closed finding when unavailable."""
    if not config.privacy.block_identifiers:
        return []
    try:
        return privacy.load_identifiers(config.privacy)
    except privacy.IdentifiersFileError as exc:
        findings.append(
            Finding(
                rule="privacy.identifiers-missing",
                severity=SEVERITY_ERROR,
                message=f"{exc} — create the file or set privacy.block_identifiers = false",
            )
        )
        return []


_load_identifiers = load_identifiers_with_findings


def _scan_text_files(
    files: Mapping[str, bytes], config: Config, identifiers: list[str]
) -> list[Finding]:
    findings: list[Finding] = []
    for path, content in files.items():
        if _looks_binary(content):
            continue
        text = content.decode("utf-8", errors="replace")
        findings.extend(
            privacy.scan_privacy(text, config.privacy, identifiers=identifiers, path=path)
        )
        if config.secrets.builtin:
            findings.extend(
                secrets.scan_builtin_secrets(text, allowlist=config.secrets.allowlist, path=path)
            )
    return findings


def _path_findings(
    policy: paths.PathPolicy,
    candidates: Iterable[str],
    *,
    deleted: Iterable[str] = (),
) -> list[Finding]:
    return boundary.path_policy_findings(policy, candidates, deleted=deleted)


def _commit_email_findings(repo: Path, commit: str, config: Config) -> list[Finding]:
    identity = git.commit_identity(repo, commit)
    return privacy.scan_commit_identities(
        commit,
        identity.author_email,
        identity.committer_email,
        config.privacy,
    )


def scan_snapshot(files: Mapping[str, bytes], config: Config) -> list[Finding]:
    """Scan a mapping of repository-relative paths to raw bytes.

    Runs path allowlist checks first, then privacy and secret scans over text
    files. Binary files are skipped for text-based privacy rules but still
    participate in the gitleaks snapshot.
    """
    findings = _path_findings(paths.PathPolicy.from_patterns(config.paths.allow), files.keys())
    identifiers = _load_identifiers(config, findings)
    findings.extend(_scan_text_files(files, config, identifiers))
    findings.extend(secrets.run_gitleaks_snapshot(files, config.secrets))
    return findings


def scan_added_line(
    line: git.AddedLine,
    config: Config,
    identifiers: list[str],
) -> list[Finding]:
    """Scan one added diff line with privacy and built-in secret rules."""
    raw_findings = privacy.scan_privacy(
        line.text, config.privacy, identifiers=identifiers, path=line.path
    )
    if config.secrets.builtin:
        raw_findings.extend(
            secrets.scan_builtin_secrets(
                line.text, allowlist=config.secrets.allowlist, path=line.path
            )
        )
    return [replace(finding, line=line.line) for finding in raw_findings]


_scan_added_line = scan_added_line


def _run_pre_push_check(command: str, repo: Path) -> Finding | None:
    try:
        argv = [arg.strip('"').strip("'") for arg in shlex.split(command, posix=False)]
    except ValueError as exc:
        return Finding(
            rule="checks.pre-push-failed",
            severity=SEVERITY_ERROR,
            message=(
                f"cannot parse pre-push check command {command!r}: {exc} — fix [checks] pre_push"
            ),
        )
    argv = [arg for arg in argv if arg]
    if not argv:
        return Finding(
            rule="checks.pre-push-failed",
            severity=SEVERITY_ERROR,
            message="empty pre-push check command — remove it or provide a command",
        )
    try:
        completed = subprocess.run(
            argv,
            cwd=repo,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        return Finding(
            rule="checks.pre-push-failed",
            severity=SEVERITY_ERROR,
            message=(
                f"pre-push check {command!r} could not be executed: {exc} — "
                "install it or update [checks] pre_push"
            ),
        )
    if completed.returncode != 0:
        output_lines = (completed.stdout + "\n" + completed.stderr).strip().splitlines()
        tail = " | ".join(output_lines[-5:]) if output_lines else ""
        detail = f": {tail}" if tail else ""
        return Finding(
            rule="checks.pre-push-failed",
            severity=SEVERITY_ERROR,
            message=(
                f"pre-push check {command!r} failed with exit code {completed.returncode}"
                f"{detail} — fix the failure before pushing"
            ),
        )
    return None


def _maybe_ai_review(
    files: Mapping[str, bytes], config: Config, findings: list[Finding], *, repo_root: Path
) -> None:
    """Append AI findings only when enabled and the static layer has no blocker."""
    if not config.ai.enabled or not files:
        return
    if any(finding.blocking for finding in findings):
        return
    findings.extend(ai.review_snapshot(files, config, repo_root=repo_root))


def _scan_staged_changes(repo: Path, config: Config) -> list[Finding]:
    """Scan added lines in the staged diff for non-strict pre-commit checks."""
    findings: list[Finding] = []
    identifiers = _load_identifiers(config, findings)
    for added in git.staged_added_lines(repo):
        findings.extend(scan_added_line(added, config, identifiers))
    return findings


def check_pre_commit(repo: Path) -> HookReport:
    """Evaluate the pre-commit guard for a repository.

    Repositories without ``.gitwarden.toml`` are covered only when a user-level
    default policy applies; otherwise they are left untouched.
    """
    guard = policy.resolve_guard(repo)
    if guard is None:
        return HookReport(protected=False, findings=())
    level = guard.effective.level
    source = guard.effective.source
    if level == "off":
        return HookReport(protected=False, findings=(), level=level, level_source=source)
    config = guard.config
    if level == "strict":
        files = git.index_files(repo)
        findings = scan_snapshot(files, config)
        _maybe_ai_review(files, config, findings, repo_root=repo)
        return HookReport(
            protected=True,
            findings=tuple(findings),
            level=level,
            level_source=source,
        )

    path_findings = boundary.internal_artifact_findings(
        git.staged_paths(repo), allow_patterns=config.paths.allow
    )
    findings = policy.apply_level(path_findings + _scan_staged_changes(repo, config), level)
    if config.ai.enabled and not any(finding.blocking for finding in findings):
        files = git.index_files(repo)
        if files:
            ai_findings = ai.review_snapshot(files, config, repo_root=repo)
            findings.extend(policy.apply_level(ai_findings, level))
    return HookReport(
        protected=True,
        findings=tuple(findings),
        level=level,
        level_source=source,
    )


def _check_pre_push_non_strict(
    repo: Path,
    stdin_text: str,
    config: Config,
    *,
    level: str,
    source: str,
) -> HookReport:
    """Evaluate pre-push for standard/advisory levels using changed commits only."""
    findings: list[Finding] = []
    identifiers = _load_identifiers(config, findings)
    try:
        updates = git.parse_push_updates(stdin_text)
        commits = git.commits_in_push(repo, updates)
    except git.GitError as exc:
        findings.append(
            Finding(
                rule="git.pre-push-input",
                severity=SEVERITY_ERROR,
                message=f"{exc} — fail closed; cannot determine pushed commits",
            )
        )
        return HookReport(
            protected=True,
            findings=tuple(findings),
            level=level,
            level_source=source,
        )

    for commit in commits:
        changes = git.changed_paths(repo, commit)
        deleted = [change.path for change in changes if change.status == "D"]
        findings.extend(
            boundary.internal_artifact_findings(
                [change.path for change in changes],
                allow_patterns=config.paths.allow,
                deleted=deleted,
                commit=commit,
            )
        )
        findings.extend(_commit_email_findings(repo, commit, config))
        for added in git.added_lines(repo, commit):
            for finding in scan_added_line(added, config, identifiers):
                findings.append(replace(finding, commit=commit))
    findings = policy.apply_level(findings, level)

    if config.ai.enabled and not any(finding.blocking for finding in findings):
        review_files: dict[str, bytes] = {}
        seen_shas: set[str] = set()
        tree_error = False
        for update in updates:
            if update.local_sha == git.ZERO_SHA or update.local_sha in seen_shas:
                continue
            seen_shas.add(update.local_sha)
            try:
                review_files.update(git.tree_files(repo, update.local_sha))
            except git.GitError as exc:
                tree_error = True
                findings.append(
                    Finding(
                        rule="git.pre-push-tree",
                        severity=SEVERITY_ERROR,
                        message=f"{exc} — fail closed; cannot inspect final pushed tree",
                    )
                )
        if not tree_error and review_files:
            ai_findings = ai.review_snapshot(review_files, config, repo_root=repo)
            findings.extend(policy.apply_level(ai_findings, level))

    return HookReport(
        protected=True,
        findings=tuple(findings),
        level=level,
        level_source=source,
    )


def check_pre_push(repo: Path, stdin_text: str) -> HookReport:
    """Evaluate the pre-push guard for the pushed ref updates on stdin."""
    guard = policy.resolve_guard(repo)
    if guard is None:
        return HookReport(protected=False, findings=())
    level = guard.effective.level
    source = guard.effective.source
    if level == "off":
        return HookReport(protected=False, findings=(), level=level, level_source=source)
    config = guard.config
    if level != "strict":
        return _check_pre_push_non_strict(repo, stdin_text, config, level=level, source=source)

    findings: list[Finding] = []
    identifiers = _load_identifiers(config, findings)

    try:
        updates = git.parse_push_updates(stdin_text)
        commits = git.commits_in_push(repo, updates)
    except git.GitError as exc:
        findings.append(
            Finding(
                rule="git.pre-push-input",
                severity=SEVERITY_ERROR,
                message=f"{exc} — fail closed; cannot determine pushed commits",
            )
        )
        return HookReport(
            protected=True, findings=tuple(findings), level=level, level_source=source
        )

    policy_paths = paths.PathPolicy.from_patterns(config.paths.allow)
    for commit in commits:
        findings.extend(_commit_email_findings(repo, commit, config))
        changes = git.changed_paths(repo, commit)
        deleted = [change.path for change in changes if change.status == "D"]
        for finding in _path_findings(
            policy_paths, [change.path for change in changes], deleted=deleted
        ):
            findings.append(replace(finding, commit=commit))
        for added in git.added_lines(repo, commit):
            for finding in scan_added_line(added, config, identifiers):
                findings.append(replace(finding, commit=commit))

    final_shas: list[str] = []
    review_files: dict[str, bytes] = {}
    for update in updates:
        if update.local_sha == git.ZERO_SHA:
            continue
        if update.local_sha not in final_shas:
            final_shas.append(update.local_sha)
    for sha in final_shas:
        try:
            files = git.tree_files(repo, sha)
        except git.GitError as exc:
            findings.append(
                Finding(
                    rule="git.pre-push-tree",
                    severity=SEVERITY_ERROR,
                    message=f"{exc} — fail closed; cannot inspect final pushed tree",
                )
            )
            continue
        review_files.update(files)
        for finding in _path_findings(policy_paths, files.keys()):
            findings.append(replace(finding, commit=sha))
        for finding in _scan_text_files(files, config, identifiers):
            findings.append(replace(finding, commit=sha))
        for finding in secrets.run_gitleaks_snapshot(files, config.secrets):
            findings.append(replace(finding, commit=sha))

    for command in config.checks.pre_push:
        failure = _run_pre_push_check(command, repo)
        if failure is not None:
            findings.append(failure)
    _maybe_ai_review(review_files, config, findings, repo_root=repo)
    return HookReport(
        protected=True,
        findings=tuple(findings),
        level=level,
        level_source=source,
    )
