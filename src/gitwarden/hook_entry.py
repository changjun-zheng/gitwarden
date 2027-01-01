"""Hook entry point invoked by the generated launcher."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from gitwarden import bypass, engine, git
from gitwarden.config import ConfigError
from gitwarden.findings import Finding, format_finding


def _fail(message: str) -> int:
    print(f"gitwarden: {message}", file=sys.stderr)
    return 1


def _print_findings(hook: str, findings: Sequence[Finding]) -> None:
    blocking = [item for item in findings if item.blocking]
    advisory = [item for item in findings if not item.blocking]
    if blocking:
        print(f"GitWarden {hook}: blocked with {len(blocking)} finding(s):", file=sys.stderr)
    if advisory:
        label = "advisory finding(s)" if not blocking else "non-blocking finding(s)"
        print(f"GitWarden {hook}: {len(advisory)} {label}:", file=sys.stderr)
    for finding in blocking + advisory:
        print(f"  {format_finding(finding)}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Run a GitWarden hook check.

    Args:
        argv: Hook name (``pre-commit`` or ``pre-push``) passed by Git.

    Returns:
        Process exit code: 0 allows, 1 blocks, 2 usage error.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in ("pre-commit", "pre-push"):
        print("usage: python -m gitwarden.hook_entry <pre-commit|pre-push>", file=sys.stderr)
        return 2
    hook = args[0]

    try:
        repo = git.find_repo_root()
    except git.GitError as exc:
        return _fail(str(exc))

    reason = bypass.bypass_reason()
    if reason is not None:
        try:
            log_path = bypass.record_bypass(repo, hook, reason)
        except OSError as exc:
            return _fail(f"cannot record bypass: {exc}")
        print(
            f"gitwarden: {hook} bypassed (reason: {reason}); recorded in {log_path}",
            file=sys.stderr,
        )
        return 0

    stdin_text = sys.stdin.read() if hook == "pre-push" else ""
    try:
        if hook == "pre-commit":
            report = engine.check_pre_commit(repo)
        else:
            report = engine.check_pre_push(repo, stdin_text)
    except ConfigError as exc:
        return _fail(f"invalid configuration — fail closed: {exc}")
    except git.GitError as exc:
        return _fail(f"git error — fail closed: {exc}")
    except Exception as exc:  # noqa: BLE001 - hooks must fail closed on unexpected errors
        return _fail(f"internal error — fail closed: {exc}")

    _print_findings(hook, report.findings)
    if not report.ok:
        print(
            "gitwarden: fix the findings above, or bypass with "
            'GITWARDEN_BYPASS="reason" (recorded in .git/gitwarden/bypass.log)',
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
