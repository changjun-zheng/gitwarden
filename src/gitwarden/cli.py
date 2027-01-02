"""Command-line entry point for GitWarden."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from gitwarden import __version__, discover, guide, policy
from gitwarden import hooks as hooks_module
from gitwarden.audit import format_report, run_audit
from gitwarden.config import POLICY_LEVELS, ConfigError
from gitwarden.doctor import format_result, report_to_dict, run_doctor
from gitwarden.exit_codes import EXIT_FAILURE, EXIT_OK, EXIT_USAGE
from gitwarden.git import GitError, find_repo_root
from gitwarden.hooks import HookError
from gitwarden.init import InitError, init_repository
from gitwarden.status import build_status, format_status


def _cmd_init(args: argparse.Namespace) -> int:
    """Handle the ``init`` command."""
    try:
        repo = find_repo_root()
    except GitError as exc:
        print(f"gitwarden init: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        result = init_repository(repo, local=args.local, assume_yes=args.yes)
    except (InitError, ConfigError, HookError, GitError) as exc:
        print(f"gitwarden init: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    for message in result.messages:
        print(message)
    return EXIT_OK


def _cmd_audit(args: argparse.Namespace) -> int:
    """Handle the ``audit`` command."""
    try:
        repo = find_repo_root()
    except GitError as exc:
        print(f"gitwarden audit: {exc}", file=sys.stderr)
        return EXIT_USAGE
    local = args.local or not args.history
    history = args.history
    try:
        report = run_audit(repo, local=local, history=history)
    except GitError as exc:
        print(f"gitwarden audit: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(format_report(report))
    return report.exit_code


def _cmd_guide(args: argparse.Namespace) -> int:
    """Handle the ``guide`` command."""
    try:
        repo = find_repo_root()
    except GitError as exc:
        print(f"gitwarden guide: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = guide.generate_guide(repo)
    except guide.GuideError as exc:
        print(f"gitwarden guide: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(guide.format_guide(report))
    return EXIT_OK if report.ok else EXIT_FAILURE


def _cmd_status(args: argparse.Namespace) -> int:
    """Handle the ``status`` command."""
    try:
        repo = find_repo_root()
    except GitError as exc:
        print(f"gitwarden status: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = build_status(repo)
    except (GitError, HookError) as exc:
        print(f"gitwarden status: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(format_status(report))
    return EXIT_OK


def _cmd_doctor(args: argparse.Namespace) -> int:
    """Handle the ``doctor`` command."""
    results = run_doctor()
    if args.json:
        print(json.dumps(report_to_dict(results), ensure_ascii=False, indent=2))
    else:
        for result in results:
            print(format_result(result))
    return EXIT_FAILURE if any(result.failed for result in results) else EXIT_OK


def _cmd_discover(args: argparse.Namespace) -> int:
    """Handle the ``discover`` command."""
    root = Path(args.path).expanduser() if args.path else Path.home()
    try:
        report = discover.scan_repositories(root, max_depth=args.max_depth)
    except discover.DiscoverError as exc:
        print(f"gitwarden discover: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(discover.format_report(report))
    return EXIT_OK


def _format_level_info(info: policy.RepoPolicyInfo) -> str:
    if info.effective is None:
        effective = "unprotected (no repository config or user default)"
    else:
        effective = f"{info.effective.level} ({info.effective.source})"
    lines = [
        f"Repository: {info.repo}",
        f"Effective level: {effective}",
        f"User default: {info.global_default or 'none'}",
        f"Repository config: {info.repo_config_level or 'none'}",
    ]
    if info.latest_change is None:
        lines.append("Recent level change: none")
    else:
        latest = info.latest_change
        lines.append(
            f"Recent level change: {latest.get('timestamp', '?')} "
            f"{latest.get('old_level', '?')} -> {latest.get('new_level', '?')}: "
            f"{latest.get('reason', '')}"
        )
    return "\n".join(lines)


def _cmd_level(args: argparse.Namespace) -> int:
    """Handle the ``level`` command."""
    try:
        repo = find_repo_root()
    except GitError as exc:
        print(f"gitwarden level: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.level is None:
        try:
            info = policy.describe_repo_policy(repo)
        except ConfigError as exc:
            print(f"gitwarden level: {exc}", file=sys.stderr)
            return EXIT_FAILURE
        print(_format_level_info(info))
        return EXIT_OK
    if args.reason is None or not args.reason.strip():
        print(
            "gitwarden level: --reason is required when changing a level",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        change = policy.set_repo_level(repo, args.level, args.reason)
    except ConfigError as exc:
        print(f"gitwarden level: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    print(
        f"Policy level updated: {change.old_level} -> {change.new_level} (reason: {change.reason})"
    )
    return EXIT_OK


def _cmd_uninstall(_args: argparse.Namespace) -> int:
    """Handle the ``uninstall`` command."""
    try:
        repo = find_repo_root()
    except GitError as exc:
        print(f"gitwarden uninstall: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        result = hooks_module.uninstall_hooks(repo)
    except (HookError, GitError) as exc:
        print(f"gitwarden uninstall: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    if result.mode == "none":
        print("GitWarden is not installed for this repository; nothing to do.")
        return EXIT_OK
    print(f"Removed GitWarden hooks ({result.mode} installation).")
    for item in result.removed_files:
        print(f"  removed: {item}")
    if result.restored_hooks_path is None:
        print("core.hooksPath restored (unset).")
    else:
        print(f"Restored core.hooksPath to: {result.restored_hooks_path}")
    print("Preserved .gitwarden.toml and identifiers file.")
    return EXIT_OK


_HANDLERS: dict[str, Callable[[argparse.Namespace], int]] = {
    "init": _cmd_init,
    "audit": _cmd_audit,
    "guide": _cmd_guide,
    "status": _cmd_status,
    "doctor": _cmd_doctor,
    "discover": _cmd_discover,
    "level": _cmd_level,
    "uninstall": _cmd_uninstall,
}


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser with all subcommands.

    Returns:
        The configured argument parser.
    """
    parser = argparse.ArgumentParser(
        prog="gitwarden",
        description=(
            "Public-boundary guardrails for open-source repositories and AI coding agents."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    init_parser = subparsers.add_parser(
        "init",
        help="Initialize GitWarden in the current repository",
        description="Generate configuration, install hooks, and create local templates.",
    )
    init_parser.add_argument(
        "--local",
        action="store_true",
        help="Install repository-level hooks only instead of global hooks",
    )
    init_parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Accept the generated allowlist without prompting",
    )

    audit_parser = subparsers.add_parser(
        "audit",
        help="Audit the current repository",
        description="Check the tracked tree, local hooks, and repository history.",
    )
    audit_parser.add_argument(
        "--local",
        action="store_true",
        help="Audit the tracked tree and local hook installation",
    )
    audit_parser.add_argument(
        "--history",
        action="store_true",
        help="Scan every commit in the repository history",
    )
    audit_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )

    guide_parser = subparsers.add_parser(
        "guide",
        help="Get AI advice on what belongs in a public repository",
        description=(
            "Use the configured AI provider to explain the project, compare it with "
            "similar open-source projects, and suggest which files should be public "
            "or kept local. Static privacy/secret checks run before any model request."
        ),
    )
    guide_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )

    status_parser = subparsers.add_parser(
        "status",
        help="Show the current protection status",
        description="Show configuration, policy level, hook installation, and bypass records.",
    )
    status_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Check dependencies and installation integrity",
        description="Verify Python, git, configuration, identifiers, launcher, and shell setup.",
    )
    doctor_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    discover_parser = subparsers.add_parser(
        "discover",
        help="Discover local Git repositories and their coverage",
        description=(
            "Scan a directory tree for Git repositories and report their policy level, "
            "configuration state, and hook coverage without modifying anything."
        ),
    )
    discover_parser.add_argument(
        "path",
        nargs="?",
        help="Directory to scan (default: user home directory)",
    )
    discover_parser.add_argument(
        "--max-depth",
        type=int,
        default=discover.DEFAULT_MAX_DEPTH,
        help=f"Maximum directory depth (default: {discover.DEFAULT_MAX_DEPTH})",
    )
    discover_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    level_parser = subparsers.add_parser(
        "level",
        help="Show or change the local enforcement level",
        description=(
            "Show the effective policy level and its source, or set a local per-repository "
            "override with a recorded reason."
        ),
    )
    level_parser.add_argument(
        "level",
        nargs="?",
        choices=POLICY_LEVELS,
        help="New local enforcement level",
    )
    level_parser.add_argument(
        "--reason",
        help="Required reason recorded when changing the level",
    )
    subparsers.add_parser(
        "uninstall",
        help="Remove GitWarden hooks and restore hook configuration",
        description="Remove installed hooks and launcher, restoring the previous hooks path.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the GitWarden command-line interface.

    Args:
        argv: Optional argument list; defaults to ``sys.argv[1:]``.

    Returns:
        Process exit code: 0 on success, 1 on findings or failed checks,
        2 on usage or environment errors.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_OK
    handler = _HANDLERS[args.command]
    return handler(args)
