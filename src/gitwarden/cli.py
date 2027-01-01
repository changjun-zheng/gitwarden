"""Command-line entry point for GitWarden."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from gitwarden import __version__

EXIT_OK = 0


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser.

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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the GitWarden command-line interface.

    Args:
        argv: Optional argument list; defaults to ``sys.argv[1:]``.

    Returns:
        Process exit code.
    """
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return EXIT_OK
