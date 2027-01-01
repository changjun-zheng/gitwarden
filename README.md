# GitWarden

[![CI](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml)

**Public-boundary guardrails for open-source repositories and AI coding agents.**

GitWarden turns repository hygiene rules into hard, verifiable gates: path allowlists, personal-identifier and secret scanning, pre-push test checks, and an audit command that verifies both the working tree and the full Git history.

> **Status:** v0.1.0 — local guard MVP. Zero third-party runtime dependencies (Python 3.11+ standard library only). PyPI publishing is not done yet; run from source for now.

## Why GitWarden

- Internal design docs, agent instruction files, IDE files, real names, and secrets can slip into a public repository through any AI coding agent or tool.
- Deleting files does not clean Git history, and local hooks can be skipped with `--no-verify`.
- GitWarden makes the public boundary a hard gate: policy as code in `.gitwarden.toml`, enforced by Git hooks, and verifiable with `gitwarden audit`.

## Features (v0.1.0)

- **`gitwarden init`** — generate `.gitwarden.toml` from tracked files after excluding built-in internal artifacts (`openspec/`, `AGENTS.md`, `CLAUDE.md`, `.cursor/`, `.idea/`, `*.iml`), create the identifiers template, write a launcher, and install hooks globally (default) or with `--local`. Existing hooks are chained and receive pre-push stdin correctly.
- **`gitwarden audit`** — audit tracked paths, file content, hook installation, and bypass records (`--local`), scan every commit's changed paths and added lines (`--history`), and emit stable machine-readable output (`--json`).
- **`gitwarden status`** — show configuration validity, hook installation mode, launcher state, identifiers file, gitleaks availability, and recent bypass records.
- **`gitwarden doctor`** — check Python, Git, POSIX shell (Git Bash on Windows), config, identifiers file, launcher interpreter, installed hook files, and optional gitleaks.
- **`gitwarden uninstall`** — remove GitWarden hooks and launcher, restore the previous `core.hooksPath`, and keep your config and identifiers file untouched.
- **Scanners** — path allowlist, personal identifiers list, email addresses, local user paths, built-in secret patterns (private keys, GitHub tokens, `sk-` API keys, AWS access keys), and optional gitleaks integration (`auto` / `required` / `off`). Matched sensitive values are masked in reports.
- **Explicit bypass** — `GITWARDEN_BYPASS="reason" git commit` (or `git push`) skips GitWarden checks and appends a JSON Lines record to `.git/gitwarden/bypass.log`, which `audit` reports. An empty reason never bypasses anything.

## Quick start

Requires Python 3.11+ and Git. On Windows, hooks run through Git Bash.

```bash
# From a clone of this repository
uv sync
uv run gitwarden init --yes          # global hooks (recommended), or add --local
uv run gitwarden audit --local --history
uv run gitwarden status
uv run gitwarden doctor
```

Hook commands:

```text
gitwarden init [--local] [--yes]
gitwarden audit [--local] [--history] [--json]
gitwarden status
gitwarden doctor
gitwarden uninstall
```

Exit codes: `0` pass, `1` violations or failed checks, `2` usage or environment errors.

## Configuration (`.gitwarden.toml`)

```toml
[project]
name = "my-repo"
visibility = "public"

[paths]
# Default-deny allowlist: paths outside this list block commit and push.
allow = [
  ".gitwarden.toml",
  "README.md",
  "LICENSE",
  "src/app/**/*.py",
  "tests/**/*.py",
]

[privacy]
block_identifiers = true
identifiers_file = "~/.config/gitwarden/identifiers.txt"
block_emails = true
block_local_paths = true
allow_placeholder_users = ["me", "user", "username", "yourname"]
# Optional exact-value exceptions:
identifiers_allowlist = []
emails_allowlist = []
local_paths_allowlist = []

[secrets]
builtin = true
# auto: use gitleaks when installed; required: block when missing; off: disable
gitleaks = "auto"
allowlist = []

[checks]
# Commands run in repository root before push; missing/failing commands block.
pre_push = ["ruff check .", "ruff format --check .", "pytest -q"]
```

- The repository is protected only when `.gitwarden.toml` exists at its root; repositories without it pass through untouched, while existing hooks are still chained.
- `pre-commit` checks staged paths and content. `pre-push` checks pushed commit paths, added lines, the final pushed tree, and runs `[checks] pre_push` fail closed.
- The personal identifiers file is one entry per line (`#` comments and blank lines ignored). A missing file blocks commits unless `block_identifiers = false`.

## Limitations and non-goals (MVP)

- `--no-verify` bypasses local hooks and GitWarden cannot intercept it locally; server-side protection (GitHub branch protection, push protection, CI workflow generation) is a future stage.
- `audit --history` only reports historical issues; it does not rewrite history. If sensitive content has entered history, stop publishing and clean history before pushing.
- GitWarden does not replace SAST, dependency scanning, or secret rotation; if a real secret was committed, rotate it immediately.
- Only local P0 guardrails are in scope for v0.1.0.

## Development

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
uv run gitwarden --help
```

Project documentation:

- [Requirements (MVP)](docs/requirements.md)
- [Development process](docs/development-process.md)

## License

[MIT](LICENSE)
