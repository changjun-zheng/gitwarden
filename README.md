# GitWarden

[![CI](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml)

**Public-boundary guardrails for open-source repositories and AI coding agents.**

GitWarden turns repository hygiene rules into hard, verifiable gates: path allowlists, personal-identifier and secret scanning, pre-push test checks, and an audit command that verifies both the working tree and the full Git history.

> **Status:** early development (M0). Nothing is released yet; commands and configuration below describe the planned MVP.

## Why GitWarden

- Internal design docs, agent instruction files, IDE files, real names, and secrets can slip into a public repository through any AI coding agent or tool.
- Deleting files does not clean Git history, and local hooks can be skipped with `--no-verify`.
- GitWarden makes the public boundary a hard gate: policy as code in `.gitwarden.toml`, enforced by Git hooks, and verifiable with `gitwarden audit`.

## Planned MVP features

- `gitwarden init` — generate `.gitwarden.toml`, install hooks (global by default, `--local` optional), create the identifiers template.
- `gitwarden audit` — audit the tracked tree, local hooks, and full history (`--local`, `--history`, `--json`).
- `gitwarden status` / `gitwarden doctor` / `gitwarden uninstall`.
- Path allowlist, personal identifier / email / local path scanning, built-in secret patterns, optional gitleaks integration.
- Pre-push lint/test gate, explicit and logged bypass, chained compatibility with existing hooks.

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
