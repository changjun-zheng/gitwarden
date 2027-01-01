# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2027-01-01

### Added

- Initial project skeleton: package layout, CLI entry point, tests, MIT license, and documentation baseline.
- CLI subcommand skeleton (`init`, `audit`, `status`, `doctor`, `uninstall`) with flag parsing and exit code conventions.
- Configuration loader and strict schema validation for `.gitwarden.toml`.
- Environment diagnostics via `gitwarden doctor` (Python, git, POSIX shell, config, identifiers file, launcher, optional gitleaks).
- GitHub Actions CI workflow (`lint` + cross-platform `test` matrix for Python 3.11–3.13).
- Scanning core modules: path allowlist matching, privacy scanners (identifiers, emails, local paths), built-in secret patterns, and optional gitleaks adapter (`auto`/`required`/`off`).
- Config-level allowlist fields: `privacy.identifiers_allowlist`, `privacy.emails_allowlist`, `privacy.local_paths_allowlist`, `secrets.allowlist`.
- Git data access layer (`git.py`) for index/tree blobs, commit diffs, added lines, pre-push ranges, and full history.
- `gitwarden init` workflow: allowlist generation with built-in exclusions, `.gitwarden.toml` generation, identifiers template, global/local hook installation with chained original hooks, and launcher generation; `--yes` for non-interactive use.
- Hook entry executor (`python -m gitwarden.hook_entry`): pre-commit staged-tree scanning, pre-push range/added-line/final-tree scanning with `[checks] pre_push` fail-closed execution, explicit `GITWARDEN_BYPASS` logging to `.git/gitwarden/bypass.log`, and buffered pre-push stdin so chained original hooks and GitWarden both receive push updates.
- `gitwarden audit` command: local tree/installation/bypass audit, `--history` full-history scan, human-readable report, and stable `--json` output with severity/rule/location/findings/summary/exit_code contract.
- `gitwarden status` overview, `gitwarden uninstall` CLI wiring with restored `core.hooksPath` reporting, and enhanced `doctor` launcher validation plus installed-hook checks.
- Dogfooding `.gitwarden.toml`, CI audit step, bilingual README documentation, and automated acceptance tests for all 15 MVP acceptance criteria (`tests/test_acceptance.py`).
