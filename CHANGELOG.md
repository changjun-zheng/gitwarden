# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- AI review templates selectable via `[ai] template`: `public-boundary` (default), `privacy`, `security`, and `code-quality`.
- Optional custom prompt file via `[ai] prompt_file` (repository-relative UTF-8, max 32 KiB) that replaces the template task instructions while preserving the fixed untrusted-data and JSON output contract; path traversal, symlink escape, empty, oversize, and invalid files fail closed before any model request.
- Optional project-specific review requirements via `[ai] extra_instructions` (max 4000 characters) appended after the template or custom prompt.
- `gitwarden status` and `gitwarden doctor` report the selected template, prompt file, and whether extra instructions are configured without printing prompt contents or keys; `doctor` validates the prompt file locally without network access.
- `gitwarden init` generated configuration includes the new `[ai]` fields with safe defaults.
- Requirements §4.14, ADR `docs/adr/0002-ai-review-templates.md`, bilingual README examples, and acceptance tests 21–23.
- Policy levels via `[guard] level`: `strict` (default, unchanged full gate), `standard` (blocks only `secrets.*` and `git.*`; privacy/path/AI downgraded), `advisory` (warn-only), and `off` (skip GitWarden checks while chaining existing hooks).
- Optional user-level default policy at `~/.config/gitwarden/policy.toml` (`standard` / `advisory` / `off`) for repositories without `.gitwarden.toml`; precedence is local override > repository config > user default, and absent user policy preserves prior pass-through behavior.
- `gitwarden level` command to inspect effective level/source and set local per-repository overrides (`~/.config/gitwarden/overrides.toml`) with a required `--reason`; changes are appended as JSON Lines to `~/.config/gitwarden/levels.log` without touching repository files.
- `gitwarden discover [PATH] [--max-depth N] [--json]` read-only repository scanner that skips heavy/cache directories and symlinks, reports level/source/config/hook coverage, and flags repository-local `core.hooksPath` overrides without modifying them.
- `status`, `audit`, and `doctor` integration for policy levels; invalid user policy/override files fail closed; `init` writes `[guard] level = "strict"`.
- Requirements §4.15–4.18, ADR `docs/adr/0003-policy-levels-and-discovery.md`, bilingual README policy/discovery sections, and acceptance tests 24–27.
- Built-in internal-artifact path guard (`path.internal-artifact`) now blocks `AGENTS.md`, `CLAUDE.md`, `openspec/`, `.cursor/`, `.idea/`, and `*.iml` at `standard` and `strict` unless explicitly allowed in `[paths] allow`; `advisory` only warns.
- Commit author/committer email check (`privacy.block_commit_emails`, default `true`) scans history and `pre-push`; personal emails produce masked `privacy.commit-email` findings (blocking at `standard`), while GitHub noreply, placeholder domains, and `privacy.emails_allowlist` are allowed.
- `gitwarden audit` now emits actionable `next_steps` in JSON and a `Next steps:` block in text, distinguishing current-tree issues from history residue and reminding users to rotate secrets and rewrite history before publishing.
- Requirements §4.3 / §4.8 / §4.15 / §5 / §6, ADR `docs/adr/0004-standard-artifact-guard-and-commit-privacy.md`, bilingual README updates, and acceptance test 28.
- `gitwarden guide [--json]` AI open-source advisor: runs static privacy/secret preflight (path allowlist findings do not block), then asks the configured OpenAI/Anthropic-compatible model to explain the project, compare similar open-source layouts from model knowledge, and return per-path `public`/`review`/`keep-local` suggestions plus README advice.
- `ai.complete_prompt` shared provider call; fixed guide prompt/JSON contract independent of review templates and `prompt_file`; bounded parsing (summary, similar projects, typical layout, suggestions, README suggestions); exit codes `0`/`1`/`2` and stable guide JSON schema.
- Requirements §4.19, ADR `docs/adr/0005-ai-open-source-guide.md`, bilingual README guide sections, and acceptance test 29.
- `gitwarden status --json` and `gitwarden doctor --json`: stable machine-readable reports with `schema_version: 1`, structured status/doctor fields, exit-code semantics, and unchanged human-readable defaults.
- Requirements §4.1/§4.4/§4.5/§6, bilingual README command docs, and acceptance test 30 for status/doctor JSON output.
- Agent-first public entry points: `skills/gitwarden/SKILL.md` (install/run steps, safe workflow, JSON/exit-code contract, safety rules), `llms.txt`, and `docs/for-agents.md`; bilingual README AI Agent Quickstart and copy-paste prompts.
- `.gitwarden.toml` explicitly allows the new public agent entry files while local `AGENTS.md` / `CLAUDE.md` stay ignored; ADR `docs/adr/0006-agent-first-packaging.md`, requirements §4.20, development-process M7, and acceptance test 31.

## [0.2.0] - 2027-01-02

### Added

- Optional second-layer AI public-boundary review (`[ai]` table in `.gitwarden.toml`) supporting custom OpenAI-compatible (`/chat/completions`) and Anthropic-compatible (`/v1/messages`) endpoints, custom base URLs, models, and API key sources.
- AI review runs automatically after static checks pass in `pre-commit`, `pre-push`, and `audit --local`; static failures block first and skip any model request.
- Configurable `blocking` / `advisory` modes, bounded input payloads (`max_input_bytes`), request timeout, validated JSON findings (`ai.review`, max 20), and fail-closed errors (`ai.review-failed`, configurable with `fail_closed`).
- Runtime API key resolution via the configured environment variable (default `GITWARDEN_AI_API_KEY`) or `~/.config/gitwarden/ai_key`; inline keys are rejected in configuration and never printed or sent in request bodies.
- `gitwarden status` and `gitwarden doctor` now report AI review readiness without revealing key values or making network calls.
- `gitwarden init` generates a disabled `[ai]` section in new configurations.
- Documentation and tests: requirements §4.13, ADR `docs/adr/0001-optional-ai-review.md`, bilingual README AI setup examples, and mocked-HTTP test coverage.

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
