# GitWarden

[![CI](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml)

**English** | [简体中文](README.zh-CN.md)

**Public-boundary guardrails for open-source repositories and AI coding agents.**

GitWarden turns repository hygiene rules into hard, verifiable gates: path allowlists, personal-identifier and secret scanning, pre-push test checks, and an audit command that verifies both the working tree and the full Git history.

> **Status:** v0.2.0 — local guard MVP plus optional AI public-boundary review; AI review templates, custom prompt files, and project requirements are on main for the next release. Zero third-party runtime dependencies (Python 3.11+ standard library only). PyPI publishing is not done yet; run from source for now.

## Why GitWarden

- Internal design docs, agent instruction files, IDE files, real names, and secrets can slip into a public repository through any AI coding agent or tool.
- Deleting files does not clean Git history, and local hooks can be skipped with `--no-verify`.
- GitWarden makes the public boundary a hard gate: policy as code in `.gitwarden.toml`, enforced by Git hooks, and verifiable with `gitwarden audit`.

## Features

- **`gitwarden init`** — generate `.gitwarden.toml` from tracked files after excluding built-in internal artifacts (`openspec/`, `AGENTS.md`, `CLAUDE.md`, `.cursor/`, `.idea/`, `*.iml`), create the identifiers template, write a launcher, and install hooks globally (default) or with `--local`. Existing hooks are chained and receive pre-push stdin correctly.
- **`gitwarden audit`** — audit tracked paths, file content, hook installation, and bypass records (`--local`), scan every commit's changed paths, author/committer emails, and added lines (`--history`), and emit stable machine-readable output (`--json`, including `next_steps` remediation guidance). Text output ends with a `Next steps:` block. With `[ai] enabled = true`, `--local` also runs AI review after static checks pass.
- **`gitwarden guide`** — use the configured `[ai]` provider to explain the project, compare its expected public layout with similar well-known open-source projects from model knowledge, and suggest which files should be public, reviewed, or kept local. Static privacy/secret preflight must pass first; path allowlist findings do not block guide. Supports `--json`.
- **`gitwarden status`** — show configuration validity, effective policy level and source, recent level changes, hook installation mode, launcher state, identifiers file, gitleaks availability, AI review readiness (without revealing key values), and recent bypass records. Supports `--json`.
- **`gitwarden doctor`** — check Python, Git, POSIX shell (Git Bash on Windows), config, policy resolution, identifiers file, launcher interpreter, installed hook files, optional gitleaks, and local AI review readiness (no network request). Supports `--json`.
- **`gitwarden discover`** — scan a directory tree (the user home directory by default) for Git repositories without modifying anything, reporting effective policy level/source, config validity, hook coverage, and repository-local `core.hooksPath` overrides. Supports `--max-depth` and `--json`.
- **`gitwarden level`** — show the effective policy level and source, or set a local per-repository override (`strict` / `standard` / `advisory` / `off`) with a required `--reason` recorded in `~/.config/gitwarden/levels.log`.
- **`gitwarden uninstall`** — remove GitWarden hooks and launcher, restore the previous `core.hooksPath`, and keep your config and identifiers file untouched.
- **Scanners** — path allowlist, personal identifiers list, email addresses, commit author/committer emails, local user paths, built-in secret patterns (private keys, GitHub tokens, `sk-` API keys, AWS access keys), and optional gitleaks integration (`auto` / `required` / `off`). Matched sensitive values are masked in reports.
- **Optional AI review** — configure an OpenAI-compatible or Anthropic-compatible endpoint, custom `base_url`, model, and API key source. When enabled, AI review runs as a second layer after static checks pass in `pre-commit`, `pre-push`, and `audit --local`. Defaults to blocking-on-error with fail-closed behavior; `advisory` mode is available. Built-in review templates, a repository-relative custom prompt file, and project-specific review requirements are supported.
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
gitwarden guide [--json]
gitwarden status [--json]
gitwarden doctor [--json]
gitwarden discover [PATH] [--max-depth N] [--json]
gitwarden level [strict|standard|advisory|off] [--reason TEXT]
gitwarden uninstall
```

Exit codes: `0` pass, `1` violations or failed checks, `2` usage or environment errors.

## AI agent quickstart

GitWarden can be fetched, installed, and driven by coding agents without manual downloads:

- **[skills/gitwarden/SKILL.md](skills/gitwarden/SKILL.md)** — ready-to-load Agent Skill with workflow and safety rules.
- **[docs/for-agents.md](docs/for-agents.md)** — install steps, harness notes, and copy-paste prompts.
- **[llms.txt](llms.txt)** — compact LLM-friendly project index.

Run without cloning (requires Python 3.11+, Git, and `uv`):

```bash
uvx --from git+https://github.com/changjun-zheng/gitwarden.git gitwarden --help
```

Copy-paste prompt for an agent:

> Clone or fetch GitWarden, read `skills/gitwarden/SKILL.md`, then inspect this repository with `gitwarden status --json`, `gitwarden doctor --json`, and `gitwarden audit --local --history --json`. Explain blocking findings using masked values and propose concrete fixes. Do not use `--no-verify`, do not lower the policy level, and do not print secrets.

## AI open-source guide

Run `gitwarden guide` before opening a repository (requires `[ai] enabled = true` in `.gitwarden.toml` and a configured model/API key):

```bash
gitwarden guide          # readable project summary and public-boundary advice
gitwarden guide --json   # stable machine-readable report
```

The guide first runs static privacy and secret checks over tracked files. If blocking findings exist, it prints them with next steps and makes no model request. Path allowlist findings do not block the guide because deciding whether `docs/` or other tracked paths belong in public is the point of the command.

When preflight passes, the model returns a short project summary, 2–4 similar open-source projects (from model knowledge, not live GitHub lookups), a typical public layout, per-path suggestions tagged `public`, `review`, or `keep-local`, and README suggestions. Guide output is advisory only and never modifies files or blocks commits.

## Configuration (`.gitwarden.toml`)

```toml
[project]
name = "my-repo"
visibility = "public"

[guard]
# strict (default, full public-boundary gate) / standard / advisory / off
level = "strict"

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
block_commit_emails = true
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

[ai]
# Optional second-layer AI review; off by default.
enabled = false
provider = "openai"                 # or "anthropic"
base_url = ""                       # empty = provider default; env GITWARDEN_AI_BASE_URL overrides
model = ""                          # required when enabled; env GITWARDEN_AI_MODEL overrides
api_key_env = "GITWARDEN_AI_API_KEY"
mode = "blocking"                   # "blocking" or "advisory"
template = "public-boundary"        # public-boundary / privacy / security / code-quality
prompt_file = ""                    # optional repo-relative UTF-8 prompt file (<= 32 KiB)
extra_instructions = ""             # optional project-specific requirements (<= 4000 chars)
timeout_seconds = 60
max_input_bytes = 120000
fail_closed = true
```

- A repository is protected when `.gitwarden.toml` exists at its root, or when a user-level default policy exists at `~/.config/gitwarden/policy.toml`. Without either, it passes through untouched while existing hooks are still chained.
- Precedence: local per-repository override (`~/.config/gitwarden/overrides.toml`, managed by `gitwarden level`) > repository `.gitwarden.toml` > user-level default policy.
- `pre-commit` checks staged paths and content. `pre-push` checks pushed commit paths, added lines, commit emails, the final pushed tree, and runs `[checks] pre_push` fail closed. Under `standard` / `advisory`, hooks scan added lines only and skip the full path allowlist, gitleaks, and pre-push commands; both levels still enforce the built-in internal-artifact path guard (`AGENTS.md`, `CLAUDE.md`, `openspec/`, `.cursor/`, `.idea/`, `*.iml`), and `standard` also blocks personal commit emails. See below.
- The personal identifiers file is one entry per line (`#` comments and blank lines ignored). A missing file blocks commits unless `block_identifiers = false`.
- API keys must never be placed in `.gitwarden.toml` (`api_key` is rejected as an unknown key). Use an environment variable or the per-user key file.

## User-wide policy and repository discovery

Use a user-level default when you want every local repository without its own `.gitwarden.toml` to inherit a baseline guard:

```toml
# ~/.config/gitwarden/policy.toml
[guard]
level = "standard"   # standard / advisory / off (strict requires a repository allowlist)
```

| Level | Hook behavior |
|---|---|
| `strict` | Default. Full public-boundary gate: allowlist, privacy, secrets (including optional gitleaks), `[checks] pre_push`, and AI review as configured. |
| `standard` | Blocks `secrets.*`, Git infrastructure errors, built-in internal-artifact paths (`path.internal-artifact`), and personal commit emails (`privacy.commit-email`). Other privacy, path, AI, and errors become warnings prefixed `[standard]`. Hooks scan added lines and built-in internal artifacts only; the full path allowlist, gitleaks, and pre-push commands are skipped. |
| `advisory` | All scan errors become warnings prefixed `[advisory]` and never block. Hooks scan added lines only; path allowlist, gitleaks, and pre-push commands are skipped. |
| `off` | Skip GitWarden checks entirely; existing hooks are still chained. |

If `policy.toml` is absent, repositories without `.gitwarden.toml` remain unprotected (backward compatible). Invalid user policy or override files fail closed.

Commit email checks allow GitHub noreply addresses, RFC 2606 placeholder domains (`example.com`/`example.org`/`example.net`, `.invalid`, `.test`, `.example`), and `privacy.emails_allowlist`. Personal addresses are reported masked as `privacy.commit-email`; add intentional maintainer addresses to `emails_allowlist` or set `block_commit_emails = false`. The check inspects local Git metadata only and does not rewrite history or verify GitHub account email linkage.

When `audit` reports findings, read the `Next steps:` block (or `next_steps` in JSON). It tells you whether files must be moved, credentials rotated, commit emails replaced, or history rewritten; GitWarden never rewrites history for you.

Discover repositories and inspect their effective coverage without changing anything:

```bash
gitwarden discover                  # scan the user home directory
gitwarden discover ~/projects --max-depth 4
gitwarden discover --json
```

Lower or disable enforcement for one repository, for example from an AI agent acting on an explicit user request:

```bash
gitwarden level                     # show effective level and latest recorded change
gitwarden level advisory --reason "legacy private repository"
gitwarden level off --reason "user asked to stop using GitWarden here"
```

`gitwarden level` writes `~/.config/gitwarden/overrides.toml` (never repository files) and appends an entry to `~/.config/gitwarden/levels.log` with timestamp, repository path, old/new level, and reason. `discover` reports repository-local `core.hooksPath` overrides (for example `scripts/git-hooks`) instead of modifying them silently. Local hooks remain bypassable with `git --no-verify`; level changes are intentionally traceable, not tamper-proof.

## Optional AI review

AI review is a second layer: static checks always run first and remain the hard gate. If static checks (or `[checks] pre_push` commands) have any blocking finding, GitWarden blocks and does not call a model.

Configure `.gitwarden.toml` for your endpoint:

```toml
[ai]
enabled = true
provider = "openai"                       # OpenAI-compatible
base_url = "https://api.example.com/v1"   # custom gateway/base URL
model = "your-model"
api_key_env = "MY_AI_API_KEY"             # or save key in ~/.config/gitwarden/ai_key
mode = "blocking"                         # or "advisory"
fail_closed = true
```

For an Anthropic-compatible endpoint use:

```toml
[ai]
enabled = true
provider = "anthropic"
base_url = "https://api.anthropic.com"    # /v1 is appended when missing
model = "your-claude-model"
api_key_env = "ANTHROPIC_API_KEY"
mode = "blocking"
```

Then provide the key via the configured environment variable (or write it as the first non-empty line of `~/.config/gitwarden/ai_key`):

```bash
export MY_AI_API_KEY="..."                  # shell only; never commit the key
uv run gitwarden doctor                     # checks settings/key locally, no network request
uv run gitwarden status                     # shows readiness without key value
uv run gitwarden audit --local              # static checks, then AI review when enabled
```

Protocol and behavior notes:

- **Endpoints:** OpenAI-compatible sends `POST {base_url}/chat/completions` with `Authorization: Bearer <key>`; Anthropic-compatible sends `POST {base_url}/v1/messages` (or `{base_url}/messages` if base ends with `/v1`) with `x-api-key` and `anthropic-version: 2023-06-01`.
- **Key resolution:** `ai.api_key_env` environment variable → `GITWARDEN_AI_API_KEY` fallback → `~/.config/gitwarden/ai_key`. Keys are never printed, logged, written to findings, or included in the request body.
- **Trigger points:** `pre-commit` (staged snapshot), `pre-push` (final pushed tree), and `audit --local` (tracked worktree) each run one AI request after static checks pass. `audit --history` does not call AI.
- **Findings:** AI findings use rule `ai.review` with `error` / `warning` / `info`. In `blocking` mode `error` blocks; `warning`/`info` are non-blocking. In `advisory` mode all AI findings become non-blocking (`[advisory]` prefix).
- **Failures:** missing key, timeout, HTTP error, or invalid response produce `ai.review-failed`; this blocks when `fail_closed = true` (default) and is a warning when false.
- **Data boundary:** the text snapshot is sorted, skips binary files, is clipped to `max_input_bytes` with a truncation marker, and is sent to the endpoint you configure. The prompt treats repository content as untrusted data to reduce prompt-injection risk. Enable it only with an endpoint you trust for your repository content.

### Review templates, custom prompts, and project requirements

Select a template or add repository-specific rules under `[ai]`:

```toml
[ai]
enabled = true
provider = "openai"
base_url = "https://api.example.com/v1"
model = "your-model"
template = "privacy"                          # privacy-only review
# template = "security"                       # security-focused review
# template = "code-quality"                   # code quality suggestions (try mode = "advisory")
# template = "public-boundary"                # default: full public-boundary review
prompt_file = "prompts/review.md"             # optional repo-relative path; replaces template task
extra_instructions = """
Never publish customer names or internal roadmap details.
Prefer reporting concrete file/line evidence.
"""
```

- **Built-in templates:** `public-boundary` (default full public-boundary review), `privacy` (privacy and personal-data exposure only), `security` (security risks only, e.g. hardcoded credentials, injection, unsafe execution), and `code-quality` (code quality and correctness suggestions only).
- **Custom prompt file:** `prompt_file` must be a repository-relative path, UTF-8, non-empty, and at most 32 KiB before trimming; absolute paths, drive paths, `~`, `..`, and symlink escapes are rejected. When set, its content replaces the selected template's task instructions.
- **Project-specific requirements:** `extra_instructions` is a single string (up to 4000 characters) appended after the template or custom prompt; use it for rules such as forbidden customer names or internal roadmap topics.
- **Prompt layering:** the fixed safety and JSON output contract is always retained (untrusted-data marking, JSON `findings` shape, no full secret echo, max 20 findings); then comes the task description (`prompt_file` or `template`); then `extra_instructions` is appended.
- **Failures and diagnostics:** a missing, unreadable, non-UTF-8, empty, oversize, or escaping prompt file produces `ai.review-failed`, follows `fail_closed`, and makes no model request; `status`/`doctor` show the template name, file path, and whether `extra_instructions` is configured without printing prompt contents or keys. `doctor` validates the prompt file locally without network access.

## Limitations and non-goals

- `--no-verify` bypasses local hooks and GitWarden cannot intercept it locally; user-level policy overrides are recorded locally but are not a tamper-proof boundary. Server-side protection (GitHub branch protection, push protection, CI workflow generation) is a future stage.
- `audit --history` only reports historical issues; it does not rewrite history. If sensitive content has entered history, stop publishing and clean history before pushing.
- GitWarden does not replace SAST, dependency scanning, or secret rotation; if a real secret was committed, rotate it immediately.
- AI review can miss or misclassify issues and does not modify code, fix findings, call tools, or guarantee compatibility with vendor-specific private extensions. Static checks, test gates, and human review remain necessary.
- v0.2.0 ships local P0 guardrails plus optional AI review; main also includes AI review templates, custom prompt files, user-level policy levels, repository discovery, and audited level changes (unreleased).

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

- [Requirements](docs/requirements.md)
- [Development process](docs/development-process.md)
- [ADR 0001: Optional AI review](docs/adr/0001-optional-ai-review.md)
- [ADR 0002: AI review templates and custom prompts](docs/adr/0002-ai-review-templates.md)
- [ADR 0003: User-level policy levels, local overrides, and repository discovery](docs/adr/0003-policy-levels-and-discovery.md)
- [ADR 0004: Built-in artifact guard, commit email checks, and audit next steps](docs/adr/0004-standard-artifact-guard-and-commit-privacy.md)
- [ADR 0005: AI open-source boundary guide](docs/adr/0005-ai-open-source-guide.md)
- [ADR 0006: Agent-first packaging and public entry](docs/adr/0006-agent-first-packaging.md)
- [For AI agents](docs/for-agents.md)

## License

[MIT](LICENSE)
