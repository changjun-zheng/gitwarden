# GitWarden for AI Agents

This page is the public entry point for AI coding agents that clone or fetch GitWarden. It intentionally contains no internal agent instructions: local `AGENTS.md` / `CLAUDE.md` files stay out of the public repository.

## Read these first

- **[skills/gitwarden/SKILL.md](../skills/gitwarden/SKILL.md)** — the ready-to-load Agent Skill with the full workflow and safety rules.
- **[llms.txt](../llms.txt)** — compact project index and quick commands.
- **[README.md](../README.md)** — complete user documentation.

## What GitWarden does

GitWarden is a Python 3.11+ CLI with zero third-party runtime dependencies. It provides:

- local Git hooks (`pre-commit` / `pre-push`) with path allowlists, privacy checks, secret scanning, commit email checks, and optional test gates;
- `gitwarden audit --local --history --json` for current-tree and full-history findings plus `next_steps`;
- policy levels (`strict` / `standard` / `advisory` / `off`), user-level defaults, and read-only repository discovery;
- optional AI second-layer review and `gitwarden guide` for open-source boundary advice;
- stable JSON outputs and exit codes for agent consumption.

## Install and run

Requires Python 3.11+, Git, and a POSIX shell for hooks (Git Bash on Windows). `uv` is recommended:

```bash
uvx --from git+https://github.com/changjun-zheng/gitwarden.git gitwarden --help
```

If you have a local clone, run `uv sync` once and use `uv run gitwarden ...` from that checkout. If `gitwarden` is already on `PATH`, use it directly. Do not require the user to manually download or configure files.

## Minimal safe workflow

```bash
# 1. Inspect the target repository
gitwarden status --json
gitwarden doctor --json

# 2. Install guards (repository-level unless the user explicitly wants all repos guarded)
gitwarden init --local --yes

# 3. Audit current tree and history
gitwarden audit --local --history --json

# 4. Fix blocking findings, then re-run audit until no blocking findings remain
```

Ask the user before choosing global hook installation (`gitwarden init --yes`). Never use `--no-verify`, `GITWARDEN_BYPASS`, lower the policy level, or weaken rules on the user's behalf unless they explicitly request it; level changes require a non-empty `--reason`.

## Copy-paste prompts

For a repository the user wants to open-source:

> Clone or fetch GitWarden, read `skills/gitwarden/SKILL.md`, then inspect this repository with `gitwarden status --json`, `gitwarden doctor --json`, and `gitwarden audit --local --history --json`. Explain blocking findings using masked values and propose concrete fixes. Do not use `--no-verify`, do not lower the policy level, and do not print secrets.

For a repository that should be guarded before future commits:

> Read `skills/gitwarden/SKILL.md` and initialize GitWarden for this repository only with `gitwarden init --local --yes`. Verify with `gitwarden audit --local --history --json` and report the commands and results.

For AI advice on the public boundary:

> Read `skills/gitwarden/SKILL.md` and run `gitwarden guide --json` if the repository already has an `[ai]` endpoint configured and the user approves sending the repository snapshot to that endpoint. Summarize project understanding, similar open-source layouts, and which paths should be public, reviewed, or kept local.

## Harness notes

- **Workbuddy / 豆包工作 / Claude Code**: load `skills/gitwarden/SKILL.md` as an Agent Skill (from a clone, copy the `skills/gitwarden` folder into the harness skill directory or point the agent at the file).
- **Codex and other repository-aware coding agents**: ask the agent to read `skills/gitwarden/SKILL.md` and `llms.txt`; run commands through the shell rather than copying files manually.
- **Any harness**: the CLI is the shared interface. JSON output with `schema_version` is the stable contract.

## Guardrails and limitations

- Local hooks can be bypassed with `--no-verify`; GitWarden is a guardrail, not server-side enforcement.
- `audit --history` only reports historical issues. If credentials were leaked, rotate/revoke them first; history rewriting or repository rebuild needs explicit user approval.
- AI review and `guide` output are advisory; static checks, tests, and human review remain the hard gate.
- Do not print or commit API keys, tokens, personal identifiers, or full sensitive values.
