---
name: gitwarden
description: Protect open-source repositories from publishing internal docs, personal data, or secrets. Use when the user asks to audit privacy or leak risks, add local commit/push guards, check commit emails or history, or get advice on what belongs in a public repository.
---

# GitWarden

GitWarden is a Python 3.11+ CLI with **zero third-party runtime dependencies**. It turns open-source public-boundary rules into local Git gates: path allowlists, personal-identifier and secret scanning, commit email checks, pre-push test commands, optional AI second-layer review, and an audit command covering both the current tree and Git history.

Use this skill when the user wants to:

- open-source a repository or check whether internal files, personal data, or secrets would be published;
- install pre-commit / pre-push protection for one repository or all local repositories;
- audit Git history for leaked files, personal commit emails, or secrets;
- understand what should be public vs kept local before publishing.

## Install or run

Requires Python 3.11+, Git, and a POSIX shell for hooks (Git Bash on Windows). `uv` is recommended for zero-install execution from the repository:

```bash
uvx --from git+https://github.com/changjun-zheng/gitwarden.git gitwarden --help
```

If `gitwarden` is already installed on `PATH`, call it directly. If the user cloned the repository, run commands from that checkout with `uv run gitwarden ...`. Do not ask the user to manually download files or configure hooks when you can run the CLI yourself.

## Standard workflow

1. **Inspect before changing anything.** In the target repository run:

   ```bash
   gitwarden status --json
   gitwarden doctor --json
   ```

   `doctor` is local-only and never makes a model request.

2. **Choose the installation scope.**
   - Current repository only: `gitwarden init --local --yes`
   - All local repositories (global hooks): `gitwarden init --yes` — only use global mode when the user asked for it or clearly agreed.

3. **Audit current files and history.**

   ```bash
   gitwarden audit --local --history --json
   ```

   Read `ok`, `exit_code`, `findings`, `summary`, and `next_steps`. Fix blocking findings before continuing. Report masked findings; never print full secrets or identifiers.

4. **Respect policy and safety boundaries.**
   - Never use `git commit --no-verify`, `git push --no-verify`, `GITWARDEN_BYPASS`, or weaken tests/rules on the user's behalf unless the user explicitly asks; any bypass must record a clear reason.
   - Never lower a repository level or use `gitwarden level` unless the user explicitly requests it. A non-empty `--reason` is required. Never silently edit `.gitwarden.toml` to hide findings.
   - Never write API keys into `.gitwarden.toml`, prompts, logs, or replies. Keys come from environment variables or the user-level key file.
   - If a real secret was committed, tell the user to rotate/revoke it first. History rewriting or repository rebuild requires explicit user approval.

5. **Optional AI review or guide.**
   - AI is a second layer; static checks remain the hard gate. Before sending repository content to a model endpoint, confirm the endpoint and get the user's explicit consent if it is not already configured.
   - `gitwarden guide --json` gives advisory project understanding and public-boundary suggestions after static preflight. It never edits files or blocks commits.
   - `gitwarden audit --json` includes `next_steps` for remediation.

6. **Re-run and report.** Re-run `gitwarden status --json` and `gitwarden audit --local --history --json` after changes. Report only commands actually run, their exit codes, and remaining risks.

## Commands and machine-readable output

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

- Exit codes: `0` pass, `1` violations or failed checks, `2` usage or environment error.
- `status --json` and `doctor --json` include `schema_version: 1`, `command`, and stable structured fields. `doctor --json` adds `ok`, `exit_code`, `checks`, and `summary`.
- `audit --json` includes `ok`, `exit_code`, `findings`, `summary`, `next_steps`, and `bypasses`.
- `discover --json` lists repositories with policy level/source and hook coverage without modifying anything.
- `guide --json` returns `ok`, `blocked_by`, project summary, similar projects, layout guidance, per-path suggestions (`public` / `review` / `keep-local`), and README suggestions.

## Limitations to tell the user

- Local hooks can be bypassed with `--no-verify`; GitWarden is a guardrail, not server-side enforcement.
- `audit --history` only reports historical issues; it does not rewrite history.
- GitWarden does not replace SAST, dependency scanning, or credential rotation.
- AI review and guide suggestions can be wrong or outdated; keep static checks, tests, and human judgment.
