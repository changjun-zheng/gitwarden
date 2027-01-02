# ADR 0003: User-level policy levels, local overrides, and read-only repository discovery

- Status: Accepted
- Date: 2027-01-02
- Related: Issue #29, `docs/requirements.md` §4.15–4.18 / §5

## Context

GitWarden originally protected only repositories containing `.gitwarden.toml`.
Users with many local repositories want a baseline guard for all of them without
writing or dirtying every working tree. They also need a deliberate way to lower
or disable enforcement when a repository does not fit the strict public-boundary
model, including when the request comes through an AI coding agent.

Several constraints shape the design:

- `strict` relies on a per-repository path allowlist, so it cannot be applied
  globally to arbitrary private repositories without causing false blocks.
- Scanning a user's home directory can encounter large dependency/cache trees,
  permission errors, symlinks, and repositories whose local `core.hooksPath`
  overrides the global hooks.
- Local hooks are not tamper-proof. The goal is explicit, observable choices,
  not pretending that an agent with shell access cannot bypass them.
- Repositories without `.gitwarden.toml` must remain untouched unless the user
  opts into a user-level default policy.

## Options considered

1. **Write `.gitwarden.toml` into every discovered repository.** Rules become
   visible in each repository, but bulk edits dirty many working trees, require
   per-repository allowlists, and surprise users who later pull or commit.
2. **User-level default policy with per-repository local overrides and a
   read-only discovery command.** No repository files are created during
   discovery; every repository without its own config inherits the user default;
   a small CLI command records deliberate level changes.
3. **Only a one-off bypass environment variable.** Avoids new state but does not
   provide persistent lowering or a way for an agent to react to "stop using
   this" with an auditable action.

## Decision

Choose option 2:

- Add `[guard] level` to `.gitwarden.toml` with values `strict` (default),
  `standard`, `advisory`, and `off`. Existing configurations without `[guard]`
  keep strict behavior.
- Add optional user default at `~/.config/gitwarden/policy.toml` with
  `[guard] level` limited to `standard`, `advisory`, or `off`. When the file is
  absent, unconfigured repositories keep the legacy pass-through behavior.
- Add local per-repository overrides at `~/.config/gitwarden/overrides.toml`,
  managed atomically by `gitwarden level`. Precedence is:
  local override > repository `.gitwarden.toml` > user default.
- Enforcement semantics:
  - `strict`: unchanged full gate (path allowlist, privacy, secrets/gitleaks,
    pre-push commands, AI per repository config).
  - `standard`: only `secrets.*` and `git.*` findings block; other errors are
    downgraded to warnings prefixed `[standard]`; hook scans inspect added lines
    only and skip path allowlist, gitleaks, and pre-push commands; AI runs only
    when enabled by repository config and is also downgraded.
  - `advisory`: every scan error becomes a warning prefixed `[advisory]`; hooks
    scan added lines only and skip path allowlist, gitleaks, and pre-push
    commands.
  - `off`: skip GitWarden checks entirely while still chaining existing hooks.
    A local `off` override applies even when the repository config is invalid.
- Add `gitwarden level [LEVEL] --reason TEXT`:
  - reads the effective level, source, and latest recorded change;
  - requires a non-empty reason (max 500 characters, no control characters)
    when changing levels;
  - refuses `strict` on repositories without `.gitwarden.toml`;
  - appends a JSON Lines record (`timestamp`, `repo`, `old_level`,
    `old_source`, `new_level`, `reason`) to `~/.config/gitwarden/levels.log`;
  - does not modify files inside the repository.
- Add `gitwarden discover [PATH] [--max-depth N] [--json]`:
  - read-only scan, default root is the user home directory and default depth is
    6;
  - treats `.git` directories and `.git` files (worktrees) as repositories;
  - skips common dependency/cache/application-data directories, does not follow
    symlinked directories, and stops descending at a detected repository;
  - reports policy level/source, config state, hooks mode/problem, and protection
    status; detects repository-local `core.hooksPath` overrides without
    changing them.
- Invalid user policy or override files fail closed. `audit`, `status`, and
  `doctor` display effective policy details; `audit` reports `policy.disabled`
  for `off`.

## Consequences

- Users can opt into a low-friction baseline (`standard`) for all local
  repositories while keeping strict public-boundary protection for configured
  repositories.
- New repositories are covered automatically once the user default exists, with
  no per-repository setup and no working-tree pollution.
- Lowering or disabling enforcement through an agent becomes a concrete CLI
  action with a required reason and a local audit trail.
- `standard` and `advisory` do not run gitleaks or pre-push test commands and
  only scan added lines in hooks; they are intentionally lighter than `strict`.
- Repositories that set a repository-local `core.hooksPath` are reported but not
  silently modified; users must resolve those overrides themselves.
- Local overrides and logs are per-user/per-machine and are not a security
  boundary against users or agents that can edit config files or pass
  `--no-verify`.
