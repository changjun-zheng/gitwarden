# ADR 0006: Agent-first public entry, skill packaging, and machine-readable status

- Status: Accepted
- Date: 2027-01-02

## Context

AI coding agents increasingly find, clone, and run open-source tools on a user's behalf instead of asking the user to download and configure them manually. GitWarden's core value already fits this workflow: it is a zero-dependency CLI with fail-closed checks and machine-readable audit output. However, agents need a clear, public entry point that tells them how to install GitWarden, which commands to run first, how to interpret JSON and exit codes, and which safety boundaries they must not cross.

At the same time, GitWarden intentionally blocks `AGENTS.md`, `CLAUDE.md`, and similar files by default as internal artifacts. Publishing the maintainer's local agent handbook would both violate the project's public-boundary policy and risk leaking private workflow details.

## Decision

1. Expose a public, explicitly safe **Agent Skill** at `skills/gitwarden/SKILL.md` with trigger conditions, installation/run commands, a minimal safe workflow, JSON/exit-code contracts, and safety rules.
2. Add `llms.txt` and `docs/for-agents.md` as compact, public entry points for agents and model crawlers, linked from both READMEs.
3. Keep local `AGENTS.md` / `CLAUDE.md` ignored and untracked. Public agent guidance lives only in the files in item 1 and 2.
4. Add these paths to GitWarden's own `.gitwarden.toml` allowlist as an explicit opt-in, demonstrating the intended way for any project to publish intentional agent guidance without weakening the default built-in-artifact guard.
5. Add `--json` to `gitwarden status` and `gitwarden doctor` with `schema_version: 1`, stable field shapes, and unchanged default human-readable output and exit codes.
6. Keep release packaging (PyPI trusted publishing, release workflow) as a follow-up milestone item.

## Consequences

- Agents can fetch the repository, read `skills/gitwarden/SKILL.md` or `llms.txt`, install/run the CLI without manual setup, and know when to stop for user consent (global hooks, AI data sharing, policy downgrade, history rewrite).
- Public repository contents remain safe: no internal handbook, local paths, or personal configuration are exposed.
- Adding new public agent entry files requires an explicit `.gitwarden.toml` allow entry, which also serves as dogfooding for the product's opt-in model.
- `status --json` and `doctor --json` become compatibility surfaces; future changes to those schemas must bump `schema_version`.
