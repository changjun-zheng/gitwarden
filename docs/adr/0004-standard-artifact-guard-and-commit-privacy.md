# ADR 0004: Built-in artifact guard at standard, commit email checks, and audit next steps

- Status: Accepted
- Date: 2027-01-02
- Related: Issue #31, `docs/requirements.md` §4.3 / §4.8 / §4.15; partially supersedes ADR 0003 `standard` semantics

## Context

A real incident showed three gaps in the M4 policy design:

- `standard` only blocked `secrets.*` and `git.*`, so a repository covered only by
  the user-level default could still commit `AGENTS.md`, `CLAUDE.md`, or
  `openspec/` files. This contradicts the main purpose of the user-level guard.
- Internal files are not the only leak. Git history also records author and
  committer email addresses; a project can contain clean files yet expose a
  personal email in every commit.
- Beginners often do not know what to do after seeing findings. A report that
  only lists rule IDs does not explain that deleting a file in a new commit does
  not remove it from history, or that an exposed secret must be rotated first.

The full strict allowlist still cannot run on arbitrary unconfigured
repositories: without a per-repository `[paths] allow`, every file would be
disallowed. The new guard must therefore be narrow and safe for all repositories.

## Decision

1. **Built-in internal artifact guard (`path.internal-artifact`)**
   - Move the built-in exclusion list into `boundary.py` and share it between
     `init`, hooks, and audit.
   - At `standard` and `strict`, block built-in internal artifacts unless they
     are explicitly matched by `[paths] allow`. `advisory` downgrades them to
     warnings; `off` skips them.
   - In strict mode the full allowlist still produces `path.not-allowed` for
     other paths. In standard/advisory hooks only staged or pushed changes are
     inspected; `audit --local` inspects the current tracked tree and
     `audit --history` inspects changed paths per commit.
2. **Commit identity check (`privacy.commit-email`)**
   - Add `[privacy] block_commit_emails` (default `true`).
   - Scan author and committer emails in `audit --history` and `pre-push`.
   - Allow GitHub noreply addresses (`*@users.noreply.github.com` and the
     `noreply` mailbox at `github.com` used by GitHub-generated merge commits), RFC 2606
     placeholder domains (`example.com/net/org`, `.invalid`, `.test`, `.example`),
     and configured `privacy.emails_allowlist` entries.
   - Report the address masked (`mask_value`) and keep this finding blocking at
     `standard`; it is downgraded at `advisory`.
   - This check is local and metadata-only; it does not verify GitHub email
     ownership or rewrite history.
3. **Actionable next steps in audit output**
   - `AuditReport.next_steps` derives de-duplicated guidance from findings and is
     emitted as `next_steps` in JSON and a `Next steps:` block in text output.
   - Guidance distinguishes current-tree issues from history residue, tells users
     to rotate secrets before rewriting history, suggests GitHub noreply plus
     history rewriting for personal commit emails, and points to `init` for hook
     repair.
   - GitWarden still does not modify history or delete files automatically.

## Consequences

- Unconfigured repositories covered by a user-level `standard` policy now block
  internal agent/spec artifacts before they enter history, without false-blocking
  ordinary project files.
- Repositories with a `[paths] allow` override for an internal artifact retain an
  explicit escape hatch; the override is part of the public repository config.
- `standard` becomes slightly stricter: `path.internal-artifact` and
  `privacy.commit-email` remain blocking while other non-secret findings still
  warn.
- Commit email checks can flag intentional public maintainer addresses; users can
  add them to `privacy.emails_allowlist` or disable `block_commit_emails`.
- Output changes are additive (`next_steps` in JSON); existing finding fields and
  exit codes stay unchanged.
