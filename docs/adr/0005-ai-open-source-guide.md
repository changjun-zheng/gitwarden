# ADR 0005: AI open-source boundary guide (`gitwarden guide`)

- Status: Accepted
- Date: 2027-01-02
- Related: Issue #33, `docs/requirements.md` §4.19

## Context

Static scanners can block known high-risk patterns, but beginners still struggle
with a broader question: "what should a public repository actually contain?"
Many first-time contributors push everything they have locally, including
requirements, implementation notes, agent instructions, test-account lists, and
personal configuration. This is not only a privacy problem; it also makes a
project harder for maintainers and visitors to understand.

GitWarden already has an optional second-layer AI reviewer configured with
OpenAI- or Anthropic-compatible endpoints. That reviewer is intentionally tied
to findings and blocking semantics. It does not help a user understand their
project or compare its public layout with established open-source projects.

Constraints:

- Runtime must stay pure standard library and reuse the existing `[ai]`
  configuration and key handling.
- A guide request sends repository content to an external model, so the same
  static privacy/secret preflight must run first and block sending when a real
  content risk is found.
- Path allowlist findings must not block the guide: deciding whether `docs/` or
  another path belongs in the public repository is exactly what the guide is
  for.
- The tool must not claim live GitHub research. Reference projects come from the
  model's general knowledge and may be outdated.
- Guide output is advice, not a gate: it must not automatically edit files or
  feed findings into blocking hooks.

## Decision

Add a dedicated `gitwarden guide [--json]` command backed by `guide.py`:

1. **Preflight** — read tracked working-tree files, run `engine.scan_snapshot`,
   filter out `path.*` findings, and return a non-OK report with `blocked_by`
   and remediation steps if any blocking privacy, secret, or identifier/tool
   configuration finding remains. No model request is sent when blocked.
2. **Model call** — expose `ai.complete_prompt(settings, system_prompt=...,
   user_prompt=...)` so guide reuses the existing OpenAI/Anthropic transport
   and key resolution. Use a fixed guide system prompt with the untrusted-data
   preamble and a guide-specific JSON contract; review templates, `prompt_file`,
   and `extra_instructions` do not alter the guide contract.
3. **Output contract** — accept `summary` (required), `similar_projects`,
   `typical_public_layout`, `suggestions` (`path`, `recommendation` in
   `public`/`review`/`keep-local`, `reason`, `action`), and
   `readme_suggestions`. Parse leniently for unknown recommendation values and
   bound counts and lengths.
4. **UX** — text output has clear sections (`Project summary`, `Similar
   open-source projects`, `Typical public layout`, `Public-boundary
   suggestions`, `README suggestions`); `--json` emits a stable schema with
   `schema_version = 1`, `command = "guide"`, `ok`, `blocked_by`, and advice
   fields. Exit codes follow `0` success / `1` preflight, config, or AI failure
   / `2` usage.
5. **Limits** — no live GitHub search/fetch, no multi-turn chat, no automatic
   file modification or README generation.

## Consequences

- Users can run one command before opening a repository to get a project
  summary, similar-project comparison, path-level public/keep-local advice, and
  README suggestions using their existing AI endpoint.
- Static safety remains first: personal data or secrets found by
  privacy/secret rules stop the model request and are reported masked.
- Path allowlist issues are intentionally ignored by preflight, so the guide can
  still help when internal documents are currently tracked.
- Similar-project examples reflect model knowledge rather than live repository
  state; the prompt tells the model not to claim live GitHub data, and output
  must be treated as advisory.
- Because the guide reuses `ai.complete_prompt`, existing review behavior and
  provider payloads remain unchanged (covered by existing AI tests).
