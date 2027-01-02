# ADR 0002: AI review templates and bounded custom prompt customization

- Status: Accepted
- Date: 2027-01-02
- Related: Issue #27, `docs/requirements.md` §4.14 / §5

## Context

M2 introduced one fixed AI review prompt for public-boundary checks. Users want
to switch review focus (privacy-only, security-only, code-quality suggestions),
provide a repository-specific prompt file, and add project-specific requirements
without losing the fixed safety rules and JSON output contract that keep AI
findings parseable and resistant to prompt injection from repository content.

Custom prompts also expand the attack surface: a path in repository configuration
must not be able to read arbitrary files outside the repository and send them to
a model endpoint.

## Options considered

1. **Single free-form prompt string only.** Simple, but duplicates the core
   untrusted-data/JSON contract in every repository and makes prompt injection
   guardrails easy to remove accidentally.
2. **Template + custom file replacement + extra instructions layered around a
   fixed contract.** Built-in templates cover common review focuses; a custom
   file can replace the task instructions; inline extra instructions add project
   rules; the fixed contract always stays present.
3. **Remote prompt templates or model-specific prompt packs.** Adds network
   dependencies, supply-chain risk, and provider coupling that conflict with the
   zero-dependency offline-first design.

## Decision

Choose option 2:

- Add `[ai] template` with built-in values `public-boundary` (default),
  `privacy`, `security`, and `code-quality`.
- Add `[ai] prompt_file` (optional): a relative path inside the repository root,
  validated at config parse time (no absolute/drive/`~` paths, no `..` segments,
  no control characters) and again at runtime (resolved path must stay inside
  the repository root, including symlink resolution). Content is UTF-8, non-empty
  after trimming, and at most 32 KiB. When set, it replaces the template's task
  instructions.
- Add `[ai] extra_instructions` (optional string, trimmed, at most 4000
  characters), appended after the task instructions for both templates and
  custom prompt files.
- Compose the effective system prompt in a fixed order:
  1. fixed safety preamble and JSON output contract (untrusted snapshot,
     masking, max 20 findings, strict JSON shape);
  2. task instructions (custom prompt file if present, otherwise selected
     template);
  3. optional project-specific requirements.
- Prompt file read/validation failures produce `ai.review-failed` before any
  model request and follow `fail_closed` semantics.
- `status` and `doctor` show `template`, `prompt_file`, and whether
  `extra_instructions` is configured, without printing prompt contents; `doctor`
  validates the prompt file locally without network access.

## Consequences

- Users can focus AI review on privacy, security, or code quality while keeping
  the same finding schema and static hard gate.
- Prompt files remain inside the repository and bounded in size, preventing
  arbitrary local file exfiltration through a malicious `.gitwarden.toml`.
- Custom prompts can still change model behavior and may cause false positives
  or negatives; static checks, tests, and human review remain required.
- Existing configurations remain compatible: defaults reproduce the original
  public-boundary system prompt behavior.
