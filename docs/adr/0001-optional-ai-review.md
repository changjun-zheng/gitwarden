# ADR 0001: Optional AI public-boundary review as a second layer

- Status: Accepted
- Date: 2027-01-02
- Related: Issue #25, `docs/requirements.md` §4.13 / §5

## Context

GitWarden's deterministic static checks (path allowlist, privacy patterns, built-in
secret patterns, optional gitleaks, pre-push commands) are fast, offline, and
predictable, but they cannot recognize every semantic public-disclosure risk:
internal business context, private roadmap details, customer/vendor names, or
agent instruction fragments that do not match a fixed pattern.

Users asked for an optional second review layer using their own OpenAI-compatible
or Anthropic-compatible endpoint, custom base URL, model, and API key. The project
must remain a zero-dependency, standard-library-only Python CLI, must not store
secrets in the repository, and must not let a non-deterministic model weaken the
existing hard gate.

## Decision

1. **Static checks remain the first and non-negotiable hard gate.** AI review runs
   only after the static layer (and pre-push commands) produced no blocking
   findings. If static checks block, no snapshot is sent to a model.
2. **Opt-in configuration in `.gitwarden.toml`.** A new `[ai]` table defaults to
   `enabled = false`. Fields: `provider` (`openai` or `anthropic`), `base_url`
   (empty means provider default), `model` (required when enabled), `api_key_env`,
   `mode` (`blocking` or `advisory`), `timeout_seconds`, `max_input_bytes`, and
   `fail_closed`. An inline `api_key` field is rejected as an unknown key.
3. **Zero-dependency HTTP client.** `urllib.request` calls:
   - OpenAI-compatible: `POST {base_url}/chat/completions` with
     `Authorization: Bearer <key>`, standard `messages` array.
   - Anthropic-compatible: `POST {base_url}/v1/messages` (or `{base_url}/messages`
     when the base already ends with `/v1`) with `x-api-key` and
     `anthropic-version: 2023-06-01`, `system`, `messages`, and `max_tokens`.
   `GITWARDEN_AI_BASE_URL` and `GITWARDEN_AI_MODEL` may override config values.
4. **Runtime API key resolution, never persisted in the repo.** Look up the
   environment variable named by `ai.api_key_env` (default
   `GITWARDEN_AI_API_KEY`), then `GITWARDEN_AI_API_KEY` as fallback, then the first
   non-empty line of `~/.config/gitwarden/ai_key`. The key is used only in request
   headers and is excluded from logs, findings, status/doctor output, and the
   request body.
5. **Integration points.** `pre-commit`, `pre-push`, and `audit --local` call AI
   review once per check after static success. `audit --history` stays offline and
   does not run AI per commit. `status` and `doctor` only report local settings and
   key availability without network calls.
6. **Bounded input and validated output.** The payload lists text files in sorted
   path order, skips binary files, and is clipped to `max_input_bytes` with an
   explicit truncation marker. The system prompt marks repository content as
   untrusted data to reduce prompt-injection risk and asks for JSON-only output
   with masked values. The client accepts only a JSON object with a `findings`
   list (tolerating a markdown code fence around it), validates fields, caps the
   list at 20 items, and maps them to `ai.review` findings.
7. **Modes and failure semantics.**
   - `mode = "blocking"` (default): AI findings with severity `error` block;
     `warning`/`info` are advisory.
   - `mode = "advisory"`: all AI findings are downgraded to non-blocking
     (`warning` or `info`) and prefixed with `[advisory]`.
   - Failures (missing key, timeout, HTTP error, non-JSON response, malformed
     payload) produce `ai.review-failed`. Severity is `error` when
     `fail_closed = true` (default) and `warning` when false.

## Consequences

- Users get a configurable "static + AI" double review without adding runtime
  dependencies or storing credentials in Git.
- Enabling AI review sends a bounded repository snapshot to the configured
  endpoint; users must trust that endpoint and consider data compliance. Static
  failures are never sent.
- AI review adds latency and token cost proportional to the configured snapshot
  limit; `timeout_seconds` and `max_input_bytes` bound both.
- AI verdicts are probabilistic and can miss or over-report issues. Static rules,
  test checks, and human review remain necessary; the project does not auto-fix
  findings or support multi-model voting/agentic tool use in this milestone.
- Deterministic tests use mocked HTTP responses and never call real providers.
