# Kerf LLM Router Integration for Basho Security AI Analyst

auto-approve: true — "auto-approve: true — designs, implementation plan, PR creation, Council review, merge on Council PASS + green local verification, and deployment to latest master are pre-approved by Dennis"

Date: 2026-12-04
Branch: `feat/kerf-llm-router-fallback`
Status: auto-approved

## Purpose

Integrate the `kerf` v0.1.0 TypeScript LLM router SDK into Basho's security AI analyst so inference uses OpenCode Go subscription routing by default (`https://opencode.ai/inference/go/{openai,anthropic}/v1`, default model `deepseek-v4.1-flash`) and automatically falls back to OpenAI (`gpt-6-luna`) and Anthropic (`claude-haiku-5-5`) on quota, rate-limit, timeout, and transient upstream failures, sharing cooldown state across processes via `kerf`'s daemonless `fileCooldownStore()`.

## Step 0 Baseline (Captured Pre-Migration)

- `bun test`: 527 pass, 0 fail, 0 skip (11 files; `tests/security/ai-analyst.test.ts`: 43 pass, `tests/security/config-runner.test.ts`: 59 pass).
- `bunx tsc --noEmit`: exit 0 (strict).
- Tailwind CSS build: exit 0.
- Baseline AI capability cases verified green: native closed tool-calling, `json_object` structured output + malformed JSON rejection (`invalid_response`), SSRF guard (`redirect: "error"` + 3xx/cross-origin rejection), 12s per-turn timeout + 45s investigation deadline + external `AbortSignal`, and provider config/secret isolation.

## Architectural Approaches (auto-approved)

| Approach | Advantages | Disadvantages |
|---|---|---|
| **1. Kerf adapter behind `AiProviderClient` (Recommended)** | Preserves `AiAnalyst` behavior, `EvidenceBroker` trust boundary, and existing test seams. `kerf` owns routing, transports, protocol switching, and cross-process cooldowns. Deep module with minimal blast radius. | Requires a focused translation layer between `ChatCompletionMessageParam`/`ChatCompletionTool` and `kerf` types, plus error normalization. |
| 2. Adopt `kerf` types throughout `AiAnalyst` | Removes Basho's direct `openai` type dependency and message translation. | Broadens migration into investigation orchestration, evidence handling, and hundreds of existing `AiAnalyst` unit tests unrelated to routing. |
| 3. Retain both `opencode-harness` and `kerf` | Preserves legacy local OpenCode 2.x harness configs. | Keeps `ai-sdk-provider-opencode-sdk`, server discovery/disposal complexity, prompt-emulated tool calling, and two competing architectures. |

**Chosen Approach:** Approach 1 — replace both the legacy `opencode-harness` and direct `openai` client implementations with a single `kerf`-backed **Adapter** behind the existing `AiProviderClient` **Seam**, removing `opencode-harness` and `ai-sdk-provider-opencode-sdk` completely.

## Module, Interface, and Seam Design (auto-approved)

### Module Boundaries
- **Interface & Seam:** `AiProviderClient` (`complete(request: AiTurnRequest): Promise<AiTurnResponse>; dispose?: () => void | Promise<void>`) stays unchanged in `src/security/ai-analyst.ts`.
- **Deep Module / Implementation:** New `src/security/ai-provider.ts` owns:
  - `kerf` router construction (`opencodeGo`, `openai`, `anthropic`, and `openaiCompatible` modes)
  - Provider allowlists and default model policy
  - Per-provider SSRF-guarded `fetch` (`createSafeFetcher`)
  - Message and closed-schema tool translation (`AiTurnRequest` <-> `kerf` `CompletionRequest`/`StructuredRequest`)
  - Structured output capability negotiation (`completeObject` with `modes: ["json_object", "prompt"]`)
  - Error normalization (`KerfError` / `RoutesExhaustedError` / `ModelNotAllowedError` -> `AiProviderError`) and secret redaction
- **Re-exports:** `src/security/ai-analyst.ts` re-exports `createAiProviderClient` and `AiProviderClientOptions` from `./ai-provider` so existing imports (`src/security/runtime.ts`, tests) require zero unnecessary import churn.

### Factory Interface
```ts
export interface AiProviderClientOptions {
  fetcher?: HttpFetcher;
  cooldowns?: CooldownStore;
  timeoutMs?: number;
}

export function createAiProviderClient(
  settings: SecuritySettings,
  secrets: SecuritySecrets,
  options?: HttpFetcher | AiProviderClientOptions,
): AiProviderClient | undefined;
```
Accepting either a bare `HttpFetcher` or `AiProviderClientOptions` preserves compatibility with existing call sites while exposing `cooldowns` injection for tests. Production calls default to `fileCooldownStore()`.

### Provider Policy, Ladder, and Allowlists

In `kerf` mode (`provider: "kerf"`, the new default):
- **Primary (`opencode-go`):**
  - Endpoints: Kerf built-in Go endpoints `https://opencode.ai/inference/go/openai/v1` and `https://opencode.ai/inference/go/anthropic/v1` (NEVER `/zen/v1/` or `/zen/go/v1`).
  - Default model: `deepseek-v4.1-flash`.
  - Allowlist: `["deepseek-v4.1-flash", ...configuredOpencodeGoAllow]` (deduplicated; if `ai.model` specifies an explicit `opencode-go/<model>` override, it is validated against the allowlist — not silently widened unless declared in `ai.opencodeGoAllow`).
  - Credential: `secrets.aiKey` (resolved from `OPENCODE_API_KEY` or `~/.local/share/opencode/auth.json` `["opencode-go"].key`).
- **Fallback 1 (`openai`):**
  - Endpoint: `https://api.openai.com/v1`.
  - Default model: `gpt-6-luna`.
  - Allowlist: `["gpt-6-luna", "gpt-6.2-sol"]`.
  - Credential: `secrets.openaiApiKey` (`OPENAI_API_KEY`).
  - Tool-turn compatibility: the `openai` provider's guarded `fetch` wrapper sets `reasoning_effort: "none"` on `gpt-6*` `/v1/chat/completions` requests that include function `tools` (required by OpenAI's Chat Completions API), leaving non-tool turns and other providers untouched.
- **Fallback 2 (`anthropic`):**
  - Endpoint: `https://api.anthropic.com/v1`.
  - Default model: `claude-haiku-5-5`.
  - Allowlist: `["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"]`.
  - Credential: `secrets.anthropicApiKey` (`ANTHROPIC_API_KEY`).
- **Fallback Ladder:** `["opencode-go", "openai", "anthropic"]`, filtered to providers that have resolved credentials.
- **Routing Policy:**
  - `fallbackOn: ["rate_limited", "provider_unavailable", "timeout"]`
  - `cooldownOn: ["rate_limited", "provider_unavailable"]`
  - `retry: { maxRetries: 0, baseDelayMs: 250, maxDelayMs: 2_000 }`
  - Provider-wide quota scopes (default Kerf provider-ID scope) so Go quota exhaustion suspends Go routing across models.
  - `cooldowns`: `options.cooldowns ?? fileCooldownStore()`.
  - `timeoutMs: PROVIDER_TIMEOUT_MS` (45,000 ms, overridable via `options.timeoutMs`) — single turn deadline across fallback and structured negotiation (paired with `INVESTIGATION_DEADLINE_MS` = 190,000 ms in `AiAnalyst`).

In `openai-compatible` mode (`provider: "openai-compatible"`):
- Single provider constructed via Kerf `openaiCompatible({ id: "openai-compatible", baseURL: settings.ai.baseURL, apiKey: secrets.aiKey, defaultModel, headers: { "User-Agent": USER_AGENT }, quotaScope: () => endpointScope, fetch: guardedFetch })`.
- Requires `secrets.aiKey` (returns `undefined` when missing) and a validated non-Zen `settings.ai.baseURL`.
- Cooldown scope (`quotaScope`) hashes the canonical endpoint (`origin + pathname` with trailing slashes stripped `+ search`) with SHA-256 (`openai-compatible:<16-hex>`) so distinct custom endpoints keep isolated cooldown entries.
- Preserves `x-opencode-session` header when `settings.ai.sessionHeader` is true via an `AsyncLocalStorage`-scoped header injection inside the `openai-compatible` provider's guarded `fetch` wrapper (since Kerf's `openai-chat` transport strips `x-opencode-session` from per-request `headers` outside `opencode-go`).

### Configuration & Legacy Migration (`src/security/types.ts`, `src/security/config.ts`, `config/security.json`)

```ts
export const aiProviderKinds = ["kerf", "openai-compatible"] as const;
export type AiProviderKind = (typeof aiProviderKinds)[number];

// SecuritySettings.ai:
ai: {
  provider: AiProviderKind;
  model?: string;
  baseURL?: string;
  opencodeGoAllow?: string[];
  sessionHeader: boolean;
  confidenceThreshold: number;
  triageCooldownMinutes: number;
};

// SecuritySecrets:
export interface SecuritySecrets {
  aiKey?: string;
  openaiApiKey?: string;
  anthropicApiKey?: string;
  authToken?: string;
  ntfyToken?: string;
  discordWebhook?: string;
  telegramBotToken?: string;
  telegramChatId?: string;
}
```

Shipped `config/security.json`:
```json
"ai": {
  "provider": "kerf",
  "sessionHeader": true,
  "confidenceThreshold": 0.85,
  "triageCooldownMinutes": 10
}
```

Environment variables:
- `BASHO_AI_PROVIDER`: `"kerf"` (default) or `"openai-compatible"`.
- `BASHO_AI_MODEL`: optional explicit preferred model override (e.g., `"gpt-6.2-sol"`, `"openai/gpt-6.2-sol"`, `"claude-sonnet-5-5"`, `"claude-opus-5-5"`, `"anthropic/claude-opus-5-5"`). When unset and `ai.model` is omitted, `kerf` walks the default ladder starting at `opencode-go/deepseek-v4.1-flash`.
- `OPENCODE_API_KEY`: OpenCode Go API key (or API key for `openai-compatible`).
- `OPENAI_API_KEY`: OpenAI fallback API key.
- `ANTHROPIC_API_KEY`: Anthropic fallback API key.
- `OPENCODE_BASE_URL`: Explicit custom OpenAI-compatible base URL (non-Zen). If `BASHO_AI_PROVIDER` is unset and `OPENCODE_BASE_URL` (or `ai.baseURL` without `ai.provider`) is set, provider resolves to `"openai-compatible"`. If `provider` is explicitly `"kerf"` and `baseURL` / `OPENCODE_BASE_URL` is set, throw a clear configuration error directing the user to `BASHO_AI_PROVIDER=openai-compatible`.

Legacy migration & Zen URL rejection:
- Reject any explicit `/zen/v1` or `/zen/go/v1` URL (on `opencode.ai` or any URL path matching `/\/zen\/(?:go\/)?v1(?:\/|$)/i`) with a clear error explaining that OpenCode Zen endpoints are unsupported and `kerf` uses OpenCode Go (`https://opencode.ai/inference/go/{openai,anthropic}/v1`).
- If `OPENCODE_SERVER_URL`, `OPENCODE_SERVER_PASSWORD`, or `file.ai.serverUrl` is configured, throw an actionable migration error explaining that `opencode-harness` was removed in favor of `kerf` (`OPENCODE_API_KEY` or `~/.local/share/opencode/auth.json`).
- If `file.ai.provider === "opencode-harness"` with NO `serverUrl` and NO `OPENCODE_SERVER_URL`/`OPENCODE_SERVER_PASSWORD`: cleanly migrate it to `"kerf"` ONLY when `file.ai.baseURL` is either absent or the exact old shipped default `"https://opencode.ai/zen/go/v1"` (stripping that stale URL, and stripping the old default model `"opencode-go/deepseek-v4.1-flash"` so automatic fallback routing is preserved). If `file.ai.provider === "opencode-harness"` has a custom non-default `baseURL`, fail with a clear migration error.
- Remove `opencodeServerPassword` from `SecuritySecrets`, remove `serverUrl` from `SecuritySettings.ai`, remove `OPENCODE_HARNESS_TIMEOUT_MS`, `OPENCODE_HARNESS_DEADLINE_MS`, `createOpencodeHarnessClient`, and `ai-sdk-provider-opencode-sdk`.

### Credential Resolution & Test Isolation
- `LoadSecurityConfigInput` adds optional `authFile?: string`.
- `extractSecrets` resolves `aiKey` in order:
  1. Non-empty `env.OPENCODE_API_KEY` (trimmed).
  2. Synchronous read of `authFile` (or `${env.HOME}/.local/share/opencode/auth.json`; falling back to `homedir()` ONLY when `input.env === undefined`, so tests passing `loadSecurityConfig({ env: {} })` are 100% isolated from the host's real `~/.local/share/opencode/auth.json`!). Parses JSON and reads `parsed["opencode-go"].key` when non-empty string. Missing, unreadable, or malformed files silently yield `undefined`.
- `openaiApiKey` from `env.OPENAI_API_KEY` (trimmed), `anthropicApiKey` from `env.ANTHROPIC_API_KEY` (trimmed).
- `redactSecrets` redacts `aiKey`, `openaiApiKey`, `anthropicApiKey`, and existing secrets (raw + URI-encoded + generic `Bearer`/`Basic`/`x-api-key` patterns).
- `createAiProviderClient`:
  - In `kerf` mode: registers ONLY the providers (`opencode-go`, `openai`, `anthropic`) whose credentials are present in `secrets`. If NONE of the three has credentials, returns `undefined` (so `AiAnalyst` reports `aiStatus: "unconfigured"`).
  - Never lets Kerf fall back to ambient `process.env` or `~/.local/share/opencode/auth.json` for unconfigured providers — only credentialed providers are registered in the router!
  - Explicit model override (`settings.ai.model`): validated against the full declared provider catalog/allowlists before network calls. If disallowed (e.g., `openai/gpt-not-allowed` or `unknown-model`) or targeting a provider whose API key is missing, `complete()` rejects with `AiProviderError("provider_unavailable", ...)` and ZERO HTTP calls. When an allowed explicit model belongs to a configured provider (e.g. `gpt-6.2-sol`, `claude-sonnet-5-5`, `claude-opus-5-5`), it is passed as `{ model, fallback: true }` (or `{ provider, model, fallback: true }` for `provider/model`) so that model is preferred first while keeping fallback to remaining configured providers on quota/transient errors.

## Data Flow & Edge Cases (auto-approved)

### Message & Tool Translation
- Tool turns (`request.tools.length > 0`) use `translateMessages(request)` (`ChatCompletionMessageParam[]` -> Kerf `Message[]`), preserving native `toolCalls`/`tool` messages with Anthropic-compatible tool call IDs allocated by `AiAnalyst` against `SAFE_CALL_ID_PATTERN` (`/^[A-Za-z0-9_-]{1,64}$/`):
  - `system` / `user`: `{ role, content: serializeContent(msg.content) }`
  - `assistant`: `{ role: "assistant", ...(text ? { content: text } : {}), ...(toolCalls.length ? { toolCalls } : {}) }` mapping `tool_calls` (`type === "function"`) to `{ id, name, arguments }`.
  - `tool`: `{ role: "tool", toolCallId: msg.tool_call_id, content: serializeContent(msg.content) }`.
- Tool-free final verdict turns (`request.tools.length === 0`, `router.completeObject`) use `translateFinalMessages(request)` to flatten earlier `assistant` tool calls (`[Tool calls requested: ...]`) and `tool` results (`role: "user"`, `[Tool result for <toolCallId>]: ...`) into plain-text `assistant`/`user` messages so Anthropic never receives `tool_use`/`tool_result` blocks without `tools`.
- `ChatCompletionTool[]` -> Kerf `ToolDefinition[]`:
  - Each `type === "function"` tool maps to `{ name: tool.function.name, description: tool.function.description, inputSchema: tool.function.parameters }`.
- Kerf `Completion` -> `AiTurnResponse`:
  - `calls`: mapped from `completion.toolCalls` (`{ id, name, arguments }`).
  - `content`: `completion.text` (or `undefined` when empty and `calls.length > 0`).

### Tool Turns vs. Final Structured JSON Turn
- **With tools (`request.tools.length > 0`):**
  - Translates history with `translateMessages` and calls `router.complete({ messages, tools, toolChoice: "auto", maxTokens: 4096, timeoutMs: PROVIDER_TIMEOUT_MS, signal: request.signal, ...(session ? { session } : {}), ...preferredRoute })`.
  - On the `openai` provider, the guarded `fetch` wrapper sets `reasoning_effort: "none"` on `gpt-6*` `/v1/chat/completions` tool turns (deleting any stale `content-length` header when rewriting), while leaving non-tool turns and all other providers (`opencode-go`, `anthropic`, `openai-compatible`) untouched.
  - If `router.complete` throws `KerfError("invalid_output")` (from malformed JSON or malformed nested 2xx response envelopes caught by `createSafeFetcher`), returns `{ content: "", calls: [], invalidResponse: true }` so `AiAnalyst` terminates immediately with `invalid_response` and resets provider backoff.
- **Without tools (`request.tools.length === 0`, final verdict turn):**
  - Translates history with `translateFinalMessages` and calls `router.completeObject({ messages, maxTokens: 4096, timeoutMs: PROVIDER_TIMEOUT_MS, signal: request.signal, ...(session ? { session } : {}), ...preferredRoute, modes: ["json_object", "prompt"], schema: { name: "security_verdict", jsonSchema: { type: "object" }, validate: validateJsonObject } })`.
  - On `opencode-go` (OpenAI-chat) and `openai`, Kerf sends `response_format: { type: "json_object" }`.
  - On `anthropic` (fallback or explicit override), Kerf catches `unsupported_capability` on `json_object`, memoizes it for that `(provider, model)`, and transparently completes in `prompt` mode within the same 45s deadline!
  - Returns `{ content: JSON.stringify(result.value), calls: [] }` (clean valid JSON even if Anthropic emitted a single JSON code fence), leaving full verdict/evidence validation to `AiAnalyst.parseFinalResponse`.
  - If `completeObject` throws `KerfError("invalid_output")` (from malformed JSON or malformed nested 2xx envelopes), returns `{ content: "", calls: [] }` so `AiAnalyst.parseFinalResponse` classifies it as `invalid_response` and resets provider backoff (instead of `provider_unavailable` / provider backoff).

### Headers (`User-Agent` and `x-opencode-session`)
- Every provider gets `headers: { "User-Agent": "basho-security-analyst/1.0" }`.
- In `kerf` mode, when `settings.ai.sessionHeader` is `true`, pass `session: request.scanId` on each Kerf request. Kerf sends `x-opencode-session: <scanId>` ONLY on `opencode-go` requests and strips/never sends it to `openai` or `anthropic`.
- In `openai-compatible` mode, because Kerf's `openai-chat` transport strips `x-opencode-session` from per-request `headers` outside `opencode-go`, `ai-provider.ts` uses `AsyncLocalStorage<string>` (`node:async_hooks`) scoped strictly to the `openai-compatible` provider's guarded `fetch` wrapper to attach `x-opencode-session: <scanId>` when `settings.ai.sessionHeader` is `true`, preventing cross-request leakage and never touching `openai`/`anthropic`.

### SSRF Guard (`guardedFetch`)
- Build one `createSafeFetcher(expectedOrigin, options.fetcher)` per provider:
  - `opencode-go`: `https://opencode.ai`
  - `openai`: `https://api.openai.com`
  - `anthropic`: `https://api.anthropic.com`
  - `openai-compatible`: `new URL(settings.ai.baseURL).origin`
- Enforces:
  1. Valid URL, `http:` or `https:` protocol only, no embedded username/password.
  2. Exact `parsed.origin === expectedOrigin` (and `http:` only for local/private/Tailscale hosts).
  3. Outbound `redirect: "error"` on `RequestInit`.
  4. Rejects `3xx` responses and `response.redirected` with missing/cross-origin/credentialed `response.url`.
  5. Validates 2xx response bodies as JSON objects matching the expected `/chat/completions` or `/messages` nested envelope shape, throwing `new KerfError("invalid_output")` on malformed JSON or malformed nested 2xx envelopes.
- **Critical Kerf integration detail:** Violations throw `new KerfError("policy")` (no `{ message: "..." }` option, matching Kerf v0.1.0; NOT a retryable/fallback-eligible error), guaranteeing Kerf NEVER falls back to another provider on an SSRF/redirect policy rejection. Outside `router.complete`/`completeObject`, `normalizeError` converts `KerfError("policy")` into `AiProviderError("provider_unavailable", safeMessage)` matching Basho's existing contract.

### Error Mapping & Backoff Coordination
- `KerfError` / `RoutesExhaustedError` / `ModelNotAllowedError` -> `AiProviderError`:
  - `signalAborted` or `code === "timeout"` or `code === "aborted"` (or all non-`unsupported_capability` failed attempts in `RoutesExhaustedError` are `timeout`, excluding `unsupported_capability` negotiation probes from the all-timeout check) -> `AiProviderError("timeout", "AI provider request timed out")`.
  - `code === "rate_limited"` (or `RoutesExhaustedError` where any failed attempt is `rate_limited` or any cooldown-skipped involved scope has an active `rate_limited` cooldown) -> `AiProviderError("rate_limited", "AI provider rate limited", retryAfterHint)`.
    - Extract `retryAfterHint` from `error.retryAfterMs` when present; on `RoutesExhaustedError`, resolve each attempt's scope (`provider.quotaScope?.(route) ?? route.provider`), query `cooldowns.list()` bounded by the turn deadline/signal, and emit `{ kind: "date", epochMs: earliestUntil }` ONLY when every involved provider scope in the exhausted request has an active cooldown entry (never letting a single cooled primary inflate backoff while an uncooled fallback failed with a transient/timeout error).
  - `code === "invalid_output"` (from malformed JSON or malformed nested 2xx envelopes, when `!request.signal.aborted`) -> return `{ content: "", calls: [] }` on tool-free turns and `{ content: "", calls: [], invalidResponse: true }` on tool turns so `AiAnalyst` terminates immediately with `invalid_response` and resets provider backoff (not an `AiProviderError`).
  - `code === "policy" | "auth" | "model_not_allowed" | "route_unresolved" | "invalid_request" | "configuration" | "provider_unavailable" | "internal"` -> `AiProviderError("provider_unavailable", safeRedactedMessage)`.
- Never leak `secrets.aiKey`, `secrets.openaiApiKey`, `secrets.anthropicApiKey`, `Authorization`/`x-api-key` headers, or raw upstream response bodies in error messages or stacks.

## Dependencies (auto-approved)

- Add `"kerf": "https://github.com/DennisLoska/kerf/releases/download/v0.1.0/kerf-0.1.0.tgz"` to `package.json` and update `bun.lock`.
- Remove `"ai-sdk-provider-opencode-sdk"` from `package.json`.
- Keep `"openai"` in `package.json` for `ChatCompletionMessageParam` / `ChatCompletionTool` TypeScript types used by `AiAnalyst` (no runtime `new OpenAI(...)` calls remain in Basho).

## Testing Strategy (auto-approved)

1. **Preserve Step 0 baseline coverage** in `tests/security/ai-analyst.test.ts` and `tests/security/config-runner.test.ts` (updated for new default `provider: "kerf"`, no default `zen/go/v1` URL, and new secret fields).
2. **Replace `tests/security/opencode-harness.test.ts`** with `tests/security/kerf-provider.test.ts` covering:
   - Default OpenCode Go endpoint (`https://opencode.ai/inference/go/openai/v1`, never `/zen/v1/` or `/zen/go/v1`) and default model `deepseek-v4.1-flash`
   - Automatic 429 fallback ladder: OpenCode Go 429 -> OpenAI `gpt-6-luna` -> (on OpenAI 429) Anthropic `claude-haiku-5-5`
   - Transient 5xx/timeout fallback along the ladder
   - `x-opencode-session` header sent ONLY to OpenCode Go and NEVER leaked to OpenAI or Anthropic; `User-Agent: basho-security-analyst/1.0` sent to all providers
   - Shared daemonless `fileCooldownStore()` persistence across separate router instances AND across a spawned Bun child process
   - Explicit model overrides & allowlisting: `gpt-6.2-sol`, `claude-sonnet-5-5`, `claude-opus-5-5` succeed on their respective providers; disallowed models fail with zero HTTP requests
   - Structured output: `response_format: { type: "json_object" }` on OpenCode Go & OpenAI; seamless fallback to prompt mode on Anthropic (`claude-haiku-5-5` / `claude-sonnet-5-5` / `claude-opus-5-5`), including handling fenced JSON; malformed JSON maps to `invalid_response` without triggering provider backoff
   - Native JSON-schema tool calling (all 5 tools) across providers
   - SSRF & redirect guard: origin mismatch, private `http://`, embedded credentials, `redirect: "error"`, 3xx status, cross-origin `response.redirected` all reject immediately without falling back to the next provider
   - Credential resolution: `OPENCODE_API_KEY` precedence over `~/.local/share/opencode/auth.json` (`["opencode-go"].key`), fallback-only credentials (`OPENAI_API_KEY` or `ANTHROPIC_API_KEY` alone), missing/malformed auth file -> `undefined` (`unconfigured`), test isolation from host home directory
   - Timeout & `AbortSignal`: 45s per-turn timeout (`PROVIDER_TIMEOUT_MS` = 45,000 ms, `PROVIDER_MAX_TOKENS` = 4,096, `INVESTIGATION_DEADLINE_MS` = 190,000 ms, with `options.timeoutMs` override), external abort cancels immediately, secret redaction across all 3 API keys
   - Config migration: old bundled `opencode-harness` + `zen/go/v1` migrates cleanly to `kerf`; `OPENCODE_SERVER_URL` / `serverUrl` / explicit `/zen/v1` / `/zen/go/v1` fail with clear migration errors
3. **Update docs & fixtures:** `README.md` (keeping all `tests/security/docs.test.ts` terms intact), `GLOSSARY.md`, `docs/adr/0004-kerf-llm-router-adoption.md`, and any test fixtures still specifying `"opencode-harness"` (`tests/security/lockdown.test.ts`, `tests/security/collector.test.ts`, `tests/security/runtime-auth-scanner.test.ts`).

## Assumptions

1. `kerf@0.1.0` GitHub Release tarball (`https://github.com/DennisLoska/kerf/releases/download/v0.1.0/kerf-0.1.0.tgz`) exports the exact same API verified in `/home/dennis/work/kerf`.
2. Configuring `OPENAI_API_KEY` and/or `ANTHROPIC_API_KEY` explicitly authorizes automatic fallback to those providers when OpenCode Go hits quota/429/transient failures.
3. OpenCode Extra Usage should be disabled in the OpenCode Console for quota exhaustion to emit HTTP 429 and trigger Kerf fallback (documented in README and ADR).
4. Credentials are resolved at startup (`loadSecurityConfig`); changing API keys requires restarting Basho.
5. Explicit model overrides (`BASHO_AI_MODEL` / `ai.model`) express a preferred route with `fallback: true` so resilience is preserved if that provider rate-limits, while still rejecting disallowed or unconfigured explicit models with zero HTTP requests.
6. Local verification (`bun test`, `bunx tsc --noEmit`, CSS build, and baseline vs. post-migration evaluation) is authoritative because GitHub Actions CI is currently rate-limited on Dennis's account.
