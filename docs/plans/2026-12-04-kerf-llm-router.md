# Kerf LLM Router Integration Implementation Plan

> **For agentic workers:** REQUIRED SKILL: invoke the dispatch skill via the skill tool to implement this plan task-by-task. Execution is subagent-driven only: never execute inline. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace Basho's local OpenCode harness and direct OpenAI inference client with Kerf-backed OpenCode Go inference, automatic credential-gated provider fallback, native structured output, and persistent cross-process cooldowns while preserving the Security AI Analyst's existing trust boundary.

**Auto-approved:** auto-approve: true

**Architecture:** Keep `AiProviderClient` as the inference seam consumed by `AiAnalyst`. Introduce `src/security/ai-provider.ts` as a deep adapter owning Kerf configuration, message translation, provider policy, guarded HTTP transport, and error normalization. `EvidenceBroker` remains responsible for closed-schema read-only evidence access; `AiAnalyst` retains investigation orchestration, evidence validation, deadlines, and investigation-level backoff. `SecuritySettings` contains non-secret configuration, and `SecuritySecrets` contains resolved credentials.

**Tech Stack:** Bun, TypeScript (strict, `verbatimModuleSyntax`, `noUncheckedIndexedAccess`), `kerf@0.1.0` (GitHub Release tarball), `openai` (types only), `bun:test`

---

## Implementation Constraints

**Approved specification:** `docs/specs/2026-12-04-kerf-llm-router-design.md`

**Architectural decision:** `docs/adr/0004-kerf-llm-router-adoption.md`

**Branch:** `feat/kerf-llm-router-fallback`

**Baseline:**

- `bun test`: 527 passing tests, zero failures.
- `bunx tsc --noEmit`: passing.
- `bun run build:css`: passing.

### Commit sequencing

Every task must leave the repository compiling and the complete test suite passing.

Consequently:

1. Task 1 installs Kerf but retains `ai-sdk-provider-opencode-sdk`.
2. Task 2 introduces additive credential configuration without changing the active provider architecture.
3. Task 3 atomically changes the provider types, configuration defaults, implementation, runtime wiring, and dependent tests. It also removes the obsolete dependency.
4. Task 4 extends the Kerf integration regression suite.
5. Task 5 updates documentation.

Do not commit a state where `SecuritySettings.ai.model` becomes optional while the legacy client still requires it, or where the legacy SDK is removed while its import remains.

### Kerf API compatibility notes

The inspected Kerf source at `/home/dennis/work/kerf/src/` confirms:

- `kerf(config: RouterConfig): Router` constructs a router.
- `fileCooldownStore({ path })` supports isolated persistent stores.
- `memoryCooldownStore()` provides an isolated in-memory store.
- `CooldownStore` exposes asynchronous `get`, `set`, and `list` methods.
- `RoutesExhaustedError.attempts` contains discriminated failed/skipped records. A cooldown-skipped attempt does **not** contain its cooldown reason; obtain that reason from the cooldown store.
- `KerfErrorOptions` contains `route`, `status`, and `retryAfterMs`. It **does not** accept a `message` property.
- `KerfError("policy")` already supplies a safe predefined message.

Therefore, implement destination-policy failures using:

```ts
throw new KerfError("policy");
```

Do not copy the illustrative `{ message: "..." }` constructor argument from the design specification; it is incompatible with the inspected SDK.

Kerf's request deadline covers the complete fallback ladder. A provider timeout reported before that deadline can trigger fallback, but exhausting the entire turn's 12-second deadline must not start another provider attempt.

### Test isolation

- All provider HTTP tests use synthetic responses through `HttpFetcher`.
- Every test client uses an isolated `memoryCooldownStore()` unless the test explicitly verifies persistence.
- Persistence tests use temporary directories and synthetic credentials.
- Never read the operator's real authentication file during tests.
- Do not add new evidence tools, host commands, containment actions, or permissions.

---

## Task 1 — Install the Kerf dependency

**Classification:** Mechanical  
**Seat:** `implementer`  
**TDD exception:** No behavioral change; skip the red-test dispatch.

**Files:**

- Modify: `package.json`
- Modify: `bun.lock`

### Step 1: Add the pinned release dependency

- [ ] Add the following entry to `package.json` dependencies:

```json
"kerf": "https://github.com/DennisLoska/kerf/releases/download/v0.1.0/kerf-0.1.0.tgz"
```

Retain both existing entries for now:

```json
"ai-sdk-provider-opencode-sdk": "^5.0.1",
"openai": "^7.62.0"
```

The legacy SDK still has a runtime import at `src/security/ai-analyst.ts:5–8`.

- [ ] Update the lockfile:

```bash
bun install
```

### Step 2: Verify the installed package exports

- [ ] Run:

```bash
bun -e '
import * as sdk from "kerf";
const names = [
  "kerf",
  "opencodeGo",
  "openai",
  "anthropic",
  "openaiCompatible",
  "fileCooldownStore",
  "memoryCooldownStore",
  "KerfError",
  "ModelNotAllowedError",
  "RoutesExhaustedError"
];
for (const name of names) {
  if (typeof sdk[name] !== "function") {
    throw new Error(`Missing Kerf export: ${name}`);
  }
}
console.log("Kerf exports verified");
'
```

Expected output:

```text
Kerf exports verified
```

If the published package differs from the locally inspected API, inspect the installed package's declarations before proceeding. Do not silently substitute an unpinned local dependency.

### Step 3: Verify and commit

- [ ] Run:

```bash
bunx tsc --noEmit
bun test
git diff --check
```

Expected: all commands exit successfully; existing 527-test baseline remains green.

- [ ] Commit:

```bash
git add package.json bun.lock
git commit -m "build: add pinned Kerf router dependency"
```

---

## Task 2 — Add fallback credentials and isolated OpenCode authentication resolution

**Seat:** `tester` → `implementer`  
**Scope:** Additive `SecuritySecrets` and configuration changes; retain legacy provider operation until Task 3.

**Files:**

- Modify: `src/security/types.ts`
- Modify: `src/security/config.ts`
- Modify: `tests/security/config-runner.test.ts`

### Step 1: Write failing credential tests

- [ ] Extend the existing `SECRET_ENV_KEYS` array in `tests/security/config-runner.test.ts:10–18` with:

```ts
"OPENAI_API_KEY",
"ANTHROPIC_API_KEY",
```

Update the expected `SecuritySecrets` object in the test at lines 150–170 to include:

```ts
openaiApiKey: values.OPENAI_API_KEY,
anthropicApiKey: values.ANTHROPIC_API_KEY,
```

Extend the existing missing-secrets test with:

```ts
expect(secrets.openaiApiKey).toBeUndefined();
expect(secrets.anthropicApiKey).toBeUndefined();
```

- [ ] Add `writeFileSync` and `mkdirSync` to the existing `node:fs` imports, and import `redactSecrets` from `../../src/security/config`.

- [ ] Add these credential-resolution regression tests:

```ts
test("resolves OpenCode Go credentials from an explicitly supplied auth file", () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-auth-"));
  try {
    const authFile = join(dir, "auth.json");

    writeFileSync(authFile, JSON.stringify({
      "opencode-go": { key: "  fixture-go-key  " },
      opencode: { key: "incorrect-provider-key" },
    }));

    const { secrets } = loadSecurityConfig({
      env: {},
      fileConfig: {},
      authFile,
    });

    expect(secrets.aiKey).toBe("fixture-go-key");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("explicit API credentials take precedence and are trimmed", () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-auth-"));
  try {
    const authFile = join(dir, "auth.json");
    writeFileSync(authFile, JSON.stringify({
      "opencode-go": { key: "file-key" },
    }));

    const { settings, secrets } = loadSecurityConfig({
      env: {
        OPENCODE_API_KEY: "  go-key  ",
        OPENAI_API_KEY: "  openai-key  ",
        ANTHROPIC_API_KEY: "  anthropic-key  ",
      },
      fileConfig: {},
      authFile,
    });

    expect(secrets.aiKey).toBe("go-key");
    expect(secrets.openaiApiKey).toBe("openai-key");
    expect(secrets.anthropicApiKey).toBe("anthropic-key");

    for (const key of ["go-key", "openai-key", "anthropic-key"]) {
      expect(JSON.stringify(settings)).not.toContain(key);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("resolves auth.json relative to the supplied HOME", () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-home-"));
  try {
    const authDir = join(dir, ".local", "share", "opencode");
    mkdirSync(authDir, { recursive: true });
    writeFileSync(join(authDir, "auth.json"), JSON.stringify({
      "opencode-go": { key: "home-fixture-key" },
    }));

    expect(loadSecurityConfig({
      env: { HOME: dir },
      fileConfig: {},
    }).secrets.aiKey).toBe("home-fixture-key");

    expect(loadSecurityConfig({
      env: {},
      fileConfig: {},
    }).secrets.aiKey).toBeUndefined();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
```

- [ ] Add table-driven cases for malformed or unavailable auth files:

| Auth file contents/state | Expected `aiKey` |
|---|---|
| Missing file | `undefined` |
| Directory instead of file | `undefined` |
| `not JSON` | `undefined` |
| `null` | `undefined` |
| `{}` | `undefined` |
| `{"opencode":{"key":"wrong-provider"}}` | `undefined` |
| `{"opencode-go":{"key":123}}` | `undefined` |
| `{"opencode-go":{"key":"   "}}` | `undefined` |
| Valid Go key with whitespace-only `OPENCODE_API_KEY` | Trimmed file key |

Use a temporary directory and `try/finally` cleanup for each filesystem test.

- [ ] Add a redaction test:

```ts
test("redacts all inference provider credentials and authorization patterns", () => {
  const secrets = {
    aiKey: "go/key+fixture",
    openaiApiKey: "openai/key+fixture",
    anthropicApiKey: "anthropic/key+fixture",
  };

  const values = Object.values(secrets);

  const input = [
    ...values,
    ...values.map(encodeURIComponent),
    "Bearer unknown-fixture",
    "Basic Zml4dHVyZQ==",
    "x-api-key: unknown-anthropic-fixture",
  ].join(" ");

  const result = redactSecrets(input, secrets);

  for (const value of values) {
    expect(result).not.toContain(value);
    expect(result).not.toContain(encodeURIComponent(value));
  }

  expect(result).not.toContain("unknown-fixture");
  expect(result).not.toContain("Zml4dHVyZQ==");
  expect(result).not.toContain("unknown-anthropic-fixture");
  expect(result).toContain("[redacted]");
});
```

### Step 2: Verify red

- [ ] Run:

```bash
bun test tests/security/config-runner.test.ts
```

Expected: new credential, auth-file, and redaction assertions fail against the current implementation.

### Step 3: Implement additive credential resolution

- [ ] In `src/security/types.ts:279–287`, extend `SecuritySecrets`:

```ts
export interface SecuritySecrets {
  aiKey?: string;
  openaiApiKey?: string;
  anthropicApiKey?: string;
  opencodeServerPassword?: string;
  authToken?: string;
  ntfyToken?: string;
  discordWebhook?: string;
  telegramBotToken?: string;
  telegramChatId?: string;
}
```

Retain `opencodeServerPassword` temporarily because the existing harness implementation still consumes it.

- [ ] In `src/security/config.ts:1–2`, import `homedir` from `node:os` and `join` from `node:path`.

- [ ] Extend `LoadSecurityConfigInput` at lines 30–35:

```ts
authFile?: string;
```

- [ ] Introduce these helpers alongside `extractSecrets` at line 334:

```ts
function nonEmptyCredential(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  return value.trim() || undefined;
}

function readOpencodeGoKey(authFile: string | undefined): string | undefined {
  if (!authFile) return undefined;

  try {
    const parsed: unknown = JSON.parse(readFileSync(authFile, "utf8"));
    if (!isPlainObject(parsed)) return undefined;

    const entry = parsed["opencode-go"];
    if (!isPlainObject(entry)) return undefined;

    return nonEmptyCredential(entry.key);
  } catch {
    return undefined;
  }
}
```

Resolve the auth file using:

```ts
const home =
  nonEmptyCredential(env.HOME) ??
  (input.env === undefined ? homedir() : undefined);

const authFile =
  input.authFile ??
  (home ? join(home, ".local", "share", "opencode", "auth.json") : undefined);
```

Pass `authFile` into `extractSecrets`.

- [ ] Resolve `aiKey` from the trimmed explicit environment credential first, then the auth file:

```ts
aiKey:
  nonEmptyCredential(env.OPENCODE_API_KEY) ??
  readOpencodeGoKey(authFile),
openaiApiKey: nonEmptyCredential(env.OPENAI_API_KEY),
anthropicApiKey: nonEmptyCredential(env.ANTHROPIC_API_KEY),
```

Preserve existing non-AI secret extraction semantics.

- [ ] Extend the `rawSecrets` list in `redactSecrets` at lines 355–363 with the new API keys. Retain longest-first replacement and URI-encoded variants.

- [ ] Extend generic header redaction to include `x-api-key` values:

```ts
result = result.replace(
  /\bx-api-key["']?\s*[:=]\s*["']?[^\s"',;]+/gi,
  "x-api-key: [redacted]",
);
```

Retain existing Basic authorization and server-password redaction until Task 3.

### Step 4: Verify and commit

- [ ] Run:

```bash
bun test tests/security/config-runner.test.ts tests/security/opencode-harness.test.ts
bunx tsc --noEmit
bun test
git diff --check
```

Expected: new credential tests and all legacy harness tests pass. The shipped provider and current runtime behavior remain unchanged.

- [ ] Commit:

```bash
git add src/security/types.ts src/security/config.ts tests/security/config-runner.test.ts
git commit -m "feat: resolve isolated LLM provider credentials"
```

---

## Task 3 — Implement the Kerf adapter and atomically migrate provider configuration

**Seat:** `tester` → `implementer-deep`

This is the principal migration task. Treat it as one atomic implementation unit because the old provider types, runtime factory, tests, and dependency cannot be removed independently without introducing intermediate compilation failures.

**Files:**

- Create: `src/security/ai-provider.ts`
- Create: `tests/security/kerf-provider.test.ts`
- Modify: `src/security/types.ts`
- Modify: `src/security/config.ts`
- Modify: `config/security.json`
- Modify: `src/security/ai-analyst.ts`
- Modify: `src/security/runtime.ts`
- Modify: `tests/security/config-runner.test.ts`
- Modify: `tests/security/ai-analyst.test.ts`
- Modify: `tests/security/collector.test.ts`
- Modify: `tests/security/lockdown.test.ts`
- Modify: `tests/security/runtime-auth-scanner.test.ts`
- Delete: `tests/security/opencode-harness.test.ts`
- Modify: `package.json`
- Modify: `bun.lock`

### Step 1: Write failing configuration migration tests

- [ ] Update the existing default settings test in `tests/security/config-runner.test.ts:82–106`:

```ts
expect(settings.ai.provider).toBe("kerf");
expect(settings.ai.baseURL).toBeUndefined();
expect(settings.ai.model).toBeUndefined();
```

Retain every unrelated default assertion.

- [ ] Update the existing environment-override tests at lines 134–148 and 221–229. When using the actual shipped configuration, explicitly set:

```ts
BASHO_AI_PROVIDER: "openai-compatible",
OPENCODE_BASE_URL: "https://ai.example.test/v1",
```

The shipped configuration explicitly selects `kerf`; a custom endpoint must therefore also explicitly select compatible mode.

- [ ] Add migration tests for the old bundled configuration:

```ts
test("migrates the former shipped harness configuration to automatic Kerf routing", () => {
  const { settings } = loadSecurityConfig({
    env: {},
    fileConfig: {
      ai: {
        provider: "opencode-harness",
        baseURL: "https://opencode.ai/zen/go/v1",
        model: "opencode-go/deepseek-v4.1-flash",
      },
    },
  });

  expect(settings.ai.provider).toBe("kerf");
  expect(settings.ai.baseURL).toBeUndefined();
  expect(settings.ai.model).toBeUndefined();
});

test("rejects custom base URLs in explicit Kerf mode", () => {
  expect(() => loadSecurityConfig({
    env: { OPENCODE_BASE_URL: "https://custom.example.test/v1" },
    fileConfig: { ai: { provider: "kerf" } },
  })).toThrow(/BASHO_AI_PROVIDER=openai-compatible/);
});
```

- [ ] Add these exact configuration cases:

| Environment | `fileConfig.ai` | Expected |
|---|---|---|
| `{}` | omitted | `kerf`, no model/base URL |
| `{ OPENCODE_API_KEY: "go-key" }` | omitted | `kerf`, not compatible |
| `{ OPENCODE_BASE_URL: "https://custom.example.test/v1" }` | omitted | `openai-compatible` |
| `{}` | `{ baseURL: "https://custom.example.test/v1" }` | `openai-compatible` |
| `{ BASHO_AI_PROVIDER: "kerf" }` | `{ baseURL: "https://custom.example.test/v1" }` | Actionable compatible-mode error |
| `{ BASHO_AI_PROVIDER: "openai-compatible" }` | explicit Kerf with custom base URL absent | Missing-base-URL error |
| `{ BASHO_AI_MODEL: "gpt-6.2-sol" }` | `{ model: "deepseek-v4.1-flash" }` | `gpt-6.2-sol` |
| `{}` | `{ model: " claude-opus-5-5 " }` | `claude-opus-5-5` |
| `{}` | `{ provider: "opencode-harness" }` | Migrates to `kerf` |
| `{}` | Legacy provider with exact old model and no URL | Migrates and strips old model |
| `{}` | Legacy provider with `model: "gpt-6.2-sol"` | Migrates and preserves model |
| `{}` | Legacy provider with custom base URL | Migration error |
| `{ OPENCODE_SERVER_URL: "http://127.0.0.1:49374" }` | omitted | Migration error |
| `{ OPENCODE_SERVER_PASSWORD: "fixture" }` | omitted | Migration error |
| `{}` | `{ serverUrl: "http://127.0.0.1:49374" }` | Migration error |
| `{ BASHO_AI_PROVIDER: "opencode-harness" }` | omitted | Removed-provider migration error |
| `{ BASHO_AI_PROVIDER: "unknown" }` | omitted | Invalid-provider error |
| `{}` | `{ baseURL: "https://opencode.ai/zen/v1" }` | Unsupported Zen error |
| `{}` | `{ baseURL: "https://example.test/ZEN/GO/V1/" }` | Unsupported Zen error |
| `{}` | `{ opencodeGoAllow: [" extra-model ", "extra-model"] }` | `["extra-model"]` |
| `{}` | `{ opencodeGoAllow: [123] }` | Invalid-allowlist error |
| `{}` | `{ opencodeGoAllow: [" "] }` | Invalid-allowlist error |
| `{}` | `{ opencodeGoAllow: null }` | Invalid-allowlist error |

Preserve the existing invalid URL, explicit-null, and cleartext-local-URL coverage. Validate non-legacy Zen configuration before reporting a generic incompatibility between Kerf and a custom URL.

### Step 2: Establish Kerf adapter red tests

- [ ] Create `tests/security/kerf-provider.test.ts` with the following reusable test setup:

```ts
import { describe, expect, test } from "bun:test";
import { memoryCooldownStore } from "kerf";
import { loadSecurityConfig } from "../../src/security/config";
import {
  AiProviderError,
  createAiProviderClient,
} from "../../src/security/ai-analyst";
import type {
  AiTurnRequest,
} from "../../src/security/ai-analyst";
import type {
  HttpFetcher,
  SecuritySettings,
} from "../../src/security/types";

const SECRETS = {
  aiKey: "fixture-go-key",
  openaiApiKey: "fixture-openai-key",
  anthropicApiKey: "fixture-anthropic-key",
};

function settings(
  ai: Partial<SecuritySettings["ai"]> = {},
): SecuritySettings {
  const loaded = loadSecurityConfig({ env: {}, fileConfig: {} });
  return {
    ...loaded.settings,
    ai: { ...loaded.settings.ai, ...ai },
  };
}

function request(scanId = "scan-fixture"): AiTurnRequest {
  return {
    scanId,
    messages: [{ role: "user", content: "Assess fictional telemetry." }],
    tools: [],
    signal: new AbortController().signal,
  };
}

type RecordedRequest = {
  url: string;
  init: RequestInit;
  headers: Headers;
  body: Record<string, unknown>;
};

function recordingFetch(
  respond: (request: RecordedRequest) => Response | Promise<Response>,
) {
  const requests: RecordedRequest[] = [];

  const fetcher: HttpFetcher = async (url, init) => {
    const entry = {
      url,
      init,
      headers: new Headers(init.headers),
      body: typeof init.body === "string"
        ? JSON.parse(init.body) as Record<string, unknown>
        : {},
    };
    requests.push(entry);
    return respond(entry);
  };

  return { requests, fetcher };
}

function openaiResponse(content = "{}"): Response {
  return Response.json({
    id: "chatcmpl-fixture",
    object: "chat.completion",
    created: 0,
    choices: [{
      index: 0,
      message: { role: "assistant", content },
      finish_reason: "stop",
    }],
  });
}
```

- [ ] Add the primary-route test:

```ts
test("defaults to OpenCode Go subscription inference", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  });

  expect(client).toBeDefined();
  expect(await client!.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });

  expect(requests).toHaveLength(1);
  expect(requests[0]!.url).toBe(
    "https://opencode.ai/inference/go/openai/v1/chat/completions",
  );
  expect(requests[0]!.body.model).toBe("deepseek-v4.1-flash");
  expect(requests[0]!.body.max_tokens).toBe(1500);
  expect(requests[0]!.body.response_format).toEqual({
    type: "json_object",
  });
  expect(requests[0]!.headers.get("user-agent"))
    .toBe("basho-security-analyst/1.0");
  expect(requests[0]!.headers.get("x-opencode-session"))
    .toBe("scan-fixture");
});
```

- [ ] Add the initial fallback test:

```ts
test("falls back to OpenAI when OpenCode Go returns 429", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) => {
    if (new URL(url).hostname === "opencode.ai") {
      return Response.json(
        { error: { message: "fixture quota exhausted" } },
        { status: 429, headers: { "retry-after": "60" } },
      );
    }
    return openaiResponse();
  });

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });

  expect(requests.map(({ url }) => new URL(url).hostname)).toEqual([
    "opencode.ai",
    "api.openai.com",
  ]);
  expect(requests[1]!.body.model).toBe("gpt-6-luna");
  expect(requests[1]!.headers.get("x-opencode-session")).toBeNull();
});
```

- [ ] Add a no-credentials test:

```ts
test("returns undefined without any configured provider credentials", () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());

  expect(createAiProviderClient(settings(), {}, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })).toBeUndefined();

  expect(requests).toHaveLength(0);
});
```

### Step 3: Verify red

- [ ] Run:

```bash
bun test tests/security/config-runner.test.ts tests/security/kerf-provider.test.ts
```

Expected: configuration migration and Kerf routing assertions fail against the existing provider implementation.

### Step 4: Implement the final configuration types

- [ ] Change `src/security/types.ts:19–20`:

```ts
export const aiProviderKinds = ["kerf", "openai-compatible"] as const;
export type AiProviderKind = (typeof aiProviderKinds)[number];
```

- [ ] Replace the `ai` member of `SecuritySettings` at lines 256–264:

```ts
ai: {
  provider: AiProviderKind;
  model?: string;
  baseURL?: string;
  opencodeGoAllow?: string[];
  sessionHeader: boolean;
  confidenceThreshold: number;
  triageCooldownMinutes: number;
};
```

- [ ] Remove `opencodeServerPassword` from `SecuritySecrets`. Retain the credentials added in Task 2.

### Step 5: Implement configuration migration

- [ ] Replace the AI configuration resolution beginning at `src/security/config.ts:474`.

Implement the following ordered behavior:

1. Reject configured `OPENCODE_SERVER_URL`, `OPENCODE_SERVER_PASSWORD`, or `fileAi.serverUrl`.
2. Recognize legacy `fileAi.provider === "opencode-harness"` before validating against `aiProviderKinds`.
3. Accept legacy migration only with an absent base URL or the exact old bundled URL.
4. Remove that stale URL and the exact old default model from migrated configuration.
5. Validate any remaining explicit file and environment URLs.
6. Reject Zen URL pathnames using:

```ts
const LEGACY_ZEN_PATH = /\/zen\/(?:go\/)?v1(?:\/|$)/i;
```

7. Resolve provider preference in this order:

```text
explicit environment provider
→ explicit migrated/file provider
→ compatible when a custom base URL exists
→ kerf
```

8. Reject a custom base URL in Kerf mode, instructing the operator to use `BASHO_AI_PROVIDER=openai-compatible`.
9. Require a validated custom base URL in compatible mode.
10. Resolve `BASHO_AI_MODEL` ahead of `fileAi.model`; omit the property when unspecified.
11. Validate `opencodeGoAllow` as an optional array of nonempty strings, trimming and deduplicating entries.

Use explicit errors such as:

```ts
throw new Error(
  "opencode-harness was removed; use kerf with OPENCODE_API_KEY " +
  "or ~/.local/share/opencode/auth.json",
);
```

```ts
throw new Error(
  "OpenCode Zen endpoints are unsupported; Kerf uses OpenCode Go at " +
  "https://opencode.ai/inference/go/{openai,anthropic}/v1",
);
```

```ts
throw new Error(
  "A custom AI base URL requires BASHO_AI_PROVIDER=openai-compatible",
);
```

Do not interpolate credential values or raw URLs into errors.

- [ ] Update the final `settings.ai` construction at lines 566–574:

```ts
ai: {
  provider,
  ...(baseURL !== undefined ? { baseURL } : {}),
  ...(model !== undefined ? { model } : {}),
  ...(opencodeGoAllow !== undefined ? { opencodeGoAllow } : {}),
  sessionHeader,
  confidenceThreshold,
  triageCooldownMinutes,
},
```

- [ ] Remove server-password extraction and dedicated `opencode:<password>` Basic credential generation from `redactSecrets`; retain generic Basic redaction and all other secret protections.

- [ ] Replace the shipped `config/security.json` AI block:

```json
"ai": {
  "provider": "kerf",
  "sessionHeader": true,
  "confidenceThreshold": 0.85,
  "triageCooldownMinutes": 10
}
```

### Step 6: Implement `src/security/ai-provider.ts`

- [ ] Introduce these imports:

```ts
import { AsyncLocalStorage } from "node:async_hooks";
import {
  anthropic,
  fileCooldownStore,
  kerf,
  KerfError,
  openai,
  openaiCompatible,
  opencodeGo,
  RoutesExhaustedError,
} from "kerf";
import type {
  CooldownStore,
  Message,
  ProviderConfig,
  RequestOptions,
  ToolDefinition,
} from "kerf";
import type {
  AiProviderClient,
  AiTurnRequest,
  AiTurnResponse,
} from "./ai-analyst";
import { isLocalOrPrivateHost, redactSecrets } from "./config";
import type {
  HttpFetcher,
  SecuritySecrets,
  SecuritySettings,
} from "./types";
```

Keep the imports from `./ai-analyst` type-only to avoid a runtime dependency cycle.

- [ ] Define the adapter's public options:

```ts
export interface AiProviderClientOptions {
  fetcher?: HttpFetcher;
  cooldowns?: CooldownStore;
}
```

Move the existing `ProviderFailureReason`, `RetryAfterHint`, and `AiProviderError` declarations from `ai-analyst.ts:217–253` to this module without changing their public signatures or error semantics.

- [ ] Define the fixed provider policy:

```ts
const PROVIDER_TIMEOUT_MS = 12_000;
const PROVIDER_MAX_TOKENS = 1_500;
const USER_AGENT = "basho-security-analyst/1.0";

const OPENAI_MODELS = ["gpt-6-luna", "gpt-6.2-sol"];
const ANTHROPIC_MODELS = [
  "claude-haiku-5-5",
  "claude-sonnet-5-5",
  "claude-opus-5-5",
];

const ROUTING_POLICY = {
  fallbackOn: ["rate_limited", "provider_unavailable", "timeout"],
  cooldownOn: ["rate_limited", "provider_unavailable"],
  retry: {
    maxRetries: 0,
    baseDelayMs: 250,
    maxDelayMs: 2_000,
  },
} satisfies Partial<import("kerf").RoutingPolicy>;
```

#### Provider catalog and explicit model selection

- [ ] Construct the full declared catalog independently of credentials:

| Provider ID | Default | Allowed |
|---|---|---|
| `opencode-go` | `deepseek-v4.1-flash` | Default plus deduplicated `settings.ai.opencodeGoAllow` |
| `openai` | `gpt-6-luna` | `OPENAI_MODELS` |
| `anthropic` | `claude-haiku-5-5` | `ANTHROPIC_MODELS` |

Resolve a preferred model against this full catalog:

- Qualified identifiers must specify a known provider and an allowed model.
- Unqualified identifiers must have exactly one owner in the full catalog.
- Reject unknown, ambiguous, or disallowed models.
- Reject an allowed model whose provider has no credential.
- Do not widen a provider allowlist merely because a model override was configured.

For valid preferences, return the actual resolved provider and model:

```ts
const preferredRoute: RequestOptions = {
  provider: resolvedProvider,
  model: resolvedModel,
  fallback: true,
};
```

Resolving both fields also avoids ambiguity if Kerf discovers overlapping provider model catalogs.

Perform the check inside `complete()` so an invalid override results in a rejected completion with `AiProviderError`, rather than breaking runtime startup.

#### Router construction

- [ ] Implement the factory signature:

```ts
export function createAiProviderClient(
  settings: SecuritySettings,
  secrets: SecuritySecrets,
  options?: HttpFetcher | AiProviderClientOptions,
): AiProviderClient | undefined
```

Normalize the third argument:

```ts
const config = typeof options === "function"
  ? { fetcher: options }
  : (options ?? {});

const cooldowns = config.cooldowns ?? fileCooldownStore();
```

In Kerf mode:

- Register `opencodeGo` only when `secrets.aiKey?.trim()` is nonempty.
- Register `openai` only when `secrets.openaiApiKey?.trim()` is nonempty.
- Register `anthropic` only when `secrets.anthropicApiKey?.trim()` is nonempty.
- Supply credentials explicitly; never instantiate an uncredentialed provider and rely on Kerf's ambient credential discovery.

For example:

```ts
const providers: ProviderConfig[] = [];

if (secrets.aiKey?.trim()) {
  providers.push(opencodeGo({
    id: "opencode-go",
    apiKey: secrets.aiKey.trim(),
    defaultModel: "deepseek-v4.1-flash",
    allow: [...new Set([
      "deepseek-v4.1-flash",
      ...(settings.ai.opencodeGoAllow ?? []),
    ])],
    headers: { "User-Agent": USER_AGENT },
    fetch: createSafeFetcher("https://opencode.ai", config.fetcher),
  }));
}
```

Construct OpenAI and Anthropic equivalently using their respective credentials, model allowlists, and origins:

```text
https://api.openai.com
https://api.anthropic.com
```

Return `undefined` when no providers are registered.

Build the router with:

```ts
const router = kerf({
  providers,
  fallback: providers.map((provider) => provider.id!),
  policy: ROUTING_POLICY,
  cooldowns,
  timeoutMs: PROVIDER_TIMEOUT_MS,
});
```

The provider registration order must be OpenCode Go, OpenAI, Anthropic.

#### Compatible mode and session scoping

- [ ] Build exactly one provider using:

```ts
openaiCompatible({
  id: "openai-compatible",
  baseURL,
  apiKey,
  defaultModel,
  headers: { "User-Agent": USER_AGENT },
  fetch: createSafeFetcher(new URL(baseURL).origin, config.fetcher, session),
});
```

Require an explicit nonempty `aiKey` and validated `baseURL`. When no key exists, return `undefined`.

Use `deepseek-v4.1-flash` as the compatible-mode model default when no model is specified. Preserve the existing normalization of an `opencode-go/` model prefix for compatible mode.

Create `AsyncLocalStorage<string>` only for compatible mode. Wrap the completion operation with:

```ts
return session && settings.ai.sessionHeader
  ? session.run(request.scanId, executeTurn)
  : executeTurn();
```

Attach the session header only inside that compatible provider's guarded fetch. Do not place it in router-global headers.

#### Guarded HTTP transport

- [ ] Adapt the existing guarded fetch from `src/security/ai-analyst.ts:528–628` into the new module.

Use this signature:

```ts
function createSafeFetcher(
  expectedOrigin: string,
  fetcher?: HttpFetcher,
  session?: AsyncLocalStorage<string>,
): typeof globalThis.fetch
```

Retain the existing string/URL/Request input normalization.

Enforce these checks before invoking the injected HTTP transport:

- Valid URL.
- HTTP or HTTPS protocol.
- No embedded credentials.
- Exact expected origin.
- Cleartext HTTP only for `isLocalOrPrivateHost`.
- No Zen API paths.
- `redirect: "error"` on every outbound request.

Build outbound headers without mutating caller-owned headers:

```ts
const headers = new Headers(init?.headers);
const scanId = session?.getStore();

if (scanId !== undefined) {
  headers.set("x-opencode-session", scanId);
}

const outboundInit: RequestInit = {
  ...init,
  headers,
  redirect: "error",
};
```

Reject 3xx responses and redirected responses with invalid, missing, credentialed, or cross-origin final URLs by throwing `new KerfError("policy")`.

Recognized redirect-related transport errors must also be normalized to policy failures before the router can classify them as transient failures. Preserve genuine network/timeout failures for Kerf's normal fallback handling.

Never include raw destination URLs, headers, or upstream bodies in surfaced errors.

#### Translate messages and tools

- [ ] Add message serialization:

```ts
function serializeContent(content: unknown): string {
  if (typeof content === "string") return content;
  if (content === null || content === undefined) return "";
  return JSON.stringify(content) ?? "";
}
```

Translate only the supported `AiAnalyst` message roles:

```ts
function translateMessages(request: AiTurnRequest): Message[] {
  return request.messages.map((message): Message => {
    switch (message.role) {
      case "system":
      case "user":
        return {
          role: message.role,
          content: serializeContent(message.content),
        };

      case "assistant": {
        const content = serializeContent(message.content);
        const toolCalls = (message.tool_calls ?? []).flatMap((call) =>
          call.type === "function"
            ? [{
                id: call.id,
                name: call.function.name,
                arguments: call.function.arguments,
              }]
            : [],
        );

        return {
          role: "assistant",
          ...(content ? { content } : {}),
          ...(toolCalls.length ? { toolCalls } : {}),
        };
      }

      case "tool":
        return {
          role: "tool",
          toolCallId: message.tool_call_id,
          content: serializeContent(message.content),
        };

      default:
        throw new KerfError("invalid_request");
    }
  });
}
```

Translate function tools:

```ts
function translateTools(request: AiTurnRequest): ToolDefinition[] {
  return request.tools.flatMap((tool) => {
    if (tool.type !== "function") return [];

    return [{
      name: tool.function.name,
      ...(tool.function.description !== undefined
        ? { description: tool.function.description }
        : {}),
      inputSchema: tool.function.parameters ?? {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
    }];
  });
}
```

Preserve the closed schemas supplied by `EvidenceBroker`; do not alter their allowed arguments or enable additional tools.

#### Execute tool and structured turns

- [ ] Define a JSON-object validator:

```ts
function validateJsonObject(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new KerfError("invalid_output");
  }
  return value as Record<string, unknown>;
}
```

- [ ] Build shared turn options:

```ts
const common = {
  messages: translateMessages(request),
  maxTokens: PROVIDER_MAX_TOKENS,
  timeoutMs: PROVIDER_TIMEOUT_MS,
  signal: request.signal,
  ...preferredRoute,
  ...(settings.ai.provider === "kerf" && settings.ai.sessionHeader
    ? { session: request.scanId }
    : {}),
};
```

- [ ] For tool turns, invoke:

```ts
const completion = await router.complete({
  ...common,
  tools: translateTools(request),
  toolChoice: "auto",
});

const calls = completion.toolCalls.map(({ id, name, arguments: args }) => ({
  id,
  name,
  arguments: args,
}));

return {
  ...(completion.text || calls.length === 0
    ? { content: completion.text }
    : {}),
  calls,
};
```

- [ ] For tool-free turns, invoke:

```ts
const result = await router.completeObject({
  ...common,
  modes: ["json_object", "prompt"],
  schema: {
    name: "security_verdict",
    jsonSchema: { type: "object" },
    validate: validateJsonObject,
  },
});

return {
  content: JSON.stringify(result.value),
  calls: [],
};
```

If Kerf throws `invalid_output`, return:

```ts
{ content: "", calls: [] }
```

This preserves `AiAnalyst`'s existing `invalid_response` classification without introducing provider backoff.

#### Error normalization

- [ ] Convert exceptions into fresh, sanitized `AiProviderError` instances.

Use the following precedence:

1. Caller abort, `timeout`, `aborted`, or exhausted attempts consisting entirely of timeout failures → `timeout`.
2. Direct `rate_limited`, any attempted rate-limit failure, or a cooldown-skipped provider with an active rate-limit cooldown → `rate_limited`.
3. Structured `invalid_output` → empty response, handled separately as described above.
4. Other failures, including policy, authorization, model allowlist, configuration, and route resolution → `provider_unavailable`.

For direct errors carrying `retryAfterMs`:

```ts
const hint: RetryAfterHint | undefined =
  typeof error.retryAfterMs === "number" &&
  Number.isFinite(error.retryAfterMs) &&
  error.retryAfterMs >= 0
    ? { kind: "seconds", seconds: error.retryAfterMs / 1_000 }
    : undefined;
```

For exhausted routes, inspect `error.attempts` and `await cooldowns.list()`. Consider only active cooldowns associated with providers involved in the exhausted request. Select the earliest future applicable `until` timestamp:

```ts
{ kind: "date", epochMs: earliestUntil }
```

If inspecting the cooldown store fails, degrade to a safe error without a retry hint.

Use constant diagnostic messages:

```ts
new AiProviderError("timeout", "AI provider request timed out");
new AiProviderError("rate_limited", "AI provider rate limited", hint);
new AiProviderError(
  "provider_unavailable",
  redactSecrets("AI provider unavailable", secrets),
);
```

Never attach the raw upstream error as `cause`.

### Step 7: Remove the legacy implementation and wire the runtime

- [ ] In `src/security/ai-analyst.ts`:

  - Remove the legacy SDK import at lines 5–8.
  - Remove `import OpenAI from "openai"`.
  - Retain the type-only `openai/resources/chat/completions` imports.
  - Remove obsolete provider constants at lines 38–47, except the investigation deadline and tool budgets still used by `AiAnalyst`.
  - Remove legacy harness interfaces at lines 172–210.
  - Remove the provider-specific helpers and factory implementation at lines 413–1079.
  - Retain the `AiProviderClient`, `AiTurnRequest`, `AiTurnResponse`, and `AiToolCall` interfaces at lines 149–170.
  - Remove Node imports that were used exclusively by the harness.

Import and re-export the relocated provider API:

```ts
import { AiProviderError } from "./ai-provider";
import type {
  ProviderFailureReason,
} from "./ai-provider";

export {
  AiProviderError,
  createAiProviderClient,
} from "./ai-provider";

export type {
  AiProviderClientOptions,
  ProviderFailureReason,
  RetryAfterHint,
} from "./ai-provider";
```

The analyst still calls `wrapProviderError` in its investigation catch block at line 2209. Preserve equivalent normalization for injected/test clients:

```ts
function wrapProviderError(
  error: unknown,
  signalAborted: boolean,
): AiProviderError {
  if (signalAborted) {
    return new AiProviderError("timeout", "AI provider request timed out");
  }
  if (error instanceof AiProviderError) return error;

  if (
    error instanceof Error &&
    (error.name === "AbortError" || error.name === "TimeoutError")
  ) {
    return new AiProviderError("timeout", "AI provider request timed out");
  }

  return new AiProviderError("provider_unavailable", "AI provider unavailable");
}
```

Do not change `EvidenceBroker` or the existing investigation limits.

- [ ] In `src/security/runtime.ts:5–7`, remove `OPENCODE_HARNESS_DEADLINE_MS` from imports.

- [ ] Simplify analyst construction at lines 1216–1224:

```ts
aiClient = createAiProviderClient(effectiveSettings, loaded.secrets);

const analyst = new AiAnalyst({
  client: aiClient,
  clock,
});
```

The normal 45-second investigation deadline now applies to both modes.

Retain optional client disposal handling because `AiProviderClient.dispose` remains part of the seam.

### Step 8: Update dependent tests and remove the legacy dependency

- [ ] Update `tests/security/ai-analyst.test.ts:62` to use a non-Zen compatible URL:

```ts
baseURL: "https://opencode.example.test/v1",
```

Update the corresponding assertion at lines 301–302.

- [ ] Inject a separate `memoryCooldownStore()` into provider clients throughout this test file. Retain at least one test using the original bare `HttpFetcher` argument to verify backward compatibility.

- [ ] Preserve the existing tests for:

  - Closed evidence schemas and argument validation.
  - Evidence citation validation.
  - Malformed JSON and invalid verdicts.
  - Investigation limits and deadlines.
  - Provider error redaction.
  - Redirect rejection.
  - Investigation backoff.

The backoff tests beginning at line 1452 use a manually advanced `Clock`, while Kerf's cooldown store uses `Date.now()`. Separate these concerns:

  - Exercise analyst backoff using a scripted `AiProviderClient` that throws a fresh `AiProviderError` with the appropriate reason and retry hint.
  - Preserve the existing 59/61-second, 119/121-second, 29/31-minute, and exponential-backoff assertions.
  - Verify actual HTTP-to-Kerf retry hint mapping in `kerf-provider.test.ts`.

Do not merely add a real-time cooldown store to a fake-clock test and weaken its request-count assertions.

- [ ] In `tests/security/collector.test.ts:48–50` and `tests/security/lockdown.test.ts:105–107`, change the fixture provider to `kerf` and remove fictitious `baseURL` and model fields that are unnecessary for these tests.

- [ ] In `tests/security/runtime-auth-scanner.test.ts:2328`, either retain its compatible-mode setup with a valid fixture base URL and no credential, or use the default `kerf` configuration when provider selection is irrelevant to the test.

- [ ] Delete `tests/security/opencode-harness.test.ts`.

Before deleting, ensure the remaining and replacement suites cover its still-applicable behaviors: unconfigured AI behavior, provider selection, secret isolation, guarded transport, failure degradation, investigation deadlines, and read-only tool behavior.

- [ ] Remove `ai-sdk-provider-opencode-sdk` from `package.json`.

Retain `openai` for its type-only imports.

- [ ] Update the lockfile:

```bash
bun install
```

### Step 9: Verify the atomic migration

- [ ] Run:

```bash
bun test tests/security/config-runner.test.ts tests/security/kerf-provider.test.ts tests/security/ai-analyst.test.ts
bun test tests/security/collector.test.ts tests/security/lockdown.test.ts tests/security/runtime-auth-scanner.test.ts
bunx tsc --noEmit
bun test
git diff --check
```

- [ ] Audit removed runtime symbols:

```bash
git grep -n -E 'createOpencodeHarnessClient|OPENCODE_HARNESS_|opencodeServerPassword|ai-sdk-provider-opencode-sdk|new OpenAI\(' -- src package.json
```

Expected: no matches.

Occurrences of `opencode-harness` and Zen paths are allowed in explicit migration handling and migration tests.

- [ ] Commit:

```bash
git add package.json bun.lock config/security.json \
  src/security/types.ts src/security/config.ts \
  src/security/ai-provider.ts src/security/ai-analyst.ts \
  src/security/runtime.ts \
  tests/security/config-runner.test.ts \
  tests/security/kerf-provider.test.ts \
  tests/security/ai-analyst.test.ts \
  tests/security/collector.test.ts \
  tests/security/lockdown.test.ts \
  tests/security/runtime-auth-scanner.test.ts \
  tests/security/opencode-harness.test.ts

git commit -m "feat: migrate security AI inference to Kerf routing"
```

---

## Task 4 — Complete Kerf behavior and cross-process regression coverage

**Seat:** `tester` → `implementer-deep` if behavioral fixes are required.

This task expands the adapter-level integration suite. Each newly introduced regression must pass. Tests that immediately pass are valid additional regression coverage and need no fabricated red failure or unnecessary production change.

**Files:**

- Modify: `tests/security/kerf-provider.test.ts`
- Modify if needed for an observed failing regression: `src/security/ai-provider.ts`
- Modify if needed for test helper reuse: `tests/security/ai-analyst.test.ts`

### Step 1: Test the complete fallback ladder

- [ ] Extend the test fixture helpers with an Anthropic response:

```ts
function anthropicResponse(text = "{}"): Response {
  return Response.json({
    id: "msg_fixture",
    type: "message",
    role: "assistant",
    model: "claude-haiku-5-5",
    content: [{ type: "text", text }],
    stop_reason: "end_turn",
    stop_sequence: null,
    usage: {
      input_tokens: 10,
      output_tokens: 5,
    },
  });
}
```

- [ ] Write an automatic 429 ladder test:

```ts
test("falls back from Go through OpenAI to Anthropic", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) => {
    const host = new URL(url).hostname;

    if (host === "opencode.ai" || host === "api.openai.com") {
      return Response.json(
        { error: { message: "fixture rate limit" } },
        { status: 429, headers: { "retry-after": "60" } },
      );
    }

    return anthropicResponse('```json\n{"healthy":true}\n```');
  });

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  expect(await client.complete(request())).toEqual({
    content: '{"healthy":true}',
    calls: [],
  });

  expect(requests.map((entry) => new URL(entry.url).hostname)).toEqual([
    "opencode.ai",
    "api.openai.com",
    "api.anthropic.com",
  ]);

  expect(requests.map((entry) => entry.body.model)).toEqual([
    "deepseek-v4.1-flash",
    "gpt-6-luna",
    "claude-haiku-5-5",
  ]);

  expect(requests[0]!.headers.get("x-opencode-session"))
    .toBe("scan-fixture");
  expect(requests[1]!.headers.get("x-opencode-session")).toBeNull();
  expect(requests[2]!.headers.get("x-opencode-session")).toBeNull();

  for (const entry of requests) {
    expect(entry.headers.get("user-agent"))
      .toBe("basho-security-analyst/1.0");
    expect(entry.init.redirect).toBe("error");
  }
});
```

- [ ] Add these additional routing cases, with fresh stores:

| Input | Expected HTTP host sequence |
|---|---|
| Go returns 503, OpenAI succeeds | Go → OpenAI |
| Go returns 429, OpenAI returns 503, Anthropic succeeds | Go → OpenAI → Anthropic |
| Go returns HTTP 408 before the turn deadline | Go → OpenAI |
| OpenAI credential only | OpenAI |
| Anthropic credential only | Anthropic |
| Go and Anthropic credentials, Go returns 429 | Go → Anthropic |
| All credentials missing or whitespace-only | No requests; factory returns `undefined` |
| All configured providers return 429 | Rate-limited `AiProviderError` |
| All configured providers return 503 | Provider-unavailable `AiProviderError` |
| Caller aborts during a request | Timeout `AiProviderError`; no subsequent provider request |

Inspect actual request counts. No additional same-provider HTTP retries should occur.

Verify that authentication headers contain only the credential assigned to their provider.

### Step 2: Test model allowlists and explicit preferences

- [ ] Add a table-driven model selection test:

```ts
const preferences = [
  ["gpt-6.2-sol", "api.openai.com", "gpt-6.2-sol"],
  ["openai/gpt-6.2-sol", "api.openai.com", "gpt-6.2-sol"],
  ["claude-sonnet-5-5", "api.anthropic.com", "claude-sonnet-5-5"],
  ["claude-opus-5-5", "api.anthropic.com", "claude-opus-5-5"],
  ["anthropic/claude-opus-5-5", "api.anthropic.com", "claude-opus-5-5"],
  ["opencode-go/deepseek-v4.1-flash", "opencode.ai", "deepseek-v4.1-flash"],
] as const;

for (const [model, expectedHost, expectedModel] of preferences) {
  test(`routes the explicit preference ${model}`, async () => {
    const { fetcher, requests } = recordingFetch(({ url }) =>
      new URL(url).hostname === "api.anthropic.com"
        ? anthropicResponse()
        : openaiResponse(),
    );

    const client = createAiProviderClient(settings({ model }), SECRETS, {
      fetcher,
      cooldowns: memoryCooldownStore(),
    })!;

    await client.complete(request());

    expect(requests).toHaveLength(1);
    expect(new URL(requests[0]!.url).hostname).toBe(expectedHost);
    expect(requests[0]!.body.model).toBe(expectedModel);
  });
}
```

- [ ] Test these disallowed preferences:

```ts
[
  "unknown-model",
  "openai/gpt-not-allowed",
  "anthropic/claude-not-allowed",
  "opencode-go/not-allowed",
  "unknown-provider/gpt-6.2-sol",
]
```

For each, assert:

```ts
await expect(client.complete(request())).rejects.toBeInstanceOf(AiProviderError);
expect(requests).toHaveLength(0);
```

Capture the error and assert `reason === "provider_unavailable"`.

- [ ] Test an allowed OpenAI model with only a Go credential. Assert zero HTTP calls.

- [ ] Test an allowed custom Go model with:

```ts
settings({
  model: "opencode-go/extra-model",
  opencodeGoAllow: ["extra-model"],
})
```

Assert the Go endpoint receives `model: "extra-model"`.

Repeat without `opencodeGoAllow` and assert rejection before HTTP.

- [ ] Test explicit `gpt-6.2-sol` receiving 429 while Go is configured. Assert OpenAI is tried first, followed by Go's default model, demonstrating that explicit preferences preserve fallback.

### Step 3: Test structured output and native evidence tools

- [ ] Verify structured output on each provider:

| Provider | Response | Request assertion | Result |
|---|---|---|---|
| Go | `{"verdict":null}` | `response_format.type === "json_object"` | Clean JSON |
| OpenAI | `{"verdict":null}` | `response_format.type === "json_object"` | Clean JSON |
| Anthropic | Fenced JSON object | Prompt requests valid JSON; no OpenAI `response_format` | Clean JSON |
| Go | `not valid JSON` | Structured request | `{ content: "", calls: [] }` |
| OpenAI | `[]` | Structured request | `{ content: "", calls: [] }` |
| Anthropic | Malformed fenced JSON | Prompt mode | `{ content: "", calls: [] }` |

Assert malformed JSON does not trigger fallback to a second provider or create a cooldown.

- [ ] Exercise `AiAnalyst` with an empty synthetic `EvidenceBroker` against each provider. Use its actual generated closed tool schemas rather than duplicating the definitions.

The exact expected tool names are:

```ts
[
  "read_posture_detail",
  "read_listener_detail",
  "read_recent_events",
  "read_process_summary",
  "read_unit_status",
]
```

Assert all five tools appear in the first request, and their schemas retain:

```ts
schema.type === "object";
schema.additionalProperties === false;
```

For Go and OpenAI, inspect `tools[*].function.parameters`. For Anthropic, inspect `tools[*].input_schema`.

- [ ] Exercise native function-call translation with a synthetic posture evidence fixture and a closed, read-only evidence request.

For OpenAI-shaped responses, use:

```ts
{
  id: "fixture-call",
  type: "function",
  function: {
    name: "read_posture_detail",
    arguments: '{"criterionId":"ssh_hardening"}',
  },
}
```

For Anthropic-shaped responses, use:

```ts
{
  type: "tool_use",
  id: "fixture-call",
  name: "read_posture_detail",
  input: { criterionId: "ssh_hardening" },
}
```

Assert the adapter returns equivalent `AiToolCall` records, and subsequent turns preserve the corresponding assistant-call/tool-result IDs.

Keep all host evidence synthetic and verify the broker remains the sole executor of the closed read-only evidence operation.

- [ ] Verify end-to-end fallback without investigation backoff:

  1. Go returns 429.
  2. OpenAI supplies an ordinary successful tool turn.
  3. OpenAI supplies a valid healthy final verdict.
  4. Assert `AiAnalyst.investigate()` returns `status: "ready"`.
  5. Immediately invoke another investigation with a new matching broker.
  6. Assert further OpenAI requests occur and the result is again `ready`.
  7. Assert no additional Go requests occur while its cooldown is active.

- [ ] Verify malformed final output results in `reason: "invalid_response"`, then immediately perform a successful investigation and assert that it contacts the provider.

### Step 4: Test compatible-mode session isolation

- [ ] Create a compatible client using:

```ts
settings({
  provider: "openai-compatible",
  baseURL: "https://compatible.example.test/v1",
  model: "fixture-model",
})
```

- [ ] Start two concurrently interleaved completions:

```ts
await Promise.all([
  client.complete(request("scan-concurrent-a")),
  client.complete(request("scan-concurrent-b")),
]);
```

Capture each HTTP request's originating synthetic user message and session header. Assert each carries its own scan ID, regardless of completion order.

- [ ] Repeat with `sessionHeader: false` and assert both requests omit `x-opencode-session`.

- [ ] Verify compatible mode never routes to OpenAI or Anthropic even when their credentials are present.

### Step 5: Test destination policy and error redaction

- [ ] Add synthetic response-policy regressions using configured fallback providers:

| Mock primary response | Expected |
|---|---|
| HTTP 302 | Policy rejection; one HTTP request |
| HTTP 307 | Policy rejection; one HTTP request |
| `redirected === true`, missing final URL | Policy rejection; one HTTP request |
| `redirected === true`, different-origin final URL | Policy rejection; one HTTP request |
| `redirected === true`, final URL containing credentials | Policy rejection; one HTTP request |

Create synthetic `Response` metadata with `Object.defineProperty` where necessary. Do not contact the destination named in a redirect.

Assert every recorded request includes `redirect: "error"`, and the final error is `AiProviderError` with `reason: "provider_unavailable"`.

- [ ] Verify configuration rejects invalid protocols, embedded credentials, Zen endpoints, and public cleartext endpoints. Retain an accepted local/private compatible endpoint test.

- [ ] For each provider credential, construct synthetic provider error bodies containing all three test keys and a distinct raw-body marker.

Assert none appears in:

```ts
[
  error.message,
  error.stack ?? "",
  JSON.stringify(error),
].join("\n")
```

Also assert the error has no raw upstream response or cause attached.

### Step 6: Test timeout and abort semantics

- [ ] Verify early provider timeout fallback using the synthetic HTTP 408 case from Step 1.

- [ ] Add a full-turn deadline test using a fetcher that remains pending until its supplied signal aborts:

```ts
test("enforces a single twelve-second provider turn deadline", async () => {
  const { fetcher, requests } = recordingFetch(({ init }) =>
    new Promise<Response>((_, reject) => {
      const signal = init.signal!;

      const abort = () => {
        reject(new DOMException("Aborted", "AbortError"));
      };

      if (signal.aborted) abort();
      else signal.addEventListener("abort", abort, { once: true });
    }),
  );

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  const started = performance.now();
  let failure: unknown;

  try {
    await client.complete(request());
  } catch (error) {
    failure = error;
  }

  const elapsed = performance.now() - started;

  expect(failure).toBeInstanceOf(AiProviderError);
  expect((failure as AiProviderError).reason).toBe("timeout");
  expect(elapsed).toBeGreaterThanOrEqual(11_500);
  expect(elapsed).toBeLessThan(15_000);
  expect(requests).toHaveLength(1);
}, 16_000);
```

- [ ] Add an external abort test that waits until the injected fetcher begins, aborts the caller's controller, and asserts rejection in under one second with no fallback request.

Preserve the existing separate 45-second investigation deadline coverage.

### Step 7: Test persistent cooldowns across routers and processes

- [ ] Import:

```ts
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileCooldownStore } from "kerf";
```

- [ ] Implement the parent-process persistence test:

```ts
test("shares active cooldowns between independent router instances", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-kerf-cooldowns-"));

  try {
    const path = join(dir, "cooldowns.json");

    const first = recordingFetch(({ url }) =>
      new URL(url).hostname === "opencode.ai"
        ? Response.json(
            { error: { message: "fixture quota" } },
            { status: 429, headers: { "retry-after": "120" } },
          )
        : openaiResponse(),
    );

    const firstClient = createAiProviderClient(settings(), SECRETS, {
      fetcher: first.fetcher,
      cooldowns: fileCooldownStore({ path }),
    })!;

    await firstClient.complete(request());

    const persisted = await fileCooldownStore({ path }).list();

    expect(persisted).toEqual(expect.arrayContaining([
      expect.objectContaining({
        provider: "opencode-go",
        reason: "rate_limited",
      }),
    ]));

    const second = recordingFetch(() => openaiResponse());
    const secondClient = createAiProviderClient(settings(), SECRETS, {
      fetcher: second.fetcher,
      cooldowns: fileCooldownStore({ path }),
    })!;

    await secondClient.complete(request());

    expect(second.requests.map(({ url }) => new URL(url).hostname))
      .toEqual(["api.openai.com"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
```

- [ ] Add a separate test in which the first client persists a genuine Go 429 cooldown through the same procedure, then launches a real Bun subprocess using `Bun.spawn`.

Resolve the project root from the test location:

```ts
const root = join(import.meta.dir, "../..");
```

Run this child source:

```ts
const childSource = `
import { fileCooldownStore } from "kerf";
import { loadSecurityConfig } from "./src/security/config";
import { createAiProviderClient } from "./src/security/ai-analyst";

const path = process.argv.at(-1);
const requests = [];

const { settings } = loadSecurityConfig({
  env: {},
  fileConfig: {},
});

const client = createAiProviderClient(settings, {
  aiKey: "fixture-child-go",
  openaiApiKey: "fixture-child-openai",
}, {
  cooldowns: fileCooldownStore({ path }),
  fetcher: async (url) => {
    requests.push(new URL(url).hostname);

    return Response.json({
      id: "chatcmpl-child",
      object: "chat.completion",
      created: 0,
      choices: [{
        index: 0,
        message: { role: "assistant", content: "{}" },
        finish_reason: "stop",
      }],
    });
  },
});

const response = await client.complete({
  scanId: "scan-child",
  messages: [{ role: "user", content: "Assess fictional telemetry." }],
  tools: [],
  signal: new AbortController().signal,
});

console.log(JSON.stringify({ requests, response }));
`;
```

Launch with:

```ts
const child = Bun.spawn(
  ["bun", "-e", childSource, path],
  {
    cwd: root,
    stdout: "pipe",
    stderr: "pipe",
    env: {
      PATH: process.env.PATH ?? "",
      HOME: dir,
    },
  },
);

const [stdout, stderr, exitCode] = await Promise.all([
  new Response(child.stdout).text(),
  new Response(child.stderr).text(),
  child.exited,
]);

expect(exitCode).toBe(0);
expect(stderr).toBe("");
expect(JSON.parse(stdout)).toEqual({
  requests: ["api.openai.com"],
  response: { content: "{}", calls: [] },
});
```

Use `try/finally` for temporary directory cleanup. Bound the test duration and terminate the spawned child if the test fails before it exits.

Additionally assert the persisted cooldown expiry is in the future. The child must observe an actual cooldown written by the parent router rather than a hand-written cooldown file.

- [ ] Add exhausted-route retry hint tests:

  - All configured providers return 429 with 60- and 120-second retry hints.
  - Assert `AiProviderError.reason === "rate_limited"`.
  - Assert the returned date hint corresponds to the earliest active relevant cooldown.
  - Recreate a router using the same store and assert it skips cooled providers.
  - Verify a provider-unavailable-only cooldown does not incorrectly classify the error as rate-limited.

### Step 8: Verify and fix any real regressions

- [ ] Run:

```bash
bun test tests/security/kerf-provider.test.ts
bun test tests/security/ai-analyst.test.ts tests/security/config-runner.test.ts
```

If a test fails, dispatch `implementer-deep` with the precise failing assertion. Fix the behavior without weakening the provider policy, investigation limits, credential isolation, or read-only evidence boundary.

- [ ] Run final task verification:

```bash
bunx tsc --noEmit
bun test
git diff --check
```

Expected: all Kerf regression cases and the complete existing suite pass.

- [ ] Commit:

```bash
git add tests/security/kerf-provider.test.ts \
  tests/security/ai-analyst.test.ts \
  src/security/ai-provider.ts

git commit -m "test: verify Kerf routing and persistent provider cooldowns"
```

---

## Task 5 — Document the new provider architecture and migration

**Seat:** `tester` → `implementer`

**Files:**

- Modify: `README.md`
- Modify: `tests/security/docs.test.ts`
- Check existing: `GLOSSARY.md`
- Check existing: `docs/adr/0004-kerf-llm-router-adoption.md`

The glossary and ADR already describe the intended Kerf architecture. Preserve them unless implementation verification reveals a factual inconsistency requiring correction.

### Step 1: Add failing documentation tests

- [ ] Preserve all existing assertions in `tests/security/docs.test.ts`.

Add:

```ts
test("README documents Kerf inference, fallback, and provider migration", async () => {
  const readme = await Bun.file("README.md").text();

  for (const term of [
    "kerf",
    "https://opencode.ai/inference/go/{openai,anthropic}/v1",
    "deepseek-v4.1-flash",
    "gpt-6-luna",
    "gpt-6.2-sol",
    "claude-haiku-5-5",
    "claude-sonnet-5-5",
    "claude-opus-5-5",
    "OPENCODE_API_KEY",
    "~/.local/share/opencode/auth.json",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "BASHO_AI_PROVIDER",
    "BASHO_AI_MODEL",
    "OPENCODE_BASE_URL",
    "fileCooldownStore()",
    "Extra Usage",
    "openai-compatible",
    "opencode-harness",
    "/zen/go/v1",
    "ai-provider.ts",
  ]) {
    expect(readme).toContain(term);
  }

  expect(readme).not.toMatch(/BASHO_AI_PROVIDER=opencode-harness/);
  expect(readme).not.toMatch(/defaults? to `opencode-harness`/i);
  expect(readme).not.toContain("ai-sdk-provider-opencode-sdk");
  expect(readme).not.toContain(
    "| `OPENCODE_BASE_URL` | `https://opencode.ai/zen/go/v1` |",
  );

  expect(readme).toMatch(/disable.*Extra Usage/i);
  expect(readme).toMatch(/read-only.*evidence/i);
});
```

These assertions intentionally permit references to the old provider and endpoint in the migration note while prohibiting their presentation as supported defaults.

### Step 2: Verify red

- [ ] Run:

```bash
bun test tests/security/docs.test.ts
```

Expected: the new documentation test fails because README still describes the legacy implementation.

### Step 3: Update README

- [ ] Replace the AI investigation feature description at `README.md:31` with:

> **AI Investigation & Triage** — Bounded, read-only evidence investigation using Kerf, with OpenCode Go subscription inference by default and credential-gated OpenAI and Anthropic fallback. Posture monitoring continues when AI is unconfigured or unavailable.

- [ ] Replace the AI Investigation tech-stack row at line 48 with a reference to the Kerf router and native structured output.

- [ ] Replace the setup paragraphs at lines 93–110 with documentation covering:

```markdown
By default (`BASHO_AI_PROVIDER=kerf`), Basho uses the Kerf LLM router
with OpenCode Go subscription inference at
`https://opencode.ai/inference/go/{openai,anthropic}/v1`.
The default model is `deepseek-v4.1-flash`.

Set `OPENCODE_API_KEY`, or let Basho read the `opencode-go` key from
`~/.local/share/opencode/auth.json`.

Optional `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` enable automatic fallback
to OpenAI (`gpt-6-luna`) and Anthropic (`claude-haiku-5-5`) when an earlier
provider encounters rate limits, timeouts, or transient unavailability.
These fallback providers may incur their normal API charges.

Set `BASHO_AI_MODEL` to prefer an allowed model, such as `gpt-6.2-sol`,
`openai/gpt-6.2-sol`, `claude-sonnet-5-5`, or
`anthropic/claude-opus-5-5`. The preferred provider must have credentials;
fallback remains enabled.

Kerf uses `fileCooldownStore()` to share provider cooldowns across Basho
processes without a daemon. Cooldowns are stored under
`$XDG_CACHE_HOME/kerf/cooldowns.json`, or
`~/.cache/kerf/cooldowns.json` when XDG_CACHE_HOME is unset.

Disable Extra Usage in the OpenCode Console if you want subscription quota
exhaustion to return HTTP 429 and trigger provider fallback rather than
additional usage charges.

To use a custom OpenAI-compatible endpoint, set
`BASHO_AI_PROVIDER=openai-compatible`, `OPENCODE_BASE_URL`, and
`OPENCODE_API_KEY`. Custom endpoints must use HTTPS, except for explicitly
configured local, private, or Tailscale HTTP endpoints.

**Migration:** the former `opencode-harness` backend and legacy
`/zen/go/v1` endpoint are no longer supported. Basho automatically migrates
the former bundled harness configuration. Remove `OPENCODE_SERVER_URL`,
`OPENCODE_SERVER_PASSWORD`, and custom legacy harness server configuration.

Investigation tools remain strictly read-only and evidence-bound.
Credential changes require restarting Basho.
```

Include the explicit fallback billing caveat and avoid making unconditional claims of zero inference cost.

- [ ] Replace the AI environment-variable rows at lines 121–125:

| Variable | Default | Purpose |
|---|---|---|
| `BASHO_AI_PROVIDER` | `kerf` | Kerf fallback routing or `openai-compatible`. |
| `BASHO_AI_MODEL` | *(unset)* | Preferred allowlisted model; automatic routing remains available. |
| `OPENCODE_API_KEY` | *(unset)* | OpenCode Go or compatible endpoint credential; falls back to the OpenCode Go auth-file key. |
| `OPENAI_API_KEY` | *(unset)* | Enables OpenAI fallback models. |
| `ANTHROPIC_API_KEY` | *(unset)* | Enables Anthropic fallback models. |
| `OPENCODE_BASE_URL` | *(unset)* | Explicit custom URL for `openai-compatible` mode; Zen URLs are unsupported. |

Remove the supported-variable rows for legacy server URL and password configuration. Keep their names only in the migration explanation.

- [ ] Replace the legacy AI provider configuration description at line 143 with the Kerf ladder, allowlist configuration (`ai.opencodeGoAllow`), optional model override, and compatible mode.

- [ ] Update the architecture listing around line 251:

```text
ai-analyst.ts         — Bounded read-only AI investigation and verdict validation
ai-provider.ts        — Kerf routing, model policy, guarded transport and cooldowns
```

Preserve all screenshot references, operator authentication descriptions, lockdown helper documentation, networking prerequisites, scripts, and unrelated setup instructions.

### Step 4: Verify architectural documentation

- [ ] Check `GLOSSARY.md` definitions of `AiProviderClient`, `AiAnalyst`, and `EvidenceBroker`.

- [ ] Check `docs/adr/0004-kerf-llm-router-adoption.md` for consistency with the implemented provider policy and migration behavior.

Do not rewrite historical rationale referring to the removed harness.

### Step 5: Verify and commit

- [ ] Run:

```bash
bun test tests/security/docs.test.ts
bunx tsc --noEmit
bun test
bun run build:css
git diff --check
```

Expected: all documentation assertions, complete test suite, TypeScript compilation, and CSS build pass.

- [ ] Commit:

```bash
git add README.md tests/security/docs.test.ts
git commit -m "docs: document Kerf inference routing and migration"
```

If implementation-driven factual corrections were necessary, include `GLOSSARY.md` and the ADR in that same documentation commit.

---

## Final Verification and Handoff

- [ ] Run the complete verification suite against the final branch HEAD:

```bash
bun install --frozen-lockfile
bunx tsc --noEmit
bun test
bun run build:css
git diff --check
git status --short
```

- [ ] Record the actual final test count and compare it against the 527-test baseline. Explain the intentional replacement of legacy harness tests rather than requiring an arbitrary higher test count.

- [ ] Confirm the shipped configuration contains:

```json
"ai": {
  "provider": "kerf",
  "sessionHeader": true,
  "confidenceThreshold": 0.85,
  "triageCooldownMinutes": 10
}
```

- [ ] Confirm there are no remaining runtime imports of the legacy OpenCode SDK or direct OpenAI client construction.

- [ ] Confirm `AiAnalyst` still applies the original evidence validation, read-only tool boundary, token limits, call limits, 45-second investigation deadline, and investigation-level backoff.

- [ ] Confirm all credential-resolution and cooldown persistence tests use isolated fixtures.

- [ ] Record the exact verified HEAD:

```bash
git rev-parse HEAD
```

- [ ] Dispatch the configured Council review against that HEAD. Resolve accepted findings using fresh implementation agents and repeat actual verification after changes.

- [ ] Proceed with the pre-approved landing and deployment workflow only after the applicable Council verdict and verification requirements in the harness are satisfied.
