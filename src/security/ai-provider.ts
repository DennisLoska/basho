import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import {
  anthropic,
  gemini,
  listKnownModels,
  lmstudio,
  openai,
  openaiCompatible,
  opencodeGo,
  pelen,
  PelenError,
  RoutesExhaustedError,
} from "@pelen/kit/ai";
import type {
  Cooldown,
  CooldownStore,
  Message,
  ModelDefinition,
  ProviderConfig,
  RequestOptions,
  Route,
  Router,
  RoutingPolicy,
  ToolCall,
  ToolDefinition,
} from "@pelen/kit/ai";
import { fileCooldownStore } from "@pelen/kit/ai/fs";
import type { AiModelOverride, AiQuickPick } from "@pelen/kit/chat";
import type { AiChatRouting } from "@pelen/kit/chat/server";
import type { AiProviderClient, AiToolCall, AiTurnRequest, AiTurnResponse } from "./ai-analyst";
import { isLocalOrPrivateHost, redactSecrets } from "./config";
import type { HttpFetcher, SecuritySecrets, SecuritySettings } from "./types";

export interface AiProviderClientOptions {
  fetcher?: HttpFetcher;
  cooldowns?: CooldownStore;
  timeoutMs?: number;
  router?: SecurityAiRouterBundle;
  resolveRouting?: () => Promise<AiChatRouting> | AiChatRouting;
}

export interface SecurityAiRouterBundle {
  router: Router;
  providers: readonly ProviderConfig[];
  configuredProviderIds: ReadonlySet<string>;
  hasConfiguredProvider: boolean;
  catalog: ReadonlyMap<string, readonly string[]>;
  providerAllowlists: ReadonlyMap<string, readonly string[]>;
  quickPicks: readonly AiQuickPick[];
  defaultRoute?: AiModelOverride;
  cooldowns: CooldownStore;
  timeoutMs: number;
  session?: AsyncLocalStorage<string>;
}

export type ProviderFailureReason =
  | "rate_limited"
  | "timeout"
  | "provider_unavailable";

export type RetryAfterHint =
  | { kind: "seconds"; seconds: number }
  | { kind: "date"; epochMs: number };

export class AiProviderError extends Error {
  readonly reason: ProviderFailureReason;
  readonly retryAfter?: RetryAfterHint;

  constructor(
    reason: ProviderFailureReason,
    message: string,
    retryAfter?: RetryAfterHint,
  ) {
    super(message);
    this.name = "AiProviderError";
    this.reason = reason;
    if (retryAfter) {
      this.retryAfter = retryAfter;
    }
  }
}

export const PROVIDER_TIMEOUT_MS = 45_000;
export const PROVIDER_MAX_TOKENS = 4_096;
const USER_AGENT = "basho-security-analyst/1.0";
const LEGACY_ZEN_PATH = /\/zen\/(?:go\/)?v1(?:\/|$)/i;
const OPENAI_GPT6_MODEL = /^gpt-6(?:$|[.-])/i;
export const OPENAI_MODELS = ["gpt-6-luna", "gpt-6.2-sol"] as const;
export const ANTHROPIC_MODELS = [
  "claude-haiku-5-5",
  "claude-sonnet-5-5",
  "claude-opus-5-5",
] as const;
export const DEFAULT_GEMINI_MODEL = "gemini-3.8-flash";
export const GEMINI_MODELS = [
  DEFAULT_GEMINI_MODEL,
  "gemini-4-hydrogen",
  "gemini-4-carbon",
] as const;
export const DEFAULT_GO_MODEL = "deepseek-v4.1-flash";
export const DEFAULT_LMSTUDIO_MODEL = "qwen4-35b-a3b";

const ROUTING_POLICY = {
  fallbackOn: [
    "rate_limited",
    "provider_unavailable",
    "timeout",
    "auth",
    "unsupported_capability",
  ],
  cooldownOn: ["rate_limited", "provider_unavailable"],
  retry: { maxRetries: 0, baseDelayMs: 250, maxDelayMs: 2_000 },
} satisfies Partial<RoutingPolicy>;

function allowedUrl(raw: string, expectedOrigin?: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new PelenError("policy");
  }
  if (
    (url.protocol !== "https:" && url.protocol !== "http:") ||
    url.username ||
    url.password ||
    (expectedOrigin !== undefined && url.origin !== expectedOrigin) ||
    (url.protocol === "http:" && !isLocalOrPrivateHost(url.hostname)) ||
    LEGACY_ZEN_PATH.test(url.pathname)
  ) {
    throw new PelenError("policy");
  }
  return url;
}

function isRedirectError(error: unknown): boolean {
  // Node/Bun fetch may put the redirect rejection in a nested cause.
  const seen = new Set<unknown>();
  let current = error;
  while (current instanceof Error && !seen.has(current)) {
    seen.add(current);
    if (/\bredirect(?:ed|s|ion)?\b/i.test(current.message)) return true;
    current = current.cause;
  }
  return false;
}

interface SafeFetcherOptions {
  session?: AsyncLocalStorage<string>;
  disableReasoningOnToolTurns?: boolean;
}

function normalizeOpenAiToolTurnBody(
  body: RequestInit["body"],
  pathname: string,
): { body: RequestInit["body"]; rewritten: boolean } {
  if (!pathname.endsWith("/chat/completions") || typeof body !== "string") {
    return { body, rewritten: false };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return { body, rewritten: false };
  }
  if (
    !isPlainObject(parsed) ||
    typeof parsed.model !== "string" ||
    !OPENAI_GPT6_MODEL.test(parsed.model) ||
    !Array.isArray(parsed.tools) ||
    parsed.tools.length === 0 ||
    parsed.reasoning_effort !== undefined
  ) {
    return { body, rewritten: false };
  }
  return {
    body: JSON.stringify({ ...parsed, reasoning_effort: "none" }),
    rewritten: true,
  };
}

function isSseContentType(contentType: string | null): boolean {
  if (!contentType) return false;
  return contentType.toLowerCase().includes("text/event-stream");
}

function createSafeFetcher(
  expectedOrigin: string,
  fetcher?: HttpFetcher,
  options?: SafeFetcherOptions,
): typeof globalThis.fetch {
  const transport: HttpFetcher = fetcher ?? ((url, init) => globalThis.fetch(url, init));
  const safeFetch = async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const parsed = allowedUrl(url, expectedOrigin);

    const headers = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    const scanId = options?.session?.getStore();
    if (scanId !== undefined) headers.set("x-opencode-session", scanId);
    let nextInit: RequestInit = { ...init, headers, redirect: "error" };
    if (options?.disableReasoningOnToolTurns) {
      const normalized = normalizeOpenAiToolTurnBody(init?.body, parsed.pathname);
      if (normalized.rewritten) {
        headers.delete("content-length");
        nextInit = { ...init, body: normalized.body, headers, redirect: "error" };
      }
    }
    let response: Response;
    try {
      response = await transport(url, nextInit);
    } catch (error) {
      if (isRedirectError(error)) throw new PelenError("policy");
      throw error;
    }
    if (response.status >= 300 && response.status < 400) {
      throw new PelenError("policy");
    }
    if (response.redirected) allowedUrl(response.url, expectedOrigin);

    if (response.status >= 200 && response.status < 300) {
      // Allow SSE streams (used by Pelen streaming chat) through directly while
      // still validating JSON envelopes on non-streaming responses.
      if (isSseContentType(response.headers.get("content-type"))) {
        return response;
      }
      const raw = await response.text();
      try {
        validateResponseEnvelope(validateJsonObject(JSON.parse(raw)), parsed.pathname);
      } catch {
        throw new PelenError("invalid_output");
      }
      return new Response(raw, {
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
      });
    }
    return response;
  };
  return safeFetch as typeof globalThis.fetch;
}

function resolveModel(
  preference: string,
  catalog: ReadonlyMap<string, readonly string[]>,
  configuredProviderIds: ReadonlySet<string>,
  providerAllowlists?: ReadonlyMap<string, readonly string[]>,
): { provider: string; model: string; fallback: true } {
  const trimmed = preference.trim();
  const slash = trimmed.indexOf("/");
  if (slash !== -1 && catalog.has(trimmed.slice(0, slash))) {
    const provider = trimmed.slice(0, slash);
    const model = trimmed.slice(slash + 1).trim();
    const allowlist = providerAllowlists?.get(provider);
    if (
      !model ||
      !configuredProviderIds.has(provider) ||
      (allowlist !== undefined && !allowlist.includes(model))
    ) {
      throw new PelenError("route_unresolved");
    }
    return { provider, model, fallback: true };
  }

  const model = trimmed;
  const owners = [...catalog]
    .filter(([id, models]) => {
      if (!configuredProviderIds.has(id)) return false;
      const allowlist = providerAllowlists?.get(id);
      if (allowlist !== undefined) return allowlist.includes(model);
      return models.includes(model);
    })
    .map(([id]) => id);
  const provider = owners[0];
  if (owners.length !== 1 || !provider) {
    throw new PelenError("route_unresolved");
  }
  return { provider, model, fallback: true };
}

function serializeContent(content: unknown): string {
  if (typeof content === "string") return content;
  if (content === null || content === undefined) return "";
  return JSON.stringify(content) ?? "";
}

function translateMessages(request: AiTurnRequest): Message[] {
  return request.messages.map((message): Message => {
    switch (message.role) {
      case "system":
      case "user":
        return { role: message.role, content: serializeContent(message.content) };
      case "assistant": {
        const content = serializeContent(message.content);
        const toolCalls = (message.tool_calls ?? []).flatMap((call) =>
          call.type === "function"
            ? [{ id: call.id, name: call.function.name, arguments: call.function.arguments }]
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
        throw new PelenError("invalid_request");
    }
  });
}

// Structured-output turns do not declare tools. Keep evidence in the history
// without emitting native tool messages that require tool declarations.
function translateFinalMessages(request: AiTurnRequest): Message[] {
  return translateMessages(request).map((message): Message => {
    if (message.role === "assistant" && message.toolCalls?.length) {
      const content = serializeContent(message.content);
      const summary = `[Tool calls requested: ${JSON.stringify(message.toolCalls)}]`;
      return { role: "assistant", content: content ? `${content}\n${summary}` : summary };
    }
    if (message.role === "tool") {
      return {
        role: "user",
        content: `[Tool result for ${message.toolCallId}]: ${serializeContent(message.content)}`,
      };
    }
    return message;
  });
}

function translateTools(request: AiTurnRequest): ToolDefinition[] {
  return request.tools.flatMap((tool) => {
    if (tool.type !== "function") return [];
    return [
      {
        name: tool.function.name,
        ...(tool.function.description !== undefined
          ? { description: tool.function.description }
          : {}),
        inputSchema: tool.function.parameters ?? {
          type: "object",
          properties: {},
          additionalProperties: false,
        },
      },
    ];
  });
}

function mapToolCalls(toolCalls: readonly ToolCall[]): AiToolCall[] {
  return toolCalls.map(({ id, name, arguments: args }) => ({
    id,
    name,
    arguments: args,
  }));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateJsonObject(value: unknown): Record<string, unknown> {
  if (!isPlainObject(value)) {
    throw new PelenError("invalid_output");
  }
  return value;
}

function validateResponseEnvelope(body: Record<string, unknown>, pathname: string): void {
  if (pathname.endsWith("/chat/completions")) {
    const choices = body.choices;
    if (
      !Array.isArray(choices) ||
      choices.length === 0 ||
      !isPlainObject(choices[0]) ||
      !isPlainObject(choices[0].message)
    ) {
      throw new PelenError("invalid_output");
    }
    const { content, tool_calls, function_call } = choices[0].message;
    if (
      content !== undefined &&
      content !== null &&
      typeof content !== "string" &&
      !(Array.isArray(content) && content.every(isPlainObject))
    ) {
      throw new PelenError("invalid_output");
    }
    if (
      tool_calls !== undefined &&
      tool_calls !== null &&
      !(
        Array.isArray(tool_calls) &&
        tool_calls.every(
          (call) =>
            isPlainObject(call) &&
            call.type === "function" &&
            typeof call.id === "string" &&
            isPlainObject(call.function) &&
            typeof call.function.name === "string" &&
            typeof call.function.arguments === "string",
        )
      )
    ) {
      throw new PelenError("invalid_output");
    }
    if (
      choices[0].finish_reason === "function_call" ||
      (function_call !== undefined && function_call !== null)
    ) {
      throw new PelenError("invalid_output");
    }
    if (
      choices[0].finish_reason === "tool_calls" &&
      !(Array.isArray(tool_calls) && tool_calls.length > 0)
    ) {
      throw new PelenError("invalid_output");
    }
  } else if (pathname.endsWith("/messages")) {
    if (
      !Array.isArray(body.content) ||
      !body.content.every(
        (block) =>
          isPlainObject(block) &&
          typeof block.type === "string" &&
          (block.type !== "text" || typeof block.text === "string") &&
          (block.type !== "tool_use" ||
            (typeof block.id === "string" &&
              typeof block.name === "string" &&
              isPlainObject(block.input))),
      )
    ) {
      throw new PelenError("invalid_output");
    }
    if (
      body.stop_reason === "tool_use" &&
      !body.content.some((block) => isPlainObject(block) && block.type === "tool_use")
    ) {
      throw new PelenError("invalid_output");
    }
  } else if (pathname.endsWith(":generateContent")) {
    const hasCandidates =
      Array.isArray(body.candidates) &&
      body.candidates.every(isPlainObject);
    const hasPromptFeedback = isPlainObject(body.promptFeedback);
    if (!hasCandidates && !hasPromptFeedback) {
      throw new PelenError("invalid_output");
    }
  } else if (pathname.endsWith("/audio/transcriptions")) {
    if (typeof body.text !== "string") {
      throw new PelenError("invalid_output");
    }
  }
}

async function listCooldownsBounded(
  cooldowns: CooldownStore,
  signal: AbortSignal,
  deadlineAt: number,
): Promise<readonly Cooldown[]> {
  if (signal.aborted) return [];
  const remainingMs = Math.max(0, deadlineAt - performance.now());
  if (remainingMs === 0) return [];

  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  try {
    return await new Promise<readonly Cooldown[]>((resolve, reject) => {
      onAbort = () => resolve([]);
      signal.addEventListener("abort", onAbort, { once: true });
      timer = setTimeout(() => resolve([]), remainingMs);
      timer.unref?.();

      try {
        Promise.resolve(cooldowns.list()).then(resolve, reject);
      } catch (error) {
        reject(error);
      }
    });
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (onAbort !== undefined) signal.removeEventListener("abort", onAbort);
  }
}

async function normalizeError(
  error: unknown,
  signal: AbortSignal,
  cooldowns: CooldownStore,
  secrets: SecuritySecrets,
  deadlineAt: number,
  providers: readonly ProviderConfig[],
): Promise<AiProviderError> {
  if (signal.aborted) {
    return new AiProviderError("timeout", "AI provider request timed out");
  }
  const code = error instanceof PelenError ? error.code : undefined;
  const exhausted = error instanceof RoutesExhaustedError ? error : undefined;
  const failures = exhausted?.attempts.filter((attempt) => attempt.outcome === "failed") ?? [];
  const realFailures = failures.filter((attempt) => attempt.code !== "unsupported_capability");
  if (
    code === "aborted" ||
    code === "timeout" ||
    (realFailures.length > 0 && realFailures.every((attempt) => attempt.code === "timeout"))
  ) {
    return new AiProviderError("timeout", "AI provider request timed out");
  }

  let rateLimited =
    code === "rate_limited" || failures.some((attempt) => attempt.code === "rate_limited");
  let hint: RetryAfterHint | undefined;
  if (code === "rate_limited" && error instanceof PelenError) {
    const ms = error.retryAfterMs;
    if (typeof ms === "number" && Number.isFinite(ms) && ms >= 0) {
      hint = { kind: "seconds", seconds: ms / 1_000 };
    }
  } else if (exhausted) {
    const scopeKey = (route: { provider: string; model: string }): string =>
      providers.find((provider) => provider.id === route.provider)?.quotaScope?.(route) ??
      route.provider;
    const involved = new Set(exhausted.attempts.map((attempt) => scopeKey(attempt.route)));
    const skipped = new Set(
      exhausted.attempts.flatMap((attempt) =>
        attempt.outcome === "skipped" && attempt.reason === "cooldown"
          ? [scopeKey(attempt.route)]
          : [],
      ),
    );
    try {
      const entries = await listCooldownsBounded(cooldowns, signal, deadlineAt);
      const now = Date.now();
      const active = entries.filter(
        (entry) => involved.has(entry.key) && Number.isFinite(entry.until) && entry.until > now,
      );
      rateLimited ||= active.some(
        (entry) => skipped.has(entry.key) && entry.reason === "rate_limited",
      );
      const activeScopes = new Set(active.map((entry) => entry.key));
      if (involved.size > 0 && [...involved].every((key) => activeScopes.has(key))) {
        hint = { kind: "date", epochMs: Math.min(...active.map((entry) => entry.until)) };
      }
    } catch {
      // Cooldown storage failures must not leak or mask the provider error.
    }
  }
  if (signal.aborted) return new AiProviderError("timeout", "AI provider request timed out");
  if (rateLimited) return new AiProviderError("rate_limited", "AI provider rate limited", hint);
  const authFailed =
    code === "auth" ||
    (realFailures.length > 0 && realFailures.every((attempt) => attempt.code === "auth"));
  return new AiProviderError(
    "provider_unavailable",
    redactSecrets(
      authFailed ? "AI provider authentication failed" : "AI provider unavailable",
      secrets,
    ),
  );
}

function modelDefs(ids: readonly string[]): ModelDefinition[] {
  return ids.map((id) => ({
    id,
    capabilities: { tools: true, jsonObject: true },
  }));
}

export function buildSecurityQuickPicks(
  settings: SecuritySettings,
  configuredProviderIds: ReadonlySet<string>,
): readonly AiQuickPick[] {
  if (settings.ai.provider === "openai-compatible") {
    const model = settings.ai.model ?? DEFAULT_GO_MODEL;
    const cleanModel =
      model.startsWith("opencode-go/") && model.length > "opencode-go/".length
        ? model.slice("opencode-go/".length)
        : model;
    return [
      {
        id: "custom-default",
        label: cleanModel,
        description: "Custom OpenAI-compatible endpoint",
        provider: "openai-compatible",
        model: cleanModel,
      },
    ];
  }

  const picks: AiQuickPick[] = [];
  if (configuredProviderIds.has("opencode-go")) {
    picks.push({
      id: "go-deepseek-flash",
      label: "DeepSeek V4.1 Flash",
      description: "Default · OpenCode Go subscription",
      provider: "opencode-go",
      model: DEFAULT_GO_MODEL,
    });
  }
  if (configuredProviderIds.has("openai")) {
    picks.push(
      {
        id: "openai-luna",
        label: "GPT-6 Luna",
        description: "Fast · OpenAI",
        provider: "openai",
        model: "gpt-6-luna",
      },
      {
        id: "openai-sol",
        label: "GPT-6.2 Sol",
        description: "Flagship · OpenAI",
        provider: "openai",
        model: "gpt-6.2-sol",
      },
    );
  }
  if (configuredProviderIds.has("anthropic")) {
    picks.push(
      {
        id: "anthropic-haiku",
        label: "Claude Haiku 5.5",
        description: "Fast · Anthropic",
        provider: "anthropic",
        model: "claude-haiku-5-5",
      },
      {
        id: "anthropic-sonnet",
        label: "Claude Sonnet 5.5",
        description: "Balanced · Anthropic",
        provider: "anthropic",
        model: "claude-sonnet-5-5",
      },
      {
        id: "anthropic-opus",
        label: "Claude Opus 5.5",
        description: "Deep · Anthropic",
        provider: "anthropic",
        model: "claude-opus-5-5",
      },
    );
  }
  if (configuredProviderIds.has("gemini")) {
    picks.push(
      {
        id: "gemini-3-8-flash",
        label: "Gemini 3.8 Flash",
        description: "Default · Google Gemini",
        provider: "gemini",
        model: DEFAULT_GEMINI_MODEL,
      },
      {
        id: "gemini-4-hydrogen",
        label: "Gemini 4 Hydrogen",
        description: "Fast · Google Gemini",
        provider: "gemini",
        model: "gemini-4-hydrogen",
      },
      {
        id: "gemini-4-carbon",
        label: "Gemini 4 Carbon",
        description: "Flagship · Google Gemini",
        provider: "gemini",
        model: "gemini-4-carbon",
      },
    );
  }
  if (configuredProviderIds.has("lmstudio")) {
    const lmModel = settings.ai.lmstudioModel?.trim() || DEFAULT_LMSTUDIO_MODEL;
    picks.push({
      id: "lmstudio-local",
      label: lmModel,
      description: "Local · LM Studio",
      provider: "lmstudio",
      model: lmModel,
    });
  }
  return picks;
}

export function createSecurityAiRouter(
  settings: SecuritySettings,
  secrets: SecuritySecrets,
  options?: HttpFetcher | AiProviderClientOptions,
): SecurityAiRouterBundle {
  const config = typeof options === "function" ? { fetcher: options } : (options ?? {});
  const cooldowns = config.cooldowns ?? fileCooldownStore();
  const timeoutMs =
    typeof config.timeoutMs === "number" &&
    Number.isFinite(config.timeoutMs) &&
    config.timeoutMs > 0
      ? config.timeoutMs
      : PROVIDER_TIMEOUT_MS;

  const providers: ProviderConfig[] = [];
  const configuredProviderIds = new Set<string>();
  const providerAllowlists = new Map<string, readonly string[]>();
  const explicitGoAllow =
    settings.ai.opencodeGoAllow !== undefined && settings.ai.opencodeGoAllow.length > 0
      ? [...new Set([DEFAULT_GO_MODEL, ...settings.ai.opencodeGoAllow])]
      : undefined;
  const knownOpenAiModels = listKnownModels({ provider: "openai", lifecycle: "current" }).map(
    (entry) => entry.id,
  );
  const knownAnthropicModels = listKnownModels({ provider: "anthropic", lifecycle: "current" }).map(
    (entry) => entry.id,
  );
  const knownGeminiModels = listKnownModels({ provider: "gemini", lifecycle: "current" }).map(
    (entry) => entry.id,
  );
  const knownGoModels = listKnownModels({ provider: "opencode-go", lifecycle: "current" }).map(
    (entry) => entry.id,
  );
  const openAiSeedModels = [...new Set([...OPENAI_MODELS, ...knownOpenAiModels])];
  const anthropicSeedModels = [...new Set([...ANTHROPIC_MODELS, ...knownAnthropicModels])];
  const geminiSeedModels = [...new Set([...GEMINI_MODELS, ...knownGeminiModels])];
  const goSeedModels = explicitGoAllow ?? [...new Set([DEFAULT_GO_MODEL, ...knownGoModels])];
  // Exclude OpenAI/Anthropic/Gemini canonical IDs from the bare-name Go lookup table so bare
  // names like "gpt-6-luna", "claude-haiku-5-5", or "gemini-3.8-flash" still resolve
  // unambiguously to their native provider, while explicit "opencode-go/<model>" routes
  // work for every Go model.
  const nativeModelIds = new Set([
    ...openAiSeedModels,
    ...anthropicSeedModels,
    ...geminiSeedModels,
  ]);
  const goBareLookupModels = goSeedModels.filter((id) => !nativeModelIds.has(id));
  if (explicitGoAllow) {
    providerAllowlists.set("opencode-go", explicitGoAllow);
  }
  const catalog = new Map<string, readonly string[]>([
    ["opencode-go", goBareLookupModels],
    ["openai", openAiSeedModels],
    ["anthropic", anthropicSeedModels],
    ["gemini", geminiSeedModels],
  ]);
  const headers = { "User-Agent": USER_AGENT };
  const session =
    settings.ai.provider === "openai-compatible" && settings.ai.sessionHeader
      ? new AsyncLocalStorage<string>()
      : undefined;

  if (settings.ai.provider === "openai-compatible") {
    const apiKey = secrets.aiKey?.trim();
    const model = settings.ai.model ?? DEFAULT_GO_MODEL;
    const defaultModel =
      model.startsWith("opencode-go/") && model.length > "opencode-go/".length
        ? model.slice("opencode-go/".length)
        : model;
    catalog.clear();
    catalog.set("openai-compatible", [defaultModel]);
    if (apiKey) {
      const baseURL = settings.ai.baseURL;
      if (!baseURL) {
        throw new AiProviderError("provider_unavailable", "AI provider requires a base URL");
      }
      const parsedUrl = allowedUrl(baseURL);
      const canonicalEndpoint = `${parsedUrl.origin}${parsedUrl.pathname.replace(/\/+$/, "")}${parsedUrl.search}`;
      const endpointScope = `openai-compatible:${createHash("sha256").update(canonicalEndpoint).digest("hex").slice(0, 16)}`;
      configuredProviderIds.add("openai-compatible");
      providers.push(
        openaiCompatible({
          id: "openai-compatible",
          baseURL,
          apiKey,
          defaultModel,
          models: modelDefs([defaultModel]),
          headers,
          quotaScope: () => endpointScope,
          fetch: createSafeFetcher(parsedUrl.origin, config.fetcher, { session }),
        }),
      );
    } else {
      // Without an API key, register an unconfigured provider placeholder under env: {}
      // so AI Settings accurately reports "unconfigured" and never emits outbound
      // requests with openaiCompatible()'s fallback "Bearer local" header.
      providers.push(
        openai({
          id: "openai-compatible",
          defaultModel,
          allow: [defaultModel],
          models: modelDefs([defaultModel]),
          headers,
        }),
      );
    }
  } else {
    const goKey = secrets.aiKey?.trim();
    const openaiKey = secrets.openaiApiKey?.trim();
    const anthropicKey = secrets.anthropicApiKey?.trim();
    const geminiKey = secrets.geminiApiKey?.trim();
    const lmstudioBaseURL = settings.ai.lmstudioBaseURL?.trim();
    const lmstudioModel = settings.ai.lmstudioModel?.trim() || DEFAULT_LMSTUDIO_MODEL;
    const lmstudioApiKey = secrets.lmstudioApiKey?.trim();
    if (goKey) configuredProviderIds.add("opencode-go");
    if (openaiKey) configuredProviderIds.add("openai");
    if (anthropicKey) configuredProviderIds.add("anthropic");
    if (geminiKey) configuredProviderIds.add("gemini");
    if (lmstudioBaseURL) {
      configuredProviderIds.add("lmstudio");
      const configuredCloudModels = new Set<string>();
      for (const cloudId of ["opencode-go", "openai", "anthropic", "gemini"] as const) {
        if (!configuredProviderIds.has(cloudId)) continue;
        const cloudModels = providerAllowlists.get(cloudId) ?? catalog.get(cloudId) ?? [];
        for (const id of cloudModels) configuredCloudModels.add(id);
      }
      catalog.set(
        "lmstudio",
        configuredCloudModels.has(lmstudioModel) ? [] : [lmstudioModel],
      );
    }

    // Register all providers with an isolated empty env so configured
    // providers run in canonical fallback order while unconfigured ones render
    // as "unconfigured" in AI Settings and are automatically skipped on fallback.
    // Leave `allow` and `models` unset by default so live model discovery exposes
    // only the real models each provider serves (falling back to @pelen/kit's
    // known catalog automatically when offline); only apply `allow` on OpenCode Go
    // when an operator explicitly configures `ai.opencodeGoAllow`.
    providers.push(
      opencodeGo({
        id: "opencode-go",
        ...(goKey ? { apiKey: goKey } : {}),
        defaultModel: DEFAULT_GO_MODEL,
        ...(explicitGoAllow ? { allow: explicitGoAllow, models: modelDefs(explicitGoAllow) } : {}),
        headers,
        fetch: createSafeFetcher("https://opencode.ai", config.fetcher),
      }),
      openai({
        id: "openai",
        ...(openaiKey ? { apiKey: openaiKey } : {}),
        defaultModel: "gpt-6-luna",
        headers,
        fetch: createSafeFetcher("https://api.openai.com", config.fetcher, {
          disableReasoningOnToolTurns: true,
        }),
      }),
      anthropic({
        id: "anthropic",
        ...(anthropicKey ? { apiKey: anthropicKey } : {}),
        defaultModel: "claude-haiku-5-5",
        headers,
        fetch: createSafeFetcher("https://api.anthropic.com", config.fetcher),
      }),
      gemini({
        id: "gemini",
        ...(geminiKey ? { apiKey: geminiKey } : {}),
        defaultModel: DEFAULT_GEMINI_MODEL,
        headers,
        fetch: createSafeFetcher("https://generativelanguage.googleapis.com", config.fetcher),
      }),
    );
    if (lmstudioBaseURL) {
      const parsedLm = allowedUrl(lmstudioBaseURL);
      providers.push(
        lmstudio({
          id: "lmstudio",
          baseURL: lmstudioBaseURL,
          defaultModel: lmstudioModel,
          ...(lmstudioApiKey ? { apiKey: lmstudioApiKey } : {}),
          headers,
          fetch: createSafeFetcher(parsedLm.origin, config.fetcher),
        }),
      );
    }
  }

  let defaultRoute: AiModelOverride | undefined;
  if (settings.ai.provider === "kerf" && settings.ai.model !== undefined) {
    try {
      const resolved = resolveModel(
        settings.ai.model,
        catalog,
        configuredProviderIds,
        providerAllowlists,
      );
      defaultRoute = { provider: resolved.provider, model: resolved.model };
    } catch {
      defaultRoute = undefined;
    }
  } else if (settings.ai.provider === "openai-compatible" && configuredProviderIds.has("openai-compatible")) {
    const model = settings.ai.model ?? DEFAULT_GO_MODEL;
    const cleanModel =
      model.startsWith("opencode-go/") && model.length > "opencode-go/".length
        ? model.slice("opencode-go/".length)
        : model;
    defaultRoute = { provider: "openai-compatible", model: cleanModel };
  }

  // Fallback ladder seeds any resolved deployment defaultRoute first (followed by the
  // remaining configured providers in canonical order) so AiAnalyst, AuditorChat, and
  // AI Settings share the exact same deployment default while keeping fallback intact.
  const remainingConfigured = providers
    .map((p) => p.id!)
    .filter((id) => configuredProviderIds.has(id) && id !== defaultRoute?.provider);
  const configuredFallback: Array<string | Route> = defaultRoute
    ? [defaultRoute, ...remainingConfigured]
    : providers.map((p) => p.id!).filter((id) => configuredProviderIds.has(id));
  const fallback: Array<string | Route> =
    configuredFallback.length > 0 ? configuredFallback : providers.map((p) => p.id!);

  const router = pelen({
    providers,
    fallback,
    // In kerf mode, restrict default server STT routing to OpenAI so a local LM Studio
    // chat LLM (registered as openai-compatible) is not treated as an active STT route.
    ...(settings.ai.provider === "kerf" ? { transcription: { routes: ["openai"] } } : {}),
    policy: ROUTING_POLICY,
    cooldowns,
    timeoutMs,
    env: {},
  });

  return {
    router,
    providers,
    configuredProviderIds,
    hasConfiguredProvider: configuredProviderIds.size > 0,
    catalog,
    providerAllowlists,
    quickPicks: buildSecurityQuickPicks(settings, configuredProviderIds),
    ...(defaultRoute ? { defaultRoute } : {}),
    cooldowns,
    timeoutMs,
    ...(session ? { session } : {}),
  };
}

export function createAiProviderClient(
  settings: SecuritySettings,
  secrets: SecuritySecrets,
  options?: HttpFetcher | AiProviderClientOptions,
): AiProviderClient | undefined {
  const config = typeof options === "function" ? { fetcher: options } : (options ?? {});
  const bundle = config.router ?? createSecurityAiRouter(settings, secrets, config);
  if (!bundle.hasConfiguredProvider) {
    return undefined;
  }

  const {
    router,
    providers,
    configuredProviderIds,
    catalog,
    providerAllowlists,
    cooldowns,
    timeoutMs,
    session,
  } = bundle;

  return {
    complete(request): Promise<AiTurnResponse> {
      const executeTurn = async (): Promise<AiTurnResponse> => {
        const deadlineAt = performance.now() + timeoutMs;
        try {
          if (request.signal.aborted) throw new PelenError("aborted");

          const dynamicRouting = config.resolveRouting
            ? await config.resolveRouting()
            : undefined;

          const dynamicOverride =
            dynamicRouting?.override &&
            configuredProviderIds.has(dynamicRouting.override.provider) &&
            (router.modelSettings?.allows(dynamicRouting.override) ?? true)
              ? dynamicRouting.override
              : undefined;
          let validDynamicLadder: readonly AiModelOverride[] | undefined;
          if (dynamicRouting?.ladder && dynamicRouting.ladder.length > 0) {
            try {
              router.ladderSettings?.validateLadder(dynamicRouting.ladder);
              validDynamicLadder = dynamicRouting.ladder;
            } catch {
              validDynamicLadder = undefined;
            }
          }

          let routeSelection: Partial<RequestOptions> = {};
          if (dynamicOverride) {
            routeSelection = {
              provider: dynamicOverride.provider,
              model: dynamicOverride.model,
              fallback: true,
              ...(validDynamicLadder ? { ladder: validDynamicLadder } : {}),
            };
          } else if (validDynamicLadder) {
            routeSelection = { ladder: validDynamicLadder };
          } else if (settings.ai.provider === "kerf" && settings.ai.model !== undefined) {
            routeSelection = resolveModel(
              settings.ai.model,
              catalog,
              configuredProviderIds,
              providerAllowlists,
            );
          }

          const common = {
            messages:
              request.tools.length > 0
                ? translateMessages(request)
                : translateFinalMessages(request),
            maxTokens: PROVIDER_MAX_TOKENS,
            timeoutMs,
            signal: request.signal,
            ...routeSelection,
            ...(settings.ai.provider === "kerf" && settings.ai.sessionHeader
              ? { session: request.scanId }
              : {}),
          };
          if (request.tools.length > 0) {
            const completion = await router.complete({
              ...common,
              tools: translateTools(request),
              toolChoice: "auto",
            });
            const calls = mapToolCalls(completion.toolCalls);
            return {
              ...(completion.text || calls.length === 0 ? { content: completion.text } : {}),
              calls,
            };
          }

          const result = await router.completeObject({
            ...common,
            modes: ["json_object", "prompt"],
            schema: {
              name: "security_verdict",
              jsonSchema: { type: "object" },
              validate: validateJsonObject,
            },
          });
          const calls = mapToolCalls(result.completion.toolCalls);
          if (calls.length > 0) {
            return { calls };
          }
          return { content: JSON.stringify(result.value), calls: [] };
        } catch (error) {
          if (
            !request.signal.aborted &&
            error instanceof PelenError &&
            error.code === "invalid_output"
          ) {
            return request.tools.length > 0
              ? { content: "", calls: [], invalidResponse: true }
              : { content: "", calls: [] };
          }
          throw await normalizeError(
            error,
            request.signal,
            cooldowns,
            secrets,
            deadlineAt,
            providers,
          );
        }
      };
      return session ? session.run(request.scanId, executeTurn) : executeTurn();
    },
  };
}
