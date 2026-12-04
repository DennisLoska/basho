import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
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
  Cooldown,
  CooldownStore,
  Message,
  ProviderConfig,
  RequestOptions,
  RoutingPolicy,
  ToolCall,
  ToolDefinition,
} from "kerf";
import type { AiProviderClient, AiToolCall, AiTurnRequest, AiTurnResponse } from "./ai-analyst";
import { isLocalOrPrivateHost, redactSecrets } from "./config";
import type { HttpFetcher, SecuritySecrets, SecuritySettings } from "./types";

export interface AiProviderClientOptions {
  fetcher?: HttpFetcher;
  cooldowns?: CooldownStore;
  timeoutMs?: number;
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
const OPENAI_MODELS = ["gpt-6-luna", "gpt-6.2-sol"];
const ANTHROPIC_MODELS = ["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"];
const DEFAULT_GO_MODEL = "deepseek-v4.1-flash";

const ROUTING_POLICY = {
  fallbackOn: ["rate_limited", "provider_unavailable", "timeout"],
  cooldownOn: ["rate_limited", "provider_unavailable"],
  retry: { maxRetries: 0, baseDelayMs: 250, maxDelayMs: 2_000 },
} satisfies Partial<RoutingPolicy>;

function allowedUrl(raw: string, expectedOrigin?: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new KerfError("policy");
  }
  if (
    (url.protocol !== "https:" && url.protocol !== "http:") ||
    url.username || url.password ||
    (expectedOrigin !== undefined && url.origin !== expectedOrigin) ||
    (url.protocol === "http:" && !isLocalOrPrivateHost(url.hostname)) ||
    LEGACY_ZEN_PATH.test(url.pathname)
  ) {
    throw new KerfError("policy");
  }
  return url;
}

function isRedirectError(error: unknown): boolean {
  // Node fetch may put the redirect rejection in a nested cause.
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
    const url = typeof input === "string"
      ? input
      : input instanceof URL ? input.toString() : input.url;
    const parsed = allowedUrl(url, expectedOrigin);

    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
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
      if (isRedirectError(error)) throw new KerfError("policy");
      throw error;
    }
    if (response.status >= 300 && response.status < 400) {
      throw new KerfError("policy");
    }
    if (response.redirected) allowedUrl(response.url, expectedOrigin);

    if (response.status >= 200 && response.status < 300) {
      const raw = await response.text();
      try {
        validateResponseEnvelope(validateJsonObject(JSON.parse(raw)), parsed.pathname);
      } catch {
        throw new KerfError("invalid_output");
      }
      // Preserve the response for Kerf's own envelope and verdict validation.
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
  providers: readonly ProviderConfig[],
): RequestOptions {
  const slash = preference.indexOf("/");
  const model = slash === -1 ? preference : preference.slice(slash + 1);
  const owners = slash === -1
    ? [...catalog].filter(([, models]) => models.includes(model)).map(([id]) => id)
    : [preference.slice(0, slash)].filter((id) => catalog.get(id)?.includes(model));
  const provider = owners[0];
  if (owners.length !== 1 || !providers.some((entry) => entry.id === provider)) {
    throw new KerfError("route_unresolved");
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
        throw new KerfError("invalid_request");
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
    return [{
      name: tool.function.name,
      ...(tool.function.description !== undefined ? { description: tool.function.description } : {}),
      inputSchema: tool.function.parameters ?? {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
    }];
  });
}

function mapToolCalls(toolCalls: readonly ToolCall[]): AiToolCall[] {
  return toolCalls.map(({ id, name, arguments: args }) => ({
    id, name, arguments: args,
  }));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateJsonObject(value: unknown): Record<string, unknown> {
  if (!isPlainObject(value)) {
    throw new KerfError("invalid_output");
  }
  return value;
}

function validateResponseEnvelope(body: Record<string, unknown>, pathname: string): void {
  if (pathname.endsWith("/chat/completions")) {
    const choices = body.choices;
    if (!Array.isArray(choices) || choices.length === 0 || !isPlainObject(choices[0]) ||
        !isPlainObject(choices[0].message)) {
      throw new KerfError("invalid_output");
    }
    const { content, tool_calls, function_call } = choices[0].message;
    if (content !== undefined && content !== null && typeof content !== "string" &&
        !(Array.isArray(content) && content.every(isPlainObject))) {
      throw new KerfError("invalid_output");
    }
    if (tool_calls !== undefined && tool_calls !== null &&
        !(Array.isArray(tool_calls) && tool_calls.every((call) =>
          isPlainObject(call) && call.type === "function" &&
          typeof call.id === "string" && isPlainObject(call.function) &&
          typeof call.function.name === "string" && typeof call.function.arguments === "string",
        ))) {
      throw new KerfError("invalid_output");
    }
    if (choices[0].finish_reason === "function_call" ||
        (function_call !== undefined && function_call !== null)) {
      throw new KerfError("invalid_output");
    }
    if (choices[0].finish_reason === "tool_calls" &&
        !(Array.isArray(tool_calls) && tool_calls.length > 0)) {
      throw new KerfError("invalid_output");
    }
  } else if (pathname.endsWith("/messages")) {
    if (!Array.isArray(body.content) || !body.content.every((block) =>
      isPlainObject(block) && typeof block.type === "string" &&
      (block.type !== "text" || typeof block.text === "string") &&
      (block.type !== "tool_use" || (
        typeof block.id === "string" && typeof block.name === "string" && isPlainObject(block.input)
      )),
    )) {
      throw new KerfError("invalid_output");
    }
    if (body.stop_reason === "tool_use" &&
        !body.content.some((block) => isPlainObject(block) && block.type === "tool_use")) {
      throw new KerfError("invalid_output");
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
  const code = error instanceof KerfError ? error.code : undefined;
  const exhausted = error instanceof RoutesExhaustedError ? error : undefined;
  const failures = exhausted?.attempts.filter((attempt) => attempt.outcome === "failed") ?? [];
  const realFailures = failures.filter((attempt) => attempt.code !== "unsupported_capability");
  if (
    code === "aborted" || code === "timeout" ||
    (realFailures.length > 0 && realFailures.every((attempt) => attempt.code === "timeout"))
  ) {
    return new AiProviderError("timeout", "AI provider request timed out");
  }

  let rateLimited = code === "rate_limited" || failures.some((attempt) => attempt.code === "rate_limited");
  let hint: RetryAfterHint | undefined;
  if (code === "rate_limited" && error instanceof KerfError) {
    const ms = error.retryAfterMs;
    if (typeof ms === "number" && Number.isFinite(ms) && ms >= 0) {
      hint = { kind: "seconds", seconds: ms / 1_000 };
    }
  } else if (exhausted) {
    const scopeKey = (route: { provider: string; model: string }): string =>
      providers.find((provider) => provider.id === route.provider)?.quotaScope?.(route) ?? route.provider;
    const involved = new Set(exhausted.attempts.map((attempt) => scopeKey(attempt.route)));
    const skipped = new Set(exhausted.attempts.flatMap((attempt) =>
      attempt.outcome === "skipped" && attempt.reason === "cooldown"
        ? [scopeKey(attempt.route)] : [],
    ));
    try {
      const entries = await listCooldownsBounded(cooldowns, signal, deadlineAt);
      const now = Date.now();
      const active = entries.filter((entry) =>
        involved.has(entry.key) && Number.isFinite(entry.until) && entry.until > now,
      );
      rateLimited ||= active.some((entry) => skipped.has(entry.key) && entry.reason === "rate_limited");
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
  return new AiProviderError("provider_unavailable", redactSecrets("AI provider unavailable", secrets));
}

export function createAiProviderClient(
  settings: SecuritySettings,
  secrets: SecuritySecrets,
  options?: HttpFetcher | AiProviderClientOptions,
): AiProviderClient | undefined {
  const config = typeof options === "function" ? { fetcher: options } : (options ?? {});
  const cooldowns = config.cooldowns ?? fileCooldownStore();
  const timeoutMs =
    typeof config.timeoutMs === "number" &&
    Number.isFinite(config.timeoutMs) &&
    config.timeoutMs > 0
      ? config.timeoutMs
      : PROVIDER_TIMEOUT_MS;
  const providers: ProviderConfig[] = [];
  const goModels = [...new Set([DEFAULT_GO_MODEL, ...(settings.ai.opencodeGoAllow ?? [])])];
  const catalog = new Map<string, readonly string[]>([
    ["opencode-go", goModels],
    ["openai", OPENAI_MODELS],
    ["anthropic", ANTHROPIC_MODELS],
  ]);
  const headers = { "User-Agent": USER_AGENT };
  const session = settings.ai.provider === "openai-compatible" && settings.ai.sessionHeader
    ? new AsyncLocalStorage<string>() : undefined;

  if (settings.ai.provider === "openai-compatible") {
    const apiKey = secrets.aiKey?.trim();
    if (!apiKey) return undefined;
    const baseURL = settings.ai.baseURL;
    if (!baseURL) throw new AiProviderError("provider_unavailable", "AI provider requires a base URL");
    const parsedUrl = allowedUrl(baseURL);
    const canonicalEndpoint = `${parsedUrl.origin}${parsedUrl.pathname.replace(/\/+$/, "")}${parsedUrl.search}`;
    const endpointScope = `openai-compatible:${createHash("sha256").update(canonicalEndpoint).digest("hex").slice(0, 16)}`;
    const model = settings.ai.model ?? DEFAULT_GO_MODEL;
    const defaultModel = model.startsWith("opencode-go/") && model.length > "opencode-go/".length
      ? model.slice("opencode-go/".length) : model;
    providers.push(openaiCompatible({
      id: "openai-compatible", baseURL, apiKey, defaultModel, headers,
      quotaScope: () => endpointScope,
      fetch: createSafeFetcher(parsedUrl.origin, config.fetcher, { session }),
    }));
  } else {
    if (secrets.aiKey?.trim()) {
      providers.push(opencodeGo({
        id: "opencode-go", apiKey: secrets.aiKey.trim(),
        defaultModel: DEFAULT_GO_MODEL, allow: goModels, headers,
        fetch: createSafeFetcher("https://opencode.ai", config.fetcher),
      }));
    }
    if (secrets.openaiApiKey?.trim()) {
      providers.push(openai({
        id: "openai", apiKey: secrets.openaiApiKey.trim(),
        defaultModel: "gpt-6-luna", allow: OPENAI_MODELS, headers,
        fetch: createSafeFetcher("https://api.openai.com", config.fetcher, {
          disableReasoningOnToolTurns: true,
        }),
      }));
    }
    if (secrets.anthropicApiKey?.trim()) {
      providers.push(anthropic({
        id: "anthropic", apiKey: secrets.anthropicApiKey.trim(),
        defaultModel: "claude-haiku-5-5", allow: ANTHROPIC_MODELS, headers,
        fetch: createSafeFetcher("https://api.anthropic.com", config.fetcher),
      }));
    }
  }
  if (!providers.length) return undefined;

  const router = kerf({
    providers,
    fallback: providers.map((provider) => provider.id!),
    policy: ROUTING_POLICY,
    cooldowns,
    timeoutMs,
  });

  return {
    complete(request): Promise<AiTurnResponse> {
      const executeTurn = async (): Promise<AiTurnResponse> => {
        const deadlineAt = performance.now() + timeoutMs;
        try {
          if (request.signal.aborted) throw new KerfError("aborted");
          const preferredRoute = settings.ai.provider === "kerf" && settings.ai.model !== undefined
            ? resolveModel(settings.ai.model, catalog, providers) : {};
          const common = {
            messages: request.tools.length > 0 ? translateMessages(request) : translateFinalMessages(request),
            maxTokens: PROVIDER_MAX_TOKENS,
            timeoutMs,
            signal: request.signal,
            ...preferredRoute,
            ...(settings.ai.provider === "kerf" && settings.ai.sessionHeader
              ? { session: request.scanId } : {}),
          };
          if (request.tools.length > 0) {
            const completion = await router.complete({
              ...common,
              tools: translateTools(request),
              toolChoice: "auto",
            });
            const calls = mapToolCalls(completion.toolCalls);
            return { ...(completion.text || calls.length === 0 ? { content: completion.text } : {}), calls };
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
          if (!request.signal.aborted &&
              error instanceof KerfError && error.code === "invalid_output") {
            return request.tools.length > 0
              ? { content: "", calls: [], invalidResponse: true }
              : { content: "", calls: [] };
          }
          throw await normalizeError(error, request.signal, cooldowns, secrets, deadlineAt, providers);
        }
      };
      return session ? session.run(request.scanId, executeTurn) : executeTurn();
    },
  };
}
