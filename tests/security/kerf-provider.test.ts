import { expect, spyOn, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { memoryCooldownStore } from "@pelen/kit/ai";
import { fileCooldownStore } from "@pelen/kit/ai/fs";
import type { CooldownStore } from "@pelen/kit/ai";
import {
  DEFAULT_GEMINI_MODEL,
  DEFAULT_LMSTUDIO_MODEL,
  buildSecurityQuickPicks,
  createSecurityAiRouter,
} from "../../src/security/ai-provider";
import { loadSecurityConfig } from "../../src/security/config";
import {
  AiAnalyst,
  AiProviderError,
  EvidenceBroker,
  INVESTIGATION_DEADLINE_MS,
  MAX_TOOL_ROUNDS,
  PROVIDER_MAX_TOKENS,
  PROVIDER_TIMEOUT_MS,
  createAiProviderClient,
} from "../../src/security/ai-analyst";
import type {
  AiTurnRequest,
} from "../../src/security/ai-analyst";
import type {
  Clock,
  Evidence,
  HttpFetcher,
  SecuritySecrets,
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
    if (hostOf(url) === "api.anthropic.com" && entry.body.tools === undefined &&
        anthropicToolBlocks(entry.body).length > 0) {
      return Response.json({
        type: "error",
        error: {
          type: "invalid_request_error",
          message: "Requests which include tool_use or tool_result blocks must define tools",
        },
      }, { status: 400 });
    }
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

function anthropicResponse(text = "{}"): Response {
  return Response.json({
    id: "msg_fixture",
    type: "message",
    role: "assistant",
    model: "claude-haiku-5-5",
    content: [{ type: "text", text }],
    stop_reason: "end_turn",
    stop_sequence: null,
    usage: { input_tokens: 10, output_tokens: 5 },
  });
}

interface ScriptedCall {
  id: string;
  name: string;
  arguments: string;
}

function openaiToolResponse(calls: ScriptedCall[]): Response {
  return Response.json({
    id: "chatcmpl-fixture",
    object: "chat.completion",
    created: 0,
    choices: [{
      index: 0,
      message: {
        role: "assistant",
        content: null,
        tool_calls: calls.map((call) => ({
          id: call.id,
          type: "function",
          function: { name: call.name, arguments: call.arguments },
        })),
      },
      finish_reason: "tool_calls",
    }],
  });
}

function anthropicToolResponse(
  id: string,
  name: string,
  input: Record<string, unknown>,
): Response {
  return Response.json({
    id: "msg_fixture",
    type: "message",
    role: "assistant",
    model: "claude-haiku-5-5",
    content: [{ type: "tool_use", id, name, input }],
    stop_reason: "tool_use",
    stop_sequence: null,
    usage: { input_tokens: 10, output_tokens: 5 },
  });
}

function redirectedResponse(url: string): Response {
  const response = Response.json({});
  Object.defineProperty(response, "url", { value: url });
  Object.defineProperty(response, "redirected", { value: true });
  return response;
}

function hostOf(url: string): string {
  return new URL(url).hostname;
}

async function captureFailure(run: () => Promise<unknown>): Promise<unknown> {
  try {
    await run();
    return undefined;
  } catch (error) {
    return error;
  }
}

const EXPECTED_TOOLS = [
  "read_posture_detail",
  "read_listener_detail",
  "read_recent_events",
  "read_process_summary",
  "read_unit_status",
];

const POSTURE_CALL: ScriptedCall = {
  id: "fixture-call",
  name: "read_posture_detail",
  arguments: '{"criterionId":"ssh_hardening"}',
};

function healthyVerdictJson(): string {
  return JSON.stringify({
    verdict: { kind: "healthy", confidence: 0.95, summary: "No findings" },
    findings: [],
    proposals: [],
  });
}

function postureEvidence(): Evidence[] {
  return [{
    id: "ev-1",
    kind: "criterion",
    facts: {
      criterionId: "ssh_hardening",
      status: "warn",
      detail: "PasswordAuthentication yes",
    },
  }];
}

function broker(evidence: Evidence[] = []): EvidenceBroker {
  return new EvidenceBroker({
    scanId: "scan-fixture",
    evidence,
    recentEvents: () => [],
  });
}

async function waitForRequestCount(
  requests: unknown[],
  count: number,
): Promise<void> {
  for (let attempt = 0; attempt < 400 && requests.length < count; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function bodyMessages(
  body: Record<string, unknown>,
): Array<Record<string, any>> {
  return (body.messages ?? []) as Array<Record<string, any>>;
}

function anthropicToolBlocks(body: Record<string, unknown>): Array<Record<string, any>> {
  return bodyMessages(body).flatMap((entry) =>
    Array.isArray(entry.content) ? entry.content : [],
  ).filter((block) => block.type === "tool_use" || block.type === "tool_result");
}

function expectToolFreeAnthropicHistory(body: Record<string, unknown>): void {
  expect(body.tools).toBeUndefined();
  expect(anthropicToolBlocks(body)).toEqual([]);
  const messages = bodyMessages(body);
  const assistantText = messages.filter((entry) => entry.role === "assistant")
    .flatMap((entry) => typeof entry.content === "string" ? [entry.content] :
      entry.content.map((block: Record<string, any>) => block.text)).join("\n");
  expect(assistantText).toContain(POSTURE_CALL.id);
  expect(assistantText).toContain(POSTURE_CALL.name);
  expect(assistantText).toContain("ssh_hardening");
  const userText = messages.filter((entry) => entry.role === "user")
    .flatMap((entry) => typeof entry.content === "string" ? [entry.content] :
      entry.content.map((block: Record<string, any>) => block.text)).join("\n");
  expect(userText).toContain(`[Tool result for ${POSTURE_CALL.id}]: ${JSON.stringify({
    criterionId: "ssh_hardening",
    evidence: postureEvidence().map(({ id, facts }) => ({ id, facts })),
  })}`);
}

function toolSchemasFrom(
  body: Record<string, unknown>,
  shape: "openai" | "anthropic",
): Array<{ name: string; schema: Record<string, any> }> {
  const tools = (body.tools ?? []) as Array<Record<string, any>>;
  return tools.map((entry) => shape === "anthropic"
    ? {
        name: entry.name as string,
        schema: entry.input_schema as Record<string, any>,
      }
    : {
        name: entry.function.name as string,
        schema: entry.function.parameters as Record<string, any>,
      });
}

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
  expect(requests[0]!.body.max_tokens).toBe(4096);
  expect(requests[0]!.body.max_tokens).toBe(PROVIDER_MAX_TOKENS);
  expect(requests[0]!.body.response_format).toEqual({
    type: "json_object",
  });
  expect(requests[0]!.headers.get("user-agent"))
    .toBe("basho-security-analyst/1.0");
  expect(requests[0]!.headers.get("x-opencode-session"))
    .toBe("scan-fixture");
});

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

test("returns undefined without any configured provider credentials", () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());

  expect(createAiProviderClient(settings(), {}, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })).toBeUndefined();

  expect(requests).toHaveLength(0);
});

test("maps HTTP retry hints to the earliest exhausted-route cooldown", async () => {
  const cooldowns = memoryCooldownStore();
  const { fetcher, requests } = recordingFetch(({ url }) => Response.json(
    { error: { message: "fixture quota exhausted" } },
    { status: 429, headers: { "retry-after": new URL(url).hostname === "opencode.ai" ? "60" : "120" } },
  ));
  const client = createAiProviderClient(settings(), {
    aiKey: SECRETS.aiKey,
    openaiApiKey: SECRETS.openaiApiKey,
  }, { fetcher, cooldowns })!;

  const start = Date.now();
  for (let attempt = 0; attempt < 2; attempt++) {
    let error: unknown;
    try {
      await client.complete(request());
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(AiProviderError);
    const providerError = error as AiProviderError;
    expect(providerError.reason).toBe("rate_limited");
    const hint = providerError.retryAfter;
    expect(hint?.kind).toBe("date");
    if (hint?.kind !== "date") throw new Error("Expected date retry hint");
    expect(hint.epochMs).toBeGreaterThanOrEqual(start + 60_000);
    expect(hint.epochMs).toBeLessThanOrEqual(Date.now() + 60_000);
    expect(requests).toHaveLength(2);
  }
});

test("does not expose a long cooldown hint when a fallback times out without cooling", async () => {
  const cooldowns = memoryCooldownStore();
  const { fetcher, requests } = recordingFetch(({ url }) =>
    hostOf(url) === "opencode.ai"
      ? Response.json({ error: { message: "fixture quota exhausted" } }, {
        status: 429, headers: { "retry-after": "1800" },
      })
      : Response.json({ error: { message: "fixture timeout" } }, { status: 408 }),
  );
  const client = createAiProviderClient(settings(), {
    aiKey: SECRETS.aiKey,
    openaiApiKey: SECRETS.openaiApiKey,
  }, { fetcher, cooldowns })!;

  const error = await captureFailure(() => client.complete(request()));
  expect(error).toBeInstanceOf(AiProviderError);
  expect((error as AiProviderError).reason).toBe("rate_limited");
  expect((error as AiProviderError).retryAfter).toBeUndefined();
  expect(requests.map(({ url }) => hostOf(url))).toEqual(["opencode.ai", "api.openai.com"]);
  expect((await cooldowns.list()).map((entry) => entry.key)).toEqual(["opencode-go"]);
});

test("classifies a fresh Anthropic structured-output timeout despite capability negotiation", async () => {
  const { fetcher, requests } = recordingFetch(() => Response.json({
    type: "error", error: { type: "timeout_error", message: "fixture timeout" },
  }, { status: 408 }));
  const client = createAiProviderClient(settings(), {
    anthropicApiKey: SECRETS.anthropicApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;

  const error = await captureFailure(() => client.complete(request()));
  expect(error).toBeInstanceOf(AiProviderError);
  expect((error as AiProviderError).reason).toBe("timeout");
  expect(requests.map(({ url }) => hostOf(url))).toEqual(["api.anthropic.com"]);
});

test("propagates unexpected tool calls alongside JSON on tool-free turns so AiAnalyst rejects as invalid_response", async () => {
  const verdictJson = JSON.stringify({
    verdict: { kind: "healthy", confidence: 0.95, summary: "No findings" },
    findings: [],
    proposals: [],
  });
  const unexpectedCall = {
    id: "call-unexpected-1",
    name: "read_posture_detail",
    arguments: JSON.stringify({ criterionId: "ssh_hardening" }),
  };
  const responseWithJsonAndTools = () => Response.json({
    id: "chatcmpl-fixture",
    object: "chat.completion",
    created: 0,
    choices: [{
      index: 0,
      message: {
        role: "assistant",
        content: verdictJson,
        tool_calls: [{
          id: unexpectedCall.id,
          type: "function",
          function: {
            name: unexpectedCall.name,
            arguments: unexpectedCall.arguments,
          },
        }],
      },
      finish_reason: "tool_calls",
    }],
  });

  const direct = recordingFetch(() => responseWithJsonAndTools());
  const directClient = createAiProviderClient(settings(), SECRETS, {
    fetcher: direct.fetcher,
    cooldowns: memoryCooldownStore(),
  })!;
  const directResult = await directClient.complete(request());
  expect(directResult.calls).toEqual([unexpectedCall]);
  expect(directResult.content).toBeUndefined();

  const analystFetch = recordingFetch(({ body }) =>
    Array.isArray(body.tools) ? openaiResponse(verdictJson) : responseWithJsonAndTools(),
  );
  const analystClient = createAiProviderClient(settings(), SECRETS, {
    fetcher: analystFetch.fetcher,
    cooldowns: memoryCooldownStore(),
  })!;
  const broker = new EvidenceBroker({
    scanId: "scan-fixture",
    evidence: [],
    recentEvents: () => [],
  });

  const investigation = await new AiAnalyst({ client: analystClient }).investigate(
    "scan-fixture",
    broker,
  );
  expect(analystFetch.requests).toHaveLength(2);
  expect(investigation.status).toBe("offline");
  expect(investigation.reason).toBe("invalid_response");
});

test("unblocks error normalization immediately on caller abort when cooldowns.list() hangs", async () => {
  const backing = memoryCooldownStore();
  let markListEntered!: () => void;
  const listEntered = new Promise<void>((resolve) => {
    markListEntered = resolve;
  });
  const hangingCooldowns: CooldownStore = {
    get: (key) => backing.get(key),
    set: (cooldown) => backing.set(cooldown),
    list: () => {
      markListEntered();
      return new Promise(() => {});
    },
  };
  const { fetcher } = recordingFetch(() => Response.json(
    { error: { message: "fixture quota exhausted" } },
    { status: 429, headers: { "retry-after": "60" } },
  ));
  const client = createAiProviderClient(settings(), {
    aiKey: SECRETS.aiKey,
    openaiApiKey: SECRETS.openaiApiKey,
  }, {
    fetcher,
    cooldowns: hangingCooldowns,
  })!;

  const controller = new AbortController();
  const pending = client.complete({ ...request(), signal: controller.signal });

  await listEntered;
  controller.abort();

  let caught: unknown;
  try {
    await pending;
  } catch (error) {
    caught = error;
  }

  expect(caught).toBeInstanceOf(AiProviderError);
  expect((caught as AiProviderError).reason).toBe("timeout");
});

test("unblocks error normalization when the monotonic turn deadline expires without caller abort", async () => {
  const backing = memoryCooldownStore();
  let nowMs = 1_000;
  let setCalls = 0;
  let listCalls = 0;
  const realNow = performance.now.bind(performance);
  const perfSpy = spyOn(performance, "now").mockImplementation(() => nowMs);

  try {
    const hangingCooldowns: CooldownStore = {
      get: (key) => backing.get(key),
      set: async (cooldown) => {
        await backing.set(cooldown);
        setCalls += 1;
        if (setCalls === 2) {
          // Advance the monotonic clock so only ~20ms of the turn deadline remains.
          nowMs = 1_000 + PROVIDER_TIMEOUT_MS - 20;
        }
      },
      list: () => {
        listCalls += 1;
        return new Promise(() => {});
      },
    };
    const { fetcher } = recordingFetch(() => Response.json(
      { error: { message: "fixture quota exhausted" } },
      { status: 429, headers: { "retry-after": "60" } },
    ));
    const client = createAiProviderClient(settings(), {
      aiKey: SECRETS.aiKey,
      openaiApiKey: SECRETS.openaiApiKey,
    }, {
      fetcher,
      cooldowns: hangingCooldowns,
    })!;

    const startedAt = realNow();
    let caught: unknown;
    try {
      await client.complete(request());
    } catch (error) {
      caught = error;
    }
    const elapsedMs = realNow() - startedAt;

    expect(listCalls).toBe(1);
    expect(elapsedMs).toBeLessThan(2_000);
    expect(caught).toBeInstanceOf(AiProviderError);
    expect((caught as AiProviderError).reason).toBe("rate_limited");
  } finally {
    perfSpy.mockRestore();
  }
}, 2_000);

// ---------------------------------------------------------------------------
// Task 4 Step 1: complete fallback ladder
// ---------------------------------------------------------------------------

test("falls back from Go through OpenAI to Anthropic", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) => {
    const host = hostOf(url);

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

  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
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

test("falls back to OpenAI when OpenCode Go returns 503", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) =>
    hostOf(url) === "opencode.ai"
      ? Response.json({ error: { message: "fixture unavailable" } }, { status: 503 })
      : openaiResponse(),
  );

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.openai.com",
  ]);
});

test("falls back from Go through a failing OpenAI to Anthropic", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) => {
    const host = hostOf(url);
    if (host === "opencode.ai") {
      return Response.json(
        { error: { message: "fixture rate limit" } },
        { status: 429, headers: { "retry-after": "60" } },
      );
    }
    if (host === "api.openai.com") {
      return Response.json(
        { error: { message: "fixture unavailable" } },
        { status: 503 },
      );
    }
    return anthropicResponse();
  });

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.openai.com",
    "api.anthropic.com",
  ]);
});

test("falls back to OpenAI when OpenCode Go returns HTTP 408 before the deadline", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) =>
    hostOf(url) === "opencode.ai"
      ? Response.json(
        { error: { message: "fixture request timeout" } },
        { status: 408 },
      )
      : openaiResponse(),
  );

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.openai.com",
  ]);
});

test("routes directly to OpenAI when only its credential is configured", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());

  const client = createAiProviderClient(settings(), {
    openaiApiKey: SECRETS.openaiApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests).toHaveLength(1);
  expect(hostOf(requests[0]!.url)).toBe("api.openai.com");
  expect(requests[0]!.body.model).toBe("gpt-6-luna");
});

test("routes directly to Anthropic when only its credential is configured", async () => {
  const { fetcher, requests } = recordingFetch(() => anthropicResponse());

  const client = createAiProviderClient(settings(), {
    anthropicApiKey: SECRETS.anthropicApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests).toHaveLength(1);
  expect(hostOf(requests[0]!.url)).toBe("api.anthropic.com");
  expect(requests[0]!.body.model).toBe("claude-haiku-5-5");
  expect(requests[0]!.body.response_format).toBeUndefined();
});

test("falls back from Go to Anthropic when OpenAI is not configured", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) =>
    hostOf(url) === "opencode.ai"
      ? Response.json(
        { error: { message: "fixture rate limit" } },
        { status: 429, headers: { "retry-after": "60" } },
      )
      : anthropicResponse(),
  );

  const client = createAiProviderClient(settings(), {
    aiKey: SECRETS.aiKey,
    anthropicApiKey: SECRETS.anthropicApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.anthropic.com",
  ]);
});

test("returns undefined when all credentials are missing or whitespace-only", () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const cases: SecuritySecrets[] = [
    {},
    { aiKey: "   ", openaiApiKey: "\t", anthropicApiKey: " \n " },
  ];

  for (const secrets of cases) {
    expect(createAiProviderClient(settings(), secrets, {
      fetcher,
      cooldowns: memoryCooldownStore(),
    })).toBeUndefined();
  }

  expect(requests).toHaveLength(0);
});

test("raises rate_limited when every configured provider returns 429", async () => {
  const { fetcher, requests } = recordingFetch(() => Response.json(
    { error: { message: "fixture rate limit" } },
    { status: 429, headers: { "retry-after": "60" } },
  ));

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  const error = await captureFailure(() => client.complete(request()));
  expect(error).toBeInstanceOf(AiProviderError);
  expect((error as AiProviderError).reason).toBe("rate_limited");
  expect(requests).toHaveLength(3);
});

test("raises provider_unavailable when every configured provider returns 503", async () => {
  const { fetcher, requests } = recordingFetch(() => Response.json(
    { error: { message: "fixture unavailable" } },
    { status: 503 },
  ));

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  const error = await captureFailure(() => client.complete(request()));
  expect(error).toBeInstanceOf(AiProviderError);
  expect((error as AiProviderError).reason).toBe("provider_unavailable");
  expect(requests).toHaveLength(3);
});

test("sends only each provider's own credential in auth headers", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) => {
    const host = hostOf(url);
    if (host === "api.anthropic.com") return anthropicResponse();
    return Response.json(
      { error: { message: "fixture rate limit" } },
      { status: 429, headers: { "retry-after": "60" } },
    );
  });

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests).toHaveLength(3);

  expect(requests[0]!.headers.get("authorization"))
    .toBe(`Bearer ${SECRETS.aiKey}`);
  expect(requests[0]!.headers.get("x-api-key")).toBeNull();

  expect(requests[1]!.headers.get("authorization"))
    .toBe(`Bearer ${SECRETS.openaiApiKey}`);
  expect(requests[1]!.headers.get("x-api-key")).toBeNull();

  expect(requests[2]!.headers.get("x-api-key"))
    .toBe(SECRETS.anthropicApiKey);
  expect(requests[2]!.headers.get("authorization")).toBeNull();
});

// ---------------------------------------------------------------------------
// Task 4 Step 2: model allowlists and explicit preferences
// ---------------------------------------------------------------------------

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
      hostOf(url) === "api.anthropic.com" ? anthropicResponse() : openaiResponse(),
    );

    const client = createAiProviderClient(settings({ model }), SECRETS, {
      fetcher,
      cooldowns: memoryCooldownStore(),
    })!;

    await client.complete(request());

    expect(requests).toHaveLength(1);
    expect(hostOf(requests[0]!.url)).toBe(expectedHost);
    expect(requests[0]!.body.model).toBe(expectedModel);
  });
}

const disallowedPreferences = [
  "unknown-model",
  "unknown-provider/gpt-6.2-sol",
  "openai/",
] as const;

for (const model of disallowedPreferences) {
  test(`rejects the unresolved preference ${model} before HTTP`, async () => {
    const { fetcher, requests } = recordingFetch(() => openaiResponse());
    const client = createAiProviderClient(settings({ model }), SECRETS, {
      fetcher,
      cooldowns: memoryCooldownStore(),
    })!;

    const error = await captureFailure(() => client.complete(request()));
    expect(error).toBeInstanceOf(AiProviderError);
    expect((error as AiProviderError).reason).toBe("provider_unavailable");
    expect(requests).toHaveLength(0);
  });
}

test("rejects an OpenAI model when only a Go credential is present", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const client = createAiProviderClient(
    settings({ model: "gpt-6.2-sol" }),
    { aiKey: SECRETS.aiKey },
    { fetcher, cooldowns: memoryCooldownStore() },
  )!;

  const error = await captureFailure(() => client.complete(request()));
  expect(error).toBeInstanceOf(AiProviderError);
  expect((error as AiProviderError).reason).toBe("provider_unavailable");
  expect(requests).toHaveLength(0);
});

test("routes any explicit Go model when opencodeGoAllow is not configured", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const client = createAiProviderClient(settings({
    model: "opencode-go/glm-5.4",
  }), SECRETS, { fetcher, cooldowns: memoryCooldownStore() })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests).toHaveLength(1);
  expect(hostOf(requests[0]!.url)).toBe("opencode.ai");
  expect(requests[0]!.body.model).toBe("glm-5.4");
});

test("routes an explicitly allowed custom Go model when opencodeGoAllow is set", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const client = createAiProviderClient(settings({
    model: "opencode-go/extra-model",
    opencodeGoAllow: ["extra-model"],
  }), SECRETS, { fetcher, cooldowns: memoryCooldownStore() })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests).toHaveLength(1);
  expect(hostOf(requests[0]!.url)).toBe("opencode.ai");
  expect(requests[0]!.body.model).toBe("extra-model");
});

test("rejects a Go model excluded by an explicit opencodeGoAllow restriction", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const client = createAiProviderClient(
    settings({
      model: "opencode-go/other-model",
      opencodeGoAllow: ["extra-model"],
    }),
    SECRETS,
    { fetcher, cooldowns: memoryCooldownStore() },
  )!;

  const error = await captureFailure(() => client.complete(request()));
  expect(error).toBeInstanceOf(AiProviderError);
  expect((error as AiProviderError).reason).toBe("provider_unavailable");
  expect(requests).toHaveLength(0);
});

test("preserves fallback after an explicit OpenAI preference receives 429", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) =>
    hostOf(url) === "api.openai.com"
      ? Response.json(
        { error: { message: "fixture rate limit" } },
        { status: 429, headers: { "retry-after": "60" } },
      )
      : openaiResponse(),
  );

  const client = createAiProviderClient(
    settings({ model: "gpt-6.2-sol" }),
    SECRETS,
    { fetcher, cooldowns: memoryCooldownStore() },
  )!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
    "api.openai.com",
    "opencode.ai",
  ]);
  expect(requests.map((entry) => entry.body.model)).toEqual([
    "gpt-6.2-sol",
    "deepseek-v4.1-flash",
  ]);
});

test("injects no reasoning effort for OpenAI fallback tool turns only", async () => {
  const { fetcher, requests } = recordingFetch(({ url, body }) => {
    if (hostOf(url) === "opencode.ai") {
      return Response.json(
        { error: { message: "fixture rate limit" } },
        { status: 429, headers: { "retry-after": "60" } },
      );
    }
    if (body.tools !== undefined && body.model === "gpt-6-luna" &&
        body.reasoning_effort !== "none") {
      return Response.json({ error: { message: "reasoning_effort must be none with tools" } }, { status: 400 });
    }
    return openaiToolResponse([POSTURE_CALL]);
  });
  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  const result = await client.complete({ ...request(), tools: broker().getToolDefinitions() });

  expect(result.calls).toEqual([POSTURE_CALL]);
  expect(requests).toHaveLength(2);
  expect(hostOf(requests[0]!.url)).toBe("opencode.ai");
  expect(requests[0]!.body.reasoning_effort).toBeUndefined();
  expect(hostOf(requests[1]!.url)).toBe("api.openai.com");
  expect(requests[1]!.body.reasoning_effort).toBe("none");
});

test("injects no reasoning effort for explicit OpenAI GPT-6.2 tool turns", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiToolResponse([POSTURE_CALL]));
  const client = createAiProviderClient(settings({ model: "openai/gpt-6.2-sol" }), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  const result = await client.complete({ ...request(), tools: broker().getToolDefinitions() });

  expect(result.calls).toEqual([POSTURE_CALL]);
  expect(requests).toHaveLength(1);
  expect(requests[0]!.body.model).toBe("gpt-6.2-sol");
  expect(requests[0]!.body.reasoning_effort).toBe("none");
});

test("does not inject reasoning effort for an OpenAI final turn without tools", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const client = createAiProviderClient(settings({ model: "openai/gpt-6-luna" }), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  await client.complete({ ...request(), tools: [] });

  expect(requests).toHaveLength(1);
  expect(requests[0]!.body.reasoning_effort).toBeUndefined();
});

test("does not inject reasoning effort for openai-compatible GPT-6 tool turns", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiToolResponse([POSTURE_CALL]));
  const client = createAiProviderClient(settings({
    provider: "openai-compatible",
    baseURL: "https://gateway.example.test/v1",
    model: "gpt-6-luna",
  }), { aiKey: SECRETS.aiKey }, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  const result = await client.complete({ ...request(), tools: broker().getToolDefinitions() });

  expect(result.calls).toEqual([POSTURE_CALL]);
  expect(requests).toHaveLength(1);
  expect(requests[0]!.body.model).toBe("gpt-6-luna");
  expect(requests[0]!.body.reasoning_effort).toBeUndefined();
});

// ---------------------------------------------------------------------------
// Task 4 Step 3: structured output and native tool calling
// ---------------------------------------------------------------------------

test("returns clean structured JSON from Go, OpenAI, and Anthropic", async () => {
  const go = recordingFetch(() => openaiResponse('{"verdict":null}'));
  const goClient = createAiProviderClient(settings(), {
    aiKey: SECRETS.aiKey,
  }, { fetcher: go.fetcher, cooldowns: memoryCooldownStore() })!;
  expect(await goClient.complete(request())).toEqual({
    content: '{"verdict":null}',
    calls: [],
  });
  expect(go.requests).toHaveLength(1);
  expect(go.requests[0]!.body.response_format).toEqual({ type: "json_object" });

  const openaiOnly = recordingFetch(() => openaiResponse('{"verdict":null}'));
  const openaiClient = createAiProviderClient(settings(), {
    openaiApiKey: SECRETS.openaiApiKey,
  }, { fetcher: openaiOnly.fetcher, cooldowns: memoryCooldownStore() })!;
  expect(await openaiClient.complete(request())).toEqual({
    content: '{"verdict":null}',
    calls: [],
  });
  expect(openaiOnly.requests).toHaveLength(1);
  expect(openaiOnly.requests[0]!.body.response_format)
    .toEqual({ type: "json_object" });

  const anthropicOnly = recordingFetch(() =>
    anthropicResponse('```json\n{"verdict":null}\n```'),
  );
  const anthropicClient = createAiProviderClient(settings(), {
    anthropicApiKey: SECRETS.anthropicApiKey,
  }, {
    fetcher: anthropicOnly.fetcher,
    cooldowns: memoryCooldownStore(),
  })!;
  expect(await anthropicClient.complete(request())).toEqual({
    content: '{"verdict":null}',
    calls: [],
  });
  expect(anthropicOnly.requests).toHaveLength(1);
  expect(anthropicOnly.requests[0]!.body.response_format).toBeUndefined();
  expect(bodyMessages(anthropicOnly.requests[0]!.body).at(-1)?.content)
    .toContain("Return only valid JSON");
});

const malformedOutputs: Array<{
  name: string;
  ai?: Partial<SecuritySettings["ai"]>;
  secrets: SecuritySecrets;
  expectedHost: string;
  shape: "openai" | "anthropic";
  respond: () => Response;
}> = [
  {
    name: "Go plain text",
    secrets: SECRETS,
    expectedHost: "opencode.ai",
    shape: "openai",
    respond: () => openaiResponse("not valid JSON"),
  },
  {
    name: "OpenAI JSON array",
    secrets: {
      openaiApiKey: SECRETS.openaiApiKey,
      anthropicApiKey: SECRETS.anthropicApiKey,
    },
    expectedHost: "api.openai.com",
    shape: "openai",
    respond: () => openaiResponse("[]"),
  },
  {
    name: "Anthropic fenced JSON",
    ai: { model: "anthropic/claude-haiku-5-5" },
    secrets: SECRETS,
    expectedHost: "api.anthropic.com",
    shape: "anthropic",
    respond: () => anthropicResponse('```json\n{"verdict":\n```'),
  },
];

for (const entry of malformedOutputs) {
  test(`returns an empty turn for malformed ${entry.name} output without fallback`, async () => {
    const cooldowns = memoryCooldownStore();
    const { fetcher, requests } = recordingFetch(() => entry.respond());
    const client = createAiProviderClient(settings(entry.ai), entry.secrets, {
      fetcher,
      cooldowns,
    })!;

    expect(await client.complete(request())).toEqual({
      content: "",
      calls: [],
    });
    expect(requests).toHaveLength(1);
    expect(hostOf(requests[0]!.url)).toBe(entry.expectedHost);
    if (entry.shape === "anthropic") {
      expect(requests[0]!.body.response_format).toBeUndefined();
      expect(bodyMessages(requests[0]!.body).at(-1)?.content)
        .toContain("Return only valid JSON");
    } else {
      expect(requests[0]!.body.response_format).toEqual({
        type: "json_object",
      });
    }
    expect(await cooldowns.list()).toHaveLength(0);
  });
}

const malformedEnvelopes = [
  { name: "HTML", body: "<html>proxy</html>", contentType: "text/html" },
  { name: "invalid JSON", body: "<html>proxy</html>", contentType: "application/json" },
  { name: "null", body: "null", contentType: "application/json" },
  { name: "array", body: "[]", contentType: "application/json" },
  { name: "empty choices", body: '{"choices":[]}', contentType: "application/json" },
  { name: "missing message", body: '{"choices":[{}]}', contentType: "application/json", provider: "openai" },
  { name: "null message", body: '{"choices":[{"message":null}]}', contentType: "application/json", provider: "openai" },
  { name: "null tool call", body: '{"choices":[{"message":{"tool_calls":[null]}}]}', contentType: "application/json", provider: "openai" },
  { name: "string content", body: '{"content":"not-an-array"}', contentType: "application/json", provider: "anthropic" },
  { name: "incomplete tool_use", body: '{"content":[{"type":"tool_use"}]}', contentType: "application/json", provider: "anthropic" },
];

for (const envelope of malformedEnvelopes) {
  for (const provider of ["openai", "anthropic"] as const) {
    if (envelope.provider !== undefined && envelope.provider !== provider) continue;
    test(`classifies malformed ${provider} ${envelope.name} envelopes without fallback or backoff`, async () => {
      const primaryHost = provider === "openai" ? "api.openai.com" : "api.anthropic.com";
      const cooldowns = memoryCooldownStore();
      let malformed = true;
      const { fetcher, requests } = recordingFetch(({ url }) => {
        if (malformed && hostOf(url) === primaryHost) {
          return new Response(envelope.body, {
            headers: { "content-type": envelope.contentType },
          });
        }
        return hostOf(url) === "api.anthropic.com"
          ? anthropicResponse(healthyVerdictJson())
          : openaiResponse(healthyVerdictJson());
      });
      const client = createAiProviderClient(settings({
        model: provider === "openai" ? "openai/gpt-6-luna" : "anthropic/claude-haiku-5-5",
      }), SECRETS, { fetcher, cooldowns })!;

      expect(await client.complete(request())).toEqual({ content: "", calls: [] });
      expect(await client.complete({ ...request(), tools: broker().getToolDefinitions() }))
        .toEqual({ content: "", calls: [], invalidResponse: true });
      const analyst = new AiAnalyst({ client });
      const first = await analyst.investigate("scan-fixture", broker());
      expect(first.status).toBe("offline");
      expect(first.reason).toBe("invalid_response");
      expect(requests.map(({ url }) => hostOf(url))).toEqual(Array(3).fill(primaryHost));
      expect(await cooldowns.list()).toEqual([]);

      malformed = false;
      const second = await analyst.investigate("scan-fixture", broker());
      expect(second.status).toBe("ready");
      expect(requests.map(({ url }) => hostOf(url))).toEqual(Array(5).fill(primaryHost));
      expect(await cooldowns.list()).toEqual([]);
    });
  }
}

const malformedToolTurnCases: Array<{
  provider: "openai" | "anthropic";
  name: string;
  malformed: string;
}> = [
  { provider: "openai", name: "nested envelope", malformed: '{"choices":[{}]}' },
  { provider: "openai", name: "invalid JSON", malformed: "not JSON" },
  {
    provider: "openai",
    name: "tool_calls missing type discriminator",
    malformed: JSON.stringify({
      choices: [{
        index: 0,
        message: { role: "assistant", content: null, tool_calls: [{}] },
        finish_reason: "tool_calls",
      }],
    }),
  },
  {
    provider: "openai",
    name: "finish_reason tool_calls with absent tool_calls",
    malformed: JSON.stringify({
      choices: [{
        index: 0,
        message: { role: "assistant", content: null },
        finish_reason: "tool_calls",
      }],
    }),
  },
  {
    provider: "openai",
    name: "finish_reason tool_calls with null tool_calls",
    malformed: JSON.stringify({
      choices: [{
        index: 0,
        message: { role: "assistant", content: null, tool_calls: null },
        finish_reason: "tool_calls",
      }],
    }),
  },
  {
    provider: "openai",
    name: "finish_reason tool_calls with empty tool_calls",
    malformed: JSON.stringify({
      choices: [{
        index: 0,
        message: { role: "assistant", content: null, tool_calls: [] },
        finish_reason: "tool_calls",
      }],
    }),
  },
  {
    provider: "openai",
    name: "finish_reason function_call with legacy message.function_call",
    malformed: JSON.stringify({
      choices: [{
        index: 0,
        message: {
          role: "assistant",
          content: null,
          function_call: {
            name: "read_posture_detail",
            arguments: '{"criterionId":"ssh_hardening"}',
          },
        },
        finish_reason: "function_call",
      }],
    }),
  },
  {
    provider: "openai",
    name: "finish_reason function_call without message.function_call",
    malformed: JSON.stringify({
      choices: [{
        index: 0,
        message: { role: "assistant", content: null },
        finish_reason: "function_call",
      }],
    }),
  },
  {
    provider: "openai",
    name: "legacy message.function_call with stop finish_reason",
    malformed: JSON.stringify({
      choices: [{
        index: 0,
        message: {
          role: "assistant",
          content: null,
          function_call: {
            name: "read_posture_detail",
            arguments: '{"criterionId":"ssh_hardening"}',
          },
        },
        finish_reason: "stop",
      }],
    }),
  },
  {
    provider: "anthropic",
    name: "stop_reason tool_use with empty content",
    malformed: JSON.stringify({
      id: "msg_fixture",
      type: "message",
      role: "assistant",
      model: "claude-haiku-5-5",
      content: [],
      stop_reason: "tool_use",
    }),
  },
  {
    provider: "anthropic",
    name: "stop_reason tool_use with text-only content",
    malformed: JSON.stringify({
      id: "msg_fixture",
      type: "message",
      role: "assistant",
      model: "claude-haiku-5-5",
      content: [{ type: "text", text: "Need more evidence" }],
      stop_reason: "tool_use",
    }),
  },
];

for (const { provider, name, malformed } of malformedToolTurnCases) {
  test(`AiAnalyst stops after a malformed ${provider} tool-turn ${name} even if the next response would be healthy`, async () => {
    const expectedHost = provider === "openai" ? "api.openai.com" : "api.anthropic.com";
    const cooldowns = memoryCooldownStore();
    let firstResponse = true;
    const { fetcher, requests } = recordingFetch(() => {
      if (firstResponse) {
        firstResponse = false;
        return new Response(malformed, { headers: { "content-type": "application/json" } });
      }
      return provider === "anthropic"
        ? anthropicResponse(healthyVerdictJson())
        : openaiResponse(healthyVerdictJson());
    });
    const client = createAiProviderClient(settings({
      model: provider === "openai" ? "openai/gpt-6-luna" : "anthropic/claude-haiku-5-5",
    }), SECRETS, {
      fetcher, cooldowns,
    })!;
    const analyst = new AiAnalyst({ client });

    expect(await analyst.investigate("scan-fixture", broker())).toMatchObject({
      status: "offline", reason: "invalid_response", findings: [], proposals: [],
      trail: { steps: [{ tool: "verdict", reason: "Rejected malformed or invalid AI provider response", outcome: "rejected", evidenceIds: [] }] },
    });
    expect(requests.map(({ url }) => hostOf(url))).toEqual([expectedHost]);
    expect(await cooldowns.list()).toEqual([]);
    expect((await analyst.investigate("scan-fixture", broker())).status).toBe("ready");
    expect(requests.map(({ url }) => hostOf(url))).toEqual(Array(3).fill(expectedHost));
    expect(await cooldowns.list()).toEqual([]);
  });
}

test("AiAnalyst rejects a custom client's flagged final turn even when its content is healthy", async () => {
  const analyst = new AiAnalyst({ client: {
    async complete(turn) {
      return {
        content: healthyVerdictJson(), calls: [],
        ...(turn.tools.length === 0 ? { invalidResponse: true } : {}),
      };
    },
  } });
  expect(await analyst.investigate("scan-fixture", broker())).toMatchObject({
    status: "offline", reason: "invalid_response",
    trail: { steps: [{ tool: "verdict", reason: "Rejected malformed or invalid AI provider response", outcome: "rejected", evidenceIds: [] }] },
  });
});

test("AiAnalyst resets exponential backoff after an early tool-turn invalidResponse", async () => {
  let now = 1_000_000;
  const clock: Clock = { now: () => now };
  let callIndex = 0;
  const { fetcher, requests } = recordingFetch(() => {
    callIndex += 1;
    if (callIndex === 1) {
      return Response.json(
        { error: { message: "fixture unavailable" } },
        { status: 503, headers: { "retry-after": "0" } },
      );
    }
    if (callIndex === 2) {
      return new Response('{"choices":[{}]}', {
        headers: { "content-type": "application/json" },
      });
    }
    if (callIndex === 3) {
      return Response.json(
        { error: { message: "fixture unavailable" } },
        { status: 503, headers: { "retry-after": "0" } },
      );
    }
    return openaiResponse(healthyVerdictJson());
  });
  const client = createAiProviderClient(settings(), {
    openaiApiKey: SECRETS.openaiApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;
  const analyst = new AiAnalyst({ client, clock });

  // 1. First failure -> consecutiveFailures = 1 -> 30s backoff.
  expect(await analyst.investigate("scan-fixture", broker())).toMatchObject({
    status: "offline",
    reason: "provider_unavailable",
  });
  expect(requests).toHaveLength(1);

  // 2. Advance past 30s -> malformed 2xx tool-turn envelope -> invalid_response & resets backoff.
  now += 31_000;
  expect(await analyst.investigate("scan-fixture", broker())).toMatchObject({
    status: "offline",
    reason: "invalid_response",
  });
  expect(requests).toHaveLength(2);

  // 3. Subsequent transient failure must back off for 30s (not 60s).
  expect(await analyst.investigate("scan-fixture", broker())).toMatchObject({
    status: "offline",
    reason: "provider_unavailable",
  });
  expect(requests).toHaveLength(3);

  // At +29s, analyst is still in backoff and must not contact the provider.
  now += 29_000;
  expect(await analyst.investigate("scan-fixture", broker())).toMatchObject({
    status: "offline",
    reason: "provider_unavailable",
  });
  expect(requests).toHaveLength(3);

  // At +31s total, backoff has expired and analyst contacts the provider again.
  now += 2_000;
  expect(await analyst.investigate("scan-fixture", broker())).toMatchObject({
    status: "ready",
  });
  expect(requests.length).toBeGreaterThan(3);
});

const toolProviders: Array<{
  name: string;
  secrets: SecuritySecrets;
  shape: "openai" | "anthropic";
}> = [
  { name: "OpenCode Go", secrets: { aiKey: SECRETS.aiKey }, shape: "openai" },
  {
    name: "OpenAI",
    secrets: { openaiApiKey: SECRETS.openaiApiKey },
    shape: "openai",
  },
  {
    name: "Anthropic",
    secrets: { anthropicApiKey: SECRETS.anthropicApiKey },
    shape: "anthropic",
  },
];

for (const provider of toolProviders) {
  test(`advertises the five closed evidence tools to ${provider.name}`, async () => {
    const healthy = healthyVerdictJson();
    const { fetcher, requests } = recordingFetch(() =>
      provider.shape === "anthropic"
        ? anthropicResponse(healthy)
        : openaiResponse(healthy),
    );
    const client = createAiProviderClient(settings(), provider.secrets, {
      fetcher,
      cooldowns: memoryCooldownStore(),
    })!;

    const result = await new AiAnalyst({ client }).investigate(
      "scan-fixture",
      broker(),
    );
    expect(result.status).toBe("ready");
    expect(requests.length).toBeGreaterThanOrEqual(1);

    const schemas = toolSchemasFrom(requests[0]!.body, provider.shape);
    expect(schemas.map((entry) => entry.name)).toEqual(EXPECTED_TOOLS);
    for (const entry of schemas) {
      expect(entry.schema.type).toBe("object");
      expect(entry.schema.additionalProperties).toBe(false);
    }
  });
}

test("translates OpenAI native function calls and preserves call ids across turns", async () => {
  const tools = broker().getToolDefinitions();
  const direct = recordingFetch(() => openaiToolResponse([POSTURE_CALL]));
  const directClient = createAiProviderClient(settings(), {
    openaiApiKey: SECRETS.openaiApiKey,
  }, { fetcher: direct.fetcher, cooldowns: memoryCooldownStore() })!;

  const directResult = await directClient.complete({ ...request(), tools });
  expect(directResult.calls).toEqual([POSTURE_CALL]);

  let toolTurnServed = false;
  const healthy = healthyVerdictJson();
  const { fetcher, requests } = recordingFetch(({ body }) => {
    const requestedTools = body.tools;
    if (Array.isArray(requestedTools) && requestedTools.length > 0) {
      if (!toolTurnServed) {
        toolTurnServed = true;
        return openaiToolResponse([POSTURE_CALL]);
      }
      return openaiResponse(healthy);
    }
    return openaiResponse(healthy);
  });
  const client = createAiProviderClient(settings(), {
    openaiApiKey: SECRETS.openaiApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;

  const evidenceBroker = broker(postureEvidence());
  const dispatchSpy = spyOn(evidenceBroker, "dispatch");
  try {
    const result = await new AiAnalyst({ client }).investigate(
      "scan-fixture",
      evidenceBroker,
    );
    expect(result.status).toBe("ready");
    expect(result.trail.steps.some((step) =>
      step.tool === "read_posture_detail" && step.outcome === "ok")).toBe(true);
    expect(dispatchSpy).toHaveBeenCalledTimes(1);
    expect(dispatchSpy).toHaveBeenCalledWith(
      "read_posture_detail",
      POSTURE_CALL.arguments,
    );

    const messages = bodyMessages(requests[1]!.body);
    const assistant = messages.find((entry) =>
      entry.role === "assistant" && Array.isArray(entry.tool_calls));
    expect(assistant).toBeDefined();
    expect(assistant!.tool_calls[0].id).toBe("fixture-call");
    const toolMessage = messages.find((entry) => entry.role === "tool");
    expect(toolMessage).toBeDefined();
    expect(toolMessage!.tool_call_id).toBe("fixture-call");
    expect(JSON.parse(toolMessage!.content as string)).toEqual({
      criterionId: "ssh_hardening",
      evidence: [{
        id: "ev-1",
        facts: {
          criterionId: "ssh_hardening",
          status: "warn",
          detail: "PasswordAuthentication yes",
        },
      }],
    });
  } finally {
    dispatchSpy.mockRestore();
  }
});

test("translates Anthropic native tool_use calls and preserves call ids across turns", async () => {
  const tools = broker().getToolDefinitions();
  const direct = recordingFetch(() =>
    anthropicToolResponse("fixture-call", "read_posture_detail", {
      criterionId: "ssh_hardening",
    }),
  );
  const directClient = createAiProviderClient(settings(), {
    anthropicApiKey: SECRETS.anthropicApiKey,
  }, { fetcher: direct.fetcher, cooldowns: memoryCooldownStore() })!;

  const directResult = await directClient.complete({ ...request(), tools });
  expect(directResult.calls).toEqual([POSTURE_CALL]);

  let toolTurnServed = false;
  const healthy = healthyVerdictJson();
  const { fetcher, requests } = recordingFetch(({ body }) => {
    const requestedTools = body.tools;
    if (Array.isArray(requestedTools) && requestedTools.length > 0) {
      if (!toolTurnServed) {
        toolTurnServed = true;
        return anthropicToolResponse("fixture-call", "read_posture_detail", {
          criterionId: "ssh_hardening",
        });
      }
      return anthropicResponse(healthy);
    }
    return anthropicResponse(healthy);
  });
  const client = createAiProviderClient(settings({ model: "claude-haiku-5-5" }), {
    anthropicApiKey: SECRETS.anthropicApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;

  const evidenceBroker = broker(postureEvidence());
  const dispatchSpy = spyOn(evidenceBroker, "dispatch");
  try {
    const result = await new AiAnalyst({ client }).investigate(
      "scan-fixture",
      evidenceBroker,
    );
    expect(result.status).toBe("ready");
    expect(result.trail.steps.some((step) =>
      step.tool === "read_posture_detail" && step.outcome === "ok")).toBe(true);
    expect(dispatchSpy).toHaveBeenCalledTimes(1);
    expect(dispatchSpy).toHaveBeenCalledWith(
      "read_posture_detail",
      POSTURE_CALL.arguments,
    );

    const messages = bodyMessages(requests[1]!.body);
    const blocks = messages.flatMap((entry) =>
      Array.isArray(entry.content) ? entry.content as Array<Record<string, any>> : []);
    const toolUse = blocks.find((block) => block.type === "tool_use");
    expect(toolUse).toBeDefined();
    expect(toolUse!.id).toBe("fixture-call");
    const toolResult = blocks.find((block) => block.type === "tool_result");
    expect(toolResult).toBeDefined();
    expect(toolResult!.tool_use_id).toBe("fixture-call");
    expect(JSON.parse(toolResult!.content as string)).toEqual({
      criterionId: "ssh_hardening",
      evidence: [{
        id: "ev-1",
        facts: {
          criterionId: "ssh_hardening",
          status: "warn",
          detail: "PasswordAuthentication yes",
        },
      }],
    });
    expect(requests).toHaveLength(3);
    expectToolFreeAnthropicHistory(requests[2]!.body);
  } finally {
    dispatchSpy.mockRestore();
  }
});

test("AiAnalyst falls back to OpenAI without investigation backoff", async () => {
  let openaiToolTurns = 0;
  const healthy = healthyVerdictJson();
  const { fetcher, requests } = recordingFetch(({ url, body }) => {
    if (hostOf(url) === "opencode.ai") {
      return Response.json(
        { error: { message: "fixture rate limit" } },
        { status: 429, headers: { "retry-after": "60" } },
      );
    }

    const requestedTools = body.tools;
    if (Array.isArray(requestedTools) && requestedTools.length > 0) {
      openaiToolTurns += 1;
      if (openaiToolTurns === 1) {
        return openaiToolResponse([POSTURE_CALL]);
      }
      return openaiResponse(healthy);
    }
    return openaiResponse(healthy);
  });

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;
  const analyst = new AiAnalyst({ client });

  const first = await analyst.investigate(
    "scan-fixture",
    broker(postureEvidence()),
  );
  expect(first.status).toBe("ready");

  const openaiCountAfterFirst = requests.filter((entry) =>
    hostOf(entry.url) === "api.openai.com"
  ).length;
  expect(openaiCountAfterFirst).toBeGreaterThanOrEqual(2);
  expect(requests.filter((entry) => hostOf(entry.url) === "opencode.ai"))
    .toHaveLength(1);

  const second = await analyst.investigate(
    "scan-fixture",
    broker(postureEvidence()),
  );
  expect(second.status).toBe("ready");

  const openaiCountAfterSecond = requests.filter((entry) =>
    hostOf(entry.url) === "api.openai.com"
  ).length;
  expect(requests.filter((entry) => hostOf(entry.url) === "opencode.ai"))
    .toHaveLength(1);
  expect(openaiCountAfterSecond).toBeGreaterThan(openaiCountAfterFirst);
});

test("AiAnalyst preserves evidence history when OpenAI falls back to Anthropic mid-investigation", async () => {
  let openaiTurns = 0;
  const { fetcher, requests } = recordingFetch(({ url }) => {
    if (hostOf(url) === "api.openai.com") {
      openaiTurns += 1;
      return openaiTurns === 1
        ? openaiToolResponse([POSTURE_CALL])
        : Response.json({ error: { message: "fixture rate limit" } }, {
          status: 429, headers: { "retry-after": "60" },
        });
    }
    return anthropicResponse(healthyVerdictJson());
  });
  const client = createAiProviderClient(settings(), {
    openaiApiKey: SECRETS.openaiApiKey,
    anthropicApiKey: SECRETS.anthropicApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;
  const result = await new AiAnalyst({ client }).investigate("scan-fixture", broker(postureEvidence()));

  expect(result.status).toBe("ready");
  expect(result.trail.steps).toContainEqual(expect.objectContaining({
    tool: "read_posture_detail", outcome: "ok", evidenceIds: ["ev-1"],
  }));
  expect(requests.map(({ url }) => hostOf(url))).toEqual([
    "api.openai.com", "api.openai.com", "api.anthropic.com", "api.anthropic.com",
  ]);
  const fallbackMessages = bodyMessages(requests[2]!.body);
  expect(fallbackMessages.find((entry) => entry.role === "assistant")?.content)
    .toContainEqual({
      type: "tool_use", id: POSTURE_CALL.id, name: POSTURE_CALL.name,
      input: { criterionId: "ssh_hardening" },
    });
  const resultBlock = fallbackMessages.filter((entry) => entry.role === "user")
    .flatMap((entry) => Array.isArray(entry.content) ? entry.content : [])
    .find((block) => block.type === "tool_result");
  expect(resultBlock?.tool_use_id).toBe(POSTURE_CALL.id);
  expect(JSON.parse(resultBlock.content)).toEqual({
    criterionId: "ssh_hardening",
    evidence: postureEvidence().map(({ id, facts }) => ({ id, facts })),
  });
  expectToolFreeAnthropicHistory(requests[3]!.body);
});

test("AiAnalyst remaps dotted/colon OpenAI tool call IDs for mid-investigation fallback to Anthropic", async () => {
  const anthropicToolIdPattern = /^[A-Za-z0-9_-]+$/;
  const dottedCall: ScriptedCall = {
    ...POSTURE_CALL,
    id: "call.openai:1",
  };
  let openaiTurns = 0;
  const { fetcher, requests } = recordingFetch(({ url, body }) => {
    if (hostOf(url) === "api.openai.com") {
      openaiTurns += 1;
      return openaiTurns === 1
        ? openaiToolResponse([dottedCall])
        : Response.json({ error: { message: "fixture rate limit" } }, {
          status: 429, headers: { "retry-after": "60" },
        });
    }
    const invalidBlock = anthropicToolBlocks(body).find((block) => {
      const id = block.type === "tool_use" ? block.id : block.tool_use_id;
      return typeof id !== "string" || !anthropicToolIdPattern.test(id);
    });
    if (invalidBlock) {
      return Response.json({
        type: "error",
        error: {
          type: "invalid_request_error",
          message: "Tool call id must match ^[a-zA-Z0-9_-]+$",
        },
      }, { status: 400 });
    }
    return anthropicResponse(healthyVerdictJson());
  });
  const client = createAiProviderClient(settings(), {
    openaiApiKey: SECRETS.openaiApiKey,
    anthropicApiKey: SECRETS.anthropicApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;

  const result = await new AiAnalyst({ client }).investigate(
    "scan-fixture",
    broker(postureEvidence()),
  );

  expect(result.status).toBe("ready");
  expect(requests.map(({ url }) => hostOf(url))).toEqual([
    "api.openai.com", "api.openai.com", "api.anthropic.com", "api.anthropic.com",
  ]);
  const fallbackBlocks = anthropicToolBlocks(requests[2]!.body);
  const toolUse = fallbackBlocks.find((block) => block.type === "tool_use");
  const toolResult = fallbackBlocks.find((block) => block.type === "tool_result");
  expect(toolUse).toEqual({
    type: "tool_use",
    id: "call-1",
    name: POSTURE_CALL.name,
    input: { criterionId: "ssh_hardening" },
  });
  expect(toolResult?.tool_use_id).toBe("call-1");
  expect(JSON.parse(toolResult!.content as string)).toEqual({
    criterionId: "ssh_hardening",
    evidence: postureEvidence().map(({ id, facts }) => ({ id, facts })),
  });
});

test("reserves final-turn budget for Kerf's structured output instruction", async () => {
  const evidence = Array.from({ length: 60 }, (_, index): Evidence => ({
    id: `fixture-${index}`,
    kind: "criterion",
    facts: { criterionId: "ssh_hardening", detail: "d".repeat(250) },
  }));
  const evidenceBroker = broker(evidence);
  const toolResult = await broker(evidence).dispatch(POSTURE_CALL.name, POSTURE_CALL.arguments);
  const calls = Array.from({ length: 6 }, (_, index) => ({ ...POSTURE_CALL, id: `call-${index}` }));
  let issueTools = false;
  const { fetcher, requests } = recordingFetch(({ body }) =>
    issueTools && Array.isArray(body.tools)
      ? openaiToolResponse(calls)
      : openaiResponse(healthyVerdictJson()),
  );
  const client = createAiProviderClient(settings(), { openaiApiKey: SECRETS.openaiApiKey }, {
    fetcher, cooldowns: memoryCooldownStore(),
  })!;
  const analyst = new AiAnalyst({ client });
  // Obtain the actual system prompt, then construct an input just below the
  // old final-turn limit with six real broker results and the same tool IDs.
  expect((await analyst.investigate("scan-fixture", broker())).status).toBe("ready");
  const system = bodyMessages(requests[0]!.body)[0]!;
  const initial = { role: "user", content: JSON.stringify({ padding: "" }) };
  const history = [
    { role: "assistant", content: null, tool_calls: calls.map((call) => ({
      id: call.id, type: "function", function: { name: call.name, arguments: call.arguments },
    })) },
    ...calls.map((call) => ({ role: "tool", tool_call_id: call.id, content: toolResult.content })),
  ];
  const padding = 36_000 - Buffer.byteLength(JSON.stringify([system, initial, ...history]), "utf8");
  expect(padding).toBeGreaterThan(0);
  expect(padding).toBeLessThan(20 * 1024);
  const initialSpy = spyOn(evidenceBroker, "buildInitialEvidencePayload")
    .mockReturnValue(JSON.stringify({ padding: "x".repeat(padding) }));
  issueTools = true;
  const requestStart = requests.length;
  try {
    expect((await analyst.investigate("scan-fixture", evidenceBroker)).status).toBe("ready");
    expect(requests.slice(requestStart)).toHaveLength(2);
    const finalMessages = bodyMessages(requests.at(-1)!.body);
    expect(finalMessages.at(-1)?.content).toBe('Return only valid JSON matching this schema: {"type":"object"}');
    expect(Math.ceil(Buffer.byteLength(JSON.stringify(finalMessages), "utf8") / 3)).toBeLessThanOrEqual(12_000);
  } finally {
    initialSpy.mockRestore();
  }
});

test("keeps escaped initial telemetry within the structured final-turn budget", async () => {
  const evidence = Array.from({ length: 100 }, (_, index): Evidence => ({
    id: `escaped-${index}`,
    kind: "criterion",
    facts: { criterionId: "ssh_hardening", detail: '"'.repeat(250) },
  }));
  const { fetcher, requests } = recordingFetch(() => openaiResponse(healthyVerdictJson()));
  const client = createAiProviderClient(settings(), { openaiApiKey: SECRETS.openaiApiKey }, {
    fetcher, cooldowns: memoryCooldownStore(),
  })!;
  expect((await new AiAnalyst({ client }).investigate("scan-fixture", broker(evidence))).status).toBe("ready");
  expect(requests).toHaveLength(1);
  const finalMessages = bodyMessages(requests[0]!.body);
  expect(Math.ceil(Buffer.byteLength(JSON.stringify(finalMessages), "utf8") / 3)).toBeLessThanOrEqual(12_000);
});

test("AiAnalyst recovers from a malformed final verdict without backoff", async () => {
  let finalTurn = 0;
  const healthy = healthyVerdictJson();
  const { fetcher, requests } = recordingFetch(({ body }) => {
    const requestedTools = body.tools;
    if (Array.isArray(requestedTools) && requestedTools.length > 0) {
      return openaiResponse(healthy);
    }
    finalTurn += 1;
    return finalTurn === 1
      ? openaiResponse("not valid JSON")
      : openaiResponse(healthy);
  });

  const client = createAiProviderClient(settings(), {
    openaiApiKey: SECRETS.openaiApiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;
  const analyst = new AiAnalyst({ client });

  const first = await analyst.investigate("scan-fixture", broker());
  expect(first.status).toBe("offline");
  expect(first.reason).toBe("invalid_response");
  const requestsAfterFailure = requests.length;

  const second = await analyst.investigate("scan-fixture", broker());
  expect(second.status).toBe("ready");
  expect(requests.length).toBeGreaterThan(requestsAfterFailure);
});

// ---------------------------------------------------------------------------
// Task 4 Step 4: compatible-mode concurrent session isolation
// ---------------------------------------------------------------------------

function compatibleSettings(
  ai: Partial<SecuritySettings["ai"]> = {},
): SecuritySettings {
  return settings({
    provider: "openai-compatible",
    baseURL: "https://compatible.example.test/v1",
    model: "fixture-model",
    ...ai,
  });
}

function compatibleRequest(scanId: string): AiTurnRequest {
  return {
    scanId,
    messages: [{ role: "user", content: `Assess ${scanId}.` }],
    tools: [],
    signal: new AbortController().signal,
  };
}

test("keeps concurrent compatible-mode session headers isolated", async () => {
  const { fetcher, requests } = recordingFetch(async ({ body }) => {
    const content = bodyMessages(body)
      .map((entry) => typeof entry.content === "string" ? entry.content : "")
      .join("\n");
    const delay = content.includes("scan-concurrent-a") ? 30 : 5;
    await new Promise((resolve) => setTimeout(resolve, delay));
    return openaiResponse();
  });

  const client = createAiProviderClient(compatibleSettings(), {
    aiKey: SECRETS.aiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;

  await Promise.all([
    client.complete(compatibleRequest("scan-concurrent-a")),
    client.complete(compatibleRequest("scan-concurrent-b")),
  ]);

  expect(requests).toHaveLength(2);
  const seen = new Set<string>();
  for (const entry of requests) {
    const content = bodyMessages(entry.body)
      .map((message) => typeof message.content === "string" ? message.content : "")
      .join("\n");
    const scanId = content.includes("scan-concurrent-a")
      ? "scan-concurrent-a"
      : "scan-concurrent-b";
    seen.add(scanId);
    expect(content).toContain(scanId);
    expect(entry.headers.get("x-opencode-session")).toBe(scanId);
  }
  expect(seen).toEqual(new Set(["scan-concurrent-a", "scan-concurrent-b"]));
});

test("omits the compatible-mode session header when disabled", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const client = createAiProviderClient(
    compatibleSettings({ sessionHeader: false }),
    { aiKey: SECRETS.aiKey },
    { fetcher, cooldowns: memoryCooldownStore() },
  )!;

  await Promise.all([
    client.complete(compatibleRequest("scan-concurrent-a")),
    client.complete(compatibleRequest("scan-concurrent-b")),
  ]);

  expect(requests).toHaveLength(2);
  for (const entry of requests) {
    expect(entry.headers.get("x-opencode-session")).toBeNull();
  }
});

test("never routes compatible mode to OpenAI or Anthropic", async () => {
  const { fetcher, requests } = recordingFetch(() => Response.json(
    { error: { message: "fixture unavailable" } },
    { status: 503 },
  ));
  const client = createAiProviderClient(compatibleSettings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  const error = await captureFailure(() => client.complete(request()));
  expect(error).toBeInstanceOf(AiProviderError);
  expect((error as AiProviderError).reason).toBe("provider_unavailable");
  expect(requests).toHaveLength(1);
  expect(hostOf(requests[0]!.url)).toBe("compatible.example.test");
});

// ---------------------------------------------------------------------------
// Task 4 Step 5: destination policy and error redaction
// ---------------------------------------------------------------------------

const policyCases: Array<[string, () => Response]> = [
  ["HTTP 302", () => new Response(null, {
    status: 302,
    headers: { location: "https://evil.example.test/v1" },
  })],
  ["HTTP 307", () => new Response(null, {
    status: 307,
    headers: { location: "https://evil.example.test/v1" },
  })],
  ["a redirected response with an empty final URL", () =>
    redirectedResponse("")],
  ["a redirected response with a cross-origin final URL", () =>
    redirectedResponse("https://evil.example.test/v1/chat/completions")],
  ["a redirected response with a credentialed final URL", () =>
    redirectedResponse(
      "https://user:pass@opencode.ai/inference/go/openai/v1/chat/completions",
    )],
];

for (const [label, respond] of policyCases) {
  test(`rejects ${label} from the primary provider without falling back`, async () => {
    const { fetcher, requests } = recordingFetch(() => respond());
    const client = createAiProviderClient(settings(), SECRETS, {
      fetcher,
      cooldowns: memoryCooldownStore(),
    })!;

    const error = await captureFailure(() => client.complete(request()));
    expect(error).toBeInstanceOf(AiProviderError);
    expect((error as AiProviderError).reason).toBe("provider_unavailable");
    expect(requests).toHaveLength(1);
    expect(hostOf(requests[0]!.url)).toBe("opencode.ai");
    expect(requests[0]!.init.redirect).toBe("error");
  });
}

const rejectedBaseUrls: Array<[string, string, RegExp]> = [
  ["ftp protocol", "ftp://custom.example.test/v1", /protocol must be http or https/],
  ["file protocol", "file:///etc/passwd", /protocol must be http or https/],
  [
    "embedded credentials",
    "https://user:pass@custom.example.test/v1",
    /embedded URL credentials are not permitted/,
  ],
  ["OpenCode Zen v1 endpoint", "https://opencode.ai/zen/v1", /OpenCode Zen endpoints are unsupported/],
  ["OpenCode Zen Go endpoint", "https://opencode.ai/zen/go/v1", /OpenCode Zen endpoints are unsupported/],
  [
    "public cleartext endpoint",
    "http://public.example.test/v1",
    /http is only permitted for local, private, or Tailscale endpoints/,
  ],
];

for (const [label, baseURL, pattern] of rejectedBaseUrls) {
  test(`rejects ${label} in loadSecurityConfig`, () => {
    expect(() =>
      loadSecurityConfig({
        env: {},
        fileConfig: {
          ai: {
            provider: "openai-compatible",
            baseURL,
            model: "fixture-model",
          },
        },
      }),
    ).toThrow(pattern);
  });
}

test("accepts a local cleartext compatible endpoint in loadSecurityConfig", async () => {
  const loaded = loadSecurityConfig({
    env: {},
    fileConfig: {
      ai: {
        provider: "openai-compatible",
        baseURL: "http://127.0.0.1:8080/v1",
        model: "fixture-model",
      },
    },
  });

  expect(loaded.settings.ai.provider).toBe("openai-compatible");
  expect(loaded.settings.ai.baseURL).toBe("http://127.0.0.1:8080/v1");

  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const client = createAiProviderClient(loaded.settings, {
    aiKey: SECRETS.aiKey,
  }, { fetcher, cooldowns: memoryCooldownStore() })!;

  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(requests).toHaveLength(1);
  expect(requests[0]!.url).toBe("http://127.0.0.1:8080/v1/chat/completions");
});

test("redacts every provider credential and raw body from errors", async () => {
  const cases: Array<{
    name: string;
    secrets: SecuritySecrets;
    host: string;
    marker: string;
  }> = [
    {
      name: "OpenCode Go",
      secrets: { aiKey: SECRETS.aiKey },
      host: "opencode.ai",
      marker: "RAW_GO_BODY_MARKER",
    },
    {
      name: "OpenAI",
      secrets: { openaiApiKey: SECRETS.openaiApiKey },
      host: "api.openai.com",
      marker: "RAW_OPENAI_BODY_MARKER",
    },
    {
      name: "Anthropic",
      secrets: { anthropicApiKey: SECRETS.anthropicApiKey },
      host: "api.anthropic.com",
      marker: "RAW_ANTHROPIC_BODY_MARKER",
    },
  ];

  for (const entry of cases) {
    const { fetcher, requests } = recordingFetch(() => Response.json({
      error: {
        message: [
          SECRETS.aiKey,
          SECRETS.openaiApiKey,
          SECRETS.anthropicApiKey,
          entry.marker,
        ].join(" "),
        authorization: `Bearer ${SECRETS.aiKey}`,
      },
    }, { status: 503 }));
    const client = createAiProviderClient(settings(), entry.secrets, {
      fetcher,
      cooldowns: memoryCooldownStore(),
    })!;

    const error = await captureFailure(() => client.complete(request()));
    expect(error).toBeInstanceOf(AiProviderError);
    expect((error as AiProviderError).reason).toBe("provider_unavailable");
    expect(requests).toHaveLength(1);
    expect(hostOf(requests[0]!.url)).toBe(entry.host);

    const surface = [
      (error as Error).message,
      (error as Error).stack ?? "",
      JSON.stringify(error),
    ].join("\n");
    for (const secret of [
      SECRETS.aiKey,
      SECRETS.openaiApiKey,
      SECRETS.anthropicApiKey,
      entry.marker,
    ]) {
      expect(surface).not.toContain(secret);
    }
    expect((error as { cause?: unknown }).cause).toBeUndefined();
    const providerError = error as AiProviderError;
    expect("response" in providerError).toBe(false);
    expect((providerError as { response?: unknown }).response).toBeUndefined();
    const ownKeys = Object.getOwnPropertyNames(providerError);
    expect(ownKeys).not.toContain("response");
    expect(ownKeys).not.toContain("body");
    expect(ownKeys).not.toContain("headers");
  }
});

// ---------------------------------------------------------------------------
// Task 4 Step 6: timeout and abort semantics
// ---------------------------------------------------------------------------

test("enforces a single provider turn deadline without a fallback request", async () => {
  const { fetcher, requests } = recordingFetch(({ init }) =>
    new Promise<Response>((_, reject) => {
      const signal = init.signal;

      const abort = () => {
        reject(new DOMException("Aborted", "AbortError"));
      };

      if (!signal) throw new Error("expected an abort signal");
      if (signal.aborted) abort();
      else signal.addEventListener("abort", abort, { once: true });
    }),
  );

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
    timeoutMs: 250,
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
  expect(elapsed).toBeGreaterThanOrEqual(200);
  expect(elapsed).toBeLessThan(2_000);
  expect(requests).toHaveLength(1);
}, 5_000);

test("pins the provider turn budget and investigation deadline, ignoring invalid timeout overrides", async () => {
  expect(PROVIDER_TIMEOUT_MS).toBe(45_000);
  expect(PROVIDER_MAX_TOKENS).toBe(4_096);
  expect(INVESTIGATION_DEADLINE_MS).toBe(
    (MAX_TOOL_ROUNDS + 1) * PROVIDER_TIMEOUT_MS + 10_000,
  );
  expect(INVESTIGATION_DEADLINE_MS).toBe(190_000);

  for (const timeoutMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    const { fetcher } = recordingFetch(async () => {
      await new Promise((resolve) => setTimeout(resolve, 40));
      return openaiResponse("{}");
    });

    const client = createAiProviderClient(settings(), SECRETS, {
      fetcher,
      cooldowns: memoryCooldownStore(),
      timeoutMs,
    })!;

    expect(await client.complete(request())).toEqual({
      content: "{}",
      calls: [],
    });
  }
}, 10_000);

test("aborts immediately on caller abort without a fallback request", async () => {
  const { fetcher, requests } = recordingFetch(({ init }) =>
    new Promise<Response>((_, reject) => {
      const signal = init.signal;

      const abort = () => {
        reject(new DOMException("Aborted", "AbortError"));
      };

      if (!signal) throw new Error("expected an abort signal");
      if (signal.aborted) abort();
      else signal.addEventListener("abort", abort, { once: true });
    }),
  );

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  const controller = new AbortController();
  const started = performance.now();
  const pending = client.complete({
    ...request(),
    signal: controller.signal,
  }).then(
    () => undefined,
    (error: unknown) => error,
  );

  await waitForRequestCount(requests, 1);
  controller.abort();

  const error = await pending;
  const elapsed = performance.now() - started;

  expect(error).toBeInstanceOf(AiProviderError);
  expect((error as AiProviderError).reason).toBe("timeout");
  expect(elapsed).toBeLessThan(1_000);
  expect(requests).toHaveLength(1);
});

// ---------------------------------------------------------------------------
// Task 4 Step 7: persistent cooldowns across routers and processes
// ---------------------------------------------------------------------------

test("shares active cooldowns between independent router instances", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-kerf-cooldowns-"));

  try {
    const path = join(dir, "cooldowns.json");

    const first = recordingFetch(({ url }) =>
      hostOf(url) === "opencode.ai"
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
    const cooldown = persisted.find((entry) =>
      entry.provider === "opencode-go");
    expect(cooldown).toBeDefined();
    expect(cooldown!.until).toBeGreaterThan(Date.now());

    const second = recordingFetch(() => openaiResponse());
    const secondClient = createAiProviderClient(settings(), SECRETS, {
      fetcher: second.fetcher,
      cooldowns: fileCooldownStore({ path }),
    })!;

    await secondClient.complete(request());

    expect(second.requests.map(({ url }) => hostOf(url)))
      .toEqual(["api.openai.com"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 20_000);

test("isolates persistent cooldowns between distinct compatible endpoints", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-compatible-cooldowns-"));
  try {
    const path = join(dir, "cooldowns.json");
    const first = recordingFetch(() => Response.json({ error: { message: "fixture quota" } }, {
      status: 429, headers: { "retry-after": "120" },
    }));
    const firstClient = createAiProviderClient(compatibleSettings({
      baseURL: "https://endpoint-a.example.test/v1/",
    }), SECRETS, { fetcher: first.fetcher, cooldowns: fileCooldownStore({ path }) })!;
    expect(await captureFailure(() => firstClient.complete(request())))
      .toMatchObject({ reason: "rate_limited" });
    const persisted = await fileCooldownStore({ path }).list();
    expect(persisted).toHaveLength(1);
    const scopeHash = createHash("sha256").update("https://endpoint-a.example.test/v1").digest("hex").slice(0, 16);
    expect(persisted[0]!.key).toBe(`openai-compatible:${scopeHash}`);

    let unavailable = false;
    const second = recordingFetch(() => unavailable
      ? Response.json({ error: { message: "fixture unavailable" } }, { status: 503 })
      : openaiResponse());
    const secondClient = createAiProviderClient(compatibleSettings({
      baseURL: "https://endpoint-b.example.test/v1",
    }), SECRETS, { fetcher: second.fetcher, cooldowns: fileCooldownStore({ path }) })!;
    expect(await secondClient.complete(request())).toEqual({ content: "{}", calls: [] });
    expect(second.requests.map(({ url }) => hostOf(url))).toEqual(["endpoint-b.example.test"]);

    // A different spelling of the same endpoint still observes its cooldown.
    const same = createAiProviderClient(compatibleSettings({
      baseURL: "https://endpoint-a.example.test/v1",
    }), SECRETS, { fetcher: first.fetcher, cooldowns: fileCooldownStore({ path }) })!;
    expect(await captureFailure(() => same.complete(request())))
      .toMatchObject({ reason: "rate_limited" });
    expect(first.requests).toHaveLength(1);

    // A's cooldown must not change the classification of B's failure.
    unavailable = true;
    expect(await captureFailure(() => secondClient.complete(request())))
      .toMatchObject({ reason: "provider_unavailable" });
    expect(await captureFailure(() => secondClient.complete(request())))
      .toMatchObject({ reason: "provider_unavailable" });
    expect(second.requests).toHaveLength(2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("isolates persistent cooldowns between query-routed compatible endpoints without storing raw queries", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-compatible-query-cooldowns-"));
  try {
    const path = join(dir, "cooldowns.json");
    const endpoint = "https://compatible.example.test/v1";
    const { fetcher, requests } = recordingFetch(({ url }) => new URL(url).searchParams.get("route") === "a"
      ? Response.json({ error: { message: "fixture quota" } }, { status: 429, headers: { "retry-after": "120" } })
      : openaiResponse());
    const first = createAiProviderClient(compatibleSettings({ baseURL: `${endpoint}?route=a` }), SECRETS, {
      fetcher, cooldowns: fileCooldownStore({ path }),
    })!;
    expect(await captureFailure(() => first.complete(request()))).toMatchObject({ reason: "rate_limited" });

    const second = createAiProviderClient(compatibleSettings({ baseURL: `${endpoint}?route=b` }), SECRETS, {
      fetcher, cooldowns: fileCooldownStore({ path }),
    })!;
    expect(await second.complete(request())).toEqual({ content: "{}", calls: [] });
    const persisted = await fileCooldownStore({ path }).list();
    expect(persisted).toHaveLength(1);
    const scopeHash = createHash("sha256").update(`${endpoint}?route=a`).digest("hex").slice(0, 16);
    expect(persisted[0]!.key).toBe(`openai-compatible:${scopeHash}`);
    expect(persisted[0]!.key).not.toContain("route=a");
    expect(await captureFailure(() => first.complete(request()))).toMatchObject({ reason: "rate_limited" });
    expect(requests.map(({ url }) => new URL(url).searchParams.get("route"))).toEqual(["a", "b"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

const CROSS_PROCESS_CHILD_SOURCE = `
import { fileCooldownStore } from "@pelen/kit/ai/fs";
import { loadSecurityConfig } from "./src/security/config";
import { createAiProviderClient } from "./src/security/ai-analyst";

const path = process.argv.at(-1);
const requests = [];

const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });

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

test("observes a persisted cooldown from a separate Bun process", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-kerf-process-"));
  let child: ReturnType<typeof Bun.spawn> | undefined;
  let killTimer: ReturnType<typeof setTimeout> | undefined;

  try {
    const path = join(dir, "cooldowns.json");

    const parent = recordingFetch(({ url }) =>
      hostOf(url) === "opencode.ai"
        ? Response.json(
          { error: { message: "fixture quota" } },
          { status: 429, headers: { "retry-after": "120" } },
        )
        : openaiResponse(),
    );
    const parentClient = createAiProviderClient(settings(), SECRETS, {
      fetcher: parent.fetcher,
      cooldowns: fileCooldownStore({ path }),
    })!;
    await parentClient.complete(request());

    const persisted = await fileCooldownStore({ path }).list();
    const cooldown = persisted.find((entry) =>
      entry.provider === "opencode-go");
    expect(cooldown).toBeDefined();
    expect(cooldown!.until).toBeGreaterThan(Date.now());

    const root = join(import.meta.dir, "../..");
    child = Bun.spawn(
      [process.execPath, "-e", CROSS_PROCESS_CHILD_SOURCE, path],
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
    killTimer = setTimeout(() => {
      try {
        child?.kill();
      } catch {
        // The child may already have exited.
      }
    }, 20_000);

    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(child.stdout as ReadableStream<Uint8Array>).text(),
      new Response(child.stderr as ReadableStream<Uint8Array>).text(),
      child.exited,
    ]);

    expect(exitCode).toBe(0);
    expect(stderr).toBe("");
    expect(JSON.parse(stdout)).toEqual({
      requests: ["api.openai.com"],
      response: { content: "{}", calls: [] },
    });
  } finally {
    if (killTimer) clearTimeout(killTimer);
    if (child && child.exitCode === null) {
      try {
        child.kill();
      } catch {
        // The child may already have exited.
      }
      await child.exited.catch(() => {});
    }
    rmSync(dir, { recursive: true, force: true });
  }
}, 30_000);

const earliestCooldownCases: Array<{
  name: string;
  retryAfterByHost: Record<string, string>;
}> = [
  {
    name: "first provider has the shortest cooldown",
    retryAfterByHost: {
      "opencode.ai": "60",
      "api.openai.com": "120",
      "api.anthropic.com": "120",
    },
  },
  {
    name: "second provider has the shortest cooldown",
    retryAfterByHost: {
      "opencode.ai": "120",
      "api.openai.com": "60",
      "api.anthropic.com": "120",
    },
  },
];

for (const entry of earliestCooldownCases) {
  test(`maps the earliest exhausted-route cooldown when ${entry.name}`, async () => {
    const { fetcher, requests } = recordingFetch(({ url }) => Response.json(
      { error: { message: "fixture quota exhausted" } },
      {
        status: 429,
        headers: {
          "retry-after": entry.retryAfterByHost[hostOf(url)] ?? "120",
        },
      },
    ));
    const client = createAiProviderClient(settings(), SECRETS, {
      fetcher,
      cooldowns: memoryCooldownStore(),
    })!;

    const start = Date.now();
    const error = await captureFailure(() => client.complete(request()));

    expect(error).toBeInstanceOf(AiProviderError);
    const providerError = error as AiProviderError;
    expect(providerError.reason).toBe("rate_limited");
    expect(providerError.retryAfter?.kind).toBe("date");
    if (providerError.retryAfter?.kind !== "date") {
      throw new Error("Expected a date retry hint");
    }
    expect(providerError.retryAfter.epochMs).toBeGreaterThanOrEqual(
      start + 60_000,
    );
    expect(providerError.retryAfter.epochMs).toBeLessThanOrEqual(
      Date.now() + 60_000,
    );
    expect(providerError.retryAfter.epochMs).toBeLessThan(start + 90_000);
    expect(requests.map((item) => hostOf(item.url))).toEqual([
      "opencode.ai",
      "api.openai.com",
      "api.anthropic.com",
    ]);
  });
}

test("skips cooled providers for a freshly recreated router", async () => {
  const cooldowns = memoryCooldownStore();
  const first = recordingFetch(({ url }) => Response.json(
    { error: { message: "fixture quota exhausted" } },
    {
      status: 429,
      headers: {
        "retry-after": hostOf(url) === "opencode.ai" ? "60" : "120",
      },
    },
  ));
  const firstClient = createAiProviderClient(settings(), SECRETS, {
    fetcher: first.fetcher,
    cooldowns,
  })!;
  const firstError = await captureFailure(() => firstClient.complete(request()));
  expect((firstError as AiProviderError).reason).toBe("rate_limited");

  const second = recordingFetch(() => openaiResponse());
  const secondClient = createAiProviderClient(settings(), SECRETS, {
    fetcher: second.fetcher,
    cooldowns,
  })!;
  const secondError = await captureFailure(() =>
    secondClient.complete(request()));

  expect(second.requests).toHaveLength(0);
  expect(secondError).toBeInstanceOf(AiProviderError);
  const providerError = secondError as AiProviderError;
  expect(providerError.reason).toBe("rate_limited");
  expect(providerError.retryAfter?.kind).toBe("date");
});

test("classifies an HTTP-5xx-only cooldown as provider_unavailable", async () => {
  const cooldowns = memoryCooldownStore();
  const first = recordingFetch(() => Response.json(
    { error: { message: "fixture unavailable" } },
    { status: 503 },
  ));
  const firstClient = createAiProviderClient(settings(), SECRETS, {
    fetcher: first.fetcher,
    cooldowns,
  })!;
  const firstError = await captureFailure(() => firstClient.complete(request()));
  expect((firstError as AiProviderError).reason).toBe("provider_unavailable");

  const second = recordingFetch(() => openaiResponse());
  const secondClient = createAiProviderClient(settings(), SECRETS, {
    fetcher: second.fetcher,
    cooldowns,
  })!;
  const secondError = await captureFailure(() =>
    secondClient.complete(request()));

  expect(second.requests).toHaveLength(0);
  expect(secondError).toBeInstanceOf(AiProviderError);
  expect((secondError as AiProviderError).reason).toBe("provider_unavailable");
});

// ---------------------------------------------------------------------------
// LM Studio provider and quick-picks
// ---------------------------------------------------------------------------

test("buildSecurityQuickPicks includes LM Studio only when configured in kerf mode", () => {
  const withoutLm = buildSecurityQuickPicks(settings(), new Set(["opencode-go"]));
  expect(withoutLm.some((pick) => pick.provider === "lmstudio")).toBe(false);

  const defaultModelPicks = buildSecurityQuickPicks(
    settings({ lmstudioBaseURL: "http://127.0.0.1:1234/v1", lmstudioModel: "   " }),
    new Set(["lmstudio"]),
  );
  expect(defaultModelPicks).toEqual([
    {
      id: "lmstudio-local",
      label: DEFAULT_LMSTUDIO_MODEL,
      description: "Local · LM Studio",
      provider: "lmstudio",
      model: DEFAULT_LMSTUDIO_MODEL,
    },
  ]);

  const customModelPicks = buildSecurityQuickPicks(
    settings({
      lmstudioBaseURL: "http://127.0.0.1:1234/v1",
      lmstudioModel: "llama-3.3-70b-instruct",
    }),
    new Set(["opencode-go", "lmstudio"]),
  );
  expect(customModelPicks.at(-1)).toEqual({
    id: "lmstudio-local",
    label: "llama-3.3-70b-instruct",
    description: "Local · LM Studio",
    provider: "lmstudio",
    model: "llama-3.3-70b-instruct",
  });

  const compatPicks = buildSecurityQuickPicks(
    settings({
      provider: "openai-compatible",
      baseURL: "https://custom.example.test/v1",
      lmstudioBaseURL: "http://127.0.0.1:1234/v1",
    }),
    new Set(["openai-compatible", "lmstudio"]),
  );
  expect(compatPicks.some((pick) => pick.provider === "lmstudio")).toBe(false);
});

test("routes directly to LM Studio when only LMSTUDIO_BASE_URL is configured", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const { settings: loadedSettings, secrets } = loadSecurityConfig({
    env: {
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
    },
    fileConfig: {},
  });

  const bundle = createSecurityAiRouter(loadedSettings, secrets, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  });
  expect(bundle.hasConfiguredProvider).toBe(true);
  expect([...bundle.configuredProviderIds]).toEqual(["lmstudio"]);
  expect(bundle.providers.map((provider) => provider.id)).toEqual([
    "opencode-go",
    "openai",
    "anthropic",
    "gemini",
    "lmstudio",
  ]);
  expect(bundle.quickPicks).toEqual([
    {
      id: "lmstudio-local",
      label: DEFAULT_LMSTUDIO_MODEL,
      description: "Local · LM Studio",
      provider: "lmstudio",
      model: DEFAULT_LMSTUDIO_MODEL,
    },
  ]);

  const client = createAiProviderClient(loadedSettings, secrets, { router: bundle });
  expect(client).toBeDefined();
  expect(await client!.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });

  expect(requests).toHaveLength(1);
  expect(requests[0]!.url).toBe("http://127.0.0.1:1234/v1/chat/completions");
  expect(requests[0]!.body.model).toBe(DEFAULT_LMSTUDIO_MODEL);
  expect(requests[0]!.headers.get("user-agent")).toBe("basho-security-analyst/1.0");
  expect(requests[0]!.headers.get("x-opencode-session")).toBeNull();
  expect(requests[0]!.init.redirect).toBe("error");
});

test("forwards LMSTUDIO_API_KEY and custom LMSTUDIO_MODEL to LM Studio", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse());
  const { settings: loadedSettings, secrets } = loadSecurityConfig({
    env: {
      LMSTUDIO_URL: "http://flux:1234/",
      LMSTUDIO_MODEL: "qwen3-coder-30b",
      LMSTUDIO_API_KEY: "lm-fixture-secret",
    },
    fileConfig: {},
  });

  const client = createAiProviderClient(loadedSettings, secrets, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;
  expect(await client.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });

  expect(requests).toHaveLength(1);
  expect(requests[0]!.url).toBe("http://flux:1234/v1/chat/completions");
  expect(requests[0]!.body.model).toBe("qwen3-coder-30b");
  expect(requests[0]!.headers.get("authorization")).toBe("Bearer lm-fixture-secret");
});

test("falls back from OpenCode Go to LM Studio when cloud providers fail", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) =>
    hostOf(url) === "opencode.ai"
      ? Response.json(
          { error: { message: "fixture rate limit" } },
          { status: 429, headers: { "retry-after": "60" } },
        )
      : openaiResponse('{"local":true}'),
  );
  const { settings: loadedSettings, secrets } = loadSecurityConfig({
    env: {
      OPENCODE_API_KEY: SECRETS.aiKey,
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234/v1",
    },
    fileConfig: {},
  });

  const client = createAiProviderClient(loadedSettings, secrets, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;
  expect(await client.complete(request())).toEqual({
    content: '{"local":true}',
    calls: [],
  });

  expect(requests.map((entry) => entry.url)).toEqual([
    "https://opencode.ai/inference/go/openai/v1/chat/completions",
    "http://127.0.0.1:1234/v1/chat/completions",
  ]);
  expect(requests[1]!.body.model).toBe(DEFAULT_LMSTUDIO_MODEL);
});

test("resolves BASHO_AI_MODEL to LM Studio by bare model or provider prefix while keeping fallback", async () => {
  const bare = loadSecurityConfig({
    env: {
      OPENCODE_API_KEY: SECRETS.aiKey,
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      LMSTUDIO_MODEL: "qwen4-35b-a3b",
      BASHO_AI_MODEL: "qwen4-35b-a3b",
    },
    fileConfig: {},
  });
  const bareFetch = recordingFetch(({ url }) =>
    hostOf(url) === "127.0.0.1"
      ? Response.json({ error: { message: "local busy" } }, { status: 503 })
      : openaiResponse('{"fallback":"go"}'),
  );
  const bareBundle = createSecurityAiRouter(bare.settings, bare.secrets, {
    fetcher: bareFetch.fetcher,
    cooldowns: memoryCooldownStore(),
  });
  expect(bareBundle.defaultRoute).toEqual({
    provider: "lmstudio",
    model: "qwen4-35b-a3b",
  });
  const bareClient = createAiProviderClient(bare.settings, bare.secrets, {
    router: bareBundle,
  })!;
  expect(await bareClient.complete(request())).toEqual({
    content: '{"fallback":"go"}',
    calls: [],
  });
  expect(bareFetch.requests.map((entry) => hostOf(entry.url))).toEqual([
    "127.0.0.1",
    "opencode.ai",
  ]);

  const prefixed = loadSecurityConfig({
    env: {
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      BASHO_AI_MODEL: "lmstudio/custom-local-model",
    },
    fileConfig: {},
  });
  const prefixedFetch = recordingFetch(() => openaiResponse());
  const prefixedBundle = createSecurityAiRouter(prefixed.settings, prefixed.secrets, {
    fetcher: prefixedFetch.fetcher,
    cooldowns: memoryCooldownStore(),
  });
  expect(prefixedBundle.defaultRoute).toEqual({
    provider: "lmstudio",
    model: "custom-local-model",
  });
  const prefixedClient = createAiProviderClient(prefixed.settings, prefixed.secrets, {
    router: prefixedBundle,
  })!;
  expect(await prefixedClient.complete(request())).toEqual({
    content: "{}",
    calls: [],
  });
  expect(prefixedFetch.requests[0]!.body.model).toBe("custom-local-model");
});

test("enforces safe-fetcher redirect and origin policies for LM Studio and skips it in openai-compatible mode", async () => {
  expect(() =>
    createSecurityAiRouter(
      settings({ lmstudioBaseURL: "http://public.example.com:1234/v1" }),
      {},
      { cooldowns: memoryCooldownStore() },
    ),
  ).toThrow();

  const redirectFetch = recordingFetch(() =>
    redirectedResponse("http://127.0.0.1:9999/v1/chat/completions"),
  );
  const client = createAiProviderClient(
    settings({ lmstudioBaseURL: "http://127.0.0.1:1234/v1" }),
    {},
    { fetcher: redirectFetch.fetcher, cooldowns: memoryCooldownStore() },
  )!;
  const err = await captureFailure(() => client.complete(request()));
  expect(err).toBeInstanceOf(AiProviderError);
  expect((err as AiProviderError).reason).toBe("provider_unavailable");

  const compatBundle = createSecurityAiRouter(
    settings({
      provider: "openai-compatible",
      baseURL: "https://custom.example.test/v1",
      lmstudioBaseURL: "http://127.0.0.1:1234/v1",
    }),
    { aiKey: "compat-key" },
    { cooldowns: memoryCooldownStore() },
  );
  expect(compatBundle.providers.map((provider) => provider.id)).toEqual([
    "openai-compatible",
  ]);
  expect(compatBundle.configuredProviderIds.has("lmstudio")).toBe(false);
});

test("discovers live models from LM Studio /v1/models endpoint", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) => {
    if (url === "http://127.0.0.1:1234/v1/models") {
      return Response.json({
        object: "list",
        data: [
          { id: "qwen4-35b-a3b" },
          { id: "gemma-3-27b-it" },
        ],
      });
    }
    return Response.json({ error: "unexpected" }, { status: 404 });
  });
  const { settings: loadedSettings, secrets } = loadSecurityConfig({
    env: { LMSTUDIO_BASE_URL: "http://127.0.0.1:1234" },
    fileConfig: {},
  });
  const bundle = createSecurityAiRouter(loadedSettings, secrets, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  });

  const discovery = await bundle.router.modelSettings!.listProviderModels("lmstudio", {
    refresh: true,
  });
  expect(requests.map((entry) => entry.url).sort()).toEqual([
    "http://127.0.0.1:1234/api/v1/models",
    "http://127.0.0.1:1234/v1/models",
  ]);
  expect(discovery.models.map((model) => model.id)).toEqual([
    "qwen4-35b-a3b",
    "gemma-3-27b-it",
  ]);
});

test("resolves LM Studio publisher/model IDs containing slashes via bare and prefixed BASHO_AI_MODEL", async () => {
  const bare = loadSecurityConfig({
    env: {
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      LMSTUDIO_MODEL: "qwen/qwen3-32b",
      BASHO_AI_MODEL: "qwen/qwen3-32b",
    },
    fileConfig: {},
  });
  const bareFetch = recordingFetch(() => openaiResponse('{"ok":true}'));
  const bareBundle = createSecurityAiRouter(bare.settings, bare.secrets, {
    fetcher: bareFetch.fetcher,
    cooldowns: memoryCooldownStore(),
  });
  expect(bareBundle.defaultRoute).toEqual({
    provider: "lmstudio",
    model: "qwen/qwen3-32b",
  });
  const bareClient = createAiProviderClient(bare.settings, bare.secrets, {
    router: bareBundle,
  })!;
  expect(await bareClient.complete(request())).toEqual({
    content: '{"ok":true}',
    calls: [],
  });
  expect(bareFetch.requests).toHaveLength(1);
  expect(bareFetch.requests[0]!.url).toBe("http://127.0.0.1:1234/v1/chat/completions");
  expect(bareFetch.requests[0]!.body.model).toBe("qwen/qwen3-32b");

  const prefixed = loadSecurityConfig({
    env: {
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      LMSTUDIO_MODEL: "qwen/qwen3-32b",
      BASHO_AI_MODEL: "lmstudio/qwen/qwen3-32b",
    },
    fileConfig: {},
  });
  const prefixedFetch = recordingFetch(() => openaiResponse('{"prefixed":true}'));
  const prefixedBundle = createSecurityAiRouter(prefixed.settings, prefixed.secrets, {
    fetcher: prefixedFetch.fetcher,
    cooldowns: memoryCooldownStore(),
  });
  expect(prefixedBundle.defaultRoute).toEqual({
    provider: "lmstudio",
    model: "qwen/qwen3-32b",
  });
  const prefixedClient = createAiProviderClient(prefixed.settings, prefixed.secrets, {
    router: prefixedBundle,
  })!;
  expect(await prefixedClient.complete(request())).toEqual({
    content: '{"prefixed":true}',
    calls: [],
  });
  expect(prefixedFetch.requests[0]!.body.model).toBe("qwen/qwen3-32b");

  const unknown = loadSecurityConfig({
    env: {
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      LMSTUDIO_MODEL: "qwen/qwen3-32b",
      BASHO_AI_MODEL: "bogus/qwen3-32b",
    },
    fileConfig: {},
  });
  const unknownFetch = recordingFetch(() => openaiResponse());
  const unknownClient = createAiProviderClient(unknown.settings, unknown.secrets, {
    fetcher: unknownFetch.fetcher,
    cooldowns: memoryCooldownStore(),
  })!;
  const err = await captureFailure(() => unknownClient.complete(request()));
  expect(err).toBeInstanceOf(AiProviderError);
  expect((err as AiProviderError).reason).toBe("provider_unavailable");
  expect(unknownFetch.requests).toHaveLength(0);
});

test("resolves colliding bare BASHO_AI_MODEL cleanly when LM Studio shares a cloud seed model ID", async () => {
  // LM Studio only (opencode-go unconfigured): bare model matching a Go seed ID routes to LM Studio.
  const lmOnly = loadSecurityConfig({
    env: {
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      LMSTUDIO_MODEL: "deepseek-v4.1-flash",
      BASHO_AI_MODEL: "deepseek-v4.1-flash",
    },
    fileConfig: {},
  });
  const lmOnlyFetch = recordingFetch(() => openaiResponse('{"where":"local"}'));
  const lmOnlyBundle = createSecurityAiRouter(lmOnly.settings, lmOnly.secrets, {
    fetcher: lmOnlyFetch.fetcher,
    cooldowns: memoryCooldownStore(),
  });
  expect(lmOnlyBundle.defaultRoute).toEqual({
    provider: "lmstudio",
    model: "deepseek-v4.1-flash",
  });
  const lmOnlyClient = createAiProviderClient(lmOnly.settings, lmOnly.secrets, {
    router: lmOnlyBundle,
  })!;
  expect(await lmOnlyClient.complete(request())).toEqual({
    content: '{"where":"local"}',
    calls: [],
  });
  expect(lmOnlyFetch.requests.map((entry) => hostOf(entry.url))).toEqual(["127.0.0.1"]);

  // Both opencode-go and LM Studio configured: bare model keeps routing to opencode-go.
  const bothBare = loadSecurityConfig({
    env: {
      OPENCODE_API_KEY: SECRETS.aiKey,
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      LMSTUDIO_MODEL: "deepseek-v4.1-flash",
      BASHO_AI_MODEL: "deepseek-v4.1-flash",
    },
    fileConfig: {},
  });
  const bothBareFetch = recordingFetch(() => openaiResponse('{"where":"cloud"}'));
  const bothBareBundle = createSecurityAiRouter(bothBare.settings, bothBare.secrets, {
    fetcher: bothBareFetch.fetcher,
    cooldowns: memoryCooldownStore(),
  });
  expect(bothBareBundle.defaultRoute).toEqual({
    provider: "opencode-go",
    model: "deepseek-v4.1-flash",
  });
  const bothBareClient = createAiProviderClient(bothBare.settings, bothBare.secrets, {
    router: bothBareBundle,
  })!;
  expect(await bothBareClient.complete(request())).toEqual({
    content: '{"where":"cloud"}',
    calls: [],
  });
  expect(bothBareFetch.requests.map((entry) => hostOf(entry.url))).toEqual(["opencode.ai"]);

  // Explicit lmstudio/ prefix targets LM Studio even when opencode-go is also configured.
  const bothPrefixed = loadSecurityConfig({
    env: {
      OPENCODE_API_KEY: SECRETS.aiKey,
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      LMSTUDIO_MODEL: "deepseek-v4.1-flash",
      BASHO_AI_MODEL: "lmstudio/deepseek-v4.1-flash",
    },
    fileConfig: {},
  });
  const bothPrefixedFetch = recordingFetch(() => openaiResponse('{"where":"local-explicit"}'));
  const bothPrefixedBundle = createSecurityAiRouter(bothPrefixed.settings, bothPrefixed.secrets, {
    fetcher: bothPrefixedFetch.fetcher,
    cooldowns: memoryCooldownStore(),
  });
  expect(bothPrefixedBundle.defaultRoute).toEqual({
    provider: "lmstudio",
    model: "deepseek-v4.1-flash",
  });
  const bothPrefixedClient = createAiProviderClient(bothPrefixed.settings, bothPrefixed.secrets, {
    router: bothPrefixedBundle,
  })!;
  expect(await bothPrefixedClient.complete(request())).toEqual({
    content: '{"where":"local-explicit"}',
    calls: [],
  });
  expect(bothPrefixedFetch.requests.map((entry) => hostOf(entry.url))).toEqual(["127.0.0.1"]);
});

test("ignores stale dynamic lmstudio override and falls back to configured cloud providers", async () => {
  const { fetcher, requests } = recordingFetch(() => openaiResponse('{"recovered":true}'));
  const client = createAiProviderClient(settings(), { aiKey: SECRETS.aiKey, openaiApiKey: SECRETS.openaiApiKey }, {
    fetcher,
    cooldowns: memoryCooldownStore(),
    resolveRouting: () => ({
      override: { provider: "lmstudio", model: "qwen4-35b-a3b" },
      ladder: [{ provider: "openai", model: "gpt-6.2-sol" }],
    }),
  })!;

  expect(await client.complete(request())).toEqual({
    content: '{"recovered":true}',
    calls: [],
  });
  expect(requests).toHaveLength(1);
  expect(hostOf(requests[0]!.url)).toBe("api.openai.com");
  expect(requests[0]!.body.model).toBe("gpt-6.2-sol");

  // When both override and ladder reference unregistered lmstudio, falls back to deployment ladder.
  const deploymentFetch = recordingFetch(() => openaiResponse('{"deployment":true}'));
  const deploymentClient = createAiProviderClient(settings(), { aiKey: SECRETS.aiKey }, {
    fetcher: deploymentFetch.fetcher,
    cooldowns: memoryCooldownStore(),
    resolveRouting: () => ({
      override: { provider: "lmstudio", model: "qwen4-35b-a3b" },
      ladder: [{ provider: "lmstudio", model: "qwen4-35b-a3b" }],
    }),
  })!;

  expect(await deploymentClient.complete(request())).toEqual({
    content: '{"deployment":true}',
    calls: [],
  });
  expect(deploymentFetch.requests).toHaveLength(1);
  expect(hostOf(deploymentFetch.requests[0]!.url)).toBe("opencode.ai");
});

function geminiResponse(text = "{}"): Response {
  return Response.json({
    candidates: [
      {
        content: {
          role: "model",
          parts: [{ text }],
        },
        finishReason: "STOP",
      },
    ],
  });
}

test("routes directly to Google Gemini with gemini-3.8-flash default via GEMINI_API_KEY and GOOGLE_API_KEY fallback", async () => {
  for (const [envKey, keyValue] of [
    ["GEMINI_API_KEY", "fixture-gemini-key"],
    ["GOOGLE_API_KEY", "fixture-google-fallback-key"],
  ] as const) {
    const { fetcher, requests } = recordingFetch(() => geminiResponse('{"verdict":"ok"}'));
    const { settings: loadedSettings, secrets } = loadSecurityConfig({
      env: { [envKey]: keyValue },
      fileConfig: {},
    });

    const bundle = createSecurityAiRouter(loadedSettings, secrets, {
      fetcher,
      cooldowns: memoryCooldownStore(),
    });
    expect(bundle.hasConfiguredProvider).toBe(true);
    expect([...bundle.configuredProviderIds]).toEqual(["gemini"]);
    expect(bundle.providers.map((provider) => provider.id)).toEqual([
      "opencode-go",
      "openai",
      "anthropic",
      "gemini",
    ]);
    expect(bundle.quickPicks.map((pick) => `${pick.provider}/${pick.model}`)).toEqual([
      `gemini/${DEFAULT_GEMINI_MODEL}`,
      "gemini/gemini-4-hydrogen",
      "gemini/gemini-4-carbon",
    ]);

    const client = createAiProviderClient(loadedSettings, secrets, { router: bundle });
    expect(client).toBeDefined();
    expect(await client!.complete(request())).toEqual({
      content: '{"verdict":"ok"}',
      calls: [],
    });

    expect(requests).toHaveLength(1);
    expect(requests[0]!.url).toBe(
      `https://generativelanguage.googleapis.com/v1beta/models/${DEFAULT_GEMINI_MODEL}:generateContent`,
    );
    expect(requests[0]!.headers.get("x-goog-api-key")).toBe(keyValue);
    expect(requests[0]!.headers.get("user-agent")).toBe("basho-security-analyst/1.0");
    expect(requests[0]!.init.redirect).toBe("error");
  }
});

test("supports explicit Gemini model selection and fallback from earlier providers", async () => {
  const explicitFetch = recordingFetch(() => geminiResponse('{"selected":"carbon"}'));
  const explicitClient = createAiProviderClient(
    settings({ model: "gemini/gemini-4-carbon" }),
    { geminiApiKey: "fixture-gemini-key" },
    { fetcher: explicitFetch.fetcher, cooldowns: memoryCooldownStore() },
  )!;
  expect(await explicitClient.complete(request())).toEqual({
    content: '{"selected":"carbon"}',
    calls: [],
  });
  expect(explicitFetch.requests).toHaveLength(1);
  expect(explicitFetch.requests[0]!.url).toBe(
    "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-carbon:generateContent",
  );

  const bareFetch = recordingFetch(() => geminiResponse('{"selected":"hydrogen"}'));
  const bareClient = createAiProviderClient(
    settings({ model: "gemini-4-hydrogen" }),
    { aiKey: SECRETS.aiKey, geminiApiKey: "fixture-gemini-key" },
    { fetcher: bareFetch.fetcher, cooldowns: memoryCooldownStore() },
  )!;
  expect(await bareClient.complete(request())).toEqual({
    content: '{"selected":"hydrogen"}',
    calls: [],
  });
  expect(bareFetch.requests).toHaveLength(1);
  expect(bareFetch.requests[0]!.url).toBe(
    "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent",
  );

  const fallbackFetch = recordingFetch(({ url }) =>
    hostOf(url) === "generativelanguage.googleapis.com"
      ? geminiResponse('{"fallback":"gemini"}')
      : Response.json(
          { error: { message: "fixture rate limit" } },
          { status: 429, headers: { "retry-after": "30" } },
        ),
  );
  const fallbackClient = createAiProviderClient(
    settings(),
    {
      aiKey: SECRETS.aiKey,
      openaiApiKey: SECRETS.openaiApiKey,
      anthropicApiKey: SECRETS.anthropicApiKey,
      geminiApiKey: "fixture-gemini-key",
    },
    { fetcher: fallbackFetch.fetcher, cooldowns: memoryCooldownStore() },
  )!;
  expect(await fallbackClient.complete(request())).toEqual({
    content: '{"fallback":"gemini"}',
    calls: [],
  });
  expect(fallbackFetch.requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
  ]);
});

test("rejects malformed Gemini :generateContent envelopes cleanly", async () => {
  const { fetcher } = recordingFetch(() => Response.json({ unexpected: true }));
  const client = createAiProviderClient(
    settings(),
    { geminiApiKey: "fixture-gemini-key" },
    { fetcher, cooldowns: memoryCooldownStore() },
  )!;
  expect(await client.complete(request())).toEqual({
    content: "",
    calls: [],
  });
});

// ---------------------------------------------------------------------------
// Auth and capability fallback handling
// ---------------------------------------------------------------------------

test("falls back to OpenAI when OpenCode Go returns 401 auth error without cooling Go", async () => {
  const cooldowns = memoryCooldownStore();
  const { fetcher, requests } = recordingFetch(({ url }) =>
    hostOf(url) === "opencode.ai"
      ? Response.json(
          { error: { message: "invalid api key" } },
          { status: 401 },
        )
      : openaiResponse('{"fallback":"openai-after-401"}'),
  );

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns,
  })!;

  expect(await client.complete(request())).toEqual({
    content: '{"fallback":"openai-after-401"}',
    calls: [],
  });
  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.openai.com",
  ]);
  expect(requests[1]!.body.model).toBe("gpt-6-luna");
  expect(await cooldowns.list()).toEqual([]);
});

test("falls back through 403 and 401 auth errors from Go and OpenAI to Anthropic", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) => {
    const host = hostOf(url);
    if (host === "opencode.ai") {
      return Response.json(
        { error: { message: "forbidden key" } },
        { status: 403 },
      );
    }
    if (host === "api.openai.com") {
      return Response.json(
        { error: { message: "unauthorized key" } },
        { status: 401 },
      );
    }
    return anthropicResponse('{"fallback":"anthropic-after-auth"}');
  });

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  expect(await client.complete(request())).toEqual({
    content: '{"fallback":"anthropic-after-auth"}',
    calls: [],
  });
  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.openai.com",
    "api.anthropic.com",
  ]);
});

test("falls back on auth errors along a saved subset ladder and from an explicit dynamic override", async () => {
  // Saved subset ladder ["opencode-go", "anthropic"] skips un-listed openai and lands on anthropic.
  const subsetFetch = recordingFetch(({ url }) =>
    hostOf(url) === "opencode.ai"
      ? Response.json({ error: { message: "bad go key" } }, { status: 401 })
      : anthropicResponse('{"subset":"anthropic"}'),
  );
  const subsetClient = createAiProviderClient(settings(), SECRETS, {
    fetcher: subsetFetch.fetcher,
    cooldowns: memoryCooldownStore(),
    resolveRouting: () => ({
      ladder: [
        { provider: "opencode-go", model: "deepseek-v4.1-flash" },
        { provider: "anthropic", model: "claude-haiku-5-5" },
      ],
    }),
  })!;

  expect(await subsetClient.complete(request())).toEqual({
    content: '{"subset":"anthropic"}',
    calls: [],
  });
  expect(subsetFetch.requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.anthropic.com",
  ]);

  // Explicit dynamic override on opencode-go falls back to openai on 401.
  const overrideFetch = recordingFetch(({ url }) =>
    hostOf(url) === "opencode.ai"
      ? Response.json({ error: { message: "expired go key" } }, { status: 401 })
      : openaiResponse('{"overrideFallback":"openai"}'),
  );
  const overrideClient = createAiProviderClient(settings(), SECRETS, {
    fetcher: overrideFetch.fetcher,
    cooldowns: memoryCooldownStore(),
    resolveRouting: () => ({
      override: { provider: "opencode-go", model: "deepseek-v4.1-flash" },
    }),
  })!;

  expect(await overrideClient.complete(request())).toEqual({
    content: '{"overrideFallback":"openai"}',
    calls: [],
  });
  expect(overrideFetch.requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.openai.com",
  ]);
});

test("falls back to next provider when primary returns unsupported_capability", async () => {
  const { fetcher, requests } = recordingFetch(({ url }) =>
    hostOf(url) === "opencode.ai"
      ? Response.json(
          {
            error: {
              code: "unsupported_parameter",
              param: "prompt_cache_key",
              message: "unsupported parameter",
            },
          },
          { status: 400 },
        )
      : openaiResponse('{"fallback":"capability"}'),
  );

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  expect(await client.complete(request())).toEqual({
    content: '{"fallback":"capability"}',
    calls: [],
  });
  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.openai.com",
  ]);
});

test("fails cleanly without leaking secrets when every configured provider returns 401/403 auth errors", async () => {
  const marker = "RAW_AUTH_BODY_LEAK_MARKER";
  const { fetcher, requests } = recordingFetch(({ url }) =>
    Response.json(
      {
        error: {
          message: `Auth failed for ${SECRETS.aiKey} ${SECRETS.openaiApiKey} ${SECRETS.anthropicApiKey} ${marker}`,
          authorization: `Bearer ${SECRETS.aiKey}`,
        },
      },
      { status: hostOf(url) === "api.anthropic.com" ? 403 : 401 },
    ),
  );

  const client = createAiProviderClient(settings(), SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  })!;

  const error = await captureFailure(() => client.complete(request()));
  expect(error).toBeInstanceOf(AiProviderError);
  const providerError = error as AiProviderError;
  expect(providerError.reason).toBe("provider_unavailable");
  expect(providerError.message).toBe("AI provider authentication failed");
  expect(requests.map((entry) => hostOf(entry.url))).toEqual([
    "opencode.ai",
    "api.openai.com",
    "api.anthropic.com",
  ]);

  const surface = [
    providerError.message,
    providerError.stack ?? "",
    JSON.stringify(providerError),
  ].join("\n");
  for (const secret of [
    SECRETS.aiKey,
    SECRETS.openaiApiKey,
    SECRETS.anthropicApiKey,
    marker,
  ]) {
    expect(surface).not.toContain(secret);
  }
  expect((providerError as { cause?: unknown }).cause).toBeUndefined();
  expect(Object.getOwnPropertyNames(providerError)).not.toContain("response");
  expect(Object.getOwnPropertyNames(providerError)).not.toContain("body");
  expect(Object.getOwnPropertyNames(providerError)).not.toContain("headers");
});
