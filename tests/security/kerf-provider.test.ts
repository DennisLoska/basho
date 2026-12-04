import { expect, spyOn, test } from "bun:test";
import { memoryCooldownStore } from "kerf";
import type { CooldownStore } from "kerf";
import { loadSecurityConfig } from "../../src/security/config";
import {
  AiAnalyst,
  AiProviderError,
  EvidenceBroker,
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
          // Advance the monotonic clock so only ~20ms of the 12s turn deadline remains.
          nowMs = 12_980;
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
