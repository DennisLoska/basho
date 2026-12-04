import { expect, test } from "bun:test";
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
