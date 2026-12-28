import { describe, expect, spyOn, test } from "bun:test";
import { CHAT_PROTOCOL_HEADER, CHAT_PROTOCOL_VERSION } from "@pelen/kit/chat";
import { createAiSettingsService } from "@pelen/kit/chat/server";
import { memoryCooldownStore, PelenError, RoutesExhaustedError } from "@pelen/kit/ai";
import { createApp, createServeOptions } from "../../src/main";
import { formatPelenErrorForLog } from "../../src/routes/pelen";
import {
  AiAnalyst,
  DEFAULT_AUDIT_SYSTEM_PROMPT,
  EvidenceBroker,
  createAiProviderClient,
} from "../../src/security/ai-analyst";
import { createSecurityAiRouter } from "../../src/security/ai-provider";
import { createSecurityAuditorAgent } from "../../src/security/auditor-chat";
import { createSecurityAuth } from "../../src/security/auth";
import { loadSecurityConfig, redactSecrets } from "../../src/security/config";
import { createDemoSecurityRuntime } from "../../src/security/demo";
import {
  createBashoAiSettingsStores,
  createBashoChatSessionStore,
} from "../../src/security/pelen-stores";
import { SecurityStore } from "../../src/security/store";
import { MAX_AI_SYSTEM_PROMPT_CHARS, type HttpFetcher } from "../../src/security/types";

const ORIGIN = "http://127.0.0.1:6969";

const TEST_SECRETS = {
  aiKey: "test-go-secret-key",
  openaiApiKey: "test-openai-secret-key",
  anthropicApiKey: "test-anthropic-secret-key",
};

function openaiJsonResponse(content: string): Response {
  return Response.json({
    id: "chatcmpl-test",
    object: "chat.completion",
    created: 0,
    choices: [
      {
        index: 0,
        message: { role: "assistant", content },
        finish_reason: "stop",
      },
    ],
  });
}

function anthropicJsonResponse(text: string): Response {
  return Response.json({
    id: "msg-test",
    type: "message",
    role: "assistant",
    model: "claude-sonnet-5-5",
    content: [{ type: "text", text }],
    stop_reason: "end_turn",
    stop_sequence: null,
    usage: { input_tokens: 12, output_tokens: 8 },
  });
}

function cookiePairFromResponse(response: Response): string {
  const header = response.headers.get("set-cookie");
  if (!header) return "";
  return header.split(";")[0]?.trim() ?? "";
}

async function fetchSessionAndCsrf(
  app: ReturnType<typeof createApp>,
  extraHeaders: Record<string, string> = {},
): Promise<{ cookie: string; csrfToken: string }> {
  const res = await app.request(`${ORIGIN}/api/security/session`, {
    headers: { Accept: "application/json", ...extraHeaders },
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { csrfToken: string | null };
  const cookie = cookiePairFromResponse(res);
  expect(body.csrfToken).toBeTruthy();
  return { cookie, csrfToken: body.csrfToken! };
}

describe("SQLite Pelen stores", () => {
  test("persists model override, atomic CAS ladder, disabled models, and secret-redacted chat sessions", async () => {
    const store = new SecurityStore(":memory:");
    try {
      const aiStores = createBashoAiSettingsStores(store);

      // Model override CRUD
      expect(aiStores.getOverride("operator")).toBeNull();
      aiStores.setOverride("operator", { provider: "anthropic", model: "claude-sonnet-5-5" });
      expect(aiStores.getOverride("operator")).toEqual({
        provider: "anthropic",
        model: "claude-sonnet-5-5",
      });
      aiStores.setOverride("operator", null);
      expect(aiStores.getOverride("operator")).toBeNull();

      // Ladder CAS
      const initialLadder = await aiStores.ladderStore.read("operator");
      expect(initialLadder).toEqual({ revision: "0", routes: null });
      const firstWrite = await aiStores.ladderStore.compareAndSet("operator", {
        expectedRevision: initialLadder.revision,
        routes: [
          { provider: "openai", model: "gpt-6.2-sol" },
          { provider: "anthropic", model: "claude-sonnet-5-5" },
        ],
      });
      expect(firstWrite.ok).toBe(true);
      if (!firstWrite.ok) throw new Error("expected ladder CAS to succeed");
      expect(firstWrite.value.routes).toHaveLength(2);
      expect(firstWrite.value.revision).not.toBe("0");

      // Stale revision must fail CAS
      const staleWrite = await aiStores.ladderStore.compareAndSet("operator", {
        expectedRevision: "0",
        routes: null,
      });
      expect(staleWrite.ok).toBe(false);

      // Disabled models
      expect(await aiStores.disabledModelStore.list("operator")).toEqual([]);
      await aiStores.disabledModelStore.setDisabled(
        "operator",
        { provider: "openai", model: "gpt-6-luna" },
        true,
      );
      expect(await aiStores.disabledModelStore.list("operator")).toEqual([
        { provider: "openai", model: "gpt-6-luna" },
      ]);
      await aiStores.disabledModelStore.setDisabled(
        "operator",
        { provider: "openai", model: "gpt-6-luna" },
        false,
      );
      expect(await aiStores.disabledModelStore.list("operator")).toEqual([]);

      // Chat sessions with secret redaction & principal isolation
      const chatStore = createBashoChatSessionStore(store, {
        secrets: { aiKey: "super-secret-go-token" },
      });
      const created = await chatStore.create("operator", {
        title: "Audit with super-secret-go-token",
      });
      await chatStore.append("operator", created.id, [
        {
          id: "m1",
          role: "user",
          content: "Inspect key super-secret-go-token",
          createdAt: 1000,
        },
        {
          id: "m2",
          role: "assistant",
          content: "Checked host findings.",
          createdAt: 1001,
          usage: { inputTokens: 100, outputTokens: 50, totalTokens: 150 },
        },
      ]);

      const loaded = await chatStore.load("operator", created.id);
      expect(loaded).toHaveLength(2);
      expect(loaded![0]!.content).toBe("Inspect key [redacted]");
      expect(await chatStore.load("other-user", created.id)).toBeNull();

      const listed = await chatStore.list("operator");
      expect(listed).toHaveLength(1);
      expect(listed[0]!.title).toBe("Audit with [redacted]");
      expect(listed[0]!.messageCount).toBe(2);
      expect(listed[0]!.usage?.totalTokens).toBe(150);

      expect(await chatStore.rename!("operator", created.id, "Renamed Audit")).toBe(true);
      const renamedList = await chatStore.list("operator");
      expect(renamedList[0]!.title).toBe("Renamed Audit");

      await chatStore.truncate("operator", created.id, 1);
      expect(await chatStore.load("operator", created.id)).toHaveLength(1);

      expect(await chatStore.delete("operator", created.id)).toBe(true);
      expect(await chatStore.load("operator", created.id)).toBeNull();
    } finally {
      store.close();
    }
  });
});

describe("Dynamic AI settings routing & editable audit system prompt", () => {
  test("Model Override and Fallback Ladder from AiSettingsService control AiAnalyst model selection", async () => {
    const store = new SecurityStore(":memory:");
    try {
      const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });
      const recorded: Array<{ host: string; model: string; systemPrompt?: string }> = [];
      const verdictPayload = JSON.stringify({
        verdict: { kind: "healthy", confidence: 0.9, summary: "All checks nominal." },
        findings: [],
        proposals: [],
      });

      const fetcher: HttpFetcher = async (url, init) => {
        const parsed = new URL(url);
        const body = typeof init.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {};
        const model = String(body.model ?? "");
        const systemPrompt =
          typeof body.system === "string"
            ? body.system
            : Array.isArray(body.messages)
              ? String(
                  (body.messages as Array<{ role: string; content: string }>).find(
                    (m) => m.role === "system",
                  )?.content ?? "",
                )
              : undefined;
        recorded.push({ host: parsed.hostname, model, systemPrompt });
        return parsed.hostname === "api.anthropic.com"
          ? anthropicJsonResponse(verdictPayload)
          : openaiJsonResponse(verdictPayload);
      };

      const bundle = createSecurityAiRouter(settings, TEST_SECRETS, {
        fetcher,
        cooldowns: memoryCooldownStore(),
      });
      const aiStores = createBashoAiSettingsStores(store);
      const aiSettingsService = createAiSettingsService<string>({
        router: bundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
        quickPicks: bundle.quickPicks,
      });

      let customPrompt: string | undefined;
      const client = createAiProviderClient(settings, TEST_SECRETS, {
        router: bundle,
        resolveRouting: () => aiSettingsService.ladder!.resolveRouting("operator"),
      });
      const analyst = new AiAnalyst({
        client,
        getSystemPrompt: () => customPrompt,
      });

      const makeBroker = (scanId: string) =>
        new EvidenceBroker({
          scanId,
          evidence: [{ id: `ev:${scanId}:1`, kind: "criterion", facts: { criterionId: "firewall_ufw", active: true } }],
          recentEvents: () => [],
        });

      // 1. Default route (opencode-go / deepseek-v4.1-flash) + default system prompt
      const res1 = await analyst.investigate("scan-1", makeBroker("scan-1"));
      expect(res1.status).toBe("ready");
      expect(recorded.at(-1)?.host).toBe("opencode.ai");
      expect(recorded.at(-1)?.model).toBe("deepseek-v4.1-flash");
      expect(recorded.at(-1)?.systemPrompt).toBe(DEFAULT_AUDIT_SYSTEM_PROMPT);

      // 2. Save Model Override -> anthropic/claude-sonnet-5-5 + custom system prompt
      await aiSettingsService.setOverride("operator", {
        provider: "anthropic",
        model: "claude-sonnet-5-5",
      });
      customPrompt = "Custom host security analyst prompt. Output valid JSON verdict.";
      const res2 = await analyst.investigate("scan-2", makeBroker("scan-2"));
      expect(res2.status).toBe("ready");
      expect(recorded.at(-1)?.host).toBe("api.anthropic.com");
      expect(recorded.at(-1)?.model).toBe("claude-sonnet-5-5");
      expect(recorded.at(-1)?.systemPrompt).toBe(customPrompt);

      // 3. Reset Model Override + set custom Fallback Ladder -> openai/gpt-6.2-sol
      await aiSettingsService.resetOverride("operator");
      const snap = await aiSettingsService.get("operator");
      await aiSettingsService.ladder!.save("operator", {
        expectedRevision: snap.ladderSettings!.revision,
        routes: [
          { provider: "openai", model: "gpt-6.2-sol" },
          { provider: "anthropic", model: "claude-haiku-5-5" },
        ],
      });
      customPrompt = undefined;
      const res3 = await analyst.investigate("scan-3", makeBroker("scan-3"));
      expect(res3.status).toBe("ready");
      expect(recorded.at(-1)?.host).toBe("api.openai.com");
      expect(recorded.at(-1)?.model).toBe("gpt-6.2-sol");
      expect(recorded.at(-1)?.systemPrompt).toBe(DEFAULT_AUDIT_SYSTEM_PROMPT);
    } finally {
      store.close();
    }
  });
});

describe("Security Auditor agent tools sanitization", () => {
  test("auditor tools return grounded read-only data and strip sensitive keys", async () => {
    const runtime = createDemoSecurityRuntime();
    try {
      const agent = createSecurityAuditorAgent(runtime);
      const toolMap = new Map(agent.tools.map((t) => [t.name, t]));
      expect(toolMap.has("get_security_overview")).toBe(true);
      expect(toolMap.has("list_findings")).toBe(true);
      expect(toolMap.has("list_posture_checks")).toBe(true);
      expect(toolMap.has("list_exposure")).toBe(true);
      expect(toolMap.has("list_recent_events")).toBe(true);
      expect(toolMap.has("list_processes")).toBe(true);
      expect(toolMap.has("list_containment")).toBe(true);
      expect(toolMap.has("read_investigation_trail")).toBe(true);

      const overview = (await toolMap.get("get_security_overview")!.execute({}, "operator")) as {
        hostLabel: string;
        pendingProposalsCount: number;
      };
      expect(overview.hostLabel).toBe("lab-node-01");
      expect(overview.pendingProposalsCount).toBe(1);

      const findings = (await toolMap.get("list_findings")!.execute(
        { source: "ai" },
        "operator",
      )) as { findings: Array<{ source: string; severity: string }> };
      expect(findings.findings).toHaveLength(1);
      expect(findings.findings[0]!.severity).toBe("breach");

      const processes = (await toolMap.get("list_processes")!.execute(
        { query: "comfyui" },
        "operator",
      )) as { processes: Array<{ process: string; pid: number | null }> };
      expect(processes.processes).toHaveLength(1);
      expect(processes.processes[0]!.process).toBe("comfyui");
      expect(processes.processes[0]!.pid).toBe(4182);
    } finally {
      await runtime.stop();
    }
  });
});

describe("HTTP routes for AI Settings, Audit Prompt, Auditor Chat & Auth/CSRF", () => {
  test("supports full Pelen AI Settings, Audit Prompt, and streaming Auditor Chat in demo mode with CSRF enforcement", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth({});
    const app = createApp({
      runtime,
      auth,
      demo: true,
      peer: () => "127.0.0.1",
    });

    try {
      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const authHeaders = {
        Cookie: cookie,
        Origin: ORIGIN,
        "X-CSRF-Token": csrfToken,
      };

      // 1. SPA routes /settings and /chat load cleanly
      const settingsDoc = await app.request(`${ORIGIN}/settings`);
      expect(settingsDoc.status).toBe(200);
      const chatDoc = await app.request(`${ORIGIN}/chat`);
      expect(chatDoc.status).toBe(200);

      // 2. GET /api/ai/settings returns snapshot with providers, catalog, ladderSettings, modelSettings
      const getSettings = await app.request(`${ORIGIN}/api/ai/settings`);
      expect(getSettings.status).toBe(200);
      const snap = (await getSettings.json()) as {
        effective: { provider: string; model: string } | null;
        providers: Array<{ id: string }>;
        ladderSettings?: { revision: string };
        modelSettings?: { editable: boolean };
      };
      expect(snap.effective).toEqual({ provider: "opencode-go", model: "deepseek-v4.1-flash" });
      expect(snap.providers.map((p) => p.id)).toEqual([
        "opencode-go",
        "openai",
        "anthropic",
        "gemini",
      ]);
      expect(snap.ladderSettings).toBeDefined();
      expect(snap.modelSettings?.editable).toBe(true);

      // 3. PUT /api/ai/settings without CSRF is rejected with 403
      const noCsrfPut = await app.request(`${ORIGIN}/api/ai/settings`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
        },
        body: JSON.stringify({ provider: "openai", model: "gpt-6.2-sol" }),
      });
      expect(noCsrfPut.status).toBe(403);

      // 4. PUT /api/ai/settings with valid CSRF updates effective model; DELETE resets it
      const validPut = await app.request(`${ORIGIN}/api/ai/settings`, {
        method: "PUT",
        headers: {
          ...authHeaders,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ provider: "openai", model: "gpt-6.2-sol" }),
      });
      expect(validPut.status).toBe(200);
      const updatedSnap = (await validPut.json()) as {
        source: string;
        effective: { provider: string; model: string };
      };
      expect(updatedSnap.source).toBe("override");
      expect(updatedSnap.effective).toEqual({ provider: "openai", model: "gpt-6.2-sol" });

      const resetRes = await app.request(`${ORIGIN}/api/ai/settings`, {
        method: "DELETE",
        headers: authHeaders,
      });
      expect(resetRes.status).toBe(200);
      const resetSnap = (await resetRes.json()) as { source: string };
      expect(resetSnap.source).toBe("defaults");

      // 5. Audit system prompt GET / PUT / DELETE with validation & CSRF
      const getPrompt = await app.request(`${ORIGIN}/api/security/prompt`);
      expect(getPrompt.status).toBe(200);
      const promptInit = (await getPrompt.json()) as {
        systemPrompt: string | null;
        defaultSystemPrompt: string;
        maxLength: number;
      };
      expect(promptInit.systemPrompt).toBeNull();
      expect(promptInit.defaultSystemPrompt).toBe(DEFAULT_AUDIT_SYSTEM_PROMPT);
      expect(promptInit.maxLength).toBe(MAX_AI_SYSTEM_PROMPT_CHARS);

      const noCsrfPrompt = await app.request(`${ORIGIN}/api/security/prompt`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Origin: ORIGIN },
        body: JSON.stringify({ systemPrompt: "Custom prompt" }),
      });
      expect(noCsrfPrompt.status).toBe(403);

      const tooLongPrompt = await app.request(`${ORIGIN}/api/security/prompt`, {
        method: "PUT",
        headers: { ...authHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ systemPrompt: "a".repeat(MAX_AI_SYSTEM_PROMPT_CHARS + 1) }),
      });
      expect(tooLongPrompt.status).toBe(400);

      const savePrompt = await app.request(`${ORIGIN}/api/security/prompt`, {
        method: "PUT",
        headers: { ...authHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ systemPrompt: "Focus on SSH exposure and unexpected LAN ports." }),
      });
      expect(savePrompt.status).toBe(200);
      const savedBody = (await savePrompt.json()) as {
        ok: boolean;
        systemPrompt: string | null;
        view: { settings: { aiSystemPrompt: string | null } };
      };
      expect(savedBody.ok).toBe(true);
      expect(savedBody.systemPrompt).toBe("Focus on SSH exposure and unexpected LAN ports.");
      expect(runtime.view().settings.aiSystemPrompt).toBe(
        "Focus on SSH exposure and unexpected LAN ports.",
      );

      const deletePrompt = await app.request(`${ORIGIN}/api/security/prompt`, {
        method: "DELETE",
        headers: authHeaders,
      });
      expect(deletePrompt.status).toBe(200);
      expect(runtime.view().settings.aiSystemPrompt).toBeNull();

      // 6. POST /api/chat without CSRF is rejected with 403
      const noCsrfChat = await app.request(`${ORIGIN}/api/chat`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [CHAT_PROTOCOL_HEADER]: String(CHAT_PROTOCOL_VERSION),
          Origin: ORIGIN,
        },
        body: JSON.stringify({ message: { content: "What are the findings?" } }),
      });
      expect(noCsrfChat.status).toBe(403);

      // 7. POST /api/chat with CSRF streams SSE events grounded in lab-node-01 findings & processes
      const chatRes = await app.request(`${ORIGIN}/api/chat`, {
        method: "POST",
        headers: {
          ...authHeaders,
          "Content-Type": "application/json",
          Accept: "text/event-stream",
          [CHAT_PROTOCOL_HEADER]: String(CHAT_PROTOCOL_VERSION),
        },
        body: JSON.stringify({
          message: { content: "Which processes are listening on exposed ports?" },
        }),
      });
      expect(chatRes.status).toBe(200);
      expect(chatRes.headers.get("content-type")).toContain("text/event-stream");
      const sseText = await chatRes.text();
      expect(sseText).toContain('"type":"session"');
      expect(sseText).toContain("list_processes");
      expect(sseText).toContain("comfyui");
      expect(sseText).toContain('"type":"done"');

      // 8. Chat sessions CRUD (list, get, rename, delete)
      const listSessions = await app.request(`${ORIGIN}/api/chat/sessions`);
      expect(listSessions.status).toBe(200);
      const listBody = (await listSessions.json()) as { sessions: Array<{ id: string; title: string }> };
      expect(listBody.sessions).toHaveLength(1);
      const sessionId = listBody.sessions[0]!.id;

      const getSession = await app.request(`${ORIGIN}/api/chat/sessions/${sessionId}`);
      expect(getSession.status).toBe(200);
      const detail = (await getSession.json()) as { id: string; messages: unknown[] };
      expect(detail.id).toBe(sessionId);
      expect(detail.messages.length).toBeGreaterThanOrEqual(2);

      const renameSession = await app.request(`${ORIGIN}/api/chat/sessions/${sessionId}`, {
        method: "PATCH",
        headers: { ...authHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ title: "Port 8188 Investigation" }),
      });
      expect(renameSession.status).toBe(200);

      const deleteSession = await app.request(`${ORIGIN}/api/chat/sessions/${sessionId}`, {
        method: "DELETE",
        headers: authHeaders,
      });
      expect(deleteSession.status).toBe(200);

      const afterDelete = await app.request(`${ORIGIN}/api/chat/sessions`);
      const afterBody = (await afterDelete.json()) as { sessions: unknown[] };
      expect(afterBody.sessions).toHaveLength(0);
    } finally {
      await runtime.stop();
    }
  });

  test("enforces BASHO_AUTH_TOKEN on /settings, /chat, /api/ai/settings, /api/security/prompt, and /api/chat", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth({ token: "operator-secret-token" });
    const app = createApp({
      runtime,
      auth,
      demo: true,
      peer: () => "198.51.100.10",
    });

    try {
      expect((await app.request(`${ORIGIN}/settings`)).status).toBe(303);
      expect((await app.request(`${ORIGIN}/chat`)).status).toBe(303);
      expect((await app.request(`${ORIGIN}/api/ai/settings`)).status).toBe(401);
      expect((await app.request(`${ORIGIN}/api/security/prompt`)).status).toBe(401);
      expect((await app.request(`${ORIGIN}/api/chat/sessions`)).status).toBe(401);

      const unauthChat = await app.request(`${ORIGIN}/api/chat`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [CHAT_PROTOCOL_HEADER]: String(CHAT_PROTOCOL_VERSION),
        },
        body: JSON.stringify({ message: { content: "hi" } }),
      });
      expect(unauthChat.status).toBe(401);

      const bearerHeaders = { Authorization: "Bearer operator-secret-token" };
      expect((await app.request(`${ORIGIN}/api/ai/settings`, { headers: bearerHeaders })).status).toBe(200);
      expect((await app.request(`${ORIGIN}/api/security/prompt`, { headers: bearerHeaders })).status).toBe(200);
      expect((await app.request(`${ORIGIN}/api/chat/sessions`, { headers: bearerHeaders })).status).toBe(200);
    } finally {
      await runtime.stop();
    }
  });

  test("createServeOptions disables Bun idle timeout on /api/chat streaming endpoint", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth({});
    const app = createApp({
      runtime,
      auth,
      demo: true,
      peer: () => "127.0.0.1",
    });
    try {
      const options = createServeOptions({
        port: 6969,
        hostname: "127.0.0.1",
        app,
      });
      const calls: Array<{ url: string; seconds: number }> = [];
      const mockServer = {
        timeout(req: Request, seconds: number) {
          calls.push({ url: req.url, seconds });
        },
      };

      const chatReq = new Request(`${ORIGIN}/api/chat`, { method: "POST" });
      await options.fetch(chatReq, mockServer);
      expect(calls).toEqual([{ url: `${ORIGIN}/api/chat`, seconds: 0 }]);
    } finally {
      await runtime.stop();
    }
  });

  test("R1-R4 regressions: prompt null reset persists across restart, unkeyed openai-compatible stays unconfigured, BASHO_AI_MODEL seeds chat fallback, and 6000-char CJK UTF-8 prompt succeeds", async () => {
    // R1: resetting aiSystemPrompt persists null override so file ai.systemPrompt does not resurrect
    const { validateAndMergeOverrides } = await import("../../src/security/runtime");
    const fileBacked = loadSecurityConfig({
      env: {},
      fileConfig: { ai: { systemPrompt: "File default system prompt." } },
    });
    expect(fileBacked.settings.ai.systemPrompt).toBe("File default system prompt.");
    const resetMerged = validateAndMergeOverrides(
      fileBacked.settings,
      {},
      { aiSystemPrompt: null },
    );
    expect(resetMerged.nextSettings.ai.systemPrompt).toBeUndefined();
    expect(resetMerged.nextOverrides.aiSystemPrompt).toBeNull();
    const reloaded = loadSecurityConfig({
      env: {},
      fileConfig: { ai: { systemPrompt: "File default system prompt." } },
      overrides: resetMerged.nextOverrides,
    });
    expect(reloaded.settings.ai.systemPrompt).toBeUndefined();

    // R2: unkeyed openai-compatible reports unconfigured and never sends Bearer local
    const compatSettings = loadSecurityConfig({
      env: { BASHO_AI_PROVIDER: "openai-compatible", OPENCODE_BASE_URL: "http://127.0.0.1:9999/v1" },
      fileConfig: {},
    }).settings;
    let outboundCalls = 0;
    const bundle = createSecurityAiRouter(compatSettings, {}, {
      fetcher: async () => {
        outboundCalls += 1;
        return openaiJsonResponse("should-not-run");
      },
      cooldowns: memoryCooldownStore(),
    });
    expect(bundle.hasConfiguredProvider).toBe(false);
    const status = await bundle.router.status();
    expect(status.providers[0]?.configured).toBe(false);
    expect(createAiProviderClient(compatSettings, {}, { cooldowns: memoryCooldownStore() })).toBeUndefined();
    expect(outboundCalls).toBe(0);

    // R3: BASHO_AI_MODEL seeds defaultRoute as first fallback step on the shared router
    const preferredSettings = loadSecurityConfig({
      env: { BASHO_AI_MODEL: "openai/gpt-6.2-sol" },
      fileConfig: {},
    }).settings;
    const hitModels: Array<{ host: string; model: string }> = [];
    const preferredBundle = createSecurityAiRouter(preferredSettings, TEST_SECRETS, {
      fetcher: async (url, init) => {
        const body = typeof init.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {};
        hitModels.push({ host: new URL(url).hostname, model: String(body.model ?? "") });
        return openaiJsonResponse("hello from default route");
      },
      cooldowns: memoryCooldownStore(),
    });
    const chatCompletion = await preferredBundle.router.complete({
      messages: [{ role: "user", content: "hi" }],
    });
    expect(chatCompletion.text).toBe("hello from default route");
    expect(hitModels[0]).toEqual({ host: "api.openai.com", model: "gpt-6.2-sol" });

    // R4 & Y1: PUT /api/security/prompt accepts 6,000 CJK chars (~18 KiB UTF-8) and rejects missing CSRF with 403 before 415
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth({});
    const app = createApp({ runtime, auth, demo: true, peer: () => "127.0.0.1" });
    try {
      const noCsrfWrongType = await app.request(`${ORIGIN}/api/security/prompt`, {
        method: "PUT",
        headers: { "Content-Type": "text/plain", Origin: ORIGIN },
        body: "not-json",
      });
      expect(noCsrfWrongType.status).toBe(403);

      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const cjkPrompt = "安".repeat(6_000);
      expect(Buffer.byteLength(cjkPrompt, "utf8")).toBe(18_000);
      const putCjk = await app.request(`${ORIGIN}/api/security/prompt`, {
        method: "PUT",
        headers: {
          Cookie: cookie,
          Origin: ORIGIN,
          "X-CSRF-Token": csrfToken,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ systemPrompt: cjkPrompt }),
      });
      expect(putCjk.status).toBe(200);
      expect(runtime.view().settings.aiSystemPrompt).toBe(cjkPrompt);
    } finally {
      await runtime.stop();
    }
  });

  test("R2 regressions: resolveEffectiveAuditRouting keeps valid ladder, omits stale ladder without breaking override, and redacts nested payload keys", async () => {
    const { resolveEffectiveAuditRouting } = await import("../../src/security/runtime");
    const store = new SecurityStore(":memory:");
    try {
      const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });
      const aiStores = createBashoAiSettingsStores<string>(store);

      // Build router with all 3 providers configured, save override + valid ladder
      const fullBundle = createSecurityAiRouter(settings, TEST_SECRETS, {
        cooldowns: memoryCooldownStore(),
      });
      const fullService = createAiSettingsService<string>({
        router: fullBundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });

      await fullService.setOverride("operator", {
        provider: "anthropic",
        model: "claude-sonnet-5-5",
      });
      const snap = await fullService.get("operator");
      await fullService.ladder!.save("operator", {
        expectedRevision: snap.ladderSettings!.revision,
        routes: [
          { provider: "openai", model: "gpt-6.2-sol" },
          { provider: "anthropic", model: "claude-haiku-5-5" },
        ],
      });

      // Valid ladder is preserved alongside override
      const validRes = await resolveEffectiveAuditRouting({
        router: fullBundle.router,
        aiSettingsService: fullService,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });
      expect(validRes.override).toEqual({ provider: "anthropic", model: "claude-sonnet-5-5" });
      expect(validRes.ladder).toEqual([
        { provider: "openai", model: "gpt-6.2-sol" },
        { provider: "anthropic", model: "claude-haiku-5-5" },
      ]);

      // Simulate restart after OPENAI_API_KEY was removed -> openai drops from deployment ladder
      const noOpenAiBundle = createSecurityAiRouter(
        settings,
        { aiKey: TEST_SECRETS.aiKey, anthropicApiKey: TEST_SECRETS.anthropicApiKey },
        { cooldowns: memoryCooldownStore() },
      );
      const noOpenAiService = createAiSettingsService<string>({
        router: noOpenAiBundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });
      const staleRes = await resolveEffectiveAuditRouting({
        router: noOpenAiBundle.router,
        aiSettingsService: noOpenAiService,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });
      // Stale ladder is dropped while valid override remains active
      expect(staleRes.override).toEqual({ provider: "anthropic", model: "claude-sonnet-5-5" });
      expect(staleRes.ladder).toBeUndefined();

      // Nested args/attachments secret redaction (even under keys like "name" or "id")
      const chatStore = createBashoChatSessionStore(store, {
        secrets: { aiKey: "secret-nested-key" },
      });
      const created = await chatStore.create("operator");
      await chatStore.append("operator", created.id, [
        {
          id: "msg-1",
          role: "assistant",
          content: "Tool executed",
          createdAt: 1000,
          displayParts: [
            {
              type: "tool",
              id: "tc-1",
              name: "list_findings",
              status: "done",
              args: { name: "secret-nested-key", id: "secret-nested-key" },
              result: { status: "secret-nested-key" },
            },
          ],
        } as unknown as Parameters<typeof chatStore.append>[2][number],
      ]);
      const loaded = await chatStore.load("operator", created.id);
      const serialized = JSON.stringify(loaded);
      expect(serialized).not.toContain("secret-nested-key");
      expect(loaded![0]!.role).toBe("assistant");
    } finally {
      store.close();
    }
  });

  test("live model discovery does not filter out OpenCode Go, OpenAI, or Anthropic models by default", async () => {
    const mockFetcher = async (input: string | URL | Request): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("opencode.ai/inference/go/openai/v1/models")) {
        return Response.json({
          data: [
            { id: "deepseek-v4.1-flash" },
            { id: "glm-5.4" },
            { id: "kimi-k3.1-pro" },
            { id: "minimax-m3" },
            { id: "qwen3.8-max" },
          ],
        });
      }
      if (url.includes("opencode.ai/inference/go/anthropic/v1/models")) {
        return Response.json({
          data: [{ id: "claude-haiku-5-5" }],
        });
      }
      if (url.includes("api.openai.com/v1/models")) {
        return Response.json({
          data: [{ id: "gpt-6-luna" }, { id: "gpt-6.2-sol" }, { id: "gpt-6.2-astra" }],
        });
      }
      if (url.includes("api.anthropic.com/v1/models")) {
        return Response.json({
          data: [
            { id: "claude-haiku-5-5" },
            { id: "claude-sonnet-5-5" },
            { id: "claude-fable-5-2" },
          ],
        });
      }
      return Response.json({ data: [] });
    };

    const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });
    const bundle = createSecurityAiRouter(
      settings,
      {
        aiKey: "test-go-key",
        openaiApiKey: "test-openai-key",
        anthropicApiKey: "test-anthropic-key",
      },
      { fetcher: mockFetcher },
    );

    const goDiscovery = await bundle.router.modelSettings!.listProviderModels("opencode-go", {
      refresh: true,
    });
    expect(goDiscovery.models.map((m) => m.id)).toEqual(
      expect.arrayContaining([
        "deepseek-v4.1-flash",
        "glm-5.4",
        "kimi-k3.1-pro",
        "minimax-m3",
        "qwen3.8-max",
        "claude-haiku-5-5",
      ]),
    );

    const openAiDiscovery = await bundle.router.modelSettings!.listProviderModels("openai", {
      refresh: true,
    });
    expect(openAiDiscovery.models.map((m) => m.id)).toEqual(
      expect.arrayContaining(["gpt-6-luna", "gpt-6.2-sol", "gpt-6.2-astra"]),
    );

    const anthropicDiscovery = await bundle.router.modelSettings!.listProviderModels("anthropic", {
      refresh: true,
    });
    expect(anthropicDiscovery.models.map((m) => m.id)).toEqual(
      expect.arrayContaining(["claude-haiku-5-5", "claude-sonnet-5-5", "claude-fable-5-2"]),
    );
  });

  test("AiSettingsService exposes lmstudio provider and quick-pick when LMSTUDIO_BASE_URL is configured", async () => {
    const store = new SecurityStore(":memory:");
    try {
      const { settings, secrets } = loadSecurityConfig({
        env: {
          LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
          LMSTUDIO_MODEL: "qwen4-35b-a3b",
        },
        fileConfig: {},
      });
      const bundle = createSecurityAiRouter(settings, secrets, {
        cooldowns: memoryCooldownStore(),
      });
      const aiStores = createBashoAiSettingsStores(store);
      const service = createAiSettingsService<string>({
        router: bundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
        quickPicks: bundle.quickPicks,
      });

      const snapshot = await service.get("operator");
      expect(snapshot.providers.map((p) => p.id)).toEqual([
        "opencode-go",
        "openai",
        "anthropic",
        "gemini",
        "lmstudio",
      ]);
      expect(snapshot.effective).toEqual({
        provider: "lmstudio",
        model: "qwen4-35b-a3b",
      });
      expect(snapshot.quickPicks).toEqual([
        {
          id: "lmstudio-local",
          label: "qwen4-35b-a3b",
          description: "Local · LM Studio",
          provider: "lmstudio",
          model: "qwen4-35b-a3b",
        },
      ]);
    } finally {
      store.close();
    }
  });

  test("resolveEffectiveAuditRouting and AiAnalyst recover when a persisted lmstudio override is removed on restart", async () => {
    const { resolveEffectiveAuditRouting } = await import("../../src/security/runtime");
    const store = new SecurityStore(":memory:");
    try {
      const aiStores = createBashoAiSettingsStores<string>(store);
      // Persist an lmstudio override and a cloud fallback ladder while LM Studio was configured.
      aiStores.setOverride("operator", { provider: "lmstudio", model: "qwen4-35b-a3b" });
      const initialLadder = await aiStores.ladderStore.read("operator");
      await aiStores.ladderStore.compareAndSet("operator", {
        expectedRevision: initialLadder.revision,
        routes: [{ provider: "openai", model: "gpt-6.2-sol" }],
      });

      // Restart without LMSTUDIO_BASE_URL (only cloud providers configured).
      const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });
      const recorded: Array<{ host: string; model: string }> = [];
      const verdictPayload = JSON.stringify({
        verdict: { kind: "healthy", confidence: 0.9, summary: "Recovered via cloud fallback." },
        findings: [],
        proposals: [],
      });
      const fetcher: HttpFetcher = async (url, init) => {
        const parsed = new URL(url);
        const body =
          typeof init.body === "string"
            ? (JSON.parse(init.body) as Record<string, unknown>)
            : {};
        recorded.push({ host: parsed.hostname, model: String(body.model ?? "") });
        return openaiJsonResponse(verdictPayload);
      };
      const cloudBundle = createSecurityAiRouter(settings, TEST_SECRETS, {
        fetcher,
        cooldowns: memoryCooldownStore(),
      });
      const cloudService = createAiSettingsService<string>({
        router: cloudBundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });

      const resolved = await resolveEffectiveAuditRouting({
        router: cloudBundle.router,
        aiSettingsService: cloudService,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });
      expect(resolved.override).toBeUndefined();
      expect(resolved.ladder).toEqual([{ provider: "openai", model: "gpt-6.2-sol" }]);

      const client = createAiProviderClient(settings, TEST_SECRETS, {
        router: cloudBundle,
        resolveRouting: () =>
          resolveEffectiveAuditRouting({
            router: cloudBundle.router,
            aiSettingsService: cloudService,
            ladderStore: aiStores.ladderStore,
            disabledModelStore: aiStores.disabledModelStore,
          }),
      });
      const analyst = new AiAnalyst({ client });
      const broker = new EvidenceBroker({
        scanId: "scan-stale-lm",
        evidence: [{ id: "ev:stale:1", kind: "criterion", facts: { criterionId: "firewall_ufw", active: true } }],
        recentEvents: () => [],
      });
      const investigation = await analyst.investigate("scan-stale-lm", broker);
      expect(investigation.status).toBe("ready");
      expect(recorded.at(-1)).toEqual({ host: "api.openai.com", model: "gpt-6.2-sol" });
    } finally {
      store.close();
    }
  });

  test("SQLite voice override store persists, clears, and ignores malformed entries", () => {
    const store = new SecurityStore(":memory:");
    try {
      const aiStores = createBashoAiSettingsStores(store);
      expect(aiStores.getVoiceOverride("operator")).toBeNull();

      aiStores.setVoiceOverride("operator", {
        provider: "openai",
        model: "gpt-4o-transcribe",
      });
      expect(aiStores.getVoiceOverride("operator")).toEqual({
        provider: "openai",
        model: "gpt-4o-transcribe",
      });

      store.writeSetting("ai_voice_override", { provider: "", model: 123 });
      expect(aiStores.getVoiceOverride("operator")).toBeNull();

      aiStores.setVoiceOverride("operator", {
        provider: "openai",
        model: "whisper-1",
      });
      expect(aiStores.getVoiceOverride("operator")).toEqual({
        provider: "openai",
        model: "whisper-1",
      });

      aiStores.setVoiceOverride("operator", null);
      expect(aiStores.getVoiceOverride("operator")).toBeNull();
    } finally {
      store.close();
    }
  });

  test("Voice settings snapshot, PUT/DELETE /api/ai/settings/voice, and POST /api/chat/transcribe enforce CSRF, auth, and voice overrides", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth({});
    const app = createApp({
      runtime,
      auth,
      demo: true,
      peer: () => "127.0.0.1",
    });

    try {
      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const authHeaders = {
        Cookie: cookie,
        Origin: ORIGIN,
        "X-CSRF-Token": csrfToken,
      };

      // 1. GET /api/ai/settings exposes voiceSettings with OpenAI STT catalog and editable overrides
      const initialRes = await app.request(`${ORIGIN}/api/ai/settings`);
      expect(initialRes.status).toBe(200);
      const initialSnap = (await initialRes.json()) as {
        voiceSettings?: {
          source: string;
          editable: boolean;
          effective: { provider: string; model: string } | null;
          override: { provider: string; model: string } | null;
          providers: Array<{ id: string; configured: boolean }>;
          catalog: Array<{ provider: string; model: string }>;
        };
      };
      expect(initialSnap.voiceSettings).toBeDefined();
      expect(initialSnap.voiceSettings?.editable).toBe(true);
      expect(initialSnap.voiceSettings?.source).toBe("defaults");
      expect(initialSnap.voiceSettings?.override).toBeNull();
      expect(initialSnap.voiceSettings?.effective).toEqual({
        provider: "openai",
        model: "gpt-4o-mini-transcribe",
      });
      expect(initialSnap.voiceSettings?.providers.map((p) => p.id)).toEqual(["openai"]);
      expect(initialSnap.voiceSettings?.catalog.map((m) => m.model)).toContain(
        "gpt-4o-transcribe",
      );

      // 2. PUT /api/ai/settings/voice without CSRF is rejected with 403
      const noCsrfVoicePut = await app.request(`${ORIGIN}/api/ai/settings/voice`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Origin: ORIGIN },
        body: JSON.stringify({ provider: "openai", model: "gpt-4o-transcribe" }),
      });
      expect(noCsrfVoicePut.status).toBe(403);

      // 3. PUT /api/ai/settings/voice rejects non-STT providers (e.g. anthropic)
      const badProviderPut = await app.request(`${ORIGIN}/api/ai/settings/voice`, {
        method: "PUT",
        headers: { ...authHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ provider: "anthropic", model: "claude-sonnet-5-5" }),
      });
      expect(badProviderPut.status).toBe(400);

      // 4. PUT /api/ai/settings/voice persists override
      const saveVoiceRes = await app.request(`${ORIGIN}/api/ai/settings/voice`, {
        method: "PUT",
        headers: { ...authHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ provider: "openai", model: "gpt-4o-transcribe" }),
      });
      expect(saveVoiceRes.status).toBe(200);
      const savedVoiceSnap = (await saveVoiceRes.json()) as {
        voiceSettings?: {
          source: string;
          effective: { provider: string; model: string } | null;
          override: { provider: string; model: string } | null;
        };
      };
      expect(savedVoiceSnap.voiceSettings?.source).toBe("override");
      expect(savedVoiceSnap.voiceSettings?.effective).toEqual({
        provider: "openai",
        model: "gpt-4o-transcribe",
      });
      expect(savedVoiceSnap.voiceSettings?.override).toEqual({
        provider: "openai",
        model: "gpt-4o-transcribe",
      });

      // 5. POST /api/chat/transcribe without CSRF is rejected with 403
      const noCsrfTranscribe = await app.request(`${ORIGIN}/api/chat/transcribe`, {
        method: "POST",
        headers: {
          Origin: ORIGIN,
          "Content-Type": "audio/webm",
        },
        body: new Uint8Array([1, 2, 3, 4]),
      });
      expect(noCsrfTranscribe.status).toBe(403);

      // 6. POST /api/chat/transcribe with CSRF honors persisted voice override (raw audio/webm)
      const transcribeRes = await app.request(`${ORIGIN}/api/chat/transcribe`, {
        method: "POST",
        headers: {
          ...authHeaders,
          "Content-Type": "audio/webm",
          "X-Pelen-Filename": "clip.webm",
          "X-Pelen-Language": "en-US",
        },
        body: new Uint8Array([1, 2, 3, 4]),
      });
      expect(transcribeRes.status).toBe(200);
      const transcript = (await transcribeRes.json()) as {
        text: string;
        route: { provider: string; model: string };
        language?: string;
      };
      expect(transcript.text).toBe("Summarize the latest security findings and warnings");
      expect(transcript.route).toEqual({
        provider: "openai",
        model: "gpt-4o-transcribe",
      });
      expect(transcript.language).toBe("en-US");

      // 7. DELETE /api/ai/settings/voice resets override and subsequent multipart transcription uses default
      const resetVoiceRes = await app.request(`${ORIGIN}/api/ai/settings/voice`, {
        method: "DELETE",
        headers: authHeaders,
      });
      expect(resetVoiceRes.status).toBe(200);
      const resetVoiceSnap = (await resetVoiceRes.json()) as {
        voiceSettings?: {
          source: string;
          effective: { provider: string; model: string } | null;
          override: { provider: string; model: string } | null;
        };
      };
      expect(resetVoiceSnap.voiceSettings?.source).toBe("defaults");
      expect(resetVoiceSnap.voiceSettings?.override).toBeNull();
      expect(resetVoiceSnap.voiceSettings?.effective).toEqual({
        provider: "openai",
        model: "gpt-4o-mini-transcribe",
      });

      const formAfterReset = new FormData();
      formAfterReset.set(
        "file",
        new File([new Uint8Array([5, 6, 7, 8])], "clip.ogg", { type: "audio/ogg" }),
      );
      const afterResetRes = await app.request(`${ORIGIN}/api/chat/transcribe`, {
        method: "POST",
        headers: authHeaders,
        body: formAfterReset,
      });
      expect(afterResetRes.status).toBe(200);
      const afterResetTranscript = (await afterResetRes.json()) as {
        route: { provider: string; model: string };
      };
      expect(afterResetTranscript.route).toEqual({
        provider: "openai",
        model: "gpt-4o-mini-transcribe",
      });
    } finally {
      await runtime.stop();
    }
  });

  test("enforces BASHO_AUTH_TOKEN on /api/ai/settings/voice and /api/chat/transcribe", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth({ token: "operator-secret-token" });
    const app = createApp({
      runtime,
      auth,
      demo: true,
      peer: () => "198.51.100.10",
    });

    try {
      const unauthVoicePut = await app.request(`${ORIGIN}/api/ai/settings/voice`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: "openai", model: "gpt-4o-transcribe" }),
      });
      expect(unauthVoicePut.status).toBe(401);

      const unauthVoiceDel = await app.request(`${ORIGIN}/api/ai/settings/voice`, {
        method: "DELETE",
      });
      expect(unauthVoiceDel.status).toBe(401);

      const unauthTranscribe = await app.request(`${ORIGIN}/api/chat/transcribe`, {
        method: "POST",
        headers: { "Content-Type": "audio/webm" },
        body: new Uint8Array([1, 2, 3]),
      });
      expect(unauthTranscribe.status).toBe(401);

      const authTranscribe = await app.request(`${ORIGIN}/api/chat/transcribe`, {
        method: "POST",
        headers: {
          Authorization: "Bearer operator-secret-token",
          "Content-Type": "audio/webm",
        },
        body: new Uint8Array([1, 2, 3]),
      });
      expect(authTranscribe.status).toBe(200);
    } finally {
      await runtime.stop();
    }
  });

  test("createSecurityAiRouter transcribes via OpenAI safe fetcher and rejects invalid JSON transcription envelopes", async () => {
    const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });
    const seenUrls: string[] = [];
    let returnInvalid = false;

    const bundle = createSecurityAiRouter(settings, TEST_SECRETS, {
      cooldowns: memoryCooldownStore(),
      fetcher: async (url) => {
        seenUrls.push(url);
        if (returnInvalid) {
          return Response.json({ unexpected: 123 });
        }
        return Response.json({ text: "Check port 8188 exposure", language: "en", duration: 1.8 });
      },
    });

    const ok = await bundle.router.transcribe({
      audio: new Uint8Array([1, 2, 3, 4]),
      mimeType: "audio/webm",
      language: "en-US",
    });
    expect(seenUrls).toEqual(["https://api.openai.com/v1/audio/transcriptions"]);
    expect(ok.text).toBe("Check port 8188 exposure");
    expect(ok.route).toEqual({ provider: "openai", model: "gpt-4o-mini-transcribe" });

    returnInvalid = true;
    await expect(
      bundle.router.transcribe({
        audio: new Uint8Array([1, 2, 3, 4]),
        mimeType: "audio/webm",
      }),
    ).rejects.toThrow();
  });

  test("POST /api/chat/transcribe returns 415 on unsupported media type, 400 on empty audio, and 503 when pelen runtime is unavailable", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth({});
    const app = createApp({
      runtime,
      auth,
      demo: true,
      peer: () => "127.0.0.1",
    });

    try {
      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const authHeaders = {
        Cookie: cookie,
        Origin: ORIGIN,
        "X-CSRF-Token": csrfToken,
      };

      const badMedia = await app.request(`${ORIGIN}/api/chat/transcribe`, {
        method: "POST",
        headers: {
          ...authHeaders,
          "Content-Type": "text/plain",
        },
        body: "not audio",
      });
      expect(badMedia.status).toBe(415);

      const emptyAudio = await app.request(`${ORIGIN}/api/chat/transcribe`, {
        method: "POST",
        headers: {
          ...authHeaders,
          "Content-Type": "audio/webm",
        },
        body: new Uint8Array(0),
      });
      expect(emptyAudio.status).toBe(400);
    } finally {
      await runtime.stop();
    }

    // Runtime without pelen context returns 503 on /api/chat/transcribe and /api/ai/settings/voice
    const bareRuntime = createDemoSecurityRuntime();
    try {
      const noPelenRuntime = {
        ...bareRuntime,
        pelen: undefined,
      };
      const unavailableApp = createApp({
        runtime: noPelenRuntime,
        auth,
        demo: true,
        peer: () => "127.0.0.1",
      });

      const unavailTranscribe = await unavailableApp.request(`${ORIGIN}/api/chat/transcribe`, {
        method: "POST",
        headers: { "Content-Type": "audio/webm" },
        body: new Uint8Array([1, 2, 3]),
      });
      expect(unavailTranscribe.status).toBe(503);

      const unavailVoice = await unavailableApp.request(`${ORIGIN}/api/ai/settings/voice`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: "openai", model: "gpt-4o-mini-transcribe" }),
      });
      expect(unavailVoice.status).toBe(503);
    } finally {
      await bareRuntime.stop();
    }
  });

  test("kerf mode with LMSTUDIO_BASE_URL and unset OPENAI_API_KEY does not expose LM Studio chat LLM as a ready STT route", async () => {
    const store = new SecurityStore(":memory:");
    try {
      const { settings, secrets } = loadSecurityConfig({
        env: {
          LMSTUDIO_BASE_URL: "http://127.0.0.1:1234/v1",
          LMSTUDIO_MODEL: "qwen4-35b-a3b",
        },
        fileConfig: {},
      });
      let lmstudioTranscribeCalls = 0;
      const bundle = createSecurityAiRouter(settings, secrets, {
        cooldowns: memoryCooldownStore(),
        fetcher: async (url) => {
          if (url.includes("127.0.0.1:1234")) {
            lmstudioTranscribeCalls += 1;
          }
          return Response.json({ text: "should not hit lmstudio" });
        },
      });
      const aiStores = createBashoAiSettingsStores<string>(store);
      const service = createAiSettingsService<string>({
        router: bundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        getVoiceOverride: aiStores.getVoiceOverride,
        setVoiceOverride: aiStores.setVoiceOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });

      const snap = await service.get("operator");
      expect(snap.voiceSettings).toBeDefined();
      expect(snap.voiceSettings?.routes).toEqual([
        { provider: "openai", model: "gpt-4o-mini-transcribe" },
      ]);
      expect(snap.voiceSettings?.effective).toBeNull();

      await expect(
        bundle.router.transcribe({
          audio: new Uint8Array([1, 2, 3, 4]),
          mimeType: "audio/webm",
        }),
      ).rejects.toThrow();
      expect(lmstudioTranscribeCalls).toBe(0);
    } finally {
      store.close();
    }
  });

  test("AiSettingsService exposes gemini provider with gemini-3.8-flash default and live model discovery", async () => {
    const store = new SecurityStore(":memory:");
    try {
      const { settings, secrets } = loadSecurityConfig({
        env: {
          GEMINI_API_KEY: "test-gemini-key",
        },
        fileConfig: {},
      });
      const bundle = createSecurityAiRouter(settings, secrets, {
        cooldowns: memoryCooldownStore(),
        fetcher: async (url) => {
          if (url.startsWith("https://generativelanguage.googleapis.com/v1beta/models")) {
            return Response.json({
              models: [
                {
                  name: "models/gemini-3.8-flash",
                  displayName: "Gemini 3.8 Flash",
                  supportedGenerationMethods: ["generateContent"],
                },
                {
                  name: "models/gemini-4-hydrogen",
                  displayName: "Gemini 4 Hydrogen",
                  supportedGenerationMethods: ["generateContent"],
                },
                {
                  name: "models/gemini-4-carbon",
                  displayName: "Gemini 4 Carbon",
                  supportedGenerationMethods: ["generateContent"],
                },
              ],
            });
          }
          return new Response("not found", { status: 404 });
        },
      });
      const aiStores = createBashoAiSettingsStores<string>(store);
      const service = createAiSettingsService<string>({
        router: bundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
        quickPicks: bundle.quickPicks,
      });

      const snapshot = await service.get("operator");
      expect(snapshot.providers.map((p) => p.id)).toEqual([
        "opencode-go",
        "openai",
        "anthropic",
        "gemini",
      ]);
      expect(snapshot.effective).toEqual({
        provider: "gemini",
        model: "gemini-3.8-flash",
      });
      expect(snapshot.quickPicks.map((pick) => `${pick.provider}/${pick.model}`)).toEqual([
        "gemini/gemini-3.8-flash",
        "gemini/gemini-4-hydrogen",
        "gemini/gemini-4-carbon",
      ]);

      const discovery = await bundle.router.modelSettings!.listProviderModels("gemini", {
        refresh: true,
      });
      expect(discovery.models.map((m) => m.id)).toEqual([
        "gemini-3.8-flash",
        "gemini-4-hydrogen",
        "gemini-4-carbon",
      ]);
    } finally {
      store.close();
    }
  });
});

function openaiSseResponse(text: string, model = "gpt-6-luna"): Response {
  const payload = [
    `data: ${JSON.stringify({
      id: "chatcmpl-sse-test",
      object: "chat.completion.chunk",
      created: 0,
      model,
      choices: [{ index: 0, delta: { role: "assistant", content: text }, finish_reason: null }],
    })}\n\n`,
    `data: ${JSON.stringify({
      id: "chatcmpl-sse-test",
      object: "chat.completion.chunk",
      created: 0,
      model,
      choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
      usage: { prompt_tokens: 10, completion_tokens: 6, total_tokens: 16 },
    })}\n\n`,
    "data: [DONE]\n\n",
  ].join("");
  return new Response(payload, {
    status: 200,
    headers: { "Content-Type": "text/event-stream; charset=utf-8" },
  });
}

function anthropicSseResponse(text: string, model = "claude-haiku-5-5"): Response {
  const payload = [
    `event: message_start\ndata: ${JSON.stringify({
      type: "message_start",
      message: {
        id: "msg_sse_test",
        type: "message",
        role: "assistant",
        model,
        content: [],
        usage: { input_tokens: 10, output_tokens: 0 },
      },
    })}\n\n`,
    `event: content_block_start\ndata: ${JSON.stringify({
      type: "content_block_start",
      index: 0,
      content_block: { type: "text", text: "" },
    })}\n\n`,
    `event: content_block_delta\ndata: ${JSON.stringify({
      type: "content_block_delta",
      index: 0,
      delta: { type: "text_delta", text },
    })}\n\n`,
    `event: content_block_stop\ndata: ${JSON.stringify({
      type: "content_block_stop",
      index: 0,
    })}\n\n`,
    `event: message_delta\ndata: ${JSON.stringify({
      type: "message_delta",
      delta: { stop_reason: "end_turn" },
      usage: { output_tokens: 6 },
    })}\n\n`,
    `event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`,
  ].join("");
  return new Response(payload, {
    status: 200,
    headers: { "Content-Type": "text/event-stream; charset=utf-8" },
  });
}

function buildLivePelenChatApp(fetcher: HttpFetcher) {
  const store = new SecurityStore(":memory:");
  const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });
  const bundle = createSecurityAiRouter(settings, TEST_SECRETS, {
    fetcher,
    cooldowns: memoryCooldownStore(),
  });
  const aiStores = createBashoAiSettingsStores<string>(store);
  const chatSessionStore = createBashoChatSessionStore<string>(store, {
    secrets: TEST_SECRETS,
  });
  const aiSettingsService = createAiSettingsService<string>({
    router: bundle.router,
    getOverride: aiStores.getOverride,
    setOverride: aiStores.setOverride,
    ladderStore: aiStores.ladderStore,
    disabledModelStore: aiStores.disabledModelStore,
    quickPicks: bundle.quickPicks,
    ...(bundle.defaultRoute ? { defaults: bundle.defaultRoute } : {}),
  });
  const baseRuntime = createDemoSecurityRuntime();
  const runtime = {
    ...baseRuntime,
    pelen: {
      router: bundle.router,
      aiSettingsService,
      getOverride: aiStores.getOverride,
      setOverride: aiStores.setOverride,
      ladderStore: aiStores.ladderStore,
      disabledModelStore: aiStores.disabledModelStore,
      quickPicks: bundle.quickPicks,
      ...(bundle.defaultRoute ? { defaultRoute: bundle.defaultRoute } : {}),
      chatSessionStore,
      redactError: (message: string) => redactSecrets(message, TEST_SECRETS),
    },
    async stop() {
      await baseRuntime.stop();
      store.close();
    },
  };
  const auth = createSecurityAuth({});
  const app = createApp({
    runtime,
    auth,
    demo: true,
    peer: () => "127.0.0.1",
  });
  return { app, runtime, aiSettingsService, aiStores };
}

describe("Auth error fallback and redacted diagnostics in /api/chat and routing", () => {
  test("POST /api/chat falls back from 401 opencode-go to openai SSE stream on default ladder", async () => {
    const hitHosts: string[] = [];
    const { app, runtime } = buildLivePelenChatApp(async (url) => {
      const host = new URL(url).hostname;
      hitHosts.push(host);
      if (host === "opencode.ai") {
        return Response.json(
          { error: { message: `Invalid key ${TEST_SECRETS.aiKey}` } },
          { status: 401 },
        );
      }
      return openaiSseResponse("Host posture verified via OpenAI fallback.");
    });

    try {
      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const res = await app.request(`${ORIGIN}/api/chat`, {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: ORIGIN,
          "X-CSRF-Token": csrfToken,
          "Content-Type": "application/json",
          Accept: "text/event-stream",
          [CHAT_PROTOCOL_HEADER]: String(CHAT_PROTOCOL_VERSION),
        },
        body: JSON.stringify({
          message: { content: "Summarize current host posture." },
        }),
      });

      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toContain("text/event-stream");
      const sse = await res.text();
      expect(sse).toContain('"type":"session"');
      expect(sse).toContain("Host posture verified via OpenAI fallback.");
      expect(sse).toContain('"type":"done"');
      expect(sse).toContain('"provider":"openai"');
      expect(sse).not.toContain(TEST_SECRETS.aiKey);
      expect(hitHosts).toEqual(["opencode.ai", "api.openai.com"]);
    } finally {
      await runtime.stop();
    }
  });

  test("POST /api/chat falls back from 403 opencode-go to anthropic on saved subset ladder", async () => {
    const hitHosts: string[] = [];
    const { app, runtime, aiSettingsService } = buildLivePelenChatApp(async (url) => {
      const host = new URL(url).hostname;
      hitHosts.push(host);
      if (host === "opencode.ai") {
        return Response.json(
          { error: { message: "Forbidden API key" } },
          { status: 403 },
        );
      }
      return anthropicSseResponse("Host posture verified via Anthropic subset ladder.");
    });

    try {
      const snap = await aiSettingsService.get("operator");
      await aiSettingsService.ladder!.save("operator", {
        expectedRevision: snap.ladderSettings!.revision,
        routes: [
          { provider: "opencode-go", model: "deepseek-v4.1-flash" },
          { provider: "anthropic", model: "claude-haiku-5-5" },
        ],
      });
      hitHosts.length = 0;

      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const res = await app.request(`${ORIGIN}/api/chat`, {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: ORIGIN,
          "X-CSRF-Token": csrfToken,
          "Content-Type": "application/json",
          Accept: "text/event-stream",
          [CHAT_PROTOCOL_HEADER]: String(CHAT_PROTOCOL_VERSION),
        },
        body: JSON.stringify({
          message: { content: "Check host posture." },
        }),
      });

      expect(res.status).toBe(200);
      const sse = await res.text();
      expect(sse).toContain("Host posture verified via Anthropic subset ladder.");
      expect(sse).toContain('"type":"done"');
      expect(sse).toContain('"provider":"anthropic"');
      expect(hitHosts).toEqual(["opencode.ai", "api.anthropic.com"]);
    } finally {
      await runtime.stop();
    }
  });

  test("POST /api/chat logs redacted provider/route diagnostics and emits safe error when all providers fail auth", async () => {
    const hitHosts: string[] = [];
    const { app, runtime } = buildLivePelenChatApp(async (url) => {
      const host = new URL(url).hostname;
      hitHosts.push(host);
      return Response.json(
        {
          error: {
            message: `Denied for ${TEST_SECRETS.aiKey} ${TEST_SECRETS.openaiApiKey} ${TEST_SECRETS.anthropicApiKey}`,
          },
        },
        { status: host === "api.anthropic.com" ? 403 : 401 },
      );
    });

    const warnSpy = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const res = await app.request(`${ORIGIN}/api/chat`, {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: ORIGIN,
          "X-CSRF-Token": csrfToken,
          "Content-Type": "application/json",
          Accept: "text/event-stream",
          [CHAT_PROTOCOL_HEADER]: String(CHAT_PROTOCOL_VERSION),
        },
        body: JSON.stringify({
          message: { content: "Check host posture." },
        }),
      });

      expect(res.status).toBe(200);
      const sse = await res.text();
      expect(sse).toContain('"type":"error"');
      expect(sse).toContain('"code":"unavailable"');
      expect(hitHosts).toEqual(["opencode.ai", "api.openai.com", "api.anthropic.com"]);

      for (const secret of Object.values(TEST_SECRETS)) {
        expect(sse).not.toContain(secret);
      }

      const chatLogs = warnSpy.mock.calls
        .filter((call) => call[0] === "[pelen:chat]")
        .map((call) => String(call[1] ?? ""));
      expect(chatLogs.length).toBeGreaterThanOrEqual(1);
      const logged = chatLogs.join("\n");
      expect(logged).toContain("code=routes_exhausted");
      expect(logged).toContain("opencode-go/deepseek-v4.1-flash:failed(auth)");
      expect(logged).toContain("openai/gpt-6-luna:failed(auth)");
      expect(logged).toContain("anthropic/claude-haiku-5-5:failed(auth)");
      for (const secret of Object.values(TEST_SECRETS)) {
        expect(logged).not.toContain(secret);
      }
    } finally {
      warnSpy.mockRestore();
      await runtime.stop();
    }
  });

  test("resolveEffectiveAuditRouting drops stale overrides when a cloud provider API key is removed or model is disabled", async () => {
    const { resolveEffectiveAuditRouting } = await import("../../src/security/runtime");
    const store = new SecurityStore(":memory:");
    try {
      const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });
      const aiStores = createBashoAiSettingsStores<string>(store);
      aiStores.setOverride("operator", { provider: "opencode-go", model: "deepseek-v4.1-flash" });

      // Restart without OPENCODE_API_KEY (only openai and anthropic configured).
      const noGoBundle = createSecurityAiRouter(
        settings,
        {
          openaiApiKey: TEST_SECRETS.openaiApiKey,
          anthropicApiKey: TEST_SECRETS.anthropicApiKey,
        },
        { cooldowns: memoryCooldownStore() },
      );
      const noGoService = createAiSettingsService<string>({
        router: noGoBundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });

      const resolvedUnconfigured = await resolveEffectiveAuditRouting({
        router: noGoBundle.router,
        aiSettingsService: noGoService,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });
      expect(resolvedUnconfigured.override).toBeUndefined();

      // When provider is configured again but model is disabled, override is also dropped.
      const fullBundle = createSecurityAiRouter(settings, TEST_SECRETS, {
        cooldowns: memoryCooldownStore(),
      });
      const fullService = createAiSettingsService<string>({
        router: fullBundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });
      await aiStores.disabledModelStore.setDisabled(
        "operator",
        { provider: "opencode-go", model: "deepseek-v4.1-flash" },
        true,
      );
      const resolvedDisabled = await resolveEffectiveAuditRouting({
        router: fullBundle.router,
        aiSettingsService: fullService,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
      });
      expect(resolvedDisabled.override).toBeUndefined();
    } finally {
      store.close();
    }
  });

  test("formatPelenErrorForLog formats PelenError, RoutesExhaustedError, and wrapped causes while redacting secrets", () => {
    const redact = (msg: string) => redactSecrets(msg, TEST_SECRETS);

    const authErr = new PelenError("auth", {
      route: { provider: "opencode-go", model: "deepseek-v4.1-flash" },
      status: 401,
    });
    expect(formatPelenErrorForLog(authErr, redact)).toBe(
      "Provider authentication failed [code=auth provider=opencode-go route=opencode-go/deepseek-v4.1-flash status=401]",
    );

    const rateErr = new PelenError("rate_limited", {
      route: { provider: "openai", model: "gpt-6-luna" },
      status: 429,
      retryAfterMs: 30_000,
    });
    expect(formatPelenErrorForLog(rateErr, redact)).toBe(
      "Provider rate limit exceeded [code=rate_limited provider=openai route=openai/gpt-6-luna status=429 retryAfterMs=30000]",
    );

    const exhaustedErr = new RoutesExhaustedError([
      {
        route: { provider: "opencode-go", model: "deepseek-v4.1-flash" },
        outcome: "failed",
        code: "auth",
      },
      {
        route: { provider: "openai", model: "gpt-6-luna" },
        outcome: "skipped",
        reason: "cooldown",
      },
    ]);
    expect(formatPelenErrorForLog(exhaustedErr, redact)).toBe(
      "All routes were exhausted [code=routes_exhausted attempts=opencode-go/deepseek-v4.1-flash:failed(auth), openai/gpt-6-luna:skipped(cooldown)]",
    );

    const wrapped = new Error(
      `Upstream failed with ${TEST_SECRETS.aiKey} Bearer leaked-bearer-token x-api-key: leaked-anthropic-key`,
      { cause: authErr },
    );
    const formattedWrapped = formatPelenErrorForLog(wrapped, redact);
    expect(formattedWrapped).toContain(
      "[cause: code=auth provider=opencode-go route=opencode-go/deepseek-v4.1-flash status=401]",
    );
    expect(formattedWrapped).not.toContain(TEST_SECRETS.aiKey);
    expect(formattedWrapped).not.toContain("leaked-bearer-token");
    expect(formattedWrapped).not.toContain("leaked-anthropic-key");
  });

  test("POST /api/chat recovers to configured ladder when persisted override provider key is removed", async () => {
    const store = new SecurityStore(":memory:");
    const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });
    const aiStores = createBashoAiSettingsStores<string>(store);
    aiStores.setOverride("operator", { provider: "opencode-go", model: "deepseek-v4.1-flash" });

    const hitHosts: string[] = [];
    const noGoSecrets = {
      openaiApiKey: TEST_SECRETS.openaiApiKey,
      anthropicApiKey: TEST_SECRETS.anthropicApiKey,
    };
    const bundle = createSecurityAiRouter(settings, noGoSecrets, {
      cooldowns: memoryCooldownStore(),
      fetcher: async (url) => {
        hitHosts.push(new URL(url).hostname);
        return openaiSseResponse("Recovered after OPENCODE_API_KEY removal.");
      },
    });
    const chatSessionStore = createBashoChatSessionStore<string>(store, {
      secrets: noGoSecrets,
    });
    const aiSettingsService = createAiSettingsService<string>({
      router: bundle.router,
      getOverride: aiStores.getOverride,
      setOverride: aiStores.setOverride,
      ladderStore: aiStores.ladderStore,
      disabledModelStore: aiStores.disabledModelStore,
      quickPicks: bundle.quickPicks,
    });
    const baseRuntime = createDemoSecurityRuntime();
    const runtime = {
      ...baseRuntime,
      pelen: {
        router: bundle.router,
        aiSettingsService,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
        quickPicks: bundle.quickPicks,
        chatSessionStore,
        redactError: (message: string) => redactSecrets(message, noGoSecrets),
      },
      async stop() {
        await baseRuntime.stop();
        store.close();
      },
    };
    const app = createApp({
      runtime,
      auth: createSecurityAuth({}),
      demo: true,
      peer: () => "127.0.0.1",
    });

    try {
      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const res = await app.request(`${ORIGIN}/api/chat`, {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: ORIGIN,
          "X-CSRF-Token": csrfToken,
          "Content-Type": "application/json",
          Accept: "text/event-stream",
          [CHAT_PROTOCOL_HEADER]: String(CHAT_PROTOCOL_VERSION),
        },
        body: JSON.stringify({ message: { content: "Status check." } }),
      });
      expect(res.status).toBe(200);
      const sse = await res.text();
      expect(sse).toContain("Recovered after OPENCODE_API_KEY removal.");
      expect(sse).toContain('"provider":"openai"');
      expect(hitHosts).toEqual(["api.openai.com"]);
    } finally {
      await runtime.stop();
    }
  });
});
