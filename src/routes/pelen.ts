import { Hono } from "hono";
import { createChatEngine } from "@pelen/kit/chat/server";
import { aiSettingsFeature, chatFeature, createPelenServer } from "@pelen/kit/server";
import { createSecurityAuditorAgent } from "../security/auditor-chat";
import type { SecurityAuth } from "../security/auth";
import { resolveEffectiveAuditRouting, type SecurityRuntime } from "../security/runtime";

export interface PelenRouterOptions {
  runtime: SecurityRuntime;
  auth: SecurityAuth;
  peer: (request: Request) => string | null | undefined;
}

const UNAVAILABLE_BODY = JSON.stringify({
  error: {
    code: "unavailable",
    message: "AI settings and auditor chat are unavailable in this runtime.",
    retryable: false,
  },
});

function unavailableResponse(): Response {
  return new Response(UNAVAILABLE_BODY, {
    status: 503,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function forbiddenResponse(): Response {
  return new Response(
    JSON.stringify({
      error: {
        code: "unauthorized",
        message: "Forbidden: authorization or CSRF check failed.",
        retryable: false,
      },
    }),
    {
      status: 403,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      },
    },
  );
}

export function createBashoPelenRouter(options: PelenRouterOptions): Hono {
  const { runtime, auth, peer } = options;
  const app = new Hono();
  const pelenCtx = runtime.pelen;

  if (!pelenCtx) {
    app.all("/ai/settings", () => unavailableResponse());
    app.all("/ai/settings/*", () => unavailableResponse());
    app.all("/chat", () => unavailableResponse());
    app.all("/chat/*", () => unavailableResponse());
    return app;
  }

  const safeErrorMessage = (err: unknown): string => {
    const raw = err instanceof Error ? err.message : String(err);
    return pelenCtx.redactError ? pelenCtx.redactError(raw) : raw;
  };

  const agent = createSecurityAuditorAgent(runtime);
  const ladderService = pelenCtx.aiSettingsService.ladder;
  const chatEngine = createChatEngine<string>({
    router: pelenCtx.router,
    store: pelenCtx.chatSessionStore,
    agent,
    maxToolSteps: 6,
    resolveRouting: ladderService
      ? (ctx) =>
          resolveEffectiveAuditRouting({
            router: pelenCtx.router,
            aiSettingsService: pelenCtx.aiSettingsService,
            ladderStore: pelenCtx.ladderStore,
            disabledModelStore: pelenCtx.disabledModelStore,
            principal: ctx,
          })
      : async (ctx) => {
          const override = await pelenCtx.getOverride(ctx);
          if (override && (pelenCtx.router.modelSettings?.allows(override) ?? true)) {
            return { override };
          }
          return {};
        },
    onError: (err) => {
      console.warn("[pelen:chat]", safeErrorMessage(err));
    },
  });

  const pelenServer = createPelenServer<string>({
    basePath: "/api",
    router: pelenCtx.router,
    health: false,
    // Basho's SecurityAuth enforces strict origin, loopback/Tailscale, proxy-header,
    // session-cookie, and HMAC CSRF checks in authorize() below.
    csrf: false,
    authorize: (req) => {
      const peerIp = peer(req);
      if (!auth.authorizeRead(req, peerIp)) {
        return null;
      }
      const method = req.method.toUpperCase();
      if (method !== "GET" && method !== "HEAD") {
        if (!auth.authorizeMutation(req, peerIp)) {
          return forbiddenResponse();
        }
      }
      return "operator";
    },
    settings: aiSettingsFeature<string>({
      router: pelenCtx.router,
      getOverride: pelenCtx.getOverride,
      setOverride: pelenCtx.setOverride,
      ...(pelenCtx.router.transcriptionSettings
        ? {
            voice:
              pelenCtx.getVoiceOverride && pelenCtx.setVoiceOverride
                ? {
                    getOverride: pelenCtx.getVoiceOverride,
                    setOverride: pelenCtx.setVoiceOverride,
                  }
                : true,
          }
        : {}),
      ladder: { store: pelenCtx.ladderStore },
      models: { store: pelenCtx.disabledModelStore },
      quickPicks: pelenCtx.quickPicks,
      ...(pelenCtx.defaultRoute ? { defaults: pelenCtx.defaultRoute } : {}),
    }),
    chat: chatFeature<string>({
      engine: chatEngine,
      sessions: true,
      voice: true,
    }),
    onError: (err, info) => {
      console.warn(`[pelen:${info.feature}]`, safeErrorMessage(err));
    },
  });

  const forward = (req: Request): Promise<Response> => pelenServer(req);

  app.all("/ai/settings", (c) => forward(c.req.raw));
  app.all("/ai/settings/*", (c) => forward(c.req.raw));
  app.all("/chat", (c) => forward(c.req.raw));
  app.all("/chat/*", (c) => forward(c.req.raw));

  return app;
}
