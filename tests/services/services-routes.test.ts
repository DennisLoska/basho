import { describe, expect, test } from "bun:test";
import { createApp } from "../../src/main";
import { createSecurityAuth } from "../../src/security/auth";
import { createDemoSecurityRuntime } from "../../src/security/demo";
import type { ServiceConfigEntry } from "../../src/services/registry";
import type { RestartUnitResult } from "../../src/services/systemd";

const LOCAL_ORIGIN = "http://localhost";
const TAILSCALE_ORIGIN = "http://100.64.0.12";
const LOOPBACK_PEER = "127.0.0.1";
const TAILSCALE_PEER = "100.64.0.12";
const REMOTE_PEER = "198.51.100.42";
const FIXTURE_TOKEN = "fixture-restart-secret-token";

function cookieHeader(response: Response): string {
  const headers = response.headers as Headers & { getSetCookie?: () => string[] };
  const list =
    typeof headers.getSetCookie === "function"
      ? headers.getSetCookie()
      : response.headers.get("set-cookie")
        ? [response.headers.get("set-cookie")!]
        : [];
  return list
    .map((v) => v.split(";")[0]?.trim() ?? "")
    .filter((v) => v.length > 0)
    .join("; ");
}

async function fetchCsrfSession(
  app: ReturnType<typeof createApp>,
  origin = LOCAL_ORIGIN,
): Promise<{ cookie: string; csrf: string }> {
  const res = await app.request(`${origin}/api/security/session`, {
    headers: { accept: "application/json" },
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { csrfToken: string | null };
  expect(typeof body.csrfToken).toBe("string");
  return { cookie: cookieHeader(res), csrf: body.csrfToken! };
}

const FIXTURE_CONFIGS: ServiceConfigEntry[] = [
  {
    id: "art-attack",
    name: "Art-Attack",
    description: "Studio UI",
    category: "service",
    optional: false,
    port: 3006,
    probeUrl: "http://127.0.0.1:3006",
    systemdUnit: "art-attack-ui.service",
  },
  {
    id: "lothendil",
    name: "Lothendil",
    description: "Local dev app without systemd",
    category: "dev",
    optional: true,
    port: 8081,
    probeUrl: "http://127.0.0.1:8081",
  },
  {
    id: "basho",
    name: "Basho",
    description: "Self service",
    category: "service",
    optional: false,
    port: 6969,
    probeUrl: "http://127.0.0.1:6969",
    systemdUnit: "basho.service",
  },
];

describe("POST /api/services/:id/restart security, allowlist, and demo behavior", () => {
  test("enforces SecurityAuth CSRF, Origin, and peer checks in tokenless and token modes", async () => {
    const restarted: string[] = [];
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth();
    let currentPeer = LOOPBACK_PEER;

    const app = createApp({
      runtime,
      auth,
      peer: () => currentPeer,
      demo: false,
      getServiceConfigs: () => FIXTURE_CONFIGS,
      restartSystemdUnit: async (unit): Promise<RestartUnitResult> => {
        restarted.push(unit);
        return { ok: true, unit };
      },
    });

    try {
      // 1. Missing CSRF fails 403 even on loopback
      const noCsrf = await app.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: { origin: LOCAL_ORIGIN, accept: "application/json" },
      });
      expect(noCsrf.status).toBe(403);
      expect(restarted).toEqual([]);

      // 2. Valid loopback session + CSRF succeeds
      const local = await fetchCsrfSession(app, LOCAL_ORIGIN);
      const okLocal = await app.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie: local.cookie,
          "x-csrf-token": local.csrf,
          accept: "application/json",
        },
      });
      expect(okLocal.status).toBe(200);
      expect(okLocal.headers.get("cache-control")).toContain("no-store");
      const okJson = (await okLocal.json()) as { ok: boolean; id: string; unit: string };
      expect(okJson.ok).toBe(true);
      expect(okJson.id).toBe("art-attack");
      expect(okJson.unit).toBe("art-attack-ui.service");
      expect(restarted).toEqual(["art-attack-ui.service"]);

      // 3. Cross-origin request rejected with 403
      const badOrigin = await app.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: {
          origin: "https://evil.example",
          cookie: local.cookie,
          "x-csrf-token": local.csrf,
          accept: "application/json",
        },
      });
      expect(badOrigin.status).toBe(403);

      // 4. Spoofed proxy headers rejected with 403
      const proxySpoof = await app.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie: local.cookie,
          "x-csrf-token": local.csrf,
          "x-forwarded-for": "127.0.0.1",
          accept: "application/json",
        },
      });
      expect(proxySpoof.status).toBe(403);

      // 5. Direct Tailscale peer with valid CSRF succeeds
      currentPeer = TAILSCALE_PEER;
      const ts = await fetchCsrfSession(app, TAILSCALE_ORIGIN);
      const okTs = await app.request(`${TAILSCALE_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: {
          origin: TAILSCALE_ORIGIN,
          cookie: ts.cookie,
          "x-csrf-token": ts.csrf,
          accept: "application/json",
        },
      });
      expect(okTs.status).toBe(200);

      // 6. Remote non-Tailscale peer rejected with 403
      currentPeer = REMOTE_PEER;
      const remoteRes = await app.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie: local.cookie,
          "x-csrf-token": local.csrf,
          accept: "application/json",
        },
      });
      expect(remoteRes.status).toBe(403);
    } finally {
      await runtime.stop();
    }

    // 7. Token mode rejects anonymous with 401 and accepts valid Bearer token
    const tokenRuntime = createDemoSecurityRuntime();
    const tokenAuth = createSecurityAuth({ token: FIXTURE_TOKEN });
    const tokenRestarted: string[] = [];
    const tokenApp = createApp({
      runtime: tokenRuntime,
      auth: tokenAuth,
      peer: () => REMOTE_PEER,
      demo: false,
      getServiceConfigs: () => FIXTURE_CONFIGS,
      restartSystemdUnit: async (unit): Promise<RestartUnitResult> => {
        tokenRestarted.push(unit);
        return { ok: true, unit };
      },
    });
    try {
      const anon = await tokenApp.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: { origin: LOCAL_ORIGIN, accept: "application/json" },
      });
      expect(anon.status).toBe(401);

      const bearerOk = await tokenApp.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${FIXTURE_TOKEN}`,
          origin: LOCAL_ORIGIN,
          accept: "application/json",
        },
      });
      expect(bearerOk.status).toBe(200);
      expect(tokenRestarted).toEqual(["art-attack-ui.service"]);
    } finally {
      await tokenRuntime.stop();
    }
  });

  test("rejects unknown service IDs (404), non-systemd services (400), basho.service (403), and concurrent duplicates (409)", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth();
    let releaseRestart!: () => void;
    let startedRestart!: () => void;
    const restartStarted = new Promise<void>((resolve) => {
      startedRestart = resolve;
    });
    const restartGate = new Promise<void>((resolve) => {
      releaseRestart = resolve;
    });

    const restarted: string[] = [];
    const app = createApp({
      runtime,
      auth,
      peer: () => LOOPBACK_PEER,
      demo: false,
      getServiceConfigs: () => FIXTURE_CONFIGS,
      restartSystemdUnit: async (unit): Promise<RestartUnitResult> => {
        restarted.push(unit);
        startedRestart();
        await restartGate;
        return { ok: true, unit };
      },
    });

    try {
      const { cookie, csrf } = await fetchCsrfSession(app);
      const authHeaders = {
        origin: LOCAL_ORIGIN,
        cookie,
        "x-csrf-token": csrf,
        accept: "application/json",
      };

      // Non-systemd service rejected with 400
      const nonSystemd = await app.request(`${LOCAL_ORIGIN}/api/services/lothendil/restart`, {
        method: "POST",
        headers: authHeaders,
      });
      expect(nonSystemd.status).toBe(400);

      // Self-service basho.service rejected with 403
      const selfService = await app.request(`${LOCAL_ORIGIN}/api/services/basho/restart`, {
        method: "POST",
        headers: authHeaders,
      });
      expect(selfService.status).toBe(403);

      // Unknown service ID rejected with 404
      const unknownService = await app.request(`${LOCAL_ORIGIN}/api/services/sshd/restart`, {
        method: "POST",
        headers: authHeaders,
      });
      expect(unknownService.status).toBe(404);

      // Malformed ID rejected with 400
      const malformedId = await app.request(`${LOCAL_ORIGIN}/api/services/Bad_ID!/restart`, {
        method: "POST",
        headers: authHeaders,
      });
      expect(malformedId.status).toBe(400);

      // Concurrent duplicate restart rejected with 409
      const firstPromise = app.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: authHeaders,
      });
      await restartStarted;

      const second = await app.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: authHeaders,
      });
      expect(second.status).toBe(409);

      releaseRestart();
      const first = await firstPromise;
      expect(first.status).toBe(200);
      expect(restarted).toEqual(["art-attack-ui.service"]);
    } finally {
      releaseRestart();
      await runtime.stop();
    }
  });

  test("demo mode simulates restart for demo systemd services without spawning systemctl and blocks basho.service or non-systemd", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth();
    let realRestartCalls = 0;

    const app = createApp({
      runtime,
      auth,
      peer: () => LOOPBACK_PEER,
      demo: true,
      restartSystemdUnit: async (unit): Promise<RestartUnitResult> => {
        realRestartCalls += 1;
        return { ok: true, unit };
      },
    });

    try {
      const { cookie, csrf } = await fetchCsrfSession(app);
      const authHeaders = {
        origin: LOCAL_ORIGIN,
        cookie,
        "x-csrf-token": csrf,
        accept: "application/json",
      };

      const res = await app.request(`${LOCAL_ORIGIN}/api/services/comfyui/restart`, {
        method: "POST",
        headers: authHeaders,
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { ok: boolean; demo?: boolean; unit?: string };
      expect(body.ok).toBe(true);
      expect(body.demo).toBe(true);
      expect(body.unit).toBe("comfyui.service");
      expect(realRestartCalls).toBe(0);

      // basho.service blocked even in demo mode
      const selfRes = await app.request(`${LOCAL_ORIGIN}/api/services/basho/restart`, {
        method: "POST",
        headers: authHeaders,
      });
      expect(selfRes.status).toBe(403);

      // Non-systemd demo dev service rejected with 400
      const devRes = await app.request(`${LOCAL_ORIGIN}/api/services/docs-dev/restart`, {
        method: "POST",
        headers: authHeaders,
      });
      expect(devRes.status).toBe(400);
    } finally {
      await runtime.stop();
    }
  });

  test("GET /api/services in live mode serves curated services with Tailscale metadata and invalidates cache after restart", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth();
    let resolveCalls = 0;
    let invalidateCalls = 0;

    const app = createApp({
      runtime,
      auth,
      peer: () => LOOPBACK_PEER,
      demo: false,
      getServiceConfigs: () => FIXTURE_CONFIGS,
      servicesResolver: {
        async resolve() {
          resolveCalls += 1;
          return {
            services: [
              {
                id: "art-attack",
                name: "Art-Attack",
                url: "https://node-a.example.ts.net:3443",
                urlSource: "tailscale-serve",
                tailscaleServeUrl: "https://node-a.example.ts.net:3443",
                localUrl: "http://127.0.0.1:3006",
                port: 3006,
                description: "Studio UI",
                category: "service",
                optional: false,
                online: true,
                probeOk: true,
                systemdUnit: "art-attack-ui.service",
                systemdState: "active",
                systemdSubState: "running",
                restartable: true,
              },
            ],
            tailscale: {
              available: true,
              magicDnsHost: "node-a.example.ts.net",
            },
          };
        },
        invalidate() {
          invalidateCalls += 1;
        },
      },
      restartSystemdUnit: async (unit) => ({ ok: true, unit }),
    });

    try {
      const listRes = await app.request(`${LOCAL_ORIGIN}/api/services`);
      expect(listRes.status).toBe(200);
      expect(listRes.headers.get("cache-control")).toContain("no-store");
      const listBody = (await listRes.json()) as {
        demo: boolean;
        tailscale?: { available: boolean; magicDnsHost: string | null };
        services: Array<{ id?: string; url: string; restartable?: boolean }>;
      };
      expect(listBody.demo).toBe(false);
      expect(listBody.tailscale).toEqual({
        available: true,
        magicDnsHost: "node-a.example.ts.net",
      });
      expect(listBody.services).toHaveLength(1);
      expect(listBody.services[0]?.url).toBe("https://node-a.example.ts.net:3443");
      expect(resolveCalls).toBe(1);

      const { cookie, csrf } = await fetchCsrfSession(app);
      const restartRes = await app.request(`${LOCAL_ORIGIN}/api/services/art-attack/restart`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie,
          "x-csrf-token": csrf,
          accept: "application/json",
        },
      });
      expect(restartRes.status).toBe(200);
      expect(invalidateCalls).toBe(1);
    } finally {
      await runtime.stop();
    }
  });

  test("POST /api/services/:id/start and /stop enforce auth, block basho self-control, and invalidate cache", async () => {
    const actions: Array<{ unit: string; action: string }> = [];
    let invalidateCalls = 0;
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth();

    const app = createApp({
      runtime,
      auth,
      peer: () => LOOPBACK_PEER,
      demo: false,
      getServiceConfigs: () => FIXTURE_CONFIGS,
      servicesResolver: {
        async resolve() {
          return {
            services: [],
            tailscale: { available: false, magicDnsHost: null },
          };
        },
        invalidate() {
          invalidateCalls += 1;
        },
      },
      controlSystemdUnit: async (unit, action) => {
        actions.push({ unit, action });
        return { ok: true, unit };
      },
    });

    try {
      const { cookie, csrf } = await fetchCsrfSession(app);

      const startRes = await app.request(`${LOCAL_ORIGIN}/api/services/art-attack/start`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie,
          "x-csrf-token": csrf,
          accept: "application/json",
        },
      });
      expect(startRes.status).toBe(200);
      expect(await startRes.json()).toMatchObject({
        ok: true,
        id: "art-attack",
        unit: "art-attack-ui.service",
        action: "start",
      });

      const stopRes = await app.request(`${LOCAL_ORIGIN}/api/services/art-attack/stop`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie,
          "x-csrf-token": csrf,
          accept: "application/json",
        },
      });
      expect(stopRes.status).toBe(200);
      expect(await stopRes.json()).toMatchObject({
        ok: true,
        id: "art-attack",
        unit: "art-attack-ui.service",
        action: "stop",
      });

      const stopSelf = await app.request(`${LOCAL_ORIGIN}/api/services/basho/stop`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie,
          "x-csrf-token": csrf,
          accept: "application/json",
        },
      });
      expect(stopSelf.status).toBe(403);

      expect(actions).toEqual([
        { unit: "art-attack-ui.service", action: "start" },
        { unit: "art-attack-ui.service", action: "stop" },
      ]);
      expect(invalidateCalls).toBe(2);
    } finally {
      await runtime.stop();
    }
  });

  test("POST /api/services/:id/{start,stop,restart} supports direct command services and systemd-unavailable fallback", async () => {
    const procCalls: Array<{ id: string; command?: string[]; action: string }> = [];
    let invalidateCalls = 0;
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth();

    const configs: ServiceConfigEntry[] = [
      {
        id: "node-api",
        name: "Node API",
        description: "Direct Node HTTP server",
        category: "dev",
        optional: true,
        port: 3050,
        command: ["node", "server.js"],
        cwd: "~/work/node-api",
      },
      {
        id: "hybrid-app",
        name: "Hybrid App",
        description: "Has both systemdUnit and direct command fallback",
        category: "service",
        optional: false,
        port: 3060,
        systemdUnit: "hybrid-app.service",
        command: ["bun", "run", "start"],
      },
    ];

    const app = createApp({
      runtime,
      auth,
      peer: () => LOOPBACK_PEER,
      demo: false,
      getServiceConfigs: () => configs,
      servicesResolver: {
        async resolve() {
          return {
            services: [],
            tailscale: { available: false, magicDnsHost: null },
          };
        },
        invalidate() {
          invalidateCalls += 1;
        },
      },
      controlSystemdUnit: async () => ({
        ok: false,
        code: "unavailable",
        error: "systemctl is unavailable on this host.",
      }),
      processController: {
        isRunning: () => false,
        async control(spec, action) {
          procCalls.push({ id: spec.id, command: spec.command, action });
          return { ok: true, id: spec.id, pid: 9999 };
        },
        async stopAll() {},
      },
    });

    try {
      const { cookie, csrf } = await fetchCsrfSession(app);

      const startNode = await app.request(`${LOCAL_ORIGIN}/api/services/node-api/start`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie,
          "x-csrf-token": csrf,
          accept: "application/json",
        },
      });
      expect(startNode.status).toBe(200);
      expect(await startNode.json()).toMatchObject({
        ok: true,
        id: "node-api",
        action: "start",
      });

      const stopNode = await app.request(`${LOCAL_ORIGIN}/api/services/node-api/stop`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie,
          "x-csrf-token": csrf,
          accept: "application/json",
        },
      });
      expect(stopNode.status).toBe(200);

      // hybrid-app falls back to direct command when systemd is unavailable
      const startHybrid = await app.request(`${LOCAL_ORIGIN}/api/services/hybrid-app/start`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          cookie,
          "x-csrf-token": csrf,
          accept: "application/json",
        },
      });
      expect(startHybrid.status).toBe(200);

      expect(procCalls).toEqual([
        { id: "node-api", command: ["node", "server.js"], action: "start" },
        { id: "node-api", command: ["node", "server.js"], action: "stop" },
        { id: "hybrid-app", command: ["bun", "run", "start"], action: "start" },
      ]);
      expect(invalidateCalls).toBe(3);
    } finally {
      await runtime.stop();
    }
  });
});
