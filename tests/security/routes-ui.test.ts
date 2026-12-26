import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, spyOn, test } from "bun:test";
import type { SystemSnapshot } from "@pelen/kit/system";
import { createApp, createServeOptions } from "../../src/main";
import { createSecurityAuth } from "../../src/security/auth";
import { createDemoSecurityRuntime } from "../../src/security/demo";
import type { SecurityView } from "../../src/security/runtime";
import type { ServiceEntry } from "../../src/services/registry";
import { scan, type ScanOptions } from "../../src/services/scanner";

const LOCAL_ORIGIN = "http://localhost";
const TAILSCALE_ORIGIN = "http://100.64.0.12";
const LOOPBACK = "127.0.0.1";
const TAILSCALE_PEER = "100.64.0.12";
const REMOTE_PEER = "198.51.100.42";
const TOKEN = "secret-fixture";
const GiB = 1024 * 1024 * 1024;

type RequestApp = { request(input: string, init?: RequestInit): Promise<Response> };
type DemoRuntime = ReturnType<typeof createDemoSecurityRuntime>;
type Auth = ReturnType<typeof createSecurityAuth>;

interface SecurityDotState {
  active: boolean;
  severity?: "info" | "warning" | "critical" | "breach";
  count: number;
}

interface SecuritySessionDto {
  authenticated: boolean;
  tokenConfigured: boolean;
  canMutate: boolean;
  csrfToken: string | null;
  expiresAt: number | null;
  demo: boolean;
  dot: SecurityDotState;
}

interface SecurityLoginDto {
  ok: boolean;
  authenticated?: boolean;
  csrfToken?: string | null;
  expiresAt?: number | null;
  view?: SecurityView;
  dot?: SecurityDotState;
  error?: string;
}

interface SecurityMutationDto {
  ok: boolean;
  message?: string;
  error?: string;
  view?: SecurityView;
  csrfToken?: string | null;
  dot?: SecurityDotState;
}

interface ServicesResponseDto {
  services: ServiceEntry[];
  demo: boolean;
}

// ---------------------------------------------------------------------------
// Request / response helpers
// ---------------------------------------------------------------------------

function setCookieHeaders(response: Response): string[] {
  const headers = response.headers as Headers & { getSetCookie?: () => string[] };
  if (typeof headers.getSetCookie === "function") {
    const list = headers.getSetCookie();
    if (list.length > 0) return list;
  }
  const raw = response.headers.get("set-cookie");
  return raw ? [raw] : [];
}

function cookieHeader(response: Response): string {
  return setCookieHeaders(response)
    .map((value) => value.split(";")[0]?.trim() ?? "")
    .filter((value) => value.length > 0)
    .join("; ");
}

interface MutationOptions {
  cookie?: string | null;
  origin?: string | null;
  csrf?: string | null;
  csrfHeader?: string | null;
  contentType?: string;
  json?: boolean;
  headers?: Record<string, string>;
}

function mutation(
  body: Record<string, string> | string,
  options: MutationOptions = {},
): RequestInit {
  const encoded =
    typeof body === "string"
      ? body
      : new URLSearchParams({
          ...body,
          ...(options.csrf ? { csrf: options.csrf } : {}),
        }).toString();
  const origin = options.origin === undefined ? LOCAL_ORIGIN : options.origin;
  const headers: Record<string, string> = {
    "content-type": options.contentType ?? "application/x-www-form-urlencoded",
    ...(options.cookie ? { cookie: options.cookie } : {}),
    ...(origin === null ? {} : { origin }),
    ...(options.csrfHeader ? { "x-csrf-token": options.csrfHeader } : {}),
    ...(options.json ? { accept: "application/json" } : {}),
    ...(options.headers ?? {}),
  };
  return { method: "POST", headers, body: encoded };
}

function jsonPost(
  payload: unknown,
  options: { origin?: string | null; cookie?: string | null; headers?: Record<string, string> } = {},
): RequestInit {
  const origin = options.origin === undefined ? LOCAL_ORIGIN : options.origin;
  return {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json",
      ...(options.cookie ? { cookie: options.cookie } : {}),
      ...(origin === null ? {} : { origin }),
      ...(options.headers ?? {}),
    },
    body: typeof payload === "string" ? payload : JSON.stringify(payload),
  };
}

type StreamReader = {
  read(): Promise<{ done: boolean; value?: Uint8Array }>;
};

async function readText(
  reader: StreamReader,
  timeoutMs = 1_000,
): Promise<string | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), timeoutMs);
  });
  const read = reader
    .read()
    .then(({ done, value }) => (done ? "" : new TextDecoder().decode(value)))
    .catch(() => "");
  const result = await Promise.race([read, timeout]);
  if (timer !== undefined) clearTimeout(timer);
  return result;
}

async function closesWithin(
  reader: StreamReader,
  timeoutMs: number,
): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), timeoutMs);
  });
  const drained = (async () => {
    try {
      while (true) {
        const { done } = await reader.read();
        if (done) return true;
      }
    } catch {
      return true;
    }
  })();
  const result = await Promise.race([drained, timeout]);
  if (timer !== undefined) clearTimeout(timer);
  return result === true;
}

async function expectStatus(response: Response, allowed: readonly number[]): Promise<void> {
  if (!allowed.includes(response.status)) {
    const text = await response.text();
    throw new Error(
      `Expected status ${allowed.join("/")} but received ${response.status}: ${text.slice(0, 200)}`,
    );
  }
}

interface DemoContext {
  app: RequestApp;
  runtime: DemoRuntime;
  auth: Auth;
  shutdown: AbortController;
}

async function withDemoApp(
  run: (context: DemoContext) => Promise<void>,
  config: {
    token?: string;
    clock?: { now: () => number };
    peer?: string | ((request: Request) => string | null | undefined);
    auth?: Auth;
    clientDistDir?: string;
    getServices?: (opts?: { forceRefresh?: boolean }) => Promise<ServiceEntry[]> | ServiceEntry[];
  } = {},
): Promise<void> {
  const runtime = createDemoSecurityRuntime();
  const shutdown = new AbortController();
  const auth =
    config.auth ??
    createSecurityAuth({
      ...(config.token ? { token: config.token } : {}),
      ...(config.clock ? { clock: config.clock } : {}),
    });
  const peerValue = config.peer;
  const peerFn: (request: Request) => string | null | undefined =
    typeof peerValue === "function"
      ? peerValue
      : () => peerValue ?? LOOPBACK;
  const app = createApp({
    runtime,
    peer: peerFn,
    demo: true,
    auth,
    shutdownSignal: shutdown.signal,
    ...(config.clientDistDir ? { clientDistDir: config.clientDistDir } : {}),
    ...(config.getServices ? { getServices: config.getServices } : {}),
  });
  try {
    await run({ app, runtime, auth, shutdown });
  } finally {
    shutdown.abort();
    await runtime.stop();
  }
}

async function localSession(
  app: RequestApp,
  origin = LOCAL_ORIGIN,
): Promise<{ cookie: string; csrf: string; session: SecuritySessionDto }> {
  const res = await app.request(`${origin}/api/security/session`, {
    headers: { accept: "application/json" },
  });
  expect(res.status).toBe(200);
  const session = (await res.json()) as SecuritySessionDto;
  expect(session.authenticated).toBe(true);
  expect(session.canMutate).toBe(true);
  expect(typeof session.csrfToken).toBe("string");
  expect((session.csrfToken ?? "").length).toBeGreaterThan(0);
  const cookie = cookieHeader(res);
  expect(cookie).toContain("basho_local_csrf=");
  return { cookie, csrf: session.csrfToken!, session };
}

// ---------------------------------------------------------------------------
// 1. System telemetry API & SSE (/api/system, /api/system/stream)
// ---------------------------------------------------------------------------

test("GET /api/system returns demo SystemSnapshot JSON with no-store and zero wildcard CORS", async () => {
  await withDemoApp(async ({ app }) => {
    const res = await app.request(`${LOCAL_ORIGIN}/api/system`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(res.headers.get("access-control-allow-origin")).toBeNull();

    const snapshot = (await res.json()) as SystemSnapshot;
    expect(snapshot.platform).toBe("linux");
    expect(snapshot.hostname).toBeUndefined();
    expect(snapshot.cpu.cores).toHaveLength(8);
    expect(snapshot.memory.totalBytes).toBe(32 * GiB);
    expect(snapshot.gpus).toHaveLength(1);
    expect(snapshot.disks).toHaveLength(2);
    expect(snapshot.disks[0]?.readBytesPerSec).toBeGreaterThan(0);
  });
});

test("GET /api/system/stream publishes event: snapshot SSE frames with no-store and no wildcard CORS", async () => {
  await withDemoApp(async ({ app, shutdown }) => {
    const res = await app.request(`${LOCAL_ORIGIN}/api/system/stream`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(res.headers.get("access-control-allow-origin")).toBeNull();

    const reader = res.body!.getReader();
    try {
      const chunk = await readText(reader, 2_000);
      expect(chunk).not.toBeNull();
      expect(chunk ?? "").toContain("event: snapshot");
      const dataLine = (chunk ?? "")
        .split("\n")
        .find((line) => line.startsWith("data: "));
      expect(dataLine).toBeDefined();
      const snapshot = JSON.parse((dataLine ?? "").slice("data: ".length)) as SystemSnapshot;
      expect(snapshot.cpu.cores).toHaveLength(8);
      expect(snapshot.memory.totalBytes).toBe(32 * GiB);
      expect(snapshot.gpus).toHaveLength(1);
    } finally {
      shutdown.abort();
      await reader.cancel();
    }
  });
});

// ---------------------------------------------------------------------------
// 2. Services API & scanner forceRefresh
// ---------------------------------------------------------------------------

test("GET /api/services returns demo fixtures with RFC 5737 addresses and no-store", async () => {
  await withDemoApp(async ({ app }) => {
    const res = await app.request(`${LOCAL_ORIGIN}/api/services`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(res.headers.get("access-control-allow-origin")).toBeNull();

    const body = (await res.json()) as ServicesResponseDto;
    expect(body.demo).toBe(true);
    expect(Array.isArray(body.services)).toBe(true);
    const serialized = JSON.stringify(body.services);
    expect(serialized).toContain("192.0.2.12");
    expect(serialized).toContain("ComfyUI");
    expect(serialized).toContain("Synthetic image workflow service");
    expect(serialized).not.toContain("198.51.100.42");
  });
});

test("GET /api/services forwards forceRefresh when ?refresh=1 is requested", async () => {
  const seenCalls: Array<{ forceRefresh?: boolean } | undefined> = [];
  await withDemoApp(
    async ({ app }) => {
      const first = await app.request(`${LOCAL_ORIGIN}/api/services`);
      expect(first.status).toBe(200);
      expect(first.headers.get("cache-control")).toContain("no-store");

      const refreshed = await app.request(`${LOCAL_ORIGIN}/api/services?refresh=1`);
      expect(refreshed.status).toBe(200);
      expect(refreshed.headers.get("cache-control")).toContain("no-store");

      expect(seenCalls).toEqual([{ forceRefresh: false }, { forceRefresh: true }]);
    },
    {
      getServices: (opts) => {
        seenCalls.push(opts);
        return [
          {
            name: "Stub",
            url: "http://127.0.0.1:6969",
            description: "stub service",
            icon: "⚡",
          },
        ];
      },
    },
  );
});

test("scan({ forceRefresh: true }) bypasses and refreshes the 30s default scan cache", async () => {
  let openPort = 8188;
  let connectCalls = 0;

  const connectSpy = spyOn(Bun, "connect").mockImplementation(((opts: {
    port: number;
    socket?: { open?: (s: { end: () => void }) => void };
  }) => {
    connectCalls += 1;
    if (opts.port === openPort) {
      opts.socket?.open?.({ end() {} });
      return Promise.resolve({ end() {} } as never);
    }
    return Promise.reject(new Error("ECONNREFUSED"));
  }) as unknown as typeof Bun.connect);

  const fetchSpy = spyOn(globalThis, "fetch").mockImplementation((() =>
    Promise.reject(new Error("offline-in-test"))) as unknown as typeof fetch);

  try {
    // Seed/refresh default cache cleanly via forceRefresh: true first
    const initial = await scan({ forceRefresh: true } as ScanOptions & { forceRefresh?: boolean });
    expect(initial.map((entry) => entry.url)).toEqual(["http://localhost:8188"]);
    expect(connectCalls).toBeGreaterThan(0);

    // Calling scan() or scan({ forceRefresh: false }) within 30s must hit the cache (0 new probes)
    const callsAfterInitial = connectCalls;
    openPort = 9090;

    const cachedDefault = await scan();
    expect(connectCalls).toBe(callsAfterInitial);
    expect(cachedDefault.map((entry) => entry.url)).toEqual(["http://localhost:8188"]);

    const cachedExplicitFalse = await scan({ forceRefresh: false } as ScanOptions & {
      forceRefresh?: boolean;
    });
    expect(connectCalls).toBe(callsAfterInitial);
    expect(cachedExplicitFalse.map((entry) => entry.url)).toEqual(["http://localhost:8188"]);

    // Calling scan({ forceRefresh: true }) bypasses the 30s cache and updates cachedResult
    const forced = await scan({ forceRefresh: true } as ScanOptions & { forceRefresh?: boolean });
    expect(connectCalls).toBeGreaterThan(callsAfterInitial);
    expect(forced.map((entry) => entry.url)).toEqual(["http://localhost:9090"]);

    // Subsequent default scan() sees the newly refreshed cache without probing again
    const callsAfterForced = connectCalls;
    const cachedAfterForced = await scan();
    expect(connectCalls).toBe(callsAfterForced);
    expect(cachedAfterForced.map((entry) => entry.url)).toEqual(["http://localhost:9090"]);
  } finally {
    connectSpy.mockRestore();
    fetchSpy.mockRestore();
  }
});

test("earlier slow scan() does not overwrite a later completed scan({ forceRefresh: true }) in cache", async () => {
  let openPort = 8188;
  let connectCalls = 0;
  let resolveSlowFetchStarted!: () => void;
  const slowFetchStarted = new Promise<void>((resolve) => {
    resolveSlowFetchStarted = resolve;
  });
  let releaseSlowFetch!: () => void;
  const slowFetchGate = new Promise<void>((resolve) => {
    releaseSlowFetch = resolve;
  });

  const connectSpy = spyOn(Bun, "connect").mockImplementation(((opts: {
    port: number;
    socket?: { open?: (s: { end: () => void }) => void };
  }) => {
    connectCalls += 1;
    if (opts.port === openPort) {
      opts.socket?.open?.({ end() {} });
      return Promise.resolve({ end() {} } as never);
    }
    return Promise.reject(new Error("ECONNREFUSED"));
  }) as unknown as typeof Bun.connect);

  const fetchSpy = spyOn(globalThis, "fetch").mockImplementation((async (input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes(":8188")) {
      resolveSlowFetchStarted();
      await slowFetchGate;
      return new Response("<title>Stale Service</title>");
    }
    if (url.includes(":9090")) {
      return new Response("<title>Fresh Service</title>");
    }
    throw new Error("offline-in-test");
  }) as unknown as typeof fetch);

  try {
    const slowScanPromise = scan({ forceRefresh: true });
    await slowFetchStarted;

    // A newer forced refresh starts and completes while the earlier scan is still in flight.
    openPort = 9090;
    const newerResult = await scan({ forceRefresh: true });
    expect(newerResult.map((entry) => entry.url)).toEqual(["http://localhost:9090"]);

    // Let the earlier slow scan finish after the newer forced refresh.
    releaseSlowFetch();
    const olderResult = await slowScanPromise;
    expect(olderResult.map((entry) => entry.url)).toEqual(["http://localhost:8188"]);

    // Cache must retain the newer forced refresh, not the stale earlier scan.
    const callsBeforeCachedRead = connectCalls;
    const cached = await scan();
    expect(connectCalls).toBe(callsBeforeCachedRead);
    expect(cached.map((entry) => entry.url)).toEqual(["http://localhost:9090"]);
  } finally {
    releaseSlowFetch();
    connectSpy.mockRestore();
    fetchSpy.mockRestore();
  }
});

// ---------------------------------------------------------------------------
// 3. SPA shell routes, document redirects, and removed legacy endpoints
// ---------------------------------------------------------------------------

test("SPA shell routes serve HTML with #root, no-store, and remove legacy endpoints", async () => {
  await withDemoApp(async ({ app }) => {
    for (const path of ["/", "/services", "/security"]) {
      const res = await app.request(`${LOCAL_ORIGIN}${path}`);
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toContain("text/html");
      expect(res.headers.get("cache-control")).toContain("no-store");
      expect(res.headers.get("access-control-allow-origin")).toBeNull();
      const html = await res.text();
      expect(html).toContain('<div id="root">');
    }

    // Tokenless GET /security/login redirects to /security
    const tokenlessLogin = await app.request(`${LOCAL_ORIGIN}/security/login`);
    expect(tokenlessLogin.status).toBe(303);
    expect(tokenlessLogin.headers.get("location")).toBe("/security");
    expect(tokenlessLogin.headers.get("cache-control")).toContain("no-store");

    // Legacy HTMX/SSE endpoints are removed
    const fragment = await app.request(`${LOCAL_ORIGIN}/security/fragment`);
    expect(fragment.status).toBe(404);

    const legacyStats = await app.request(`${LOCAL_ORIGIN}/sse/system-stats`);
    expect(legacyStats.status).toBe(404);
  });
});

test("token mode redirects anonymous /security to /security/login and authed /security/login to /security", async () => {
  await withDemoApp(
    async ({ app }) => {
      const anonSecurity = await app.request(`${LOCAL_ORIGIN}/security`);
      expect(anonSecurity.status).toBe(303);
      expect(anonSecurity.headers.get("location")).toBe("/security/login");
      expect(anonSecurity.headers.get("cache-control")).toContain("no-store");

      const anonLogin = await app.request(`${LOCAL_ORIGIN}/security/login`);
      expect(anonLogin.status).toBe(200);
      expect(anonLogin.headers.get("content-type")).toContain("text/html");
      expect(anonLogin.headers.get("cache-control")).toContain("no-store");
      expect(await anonLogin.text()).toContain('<div id="root">');

      const login = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: TOKEN }),
      );
      expect(login.status).toBe(200);
      const cookie = cookieHeader(login);

      const authedSecurity = await app.request(`${LOCAL_ORIGIN}/security`, {
        headers: { cookie },
      });
      expect(authedSecurity.status).toBe(200);
      expect(authedSecurity.headers.get("content-type")).toContain("text/html");
      expect(authedSecurity.headers.get("cache-control")).toContain("no-store");
      expect(await authedSecurity.text()).toContain('<div id="root">');

      const authedLogin = await app.request(`${LOCAL_ORIGIN}/security/login`, {
        headers: { cookie },
      });
      expect(authedLogin.status).toBe(303);
      expect(authedLogin.headers.get("location")).toBe("/security");
      expect(authedLogin.headers.get("cache-control")).toContain("no-store");

      const legacyFragment = await app.request(`${LOCAL_ORIGIN}/security/fragment`, {
        headers: { cookie },
      });
      expect(legacyFragment.status).toBe(404);
    },
    { token: TOKEN },
  );
});

test("clientDistDir serves fixture index.html, /assets/app.js, and /favicon.svg", async () => {
  const clientDistDir = mkdtempSync(join(tmpdir(), "basho-client-dist-"));
  const fixtureHtml =
    '<!doctype html><html><head><title>Basho Fixture</title></head><body><div id="root"></div><script type="module" src="/assets/app.js"></script></body></html>';
  const fixtureJs = 'console.log("basho-app-fixture");';
  const fixtureSvg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"></svg>';

  mkdirSync(join(clientDistDir, "assets"), { recursive: true });
  writeFileSync(join(clientDistDir, "index.html"), fixtureHtml, "utf8");
  writeFileSync(join(clientDistDir, "assets", "app.js"), fixtureJs, "utf8");
  writeFileSync(join(clientDistDir, "favicon.svg"), fixtureSvg, "utf8");

  try {
    await withDemoApp(
      async ({ app }) => {
        const indexRes = await app.request(`${LOCAL_ORIGIN}/`);
        expect(indexRes.status).toBe(200);
        expect(indexRes.headers.get("content-type")).toContain("text/html");
        expect(indexRes.headers.get("cache-control")).toContain("no-store");
        const html = await indexRes.text();
        expect(html).toContain('<script type="module" src="/assets/app.js"></script>');
        expect(html).toContain("Basho Fixture");

        const assetRes = await app.request(`${LOCAL_ORIGIN}/assets/app.js`);
        expect(assetRes.status).toBe(200);
        expect(assetRes.headers.get("content-type")).toContain("javascript");
        expect(await assetRes.text()).toBe(fixtureJs);

        const iconRes = await app.request(`${LOCAL_ORIGIN}/favicon.svg`);
        expect(iconRes.status).toBe(200);
        expect(iconRes.headers.get("content-type")).toContain("image/svg+xml");
        expect(await iconRes.text()).toBe(fixtureSvg);
      },
      { clientDistDir },
    );
  } finally {
    rmSync(clientDistDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. GET /api/security/session & GET /api/security/status
// ---------------------------------------------------------------------------

test("GET /api/security/session reports tokenless loopback, remote peer, Tailscale, and anonymous token states", async () => {
  // Tokenless loopback
  await withDemoApp(async ({ app }) => {
    const res = await app.request(`${LOCAL_ORIGIN}/api/security/session`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
    expect(cookieHeader(res)).toContain("basho_local_csrf=");

    const body = (await res.json()) as SecuritySessionDto;
    expect(body.authenticated).toBe(true);
    expect(body.tokenConfigured).toBe(false);
    expect(body.canMutate).toBe(true);
    expect(typeof body.csrfToken).toBe("string");
    expect((body.csrfToken ?? "").length).toBeGreaterThan(0);
    expect(body.expiresAt).toBeNull();
    expect(body.demo).toBe(true);
    expect(body.dot).toEqual({ active: true, severity: "breach", count: 3 });
  });

  // Tokenless remote peer (read-only: canMutate false, csrfToken null)
  await withDemoApp(
    async ({ app }) => {
      const res = await app.request(`${LOCAL_ORIGIN}/api/security/session`);
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toContain("no-store");
      expect(cookieHeader(res)).not.toContain("basho_local_csrf=");

      const body = (await res.json()) as SecuritySessionDto;
      expect(body.authenticated).toBe(true);
      expect(body.tokenConfigured).toBe(false);
      expect(body.canMutate).toBe(false);
      expect(body.csrfToken).toBeNull();
      expect(body.expiresAt).toBeNull();
      expect(body.dot).toEqual({ active: true, severity: "breach", count: 3 });
    },
    { peer: REMOTE_PEER },
  );

  // Tokenless Tailscale peer (mutable with basho_local_csrf cookie)
  await withDemoApp(
    async ({ app }) => {
      const res = await app.request(`${TAILSCALE_ORIGIN}/api/security/session`);
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toContain("no-store");
      expect(cookieHeader(res)).toContain("basho_local_csrf=");

      const body = (await res.json()) as SecuritySessionDto;
      expect(body.authenticated).toBe(true);
      expect(body.tokenConfigured).toBe(false);
      expect(body.canMutate).toBe(true);
      expect(typeof body.csrfToken).toBe("string");
      expect(body.dot).toEqual({ active: true, severity: "breach", count: 3 });
    },
    { peer: TAILSCALE_PEER },
  );

  // Token mode anonymous (zero leaked host, alert, or proposal data)
  await withDemoApp(
    async ({ app }) => {
      const res = await app.request(`${LOCAL_ORIGIN}/api/security/session`);
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toContain("no-store");
      expect(res.headers.get("access-control-allow-origin")).toBeNull();
      expect(cookieHeader(res)).toBe("");

      const raw = await res.text();
      expect(raw).not.toContain("lab-node-01");
      expect(raw).not.toContain("demo-alert-breach-1");
      expect(raw).not.toContain("demo-proposal-pending-1");

      const body = JSON.parse(raw) as SecuritySessionDto;
      expect(body).toEqual({
        authenticated: false,
        tokenConfigured: true,
        canMutate: false,
        csrfToken: null,
        expiresAt: null,
        demo: true,
        dot: { active: false, count: 0 },
      });
    },
    { token: TOKEN },
  );
});

test("GET /api/security/session derives canMutate from auth.authorizeMutation for Bearer and Origin checks", async () => {
  // (a) Valid Bearer token in token mode returns canMutate: true (and false for disallowed Origin)
  await withDemoApp(
    async ({ app }) => {
      const bearerRes = await app.request(`${LOCAL_ORIGIN}/api/security/session`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      });
      expect(bearerRes.status).toBe(200);
      const bearerBody = (await bearerRes.json()) as SecuritySessionDto;
      expect(bearerBody.authenticated).toBe(true);
      expect(bearerBody.tokenConfigured).toBe(true);
      expect(bearerBody.canMutate).toBe(true);
      expect(bearerBody.csrfToken).toBeNull();

      const bearerEvilOrigin = await app.request(`${LOCAL_ORIGIN}/api/security/session`, {
        headers: {
          authorization: `Bearer ${TOKEN}`,
          origin: "https://evil.example",
        },
      });
      expect(bearerEvilOrigin.status).toBe(200);
      const bearerEvilBody = (await bearerEvilOrigin.json()) as SecuritySessionDto;
      expect(bearerEvilBody.authenticated).toBe(true);
      expect(bearerEvilBody.canMutate).toBe(false);
    },
    { token: TOKEN },
  );

  // (b) Tokenless loopback peer with disallowed Origin returns canMutate: false
  // (c) Tokenless loopback peer with same-origin returns canMutate: true
  await withDemoApp(async ({ app }) => {
    const disallowed = await app.request(`${LOCAL_ORIGIN}/api/security/session`, {
      headers: { origin: "https://evil.example" },
    });
    expect(disallowed.status).toBe(200);
    const disallowedBody = (await disallowed.json()) as SecuritySessionDto;
    expect(disallowedBody.authenticated).toBe(true);
    expect(disallowedBody.canMutate).toBe(false);

    const sameOrigin = await app.request(`${LOCAL_ORIGIN}/api/security/session`, {
      headers: { origin: LOCAL_ORIGIN },
    });
    expect(sameOrigin.status).toBe(200);
    const sameOriginBody = (await sameOrigin.json()) as SecuritySessionDto;
    expect(sameOriginBody.authenticated).toBe(true);
    expect(sameOriginBody.canMutate).toBe(true);
    expect(typeof sameOriginBody.csrfToken).toBe("string");

    // Subsequent call reusing the existing cookie must preserve the same canMutate behavior.
    const cookie = cookieHeader(sameOrigin);
    const reusedDisallowed = await app.request(`${LOCAL_ORIGIN}/api/security/session`, {
      headers: { cookie, origin: "https://evil.example" },
    });
    expect(((await reusedDisallowed.json()) as SecuritySessionDto).canMutate).toBe(false);

    const reusedSameOrigin = await app.request(`${LOCAL_ORIGIN}/api/security/session`, {
      headers: { cookie, origin: LOCAL_ORIGIN },
    });
    expect(((await reusedSameOrigin.json()) as SecuritySessionDto).canMutate).toBe(true);
  });
});

test("GET /api/security/status is auth-gated, returns SecurityView JSON, is uncached, and never leaks secrets", async () => {
  await withDemoApp(
    async ({ app }) => {
      const unauth = await app.request(`${LOCAL_ORIGIN}/api/security/status`);
      expect(unauth.status).toBe(401);
      expect(unauth.headers.get("content-type")).toContain("application/json");
      expect(unauth.headers.get("cache-control")).toContain("no-store");
      expect(unauth.headers.get("access-control-allow-origin")).toBeNull();
      const unauthText = await unauth.text();
      expect(unauthText).not.toContain("lab-node-01");
      expect(unauthText).not.toContain("demo-alert-breach-1");

      const authed = await app.request(`${LOCAL_ORIGIN}/api/security/status`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      });
      expect(authed.status).toBe(200);
      expect(authed.headers.get("content-type")).toContain("application/json");
      expect(authed.headers.get("cache-control")).toContain("no-store");
      expect(authed.headers.get("access-control-allow-origin")).toBeNull();

      const bodyText = await authed.text();
      expect(bodyText).not.toMatch(/api[_-]?key|authorization|bearer/i);
      expect(bodyText).not.toContain(TOKEN);

      const view = JSON.parse(bodyText) as SecurityView;
      expect(view.hostLabel).toBe("lab-node-01");
      expect(typeof view.serverNow).toBe("number");
      expect(view.nextScanAt).not.toBeNull();
      expect(view.nextScanAt!).toBeGreaterThan(view.serverNow);
      expect(view.latestScan?.verdict?.kind).toBe("breach");
      expect(view.alerts.some((a) => a.id === "demo-alert-breach-1")).toBe(true);
      expect(view.proposals.some((p) => p.id === "demo-proposal-pending-1")).toBe(true);
      expect(view.actions.some((a) => a.state === "active")).toBe(true);
      expect(view.events.length).toBeGreaterThan(0);
    },
    { token: TOKEN },
  );
});

// ---------------------------------------------------------------------------
// 5. Login routes (POST /api/security/login & POST /security/login)
// ---------------------------------------------------------------------------

test("POST /api/security/login accepts JSON and form bodies, rejects bad origin/token, and returns usable csrfToken", async () => {
  await withDemoApp(
    async ({ app, runtime }) => {
      // Foreign origin rejected on both endpoints
      const badOriginApi = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: TOKEN }, { origin: "http://evil.example" }),
      );
      expect(badOriginApi.status).toBe(403);
      expect(badOriginApi.headers.get("cache-control")).toContain("no-store");

      const badOriginForm = await app.request(
        `${LOCAL_ORIGIN}/security/login`,
        mutation({ token: TOKEN }, { origin: "http://evil.example" }),
      );
      expect(badOriginForm.status).toBe(403);
      expect(badOriginForm.headers.get("cache-control")).toContain("no-store");

      // Wrong token returns 401 JSON with no basho_session cookie
      const wrongApi = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: "wrong-token" }),
      );
      expect(wrongApi.status).toBe(401);
      expect(wrongApi.headers.get("content-type")).toContain("application/json");
      expect(wrongApi.headers.get("cache-control")).toContain("no-store");
      expect(cookieHeader(wrongApi)).not.toContain("basho_session=");
      const wrongBody = (await wrongApi.json()) as SecurityLoginDto;
      expect(wrongBody.ok).toBe(false);
      expect(typeof wrongBody.error).toBe("string");

      // Valid JSON login on /api/security/login
      const loginJson = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: TOKEN }),
      );
      expect(loginJson.status).toBe(200);
      expect(loginJson.headers.get("content-type")).toContain("application/json");
      expect(loginJson.headers.get("cache-control")).toContain("no-store");
      expect(loginJson.headers.get("access-control-allow-origin")).toBeNull();

      const setCookies = setCookieHeaders(loginJson);
      const sessionCookie = setCookies.find((v) => v.includes("basho_session=")) ?? "";
      expect(sessionCookie).toContain("HttpOnly");
      expect(sessionCookie).toContain("SameSite=Lax");
      expect(sessionCookie).toContain("Path=/");

      const cookie = cookieHeader(loginJson);
      expect(cookie).toContain("basho_session=");

      const loginData = (await loginJson.json()) as SecurityLoginDto;
      expect(loginData.ok).toBe(true);
      expect(loginData.authenticated).toBe(true);
      expect(typeof loginData.csrfToken).toBe("string");
      expect((loginData.csrfToken ?? "").length).toBeGreaterThan(0);
      expect(typeof loginData.expiresAt).toBe("number");
      expect(loginData.expiresAt!).toBeGreaterThan(0);
      expect(loginData.view?.hostLabel).toBe("lab-node-01");
      expect(loginData.dot).toEqual({ active: true, severity: "breach", count: 3 });

      // Returned csrfToken + session cookie immediately work on mutations without another session round-trip
      const mutateImmediate = await app.request(
        `${LOCAL_ORIGIN}/security/mode`,
        mutation({ mode: "auto-lockdown" }, { cookie, csrf: loginData.csrfToken, json: true }),
      );
      expect(mutateImmediate.status).toBe(200);
      expect(runtime.view().settings.mode).toBe("auto-lockdown");

      // Session cookie also works on /api/security/status and /sse/security
      const status = await app.request(`${LOCAL_ORIGIN}/api/security/status`, {
        headers: { cookie },
      });
      expect(status.status).toBe(200);

      const sse = await app.request(`${LOCAL_ORIGIN}/sse/security`, {
        headers: { cookie },
      });
      expect(sse.status).toBe(200);
      expect(sse.headers.get("content-type")).toContain("text/event-stream");
      const reader = sse.body!.getReader();
      expect((await readText(reader)) ?? "").toContain("event: security");
      await reader.cancel();

      // Form-urlencoded body also works on POST /api/security/login -> 200 JSON
      const loginFormApi = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        mutation({ token: TOKEN }),
      );
      expect(loginFormApi.status).toBe(200);
      expect(loginFormApi.headers.get("content-type")).toContain("application/json");
      const loginFormApiData = (await loginFormApi.json()) as SecurityLoginDto;
      expect(loginFormApiData.ok).toBe(true);
      expect(typeof loginFormApiData.csrfToken).toBe("string");

      // Plain form submit on POST /security/login -> 303 /security with HttpOnly cookie
      const plainForm = await app.request(
        `${LOCAL_ORIGIN}/security/login`,
        mutation({ token: TOKEN }),
      );
      expect(plainForm.status).toBe(303);
      expect(plainForm.headers.get("location")).toBe("/security");
      expect(plainForm.headers.get("cache-control")).toContain("no-store");
      const plainSetCookie =
        setCookieHeaders(plainForm).find((v) => v.includes("basho_session=")) ?? "";
      expect(plainSetCookie).toContain("HttpOnly");
      expect(plainSetCookie).toContain("SameSite=Lax");
      expect(plainSetCookie).toContain("Path=/");

      // POST /security/login with Accept: application/json -> 200 JSON
      const negotiatedLogin = await app.request(
        `${LOCAL_ORIGIN}/security/login`,
        mutation({ token: TOKEN }, { json: true }),
      );
      expect(negotiatedLogin.status).toBe(200);
      expect(negotiatedLogin.headers.get("content-type")).toContain("application/json");
      const negotiatedBody = (await negotiatedLogin.json()) as SecurityLoginDto;
      expect(negotiatedBody.ok).toBe(true);
      expect(negotiatedBody.authenticated).toBe(true);
    },
    { token: TOKEN },
  );
});

test("F25: cross-origin POST /api/security/login and /security/login return 403 without burning peer rate-limit quota", async () => {
  await withDemoApp(
    async ({ app }) => {
      for (let i = 0; i < 6; i++) {
        const resApi = await app.request(
          `${LOCAL_ORIGIN}/api/security/login`,
          jsonPost({ token: "wrong-token" }, { origin: "http://evil.example" }),
        );
        expect(resApi.status).toBe(403);
        expect(resApi.headers.get("cache-control")).toContain("no-store");

        const resForm = await app.request(
          `${LOCAL_ORIGIN}/security/login`,
          mutation({ token: "wrong-token" }, { origin: "http://evil.example" }),
        );
        expect(resForm.status).toBe(403);
        expect(resForm.headers.get("cache-control")).toContain("no-store");
      }

      // Same-origin valid login from the exact same peer IP must still succeed (NOT 429)
      const validApi = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: TOKEN }),
      );
      expect(validApi.status).toBe(200);

      const validForm = await app.request(
        `${LOCAL_ORIGIN}/security/login`,
        mutation({ token: TOKEN }),
      );
      expect(validForm.status).toBe(303);
      expect(validForm.headers.get("location")).toBe("/security");
    },
    { token: TOKEN, peer: "198.51.100.88" },
  );
});

test("login rate-limits repeated failed attempts per peer (5 failures/5m) and resets on success or window expiry", async () => {
  let now = 1_800_000_000_000;
  let currentPeer = "198.51.100.10";

  await withDemoApp(
    async ({ app }) => {
      for (let i = 0; i < 5; i++) {
        const fail = await app.request(
          `${LOCAL_ORIGIN}/api/security/login`,
          jsonPost({ token: "wrong-token" }),
        );
        expect(fail.status).toBe(401);
        expect(fail.headers.get("cache-control")).toContain("no-store");
      }

      // 6th attempt blocked across BOTH /api/security/login and /security/login
      const blockedApi = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: "wrong-token" }),
      );
      expect(blockedApi.status).toBe(429);
      expect(blockedApi.headers.get("cache-control")).toContain("no-store");
      expect(blockedApi.headers.get("content-type")).toContain("application/json");
      const retryAfterApi = Number(blockedApi.headers.get("retry-after"));
      expect(Number.isFinite(retryAfterApi) && retryAfterApi > 0).toBe(true);

      const blockedForm = await app.request(
        `${LOCAL_ORIGIN}/security/login`,
        mutation({ token: "wrong-token" }),
      );
      expect(blockedForm.status).toBe(429);
      expect(blockedForm.headers.get("cache-control")).toContain("no-store");
      const retryAfterForm = Number(blockedForm.headers.get("retry-after"));
      expect(Number.isFinite(retryAfterForm) && retryAfterForm > 0).toBe(true);

      // Different peer is unaffected and successful login resets its own counter
      currentPeer = "198.51.100.11";
      const otherFail = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: "wrong-token" }),
      );
      expect(otherFail.status).toBe(401);
      const otherOk = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: TOKEN }),
      );
      expect(otherOk.status).toBe(200);

      // After the 5-minute window expires, original peer can authenticate again
      currentPeer = "198.51.100.10";
      now += 5 * 60 * 1_000 + 1_000;
      const recovered = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: TOKEN }),
      );
      expect(recovered.status).toBe(200);
    },
    { token: TOKEN, clock: { now: () => now }, peer: () => currentPeer },
  );
});

test("login enforces synchronous rate limit across 12 concurrent requests from one peer", async () => {
  const now = 1_800_000_000_000;

  await withDemoApp(
    async ({ app }) => {
      const totalRequests = 12;
      const responses = await Promise.all(
        Array.from({ length: totalRequests }, (_, idx) =>
          idx % 2 === 0
            ? app.request(
                `${LOCAL_ORIGIN}/api/security/login`,
                jsonPost({ token: "wrong-token" }),
              )
            : app.request(
                `${LOCAL_ORIGIN}/security/login`,
                mutation({ token: "wrong-token" }),
              ),
        ),
      );

      const unauthorized = responses.filter((res) => res.status === 401);
      const rateLimited = responses.filter((res) => res.status === 429);

      expect(unauthorized.length).toBeLessThanOrEqual(5);
      expect(unauthorized.length).toBeGreaterThanOrEqual(1);
      expect(unauthorized.length + rateLimited.length).toBe(totalRequests);
      expect(rateLimited.length).toBeGreaterThanOrEqual(totalRequests - 5);

      for (const res of rateLimited) {
        expect(res.headers.get("cache-control")).toContain("no-store");
        const retryAfter = Number(res.headers.get("retry-after"));
        expect(Number.isFinite(retryAfter) && retryAfter > 0).toBe(true);
      }
    },
    { token: TOKEN, clock: { now: () => now }, peer: "198.51.100.77" },
  );
});

test("tokenless login enforces same-origin, body size limit, and valid UTF-8 on both login routes", async () => {
  await withDemoApp(async ({ app }) => {
    const oversizedBody = "x".repeat(20 * 1024);
    const invalidUtf8 = new Uint8Array([0xff, 0xfe, 0xfd]);

    for (const path of ["/api/security/login", "/security/login"]) {
      const foreignOrigin = await app.request(`${LOCAL_ORIGIN}${path}`, {
        method: "POST",
        headers: { origin: "http://evil.example" },
      });
      expect(foreignOrigin.status).toBe(403);
      expect(foreignOrigin.headers.get("cache-control")).toContain("no-store");

      const missingOrigin = await app.request(`${LOCAL_ORIGIN}${path}`, {
        method: "POST",
      });
      expect(missingOrigin.status).toBe(403);
      expect(missingOrigin.headers.get("cache-control")).toContain("no-store");

      const oversized = await app.request(`${LOCAL_ORIGIN}${path}`, {
        method: "POST",
        headers: { origin: LOCAL_ORIGIN },
        body: oversizedBody,
      });
      expect(oversized.status).toBe(413);
      expect(oversized.headers.get("cache-control")).toContain("no-store");

      const badUtf8 = await app.request(`${LOCAL_ORIGIN}${path}`, {
        method: "POST",
        headers: { origin: LOCAL_ORIGIN },
        body: invalidUtf8,
      });
      expect(badUtf8.status).toBe(400);
      expect(badUtf8.headers.get("cache-control")).toContain("no-store");
    }

    // Same-origin empty body without Content-Type succeeds in tokenless mode
    const okApi = await app.request(`${LOCAL_ORIGIN}/api/security/login`, {
      method: "POST",
      headers: { origin: LOCAL_ORIGIN },
    });
    expect(okApi.status).toBe(200);
    expect(okApi.headers.get("content-type")).toContain("application/json");
    const okApiBody = (await okApi.json()) as SecurityLoginDto;
    expect(okApiBody.ok).toBe(true);
    expect(okApiBody.authenticated).toBe(true);

    const okForm = await app.request(`${LOCAL_ORIGIN}/security/login`, {
      method: "POST",
      headers: { origin: LOCAL_ORIGIN },
    });
    expect(okForm.status).toBe(303);
    expect(okForm.headers.get("location")).toBe("/security");
  });
});

test("tokenless login validates non-empty bodies (415 content-type, 400 duplicate/>64/unexpected fields) while allowing empty body", async () => {
  await withDemoApp(async ({ app }) => {
    const tooManyJson =
      "{" +
      [`"token":"ok"`, ...Array.from({ length: 64 }, (_, i) => `"f${i}":${i}`)].join(",") +
      "}";
    const tooManyForm = [
      "token=ok",
      ...Array.from({ length: 64 }, (_, i) => `f${i}=${i}`),
    ].join("&");

    for (const path of ["/api/security/login", "/security/login"]) {
      // Unsupported Content-Type on non-empty body -> 415
      const badContentType = await app.request(`${LOCAL_ORIGIN}${path}`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          "content-type": "text/plain",
        },
        body: "token=ok",
      });
      expect(badContentType.status).toBe(415);
      expect(badContentType.headers.get("cache-control")).toContain("no-store");

      // Duplicate JSON key -> 400
      const dupJson = await app.request(
        `${LOCAL_ORIGIN}${path}`,
        jsonPost(`{"token":"a","token":"b"}`),
      );
      expect(dupJson.status).toBe(400);
      expect(dupJson.headers.get("cache-control")).toContain("no-store");

      // Duplicate form field -> 400
      const dupForm = await app.request(
        `${LOCAL_ORIGIN}${path}`,
        mutation("token=a&token=b"),
      );
      expect(dupForm.status).toBe(400);
      expect(dupForm.headers.get("cache-control")).toContain("no-store");

      // >64 JSON fields -> 400
      const overJson = await app.request(
        `${LOCAL_ORIGIN}${path}`,
        jsonPost(tooManyJson),
      );
      expect(overJson.status).toBe(400);
      expect(overJson.headers.get("cache-control")).toContain("no-store");

      // >64 form fields -> 400
      const overForm = await app.request(
        `${LOCAL_ORIGIN}${path}`,
        mutation(tooManyForm),
      );
      expect(overForm.status).toBe(400);
      expect(overForm.headers.get("cache-control")).toContain("no-store");

      // Unexpected JSON field -> 400
      const extraJson = await app.request(
        `${LOCAL_ORIGIN}${path}`,
        jsonPost({ token: "ok", extra: "1" }),
      );
      expect(extraJson.status).toBe(400);
      expect(extraJson.headers.get("cache-control")).toContain("no-store");

      // Unexpected form field -> 400
      const extraForm = await app.request(
        `${LOCAL_ORIGIN}${path}`,
        mutation({ token: "ok", extra: "1" }),
      );
      expect(extraForm.status).toBe(400);
      expect(extraForm.headers.get("cache-control")).toContain("no-store");
    }

    // Empty body tokenless login still succeeds on both routes
    const emptyApi = await app.request(`${LOCAL_ORIGIN}/api/security/login`, {
      method: "POST",
      headers: { origin: LOCAL_ORIGIN },
    });
    expect(emptyApi.status).toBe(200);
    const emptyApiBody = (await emptyApi.json()) as SecurityLoginDto;
    expect(emptyApiBody.ok).toBe(true);
    expect(emptyApiBody.authenticated).toBe(true);

    const emptyForm = await app.request(`${LOCAL_ORIGIN}/security/login`, {
      method: "POST",
      headers: { origin: LOCAL_ORIGIN },
    });
    expect(emptyForm.status).toBe(303);
    expect(emptyForm.headers.get("location")).toBe("/security");

    // Valid JSON / form payloads also succeed cleanly in tokenless mode
    const validJsonEmptyObj = await app.request(
      `${LOCAL_ORIGIN}/api/security/login`,
      jsonPost({}),
    );
    expect(validJsonEmptyObj.status).toBe(200);

    const validJsonToken = await app.request(
      `${LOCAL_ORIGIN}/api/security/login`,
      jsonPost({ token: "" }),
    );
    expect(validJsonToken.status).toBe(200);

    const validFormToken = await app.request(
      `${LOCAL_ORIGIN}/security/login`,
      mutation({ token: "" }),
    );
    expect(validFormToken.status).toBe(303);
  });
});

test("tokenless login rejects whitespace-only and UTF-8 BOM-only bodies while allowing 0-byte empty body", async () => {
  await withDemoApp(async ({ app }) => {
    const bomOnly = new Uint8Array([0xef, 0xbb, 0xbf]);

    for (const path of ["/api/security/login", "/security/login"]) {
      const whitespacePlain = await app.request(`${LOCAL_ORIGIN}${path}`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          "content-type": "text/plain",
        },
        body: "   ",
      });
      expect(whitespacePlain.status).toBe(415);
      expect(whitespacePlain.headers.get("cache-control")).toContain("no-store");

      const bomPlain = await app.request(`${LOCAL_ORIGIN}${path}`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          "content-type": "text/plain",
        },
        body: bomOnly,
      });
      expect(bomPlain.status).toBe(415);
      expect(bomPlain.headers.get("cache-control")).toContain("no-store");

      const whitespaceJson = await app.request(`${LOCAL_ORIGIN}${path}`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          "content-type": "application/json",
        },
        body: "   ",
      });
      expect(whitespaceJson.status).toBe(400);
      expect(whitespaceJson.headers.get("cache-control")).toContain("no-store");

      const bomJson = await app.request(`${LOCAL_ORIGIN}${path}`, {
        method: "POST",
        headers: {
          origin: LOCAL_ORIGIN,
          "content-type": "application/json",
        },
        body: bomOnly,
      });
      expect(bomJson.status).toBe(400);
      expect(bomJson.headers.get("cache-control")).toContain("no-store");
    }

    // 0-byte empty body still succeeds on both routes
    const emptyApi = await app.request(`${LOCAL_ORIGIN}/api/security/login`, {
      method: "POST",
      headers: {
        origin: LOCAL_ORIGIN,
        "content-type": "text/plain",
      },
      body: new Uint8Array(0),
    });
    expect(emptyApi.status).toBe(200);
    const emptyApiBody = (await emptyApi.json()) as SecurityLoginDto;
    expect(emptyApiBody.ok).toBe(true);
    expect(emptyApiBody.authenticated).toBe(true);

    const emptyForm = await app.request(`${LOCAL_ORIGIN}/security/login`, {
      method: "POST",
      headers: {
        origin: LOCAL_ORIGIN,
        "content-type": "text/plain",
      },
      body: new Uint8Array(0),
    });
    expect(emptyForm.status).toBe(303);
    expect(emptyForm.headers.get("location")).toBe("/security");
  });
});

test("login rejects duplicate JSON keys, >64 JSON fields, and unexpected JSON/form fields without issuing a session cookie", async () => {
  let peerIdx = 1;
  await withDemoApp(
    async ({ app }) => {
      // Duplicate "token" key (literal and unicode-escaped)
      const duplicateLiteral = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost(`{"token":"wrong","token":"${TOKEN}"}`),
      );
      expect(duplicateLiteral.status).toBe(400);
      expect(cookieHeader(duplicateLiteral)).not.toContain("basho_session=");
      const dupLitBody = (await duplicateLiteral.json()) as SecurityLoginDto;
      expect(dupLitBody.ok).toBe(false);
      expect(dupLitBody.error).toBe("Duplicate login field rejected.");

      const duplicateEscaped = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost(`{"token":"${TOKEN}","\\u0074oken":"${TOKEN}"}`),
      );
      expect(duplicateEscaped.status).toBe(400);
      expect(cookieHeader(duplicateEscaped)).not.toContain("basho_session=");
      const dupEscBody = (await duplicateEscaped.json()) as SecurityLoginDto;
      expect(dupEscBody.ok).toBe(false);
      expect(dupEscBody.error).toBe("Duplicate login field rejected.");

      // >64 top-level JSON fields
      const tooManyJson =
        "{" +
        [`"token":"${TOKEN}"`, ...Array.from({ length: 64 }, (_, i) => `"f${i}":${i}`)].join(",") +
        "}";
      const tooManyRes = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost(tooManyJson),
      );
      expect(tooManyRes.status).toBe(400);
      expect(cookieHeader(tooManyRes)).not.toContain("basho_session=");
      const tooManyBody = (await tooManyRes.json()) as SecurityLoginDto;
      expect(tooManyBody.ok).toBe(false);
      expect(tooManyBody.error).toBe("Too many login fields.");

      // Unexpected field in JSON (including nested object/array and escaped quotes/braces)
      const unexpectedJson = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost(
          `{"token":"${TOKEN}","extra":{"nested":"a\\"b\\\\}","arr":[1,"},"]}}`,
        ),
      );
      expect(unexpectedJson.status).toBe(400);
      expect(cookieHeader(unexpectedJson)).not.toContain("basho_session=");
      const unexpectedJsonBody = (await unexpectedJson.json()) as SecurityLoginDto;
      expect(unexpectedJsonBody.ok).toBe(false);
      expect(unexpectedJsonBody.error).toBe("Unexpected login field.");

      // Unexpected field in form-encoded login on both routes
      const unexpectedFormApi = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        mutation({ token: TOKEN, extra: "1" }),
      );
      expect(unexpectedFormApi.status).toBe(400);
      expect(cookieHeader(unexpectedFormApi)).not.toContain("basho_session=");
      const unexpectedFormApiBody = (await unexpectedFormApi.json()) as SecurityLoginDto;
      expect(unexpectedFormApiBody.ok).toBe(false);
      expect(unexpectedFormApiBody.error).toBe("Unexpected login field.");

      const unexpectedFormPage = await app.request(
        `${LOCAL_ORIGIN}/security/login`,
        mutation({ token: TOKEN, extra: "1" }),
      );
      expect(unexpectedFormPage.status).toBe(400);
      expect(cookieHeader(unexpectedFormPage)).not.toContain("basho_session=");
      expect(await unexpectedFormPage.text()).toBe("Unexpected login field.");
    },
    { token: TOKEN, peer: () => `198.51.100.${peerIdx++}` },
  );
});

// ---------------------------------------------------------------------------
// 6. Auth matrices & request hardening on mutation routes
// ---------------------------------------------------------------------------

test("bearer clients read and mutate without CSRF but cannot smuggle a foreign origin", async () => {
  await withDemoApp(
    async ({ app, runtime }) => {
      const authHeader = { authorization: `Bearer ${TOKEN}` };

      const api = await app.request(`${LOCAL_ORIGIN}/api/security/status`, {
        headers: authHeader,
      });
      expect(api.status).toBe(200);

      const originless = await app.request(
        `${LOCAL_ORIGIN}/security/mode`,
        mutation({ mode: "monitor" }, { origin: null, headers: authHeader }),
      );
      expect(originless.status).toBe(303);
      expect(runtime.view().settings.mode).toBe("monitor");

      const conflicting = await app.request(
        `${LOCAL_ORIGIN}/security/mode`,
        mutation({ mode: "approve" }, { origin: "http://evil.example", headers: authHeader }),
      );
      expect(conflicting.status).toBe(403);
      expect(runtime.view().settings.mode).toBe("monitor");

      const sameOriginJson = await app.request(
        `${LOCAL_ORIGIN}/security/mode`,
        mutation({ mode: "approve" }, { headers: authHeader, json: true }),
      );
      expect(sameOriginJson.status).toBe(200);
      const body = (await sameOriginJson.json()) as SecurityMutationDto;
      expect(body.ok).toBe(true);
      expect(body.view?.settings.mode).toBe("approve");
      expect(runtime.view().settings.mode).toBe("approve");
    },
    { token: TOKEN },
  );
});

test("local loopback and Tailscale tokenless sessions authorize mutations via CSRF, rejecting missing CSRF, foreign origin, and remote peers", async () => {
  const runtime = createDemoSecurityRuntime();
  const auth = createSecurityAuth({ clock: { now: () => Date.now() } });
  const localApp = createApp({ runtime, peer: () => LOOPBACK, demo: true, auth });
  const tailscaleApp = createApp({ runtime, peer: () => TAILSCALE_PEER, demo: true, auth });
  const remoteApp = createApp({ runtime, peer: () => REMOTE_PEER, demo: true, auth });

  try {
    // Loopback session + CSRF works (via form field and via X-CSRF-Token header)
    const { cookie, csrf } = await localSession(localApp);

    const byField = await localApp.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation({ mode: "auto-lockdown" }, { cookie, csrf, json: true }),
    );
    expect(byField.status).toBe(200);
    expect(runtime.view().settings.mode).toBe("auto-lockdown");

    const byHeader = await localApp.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation({ mode: "monitor" }, { cookie, csrf: null, csrfHeader: csrf, json: true }),
    );
    expect(byHeader.status).toBe(200);
    expect(runtime.view().settings.mode).toBe("monitor");

    // Missing CSRF rejected
    const missingCsrf = await localApp.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation({ mode: "approve" }, { cookie, csrf: null }),
    );
    expect(missingCsrf.status).toBe(403);

    // Foreign origin rejected
    const foreignOrigin = await localApp.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation({ mode: "approve" }, { cookie, csrf, origin: "http://evil.example" }),
    );
    expect(foreignOrigin.status).toBe(403);

    // Remote peer rejected even with valid loopback cookie + CSRF
    const remote = await remoteApp.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation({ mode: "approve" }, { cookie, csrf }),
    );
    expect(remote.status).toBe(403);
    expect(runtime.view().settings.mode).toBe("monitor");

    // Tailscale tokenless peer + Tailscale origin + CSRF succeeds
    const ts = await localSession(tailscaleApp, TAILSCALE_ORIGIN);
    const tsMutate = await tailscaleApp.request(
      `${TAILSCALE_ORIGIN}/security/mode`,
      mutation(
        { mode: "approve" },
        { cookie: ts.cookie, csrf: ts.csrf, origin: TAILSCALE_ORIGIN, json: true },
      ),
    );
    expect(tsMutate.status).toBe(200);
    expect(runtime.view().settings.mode).toBe("approve");
  } finally {
    await runtime.stop();
  }
});

test("mutations reject 415 application/json, 413 >16 KiB, 400 >64 fields, duplicate fields, and invalid UTF-8", async () => {
  await withDemoApp(async ({ app, runtime }) => {
    const { cookie, csrf } = await localSession(app);

    // 415 on application/json mutation body
    const jsonBody = await app.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation(JSON.stringify({ mode: "monitor" }), {
        contentType: "application/json",
        cookie,
        csrfHeader: csrf,
      }),
    );
    expect(jsonBody.status).toBe(415);

    // 413 on >16 KiB body
    const oversized = await app.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation(`mode=monitor&csrf=${csrf}&pad=${"x".repeat(20 * 1024)}`, {
        cookie,
      }),
    );
    expect(oversized.status).toBe(413);

    // 400 on >64 fields
    const manyFields = [
      `csrf=${csrf}`,
      ...Array.from({ length: 65 }, (_, i) => `f${i}=1`),
    ].join("&");
    const tooMany = await app.request(
      `${LOCAL_ORIGIN}/security/scan`,
      mutation(manyFields, { cookie }),
    );
    expect(tooMany.status).toBe(400);

    // 400 on duplicate fields
    const duplicate = await app.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation(`mode=monitor&mode=approve&csrf=${csrf}`, { cookie }),
    );
    expect(duplicate.status).toBe(400);

    // 400 on invalid UTF-8
    const invalidUtf8 = await app.request(`${LOCAL_ORIGIN}/security/scan`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: LOCAL_ORIGIN,
        cookie,
        "x-csrf-token": csrf,
      },
      body: new Uint8Array([0xff, 0xfe, 0xfd]),
    });
    expect(invalidUtf8.status).toBe(400);

    // Empty body without CSRF -> 403
    const empty = await app.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation("", { cookie }),
    );
    expect(empty.status).toBe(403);
    expect(runtime.view().settings.mode).toBe("approve");
  });
});

test("token-mode anonymous mutations with malformed bodies return 403 and never leak SecurityView", async () => {
  await withDemoApp(
    async ({ app }) => {
      const cases: Array<{ name: string; init: RequestInit }> = [
        {
          name: "duplicate fields",
          init: mutation("a=1&a=2", { json: true }),
        },
        {
          name: "too many fields",
          init: mutation(
            Array.from({ length: 66 }, (_, i) => `f${i}=1`).join("&"),
            { json: true },
          ),
        },
        {
          name: "invalid UTF-8",
          init: {
            method: "POST",
            headers: {
              "content-type": "application/x-www-form-urlencoded",
              origin: LOCAL_ORIGIN,
              accept: "application/json",
            },
            body: new Uint8Array([0xff, 0xfe, 0xfd]),
          },
        },
      ];

      for (const { init } of cases) {
        const res = await app.request(`${LOCAL_ORIGIN}/security/scan`, init);
        expect(res.status).toBe(403);
        expect(res.headers.get("cache-control")).toContain("no-store");
        expect(res.headers.get("content-type")).toContain("application/json");
        const raw = await res.text();
        expect(raw).not.toContain("lab-node-01");
        expect(raw).not.toContain("demo-alert-breach-1");
        expect(raw).not.toContain("demo-proposal-pending-1");
        const parsed = JSON.parse(raw) as SecurityMutationDto;
        expect(parsed.ok).toBe(false);
        expect(parsed.view).toBeUndefined();
      }
    },
    { token: TOKEN },
  );
});

test("mutation routes reject unexpected form fields with 400 before mutating runtime state", async () => {
  await withDemoApp(async ({ app, runtime }) => {
    const { cookie, csrf } = await localSession(app);

    const pending = runtime
      .view()
      .proposals.find((proposal) => proposal.status === "pending" && proposal.revision === 1)!;
    const activeAction = runtime.view().actions.find((entry) => entry.state === "active")!;
    const activeAlert = runtime.view().alerts[0]!;

    let scanCalls = 0;
    const origRequestScan = runtime.requestScan.bind(runtime);
    runtime.requestScan = (trigger) => {
      scanCalls += 1;
      return origRequestScan(trigger);
    };

    const routes: Array<{
      name: string;
      path: string;
      body: Record<string, string>;
    }> = [
      { name: "scan", path: "/security/scan", body: { unexpected: "1" } },
      {
        name: "approve",
        path: `/security/proposals/${pending.id}/approve`,
        body: { revision: "1", unexpected: "1" },
      },
      {
        name: "reject",
        path: `/security/proposals/${pending.id}/reject`,
        body: { revision: "1", unexpected: "1" },
      },
      {
        name: "unlock",
        path: `/security/actions/${activeAction.id}/unlock`,
        body: { unexpected: "1" },
      },
      {
        name: "dismiss",
        path: `/security/alerts/${activeAlert.id}/dismiss`,
        body: { unexpected: "1" },
      },
    ];

    for (const route of routes) {
      const jsonRes = await app.request(
        `${LOCAL_ORIGIN}${route.path}`,
        mutation(route.body, { cookie, csrf, json: true }),
      );
      expect(jsonRes.status).toBe(400);
      expect(jsonRes.headers.get("content-type")).toContain("application/json");
      const jsonBody = (await jsonRes.json()) as SecurityMutationDto;
      expect(jsonBody.ok).toBe(false);
      expect(jsonBody.error).toBe("Unexpected form field.");
      expect(jsonBody.view).toBeDefined();
      expect(typeof jsonBody.csrfToken).toBe("string");
      expect(jsonBody.dot).toBeDefined();

      const formRes = await app.request(
        `${LOCAL_ORIGIN}${route.path}`,
        mutation(route.body, { cookie, csrf }),
      );
      expect(formRes.status).toBe(400);
      expect(await formRes.text()).toBe("Unexpected form field.");
    }

    // Confirm zero runtime mutations occurred
    expect(scanCalls).toBe(0);
    const view = runtime.view();
    expect(view.proposals.find((p) => p.id === pending.id)?.status).toBe("pending");
    expect(view.actions.find((a) => a.id === activeAction.id)?.state).toBe("active");
    expect(view.alerts.some((a) => a.id === activeAlert.id)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 7. All 8 mutation routes (JSON negotiation + plain form 303 + error shapes)
// ---------------------------------------------------------------------------

test("scan and mode negotiate JSON responses and 303 plain form redirects", async () => {
  await withDemoApp(async ({ app, runtime }) => {
    const { cookie, csrf } = await localSession(app);

    // POST /security/scan (JSON)
    const jsonScan = await app.request(
      `${LOCAL_ORIGIN}/security/scan`,
      mutation({}, { cookie, csrf, json: true }),
    );
    expect(jsonScan.status).toBe(200);
    expect(jsonScan.headers.get("content-type")).toContain("application/json");
    expect(jsonScan.headers.get("cache-control")).toContain("no-store");
    expect(jsonScan.headers.get("access-control-allow-origin")).toBeNull();
    const scanBody = (await jsonScan.json()) as SecurityMutationDto;
    expect(scanBody.ok).toBe(true);
    expect(typeof scanBody.message).toBe("string");
    expect(scanBody.view?.hostLabel).toBe("lab-node-01");
    expect(typeof scanBody.csrfToken).toBe("string");
    expect(scanBody.dot?.active).toBe(true);

    // POST /security/scan (plain form)
    const formScan = await app.request(
      `${LOCAL_ORIGIN}/security/scan`,
      mutation({}, { cookie, csrf }),
    );
    expect(formScan.status).toBe(303);
    expect(formScan.headers.get("location")).toBe("/security");

    // POST /security/mode (JSON valid)
    const jsonMode = await app.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation({ mode: "monitor" }, { cookie, csrf, json: true }),
    );
    expect(jsonMode.status).toBe(200);
    const modeBody = (await jsonMode.json()) as SecurityMutationDto;
    expect(modeBody.ok).toBe(true);
    expect(modeBody.view?.settings.mode).toBe("monitor");
    expect(typeof modeBody.csrfToken).toBe("string");
    expect(runtime.view().settings.mode).toBe("monitor");

    // POST /security/mode (plain form valid)
    const formMode = await app.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation({ mode: "approve" }, { cookie, csrf }),
    );
    expect(formMode.status).toBe(303);
    expect(runtime.view().settings.mode).toBe("approve");

    // POST /security/mode (invalid mode -> 400 JSON with view, csrfToken, dot)
    const invalidJson = await app.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation({ mode: "bogus-mode" }, { cookie, csrf, json: true }),
    );
    expect(invalidJson.status).toBe(400);
    expect(invalidJson.headers.get("content-type")).toContain("application/json");
    const invalidBody = (await invalidJson.json()) as SecurityMutationDto;
    expect(invalidBody.ok).toBe(false);
    expect(typeof invalidBody.error).toBe("string");
    expect(invalidBody.view?.settings.mode).toBe("approve");
    expect(typeof invalidBody.csrfToken).toBe("string");
    expect(invalidBody.dot).toBeDefined();

    // POST /security/mode (plain form invalid)
    const invalidForm = await app.request(
      `${LOCAL_ORIGIN}/security/mode`,
      mutation({ mode: "bogus-mode" }, { cookie, csrf }),
    );
    expect(invalidForm.status).toBe(400);
    expect(runtime.view().settings.mode).toBe("approve");
  });
});

test("settings updates interval and criteria with JSON negotiation and rejects invalid inputs", async () => {
  await withDemoApp(async ({ app, runtime }) => {
    const { cookie, csrf } = await localSession(app);

    const intervalJson = await app.request(
      `${LOCAL_ORIGIN}/security/settings`,
      mutation({ scanIntervalMinutes: "15" }, { cookie, csrf, json: true }),
    );
    expect(intervalJson.status).toBe(200);
    const intervalBody = (await intervalJson.json()) as SecurityMutationDto;
    expect(intervalBody.ok).toBe(true);
    expect(intervalBody.view?.settings.scanIntervalMinutes).toBe(15);
    expect(runtime.view().settings.scanIntervalMinutes).toBe(15);

    for (const invalid of ["0", "-4", "1441", "abc"]) {
      const response = await app.request(
        `${LOCAL_ORIGIN}/security/settings`,
        mutation({ scanIntervalMinutes: invalid }, { cookie, csrf, json: true }),
      );
      expect(response.status).toBe(400);
      const body = (await response.json()) as SecurityMutationDto;
      expect(body.ok).toBe(false);
      expect(typeof body.error).toBe("string");
      expect(body.view?.settings.scanIntervalMinutes).toBe(15);
    }

    const criteriaForm = await app.request(
      `${LOCAL_ORIGIN}/security/settings`,
      mutation({ "criteria.firewall_ufw": "off" }, { cookie, csrf }),
    );
    expect(criteriaForm.status).toBe(303);
    expect(runtime.view().settings.criteria.firewall_ufw).toBe(false);

    const unknown = await app.request(
      `${LOCAL_ORIGIN}/security/settings`,
      mutation({ "criteria.not_a_real_criterion": "on" }, { cookie, csrf, json: true }),
    );
    expect(unknown.status).toBe(400);
    const unknownBody = (await unknown.json()) as SecurityMutationDto;
    expect(unknownBody.ok).toBe(false);
    expect(unknownBody.view).toBeDefined();

    // Pause scheduled scans via POST /security/settings -> nextScanAt becomes null.
    const pausedRes = await app.request(
      `${LOCAL_ORIGIN}/security/settings`,
      mutation({ scheduledScansPaused: "true", scanIntensity: "deep" }, { cookie, csrf, json: true }),
    );
    expect(pausedRes.status).toBe(200);
    const pausedBody = (await pausedRes.json()) as SecurityMutationDto;
    expect(pausedBody.ok).toBe(true);
    expect(pausedBody.view?.settings.scheduledScansPaused).toBe(true);
    expect(pausedBody.view?.settings.scanIntensity).toBe("deep");
    expect(pausedBody.view?.nextScanAt).toBeNull();

    // Resume scheduled scans and set intensity to quick -> nextScanAt is restored.
    const resumedRes = await app.request(
      `${LOCAL_ORIGIN}/security/settings`,
      mutation({ scheduledScansPaused: "false", scanIntensity: "quick" }, { cookie, csrf, json: true }),
    );
    expect(resumedRes.status).toBe(200);
    const resumedBody = (await resumedRes.json()) as SecurityMutationDto;
    expect(resumedBody.ok).toBe(true);
    expect(resumedBody.view?.settings.scheduledScansPaused).toBe(false);
    expect(resumedBody.view?.settings.scanIntensity).toBe("quick");
    expect(resumedBody.view?.nextScanAt).not.toBeNull();

    // Reject invalid scheduledScansPaused and scanIntensity values.
    const badPause = await app.request(
      `${LOCAL_ORIGIN}/security/settings`,
      mutation({ scheduledScansPaused: "maybe" }, { cookie, csrf, json: true }),
    );
    expect(badPause.status).toBe(400);

    const badIntensity = await app.request(
      `${LOCAL_ORIGIN}/security/settings`,
      mutation({ scanIntensity: "maximum" }, { cookie, csrf, json: true }),
    );
    expect(badIntensity.status).toBe(400);
    expect(runtime.view().settings.scanIntensity).toBe("quick");
  });
});

test("proposal approval requires a positive revision, negotiates JSON, and returns 409 on stale or unknown proposals", async () => {
  await withDemoApp(async ({ app, runtime }) => {
    const { cookie, csrf } = await localSession(app);
    const pending = runtime
      .view()
      .proposals.find((proposal) => proposal.status === "pending" && proposal.revision === 1);
    expect(pending).toBeDefined();
    const id = pending!.id;

    for (const revision of ["0", "-1", "abc"]) {
      const malformed = await app.request(
        `${LOCAL_ORIGIN}/security/proposals/${id}/approve`,
        mutation({ revision }, { cookie, csrf, json: true }),
      );
      expect(malformed.status).toBe(400);
      const body = (await malformed.json()) as SecurityMutationDto;
      expect(body.ok).toBe(false);
      expect(body.view).toBeDefined();
    }

    const approved = await app.request(
      `${LOCAL_ORIGIN}/security/proposals/${id}/approve`,
      mutation({ revision: "1" }, { cookie, csrf, json: true }),
    );
    expect(approved.status).toBe(200);
    const approvedBody = (await approved.json()) as SecurityMutationDto;
    expect(approvedBody.ok).toBe(true);
    expect(approvedBody.view?.proposals.find((p) => p.id === id)?.status).not.toBe("pending");
    expect(approvedBody.view?.actions.some((a) => a.proposalId === id)).toBe(true);
    expect(typeof approvedBody.csrfToken).toBe("string");
    expect(approvedBody.dot).toBeDefined();

    // Stale revision conflict returns 409 JSON with fresh view + csrfToken + dot
    const stale = await app.request(
      `${LOCAL_ORIGIN}/security/proposals/${id}/approve`,
      mutation({ revision: "1" }, { cookie, csrf, json: true }),
    );
    expect(stale.status).toBe(409);
    const staleBody = (await stale.json()) as SecurityMutationDto;
    expect(staleBody.ok).toBe(false);
    expect(typeof staleBody.error).toBe("string");
    expect(staleBody.view).toBeDefined();
    expect(typeof staleBody.csrfToken).toBe("string");
    expect(staleBody.dot).toBeDefined();

    const unknown = await app.request(
      `${LOCAL_ORIGIN}/security/proposals/does-not-exist/approve`,
      mutation({ revision: "1" }, { cookie, csrf }),
    );
    expect(unknown.status).toBe(409);
  });
});

test("proposal rejection transitions the proposal, negotiates JSON, and conflicts when stale", async () => {
  await withDemoApp(async ({ app, runtime }) => {
    const { cookie, csrf } = await localSession(app);
    const pending = runtime
      .view()
      .proposals.find((proposal) => proposal.status === "pending" && proposal.revision === 1);
    expect(pending).toBeDefined();
    const id = pending!.id;

    const missingRevision = await app.request(
      `${LOCAL_ORIGIN}/security/proposals/${id}/reject`,
      mutation({}, { cookie, csrf, json: true }),
    );
    expect(missingRevision.status).toBe(400);

    const rejected = await app.request(
      `${LOCAL_ORIGIN}/security/proposals/${id}/reject`,
      mutation({ revision: "1" }, { cookie, csrf, json: true }),
    );
    expect(rejected.status).toBe(200);
    const rejectedBody = (await rejected.json()) as SecurityMutationDto;
    expect(rejectedBody.ok).toBe(true);
    expect(rejectedBody.view?.proposals.find((p) => p.id === id)?.status).toBe("rejected");
    expect(runtime.view().proposals.find((p) => p.id === id)?.status).toBe("rejected");

    const stale = await app.request(
      `${LOCAL_ORIGIN}/security/proposals/${id}/reject`,
      mutation({ revision: "1" }, { cookie, csrf, json: true }),
    );
    expect(stale.status).toBe(409);
    const staleBody = (await stale.json()) as SecurityMutationDto;
    expect(staleBody.ok).toBe(false);
    expect(staleBody.view).toBeDefined();
  });
});

test("unlock rolls back idempotently and dismiss removes alerts with JSON and 303 form responses", async () => {
  await withDemoApp(async ({ app, runtime }) => {
    const { cookie, csrf } = await localSession(app);
    const action = runtime.view().actions.find((entry) => entry.state === "active");
    expect(action).toBeDefined();
    const actionId = action!.id;

    const jsonUnlock = await app.request(
      `${LOCAL_ORIGIN}/security/actions/${actionId}/unlock`,
      mutation({}, { cookie, csrf, json: true }),
    );
    expect(jsonUnlock.status).toBe(200);
    const unlockBody = (await jsonUnlock.json()) as SecurityMutationDto;
    expect(unlockBody.ok).toBe(true);
    expect(unlockBody.view?.actions.find((entry) => entry.id === actionId)?.state).toBe(
      "rolled_back",
    );

    const formUnlock = await app.request(
      `${LOCAL_ORIGIN}/security/actions/${actionId}/unlock`,
      mutation({}, { cookie, csrf }),
    );
    expect(formUnlock.status).toBe(303);
    expect(runtime.view().actions.find((entry) => entry.id === actionId)?.state).toBe(
      "rolled_back",
    );

    const alert = runtime.view().alerts[0];
    expect(alert).toBeDefined();
    const alertId = alert!.id;

    const jsonDismiss = await app.request(
      `${LOCAL_ORIGIN}/security/alerts/${alertId}/dismiss`,
      mutation({}, { cookie, csrf, json: true }),
    );
    expect(jsonDismiss.status).toBe(200);
    const dismissBody = (await jsonDismiss.json()) as SecurityMutationDto;
    expect(dismissBody.ok).toBe(true);
    expect(dismissBody.view?.alerts.some((entry) => entry.id === alertId)).toBe(false);
    expect(dismissBody.dot?.count).toBe(2);
    expect(runtime.view().alerts.some((entry) => entry.id === alertId)).toBe(false);
  });
});

test("test alert queues an eligible channel and rejects an ineligible one without leaking tokens", async () => {
  await withDemoApp(async ({ app }) => {
    const { cookie, csrf } = await localSession(app);

    const deliveredJson = await app.request(
      `${LOCAL_ORIGIN}/security/test-alert`,
      mutation({ channel: "in-app" }, { cookie, csrf, json: true }),
    );
    expect(deliveredJson.status).toBe(200);
    const deliveredText = await deliveredJson.text();
    expect(deliveredText).not.toContain(TOKEN);
    const deliveredBody = JSON.parse(deliveredText) as SecurityMutationDto;
    expect(deliveredBody.ok).toBe(true);
    expect(deliveredBody.view).toBeDefined();

    const deliveredForm = await app.request(
      `${LOCAL_ORIGIN}/security/test-alert`,
      mutation({ channel: "in-app" }, { cookie, csrf }),
    );
    expect(deliveredForm.status).toBe(303);

    const ineligibleJson = await app.request(
      `${LOCAL_ORIGIN}/security/test-alert`,
      mutation({ channel: "pager" }, { cookie, csrf, json: true }),
    );
    expect(ineligibleJson.status).toBe(400);
    const ineligibleText = await ineligibleJson.text();
    expect(ineligibleText).not.toContain(TOKEN);
    const ineligibleBody = JSON.parse(ineligibleText) as SecurityMutationDto;
    expect(ineligibleBody.ok).toBe(false);
    expect(ineligibleBody.view).toBeDefined();
  });
});

test("dismissAlert returns 404 for unknown/already-dismissed alerts and runtime throws return sanitized 409", async () => {
  await withDemoApp(async ({ app, runtime }) => {
    const { cookie, csrf } = await localSession(app);

    const unknownForm = await app.request(
      `${LOCAL_ORIGIN}/security/alerts/does-not-exist/dismiss`,
      mutation({}, { cookie, csrf }),
    );
    expect(unknownForm.status).toBe(404);

    const unknownJson = await app.request(
      `${LOCAL_ORIGIN}/security/alerts/does-not-exist/dismiss`,
      mutation({}, { cookie, csrf, json: true }),
    );
    expect(unknownJson.status).toBe(404);
    const unknownBody = (await unknownJson.json()) as SecurityMutationDto;
    expect(unknownBody.ok).toBe(false);
    expect(unknownBody.view).toBeDefined();
    expect(typeof unknownBody.csrfToken).toBe("string");
    expect(unknownBody.dot).toBeDefined();

    const alertId = runtime.view().alerts[0]!.id;
    const first = await app.request(
      `${LOCAL_ORIGIN}/security/alerts/${alertId}/dismiss`,
      mutation({}, { cookie, csrf }),
    );
    expect(first.status).toBe(303);

    const second = await app.request(
      `${LOCAL_ORIGIN}/security/alerts/${alertId}/dismiss`,
      mutation({}, { cookie, csrf }),
    );
    expect(second.status).toBe(404);

    // Runtime throwing internal errors must return sanitized 409, never 500 or secret text
    const leakedSecret = "internal-helper-secret-9911";
    runtime.approve = async () => {
      throw new Error(leakedSecret);
    };
    runtime.reject = () => {
      throw new Error(leakedSecret);
    };
    runtime.unlock = async () => {
      throw new Error(leakedSecret);
    };
    runtime.dismissAlert = () => {
      throw new Error(leakedSecret);
    };

    const errorRequests: Array<{ url: string; body: Record<string, string> }> = [
      {
        url: `${LOCAL_ORIGIN}/security/proposals/p1/approve`,
        body: { revision: "1" },
      },
      {
        url: `${LOCAL_ORIGIN}/security/proposals/p1/reject`,
        body: { revision: "1" },
      },
      {
        url: `${LOCAL_ORIGIN}/security/actions/a1/unlock`,
        body: {},
      },
      {
        url: `${LOCAL_ORIGIN}/security/alerts/al1/dismiss`,
        body: {},
      },
    ];

    for (const req of errorRequests) {
      const formErr = await app.request(req.url, mutation(req.body, { cookie, csrf }));
      expect(formErr.status).toBe(409);
      expect(await formErr.text()).not.toContain(leakedSecret);

      const jsonErr = await app.request(
        req.url,
        mutation(req.body, { cookie, csrf, json: true }),
      );
      expect(jsonErr.status).toBe(409);
      const rawJson = await jsonErr.text();
      expect(rawJson).not.toContain(leakedSecret);
      const parsed = JSON.parse(rawJson) as SecurityMutationDto;
      expect(parsed.ok).toBe(false);
      expect(typeof parsed.error).toBe("string");
      expect(parsed.view).toBeDefined();
      expect(typeof parsed.csrfToken).toBe("string");
    }
  });
});

// ---------------------------------------------------------------------------
// 8. Security SSE (/sse/security) auth, updates, cancellation, session expiry
// ---------------------------------------------------------------------------

test("GET /sse/security is auth-gated (0 subscriptions when unauth), streams updates, and unsubscribes on cancel", async () => {
  // Unauthenticated in token mode -> 401 and 0 runtime subscriptions
  await withDemoApp(
    async ({ app, runtime }) => {
      let subscriptions = 0;
      const subscribe = runtime.subscribe.bind(runtime);
      runtime.subscribe = (listener) => {
        subscriptions++;
        const unsubscribe = subscribe(listener);
        return () => {
          subscriptions--;
          unsubscribe();
        };
      };

      const unauth = await app.request(`${LOCAL_ORIGIN}/sse/security`);
      await expectStatus(unauth, [401]);
      expect(unauth.headers.get("cache-control")).toContain("no-store");
      expect(unauth.headers.get("access-control-allow-origin")).toBeNull();
      expect(subscriptions).toBe(0);
    },
    { token: TOKEN },
  );

  // Authorized -> readiness event, live runtime update, clean unsubscribe on cancel
  await withDemoApp(async ({ app, runtime }) => {
    let subscriptions = 0;
    const subscribe = runtime.subscribe.bind(runtime);
    runtime.subscribe = (listener) => {
      subscriptions++;
      const unsubscribe = subscribe(listener);
      return () => {
        subscriptions--;
        unsubscribe();
      };
    };

    const response = await app.request(`${LOCAL_ORIGIN}/sse/security`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/event-stream");
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(response.headers.get("access-control-allow-origin")).toBeNull();

    const reader = response.body!.getReader();
    try {
      expect((await readText(reader, 2_000)) ?? "").toContain("event: security");
      expect(subscriptions).toBe(1);

      runtime.updateSettings({ scanIntervalMinutes: 45 });
      const update = await readText(reader, 2_000);
      expect(update ?? "").toContain("event: security");
      expect(update ?? "").toContain('"kind":"settings"');
    } finally {
      await reader.cancel();
    }
    expect(subscriptions).toBe(0);
  });
});

test("GET /sse/security closes and unsubscribes when the authenticated session expires on clock advance", async () => {
  let now = 1_800_000_000_000;
  const auth = createSecurityAuth({
    token: TOKEN,
    clock: { now: () => now },
    sessionTtlMs: 5 * 60 * 1_000,
  });

  await withDemoApp(
    async ({ app, runtime }) => {
      const login = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: TOKEN }),
      );
      expect(login.status).toBe(200);
      const cookie = cookieHeader(login);
      expect(cookie).toContain("basho_session=");

      let subscriptions = 0;
      const subscribe = runtime.subscribe.bind(runtime);
      runtime.subscribe = (listener) => {
        subscriptions++;
        const unsubscribe = subscribe(listener);
        return () => {
          subscriptions--;
          unsubscribe();
        };
      };

      const response = await app.request(`${LOCAL_ORIGIN}/sse/security`, {
        headers: { cookie },
      });
      expect(response.status).toBe(200);
      const reader = response.body!.getReader();
      try {
        expect((await readText(reader, 2_000)) ?? "").toContain("event: security");
        expect(subscriptions).toBe(1);

        now += 10 * 60 * 1_000;
        runtime.updateSettings({ scanIntervalMinutes: 30 });

        const closed = await closesWithin(reader, 2_000);
        expect(closed).toBe(true);
        expect(subscriptions).toBe(0);
      } finally {
        await reader.cancel();
      }
    },
    { auth },
  );
});

test("GET /sse/security closes proactively on session expiry timer without waiting for runtime updates", async () => {
  const auth = createSecurityAuth({ token: TOKEN, sessionTtlMs: 80 });

  await withDemoApp(
    async ({ app, runtime }) => {
      const login = await app.request(
        `${LOCAL_ORIGIN}/api/security/login`,
        jsonPost({ token: TOKEN }),
      );
      expect(login.status).toBe(200);
      const cookie = cookieHeader(login);

      let subscriptions = 0;
      const subscribe = runtime.subscribe.bind(runtime);
      runtime.subscribe = (listener) => {
        subscriptions++;
        const unsubscribe = subscribe(listener);
        return () => {
          subscriptions--;
          unsubscribe();
        };
      };

      const response = await app.request(`${LOCAL_ORIGIN}/sse/security`, {
        headers: { cookie },
      });
      expect(response.status).toBe(200);
      const reader = response.body!.getReader();
      try {
        expect((await readText(reader, 1_000)) ?? "").toContain("event: security");
        expect(subscriptions).toBe(1);

        // No runtime update emitted: timer alone must close the stream promptly
        const closed = await closesWithin(reader, 1_500);
        expect(closed).toBe(true);
        expect(subscriptions).toBe(0);
      } finally {
        await reader.cancel();
      }
    },
    { auth },
  );
});

// ---------------------------------------------------------------------------
// 9. Server options (F04: idleTimeout & SSE timeout bypass for both streams)
// ---------------------------------------------------------------------------

test("F04: createServeOptions sets idleTimeout to 60 and disables timeout on /sse/security and /api/system/stream only", async () => {
  await withDemoApp(async ({ app, shutdown }) => {
    const options = createServeOptions({
      port: 6969,
      hostname: "127.0.0.1",
      app: app as Parameters<typeof createServeOptions>[0]["app"],
    });
    expect(options.idleTimeout).toBe(60);

    const calls: Array<{ url: string; seconds: number }> = [];
    const mockServer = {
      timeout(req: Request, seconds: number) {
        calls.push({ url: req.url, seconds });
      },
    };

    const pageRes = await options.fetch(new Request(`${LOCAL_ORIGIN}/security`), mockServer);
    expect(pageRes.status).toBe(200);

    const systemRes = await options.fetch(new Request(`${LOCAL_ORIGIN}/api/system`), mockServer);
    expect(systemRes.status).toBe(200);
    expect(calls).toEqual([]);

    const securitySseRes = await options.fetch(
      new Request(`${LOCAL_ORIGIN}/sse/security`),
      mockServer,
    );
    expect(securitySseRes.status).toBe(200);
    await securitySseRes.body?.cancel();

    const systemSseRes = await options.fetch(
      new Request(`${LOCAL_ORIGIN}/api/system/stream`),
      mockServer,
    );
    expect(systemSseRes.status).toBe(200);
    shutdown.abort();
    await systemSseRes.body?.cancel();

    expect(calls).toEqual([
      { url: `${LOCAL_ORIGIN}/sse/security`, seconds: 0 },
      { url: `${LOCAL_ORIGIN}/api/system/stream`, seconds: 0 },
    ]);
  });
});
