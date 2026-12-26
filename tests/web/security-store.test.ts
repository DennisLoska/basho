import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Accessor } from "solid-js";
import type {
  AlertChannel,
  CriterionId,
  LockdownMode,
  SecurityDotState,
  SecuritySessionDto,
  SecurityViewDto,
} from "../../web/src/lib/types";

// Bun resolves "solid-js" to the SSR build (dist/server.js) where createMemo/onCleanup are no-ops.
// Use Solid's real reactive client runtime so memos, effects, and cleanup execute identically to the browser.
const solidClientPath = "solid-js/dist/solid.js";
const solidClient = (await import(solidClientPath)) as typeof import("solid-js");
mock.module("solid-js", () => solidClient);
const { createRoot, createSignal } = solidClient;

interface RecordedToast {
  title: string;
  description?: string;
  variant?: string;
}

interface ActionResultLike {
  ok: boolean;
  message?: string;
  error?: string;
  retryAfterSec?: number;
}

interface SecurityStoreLike {
  view: Accessor<SecurityViewDto | null>;
  dot: Accessor<SecurityDotState>;
  error: Accessor<string | null>;
  authenticated: Accessor<boolean>;
  csrfToken: Accessor<string | null>;
  isDirty: (key: string) => boolean;
  draftMode: Accessor<LockdownMode>;
  setDraftMode: (mode: LockdownMode) => void;
  draftScanIntervalMinutes: Accessor<string>;
  setDraftScanIntervalMinutes: (value: string) => void;
  draftCriteria: Accessor<Record<CriterionId, boolean>>;
  setDraftCriterion: (id: CriterionId, enabled: boolean) => void;
  draftChannel: Accessor<AlertChannel>;
  setDraftChannel: (channel: AlertChannel) => void;
  refreshSession: () => Promise<SecuritySessionDto | null>;
  refreshStatus: () => Promise<SecurityViewDto | null>;
  triggerScan: () => Promise<ActionResultLike>;
  updateMode: (mode: LockdownMode) => Promise<ActionResultLike>;
  saveSettings: () => Promise<ActionResultLike>;
  sendTestAlert: (channel?: AlertChannel) => Promise<ActionResultLike>;
  approveProposal: (id: string, revision: number) => Promise<ActionResultLike>;
  submitLogin: (token: string) => Promise<ActionResultLike>;
}

const recordedToasts: RecordedToast[] = [];

mock.module("@pelen/kit/ui", () => {
  const toastFn = Object.assign(
    (opts: RecordedToast) => {
      recordedToasts.push(opts);
      return recordedToasts.length;
    },
    { dismiss: (_id: number) => {} },
  );
  return { toast: toastFn };
});

// Load via runtime path so server tsconfig.json (without DOM lib) does not pull in DOM-only router.ts.
const securityStorePath = "../../web/src/stores/security.ts";
const { createSecurityStore } = (await import(securityStorePath)) as {
  createSecurityStore: (activePath: Accessor<string>) => SecurityStoreLike;
};

function makeSession(overrides: Partial<SecuritySessionDto> = {}): SecuritySessionDto {
  return {
    authenticated: true,
    tokenConfigured: true,
    canMutate: true,
    csrfToken: "csrf-1",
    expiresAt: Date.now() + 3_600_000,
    demo: false,
    dot: { active: false, count: 0 },
    ...overrides,
  };
}

function makeView(overrides: Partial<SecurityViewDto> = {}): SecurityViewDto {
  return {
    hostLabel: "host-initial",
    serverNow: 1_764_000_000_000,
    latestScan: null,
    events: [],
    hourly: [],
    proposals: [],
    actions: [],
    alerts: [],
    channelHealth: {},
    settings: {
      mode: "approve",
      scanIntervalMinutes: 60,
      criteria: {
        firewall_ufw: true,
        network_exposure: true,
        ssh_hardening: true,
        package_updates: true,
        disk_and_boot: true,
        kernel_sysctl: true,
        systemd_health: true,
        process_and_timers: true,
      },
    },
    aiStatus: "ready",
    scanRunning: false,
    nextScanAt: null,
    helperReady: true,
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function collectFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...collectFiles(full));
    } else if (full.endsWith(".ts") || full.endsWith(".tsx")) {
      out.push(full);
    }
  }
  return out;
}

describe("web/src raw HTML interactive control guard", () => {
  test("contains zero raw <button>, <input>, <select>, <textarea>, <table>, or <details> elements under web/src/", () => {
    const webSrcDir = join(import.meta.dir, "../../web/src");
    const files = collectFiles(webSrcDir);
    const hits: string[] = [];
    const pattern = /<(button|input|select|textarea|table|details)\b/;

    for (const file of files) {
      const lines = readFileSync(file, "utf8").split("\n");
      lines.forEach((line, index) => {
        if (pattern.test(line)) {
          hits.push(`${file}:${index + 1}: ${line.trim()}`);
        }
      });
    }

    expect(hits).toEqual([]);
  });
});

describe("web/src/stores/security hardening", () => {
  const originalFetch = globalThis.fetch;
  let disposers: Array<() => void> = [];

  function mockFetch(
    handler: (input: string | URL | Request, init?: RequestInit) => Promise<Response> | Response,
  ): void {
    globalThis.fetch = Object.assign(
      async (input: string | URL | Request, init?: RequestInit) => handler(input, init),
      { preconnect: originalFetch.preconnect },
    ) as typeof fetch;
  }

  function createTestStore(initialPath = "/services") {
    let store!: ReturnType<typeof createSecurityStore>;
    let setPath!: (next: string) => void;
    let dispose!: () => void;
    createRoot((d) => {
      dispose = d;
      const [path, sp] = createSignal(initialPath);
      setPath = sp;
      store = createSecurityStore(path);
    });
    disposers.push(dispose);
    return { store, setPath, dispose };
  }

  beforeEach(() => {
    recordedToasts.length = 0;
  });

  afterEach(() => {
    for (const d of disposers) d();
    disposers = [];
    globalThis.fetch = originalFetch;
  });

  test("delayed refreshStatus does not overwrite a fresh mutation or 409 conflict view", async () => {
    const delayedStatus1 = deferred<Response>();
    const delayedStatus2 = deferred<Response>();
    let statusCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        statusCalls += 1;
        return statusCalls === 1 ? delayedStatus1.promise : delayedStatus2.promise;
      }
      if (url === "/security/scan") {
        return jsonResponse({
          ok: true,
          message: "Scan queued",
          view: makeView({ hostLabel: "fresh-mutation-view", scanRunning: true }),
          csrfToken: "csrf-2",
        });
      }
      if (url === "/security/proposals/p1/approve") {
        return jsonResponse(
          {
            ok: false,
            error: "Revision conflict",
            view: makeView({ hostLabel: "fresh-409-view" }),
            csrfToken: "csrf-3",
          },
          409,
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();

    const statusPromise1 = store.refreshStatus();
    expect(statusCalls).toBe(1);
    const scanRes = await store.triggerScan();
    expect(scanRes.ok).toBe(true);
    expect(store.view()?.hostLabel).toBe("fresh-mutation-view");

    // Stale status response arrives after mutation already applied fresh view.
    delayedStatus1.resolve(jsonResponse(makeView({ hostLabel: "stale-status-1" })));
    await statusPromise1;
    expect(store.view()?.hostLabel).toBe("fresh-mutation-view");

    // Now test 409 conflict view protection against a delayed refreshStatus.
    const statusPromise2 = store.refreshStatus();
    expect(statusCalls).toBe(2);
    const approveRes = await store.approveProposal("p1", 1);
    expect(approveRes.ok).toBe(false);
    expect(store.view()?.hostLabel).toBe("fresh-409-view");

    delayedStatus2.resolve(jsonResponse(makeView({ hostLabel: "stale-status-2" })));
    await statusPromise2;
    expect(store.view()?.hostLabel).toBe("fresh-409-view");
  });

  test("aborts in-flight status fetch and prevents delayed response from restoring view after 401 or cleanup", async () => {
    const delayedStatus = deferred<Response>();
    let capturedSignal: AbortSignal | undefined;

    mockFetch((input, init) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        capturedSignal = init?.signal ?? undefined;
        return delayedStatus.promise;
      }
      if (url === "/security/scan") {
        return jsonResponse({ ok: false, error: "Session expired" }, 401);
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();

    const statusPromise = store.refreshStatus();
    expect(capturedSignal).toBeDefined();
    expect(capturedSignal?.aborted).toBe(false);

    // 401 mutation invalidates session and aborts in-flight status fetch.
    const res = await store.triggerScan();
    expect(res.ok).toBe(false);
    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(capturedSignal?.aborted).toBe(true);

    // Even if the delayed status promise still resolves with 200, view must NOT be restored.
    delayedStatus.resolve(jsonResponse(makeView({ hostLabel: "zombie-restored-view" })));
    await statusPromise;
    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();

    // Verify cleanup also aborts an in-flight status fetch.
    const delayedCleanupStatus = deferred<Response>();
    let cleanupSignal: AbortSignal | undefined;
    mockFetch((input, init) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        cleanupSignal = init?.signal ?? undefined;
        return delayedCleanupStatus.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const second = createTestStore();
    await second.store.refreshSession();
    const p2 = second.store.refreshStatus();
    expect(cleanupSignal).toBeDefined();
    expect(cleanupSignal?.aborted).toBe(false);

    second.dispose();
    expect(cleanupSignal?.aborted).toBe(true);

    delayedCleanupStatus.resolve(jsonResponse(makeView({ hostLabel: "post-cleanup-view" })));
    await p2;
    expect(second.store.view()).toBeNull();

    // Verify session expiry via refreshSession() also aborts in-flight status fetch and blocks restoration.
    const delayedExpiredStatus = deferred<Response>();
    let expiredSignal: AbortSignal | undefined;
    let sessionAuth = true;
    mockFetch((input, init) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession({ authenticated: sessionAuth }));
      }
      if (url === "/api/security/status") {
        expiredSignal = init?.signal ?? undefined;
        return delayedExpiredStatus.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const third = createTestStore();
    await third.store.refreshSession();
    const p3 = third.store.refreshStatus();
    expect(expiredSignal).toBeDefined();
    expect(expiredSignal?.aborted).toBe(false);

    sessionAuth = false;
    await third.store.refreshSession();
    expect(third.store.authenticated()).toBe(false);
    expect(third.store.view()).toBeNull();
    expect(expiredSignal?.aborted).toBe(true);

    delayedExpiredStatus.resolve(jsonResponse(makeView({ hostLabel: "post-expiry-view" })));
    await p3;
    expect(third.store.view()).toBeNull();
  });

  test("saveSettings and updateMode preserve in-flight edits and only clear unchanged submitted dirty keys", async () => {
    const saveDeferred = deferred<Response>();
    const modeDeferred = deferred<Response>();

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView());
      }
      if (url === "/security/settings") {
        return saveDeferred.promise;
      }
      if (url === "/security/mode") {
        return modeDeferred.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();
    await store.refreshStatus();

    // Edit interval -> "15" and ssh_hardening -> false, then submit saveSettings.
    store.setDraftScanIntervalMinutes("15");
    store.setDraftCriterion("ssh_hardening", false);
    const savePromise = store.saveSettings();

    // While saveSettings is in flight, user edits interval -> "30" and firewall_ufw -> false.
    store.setDraftScanIntervalMinutes("30");
    store.setDraftCriterion("firewall_ufw", false);

    saveDeferred.resolve(
      jsonResponse({
        ok: true,
        message: "Settings updated",
        view: makeView({
          settings: {
            mode: "approve",
            scanIntervalMinutes: 15,
            criteria: {
              firewall_ufw: true,
              network_exposure: true,
              ssh_hardening: false,
              package_updates: true,
              disk_and_boot: true,
              kernel_sysctl: true,
              systemd_health: true,
              process_and_timers: true,
            },
          },
        }),
      }),
    );

    const saveRes = await savePromise;
    expect(saveRes.ok).toBe(true);

    // Unchanged submitted key is cleared.
    expect(store.isDirty("criteria.ssh_hardening")).toBe(false);
    expect(store.draftCriteria().ssh_hardening).toBe(false);

    // In-flight edits are preserved and remain dirty.
    expect(store.isDirty("scanIntervalMinutes")).toBe(true);
    expect(store.draftScanIntervalMinutes()).toBe("30");
    expect(store.isDirty("criteria.firewall_ufw")).toBe(true);
    expect(store.draftCriteria().firewall_ufw).toBe(false);

    // Now test updateMode with an in-flight edit.
    const modePromise = store.updateMode("auto-lockdown");
    store.setDraftMode("monitor");

    modeDeferred.resolve(
      jsonResponse({
        ok: true,
        message: "Mode updated",
        view: makeView({
          settings: {
            ...makeView().settings,
            mode: "auto-lockdown",
          },
        }),
      }),
    );

    const modeRes = await modePromise;
    expect(modeRes.ok).toBe(true);
    expect(store.isDirty("mode")).toBe(true);
    expect(store.draftMode()).toBe("monitor");
  });

  test("sendTestAlert clears dirty channel only if live draft still matches submitted channel", async () => {
    const firstAlert = deferred<Response>();
    const secondAlert = deferred<Response>();
    let alertCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/security/test-alert") {
        alertCalls += 1;
        return alertCalls === 1 ? firstAlert.promise : secondAlert.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();

    // Case 1: channel unchanged while in flight -> cleared on success.
    store.setDraftChannel("ntfy");
    expect(store.isDirty("channel")).toBe(true);
    const p1 = store.sendTestAlert();
    firstAlert.resolve(jsonResponse({ ok: true, message: "Queued" }));
    const r1 = await p1;
    expect(r1.ok).toBe(true);
    expect(store.isDirty("channel")).toBe(false);

    // Case 2: channel edited while in flight -> stays dirty with new draft.
    store.setDraftChannel("telegram");
    expect(store.isDirty("channel")).toBe(true);
    const p2 = store.sendTestAlert();
    store.setDraftChannel("discord");
    secondAlert.resolve(jsonResponse({ ok: true, message: "Queued" }));
    const r2 = await p2;
    expect(r2.ok).toBe(true);
    expect(store.isDirty("channel")).toBe(true);
    expect(store.draftChannel()).toBe("discord");
  });

  test("submitLogin handles HTTP 403 by refreshing session once, setting error, and emitting destructive toast without retrying login", async () => {
    let loginCalls = 0;
    let sessionCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/login") {
        loginCalls += 1;
        return jsonResponse({ ok: false, error: "Origin header rejected" }, 403);
      }
      if (url === "/api/security/session") {
        sessionCalls += 1;
        return jsonResponse(makeSession({ authenticated: false, canMutate: false, csrfToken: null }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore("/security/login");
    await Promise.resolve();
    sessionCalls = 0;

    const res = await store.submitLogin("test-token");
    await Promise.resolve();

    expect(res).toEqual({ ok: false, error: "Origin header rejected" });
    expect(loginCalls).toBe(1);
    expect(sessionCalls).toBe(1);
    expect(store.error()).toBe("Origin header rejected");
    expect(recordedToasts).toContainEqual({
      title: "Sign-in blocked",
      description: "Origin header rejected",
      variant: "destructive",
    });
  });

  test("honors refreshStatus 401 even after a concurrent mutation advances viewRevision", async () => {
    const delayedStatus = deferred<Response>();

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession({ csrfToken: "csrf-1" }));
      }
      if (url === "/api/security/status") {
        return delayedStatus.promise;
      }
      if (url === "/security/scan") {
        return jsonResponse({
          ok: true,
          message: "Scan queued",
          view: makeView({ hostLabel: "fresh-mutation-view", scanRunning: true }),
          csrfToken: "csrf-2",
          dot: { active: true, severity: "warning", count: 1 },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();

    const statusPromise = store.refreshStatus();
    const scanRes = await store.triggerScan();
    expect(scanRes.ok).toBe(true);
    expect(store.authenticated()).toBe(true);
    expect(store.view()?.hostLabel).toBe("fresh-mutation-view");

    // Concurrent mutation advanced viewRevision, but refreshStatus 401 in the same authGeneration must still clear auth.
    delayedStatus.resolve(jsonResponse({ error: "Unauthorized" }, 401));
    await statusPromise;

    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(store.csrfToken()).toBeNull();
    expect(store.dot()).toEqual({ active: false, count: 0 });
  });

  test("discards delayed authenticated refreshSession response that resolves after a 401", async () => {
    const delayedSession = deferred<Response>();
    let delaySessionFetch = false;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        if (delaySessionFetch) {
          return delayedSession.promise;
        }
        return jsonResponse(
          makeSession({
            csrfToken: "csrf-1",
            dot: { active: true, severity: "warning", count: 2 },
          }),
        );
      }
      if (url === "/security/scan") {
        return jsonResponse({ ok: false, error: "Session expired" }, 401);
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();
    expect(store.authenticated()).toBe(true);

    delaySessionFetch = true;
    const delayedSessionPromise = store.refreshSession();

    const scanRes = await store.triggerScan();
    expect(scanRes.ok).toBe(false);
    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(store.csrfToken()).toBeNull();
    expect(store.dot()).toEqual({ active: false, count: 0 });

    delayedSession.resolve(
      jsonResponse(
        makeSession({
          authenticated: true,
          csrfToken: "stale-csrf",
          dot: { active: true, severity: "critical", count: 5 },
        }),
      ),
    );
    const staleResult = await delayedSessionPromise;

    expect(staleResult).toBeNull();
    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(store.csrfToken()).toBeNull();
    expect(store.dot()).toEqual({ active: false, count: 0 });
  });

  test("discards delayed 200 mutation response after a 401 without restoring view, dot, csrfToken, or dirty state", async () => {
    const delayedSettings = deferred<Response>();

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession({ csrfToken: "csrf-1" }));
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView({ hostLabel: "initial-view" }));
      }
      if (url === "/security/settings") {
        return delayedSettings.promise;
      }
      if (url === "/security/scan") {
        return jsonResponse({ ok: false, error: "Session expired" }, 401);
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();
    await store.refreshStatus();

    store.setDraftScanIntervalMinutes("15");
    expect(store.isDirty("scanIntervalMinutes")).toBe(true);

    const settingsPromise = store.saveSettings();

    const scanRes = await store.triggerScan();
    expect(scanRes.ok).toBe(false);
    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(store.dot()).toEqual({ active: false, count: 0 });
    expect(store.csrfToken()).toBeNull();

    delayedSettings.resolve(
      jsonResponse({
        ok: true,
        message: "Settings saved",
        csrfToken: "resurrected-csrf",
        dot: { active: true, severity: "critical", count: 3 },
        view: makeView({ hostLabel: "resurrected-view" }),
      }),
    );
    const settingsRes = await settingsPromise;

    expect(settingsRes.ok).toBe(false);
    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(store.dot()).toEqual({ active: false, count: 0 });
    expect(store.csrfToken()).toBeNull();
    expect(store.isDirty("scanIntervalMinutes")).toBe(true);
  });
});
