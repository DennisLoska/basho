import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Accessor } from "solid-js";
import { createAuthorizedPelenFetch } from "../../web/src/lib/pelen-fetch";
import type {
  AlertChannel,
  CriterionId,
  LockdownMode,
  ScanIntensity,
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
  session: Accessor<SecuritySessionDto | null>;
  view: Accessor<SecurityViewDto | null>;
  dot: Accessor<SecurityDotState>;
  loading: Accessor<boolean>;
  error: Accessor<string | null>;
  busy: Accessor<boolean>;
  busyAction: Accessor<string | null>;
  isActionBusy: (action: string) => boolean;
  authenticated: Accessor<boolean>;
  canMutate: Accessor<boolean>;
  csrfToken: Accessor<string | null>;
  nowTick: Accessor<number>;
  isDirty: (key: string) => boolean;
  draftMode: Accessor<LockdownMode>;
  setDraftMode: (mode: LockdownMode) => void;
  draftScanIntervalMinutes: Accessor<string>;
  setDraftScanIntervalMinutes: (value: string) => void;
  draftScanIntensity: Accessor<ScanIntensity>;
  setDraftScanIntensity: (intensity: ScanIntensity) => void;
  draftCriteria: Accessor<Record<CriterionId, boolean>>;
  setDraftCriterion: (id: CriterionId, enabled: boolean) => void;
  draftChannel: Accessor<AlertChannel>;
  setDraftChannel: (channel: AlertChannel) => void;
  resetSettingsDraft: () => void;
  refreshSession: () => Promise<SecuritySessionDto | null>;
  refreshStatus: () => Promise<SecurityViewDto | null>;
  retry: () => Promise<SecurityViewDto | null>;
  triggerScan: () => Promise<ActionResultLike>;
  updateMode: (mode: LockdownMode) => Promise<ActionResultLike>;
  saveSettings: () => Promise<ActionResultLike>;
  setScheduledScansPaused: (paused: boolean) => Promise<ActionResultLike>;
  saveAuditSystemPrompt: (systemPrompt: string | null) => Promise<ActionResultLike>;
  resetAuditSystemPrompt: () => Promise<ActionResultLike>;
  sendTestAlert: (channel?: AlertChannel) => Promise<ActionResultLike>;
  approveProposal: (id: string, revision: number) => Promise<ActionResultLike>;
  dismissAlert: (id: string) => Promise<ActionResultLike>;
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
    serverNow: Date.now(),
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
      scheduledScansPaused: false,
      scanIntensity: "standard",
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
      aiSystemPrompt: null,
      defaultAiSystemPrompt: "Default security audit prompt.",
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
  const originalWindow = (globalThis as { window?: unknown }).window;
  const originalEventSource = (globalThis as { EventSource?: unknown }).EventSource;
  const originalDateNow = Date.now;
  const originalSetTimeout = globalThis.setTimeout;
  const originalClearTimeout = globalThis.clearTimeout;
  const originalSetInterval = globalThis.setInterval;
  const originalClearInterval = globalThis.clearInterval;
  let disposers: Array<() => void> = [];

  class MockEventSource {
    static instances: MockEventSource[] = [];
    readonly url: string;
    closed = false;
    private listeners = new Map<string, Set<(event?: unknown) => void>>();

    constructor(url: string) {
      this.url = url;
      MockEventSource.instances.push(this);
    }

    addEventListener(type: string, fn: (event?: unknown) => void): void {
      let set = this.listeners.get(type);
      if (!set) {
        set = new Set();
        this.listeners.set(type, set);
      }
      set.add(fn);
    }

    removeEventListener(type: string, fn: (event?: unknown) => void): void {
      this.listeners.get(type)?.delete(fn);
    }

    emit(type: string, event?: unknown): void {
      for (const fn of [...(this.listeners.get(type) ?? [])]) {
        fn(event);
      }
    }

    close(): void {
      this.closed = true;
    }
  }

  function installMockBrowser() {
    MockEventSource.instances = [];
    const listeners = new Map<string, Set<(event?: unknown) => void>>();
    const replaceStateCalls: string[] = [];
    const pushStateCalls: string[] = [];

    const mockWin = {
      location: { pathname: "/security" },
      history: {
        replaceState(_state: unknown, _title: string, url?: string | URL | null) {
          if (url !== undefined && url !== null) replaceStateCalls.push(String(url));
        },
        pushState(_state: unknown, _title: string, url?: string | URL | null) {
          if (url !== undefined && url !== null) pushStateCalls.push(String(url));
        },
      },
      addEventListener(type: string, fn: (event?: unknown) => void) {
        let set = listeners.get(type);
        if (!set) {
          set = new Set();
          listeners.set(type, set);
        }
        set.add(fn);
      },
      removeEventListener(type: string, fn: (event?: unknown) => void) {
        listeners.get(type)?.delete(fn);
      },
      dispatch(type: string, event?: unknown) {
        for (const fn of [...(listeners.get(type) ?? [])]) {
          fn(event);
        }
      },
      listenerCount(type: string): number {
        return listeners.get(type)?.size ?? 0;
      },
      replaceStateCalls,
      pushStateCalls,
    };

    (globalThis as { window?: unknown }).window = mockWin;
    (globalThis as { EventSource?: unknown }).EventSource = MockEventSource;
    return mockWin;
  }

  function installFakeTimers() {
    let nextId = 1;
    const timeouts = new Map<number, { delay: number; fn: () => void }>();
    const intervals = new Map<number, { delay: number; fn: () => void }>();
    const scheduledTimeoutDelays: number[] = [];

    globalThis.setTimeout = ((fn: () => void, delay = 0) => {
      const id = nextId++;
      timeouts.set(id, { delay, fn });
      scheduledTimeoutDelays.push(delay);
      return id as unknown as ReturnType<typeof setTimeout>;
    }) as typeof setTimeout;

    globalThis.clearTimeout = ((id: ReturnType<typeof setTimeout>) => {
      timeouts.delete(id as unknown as number);
    }) as typeof clearTimeout;

    globalThis.setInterval = ((fn: () => void, delay = 0) => {
      const id = nextId++;
      intervals.set(id, { delay, fn });
      return id as unknown as ReturnType<typeof setInterval>;
    }) as typeof setInterval;

    globalThis.clearInterval = ((id: ReturnType<typeof setInterval>) => {
      intervals.delete(id as unknown as number);
    }) as typeof clearInterval;

    return {
      timeouts,
      intervals,
      scheduledTimeoutDelays,
      runNextTimeout(): number | null {
        const entry = timeouts.entries().next();
        if (entry.done) return null;
        const [id, item] = entry.value;
        timeouts.delete(id);
        item.fn();
        return item.delay;
      },
    };
  }

  async function flushMicrotasks(turns = 6): Promise<void> {
    for (let i = 0; i < turns; i += 1) {
      await Promise.resolve();
    }
  }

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
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      (globalThis as { window?: unknown }).window = originalWindow;
    }
    if (originalEventSource === undefined) {
      delete (globalThis as { EventSource?: unknown }).EventSource;
    } else {
      (globalThis as { EventSource?: unknown }).EventSource = originalEventSource;
    }
    Date.now = originalDateNow;
    globalThis.setTimeout = originalSetTimeout;
    globalThis.clearTimeout = originalClearTimeout;
    globalThis.setInterval = originalSetInterval;
    globalThis.clearInterval = originalClearInterval;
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
            scheduledScansPaused: false,
            scanIntensity: "standard",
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
            aiSystemPrompt: null,
            defaultAiSystemPrompt: "Default security audit prompt.",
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

  test("mounting directly on /security performs a single status hydration and opens one /sse/security stream", async () => {
    installMockBrowser();
    let sessionCalls = 0;
    let statusCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionCalls += 1;
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        statusCalls += 1;
        return jsonResponse(makeView({ hostLabel: "direct-mount-host" }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore("/security");
    await flushMicrotasks();

    expect(sessionCalls).toBe(1);
    expect(statusCalls).toBe(1);
    expect(store.view()?.hostLabel).toBe("direct-mount-host");
    expect(store.loading()).toBe(false);
    expect(MockEventSource.instances).toHaveLength(1);
    expect(MockEventSource.instances[0]!.url).toBe("/sse/security");
    expect(MockEventSource.instances[0]!.closed).toBe(false);
  });

  test("SSE security event triggers a single debounced status refresh", async () => {
    installMockBrowser();
    const timers = installFakeTimers();
    let statusCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        statusCalls += 1;
        return jsonResponse(makeView({ hostLabel: `status-${statusCalls}` }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore("/security");
    await flushMicrotasks();
    expect(statusCalls).toBe(1);
    expect(MockEventSource.instances).toHaveLength(1);

    const es = MockEventSource.instances[0]!;
    es.emit("security");
    es.emit("security");
    es.emit("security");

    // Still 1 status call before debounce timer fires, and only 1 active debounce timeout.
    expect(statusCalls).toBe(1);
    expect(timers.timeouts.size).toBe(1);

    const delay = timers.runNextTimeout();
    expect(delay).toBe(150);
    await flushMicrotasks();

    expect(statusCalls).toBe(2);
    expect(store.view()?.hostLabel).toBe("status-2");
  });

  test("SSE error probes session, reconnects with exponential backoff, and stops on expiry", async () => {
    const win = installMockBrowser();
    const timers = installFakeTimers();
    let authenticated = true;
    let sessionProbes = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionProbes += 1;
        return jsonResponse(
          makeSession({
            authenticated,
            canMutate: authenticated,
            csrfToken: authenticated ? "csrf-1" : null,
            expiresAt: authenticated ? Date.now() + 60_000 : null,
          }),
        );
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView({ hostLabel: "sse-backoff-host" }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore("/security");
    await flushMicrotasks();
    expect(MockEventSource.instances).toHaveLength(1);
    expect(sessionProbes).toBe(1);

    // First SSE error while still authenticated -> probe + 1000ms backoff reconnect.
    MockEventSource.instances[0]!.emit("error");
    expect(MockEventSource.instances[0]!.closed).toBe(true);
    await flushMicrotasks();
    expect(sessionProbes).toBe(2);
    expect(timers.timeouts.size).toBe(1);
    expect(timers.runNextTimeout()).toBe(1_000);
    expect(MockEventSource.instances).toHaveLength(2);

    // Second SSE error while still authenticated -> probe + 2000ms backoff reconnect.
    MockEventSource.instances[1]!.emit("error");
    expect(MockEventSource.instances[1]!.closed).toBe(true);
    await flushMicrotasks();
    expect(sessionProbes).toBe(3);
    expect(timers.timeouts.size).toBe(1);
    expect(timers.runNextTimeout()).toBe(2_000);
    expect(MockEventSource.instances).toHaveLength(3);

    // Third SSE error after session expired -> stops reconnecting and redirects to login.
    authenticated = false;
    MockEventSource.instances[2]!.emit("error");
    expect(MockEventSource.instances[2]!.closed).toBe(true);
    await flushMicrotasks();

    expect(sessionProbes).toBe(4);
    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(timers.timeouts.size).toBe(0);
    expect(MockEventSource.instances).toHaveLength(3);
    expect(win.replaceStateCalls).toContain("/security/login");
  });

  test("pagehide followed by persisted pageshow revalidates session, restarts countdown, and reconnects SSE", async () => {
    const win = installMockBrowser();
    const timers = installFakeTimers();
    let sessionCalls = 0;
    let statusCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionCalls += 1;
        return jsonResponse(makeSession({ csrfToken: `csrf-${sessionCalls}` }));
      }
      if (url === "/api/security/status") {
        statusCalls += 1;
        return jsonResponse(makeView({ hostLabel: `host-${statusCalls}` }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store, dispose } = createTestStore("/security");
    await flushMicrotasks();
    expect(MockEventSource.instances).toHaveLength(1);
    expect(MockEventSource.instances[0]!.closed).toBe(false);
    expect(timers.intervals.size).toBe(1);
    expect(sessionCalls).toBe(1);
    expect(statusCalls).toBe(1);

    // Entering bfcache closes SSE and pauses countdown timer.
    win.dispatch("pagehide", { persisted: true });
    expect(MockEventSource.instances[0]!.closed).toBe(true);
    expect(timers.intervals.size).toBe(0);

    // Non-persisted pageshow is ignored.
    win.dispatch("pageshow", { persisted: false });
    await flushMicrotasks();
    expect(sessionCalls).toBe(1);
    expect(MockEventSource.instances).toHaveLength(1);

    // Restoring from bfcache revalidates session, restarts countdown, and opens a fresh EventSource.
    win.dispatch("pageshow", { persisted: true });
    await flushMicrotasks();
    expect(sessionCalls).toBe(2);
    expect(store.csrfToken()).toBe("csrf-2");
    expect(timers.intervals.size).toBe(1);
    expect(MockEventSource.instances).toHaveLength(2);
    expect(MockEventSource.instances[1]!.closed).toBe(false);
    expect(statusCalls).toBe(2);

    // Cleanup removes window listeners.
    dispose();
    expect(win.listenerCount("pageshow")).toBe(0);
    expect(win.listenerCount("pagehide")).toBe(0);
    expect(MockEventSource.instances[1]!.closed).toBe(true);
  });

  test("expired expiresAt on returning to or leaving /security clears cached view and csrfToken before rendering or opening SSE", async () => {
    const win = installMockBrowser();
    let nowMs = 1_800_000_000_000;
    Date.now = () => nowMs;

    const revalidateDeferred = deferred<Response>();
    let sessionCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionCalls += 1;
        if (sessionCalls === 1) {
          return jsonResponse(
            makeSession({
              csrfToken: "csrf-initial",
              expiresAt: nowMs + 10_000,
            }),
          );
        }
        return revalidateDeferred.promise;
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView({ hostLabel: "cached-host" }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store, setPath } = createTestStore("/security");
    await flushMicrotasks();
    expect(store.view()?.hostLabel).toBe("cached-host");
    expect(store.csrfToken()).toBe("csrf-initial");
    expect(MockEventSource.instances).toHaveLength(1);

    // Leave /security while session is still valid -> SSE closes, cached view stays.
    setPath("/services");
    expect(MockEventSource.instances[0]!.closed).toBe(true);
    expect(store.view()?.hostLabel).toBe("cached-host");

    // Advance past expiresAt and return to /security.
    nowMs += 20_000;
    setPath("/security");

    // Immediately before refreshSession resolves: cached view & csrfToken are cleared and SSE is NOT opened.
    expect(store.view()).toBeNull();
    expect(store.csrfToken()).toBeNull();
    expect(store.authenticated()).toBe(false);
    expect(store.loading()).toBe(true);
    expect(MockEventSource.instances).toHaveLength(1);
    expect(sessionCalls).toBe(2);

    revalidateDeferred.resolve(
      jsonResponse(
        makeSession({
          authenticated: false,
          canMutate: false,
          csrfToken: null,
          expiresAt: null,
        }),
      ),
    );
    await flushMicrotasks();

    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(MockEventSource.instances).toHaveLength(1);
    expect(win.replaceStateCalls).toContain("/security/login");

    // Also verify leaving /security when session is already expired clears cached view/csrfToken and revalidates.
    const leaveRevalidate = deferred<Response>();
    let leaveSessionCalls = 0;
    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        leaveSessionCalls += 1;
        if (leaveSessionCalls === 1) {
          return jsonResponse(makeSession({ csrfToken: "csrf-leave", expiresAt: nowMs + 5_000 }));
        }
        return leaveRevalidate.promise;
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView({ hostLabel: "leave-cached-host" }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const second = createTestStore("/security");
    await flushMicrotasks();
    expect(second.store.view()?.hostLabel).toBe("leave-cached-host");
    expect(second.store.csrfToken()).toBe("csrf-leave");

    nowMs += 10_000;
    second.setPath("/services");

    expect(second.store.view()).toBeNull();
    expect(second.store.csrfToken()).toBeNull();
    expect(leaveSessionCalls).toBe(2);

    leaveRevalidate.resolve(
      jsonResponse(makeSession({ authenticated: false, canMutate: false, csrfToken: null, expiresAt: null })),
    );
    await flushMicrotasks();
    expect(second.store.authenticated()).toBe(false);
  });

  test("out-of-order concurrent mutations keep newer view, dot, and csrfToken while tracking accurate busy() state", async () => {
    const firstMutation = deferred<Response>();
    const secondMutation = deferred<Response>();

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession({ csrfToken: "csrf-initial" }));
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView({ hostLabel: "initial-host" }));
      }
      if (url === "/security/scan") {
        return firstMutation.promise;
      }
      if (url === "/security/alerts/a1/dismiss") {
        return secondMutation.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();
    await store.refreshStatus();
    expect(store.busy()).toBe(false);

    const p1 = store.triggerScan();
    expect(store.busy()).toBe(true);
    expect(store.busyAction()).toBe("scan");

    const p2 = store.dismissAlert("a1");
    expect(store.busy()).toBe(true);
    expect(store.busyAction()).toBe("dismiss:a1");

    // Newer mutation (p2) resolves FIRST.
    secondMutation.resolve(
      jsonResponse({
        ok: true,
        message: "Alert dismissed",
        csrfToken: "csrf-newer",
        dot: { active: true, severity: "warning", count: 1 },
        view: makeView({ hostLabel: "newer-mutation-view" }),
      }),
    );
    const r2 = await p2;
    expect(r2.ok).toBe(true);
    expect(store.view()?.hostLabel).toBe("newer-mutation-view");
    expect(store.csrfToken()).toBe("csrf-newer");
    expect(store.dot()).toEqual({ active: true, severity: "warning", count: 1 });
    // First mutation is still in flight -> busy() MUST remain true!
    expect(store.busy()).toBe(true);
    expect(store.busyAction()).toBe("scan");

    // Older mutation (p1) resolves SECOND -> MUST NOT overwrite newer view, dot, or csrfToken!
    firstMutation.resolve(
      jsonResponse({
        ok: true,
        message: "Scan queued",
        csrfToken: "csrf-older",
        dot: { active: true, severity: "critical", count: 9 },
        view: makeView({ hostLabel: "older-mutation-view" }),
      }),
    );
    const r1 = await p1;
    expect(r1.ok).toBe(true);
    expect(store.view()?.hostLabel).toBe("newer-mutation-view");
    expect(store.csrfToken()).toBe("csrf-newer");
    expect(store.dot()).toEqual({ active: true, severity: "warning", count: 1 });
    expect(store.busy()).toBe(false);
    expect(store.busyAction()).toBeNull();
  });

  test("delayed login completion after store disposal does not mutate state, emit toasts, or navigate", async () => {
    const win = installMockBrowser();
    const delayedLogin = deferred<Response>();
    let loginSignal: AbortSignal | undefined;

    mockFetch((input, init) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(
          makeSession({ authenticated: false, canMutate: false, csrfToken: null, expiresAt: null }),
        );
      }
      if (url === "/api/security/login") {
        loginSignal = init?.signal ?? undefined;
        return delayedLogin.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store, dispose } = createTestStore("/security/login");
    await flushMicrotasks();
    win.replaceStateCalls.length = 0;

    const loginPromise = store.submitLogin("valid-token");
    expect(loginSignal).toBeDefined();
    expect(loginSignal?.aborted).toBe(false);

    dispose();
    expect(loginSignal?.aborted).toBe(true);

    delayedLogin.resolve(
      jsonResponse({
        ok: true,
        authenticated: true,
        csrfToken: "zombie-csrf",
        expiresAt: Date.now() + 60_000,
        view: makeView({ hostLabel: "zombie-login-view" }),
        dot: { active: true, severity: "info", count: 1 },
      }),
    );

    const res = await loginPromise;
    await flushMicrotasks();

    expect(res.ok).toBe(false);
    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(store.csrfToken()).toBeNull();
    expect(recordedToasts).toEqual([]);
    expect(win.replaceStateCalls).toEqual([]);
  });

  test("retry() runs refreshSession() before refreshStatus() and recovers after initial session failure", async () => {
    const callOrder: string[] = [];
    let failSession = true;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        callOrder.push("session");
        if (failSession) {
          return Promise.reject(new Error("Session endpoint offline"));
        }
        return jsonResponse(makeSession({ csrfToken: "csrf-recovered" }));
      }
      if (url === "/api/security/status") {
        callOrder.push("status");
        return jsonResponse(makeView({ hostLabel: "recovered-host" }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore("/security");
    await flushMicrotasks();

    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
    expect(store.loading()).toBe(false);
    expect(store.error()).toBe("Session endpoint offline");
    expect(callOrder).toEqual(["session"]);

    callOrder.length = 0;
    failSession = false;

    const recovered = await store.retry();
    await flushMicrotasks();

    expect(callOrder).toEqual(["session", "status"]);
    expect(recovered?.hostLabel).toBe("recovered-host");
    expect(store.authenticated()).toBe(true);
    expect(store.csrfToken()).toBe("csrf-recovered");
    expect(store.view()?.hostLabel).toBe("recovered-host");
    expect(store.error()).toBeNull();
    expect(store.loading()).toBe(false);
  });

  test("clock-skewed client (ahead and behind server) uses server-adjusted expiry and allows SSE/hydration for valid sessions", async () => {
    // Case A: Client clock is 10 minutes AHEAD of server clock.
    installMockBrowser();
    let serverNowMs = 1_800_000_000_000;
    let clientNowMs = serverNowMs + 600_000;
    Date.now = () => clientNowMs;

    let sessionCalls = 0;
    let statusCalls = 0;
    let sessionValid = true;
    const aheadExpiresAt = serverNowMs + 60_000;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionCalls += 1;
        return jsonResponse(
          makeSession({
            authenticated: sessionValid,
            canMutate: sessionValid,
            csrfToken: sessionValid ? "csrf-ahead" : null,
            expiresAt: sessionValid ? aheadExpiresAt : null,
          }),
        );
      }
      if (url === "/api/security/status") {
        statusCalls += 1;
        return jsonResponse(
          makeView({
            hostLabel: "clock-ahead-host",
            serverNow: serverNowMs,
          }),
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const ahead = createTestStore("/security");
    await flushMicrotasks();

    // Even though clientNowMs > aheadExpiresAt, fresh revalidation lets hydration + SSE open and calibrates clockOffsetMs.
    expect(sessionCalls).toBe(1);
    expect(statusCalls).toBe(1);
    expect(ahead.store.authenticated()).toBe(true);
    expect(ahead.store.view()?.hostLabel).toBe("clock-ahead-host");
    expect(MockEventSource.instances).toHaveLength(1);
    expect(MockEventSource.instances[0]!.closed).toBe(false);

    // Leave /security and return 30s later (still valid on server: serverNowMs + 30s < expiresAt).
    ahead.setPath("/services");
    serverNowMs += 30_000;
    clientNowMs += 30_000;
    ahead.setPath("/security");
    await flushMicrotasks();

    expect(ahead.store.view()?.hostLabel).toBe("clock-ahead-host");
    expect(ahead.store.csrfToken()).toBe("csrf-ahead");
    expect(MockEventSource.instances).toHaveLength(2);
    expect(MockEventSource.instances[1]!.closed).toBe(false);

    // Leave /security, advance past server expiry (+40s -> serverNowMs + 70s > expiresAt), and return.
    ahead.setPath("/services");
    serverNowMs += 40_000;
    clientNowMs += 40_000;
    sessionValid = false;
    const revalidateAhead = deferred<Response>();
    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionCalls += 1;
        return revalidateAhead.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    ahead.setPath("/security");
    expect(ahead.store.view()).toBeNull();
    expect(ahead.store.csrfToken()).toBeNull();
    expect(ahead.store.canMutate()).toBe(false);
    expect(MockEventSource.instances).toHaveLength(2);

    revalidateAhead.resolve(
      jsonResponse(
        makeSession({ authenticated: false, canMutate: false, csrfToken: null, expiresAt: null }),
      ),
    );
    await flushMicrotasks();
    ahead.dispose();

    // Case B: Client clock is 10 minutes BEHIND server clock.
    installMockBrowser();
    let behindServerNow = 1_800_000_000_000;
    let behindClientNow = behindServerNow - 600_000;
    Date.now = () => behindClientNow;

    const behindExpiresAt = behindServerNow + 10_000;
    const revalidateBehind = deferred<Response>();
    let behindSessionCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        behindSessionCalls += 1;
        if (behindSessionCalls === 1) {
          return jsonResponse(
            makeSession({
              csrfToken: "csrf-behind",
              expiresAt: behindExpiresAt,
            }),
          );
        }
        return revalidateBehind.promise;
      }
      if (url === "/api/security/status") {
        return jsonResponse(
          makeView({
            hostLabel: "clock-behind-host",
            serverNow: behindServerNow,
          }),
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const behind = createTestStore("/security");
    await flushMicrotasks();
    expect(behind.store.view()?.hostLabel).toBe("clock-behind-host");
    expect(MockEventSource.instances).toHaveLength(1);

    // Leave /security and advance 20s (raw client clock is still 590s before expiresAt, but server time is 10s past expiry!).
    behind.setPath("/services");
    behindServerNow += 20_000;
    behindClientNow += 20_000;
    behind.setPath("/security");

    // Server-adjusted expiry immediately clears cached view, csrfToken, and canMutate without opening SSE.
    expect(behind.store.view()).toBeNull();
    expect(behind.store.csrfToken()).toBeNull();
    expect(behind.store.canMutate()).toBe(false);
    expect(behind.store.authenticated()).toBe(false);
    expect(MockEventSource.instances).toHaveLength(1);
    expect(behindSessionCalls).toBe(2);

    revalidateBehind.resolve(
      jsonResponse(
        makeSession({ authenticated: false, canMutate: false, csrfToken: null, expiresAt: null }),
      ),
    );
    await flushMicrotasks();
    expect(behind.store.view()).toBeNull();
  });

  test("bfcache pageshow with expired session clears cached state before revalidation and handles both probe failure and recovery", async () => {
    // Subcase 1: Expired session + network failure during pageshow revalidation -> expired view/permissions never left visible.
    const win1 = installMockBrowser();
    let nowMs = 1_800_000_000_000;
    Date.now = () => nowMs;

    const failRevalidate = deferred<Response>();
    let sessionCalls1 = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionCalls1 += 1;
        if (sessionCalls1 === 1) {
          return jsonResponse(
            makeSession({
              csrfToken: "csrf-bf-1",
              canMutate: true,
              expiresAt: nowMs + 10_000,
            }),
          );
        }
        return failRevalidate.promise;
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView({ hostLabel: "bfcache-stale-host", serverNow: nowMs }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const first = createTestStore("/security");
    await flushMicrotasks();
    expect(first.store.view()?.hostLabel).toBe("bfcache-stale-host");
    expect(first.store.csrfToken()).toBe("csrf-bf-1");
    expect(first.store.canMutate()).toBe(true);
    expect(MockEventSource.instances).toHaveLength(1);

    win1.dispatch("pagehide", { persisted: true });
    expect(MockEventSource.instances[0]!.closed).toBe(true);

    // Advance past expiry before bfcache restore.
    nowMs += 20_000;
    win1.dispatch("pageshow", { persisted: true });

    // Immediately BEFORE refreshSession settles: view, csrfToken, and canMutate MUST be cleared!
    expect(first.store.view()).toBeNull();
    expect(first.store.csrfToken()).toBeNull();
    expect(first.store.canMutate()).toBe(false);
    expect(first.store.authenticated()).toBe(false);
    expect(MockEventSource.instances).toHaveLength(1);

    // Probe fails with network error -> expired cached state remains cleared.
    failRevalidate.reject(new Error("Network offline"));
    await flushMicrotasks();

    expect(first.store.view()).toBeNull();
    expect(first.store.csrfToken()).toBeNull();
    expect(first.store.canMutate()).toBe(false);
    expect(first.store.authenticated()).toBe(false);
    expect(first.store.error()).toBe("Network offline");
    expect(first.store.loading()).toBe(false);
    expect(MockEventSource.instances).toHaveLength(1);
    first.dispose();

    // Subcase 2: Expired session + pageshow revalidation succeeds with renewed session -> reconnects SSE and refreshes status.
    const win2 = installMockBrowser();
    nowMs = 1_800_000_000_000;
    const recoverRevalidate = deferred<Response>();
    let sessionCalls2 = 0;
    let statusCalls2 = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionCalls2 += 1;
        if (sessionCalls2 === 1) {
          return jsonResponse(
            makeSession({
              csrfToken: "csrf-bf-old",
              canMutate: true,
              expiresAt: nowMs + 10_000,
            }),
          );
        }
        return recoverRevalidate.promise;
      }
      if (url === "/api/security/status") {
        statusCalls2 += 1;
        return jsonResponse(
          makeView({
            hostLabel: statusCalls2 === 1 ? "bfcache-initial" : "bfcache-recovered",
            serverNow: nowMs,
          }),
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const second = createTestStore("/security");
    await flushMicrotasks();
    expect(second.store.view()?.hostLabel).toBe("bfcache-initial");
    expect(MockEventSource.instances).toHaveLength(1);
    expect(statusCalls2).toBe(1);

    win2.dispatch("pagehide", { persisted: true });
    nowMs += 20_000;
    win2.dispatch("pageshow", { persisted: true });

    // Cleared while probe is in flight.
    expect(second.store.view()).toBeNull();
    expect(second.store.csrfToken()).toBeNull();
    expect(second.store.canMutate()).toBe(false);
    expect(MockEventSource.instances).toHaveLength(1);

    recoverRevalidate.resolve(
      jsonResponse(
        makeSession({
          authenticated: true,
          canMutate: true,
          csrfToken: "csrf-bf-renewed",
          expiresAt: nowMs + 3_600_000,
        }),
      ),
    );
    await flushMicrotasks(12);

    expect(second.store.authenticated()).toBe(true);
    expect(second.store.canMutate()).toBe(true);
    expect(second.store.csrfToken()).toBe("csrf-bf-renewed");
    expect(second.store.view()?.hostLabel).toBe("bfcache-recovered");
    expect(statusCalls2).toBe(2);
    expect(MockEventSource.instances).toHaveLength(2);
    expect(MockEventSource.instances[1]!.closed).toBe(false);
  });

  test("newer HTTP 500 or network error mutation does not discard an earlier successful mutation view", async () => {
    const scanDeferred = deferred<Response>();
    const dismissDeferred = deferred<Response>();

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession({ csrfToken: "csrf-initial" }));
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView({ hostLabel: "initial-host" }));
      }
      if (url === "/security/scan") {
        return scanDeferred.promise;
      }
      if (url === "/security/alerts/a1/dismiss") {
        return dismissDeferred.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();
    await store.refreshStatus();

    const p1 = store.triggerScan();
    const p2 = store.dismissAlert("a1");

    // Newer mutation fails with HTTP 500 carrying no authoritative state.
    dismissDeferred.resolve(jsonResponse({ ok: false, error: "Internal Server Error" }, 500));
    const r2 = await p2;
    expect(r2.ok).toBe(false);

    // Earlier mutation succeeds -> its authoritative view and csrfToken MUST still be applied!
    scanDeferred.resolve(
      jsonResponse({
        ok: true,
        message: "Scan queued",
        csrfToken: "csrf-from-scan",
        view: makeView({ hostLabel: "scan-success-view", scanRunning: true }),
      }),
    );
    const r1 = await p1;
    expect(r1.ok).toBe(true);
    expect(store.view()?.hostLabel).toBe("scan-success-view");
    expect(store.view()?.scanRunning).toBe(true);
    expect(store.csrfToken()).toBe("csrf-from-scan");
  });

  test("concurrent actions track per-action busy state via isActionBusy until each finishes", async () => {
    const scanDeferred = deferred<Response>();
    const modeDeferred = deferred<Response>();

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView());
      }
      if (url === "/security/scan") {
        return scanDeferred.promise;
      }
      if (url === "/security/mode") {
        return modeDeferred.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore();
    await store.refreshSession();
    await store.refreshStatus();

    expect(store.busy()).toBe(false);
    expect(store.isActionBusy("scan")).toBe(false);
    expect(store.isActionBusy("mode")).toBe(false);

    const scanPromise = store.triggerScan();
    const modePromise = store.updateMode("monitor");

    // Both concurrent actions MUST report isActionBusy === true simultaneously.
    expect(store.busy()).toBe(true);
    expect(store.isActionBusy("scan")).toBe(true);
    expect(store.isActionBusy("mode")).toBe(true);
    expect(store.isActionBusy("settings")).toBe(false);

    // Resolve mode first -> scan remains busy while mode clears.
    modeDeferred.resolve(
      jsonResponse({
        ok: true,
        message: "Mode updated",
        view: makeView({
          settings: { ...makeView().settings, mode: "monitor" },
        }),
      }),
    );
    await modePromise;

    expect(store.busy()).toBe(true);
    expect(store.isActionBusy("mode")).toBe(false);
    expect(store.isActionBusy("scan")).toBe(true);

    // Resolve scan second -> both clear and busy() becomes false.
    scanDeferred.resolve(
      jsonResponse({
        ok: true,
        message: "Scan queued",
        view: makeView({ scanRunning: true }),
      }),
    );
    await scanPromise;

    expect(store.busy()).toBe(false);
    expect(store.isActionBusy("scan")).toBe(false);
    expect(store.isActionBusy("mode")).toBe(false);
  });

  test("initial SSE status readiness event on mount does not duplicate status hydration while subsequent events refresh", async () => {
    installMockBrowser();
    const timers = installFakeTimers();
    let statusCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        statusCalls += 1;
        return jsonResponse(makeView({ hostLabel: `sse-dedup-${statusCalls}` }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore("/security");
    await flushMicrotasks();

    expect(statusCalls).toBe(1);
    expect(MockEventSource.instances).toHaveLength(1);
    const es = MockEventSource.instances[0]!;

    // First event on connection is the server's initial readiness ping: {"kind":"status"}.
    es.emit("security", { data: JSON.stringify({ kind: "status" }) });
    expect(timers.timeouts.size).toBe(0);
    expect(statusCalls).toBe(1);

    // Subsequent {"kind":"scan"} event MUST trigger a debounced status refresh.
    es.emit("security", { data: JSON.stringify({ kind: "scan" }) });
    expect(timers.timeouts.size).toBe(1);
    expect(timers.runNextTimeout()).toBe(150);
    await flushMicrotasks();

    expect(statusCalls).toBe(2);
    expect(store.view()?.hostLabel).toBe("sse-dedup-2");

    // Subsequent {"kind":"status"} event (after initial ping) MUST also refresh.
    es.emit("security", { data: JSON.stringify({ kind: "status" }) });
    expect(timers.timeouts.size).toBe(1);
    expect(timers.runNextTimeout()).toBe(150);
    await flushMicrotasks();

    expect(statusCalls).toBe(3);
    expect(store.view()?.hostLabel).toBe("sse-dedup-3");
  });

  test("navigating to /security retries session and hydrates status after initial session failure on /", async () => {
    installMockBrowser();
    let sessionAttempts = 0;
    let statusCalls = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionAttempts += 1;
        if (sessionAttempts === 1) {
          return Promise.reject(new Error("Transient startup failure"));
        }
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        statusCalls += 1;
        return jsonResponse(makeView({ hostLabel: "recovered-host" }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store, setPath } = createTestStore("/");
    await flushMicrotasks();

    expect(sessionAttempts).toBe(1);
    expect(store.session()).toBeNull();
    expect(store.error()).toBe("Transient startup failure");

    // Navigating to /security must automatically recover instead of staying stuck on error.
    setPath("/security");
    await flushMicrotasks();

    expect(sessionAttempts).toBe(2);
    expect(statusCalls).toBe(1);
    expect(store.error()).toBeNull();
    expect(store.view()?.hostLabel).toBe("recovered-host");
  });

  test("App uses @pelen/kit AppShell header and mobile bottom-bar without custom nav or offset workarounds", async () => {
    const appSource = readFileSync(join(process.cwd(), "web/src/App.tsx"), "utf8");
    const resourcesSource = readFileSync(
      join(process.cwd(), "web/src/views/ResourcesView.tsx"),
      "utf8",
    );
    const customHeaderExists = await Bun.file(
      join(process.cwd(), "web/src/components/AppHeader.tsx"),
    ).exists();
    const customMobileNavExists = await Bun.file(
      join(process.cwd(), "web/src/components/MobileBottomNav.tsx"),
    ).exists();

    expect(customHeaderExists).toBe(false);
    expect(customMobileNavExists).toBe(false);

    const appShellPropsMatch = appSource.match(/<AppShell[\s\S]*?(?=<Switch\b)/);
    expect(appShellPropsMatch).not.toBeNull();
    const appShellProps = appShellPropsMatch![0];
    expect(appShellProps).toContain('layout="header"');
    expect(appShellProps).toContain('mobileNav="bottom-bar"');
    expect(appShellProps).toContain('navVariant="tabs"');
    expect(appShellProps).toContain("fillViewport={isFullViewportView()}");
    expect(appShellProps).toContain("link={AppLink}");
    expect(appShellProps).toContain("nav={navItems()}");
    expect(appShellProps).not.toContain("mobileNavItems");
    expect(appSource).toContain('src="/favicon.svg"');

    // Verify exact 5-item nav order shared by desktop header (TopNav) and mobile bottom-bar (MobileBottomNav):
    // 1. Resources (/), 2. Services (/services), 3. Chat (/chat), 4. Security (/security), 5. Settings (/settings).
    const parseNavEntries = (block: string): Array<[string, string]> =>
      Array.from(block.matchAll(/\{\s*href:\s*"([^"]+)",\s*label:\s*"([^"]+)"/g), (m) => [
        m[1]!,
        m[2]!,
      ]);
    const prefixMatch = appSource.match(/const STATIC_NAV_PREFIX\b[\s\S]*?=\s*\[([\s\S]*?)\];/);
    const suffixMatch = appSource.match(/const STATIC_NAV_SUFFIX\b[\s\S]*?=\s*\[([\s\S]*?)\];/);
    expect(prefixMatch).not.toBeNull();
    expect(suffixMatch).not.toBeNull();
    const prefixEntries = parseNavEntries(prefixMatch![1]!);
    const suffixEntries = parseNavEntries(suffixMatch![1]!);
    expect(appSource).toContain("return [...STATIC_NAV_PREFIX, securityItem, ...STATIC_NAV_SUFFIX];");
    expect([...prefixEntries, ["/security", "Security"], ...suffixEntries]).toEqual([
      ["/", "Resources"],
      ["/services", "Services"],
      ["/chat", "Chat"],
      ["/security", "Security"],
      ["/settings", "Settings"],
    ]);
    expect(appSource).toContain('{ href: "/", label: "Resources", icon: IconCpu, match: "exact" }');
    expect(appSource).toContain('{ href: "/services", label: "Services", icon: IconServer, match: "exact" }');
    expect(appSource).toContain('{ href: "/chat", label: "Chat", icon: IconMessage, match: "exact" }');
    expect(appSource).toContain('href: "/security"');
    expect(appSource).toContain('label: "Security"');
    expect(appSource).toContain("icon: IconShield");
    expect(appSource).toContain("const badge = activeSecurityBadge();");
    expect(appSource).toContain("badge: (");
    expect(appSource).toContain('{ href: "/settings", label: "Settings", icon: IconSliders, match: "exact" }');
    expect(appSource).toContain("<SystemStatusStrip");
    expect(appSource).toContain('variant="compact"');
    expect(appSource).toContain('class="hidden xl:inline-flex"');
    expect(appSource).toContain('headerActions={<ThemeSwitcher align="end" />}');
    expect(appSource).toContain('title="Basho Assistant"');

    // No hardcoded bottom-offset or 100dvh workarounds remain; handled natively by @pelen/kit@0.9.0.
    expect(appSource).not.toContain("safe-area-inset-bottom");
    expect(appSource).not.toContain("bottom-[calc(");
    expect(appSource).not.toContain("100dvh");
    expect(appSource).not.toContain("./components/AppHeader");
    expect(appSource).not.toContain("./components/MobileBottomNav");
    const chatLauncherMatch = appSource.match(/<ChatLauncher[\s\S]*?\/>/);
    expect(chatLauncherMatch).not.toBeNull();
    expect(chatLauncherMatch![0]).toContain('label="Open Basho Assistant"');
    expect(chatLauncherMatch![0]).toContain('storageKey="basho-chat-launcher-pos"');
    expect(chatLauncherMatch![0]).not.toMatch(/\bdraggable=\{false\}/);
    expect(chatLauncherMatch![0]).not.toMatch(/\b(?:class|bottomOffset)=/);
    const chatSidebarMatch = appSource.match(/<ChatSidebar[\s\S]*?(?=<ChatPanel)/);
    expect(chatSidebarMatch).not.toBeNull();
    expect(chatSidebarMatch![0]).toContain('mode="push"');
    expect(chatSidebarMatch![0]).toContain("maxWidth={chatSidebarMaxWidth()}");
    expect(chatSidebarMatch![0]).toContain("onWidthChange={setChatSidebarWidth}");
    expect(chatSidebarMatch![0]).toContain('expandHref="/chat"');
    expect(chatSidebarMatch![0]).toContain("link={AppLink}");
    expect(chatSidebarMatch![0]).toContain("onNewChat={handleNewChat}");
    expect(appSource).toContain("cancelVoice();\n    auditorChat.reset();");
    expect(appSource).toContain("showStatusStrip()");
    const toasterMatch = appSource.match(/<Toaster[\s\S]*?\/>/);
    expect(toasterMatch).not.toBeNull();
    expect(toasterMatch![0]).not.toMatch(/\bclass=/);

    const stylesSource = readFileSync(join(process.cwd(), "web/src/styles.css"), "utf8");
    expect(stylesSource).toContain('@import "@pelen/kit/ui/tailwind.css";');

    expect(resourcesSource).not.toContain("SystemStatusStrip");

    for (const viewFile of [
      "web/src/views/ResourcesView.tsx",
      "web/src/views/ServicesView.tsx",
      "web/src/views/SecurityView.tsx",
      "web/src/views/SettingsView.tsx",
    ]) {
      const viewSource = readFileSync(join(process.cwd(), viewFile), "utf8");
      expect(viewSource).toContain("<PageHeader");
      expect(viewSource).toContain("px-4 py-6 md:px-6");
    }

    const chatViewSource = readFileSync(join(process.cwd(), "web/src/views/ChatView.tsx"), "utf8");
    expect(chatViewSource).toContain("<ChatSessionList");
    expect(chatViewSource).toContain("onNew={startNewChat}");
    expect(chatViewSource).toContain("onRename={handleRenameSession}");
    expect(chatViewSource).toContain("onDelete={(id) => void handleDeleteSession(id)}");
    expect(chatViewSource).toContain("onBulkDelete={(ids) => void handleBulkDelete(ids)}");
    expect(chatViewSource).toContain("confirmDelete");
    expect(chatViewSource).toContain("collapsible");
    expect(chatViewSource).toContain("flex min-h-0 flex-1 flex-col xl:flex-row");
    expect(chatViewSource).not.toContain("100dvh");
    expect(chatViewSource).not.toMatch(/<ChatPanel[\s\S]*?\btitle=/);
  });

  test("navigating to /settings hydrates status and saves/resets the audit system prompt with CSRF", async () => {
    installMockBrowser();
    const recorded: Array<{ url: string; method: string; csrf: string | null; body?: string }> = [];

    mockFetch((input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);
      recorded.push({
        url,
        method,
        csrf: headers.get("x-csrf-token"),
        body: typeof init?.body === "string" ? init.body : undefined,
      });

      if (url === "/api/security/session") {
        return jsonResponse(makeSession({ csrfToken: "csrf-prompt-1" }));
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView());
      }
      if (url === "/api/security/prompt" && method === "PUT") {
        return jsonResponse({
          ok: true,
          message: "Audit system prompt saved.",
          systemPrompt: "Custom prompt text",
          defaultSystemPrompt: "Default security audit prompt.",
          csrfToken: "csrf-prompt-2",
          view: makeView({
            settings: {
              ...makeView().settings,
              aiSystemPrompt: "Custom prompt text",
            },
          }),
        });
      }
      if (url === "/api/security/prompt" && method === "DELETE") {
        return jsonResponse({
          ok: true,
          message: "Audit system prompt reset to default.",
          systemPrompt: null,
          defaultSystemPrompt: "Default security audit prompt.",
          csrfToken: "csrf-prompt-3",
          view: makeView({
            settings: {
              ...makeView().settings,
              aiSystemPrompt: null,
            },
          }),
        });
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const { store } = createTestStore("/settings");
    await flushMicrotasks();

    expect(store.view()?.settings.aiSystemPrompt).toBeNull();
    expect(store.view()?.settings.defaultAiSystemPrompt).toBe("Default security audit prompt.");

    const saveRes = await store.saveAuditSystemPrompt("Custom prompt text");
    expect(saveRes.ok).toBe(true);
    expect(store.view()?.settings.aiSystemPrompt).toBe("Custom prompt text");
    expect(store.csrfToken()).toBe("csrf-prompt-2");
    expect(recorded.find((r) => r.method === "PUT")?.csrf).toBe("csrf-prompt-1");

    const resetRes = await store.resetAuditSystemPrompt();
    expect(resetRes.ok).toBe(true);
    expect(store.view()?.settings.aiSystemPrompt).toBeNull();
    expect(store.csrfToken()).toBe("csrf-prompt-3");
    expect(recorded.find((r) => r.method === "DELETE")?.csrf).toBe("csrf-prompt-2");
  });

  test("createAuthorizedPelenFetch attaches X-CSRF-Token on unsafe methods and omits it on GET", async () => {
    installMockBrowser();
    const seen: Array<{ url: string; method: string; csrf: string | null; credentials?: RequestInit["credentials"] }> = [];

    mockFetch((input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);
      seen.push({ url, method, csrf: headers.get("x-csrf-token"), credentials: init?.credentials });
      if (url === "/api/security/session") {
        return jsonResponse(makeSession({ csrfToken: "csrf-pelen-42" }));
      }
      return jsonResponse({ ok: true });
    });

    const { store } = createTestStore("/");
    await flushMicrotasks();

    const authorizedFetch = createAuthorizedPelenFetch(store);
    await authorizedFetch("/api/ai/settings", { method: "GET" });
    await authorizedFetch("/api/ai/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: "openai", model: "gpt-6.2-sol" }),
    });

    const getCall = seen.find((entry) => entry.url === "/api/ai/settings" && entry.method === "GET");
    const putCall = seen.find((entry) => entry.url === "/api/ai/settings" && entry.method === "PUT");
    expect(getCall?.csrf).toBeNull();
    expect(getCall?.credentials).toBe("same-origin");
    expect(putCall?.csrf).toBe("csrf-pelen-42");
    expect(putCall?.credentials).toBe("same-origin");
  });

  test("createAuthorizedPelenFetch refreshes CSRF and retries once on HTTP 403", async () => {
    installMockBrowser();
    let sessionCall = 0;
    const putTokens: Array<string | null> = [];

    mockFetch((input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);
      if (url === "/api/security/session") {
        sessionCall += 1;
        return jsonResponse(
          makeSession({ csrfToken: sessionCall === 1 ? "csrf-stale" : "csrf-fresh" }),
        );
      }
      if (url === "/api/ai/settings" && method === "PUT") {
        const token = headers.get("x-csrf-token");
        putTokens.push(token);
        if (token === "csrf-stale") {
          return jsonResponse({ error: { code: "unauthorized", message: "CSRF stale" } }, 403);
        }
        return jsonResponse({ ok: true });
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const { store } = createTestStore("/");
    await flushMicrotasks();

    const authorizedFetch = createAuthorizedPelenFetch(store);
    const res = await authorizedFetch("/api/ai/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: "openai", model: "gpt-6.2-sol" }),
    });

    expect(res.status).toBe(200);
    expect(putTokens).toEqual(["csrf-stale", "csrf-fresh"]);
  });

  test("expired session invalidates when navigating between protected routes (/settings -> /security)", async () => {
    installMockBrowser();
    const now = Date.now();
    let sessionCall = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionCall += 1;
        if (sessionCall === 1) {
          return jsonResponse(
            makeSession({
              authenticated: true,
              tokenConfigured: true,
              expiresAt: now - 1_000,
              csrfToken: "csrf-expired",
            }),
          );
        }
        return jsonResponse(
          makeSession({
            authenticated: false,
            tokenConfigured: true,
            canMutate: false,
            csrfToken: null,
            expiresAt: null,
          }),
        );
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView({ serverNow: now }));
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store, setPath } = createTestStore("/settings");
    await flushMicrotasks();
    expect(store.view()).not.toBeNull();

    setPath("/security");
    await flushMicrotasks();

    expect(sessionCall).toBe(2);
    expect(store.authenticated()).toBe(false);
    expect(store.view()).toBeNull();
  });

  test("createAuthorizedPelenFetch coalesces concurrent 403 CSRF refreshes without aborting siblings", async () => {
    installMockBrowser();
    let sessionCall = 0;
    const deleteAttempts: Array<{ url: string; csrf: string | null }> = [];

    mockFetch((input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);
      if (url === "/api/security/session") {
        sessionCall += 1;
        return jsonResponse(
          makeSession({ csrfToken: sessionCall === 1 ? "csrf-old" : "csrf-rotated" }),
        );
      }
      if (url.startsWith("/api/chat/sessions/") && method === "DELETE") {
        const csrf = headers.get("x-csrf-token");
        deleteAttempts.push({ url, csrf });
        if (csrf === "csrf-old") {
          return jsonResponse({ error: { code: "unauthorized", message: "CSRF stale" } }, 403);
        }
        return jsonResponse({ deleted: true });
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const { store } = createTestStore("/");
    await flushMicrotasks();

    const authorizedFetch = createAuthorizedPelenFetch(store);
    const [r1, r2] = await Promise.all([
      authorizedFetch("/api/chat/sessions/s1", { method: "DELETE" }),
      authorizedFetch("/api/chat/sessions/s2", { method: "DELETE" }),
    ]);

    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(sessionCall).toBe(2); // 1 initial mount + 1 coalesced refresh for both 403s
    expect(deleteAttempts).toEqual([
      { url: "/api/chat/sessions/s1", csrf: "csrf-old" },
      { url: "/api/chat/sessions/s2", csrf: "csrf-old" },
      { url: "/api/chat/sessions/s1", csrf: "csrf-rotated" },
      { url: "/api/chat/sessions/s2", csrf: "csrf-rotated" },
    ]);
  });

  test("saveAuditSystemPrompt retries once on stale 403 CSRF and emits session-expired toast on expired 403", async () => {
    installMockBrowser();
    let sessionCall = 0;
    let promptPutCall = 0;

    mockFetch((input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);
      if (url === "/api/security/session") {
        sessionCall += 1;
        if (sessionCall === 1) {
          return jsonResponse(makeSession({ csrfToken: "csrf-1" }));
        }
        if (sessionCall === 2) {
          return jsonResponse(makeSession({ csrfToken: "csrf-2" }));
        }
        return jsonResponse(
          makeSession({
            authenticated: false,
            tokenConfigured: true,
            canMutate: false,
            csrfToken: null,
            expiresAt: null,
          }),
        );
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView());
      }
      if (url === "/api/security/prompt" && method === "PUT") {
        promptPutCall += 1;
        const csrf = headers.get("x-csrf-token");
        if (promptPutCall === 1 && csrf === "csrf-1") {
          return jsonResponse({ ok: false, error: "CSRF expired" }, 403);
        }
        if (promptPutCall === 2 && csrf === "csrf-2") {
          return jsonResponse({
            ok: true,
            message: "Audit system prompt saved.",
            csrfToken: "csrf-3",
            view: makeView({
              settings: { ...makeView().settings, aiSystemPrompt: "Updated prompt" },
            }),
          });
        }
        return jsonResponse({ ok: false, error: "Session expired" }, 403);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const { store } = createTestStore("/settings");
    await flushMicrotasks();

    // Case 1: Stale CSRF rotates cleanly and succeeds on retry
    const firstRes = await store.saveAuditSystemPrompt("Updated prompt");
    expect(firstRes.ok).toBe(true);
    expect(store.view()?.settings.aiSystemPrompt).toBe("Updated prompt");
    expect(promptPutCall).toBe(2);

    // Case 2: 403 caused by expired session emits warning toast rather than silent cancel
    recordedToasts.length = 0;
    const secondRes = await store.saveAuditSystemPrompt("Another prompt");
    expect(secondRes.ok).toBe(false);
    expect(secondRes.error).not.toBe("Request cancelled.");
    expect(recordedToasts.some((t) => t.title === "Session expired")).toBe(true);
  });

  test("SettingsView composes the shared @pelen/kit/ui AI settings blocks without forks or deprecated Separator", async () => {
    const settingsSource = await Bun.file(
      new URL("../../web/src/views/SettingsView.tsx", import.meta.url),
    ).text();
    const forkedExists = await Bun.file(
      new URL("../../web/src/components/AiSettingsSection.tsx", import.meta.url),
    ).exists();

    expect(forkedExists).toBe(false);
    for (const block of [
      "<AiSettingsProvider",
      "<CapabilityLabel",
      "<ActiveRoute",
      "<ModelPicker",
      "<FallbackLadderEditor",
      "<ProviderStatusList",
      "<ModelManager",
    ]) {
      expect(settingsSource).toContain(block);
    }
    expect(settingsSource).toContain('["chat", "transcription"]');
    expect(settingsSource).not.toContain('"embedding"');
    expect(settingsSource).not.toContain('"image"');
    expect(settingsSource).not.toContain("AiSettingsPanel");

    for (const relPath of [
      "../../web/src/components/security/SecurityScheduleSettingsTab.tsx",
      "../../web/src/components/security/SecurityAuditTab.tsx",
      "../../web/src/components/security/SecurityContainmentTab.tsx",
    ]) {
      const source = await Bun.file(new URL(relPath, import.meta.url)).text();
      expect(source).toContain("<Divider");
      expect(source).not.toContain("Separator");
    }
  });

  test("setScheduledScansPaused and saveSettings(scanIntensity) mutate /security/settings and preserve in-flight edits", async () => {
    const saveDeferred = deferred<Response>();
    const postedBodies: Array<{ url: string; body: string }> = [];

    mockFetch((input, init) => {
      const url = String(input);
      if (typeof init?.body === "string") {
        postedBodies.push({ url, body: init.body });
      }
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView({ nextScanAt: Date.now() + 3_600_000 }));
      }
      if (url === "/security/settings") {
        const body = typeof init?.body === "string" ? init.body : "";
        if (body.includes("scheduledScansPaused=true")) {
          return jsonResponse({
            ok: true,
            message: "Security settings saved.",
            view: makeView({
              nextScanAt: null,
              settings: { ...makeView().settings, scheduledScansPaused: true },
            }),
          });
        }
        if (body.includes("scheduledScansPaused=false")) {
          return jsonResponse({
            ok: true,
            message: "Security settings saved.",
            view: makeView({
              nextScanAt: Date.now() + 3_600_000,
              settings: { ...makeView().settings, scheduledScansPaused: false },
            }),
          });
        }
        return saveDeferred.promise;
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore("/settings");
    await flushMicrotasks();

    // Pause scheduled scans immediately
    const pauseRes = await store.setScheduledScansPaused(true);
    expect(pauseRes.ok).toBe(true);
    expect(store.view()?.settings.scheduledScansPaused).toBe(true);
    expect(store.view()?.nextScanAt).toBeNull();

    // Resume scheduled scans
    const resumeRes = await store.setScheduledScansPaused(false);
    expect(resumeRes.ok).toBe(true);
    expect(store.view()?.settings.scheduledScansPaused).toBe(false);
    expect(store.view()?.nextScanAt).not.toBeNull();

    // Update scanIntensity via draft + saveSettings and edit in-flight
    store.setDraftScanIntensity("deep");
    expect(store.isDirty("scanIntensity")).toBe(true);
    const savePromise = store.saveSettings();
    store.setDraftScanIntensity("quick");

    saveDeferred.resolve(
      jsonResponse({
        ok: true,
        message: "Security settings saved.",
        view: makeView({
          settings: { ...makeView().settings, scanIntensity: "deep" },
        }),
      }),
    );
    const saveRes = await savePromise;
    expect(saveRes.ok).toBe(true);
    expect(postedBodies.some((p) => p.body.includes("scanIntensity=deep"))).toBe(true);
    // In-flight edit to "quick" stays preserved and dirty
    expect(store.draftScanIntensity()).toBe("quick");
    expect(store.isDirty("scanIntensity")).toBe(true);

    // Reset clears scanIntensity dirty state back to saved "deep"
    store.resetSettingsDraft();
    expect(store.isDirty("scanIntensity")).toBe(false);
    expect(store.draftScanIntensity()).toBe("deep");
  });

  test("security settings live under dedicated /settings tab and are removed from /security view", async () => {
    const settingsSource = await Bun.file(
      new URL("../../web/src/views/SettingsView.tsx", import.meta.url),
    ).text();
    const securitySource = await Bun.file(
      new URL("../../web/src/views/SecurityView.tsx", import.meta.url),
    ).text();
    const controlsSource = await Bun.file(
      new URL("../../web/src/components/security/SecurityControlsBar.tsx", import.meta.url),
    ).text();

    expect(settingsSource).toContain('value="security"');
    expect(settingsSource).toContain("Security &amp; Schedule");
    expect(securitySource).not.toContain("SecuritySettingsPanel");
    expect(controlsSource).not.toContain("Set Mode");
    expect(controlsSource).not.toContain("Test Alert");
    expect(controlsSource).not.toContain("Lockdown Mode");
  });

  test("SSE connects on /settings and stays connected without reconnecting across /security <-> /settings", async () => {
    installMockBrowser();
    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        return jsonResponse(makeSession());
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView());
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store, setPath } = createTestStore("/settings");
    await flushMicrotasks();

    expect(MockEventSource.instances).toHaveLength(1);
    expect(MockEventSource.instances[0]!.url).toBe("/sse/security");
    expect(MockEventSource.instances[0]!.closed).toBe(false);

    // Navigating between /settings and /security must preserve the single active EventSource.
    setPath("/security");
    await flushMicrotasks();
    expect(MockEventSource.instances).toHaveLength(1);
    expect(MockEventSource.instances[0]!.closed).toBe(false);

    setPath("/settings");
    await flushMicrotasks();
    expect(MockEventSource.instances).toHaveLength(1);
    expect(MockEventSource.instances[0]!.closed).toBe(false);

    // Leaving both /security and /settings closes the EventSource.
    setPath("/services");
    await flushMicrotasks();
    expect(MockEventSource.instances[0]!.closed).toBe(true);
    expect(store.view()).not.toBeNull();
  });

  test("runMutation refreshes stale CSRF token and retries once on HTTP 403 (e.g. after server restart)", async () => {
    installMockBrowser();
    let sessionCall = 0;
    let settingsPostCall = 0;
    const submittedCsrfs: Array<string | null> = [];

    mockFetch((input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      if (url === "/api/security/session") {
        sessionCall += 1;
        if (sessionCall === 1) {
          return jsonResponse(makeSession({ csrfToken: "csrf-before-restart" }));
        }
        return jsonResponse(makeSession({ csrfToken: "csrf-after-restart" }));
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView());
      }
      if (url === "/security/settings") {
        settingsPostCall += 1;
        const csrf = headers.get("x-csrf-token");
        submittedCsrfs.push(csrf);
        if (csrf === "csrf-before-restart") {
          return jsonResponse(
            { ok: false, error: "Forbidden: authorization or CSRF check failed." },
            403,
          );
        }
        return jsonResponse({
          ok: true,
          message: "Security settings saved.",
          csrfToken: "csrf-post-save",
          view: makeView({
            nextScanAt: null,
            settings: { ...makeView().settings, scheduledScansPaused: true },
          }),
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore("/settings");
    await flushMicrotasks();

    // First mutation hits 403 due to stale pre-restart CSRF, refreshes session, and retries once cleanly.
    const res = await store.setScheduledScansPaused(true);
    expect(res.ok).toBe(true);
    expect(settingsPostCall).toBe(2);
    expect(submittedCsrfs).toEqual(["csrf-before-restart", "csrf-after-restart"]);
    expect(store.view()?.settings.scheduledScansPaused).toBe(true);
    expect(store.csrfToken()).toBe("csrf-post-save");
    expect(recordedToasts.some((t) => t.title === "Action rejected")).toBe(false);
  });

  test("runMutation still rejects and emits Action rejected when retry also returns 403 or canMutate is false", async () => {
    installMockBrowser();
    let sessionCall = 0;
    let settingsPostCall = 0;

    mockFetch((input) => {
      const url = String(input);
      if (url === "/api/security/session") {
        sessionCall += 1;
        if (sessionCall === 1) {
          return jsonResponse(makeSession({ csrfToken: "csrf-1" }));
        }
        return jsonResponse(makeSession({ canMutate: false, csrfToken: null }));
      }
      if (url === "/api/security/status") {
        return jsonResponse(makeView());
      }
      if (url === "/security/settings") {
        settingsPostCall += 1;
        return jsonResponse(
          { ok: false, error: "Forbidden: authorization or CSRF check failed." },
          403,
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const { store } = createTestStore("/settings");
    await flushMicrotasks();

    const res = await store.setScheduledScansPaused(true);
    expect(res.ok).toBe(false);
    expect(settingsPostCall).toBe(1);
    expect(recordedToasts.some((t) => t.title === "Action rejected")).toBe(true);
  });

  test("SettingsView, App, and ChatView wire unified @pelen/kit chat and voice settings and composer controls", async () => {
    const [settingsSrc, appSrc, chatSrc] = await Promise.all([
      Bun.file("web/src/views/SettingsView.tsx").text(),
      Bun.file("web/src/App.tsx").text(),
      Bun.file("web/src/views/ChatView.tsx").text(),
    ]);

    expect(settingsSrc).toContain("<ChatPreferences");
    expect(settingsSrc).toContain("<VoiceModeSelect");
    expect(settingsSrc).toContain("<BrowserSpeechSettings");
    expect(settingsSrc).toContain("<LocalVoiceModels");
    expect(settingsSrc).toContain("<VadSettings");
    expect(settingsSrc).toContain('value="chat"');
    expect(settingsSrc).toContain("controller={voice()}");

    expect(appSrc).toContain("ChatSettingsProvider");
    expect(appSrc).toContain("<ChatSettingsProvider");
    expect(appSrc).toContain("createVoiceController");
    expect(appSrc).toContain("FloatingVadButton");
    expect(appSrc).toMatch(/<FloatingVadButton\s+controller=\{voice\}[\s\S]*?hidden=\{!signedIn\(\) \|\|/);
    expect(appSrc).toContain("onVadTranscript");
    expect(appSrc).toContain("migrateChatPreferences(localStorage)");
    expect(appSrc).toContain("createProviderTranscriber");
    expect(appSrc).toContain("createBashoLocalVoiceEngine");
    expect(appSrc).toContain("createVoiceTranscriptMerger");
    expect(appSrc).toContain("voice.composerVoice()");
    expect(appSrc).toContain("voice={voice}");
    expect(appSrc).toContain("onCancelVoice={cancelVoice}");
    expect(appSrc).toContain("onNewChat={handleNewChat}");
    expect(appSrc).not.toContain('voice.state() !== "idle"');

    expect(chatSrc).toContain("props.voice.composerVoice()");
    expect(chatSrc).toContain("cancelActiveVoice()");
    expect(chatSrc).not.toContain('props.voice.state() !== "idle"');

    const [engineSrc, modelsSrc, workerSrc, viteCfgSrc] = await Promise.all([
      Bun.file("web/src/lib/local-voice-engine.ts").text(),
      Bun.file("web/src/lib/local-voice-models.ts").text(),
      Bun.file("web/src/lib/onnx-voice.worker.ts").text(),
      Bun.file("vite.config.ts").text(),
    ]);

    expect(engineSrc).toContain("createWorkerOnnxRuntime");
    expect(engineSrc).toContain("createLocalWebGpuEngine");
    expect(engineSrc).toContain("./onnx-voice.worker.ts");
    expect(modelsSrc).toContain("parakeet-tdt-0.6b-v2-fp16");
    expect(modelsSrc).toContain("whisper-base-fp16");
    expect(modelsSrc).toContain("whisper-tiny-fp16");
    expect(workerSrc).toContain("attachOnnxWorkerHandler");
    expect(workerSrc).toContain("onnxruntime-web");
    expect(appSrc).toContain("refreshLocalRuntime");
    expect(appSrc).toContain("resolvePreferredLocalVoiceModelId");
    expect(viteCfgSrc).toContain('format: "es"');
  });

  test("ChatView, App, and SecurityView expose Basho Assistant identity and full-stack starter prompts", async () => {
    const [chatSrc, appSrc, securitySrc] = await Promise.all([
      Bun.file("web/src/views/ChatView.tsx").text(),
      Bun.file("web/src/App.tsx").text(),
      Bun.file("web/src/views/SecurityView.tsx").text(),
    ]);

    // Backwards-compatible AUDITOR_CHAT_SUGGESTIONS export with 6 starter prompts across all operational domains.
    const suggestionsMatch = chatSrc.match(
      /export const AUDITOR_CHAT_SUGGESTIONS:\s*string\[\]\s*=\s*\[([\s\S]*?)\];/,
    );
    expect(suggestionsMatch).not.toBeNull();
    const suggestions = Array.from(
      suggestionsMatch![1]!.matchAll(/"([^"]+)"/g),
      (m) => m[1]!,
    );
    expect(suggestions).toHaveLength(6);
    expect(suggestions.some((s) => /cpu|memory|os|performance/i.test(s))).toBe(true);
    expect(suggestions.some((s) => /service/i.test(s) && /restart|status/i.test(s))).toBe(true);
    expect(suggestions.some((s) => /tailscale/i.test(s) && /network|port|expos/i.test(s))).toBe(true);
    expect(suggestions.some((s) => /security/i.test(s) && /finding|posture/i.test(s))).toBe(true);
    expect(suggestions.some((s) => /firewall/i.test(s) && /containment|lease|proposal/i.test(s))).toBe(true);
    expect(suggestions.some((s) => /setting|ai model/i.test(s) && /prompt/i.test(s))).toBe(true);

    // ChatView empty state & composer copy.
    expect(chatSrc).toContain("Ask Basho Assistant");
    expect(chatSrc).toContain(
      'placeholder: "Ask about system performance, services, Tailscale, security, firewall, or settings..."',
    );
    expect(chatSrc).toMatch(/system performance[\s\S]*services[\s\S]*Tailscale[\s\S]*security[\s\S]*firewall[\s\S]*(?:settings|prompt)/i);
    expect(chatSrc).not.toContain("Ask the Security Auditor");
    expect(chatSrc).not.toContain("\u2014");

    // App drawer, launcher, and error toast copy.
    expect(appSrc).toContain('title: "Basho chat error"');
    expect(appSrc).toContain('label="Open Basho Assistant"');
    expect(appSrc).toContain('title="Basho Assistant"');
    expect(appSrc).toContain("Ask Basho Assistant");
    expect(appSrc).toMatch(
      /variant="drawer"[\s\S]*Ask Basho Assistant[\s\S]*system performance[\s\S]*services[\s\S]*Tailscale[\s\S]*security[\s\S]*firewall[\s\S]*(?:settings|prompt)/i,
    );
    expect(appSrc).toMatch(
      /variant="drawer"[\s\S]*placeholder:\s*"Ask about [^"]*services[^"]*Tailscale[^"]*security[^"]*firewall[^"]*settings\.\.\."/i,
    );
    expect(appSrc).not.toContain("Security Auditor");
    expect(appSrc).not.toContain("Auditor chat error");
    expect(appSrc).not.toContain("\u2014");

    // SecurityView keeps onOpenAuditorChat callback while using updated Assistant label.
    expect(securitySrc).toContain("onOpenAuditorChat?: () => void;");
    expect(securitySrc).toContain("onClick={() => props.onOpenAuditorChat?.()}");
    expect(securitySrc).toContain("<span>Ask Assistant</span>");
    expect(securitySrc).not.toContain("<span>Ask Auditor</span>");
    expect(securitySrc).not.toContain("\u2014");
  });
});
