import { expect, spyOn, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadSecurityConfig, redactSecrets } from "../../src/security/config";
import { createCommandRunner, readBounded } from "../../src/security/runner";
import { criterionIds } from "../../src/security/types";
import type { LockdownMode } from "../../src/security/types";

const SECRET_ENV_KEYS = [
  "OPENCODE_API_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "BASHO_AUTH_TOKEN",
  "BASHO_NTFY_TOKEN",
  "BASHO_DISCORD_WEBHOOK",
  "BASHO_TELEGRAM_BOT_TOKEN",
  "BASHO_TELEGRAM_CHAT_ID",
] as const;

const allCriteriaEnabled = () =>
  Object.fromEntries(criterionIds.map((id) => [id, true])) as Record<string, boolean>;

function textStream(text: string, chunkBytes?: number[]): ReadableStream<Uint8Array> {
  const encoded = new TextEncoder().encode(text);
  const cuts = chunkBytes ?? [encoded.byteLength];
  return new ReadableStream<Uint8Array>({
    start(controller) {
      let offset = 0;
      for (const size of cuts) {
        controller.enqueue(encoded.slice(offset, offset + size));
        offset += size;
      }
      if (offset < encoded.byteLength) controller.enqueue(encoded.slice(offset));
      controller.close();
    },
  });
}

async function rejectionOf(fn: () => Promise<unknown>): Promise<Error> {
  try {
    await fn();
  } catch (error) {
    return error instanceof Error ? error : new Error(String(error));
  }
  throw new Error("expected the operation to reject, but it resolved");
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | null)?.code;
    if (code === "ESRCH") return false;
    if (code === "EPERM") return true;
    return false;
  }

  if (process.platform === "linux") {
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
      const closeParen = stat.lastIndexOf(")");
      if (closeParen !== -1) {
        const state = stat.slice(closeParen + 1).trimStart()[0];
        if (state === "Z" || state === "X" || state === "x") {
          return false;
        }
      }
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT" || code === "ESRCH") {
        return false;
      }
    }
  }

  return true;
}

// ---------------------------------------------------------------------------
// Defaults and shape
// ---------------------------------------------------------------------------

test("default settings match the documented security defaults", () => {
  const { settings } = loadSecurityConfig({ env: {} });

  expect(settings.mode).toBe("approve");
  expect(settings.scanIntervalMinutes).toBe(60);
  expect(settings.expectedPorts).toEqual([22, 6969]);
  expect(settings.workloads).toEqual([]);

  expect(settings.ai.provider).toBe("kerf");
  expect(settings.ai.baseURL).toBeUndefined();
  expect(settings.ai.model).toBeUndefined();
  expect(settings.ai.sessionHeader).toBe(true);
  expect(settings.ai.confidenceThreshold).toBe(0.85);
  expect(settings.ai.triageCooldownMinutes).toBe(10);

  expect(settings.notifications.channels).toEqual(["in-app"]);
  expect(settings.notifications.cooldownMinutes).toBe(15);

  expect(settings.lockdown.proposalMinutes).toBe(30);
  expect(settings.lockdown.leaseSeconds).toBe(600);
  expect(settings.lockdown.helperEnabled).toBe(false);

  expect(settings.criteria).toEqual(allCriteriaEnabled());
  expect(Object.keys(settings.criteria).sort()).toEqual([...criterionIds].sort());
});

test("default process settings are typed and public", () => {
  const { settings } = loadSecurityConfig({ env: {} });

  expect(settings.process.host).toBe("0.0.0.0");
  expect(settings.process.port).toBe(6969);
  expect(settings.process.securityDbPath).toBe("data/basho-security.db");
  expect(settings.process.demo).toBe(false);
});

test("missing secrets stay undefined and never become settings fields", () => {
  const { settings, secrets } = loadSecurityConfig({ env: {} });

  expect(secrets.aiKey).toBeUndefined();
  expect(secrets.openaiApiKey).toBeUndefined();
  expect(secrets.anthropicApiKey).toBeUndefined();
  expect(secrets.geminiApiKey).toBeUndefined();
  expect(secrets.authToken).toBeUndefined();
  expect(secrets.ntfyToken).toBeUndefined();
  expect(secrets.discordWebhook).toBeUndefined();
  expect(secrets.telegramBotToken).toBeUndefined();
  expect(secrets.telegramChatId).toBeUndefined();
  expect(Object.keys(settings)).not.toContain("aiKey");
  expect(Object.keys(settings)).not.toContain("secrets");
});

// ---------------------------------------------------------------------------
// Precedence: defaults, config file content, overrides, environment
// ---------------------------------------------------------------------------

test("runtime overrides and environment have distinct destinations", () => {
  const { settings, secrets } = loadSecurityConfig({
    env: {
      BASHO_AI_PROVIDER: "openai-compatible",
      OPENCODE_API_KEY: "fixture-secret",
      OPENCODE_BASE_URL: "https://ai.example.test/v1",
    },
    overrides: { scanIntervalMinutes: 30 },
  });

  expect(settings.scanIntervalMinutes).toBe(30);
  expect(settings.ai.provider).toBe("openai-compatible");
  expect(settings.ai.baseURL).toBe("https://ai.example.test/v1");
  expect(settings.mode).toBe("approve");
  expect(secrets.aiKey).toBe("fixture-secret");
  expect(JSON.stringify(settings)).not.toContain("fixture-secret");
});

test("every environment secret lands only in the secrets object", () => {
  const values = Object.fromEntries(
    SECRET_ENV_KEYS.map((key, index) => [key, `sentinel-${index}-secret`]),
  ) as Record<(typeof SECRET_ENV_KEYS)[number], string>;

  const { settings, secrets } = loadSecurityConfig({ env: values });
  const serializedSettings = JSON.stringify(settings);

  expect(secrets).toEqual({
    aiKey: values.OPENCODE_API_KEY,
    openaiApiKey: values.OPENAI_API_KEY,
    anthropicApiKey: values.ANTHROPIC_API_KEY,
    geminiApiKey: values.GEMINI_API_KEY,
    authToken: values.BASHO_AUTH_TOKEN,
    ntfyToken: values.BASHO_NTFY_TOKEN,
    discordWebhook: values.BASHO_DISCORD_WEBHOOK,
    telegramBotToken: values.BASHO_TELEGRAM_BOT_TOKEN,
    telegramChatId: values.BASHO_TELEGRAM_CHAT_ID,
  });

  for (const value of Object.values(values)) {
    expect(serializedSettings).not.toContain(value);
  }
});

test("runtime overrides replace only the fields they name", () => {
  const { settings } = loadSecurityConfig({
    env: {},
    overrides: {
      mode: "auto-lockdown",
      scanIntervalMinutes: 15,
      criteria: { ssh_hardening: false, firewall_ufw: false },
    },
  });

  expect(settings.mode).toBe("auto-lockdown");
  expect(settings.scanIntervalMinutes).toBe(15);
  expect(settings.criteria.ssh_hardening).toBe(false);
  expect(settings.criteria.firewall_ufw).toBe(false);
  expect(settings.criteria.network_exposure).toBe(true);
  expect(settings.criteria.process_and_timers).toBe(true);
  expect(settings.ai.confidenceThreshold).toBe(0.85);
});

test("file content is merged under overrides and environment", () => {
  const { settings } = loadSecurityConfig({
    env: { OPENCODE_BASE_URL: "https://env.example.test/v1" },
    fileConfig: {
      scanIntervalMinutes: 120,
      ai: { baseURL: "https://file.example.test/v1", model: "file-model" },
      notifications: { cooldownMinutes: 45 },
    },
    overrides: { scanIntervalMinutes: 30 },
  });

  expect(settings.scanIntervalMinutes).toBe(30);
  expect(settings.ai.provider).toBe("openai-compatible");
  expect(settings.ai.baseURL).toBe("https://env.example.test/v1");
  expect(settings.ai.model).toBe("file-model");
  expect(settings.notifications.cooldownMinutes).toBe(45);
});

test("criteria overrides cannot drop unnamed criteria", () => {
  const { settings } = loadSecurityConfig({
    env: {},
    overrides: { criteria: { disk_and_boot: false } },
  });

  expect(settings.criteria.disk_and_boot).toBe(false);
  for (const id of criterionIds) {
    if (id === "disk_and_boot") continue;
    expect(settings.criteria[id]).toBe(true);
  }
});

test("OPENCODE_BASE_URL overrides the configured AI endpoint", () => {
  const custom = loadSecurityConfig({
    env: {
      BASHO_AI_PROVIDER: "openai-compatible",
      OPENCODE_BASE_URL: "https://ai.example.test/v1",
    },
  });
  expect(custom.settings.ai.provider).toBe("openai-compatible");
  expect(custom.settings.ai.baseURL).toBe("https://ai.example.test/v1");

  const fallback = loadSecurityConfig({ env: {} });
  expect(fallback.settings.ai.provider).toBe("kerf");
  expect(fallback.settings.ai.baseURL).toBeUndefined();
});

test("process environment variables parse into typed settings", () => {
  const { settings } = loadSecurityConfig({
    env: {
      BASHO_HOST: "127.0.0.1",
      BASHO_PORT: "16969",
      BASHO_SECURITY_DB: "/tmp/basho-security-test.db",
      BASHO_DEMO_SECURITY: "1",
    },
  });

  expect(settings.process.host).toBe("127.0.0.1");
  expect(settings.process.port).toBe(16969);
  expect(settings.process.securityDbPath).toBe("/tmp/basho-security-test.db");
  expect(settings.process.demo).toBe(true);

  const demoOff = loadSecurityConfig({ env: { BASHO_DEMO_SECURITY: "0" } });
  expect(demoOff.settings.process.demo).toBe(false);
});

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

test("scan interval outside 1 to 1440 minutes is rejected", () => {
  expect(() => loadSecurityConfig({ env: {}, overrides: { scanIntervalMinutes: 0 } })).toThrow();
  expect(() => loadSecurityConfig({ env: {}, overrides: { scanIntervalMinutes: -5 } })).toThrow();
  expect(() => loadSecurityConfig({ env: {}, overrides: { scanIntervalMinutes: 1441 } })).toThrow();

  expect(loadSecurityConfig({ env: {}, overrides: { scanIntervalMinutes: 1 } }).settings.scanIntervalMinutes).toBe(1);
  expect(loadSecurityConfig({ env: {}, overrides: { scanIntervalMinutes: 1440 } }).settings.scanIntervalMinutes).toBe(1440);
});

test("invalid bind port is rejected", () => {
  expect(() => loadSecurityConfig({ env: { BASHO_PORT: "0" } })).toThrow();
  expect(() => loadSecurityConfig({ env: { BASHO_PORT: "70000" } })).toThrow();
  expect(() => loadSecurityConfig({ env: { BASHO_PORT: "not-a-port" } })).toThrow();
  expect(() => loadSecurityConfig({ env: { BASHO_PORT: "6969.5" } })).toThrow();
});

test("expected ports outside 1 to 65535 are rejected", () => {
  expect(() => loadSecurityConfig({ env: {}, fileConfig: { expectedPorts: [0] } })).toThrow();
  expect(() => loadSecurityConfig({ env: {}, fileConfig: { expectedPorts: [70000] } })).toThrow();
  expect(() => loadSecurityConfig({ env: {}, fileConfig: { expectedPorts: [22, 65535] } })).not.toThrow();
});

test("AI confidence outside 0 to 1 is rejected", () => {
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { ai: { confidenceThreshold: 1.5 } } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { ai: { confidenceThreshold: -0.1 } } }),
  ).toThrow();

  const bounded = loadSecurityConfig({ env: {}, fileConfig: { ai: { confidenceThreshold: 1 } } });
  expect(bounded.settings.ai.confidenceThreshold).toBe(1);
});

test("lockdown lease outside 30 to 1800 seconds is rejected", () => {
  expect(() => loadSecurityConfig({ env: {}, fileConfig: { lockdown: { leaseSeconds: 29 } } })).toThrow();
  expect(() => loadSecurityConfig({ env: {}, fileConfig: { lockdown: { leaseSeconds: 1801 } } })).toThrow();

  const bounded = loadSecurityConfig({ env: {}, fileConfig: { lockdown: { leaseSeconds: 30 } } });
  expect(bounded.settings.lockdown.leaseSeconds).toBe(30);
  expect(
    loadSecurityConfig({ env: {}, fileConfig: { lockdown: { leaseSeconds: 1800 } } }).settings.lockdown.leaseSeconds,
  ).toBe(1800);
});

test("URLs with embedded credentials or fragments are rejected", () => {
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { ai: { baseURL: "https://user:pass@ai.example.test/v1" } } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { ai: { baseURL: "https://ai.example.test/v1#frag" } } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({
      env: {},
      fileConfig: { notifications: { ntfyUrl: "https://user:pass@notify.example.test/basho" } },
    }),
  ).toThrow();

  expect(() =>
    loadSecurityConfig({ env: { OPENCODE_BASE_URL: "https://user:pass@ai.example.test/v1" } }),
  ).toThrow();
  expect(() => loadSecurityConfig({ env: { OPENCODE_BASE_URL: "https://ai.example.test/v1#frag" } })).toThrow();
});

test("notification URLs accept http for private and Tailscale endpoints", () => {
  expect(() =>
    loadSecurityConfig({
      env: {},
      fileConfig: { notifications: { ntfyUrl: "http://flux.tailnet.ts.net:8091/basho-security" } },
    }),
  ).not.toThrow();

  expect(() =>
    loadSecurityConfig({
      env: {},
      fileConfig: { ai: { baseURL: "http://127.0.0.1:1234/v1" } },
    }),
  ).not.toThrow();
});

test("publicOrigin must be a bare origin", () => {
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { notifications: { publicOrigin: "https://basho.example.test/foo" } } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { notifications: { publicOrigin: "https://basho.example.test?x=1" } } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { notifications: { publicOrigin: "basho.example.test" } } }),
  ).toThrow();

  const valid = loadSecurityConfig({
    env: {},
    fileConfig: { notifications: { publicOrigin: "https://basho.example.test" } },
  });
  expect(valid.settings.notifications.publicOrigin).toBe("https://basho.example.test");
});

test("unknown lockdown modes are rejected", () => {
  expect(() =>
    loadSecurityConfig({ env: {}, overrides: { mode: "yolo" as LockdownMode } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({ env: {}, overrides: { mode: "MONITOR" as LockdownMode } }),
  ).toThrow();
  expect(loadSecurityConfig({ env: {}, overrides: { mode: "monitor" } }).settings.mode).toBe("monitor");
});

// ---------------------------------------------------------------------------
// readBounded
// ---------------------------------------------------------------------------

test("readBounded returns UTF-8 text within the byte quota", async () => {
  expect(await readBounded(textStream("hello"), 64)).toBe("hello");
  expect(await readBounded(textStream(""), 64)).toBe("");
});

test("readBounded accepts a payload exactly at the quota boundary", async () => {
  expect(await readBounded(textStream("abcd"), 4)).toBe("abcd");
});

test("readBounded decodes multi-byte characters split across chunks", async () => {
  const text = "héllo ✓ 世界";
  const encoded = new TextEncoder().encode(text);

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoded.slice(0, 2));
      controller.enqueue(encoded.slice(2, 3));
      controller.enqueue(encoded.slice(3));
      controller.close();
    },
  });

  expect(await readBounded(stream, 1024)).toBe(text);
});

test("a stream is canceled as soon as it exceeds its byte quota", async () => {
  let canceled = false;
  const input = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(5));
    },
    cancel() {
      canceled = true;
    },
  });

  await expect(readBounded(input, 4)).rejects.toThrow("output limit");
  expect(canceled).toBe(true);
});

test("readBounded cancels a stream that overflows on a later chunk", async () => {
  let canceled = false;
  let pulls = 0;
  const input = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulls += 1;
      if (pulls === 1) controller.enqueue(new Uint8Array(2));
      else if (pulls === 2) controller.enqueue(new Uint8Array(3));
      else controller.close();
    },
    cancel() {
      canceled = true;
    },
  });

  await expect(readBounded(input, 4)).rejects.toThrow("output limit");
  expect(canceled).toBe(true);
});

// ---------------------------------------------------------------------------
// createCommandRunner
// ---------------------------------------------------------------------------

test("invalid unit names are rejected before spawning", async () => {
  const runner = createCommandRunner();
  const invalidNames = [
    "",
    "basho-test",
    "basho test.service",
    "basho;reboot.service",
    "basho$(reboot).service",
    "basho\n.service",
    "../basho.service",
  ];

  for (const name of invalidNames) {
    const error = await rejectionOf(() =>
      runner.run({ kind: "unit", name, scope: "system" }),
    );
    expect(error.message).toMatch(/unit/i);
  }
});

test("invalid journal cursors are rejected before spawning", async () => {
  const runner = createCommandRunner();
  const invalidCursors = [
    "",
    "cursor with spaces",
    "cursor\nwith-newline",
    "s=" + "a".repeat(4096),
  ];

  for (const after of invalidCursors) {
    const error = await rejectionOf(() =>
      runner.run({ kind: "journal", after, limit: 10 }),
    );
    expect(error.message).toMatch(/cursor/i);
  }
});

test("a benign recipe resolves without leaking environment secrets", async () => {
  const canary = "canary-secret-should-not-leak-9f3a";
  const saved = new Map<string, string | undefined>();

  for (const key of SECRET_ENV_KEYS) {
    saved.set(key, process.env[key]);
    process.env[key] = canary;
  }

  try {
    const result = await createCommandRunner().run({ kind: "processes" });
    expect(["ok", "unavailable", "timeout", "overflow", "failed"]).toContain(result.status);
    expect(JSON.stringify(result)).not.toContain(canary);
    if (result.status === "ok") {
      expect(result.stdout).not.toContain(canary);
      expect(typeof result.exitCode).toBe("number");
    }
  } finally {
    for (const key of SECRET_ENV_KEYS) {
      const value = saved.get(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

// ---------------------------------------------------------------------------
// Regression tests (Task 1 review findings)
// ---------------------------------------------------------------------------

test("explicit null in overrides is rejected instead of falling back to defaults", () => {
  expect(() =>
    loadSecurityConfig({
      env: {},
      overrides: { mode: null as unknown as LockdownMode },
    }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({
      env: {},
      overrides: { scanIntervalMinutes: null as unknown as number },
    }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({
      env: {},
      overrides: { criteria: null as unknown as Record<string, boolean> },
    }),
  ).toThrow();
});

test("explicit null in fileConfig fields is rejected instead of applying defaults", () => {
  const nullConfigs: unknown[] = [
    { mode: null },
    { scanIntervalMinutes: null },
    { expectedPorts: null },
    { workloads: null },
    { ai: { baseURL: null } },
    { ai: { model: null } },
    { ai: { sessionHeader: null } },
    { ai: { confidenceThreshold: null } },
    { ai: { triageCooldownMinutes: null } },
    { notifications: { channels: null } },
    { notifications: { cooldownMinutes: null } },
    { notifications: { ntfyUrl: null } },
    { notifications: { publicOrigin: null } },
    { lockdown: { proposalMinutes: null } },
    { lockdown: { leaseSeconds: null } },
    { lockdown: { helperEnabled: null } },
  ];

  for (const fileConfig of nullConfigs) {
    expect(() => loadSecurityConfig({ env: {}, fileConfig })).toThrow();
  }

  // Omitted or explicit undefined still falls back to defaults.
  const withUndefined = loadSecurityConfig({
    env: {},
    fileConfig: {
      mode: undefined,
      scanIntervalMinutes: undefined,
      expectedPorts: undefined,
      ai: { confidenceThreshold: undefined },
      lockdown: { leaseSeconds: undefined },
    },
    overrides: { mode: undefined, scanIntervalMinutes: undefined },
  });
  expect(withUndefined.settings.mode).toBe("approve");
  expect(withUndefined.settings.scanIntervalMinutes).toBe(60);
  expect(withUndefined.settings.scheduledScansPaused).toBe(false);
  expect(withUndefined.settings.scanIntensity).toBe("standard");
  expect(withUndefined.settings.expectedPorts).toEqual([22, 6969]);
  expect(withUndefined.settings.ai.confidenceThreshold).toBe(0.85);
  expect(withUndefined.settings.lockdown.leaseSeconds).toBe(600);
});

test("loads and validates scheduledScansPaused and scanIntensity from fileConfig and overrides", () => {
  const defaults = loadSecurityConfig({ env: {}, fileConfig: {} });
  expect(defaults.settings.scheduledScansPaused).toBe(false);
  expect(defaults.settings.scanIntensity).toBe("standard");

  const fromFile = loadSecurityConfig({
    env: {},
    fileConfig: {
      scheduledScansPaused: true,
      scanIntensity: "deep",
    },
  });
  expect(fromFile.settings.scheduledScansPaused).toBe(true);
  expect(fromFile.settings.scanIntensity).toBe("deep");

  const overridden = loadSecurityConfig({
    env: {},
    fileConfig: {
      scheduledScansPaused: true,
      scanIntensity: "deep",
    },
    overrides: {
      scheduledScansPaused: false,
      scanIntensity: "quick",
    },
  });
  expect(overridden.settings.scheduledScansPaused).toBe(false);
  expect(overridden.settings.scanIntensity).toBe("quick");

  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { scheduledScansPaused: "yes" } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { scheduledScansPaused: null } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({
      env: {},
      overrides: { scheduledScansPaused: "false" as unknown as boolean },
    }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { scanIntensity: "extreme" } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({ env: {}, fileConfig: { scanIntensity: null } }),
  ).toThrow();
  expect(() =>
    loadSecurityConfig({
      env: {},
      overrides: { scanIntensity: "ultra" as unknown as "quick" },
    }),
  ).toThrow();
});

test("publicOrigin rejects raw paths that normalize to root", () => {
  const invalidOrigins = [
    "https://basho.example.test/dashboard/..",
    "https://basho.example.test/.",
    "https://basho.example.test/..",
    "https://basho.example.test//",
    "https://basho.example.test/a/../",
    "https://basho.example.test\\dashboard\\..",
    "https://basho.example.test/?",
    "https://basho.example.test/#",
  ];

  for (const publicOrigin of invalidOrigins) {
    expect(() =>
      loadSecurityConfig({
        env: {},
        fileConfig: { notifications: { publicOrigin } },
      }),
    ).toThrow();
  }

  expect(
    loadSecurityConfig({
      env: {},
      fileConfig: { notifications: { publicOrigin: "https://basho.example.test/" } },
    }).settings.notifications.publicOrigin,
  ).toBe("https://basho.example.test");
  expect(
    loadSecurityConfig({
      env: {},
      fileConfig: { notifications: { publicOrigin: "https://basho.example.test:8443/" } },
    }).settings.notifications.publicOrigin,
  ).toBe("https://basho.example.test:8443");
});

test("readBounded still throws output limit when stream cancel rejects", async () => {
  let canceled = false;
  const input = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(5));
    },
    cancel() {
      canceled = true;
      return Promise.reject(new Error("cancel exploded"));
    },
  });

  const error = await rejectionOf(() => readBounded(input, 4));
  expect(error.message).toBe("output limit");
  expect(canceled).toBe(true);
});

test("readBounded throws output limit immediately when stream cancel stalls", async () => {
  let canceled = false;
  const input = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(5));
    },
    cancel() {
      canceled = true;
      return new Promise(() => {
        // Intentionally never settles.
      });
    },
  });

  const outcome = await Promise.race([
    rejectionOf(() => readBounded(input, 4)).then((error) => ({
      kind: "rejected" as const,
      message: error.message,
    })),
    new Promise<{ kind: "stalled" }>((resolve) =>
      setTimeout(() => resolve({ kind: "stalled" }), 250),
    ),
  ]);

  expect(outcome).toEqual({ kind: "rejected", message: "output limit" });
  expect(canceled).toBe(true);
});

test("journal after-cursor fails when command emits a full page and exits non-zero", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const scripts = [
    'printf \'{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n\'; exit 7',
    'printf \'{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n\'; sleep 0.02; exit 7',
  ];

  try {
    for (const script of scripts) {
      for (let attempt = 0; attempt < 5; attempt += 1) {
        const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
          realSpawn(
            ["/bin/sh", "-c", script],
            options as Parameters<typeof Bun.spawn>[1],
          )) as typeof Bun.spawn);
        try {
          const result = await createCommandRunner().run({
            kind: "journal",
            after: "s=abc123",
            limit: 2,
          });
          expect(result).toEqual({ status: "failed" });
        } finally {
          spawnSpy.mockRestore();
        }
      }
    }
  } finally {
    whichSpy.mockRestore();
  }
});

test("journal after-cursor fails when command emits a full page and exits with SIGPIPE", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const scripts = [
    'printf \'{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n\'; kill -PIPE $$',
    'printf \'{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n\'; sleep 0.02; kill -PIPE $$',
  ];

  try {
    for (const script of scripts) {
      const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
        realSpawn(
          ["/bin/sh", "-c", script],
          options as Parameters<typeof Bun.spawn>[1],
        )) as typeof Bun.spawn);
      try {
        const result = await createCommandRunner().run({
          kind: "journal",
          after: "s=abc123",
          limit: 2,
        });
        expect(result).toEqual({ status: "failed" });
      } finally {
        spawnSpy.mockRestore();
      }
    }
  } finally {
    whichSpy.mockRestore();
  }
});

test("journal after-cursor succeeds when command emits an exact full page and exits zero", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
    realSpawn(
      ["/bin/sh", "-c", 'printf \'{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n\'; exit 0'],
      options as Parameters<typeof Bun.spawn>[1],
    )) as typeof Bun.spawn);

  try {
    const result = await createCommandRunner().run({
      kind: "journal",
      after: "s=abc123",
      limit: 2,
    });
    expect(result).toEqual({
      status: "ok",
      stdout: '{"MESSAGE":"one"}\n{"MESSAGE":"two"}',
      exitCode: 0,
    });
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
  }
});

test.each([
  [0, { status: "ok", stdout: '{"MESSAGE":"one"}\n{"MESSAGE":"two"}', exitCode: 0 }],
  [7, { status: "failed" }],
] as const)(
  "journal after-cursor preserves exit %i when a grandchild holds both pipes open",
  async (exitCode, expected) => {
    const realSpawn = Bun.spawn.bind(Bun);
    const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
    const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
      realSpawn(
        ["/bin/sh", "-c", `sleep 1 & printf '{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n'; exit ${exitCode}`],
        options as Parameters<typeof Bun.spawn>[1],
      )) as typeof Bun.spawn);

    try {
      // The runner must finish before the sleeping grandchild closes the pipes.
      const result = await createCommandRunner({ timeoutMs: 500 }).run({
        kind: "journal",
        after: "s=abc123",
        limit: 2,
      });
      expect(result).toEqual(expected);
    } finally {
      spawnSpy.mockRestore();
      whichSpy.mockRestore();
    }
  },
);

test.each([
  [0, { status: "ok", stdout: '{"MESSAGE":"one"}\n{"MESSAGE":"two"}', exitCode: 0 }],
  [7, { status: "failed" }],
] as const)(
  "journal after-cursor preserves exit %i when a grandchild holds only stderr open",
  async (exitCode, expected) => {
    const realSpawn = Bun.spawn.bind(Bun);
    const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
    const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
      realSpawn(
        ["/bin/sh", "-c", `sleep 1 >/dev/null & printf '{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n'; exit ${exitCode}`],
        options as Parameters<typeof Bun.spawn>[1],
      )) as typeof Bun.spawn);

    try {
      const result = await createCommandRunner({ timeoutMs: 500 }).run({
        kind: "journal",
        after: "s=abc123",
        limit: 2,
      });
      expect(result).toEqual(expected);
    } finally {
      spawnSpy.mockRestore();
      whichSpy.mockRestore();
    }
  },
);

test("command preserves stdout when a grandchild holds only stderr open after exit", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
    realSpawn(
      ["/bin/sh", "-c", "sleep 1 >/dev/null & printf 'output\\n'; exit 0"],
      options as Parameters<typeof Bun.spawn>[1],
    )) as typeof Bun.spawn);

  try {
    const result = await createCommandRunner({ timeoutMs: 500 }).run({ kind: "processes" });
    expect(result).toEqual({ status: "ok", stdout: "output\n", exitCode: 0 });
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
  }
});

test("journal after-cursor succeeds when runner stops a streaming command exceeding the line limit", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const scripts = [
    'printf \'{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n{"MESSAGE":"three"}\\n\'; sleep 5',
    'printf \'{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n\'; sleep 0.02; printf \'{"MESSAGE":"three"}\\n\'; sleep 5',
    'printf \'{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n\'; while true; do printf \'{"MESSAGE":"more"}\\n\'; done',
  ];

  try {
    for (const script of scripts) {
      let spawned: ReturnType<typeof Bun.spawn> | undefined;
      const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) => {
        spawned = realSpawn(
          ["/bin/sh", "-c", script],
          options as Parameters<typeof Bun.spawn>[1],
        );
        return spawned;
      }) as typeof Bun.spawn);

      try {
        const startedAt = performance.now();
        const result = await createCommandRunner().run({
          kind: "journal",
          after: "s=abc123",
          limit: 2,
        });
        const elapsedMs = performance.now() - startedAt;
        expect(result).toEqual({
          status: "ok",
          stdout: '{"MESSAGE":"one"}\n{"MESSAGE":"two"}',
          exitCode: 0,
        });
        expect(elapsedMs).toBeLessThan(1_000);
        expect(spawned).toBeDefined();
        expect(spawned!.signalCode).toBe("SIGKILL");
        let alive = true;
        try {
          process.kill(spawned!.pid, 0);
        } catch {
          alive = false;
        }
        expect(alive).toBe(false);
      } finally {
        spawnSpy.mockRestore();
      }
    }
  } finally {
    whichSpy.mockRestore();
  }
});

test("journal after-cursor returns full page promptly and reaps child when exact page keeps stdout open", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  let spawned: ReturnType<typeof Bun.spawn> | undefined;
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) => {
    spawned = realSpawn(
      ["/bin/sh", "-c", 'printf \'{"MESSAGE":"one"}\\n{"MESSAGE":"two"}\\n\'; exec sleep 10'],
      options as Parameters<typeof Bun.spawn>[1],
    );
    return spawned;
  }) as typeof Bun.spawn);

  try {
    const startedAt = performance.now();
    const result = await createCommandRunner({ timeoutMs: 500 }).run({
      kind: "journal",
      after: "s=abc123",
      limit: 2,
    });
    const elapsedMs = performance.now() - startedAt;

    expect(result).toEqual({
      status: "ok",
      stdout: '{"MESSAGE":"one"}\n{"MESSAGE":"two"}',
      exitCode: 0,
    });
    expect(elapsedMs).toBeLessThan(1_000);
    expect(spawned).toBeDefined();
    expect(spawned!.signalCode).toBe("SIGKILL");
    let alive = true;
    try {
      process.kill(spawned!.pid, 0);
    } catch {
      alive = false;
    }
    expect(alive).toBe(false);
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
  }
});

test("abort returns promptly when a grandchild keeps stdout and stderr pipes open", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-runner-abort-"));
  const pidFile = join(dir, "grandchild.pid");
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
    realSpawn(
      ["/bin/sh", "-c", `sleep 5 & echo $! > '${pidFile}'; sleep 5`],
      options as Parameters<typeof Bun.spawn>[1],
    )) as typeof Bun.spawn);

  const controller = new AbortController();
  const abortTimer = setTimeout(() => controller.abort(), 100);

  try {
    const startedAt = performance.now();
    const result = await createCommandRunner().run({ kind: "processes" }, controller.signal);
    const elapsedMs = performance.now() - startedAt;

    expect(result).toEqual({ status: "failed" });
    expect(elapsedMs).toBeLessThan(1_000);
  } finally {
    clearTimeout(abortTimer);
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
    try {
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      if (Number.isInteger(pid) && pid > 0) {
        process.kill(pid, "SIGKILL");
      }
    } catch {
      // Grandchild may have already exited.
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test("timeout returns promptly when a grandchild keeps stdout and stderr pipes open", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-runner-timeout-"));
  const pidFile = join(dir, "grandchild.pid");
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
    realSpawn(
      ["/bin/sh", "-c", `sleep 5 & echo $! > '${pidFile}'; sleep 5`],
      options as Parameters<typeof Bun.spawn>[1],
    )) as typeof Bun.spawn);

  try {
    const startedAt = performance.now();
    const result = await createCommandRunner({ timeoutMs: 150 }).run({ kind: "processes" });
    const elapsedMs = performance.now() - startedAt;

    expect(result).toEqual({ status: "timeout" });
    expect(elapsedMs).toBeLessThan(1_000);
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
    try {
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      if (Number.isInteger(pid) && pid > 0) {
        process.kill(pid, "SIGKILL");
      }
    } catch {
      // Grandchild may have already exited.
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test("duplicate trimmed workload IDs are rejected in loadSecurityConfig", () => {
  expect(() =>
    loadSecurityConfig({
      env: {},
      fileConfig: {
        workloads: [
          { id: "worker", unit: "worker-a.service" },
          { id: "worker", unit: "worker-b.service" },
        ],
      },
    }),
  ).toThrow(/duplicate/i);

  expect(() =>
    loadSecurityConfig({
      env: {},
      fileConfig: {
        workloads: [
          { id: "worker", unit: "worker-a.service" },
          { id: "  worker  ", unit: "worker-b.service" },
        ],
      },
    }),
  ).toThrow(/duplicate/i);

  const valid = loadSecurityConfig({
    env: {},
    fileConfig: {
      workloads: [
        { id: " worker-a ", unit: "worker-a.service" },
        { id: "worker-b", unit: "worker-b.service" },
      ],
    },
  });
  expect(valid.settings.workloads).toEqual([
    { id: "worker-a", unit: "worker-a.service" },
    { id: "worker-b", unit: "worker-b.service" },
  ]);
});

test("R2-F06: duplicate workload unit names across distinct workload IDs are rejected in loadSecurityConfig", () => {
  expect(() =>
    loadSecurityConfig({
      env: {},
      fileConfig: {
        workloads: [
          { id: "comfy-a", unit: "comfyui.service" },
          { id: "comfy-b", unit: "comfyui.service" },
        ],
      },
    }),
  ).toThrow(/duplicate.*unit/i);
});

test("non-journal command fails when a descendant holds stdout open past exit", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
    realSpawn(
      ["/bin/sh", "-c", "sleep 0.4 & printf 'partial\\n'; exit 0"],
      options as Parameters<typeof Bun.spawn>[1],
    )) as typeof Bun.spawn);

  try {
    const result = await createCommandRunner({ timeoutMs: 500 }).run({ kind: "processes" });
    expect(result).toEqual({ status: "failed" });
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
  }
});

test("journal after-cursor fails when an incomplete page has stdout held open past exit", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
    realSpawn(
      ["/bin/sh", "-c", 'sleep 0.4 & printf \'{"MESSAGE":"one"}\\n\'; exit 0'],
      options as Parameters<typeof Bun.spawn>[1],
    )) as typeof Bun.spawn);

  try {
    const result = await createCommandRunner({ timeoutMs: 500 }).run({
      kind: "journal",
      after: "s=abc123",
      limit: 2,
    });
    expect(result).toEqual({ status: "failed" });
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
  }
});

test("updates recipe queries cached metadata read-only with pacman -Qu", async () => {
  const realSpawn = Bun.spawn.bind(Bun);

  // Missing pacman reports unavailable.
  const missingWhich = spyOn(Bun, "which").mockReturnValue(null);
  try {
    const missing = await createCommandRunner().run({ kind: "updates" });
    expect(missing).toEqual({ status: "unavailable" });
    expect(missingWhich).toHaveBeenCalledWith("pacman", expect.any(Object));
  } finally {
    missingWhich.mockRestore();
  }

  const whichSpy = spyOn(Bun, "which").mockImplementation((cmd) =>
    cmd === "pacman" ? "/usr/bin/pacman" : null,
  );

  const runUpdatesWithScript = async (script: string) => {
    let seenArgv: unknown;
    let seenEnv: Record<string, string | undefined> | undefined;
    const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((argv, options) => {
      seenArgv = argv;
      seenEnv = (options as { env?: Record<string, string | undefined> } | undefined)?.env;
      return realSpawn(
        ["/bin/sh", "-c", script],
        options as Parameters<typeof Bun.spawn>[1],
      );
    }) as typeof Bun.spawn);

    try {
      const result = await createCommandRunner().run({ kind: "updates" });
      return { result, seenArgv, seenEnv };
    } finally {
      spawnSpy.mockRestore();
    }
  };

  try {
    // Exit 0 with pending updates listed on stdout.
    const pending = await runUpdatesWithScript(
      "printf 'linux 6.12.1-1 -> 6.12.2-1\\n'; exit 0",
    );
    expect(pending.seenArgv).toEqual(["/usr/bin/pacman", "-Qu"]);
    expect(pending.seenEnv?.CHECKUPDATES_DB).toBeUndefined();
    expect(pending.result).toEqual({
      status: "ok",
      stdout: "linux 6.12.1-1 -> 6.12.2-1\n",
      exitCode: 0,
    });

    // Exit 1 with empty stdout and empty stderr means up to date.
    const upToDate = await runUpdatesWithScript("exit 1");
    expect(upToDate.seenArgv).toEqual(["/usr/bin/pacman", "-Qu"]);
    expect(upToDate.seenEnv?.CHECKUPDATES_DB).toBeUndefined();
    expect(upToDate.result).toEqual({
      status: "ok",
      stdout: "",
      exitCode: 1,
    });

    // Exit 1 with non-empty stderr is a failure (not "up to date").
    const stderrOnExit1 = await runUpdatesWithScript(
      "printf 'error: failed to init transaction\\n' >&2; exit 1",
    );
    expect(stderrOnExit1.result).toEqual({ status: "failed" });

    // Exit 0 with non-empty stderr is a failure.
    const stderrOnExit0 = await runUpdatesWithScript(
      "printf 'linux 6.12.1-1 -> 6.12.2-1\\n'; printf 'warning: corrupt db\\n' >&2; exit 0",
    );
    expect(stderrOnExit0.result).toEqual({ status: "failed" });

    // Exit 1 with non-empty stdout is a failure.
    const stdoutOnExit1 = await runUpdatesWithScript(
      "printf 'unexpected output\\n'; exit 1",
    );
    expect(stdoutOnExit1.result).toEqual({ status: "failed" });

    // Other exit codes (e.g. 2) fail.
    const otherExit = await runUpdatesWithScript("exit 2");
    expect(otherExit.result).toEqual({ status: "failed" });
  } finally {
    whichSpy.mockRestore();
  }
});

test("timeout terminates the full process tree including background descendants", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-runner-tree-timeout-"));
  const pidFile = join(dir, "descendant.pid");
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
    realSpawn(
      ["/bin/sh", "-c", `sleep 30 & echo $! > '${pidFile}'; sleep 30`],
      options as Parameters<typeof Bun.spawn>[1],
    )) as typeof Bun.spawn);

  try {
    const startedAt = performance.now();
    const result = await createCommandRunner({ timeoutMs: 150 }).run({ kind: "processes" });
    const elapsedMs = performance.now() - startedAt;

    expect(result).toEqual({ status: "timeout" });
    expect(elapsedMs).toBeLessThan(1_000);
    expect(existsSync(pidFile)).toBe(true);

    const descendantPid = Number(readFileSync(pidFile, "utf8").trim());
    expect(Number.isInteger(descendantPid) && descendantPid > 0).toBe(true);

    // Allow brief kernel subreaper latency for the already-SIGKILLed descendant to vanish.
    const deadline = performance.now() + 500;
    while (isProcessAlive(descendantPid) && performance.now() < deadline) {
      await Bun.sleep(10);
    }
    expect(isProcessAlive(descendantPid)).toBe(false);
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
    try {
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      if (Number.isInteger(pid) && pid > 0) {
        process.kill(pid, "SIGKILL");
      }
    } catch {
      // Descendant already terminated.
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test("abort and overflow terminate background descendants in the child process tree", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-runner-tree-stop-"));
  const abortPidFile = join(dir, "abort-descendant.pid");
  const overflowPidFile = join(dir, "overflow-descendant.pid");
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");

  const waitUntilDead = async (pid: number) => {
    const deadline = performance.now() + 500;
    while (isProcessAlive(pid) && performance.now() < deadline) {
      await Bun.sleep(10);
    }
    return !isProcessAlive(pid);
  };

  try {
    // Abort path
    const abortSpawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
      realSpawn(
        ["/bin/sh", "-c", `sleep 30 & echo $! > '${abortPidFile}'; sleep 30`],
        options as Parameters<typeof Bun.spawn>[1],
      )) as typeof Bun.spawn);
    const controller = new AbortController();
    const abortTimer = setTimeout(() => controller.abort(), 100);
    try {
      const abortResult = await createCommandRunner({ timeoutMs: 2_000 }).run(
        { kind: "processes" },
        controller.signal,
      );
      expect(abortResult).toEqual({ status: "failed" });
    } finally {
      clearTimeout(abortTimer);
      abortSpawnSpy.mockRestore();
    }

    expect(existsSync(abortPidFile)).toBe(true);
    const abortPid = Number(readFileSync(abortPidFile, "utf8").trim());
    expect(Number.isInteger(abortPid) && abortPid > 0).toBe(true);
    expect(await waitUntilDead(abortPid)).toBe(true);

    // Overflow path (> 256 KiB on stdout while descendant sleeps)
    const overflowSpawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
      realSpawn(
        [
          "/bin/sh",
          "-c",
          `sleep 30 & echo $! > '${overflowPidFile}'; head -c 300000 /dev/zero | tr '\\0' 'x'; sleep 30`,
        ],
        options as Parameters<typeof Bun.spawn>[1],
      )) as typeof Bun.spawn);
    try {
      const overflowResult = await createCommandRunner({ timeoutMs: 2_000 }).run({
        kind: "processes",
      });
      expect(overflowResult).toEqual({ status: "overflow" });
    } finally {
      overflowSpawnSpy.mockRestore();
    }

    expect(existsSync(overflowPidFile)).toBe(true);
    const overflowPid = Number(readFileSync(overflowPidFile, "utf8").trim());
    expect(Number.isInteger(overflowPid) && overflowPid > 0).toBe(true);
    expect(await waitUntilDead(overflowPid)).toBe(true);
  } finally {
    whichSpy.mockRestore();
    for (const file of [abortPidFile, overflowPidFile]) {
      try {
        const pid = Number(readFileSync(file, "utf8").trim());
        if (Number.isInteger(pid) && pid > 0) {
          process.kill(pid, "SIGKILL");
        }
      } catch {
        // Descendant already terminated.
      }
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test(
  "earlyStop returns promptly within bounded reap grace if child never exits",
  async () => {
    const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
    let resolveExited!: (code: number) => void;
    const exited = new Promise<number>((resolve) => {
      resolveExited = resolve;
    });
    let killCalls = 0;

    const spawnSpy = spyOn(Bun, "spawn").mockImplementation((() => {
      const openStream = () =>
        new ReadableStream<Uint8Array>({
          start() {
            // Stays open until canceled.
          },
        });
      return {
        pid: 999999,
        stdin: null,
        stdout: openStream(),
        stderr: openStream(),
        exitCode: null,
        signalCode: null,
        exited,
        kill() {
          killCalls += 1;
        },
      } as unknown as ReturnType<typeof Bun.spawn>;
    }) as typeof Bun.spawn);

    try {
      const startedAt = performance.now();
      const result = await createCommandRunner({ timeoutMs: 50 }).run({ kind: "processes" });
      const elapsedMs = performance.now() - startedAt;

      expect(result).toEqual({ status: "timeout" });
      expect(killCalls).toBeGreaterThanOrEqual(1);
      expect(elapsedMs).toBeLessThan(600);
    } finally {
      resolveExited(137);
      spawnSpy.mockRestore();
      whichSpy.mockRestore();
    }
  },
  1500,
);

test("direct child exit terminates lingering descendants that closed stdout and stderr", async () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-runner-closed-pipes-"));
  const pidFile = join(dir, "descendant.pid");
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockReturnValue("/bin/sh");
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
    realSpawn(
      [
        "/bin/sh",
        "-c",
        `sleep 30 </dev/null >&- 2>&- & echo $! > '${pidFile}'; printf 'done\\n'; exit 0`,
      ],
      options as Parameters<typeof Bun.spawn>[1],
    )) as typeof Bun.spawn);

  try {
    const result = await createCommandRunner({ timeoutMs: 1_000 }).run({ kind: "processes" });
    expect(result).toEqual({ status: "ok", stdout: "done\n", exitCode: 0 });
    expect(existsSync(pidFile)).toBe(true);

    const descendantPid = Number(readFileSync(pidFile, "utf8").trim());
    expect(Number.isInteger(descendantPid) && descendantPid > 0).toBe(true);

    const deadline = performance.now() + 500;
    while (isProcessAlive(descendantPid) && performance.now() < deadline) {
      await Bun.sleep(10);
    }
    expect(isProcessAlive(descendantPid)).toBe(false);
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
    try {
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      if (Number.isInteger(pid) && pid > 0) {
        process.kill(pid, "SIGKILL");
      }
    } catch {
      // Descendant already terminated.
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test("block_devices recipe requests MOUNTPOINTS column from lsblk", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockImplementation((cmd) =>
    cmd === "lsblk" ? "/usr/bin/lsblk" : null,
  );
  let seenArgv: unknown;
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((argv, options) => {
    seenArgv = argv;
    return realSpawn(
      ["/bin/sh", "-c", "printf '{\"blockdevices\":[]}\\n'; exit 0"],
      options as Parameters<typeof Bun.spawn>[1],
    );
  }) as typeof Bun.spawn);

  try {
    const result = await createCommandRunner().run({ kind: "block_devices" });
    expect(result.status).toBe("ok");
    expect(seenArgv).toEqual(["/usr/bin/lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINTS"]);
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
  }
});

test("journal after-cursor classifies expired or missing cursor stderr as cursor_expired without leaking stderr", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockImplementation((cmd) =>
    cmd === "journalctl" ? "/usr/bin/journalctl" : null,
  );

  const runJournal = async (script: string, after?: string) => {
    const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
      realSpawn(
        ["/bin/sh", "-c", script],
        options as Parameters<typeof Bun.spawn>[1],
      )) as typeof Bun.spawn);
    try {
      return await createCommandRunner().run({ kind: "journal", after, limit: 10 });
    } finally {
      spawnSpy.mockRestore();
    }
  };

  try {
    const expiredMessages = [
      "Failed to seek to cursor: Cannot assign requested address",
      "Failed to seek to cursor: Invalid argument",
      "journalctl: cursor not found in journal",
      "journalctl: cursor expired",
      "journalctl: cannot seek to cursor",
      "journalctl: invalid cursor format",
    ];

    for (const msg of expiredMessages) {
      const result = await runJournal(`printf '%s\\n' '${msg}' >&2; exit 1`, "s=abc123;i=1");
      expect(result).toEqual({ status: "cursor_expired" });
      expect(Object.keys(result)).toEqual(["status"]);
    }

    // Unrelated non-zero failure on after-cursor remains "failed".
    const permissionDenied = await runJournal(
      "printf 'Hint: You are currently not seeing messages from other users.\\n' >&2; exit 1",
      "s=abc123;i=1",
    );
    expect(permissionDenied).toEqual({ status: "failed" });

    // Without `after`, cursor stderr does not trigger cursor_expired.
    const withoutAfter = await runJournal(
      "printf 'Failed to seek to cursor: Invalid argument\\n' >&2; exit 1",
      undefined,
    );
    expect(withoutAfter).toEqual({ status: "failed" });
  } finally {
    whichSpy.mockRestore();
  }
});

test("journal returns complete JSON lines prefix on 256 KiB byte cap and overflows only when 0 lines fit", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockImplementation((cmd) =>
    cmd === "journalctl" ? "/usr/bin/journalctl" : null,
  );

  try {
    // Both cursor-based and initial (--lines=N) journal reads return the complete prefix when >= 1 line fits.
    for (const after of ["s=abc123;i=1", undefined]) {
      let spawned: ReturnType<typeof Bun.spawn> | undefined;
      const script = [
        `printf '{"__CURSOR":"s=p;i=1","MESSAGE":"one"}\\n{"__CURSOR":"s=p;i=2","MESSAGE":"two"}\\n'`,
        `printf '{"__CURSOR":"s=p;i=3","MESSAGE":"'`,
        `head -c 280000 /dev/zero | tr '\\0' 'x'`,
        `printf '"}\\n'`,
        `sleep 5`,
      ].join("; ");
      const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) => {
        spawned = realSpawn(
          ["/bin/sh", "-c", script],
          options as Parameters<typeof Bun.spawn>[1],
        );
        return spawned;
      }) as typeof Bun.spawn);

      try {
        const result = await createCommandRunner({ timeoutMs: 2_000 }).run({
          kind: "journal",
          after,
          limit: 50,
        });
        expect(result).toEqual({
          status: "ok",
          stdout: '{"__CURSOR":"s=p;i=1","MESSAGE":"one"}\n{"__CURSOR":"s=p;i=2","MESSAGE":"two"}',
          exitCode: 0,
        });
        expect(spawned).toBeDefined();
        const deadline = performance.now() + 500;
        while (isProcessAlive(spawned!.pid) && performance.now() < deadline) {
          await Bun.sleep(10);
        }
        expect(isProcessAlive(spawned!.pid)).toBe(false);
      } finally {
        spawnSpy.mockRestore();
      }
    }

    // When 0 complete lines fit under 256 KiB, journal returns overflow.
    const spawnOverflowSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
      realSpawn(
        [
          "/bin/sh",
          "-c",
          `head -c 280000 /dev/zero | tr '\\0' 'x'; printf '\\n'`,
        ],
        options as Parameters<typeof Bun.spawn>[1],
      )) as typeof Bun.spawn);
    try {
      const overflowed = await createCommandRunner({ timeoutMs: 2_000 }).run({
        kind: "journal",
        after: "s=abc123;i=1",
        limit: 50,
      });
      expect(overflowed).toEqual({ status: "overflow" });
    } finally {
      spawnOverflowSpy.mockRestore();
    }
  } finally {
    whichSpy.mockRestore();
  }
});

test("processes recipe requests 7-column ps output including unit and uunit", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockImplementation((cmd) =>
    cmd === "ps" ? "/usr/bin/ps" : null,
  );
  let seenArgv: unknown;
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((argv, options) => {
    seenArgv = argv;
    return realSpawn(
      ["/bin/sh", "-c", "printf '  4242     1  1000   120 user@1000.service comfy.service comfy\\n'; exit 0"],
      options as Parameters<typeof Bun.spawn>[1],
    );
  }) as typeof Bun.spawn);

  try {
    const result = await createCommandRunner().run({ kind: "processes" });
    expect(result.status).toBe("ok");
    expect(seenArgv).toEqual([
      "/usr/bin/ps",
      "-eo",
      "pid=,ppid=,uid=,etimes=,unit=,uunit=,comm=",
    ]);
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
  }
});

test("journal recipe restricts output fields with --output-fields in both initial and after-cursor modes", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockImplementation((cmd) =>
    cmd === "journalctl" ? "/usr/bin/journalctl" : null,
  );
  const expectedFieldsArg =
    "--output-fields=__CURSOR,__REALTIME_TIMESTAMP,__SEQNUM,__SEQNUM_ID,_TRANSPORT,_UID,_COMM,_EXE,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,SYSLOG_IDENTIFIER,UNIT,USER_UNIT,MESSAGE";

  const seenArgvs: unknown[] = [];
  const spawnSpy = spyOn(Bun, "spawn").mockImplementation(((argv, options) => {
    seenArgvs.push(argv);
    return realSpawn(
      ["/bin/sh", "-c", "exit 0"],
      options as Parameters<typeof Bun.spawn>[1],
    );
  }) as typeof Bun.spawn);

  try {
    const initial = await createCommandRunner().run({ kind: "journal", limit: 25 });
    expect(initial.status).toBe("ok");
    const after = await createCommandRunner().run({
      kind: "journal",
      after: "s=abc123;i=1",
      limit: 25,
    });
    expect(after.status).toBe("ok");

    expect(seenArgvs[0]).toEqual([
      "/usr/bin/journalctl",
      "--no-pager",
      "-o",
      "json",
      expectedFieldsArg,
      "--lines=25",
    ]);
    expect(seenArgvs[1]).toEqual([
      "/usr/bin/journalctl",
      "--no-pager",
      "-o",
      "json",
      expectedFieldsArg,
      "--after-cursor=s=abc123;i=1",
    ]);
  } finally {
    spawnSpy.mockRestore();
    whichSpy.mockRestore();
  }
});

test("journal reports skippedCursor on single oversized record with valid top-level __CURSOR and plain overflow otherwise", async () => {
  const realSpawn = Bun.spawn.bind(Bun);
  const whichSpy = spyOn(Bun, "which").mockImplementation((cmd) =>
    cmd === "journalctl" ? "/usr/bin/journalctl" : null,
  );

  try {
    // Valid top-level __CURSOR before >256 KiB payload -> overflow with skippedCursor.
    const cursorScript = [
      `printf '{"__CURSOR":"s=oversized;i=42","__REALTIME_TIMESTAMP":"1796000000000000","MESSAGE":"'`,
      `head -c 280000 /dev/zero | tr '\\0' 'A'`,
      `printf '"}\\n'`,
    ].join("; ");
    const cursorSpawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
      realSpawn(
        ["/bin/sh", "-c", cursorScript],
        options as Parameters<typeof Bun.spawn>[1],
      )) as typeof Bun.spawn);
    try {
      const result = await createCommandRunner({ timeoutMs: 2_000 }).run({
        kind: "journal",
        after: "s=oversized;i=41",
        limit: 50,
      });
      expect(result).toEqual({ status: "overflow", skippedCursor: "s=oversized;i=42" });
    } finally {
      cursorSpawnSpy.mockRestore();
    }

    // Spoofed __CURSOR embedded inside an oversized MESSAGE string -> plain overflow (no skippedCursor).
    const spoofedScript = [
      `printf '{"MESSAGE":"prefix \\"__CURSOR\\":\\"s=spoof;i=99\\" '`,
      `head -c 280000 /dev/zero | tr '\\0' 'B'`,
      `printf '"}\\n'`,
    ].join("; ");
    const spoofedSpawnSpy = spyOn(Bun, "spawn").mockImplementation(((_argv, options) =>
      realSpawn(
        ["/bin/sh", "-c", spoofedScript],
        options as Parameters<typeof Bun.spawn>[1],
      )) as typeof Bun.spawn);
    try {
      const result = await createCommandRunner({ timeoutMs: 2_000 }).run({
        kind: "journal",
        after: "s=oversized;i=41",
        limit: 50,
      });
      expect(result).toEqual({ status: "overflow" });
    } finally {
      spoofedSpawnSpy.mockRestore();
    }
  } finally {
    whichSpy.mockRestore();
  }
});

// ---------------------------------------------------------------------------
// Fallback credentials and isolated OpenCode authentication (Kerf router)
// ---------------------------------------------------------------------------

function writeFixture(dir: string, name: string, content: string): string {
  const file = join(dir, name);
  writeFileSync(file, content);
  return file;
}

test("resolves OpenCode Go credentials from an explicitly supplied auth file", () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-auth-file-"));

  try {
    const authFile = writeFixture(
      dir,
      "auth.json",
      JSON.stringify({
        "opencode-go": { key: "  fixture-go-key  " },
        opencode: { key: "incorrect-provider-key" },
      }),
    );

    const { secrets } = loadSecurityConfig({ env: {}, fileConfig: {}, authFile });
    expect(secrets.aiKey).toBe("fixture-go-key");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("explicit API credentials take precedence and are trimmed", () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-auth-precedence-"));

  try {
    const authFile = writeFixture(
      dir,
      "auth.json",
      JSON.stringify({ "opencode-go": { key: "file-key" } }),
    );

    const { settings, secrets } = loadSecurityConfig({
      env: {
        OPENCODE_API_KEY: "  go-key  ",
        OPENAI_API_KEY: "  openai-key  ",
        ANTHROPIC_API_KEY: "  anthropic-key  ",
        GEMINI_API_KEY: "  gemini-key  ",
        GOOGLE_API_KEY: "  google-fallback-key  ",
      },
      fileConfig: {},
      authFile,
    });

    expect(secrets.aiKey).toBe("go-key");
    expect(secrets.openaiApiKey).toBe("openai-key");
    expect(secrets.anthropicApiKey).toBe("anthropic-key");
    expect(secrets.geminiApiKey).toBe("gemini-key");

    const serializedSettings = JSON.stringify(settings);
    for (const value of ["go-key", "openai-key", "anthropic-key", "gemini-key", "google-fallback-key"]) {
      expect(serializedSettings).not.toContain(value);
    }

    const googleFallback = loadSecurityConfig({
      env: {
        GEMINI_API_KEY: "   ",
        GOOGLE_API_KEY: "  google-fallback-key  ",
      },
      fileConfig: {},
    });
    expect(googleFallback.secrets.geminiApiKey).toBe("google-fallback-key");
    expect(JSON.stringify(googleFallback.settings)).not.toContain("google-fallback-key");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("resolves auth.json relative to the supplied HOME", () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-auth-home-"));

  try {
    const opencodeDir = join(dir, ".local", "share", "opencode");
    mkdirSync(opencodeDir, { recursive: true });
    writeFileSync(
      join(opencodeDir, "auth.json"),
      JSON.stringify({ "opencode-go": { key: "home-fixture-key" } }),
    );

    expect(
      loadSecurityConfig({ env: { HOME: dir }, fileConfig: {} }).secrets.aiKey,
    ).toBe("home-fixture-key");

    // An explicitly passed env without HOME must never fall back to the host chain.
    expect(
      loadSecurityConfig({ env: {}, fileConfig: {} }).secrets.aiKey,
    ).toBeUndefined();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("openai-compatible mode never falls back to OpenCode auth.json and requires explicit OPENCODE_API_KEY", () => {
  const dir = mkdtempSync(join(tmpdir(), "basho-auth-compatible-"));

  try {
    const authFile = writeFixture(
      dir,
      "auth.json",
      JSON.stringify({ "opencode-go": { key: "fixture-go-key" } }),
    );
    const opencodeDir = join(dir, ".local", "share", "opencode");
    mkdirSync(opencodeDir, { recursive: true });
    writeFileSync(
      join(opencodeDir, "auth.json"),
      JSON.stringify({ "opencode-go": { key: "home-go-key" } }),
    );

    const viaEnv = loadSecurityConfig({
      env: {
        BASHO_AI_PROVIDER: "openai-compatible",
        OPENCODE_BASE_URL: "https://compatible.example.test/v1",
        HOME: dir,
      },
      fileConfig: {},
      authFile,
    });
    expect(viaEnv.settings.ai.provider).toBe("openai-compatible");
    expect(viaEnv.secrets.aiKey).toBeUndefined();

    const viaFile = loadSecurityConfig({
      env: { HOME: dir },
      fileConfig: {
        ai: {
          provider: "openai-compatible",
          baseURL: "https://custom.example.test/v1",
        },
      },
      authFile,
    });
    expect(viaFile.settings.ai.provider).toBe("openai-compatible");
    expect(viaFile.secrets.aiKey).toBeUndefined();

    const viaHomeOnly = loadSecurityConfig({
      env: {
        BASHO_AI_PROVIDER: "openai-compatible",
        OPENCODE_BASE_URL: "https://compatible.example.test/v1",
        HOME: dir,
      },
      fileConfig: {},
    });
    expect(viaHomeOnly.settings.ai.provider).toBe("openai-compatible");
    expect(viaHomeOnly.secrets.aiKey).toBeUndefined();

    const explicitKey = loadSecurityConfig({
      env: {
        BASHO_AI_PROVIDER: "openai-compatible",
        OPENCODE_API_KEY: "  explicit-compatible-key  ",
        HOME: dir,
      },
      fileConfig: {
        ai: {
          provider: "openai-compatible",
          baseURL: "https://custom.example.test/v1",
        },
      },
      authFile,
    });
    expect(explicitKey.settings.ai.provider).toBe("openai-compatible");
    expect(explicitKey.secrets.aiKey).toBe("explicit-compatible-key");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

const authFileFallbackCases: Array<{
  name: string;
  prepare: (dir: string) => string;
  env?: Record<string, string | undefined>;
  expected: string | undefined;
}> = [
  {
    name: "missing file",
    prepare: (dir) => join(dir, "does-not-exist.json"),
    expected: undefined,
  },
  {
    name: "directory instead of a file",
    prepare: (dir) => {
      const target = join(dir, "auth-directory");
      mkdirSync(target, { recursive: true });
      return target;
    },
    expected: undefined,
  },
  {
    name: "not JSON",
    prepare: (dir) => writeFixture(dir, "not-json.json", "not JSON"),
    expected: undefined,
  },
  {
    name: "null document",
    prepare: (dir) => writeFixture(dir, "null.json", "null"),
    expected: undefined,
  },
  {
    name: "empty object",
    prepare: (dir) => writeFixture(dir, "empty.json", "{}"),
    expected: undefined,
  },
  {
    name: "only a non-Go provider key",
    prepare: (dir) =>
      writeFixture(
        dir,
        "wrong-provider.json",
        JSON.stringify({ opencode: { key: "wrong-provider" } }),
      ),
    expected: undefined,
  },
  {
    name: "non-string Go key",
    prepare: (dir) =>
      writeFixture(
        dir,
        "non-string.json",
        JSON.stringify({ "opencode-go": { key: 123 } }),
      ),
    expected: undefined,
  },
  {
    name: "whitespace-only Go key",
    prepare: (dir) =>
      writeFixture(
        dir,
        "whitespace.json",
        JSON.stringify({ "opencode-go": { key: "   " } }),
      ),
    expected: undefined,
  },
  {
    name: "valid Go key with whitespace-only environment override",
    prepare: (dir) =>
      writeFixture(
        dir,
        "valid.json",
        JSON.stringify({ "opencode-go": { key: "  file-go-key  " } }),
      ),
    env: { OPENCODE_API_KEY: "   " },
    expected: "file-go-key",
  },
];

for (const { name, prepare, env, expected } of authFileFallbackCases) {
  test(`auth file fallback ignores unusable input: ${name}`, () => {
    const dir = mkdtempSync(join(tmpdir(), "basho-auth-fallback-"));

    try {
      const authFile = prepare(dir);
      const { secrets } = loadSecurityConfig({
        env: env ?? {},
        fileConfig: {},
        authFile,
      });
      expect(secrets.aiKey).toBe(expected);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

test("redacts all inference provider credentials and authorization patterns", () => {
  const secrets = {
    aiKey: "go/key+fixture",
    openaiApiKey: "openai/key+fixture",
    anthropicApiKey: "anthropic/key+fixture",
    geminiApiKey: "gemini/key+fixture",
    lmstudioApiKey: "lmstudio/key+fixture",
  };

  const input = [
    `raw go ${secrets.aiKey}`,
    `encoded go ${encodeURIComponent(secrets.aiKey)}`,
    `raw openai ${secrets.openaiApiKey}`,
    `encoded openai ${encodeURIComponent(secrets.openaiApiKey)}`,
    `raw anthropic ${secrets.anthropicApiKey}`,
    `encoded anthropic ${encodeURIComponent(secrets.anthropicApiKey)}`,
    `raw gemini ${secrets.geminiApiKey}`,
    `encoded gemini ${encodeURIComponent(secrets.geminiApiKey)}`,
    `raw lmstudio ${secrets.lmstudioApiKey}`,
    `encoded lmstudio ${encodeURIComponent(secrets.lmstudioApiKey)}`,
    "Bearer unknown-fixture",
    "Basic Zml4dHVyZQ==",
    "x-api-key: unknown-anthropic-fixture",
    "x-goog-api-key: unknown-gemini-fixture",
  ].join("\n");

  const redacted = redactSecrets(input, secrets);
  const mustNotRemain = [
    secrets.aiKey,
    encodeURIComponent(secrets.aiKey),
    secrets.openaiApiKey,
    encodeURIComponent(secrets.openaiApiKey),
    secrets.anthropicApiKey,
    encodeURIComponent(secrets.anthropicApiKey),
    secrets.geminiApiKey,
    encodeURIComponent(secrets.geminiApiKey),
    secrets.lmstudioApiKey,
    encodeURIComponent(secrets.lmstudioApiKey),
    "unknown-fixture",
    "Zml4dHVyZQ==",
    "unknown-anthropic-fixture",
    "unknown-gemini-fixture",
  ];

  for (const value of mustNotRemain) {
    expect(redacted).not.toContain(value);
  }
  expect(redacted).toContain("[redacted]");
});

// ---------------------------------------------------------------------------
// Kerf provider configuration migration (Task 3)
// ---------------------------------------------------------------------------

test("migrates the former shipped harness configuration to automatic Kerf routing", () => {
  const { settings } = loadSecurityConfig({
    env: {},
    fileConfig: {
      ai: {
        provider: "opencode-harness",
        baseURL: "https://opencode.ai/zen/go/v1",
        model: "opencode-go/deepseek-v4.1-flash",
      },
    },
  });

  expect(settings.ai.provider).toBe("kerf");
  expect(settings.ai.baseURL).toBeUndefined();
  expect(settings.ai.model).toBeUndefined();
});

test("rejects custom base URLs in explicit Kerf mode", () => {
  expect(() =>
    loadSecurityConfig({
      env: { OPENCODE_BASE_URL: "https://custom.example.test/v1" },
      fileConfig: { ai: { provider: "kerf" } },
    }),
  ).toThrow(/BASHO_AI_PROVIDER=openai-compatible/);
});

type AiConfigExpectation =
  | {
      kind: "resolved";
      provider: "kerf" | "openai-compatible";
      baseURL?: string;
      model?: string;
      opencodeGoAllow?: string[];
    }
  | { kind: "error"; error: RegExp; notError?: RegExp };

const aiConfigMatrix: Array<{
  name: string;
  env: Record<string, string | undefined>;
  fileConfig: { ai?: Record<string, unknown> };
  expected: AiConfigExpectation;
}> = [
  {
    name: "empty environment and empty file configuration default to automatic Kerf routing",
    env: {},
    fileConfig: {},
    expected: { kind: "resolved", provider: "kerf" },
  },
  {
    name: "an OpenCode Go API key alone keeps automatic Kerf routing",
    env: { OPENCODE_API_KEY: "go-key" },
    fileConfig: {},
    expected: { kind: "resolved", provider: "kerf" },
  },
  {
    name: "a custom environment base URL selects compatible mode",
    env: { OPENCODE_BASE_URL: "https://custom.example.test/v1" },
    fileConfig: {},
    expected: {
      kind: "resolved",
      provider: "openai-compatible",
      baseURL: "https://custom.example.test/v1",
    },
  },
  {
    name: "a custom file base URL selects compatible mode",
    env: {},
    fileConfig: { ai: { baseURL: "https://custom.example.test/v1" } },
    expected: {
      kind: "resolved",
      provider: "openai-compatible",
      baseURL: "https://custom.example.test/v1",
    },
  },
  {
    name: "explicit Kerf mode with a custom base URL is rejected with actionable guidance",
    env: { BASHO_AI_PROVIDER: "kerf" },
    fileConfig: { ai: { baseURL: "https://custom.example.test/v1" } },
    expected: {
      kind: "error",
      error: /BASHO_AI_PROVIDER=openai-compatible/,
    },
  },
  {
    name: "explicit compatible mode without a base URL is rejected",
    env: { BASHO_AI_PROVIDER: "openai-compatible" },
    fileConfig: { ai: { provider: "kerf" } },
    expected: { kind: "error", error: /base\s?url/i },
  },
  {
    name: "explicit file compatible mode without a base URL guides ai.baseURL or changing ai.provider to kerf",
    env: {},
    fileConfig: { ai: { provider: "openai-compatible" } },
    expected: {
      kind: "error",
      error: /ai\.provider="openai-compatible".*ai\.baseURL.*OPENCODE_BASE_URL.*ai\.provider.*"kerf"/i,
      notError: /BASHO_AI_PROVIDER/i,
    },
  },
  {
    name: "BASHO_AI_MODEL takes precedence over the file model",
    env: { BASHO_AI_MODEL: "gpt-6.2-sol" },
    fileConfig: { ai: { model: "deepseek-v4.1-flash" } },
    expected: { kind: "resolved", provider: "kerf", model: "gpt-6.2-sol" },
  },
  {
    name: "empty BASHO_AI_MODEL is treated as unset when file omits model",
    env: { BASHO_AI_MODEL: "" },
    fileConfig: {},
    expected: { kind: "resolved", provider: "kerf" },
  },
  {
    name: "empty BASHO_AI_MODEL falls back to fileConfig.ai.model",
    env: { BASHO_AI_MODEL: "" },
    fileConfig: { ai: { model: "deepseek-v4.1-flash" } },
    expected: { kind: "resolved", provider: "kerf", model: "deepseek-v4.1-flash" },
  },
  {
    name: "whitespace-only BASHO_AI_MODEL is still rejected",
    env: { BASHO_AI_MODEL: "   " },
    fileConfig: {},
    expected: { kind: "error", error: /Invalid BASHO_AI_MODEL/ },
  },
  {
    name: "file model identifiers are trimmed",
    env: {},
    fileConfig: { ai: { model: " claude-opus-5-5 " } },
    expected: { kind: "resolved", provider: "kerf", model: "claude-opus-5-5" },
  },
  {
    name: "a legacy harness provider without a URL migrates to Kerf",
    env: {},
    fileConfig: { ai: { provider: "opencode-harness" } },
    expected: { kind: "resolved", provider: "kerf" },
  },
  {
    name: "migration strips the former default harness model",
    env: {},
    fileConfig: {
      ai: {
        provider: "opencode-harness",
        model: "opencode-go/deepseek-v4.1-flash",
      },
    },
    expected: { kind: "resolved", provider: "kerf" },
  },
  {
    name: "migration preserves an explicitly configured non-default model",
    env: {},
    fileConfig: { ai: { provider: "opencode-harness", model: "gpt-6.2-sol" } },
    expected: { kind: "resolved", provider: "kerf", model: "gpt-6.2-sol" },
  },
  {
    name: "legacy harness configuration with a custom base URL is rejected",
    env: {},
    fileConfig: {
      ai: {
        provider: "opencode-harness",
        baseURL: "https://custom.example.test/v1",
      },
    },
    expected: { kind: "error", error: /opencode-harness/i },
  },
  {
    name: "a configured OPENCODE_SERVER_URL in the environment is ignored",
    env: { OPENCODE_SERVER_URL: "http://127.0.0.1:49374" },
    fileConfig: {},
    expected: { kind: "resolved", provider: "kerf" },
  },
  {
    name: "a configured OPENCODE_SERVER_PASSWORD in the environment is ignored",
    env: { OPENCODE_SERVER_PASSWORD: "fixture" },
    fileConfig: {},
    expected: { kind: "resolved", provider: "kerf" },
  },
  {
    name: "a configured file server URL is rejected as a removed setting",
    env: {},
    fileConfig: { ai: { serverUrl: "http://127.0.0.1:49374" } },
    expected: { kind: "error", error: /server\s?url/i },
  },
  {
    name: "the removed opencode-harness provider is rejected in the environment",
    env: { BASHO_AI_PROVIDER: "opencode-harness" },
    fileConfig: {},
    expected: { kind: "error", error: /opencode-harness/i },
  },
  {
    name: "unknown providers are rejected",
    env: { BASHO_AI_PROVIDER: "unknown" },
    fileConfig: {},
    expected: { kind: "error", error: /BASHO_AI_PROVIDER/ },
  },
  {
    name: "OpenCode Zen endpoints are rejected",
    env: {},
    fileConfig: { ai: { baseURL: "https://opencode.ai/zen/v1" } },
    expected: { kind: "error", error: /zen/i },
  },
  {
    name: "OpenCode Zen endpoints are rejected case-insensitively",
    env: {},
    fileConfig: { ai: { baseURL: "https://example.test/ZEN/GO/V1/" } },
    expected: { kind: "error", error: /zen/i },
  },
  {
    name: "the OpenCode Go allowlist is trimmed and deduplicated",
    env: {},
    fileConfig: {
      ai: { opencodeGoAllow: [" extra-model ", "extra-model"] },
    },
    expected: {
      kind: "resolved",
      provider: "kerf",
      opencodeGoAllow: ["extra-model"],
    },
  },
  {
    name: "non-string allowlist entries are rejected",
    env: {},
    fileConfig: { ai: { opencodeGoAllow: [123] } },
    expected: { kind: "error", error: /opencodeGoAllow/ },
  },
  {
    name: "whitespace-only allowlist entries are rejected",
    env: {},
    fileConfig: { ai: { opencodeGoAllow: [" "] } },
    expected: { kind: "error", error: /opencodeGoAllow/ },
  },
  {
    name: "an explicit null allowlist is rejected",
    env: {},
    fileConfig: { ai: { opencodeGoAllow: null } },
    expected: { kind: "error", error: /opencodeGoAllow/ },
  },
];

for (const { name, env, fileConfig, expected } of aiConfigMatrix) {
  test(`AI configuration matrix: ${name}`, () => {
    if (expected.kind === "error") {
      let caught: unknown;
      try {
        loadSecurityConfig({ env, fileConfig });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(Error);
      const message = (caught as Error).message;
      expect(message).toMatch(expected.error);
      if (expected.notError) {
        expect(message).not.toMatch(expected.notError);
      }
      return;
    }

    const { settings } = loadSecurityConfig({ env, fileConfig });
    expect(settings.ai.provider).toBe(expected.provider);
    expect(settings.ai.baseURL).toBe(expected.baseURL);
    expect(settings.ai.model).toBe(expected.model);
    expect(settings.ai.opencodeGoAllow).toEqual(expected.opencodeGoAllow);
  });
}

test("explicit openai-compatible mode without baseURL guides setting explicit base URL or unsetting BASHO_AI_PROVIDER to use kerf", () => {
  expect(() =>
    loadSecurityConfig({
      env: { BASHO_AI_PROVIDER: "openai-compatible" },
      fileConfig: {},
    }),
  ).toThrow(/OPENCODE_BASE_URL.*ai\.baseURL.*unset BASHO_AI_PROVIDER.*kerf/i);
});

test("ignores legacy OPENCODE_SERVER_URL and OPENCODE_SERVER_PASSWORD together without affecting resolved config or secrets", () => {
  const { settings, secrets } = loadSecurityConfig({
    env: {
      OPENCODE_SERVER_URL: "http://127.0.0.1:49374",
      OPENCODE_SERVER_PASSWORD: "legacy-server-password",
      OPENCODE_API_KEY: "go-fixture-key",
    },
    fileConfig: {},
  });

  expect(settings.ai.provider).toBe("kerf");
  expect(settings.ai.baseURL).toBeUndefined();
  expect(secrets.aiKey).toBe("go-fixture-key");
  expect(JSON.stringify(settings)).not.toContain("49374");
  expect(JSON.stringify(secrets)).not.toContain("legacy-server-password");

  const compat = loadSecurityConfig({
    env: {
      BASHO_AI_PROVIDER: "openai-compatible",
      OPENCODE_BASE_URL: "https://custom.example.test/v1",
      OPENCODE_SERVER_URL: "http://127.0.0.1:49374",
      OPENCODE_SERVER_PASSWORD: "legacy-server-password",
    },
    fileConfig: {},
  });
  expect(compat.settings.ai.provider).toBe("openai-compatible");
  expect(compat.settings.ai.baseURL).toBe("https://custom.example.test/v1");
});

test("loads and normalizes LM Studio environment configuration", () => {
  const basic = loadSecurityConfig({
    env: {
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      LMSTUDIO_MODEL: " qwen4-35b-a3b ",
      LMSTUDIO_API_KEY: " lm-secret-token ",
    },
    fileConfig: {},
  });
  expect(basic.settings.ai.provider).toBe("kerf");
  expect(basic.settings.ai.lmstudioBaseURL).toBe("http://127.0.0.1:1234/v1");
  expect(basic.settings.ai.lmstudioModel).toBe("qwen4-35b-a3b");
  expect(basic.secrets.lmstudioApiKey).toBe("lm-secret-token");

  const withTrailingSlash = loadSecurityConfig({
    env: { LMSTUDIO_BASE_URL: "http://127.0.0.1:1234/" },
    fileConfig: {},
  });
  expect(withTrailingSlash.settings.ai.lmstudioBaseURL).toBe("http://127.0.0.1:1234/v1");

  const alreadyV1 = loadSecurityConfig({
    env: { LMSTUDIO_BASE_URL: "http://flux:1234/v1/" },
    fileConfig: {},
  });
  expect(alreadyV1.settings.ai.lmstudioBaseURL).toBe("http://flux:1234/v1");

  const uppercaseV1 = loadSecurityConfig({
    env: { LMSTUDIO_BASE_URL: "http://100.64.0.10:1234/V1/" },
    fileConfig: {},
  });
  expect(uppercaseV1.settings.ai.lmstudioBaseURL).toBe("http://100.64.0.10:1234/V1");

  const withPrefixAndQuery = loadSecurityConfig({
    env: { LMSTUDIO_BASE_URL: "http://127.0.0.1:1234/proxy?mode=fast" },
    fileConfig: {},
  });
  expect(withPrefixAndQuery.settings.ai.lmstudioBaseURL).toBe(
    "http://127.0.0.1:1234/proxy/v1?mode=fast",
  );

  const fallbackUrl = loadSecurityConfig({
    env: {
      LMSTUDIO_BASE_URL: "   ",
      LMSTUDIO_URL: "https://lm.example.test",
      LMSTUDIO_MODEL: "   ",
      LMSTUDIO_API_KEY: "   ",
    },
    fileConfig: {},
  });
  expect(fallbackUrl.settings.ai.lmstudioBaseURL).toBe("https://lm.example.test/v1");
  expect(fallbackUrl.settings.ai.lmstudioModel).toBeUndefined();
  expect(fallbackUrl.secrets.lmstudioApiKey).toBeUndefined();

  const precedence = loadSecurityConfig({
    env: {
      LMSTUDIO_BASE_URL: "http://127.0.0.1:1234",
      LMSTUDIO_URL: "http://127.0.0.1:9999",
    },
    fileConfig: {},
  });
  expect(precedence.settings.ai.lmstudioBaseURL).toBe("http://127.0.0.1:1234/v1");
});

test("rejects invalid LM Studio base URLs", () => {
  expect(() =>
    loadSecurityConfig({
      env: { LMSTUDIO_BASE_URL: "http://public.example.com:1234" },
      fileConfig: {},
    }),
  ).toThrow(/LMSTUDIO_BASE_URL.*local, private, or Tailscale/i);

  expect(() =>
    loadSecurityConfig({
      env: { LMSTUDIO_URL: "not-a-url" },
      fileConfig: {},
    }),
  ).toThrow(/LMSTUDIO_URL.*malformed/i);

  expect(() =>
    loadSecurityConfig({
      env: { LMSTUDIO_BASE_URL: "http://user:pass@127.0.0.1:1234" },
      fileConfig: {},
    }),
  ).toThrow(/LMSTUDIO_BASE_URL.*credentials/i);

  expect(() =>
    loadSecurityConfig({
      env: { LMSTUDIO_BASE_URL: "http://127.0.0.1:1234#frag" },
      fileConfig: {},
    }),
  ).toThrow(/LMSTUDIO_BASE_URL.*fragments/i);

  expect(() =>
    loadSecurityConfig({
      env: { LMSTUDIO_BASE_URL: "https://opencode.ai/zen" },
      fileConfig: {},
    }),
  ).toThrow(/zen/i);
});
