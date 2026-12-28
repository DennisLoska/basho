import { describe, expect, test } from "bun:test";
import {
  custom,
  pelen,
  runToolGuardrails,
  type Completion,
  type StreamEvent,
  type ToolCall,
  type Transport,
  type TransportRequest,
} from "@pelen/kit/ai";
import { CHAT_PROTOCOL_HEADER, CHAT_PROTOCOL_VERSION } from "@pelen/kit/chat";
import { createAiSettingsService } from "@pelen/kit/chat/server";
import type { SystemSnapshot } from "@pelen/kit/system";
import type { SystemProbe } from "@pelen/kit/system/server";
import { createApp } from "../../src/main";
import { createSecurityAuditorAgent } from "../../src/security/auditor-chat";
import { createSecurityAuth } from "../../src/security/auth";
import {
  createNetworkTools,
  parseTailscalePeersJson,
  summarizeNetworkInterfaces,
} from "../../src/security/chat-tools/network-tools";
import { createServicesTools } from "../../src/security/chat-tools/services-tools";
import {
  createSystemTools,
  parsePsOutput,
} from "../../src/security/chat-tools/system-tools";
import { createDemoSecurityRuntime } from "../../src/security/demo";
import {
  createBashoAiSettingsStores,
  createBashoChatSessionStore,
} from "../../src/security/pelen-stores";
import type { SecurityRuntime } from "../../src/security/runtime";
import { SecurityStore } from "../../src/security/store";
import type { ProcessServiceController } from "../../src/services/process-manager";
import type { ServiceConfigEntry, ServiceEntry } from "../../src/services/registry";
import type { ServicesResolver } from "../../src/services/resolver";
import type {
  RestartUnitResult,
  ServiceLifecycleAction,
} from "../../src/services/systemd";
import type { TailscaleInspector } from "../../src/services/tailscale";

const ORIGIN = "http://127.0.0.1:6969";
const GiB = 1024 * 1024 * 1024;
const MiB = 1024 * 1024;

function cookiePairFromResponse(response: Response): string {
  const header = response.headers.get("set-cookie");
  if (!header) return "";
  return header.split(";")[0]?.trim() ?? "";
}

async function fetchSessionAndCsrf(
  app: ReturnType<typeof createApp>,
): Promise<{ cookie: string; csrfToken: string }> {
  const res = await app.request(`${ORIGIN}/api/security/session`, {
    headers: { Accept: "application/json" },
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { csrfToken: string | null };
  const cookie = cookiePairFromResponse(res);
  expect(body.csrfToken).toBeTruthy();
  return { cookie, csrfToken: body.csrfToken! };
}

async function sendChatPrompt(
  app: ReturnType<typeof createApp>,
  authHeaders: Record<string, string>,
  prompt: string,
): Promise<string> {
  const res = await app.request(`${ORIGIN}/api/chat`, {
    method: "POST",
    headers: {
      ...authHeaders,
      "Content-Type": "application/json",
      Accept: "text/event-stream",
      [CHAT_PROTOCOL_HEADER]: String(CHAT_PROTOCOL_VERSION),
    },
    body: JSON.stringify({
      message: { content: prompt },
    }),
  });
  expect(res.status).toBe(200);
  expect(res.headers.get("content-type")).toContain("text/event-stream");
  return res.text();
}

function makeFixtureProbe(calls?: Array<{ includeHostname?: boolean; enableGpu?: boolean }>): SystemProbe {
  return {
    async sample(opts): Promise<SystemSnapshot> {
      calls?.push({
        includeHostname: opts?.includeHostname,
        enableGpu: opts?.enableGpu,
      });
      return {
        timestamp: Date.UTC(2026, 11, 28, 22, 0, 0),
        platform: "linux",
        hostname: opts?.includeHostname ? "flux-node" : undefined,
        uptimeSec: 3 * 86_400 + 4 * 3_600 + 15 * 60,
        cpu: {
          usagePercent: 31.4,
          cores: [25.2, 37.6, 28.0, 34.8],
          loadAvg: [1.25, 0.95, 0.8],
          temperatureC: 58.5,
          model: "AMD Ryzen AI Max+ 395",
        },
        memory: {
          totalBytes: 128 * GiB,
          usedBytes: 42 * GiB,
          freeBytes: 60 * GiB,
          cachedBytes: 26 * GiB,
          swapTotalBytes: 16 * GiB,
          swapUsedBytes: 2 * GiB,
        },
        gpus: [
          {
            index: 0,
            name: "NVIDIA GeForce RTX 5090",
            vendor: "nvidia",
            utilizationPercent: 48.2,
            vramUsedBytes: 12 * GiB,
            vramTotalBytes: 32 * GiB,
            temperatureC: 61,
            powerWatts: 210,
            powerLimitWatts: 575,
            fanPercent: 35,
          },
        ],
        disks: [
          {
            mount: "Samsung-NVMe (/dev/nvme0n1)",
            device: "/dev/nvme0n1",
            fsType: "NVMe",
            totalBytes: 2000 * GiB,
            usedBytes: 850 * GiB,
            availableBytes: 1150 * GiB,
            readBytesPerSec: 24 * MiB,
            writeBytesPerSec: 12 * MiB,
            iops: 185,
          },
        ],
      };
    },
  };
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
    id: "basho",
    name: "Basho",
    description: "Self service",
    category: "service",
    optional: false,
    port: 6969,
    probeUrl: "http://127.0.0.1:6969",
    systemdUnit: "basho.service",
  },
  {
    id: "node-dev",
    name: "Node Dev",
    description: "Direct command dev server",
    category: "dev",
    optional: true,
    port: 3050,
    probeUrl: "http://127.0.0.1:3050",
    command: ["node", "server.js"],
    cwd: "~/work/node-dev",
  },
  {
    id: "hybrid-app",
    name: "Hybrid App",
    description: "Systemd with direct command fallback",
    category: "service",
    optional: false,
    port: 3060,
    probeUrl: "http://127.0.0.1:3060",
    systemdUnit: "hybrid-app.service",
    command: ["bun", "run", "start"],
  },
  {
    id: "passive-app",
    name: "Passive App",
    description: "No systemd unit or command",
    category: "dev",
    optional: true,
    port: 8081,
    probeUrl: "http://127.0.0.1:8081",
  },
];

describe("chat-tools/system-tools", () => {
  test("get_system_performance returns CPU, memory, swap, GPU, disks, and OS metadata from systemProbe", async () => {
    const probeCalls: Array<{ includeHostname?: boolean; enableGpu?: boolean }> = [];
    const [getSystemPerformance] = createSystemTools({
      systemProbe: makeFixtureProbe(probeCalls),
      osInfo: {
        type: () => "Linux",
        platform: () => "linux",
        release: () => "6.14.2-arch1-1",
        arch: () => "x64",
        hostname: () => "fallback-host",
        uptime: () => 999,
        loadavg: () => [0.1, 0.2, 0.3],
      },
    });

    const result = (await getSystemPerformance.execute({}, "operator")) as Record<string, unknown>;
    expect(probeCalls).toEqual([{ includeHostname: true, enableGpu: true }]);
    expect(result.demo).toBe(false);
    expect(result.os).toMatchObject({
      type: "Linux",
      platform: "linux",
      release: "6.14.2-arch1-1",
      arch: "x64",
      hostname: "flux-node",
      uptimeSec: 3 * 86_400 + 4 * 3_600 + 15 * 60,
      uptimeFormatted: "3d 4h 15m",
      loadAvg: [1.25, 0.95, 0.8],
    });
    expect(result.cpu).toMatchObject({
      usagePercent: 31.4,
      coreCount: 4,
      cores: [25.2, 37.6, 28, 34.8],
      model: "AMD Ryzen AI Max+ 395",
      temperatureC: 58.5,
      loadAvg: [1.25, 0.95, 0.8],
    });
    expect(result.memory).toMatchObject({
      usedGb: 42,
      totalGb: 128,
      freeGb: 60,
      cachedGb: 26,
      usedPercent: 32.8,
      swapUsedGb: 2,
      swapTotalGb: 16,
      swapUsedPercent: 12.5,
    });
    expect(result.gpus).toEqual([
      {
        index: 0,
        name: "NVIDIA GeForce RTX 5090",
        vendor: "nvidia",
        utilizationPercent: 48.2,
        vramUsedMb: 12 * 1024,
        vramTotalMb: 32 * 1024,
        vramUsedGb: 12,
        vramTotalGb: 32,
        vramUsedPercent: 37.5,
        temperatureC: 61,
        powerWatts: 210,
        powerLimitWatts: 575,
        fanPercent: 35,
      },
    ]);
    expect(result.disks).toEqual([
      {
        mount: "Samsung-NVMe (/dev/nvme0n1)",
        device: "/dev/nvme0n1",
        fsType: "NVMe",
        usedGb: 850,
        totalGb: 2000,
        availableGb: 1150,
        usedPercent: 42.5,
        iops: 185,
        readMbPerSec: 24,
        writeMbPerSec: 12,
      },
    ]);
  });

  test("get_system_performance in demo mode returns lab-node-01 telemetry without exposing local OS hostname", async () => {
    const [getSystemPerformance] = createSystemTools({
      demo: true,
      osInfo: {
        type: () => "ShouldNotUse",
        platform: () => "darwin",
        release: () => "secret-local-kernel",
        arch: () => "arm64",
        hostname: () => "secret-local-hostname",
        uptime: () => 1,
        loadavg: () => [9, 9, 9],
      },
    });

    const result = (await getSystemPerformance.execute({}, "operator")) as {
      demo: boolean;
      os: { hostname: string; release: string; type: string };
      cpu: { model?: string; coreCount: number };
      gpus: Array<{ name: string }>;
      disks: Array<{ mount: string }>;
    };

    expect(result.demo).toBe(true);
    expect(result.os.hostname).toBe("lab-node-01");
    expect(result.os.release).not.toContain("secret-local");
    expect(result.cpu.coreCount).toBe(8);
    expect(result.gpus.length).toBe(1);
    expect(result.disks.length).toBe(2);
  });

  test("get_top_processes strictly queries comm only (never args/cmdline/environ), parses multi-word comm, and clamps limit", async () => {
    const recordedArgs: (readonly string[])[] = [];
    const samplePs = [
      "    PID %CPU %MEM     RSS     ELAPSED COMMAND",
      " 487450 88.4  4.5 3357596       00:34 node-MainThread",
      " 295613 30.5 15.8 20713528  2-11:47:49 Web Content",
      " 464161 12.1  0.4  592236       01:03 bun",
    ].join("\n");

    const [, getTopProcesses] = createSystemTools({
      runPs: async (args) => {
        recordedArgs.push(args);
        return { ok: true, stdout: samplePs };
      },
    });

    const byCpu = (await getTopProcesses.execute(
      { sortBy: "cpu", limit: 2 },
      "operator",
    )) as {
      sortBy: string;
      limit: number;
      returned: number;
      processes: Array<{ pid: number; comm: string; cpuPercent: number; memoryPercent: number; rssMb: number; elapsed: string }>;
    };

    expect(recordedArgs[0]).toEqual([
      "-eo",
      "pid,pcpu,pmem,rss,etime,comm",
      "--sort=-pcpu",
    ]);
    // Guarantee ps never asks for args, cmd, command, cmdline, or environ
    const joinedFlags = recordedArgs[0]!.join(" ");
    expect(joinedFlags).not.toMatch(/\b(args|cmd|command|cmdline|environ)\b/);
    expect(byCpu.sortBy).toBe("cpu");
    expect(byCpu.limit).toBe(2);
    expect(byCpu.returned).toBe(2);
    expect(byCpu.processes).toEqual([
      {
        pid: 487450,
        comm: "node-MainThread",
        cpuPercent: 88.4,
        memoryPercent: 4.5,
        rssMb: 3278.9,
        elapsed: "00:34",
      },
      {
        pid: 295613,
        comm: "Web Content",
        cpuPercent: 30.5,
        memoryPercent: 15.8,
        rssMb: 20228.1,
        elapsed: "2-11:47:49",
      },
    ]);

    // Memory sort and limit clamping (out-of-range clamped to [1..25])
    const byMem = (await getTopProcesses.execute(
      { sortBy: "memory", limit: 999 },
      "operator",
    )) as { sortBy: string; limit: number; returned: number };
    expect(recordedArgs[1]).toEqual([
      "-eo",
      "pid,pcpu,pmem,rss,etime,comm",
      "--sort=-pmem",
    ]);
    expect(byMem.sortBy).toBe("memory");
    expect(byMem.limit).toBe(25);
    expect(byMem.returned).toBe(3);

    // Pure parser ignores malformed lines
    expect(parsePsOutput("not-a-pid 1.0 1.0 100 00:01 bad\n", 10)).toEqual([]);
  });

  test("get_top_processes in demo mode returns deterministic comm-only processes sorted by cpu or memory", async () => {
    let psSpawned = false;
    const [, getTopProcesses] = createSystemTools({
      demo: true,
      runPs: async () => {
        psSpawned = true;
        return { ok: true, stdout: "" };
      },
    });

    const cpuRes = (await getTopProcesses.execute(
      { sortBy: "cpu", limit: 3 },
      "operator",
    )) as {
      demo: boolean;
      processes: Array<{ pid: number; comm: string; cpuPercent: number; memoryPercent: number }>;
    };
    expect(psSpawned).toBe(false);
    expect(cpuRes.demo).toBe(true);
    expect(cpuRes.processes).toHaveLength(3);
    expect(cpuRes.processes[0]!.comm).toBe("comfyui");
    expect(cpuRes.processes[0]!.cpuPercent).toBeGreaterThanOrEqual(cpuRes.processes[1]!.cpuPercent);

    const memRes = (await getTopProcesses.execute(
      { sortBy: "memory", limit: 5 },
      "operator",
    )) as {
      processes: Array<{ memoryPercent: number }>;
    };
    expect(memRes.processes).toHaveLength(5);
    for (let i = 1; i < memRes.processes.length; i += 1) {
      expect(memRes.processes[i - 1]!.memoryPercent).toBeGreaterThanOrEqual(
        memRes.processes[i]!.memoryPercent,
      );
    }
  });
});

describe("chat-tools/services-tools", () => {
  test("list_services returns configured services with filtering, refresh forwarding, and Tailscale metadata", async () => {
    const refreshCalls: boolean[] = [];
    const resolver: ServicesResolver = {
      async resolve(opts) {
        refreshCalls.push(opts?.forceRefresh === true);
        return {
          tailscale: {
            available: true,
            magicDnsHost: "flux.example.ts.net",
          },
          services: [
            {
              id: "art-attack",
              name: "Art-Attack",
              description: "Studio UI",
              url: "https://flux.example.ts.net:3443",
              urlSource: "tailscale-serve",
              localUrl: "http://127.0.0.1:3006",
              ipUrl: "http://100.64.0.10:3006",
              tailscaleServeUrl: "https://flux.example.ts.net:3443",
              port: 3006,
              online: true,
              systemdUnit: "art-attack-ui.service",
              systemdState: "active",
              category: "service",
              optional: false,
              restartable: true,
            },
            {
              id: "node-dev",
              name: "Node Dev",
              description: "Local dev server",
              url: "http://flux.example.ts.net:3050",
              urlSource: "tailscale-direct",
              localUrl: "http://127.0.0.1:3050",
              ipUrl: "http://100.64.0.10:3050",
              port: 3050,
              online: false,
              category: "dev",
              optional: true,
              restartable: true,
            },
          ],
        };
      },
      invalidate() {},
    };

    const [listServices] = createServicesTools({
      servicesResolver: resolver,
    });

    const all = (await listServices.execute({ refresh: true }, "operator")) as {
      totalCount: number;
      onlineCount: number;
      offlineCount: number;
      tailscale: { available: boolean; magicDnsHost: string | null };
      services: Array<Record<string, unknown>>;
    };
    expect(refreshCalls).toEqual([true]);
    expect(all.totalCount).toBe(2);
    expect(all.onlineCount).toBe(1);
    expect(all.offlineCount).toBe(1);
    expect(all.tailscale).toEqual({
      available: true,
      magicDnsHost: "flux.example.ts.net",
    });
    expect(all.services[0]).toMatchObject({
      id: "art-attack",
      name: "Art-Attack",
      online: true,
      port: 3006,
      url: "https://flux.example.ts.net:3443",
      localUrl: "http://127.0.0.1:3006",
      ipUrl: "http://100.64.0.10:3006",
      tailscaleServeUrl: "https://flux.example.ts.net:3443",
      systemdUnit: "art-attack-ui.service",
      systemdState: "active",
      category: "service",
      optional: false,
      restartable: true,
    });

    const offlineOnly = (await listServices.execute(
      { status: "offline", query: "node" },
      "operator",
    )) as { returned: number; services: Array<{ id: string }> };
    expect(offlineOnly.returned).toBe(1);
    expect(offlineOnly.services[0]!.id).toBe("node-dev");
  });

  test("list_services supports demo mode cleanly", async () => {
    const [listServices] = createServicesTools({ demo: true });
    const res = (await listServices.execute({ status: "online" }, "operator")) as {
      demo: boolean;
      tailscale: { available: boolean; magicDnsHost: string | null };
      services: Array<{ id: string; online: boolean }>;
    };
    expect(res.demo).toBe(true);
    expect(res.tailscale.available).toBe(true);
    expect(res.tailscale.magicDnsHost).toBe("lab-node-01.example.ts.net");
    expect(res.services.length).toBeGreaterThan(0);
    expect(res.services.every((s) => s.online)).toBe(true);
  });

  test("control_service enforces allowlist, blocks basho.service, supports start/stop/restart + command fallback, and invalidates cache", async () => {
    const systemdCalls: Array<{ unit: string; action: ServiceLifecycleAction }> = [];
    const procCalls: Array<{ id: string; action: ServiceLifecycleAction }> = [];
    let invalidations = 0;

    const resolver: ServicesResolver = {
      async resolve() {
        return { services: [] as ServiceEntry[], tailscale: { available: false, magicDnsHost: null } };
      },
      invalidate() {
        invalidations += 1;
      },
    };

    const procCtrl: ProcessServiceController = {
      isRunning: () => false,
      async control(spec, action) {
        procCalls.push({ id: spec.id, action });
        return { ok: true, id: spec.id, pid: 7777 };
      },
      async stopAll() {},
    };

    const [, controlService] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      servicesResolver: resolver,
      controlSystemdUnit: async (unit, action): Promise<RestartUnitResult> => {
        systemdCalls.push({ unit, action });
        if (unit === "hybrid-app.service") {
          return { ok: false, code: "unavailable", error: "systemctl is unavailable on this host." };
        }
        return { ok: true, unit };
      },
      processController: procCtrl,
    });

    // 1. basho.service is ALWAYS refused before calling systemctl
    for (const action of ["start", "stop", "restart"] as const) {
      const selfRes = (await controlService.execute(
        { id: "basho", action },
        "operator",
      )) as { ok: boolean; id: string; message: string };
      expect(selfRes.ok).toBe(false);
      expect(selfRes.message).toContain("Controlling Basho itself is not permitted");
    }
    expect(systemdCalls).toHaveLength(0);

    // 2. Invalid ID / unknown service / non-controllable service refused
    const badId = (await controlService.execute(
      { id: "../etc/passwd", action: "restart" },
      "operator",
    )) as { ok: boolean; message: string };
    expect(badId.ok).toBe(false);
    expect(badId.message).toContain("Invalid service identifier");

    const unknown = (await controlService.execute(
      { id: "sshd", action: "stop" },
      "operator",
    )) as { ok: boolean; message: string };
    expect(unknown.ok).toBe(false);
    expect(unknown.message).toContain("Unknown service");

    const passive = (await controlService.execute(
      { id: "passive-app", action: "restart" },
      "operator",
    )) as { ok: boolean; message: string };
    expect(passive.ok).toBe(false);
    expect(passive.message).toContain("no systemd unit or command");

    // 3. Valid systemd service start, stop, restart + cache invalidation
    for (const action of ["start", "stop", "restart"] as const) {
      const okRes = (await controlService.execute(
        { id: "art-attack", action },
        "operator",
      )) as { ok: boolean; id: string; name: string; action: string; message: string };
      expect(okRes.ok).toBe(true);
      expect(okRes.id).toBe("art-attack");
      expect(okRes.name).toBe("Art-Attack");
      expect(okRes.action).toBe(action);
      expect(okRes.message).toContain("Art-Attack");
    }
    expect(systemdCalls).toEqual([
      { unit: "art-attack-ui.service", action: "start" },
      { unit: "art-attack-ui.service", action: "stop" },
      { unit: "art-attack-ui.service", action: "restart" },
    ]);
    expect(invalidations).toBe(3);

    // 4. Direct command service uses processController and invalidates cache
    const directRes = (await controlService.execute(
      { id: "node-dev", action: "start" },
      "operator",
    )) as { ok: boolean; id: string; name: string };
    expect(directRes.ok).toBe(true);
    expect(directRes.id).toBe("node-dev");
    expect(invalidations).toBe(4);

    // 5. Hybrid service falls back to processController when systemd is unavailable
    const hybridRes = (await controlService.execute(
      { id: "hybrid-app", action: "restart" },
      "operator",
    )) as { ok: boolean; id: string };
    expect(hybridRes.ok).toBe(true);
    expect(procCalls).toEqual([
      { id: "node-dev", action: "start" },
      { id: "hybrid-app", action: "restart" },
    ]);
    expect(invalidations).toBe(5);
  });

  test("control_service handles demo mode cleanly and still refuses basho.service", async () => {
    let realControlCalls = 0;
    const [, controlService] = createServicesTools({
      demo: true,
      controlSystemdUnit: async (unit) => {
        realControlCalls += 1;
        return { ok: true, unit };
      },
    });

    const okDemo = (await controlService.execute(
      { id: "comfyui", action: "restart" },
      "operator",
    )) as { ok: boolean; demo?: boolean; message: string };
    expect(okDemo.ok).toBe(true);
    expect(okDemo.demo).toBe(true);
    expect(okDemo.message).toContain("Demo mode: simulated restart");

    const selfDemo = (await controlService.execute(
      { id: "basho", action: "stop" },
      "operator",
    )) as { ok: boolean; message: string };
    expect(selfDemo.ok).toBe(false);
    expect(selfDemo.message).toContain("Controlling Basho itself is not permitted");

    const nonSystemdDemo = (await controlService.execute(
      { id: "docs-dev", action: "start" },
      "operator",
    )) as { ok: boolean; message: string };
    expect(nonSystemdDemo.ok).toBe(false);
    expect(realControlCalls).toBe(0);
  });

  test("get_service_logs validates allowlist, bounds journalctl to 16 KiB, redacts secrets, and supports demo mode", async () => {
    const journalCalls: (readonly string[])[] = [];
    const [, , getServiceLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      redactError: (msg) => msg.replaceAll("super-secret-token-xyz", "[redacted]"),
      runJournalctl: async (args) => {
        journalCalls.push(args);
        return {
          ok: true,
          stdout: [
            "2026-12-28T22:00:01+0000 flux art-attack[101]: Boot complete",
            "2026-12-28T22:00:02+0000 flux art-attack[101]: Auth header Bearer tok_live_secret123",
            "2026-12-28T22:00:03+0000 flux art-attack[101]: Config value super-secret-token-xyz",
          ].join("\n"),
        };
      },
    });

    // Reject unknown, invalid ID, and non-systemd services before invoking journalctl
    const unknown = (await getServiceLogs.execute({ id: "sshd" }, "operator")) as { ok: boolean; error: string };
    expect(unknown.ok).toBe(false);
    const badId = (await getServiceLogs.execute({ id: "bad;id" }, "operator")) as { ok: boolean; error: string };
    expect(badId.ok).toBe(false);
    const noUnit = (await getServiceLogs.execute({ id: "node-dev" }, "operator")) as { ok: boolean; error: string };
    expect(noUnit.ok).toBe(false);
    expect(journalCalls).toHaveLength(0);

    // Valid service invokes bounded journalctl --user and redacts both custom and Bearer secrets
    const res = (await getServiceLogs.execute(
      { id: "art-attack", lines: 250 },
      "operator",
    )) as {
      ok: boolean;
      unit: string;
      requestedLines: number;
      lineCount: number;
      truncated: boolean;
      lines: string[];
    };
    expect(res.ok).toBe(true);
    expect(res.unit).toBe("art-attack-ui.service");
    expect(res.requestedLines).toBe(100); // clamped to 100
    expect(journalCalls[0]).toEqual([
      "--user",
      "-u",
      "art-attack-ui.service",
      "-n",
      "100",
      "--reverse",
      "--no-pager",
      "--output=short-iso",
    ]);
    const joined = res.lines.join("\n");
    expect(joined).toContain("Boot complete");
    expect(joined).not.toContain("tok_live_secret123");
    expect(joined).not.toContain("super-secret-token-xyz");
    expect(joined).toContain("[redacted]");
    // Chronological order restored after reversing journalctl --reverse output
    expect(res.lines[0]).toContain("Config value");
    expect(res.lines[res.lines.length - 1]).toContain("Boot complete");

    // Output exceeding 16 KiB is cleanly capped and flagged truncated
    const [, , getHugeLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      runJournalctl: async () => ({
        ok: true,
        stdout: `${"A".repeat(120)}\n`.repeat(300),
      }),
    });
    const capped = (await getHugeLogs.execute({ id: "art-attack" }, "operator")) as {
      ok: boolean;
      truncated: boolean;
      lines: string[];
    };
    expect(capped.ok).toBe(true);
    expect(capped.truncated).toBe(true);
    expect(Buffer.byteLength(capped.lines.join("\n"), "utf8")).toBeLessThanOrEqual(16 * 1024);
    expect(capped.lines.every((line) => line.length === 120)).toBe(true);

    // Demo mode returns synthetic logs without running journalctl
    let demoRanJournal = false;
    const [, , getDemoLogs] = createServicesTools({
      demo: true,
      runJournalctl: async () => {
        demoRanJournal = true;
        return { ok: true, stdout: "" };
      },
    });
    const demoLogs = (await getDemoLogs.execute(
      { id: "comfyui", lines: 3 },
      "operator",
    )) as { ok: boolean; demo: boolean; unit: string; lines: string[] };
    expect(demoRanJournal).toBe(false);
    expect(demoLogs.ok).toBe(true);
    expect(demoLogs.demo).toBe(true);
    expect(demoLogs.unit).toBe("comfyui.service");
    expect(demoLogs.lines).toHaveLength(3);
  });

  test("F1 regression: get_service_logs uses --reverse, drops severed trailing line on truncation, and restores chronological order", async () => {
    // 1. Bounded truncation inside get_service_logs drops severed oldest line and keeps newest lines in chronological order
    const newestLines: string[] = [];
    for (let i = 200; i >= 1; i -= 1) {
      newestLines.push(
        `2026-12-28T22:${String(Math.floor(i / 60)).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}+0000 flux art-attack[101]: entry-${String(i).padStart(3, "0")} ${"x".repeat(120)}`,
      );
    }
    const [, , getServiceLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      runJournalctl: async (args) => {
        expect(args).toContain("--reverse");
        return {
          ok: true,
          stdout: `${newestLines.join("\n")}\n`,
        };
      },
    });

    const boundedRes = await getServiceLogs.execute({ id: "art-attack", lines: 100 }, "operator");
    expect(boundedRes.ok).toBe(true);
    if (!boundedRes.ok) throw new Error("expected ok");
    expect(boundedRes.truncated).toBe(true);
    expect(boundedRes.lines.length).toBeGreaterThan(10);
    // Newest entry (entry-200) must be preserved and placed LAST (chronological order)
    expect(boundedRes.lines[boundedRes.lines.length - 1]).toContain("entry-200");
    // Oldest surviving entry must precede the newest entry chronologically
    expect(boundedRes.lines[0]).not.toContain("entry-200");
    // Every surviving line must be complete (never severed mid-payload)
    expect(boundedRes.lines.every((line) => line.endsWith("x".repeat(120)))).toBe(true);

    // 2. When runJournalctl itself reports outcome.truncated with an unterminated trailing line, drop that partial line
    const [, , getStreamTruncatedLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      runJournalctl: async () => ({
        ok: true,
        truncated: true,
        stdout: [
          "2026-12-28T22:03:00+0000 flux art-attack[101]: newest",
          "2026-12-28T22:02:00+0000 flux art-attack[101]: middle",
          "2026-12-28T22:01:00+0000 flux art-attack[101]: partial_severed_tok",
        ].join("\n"),
      }),
    });

    const streamRes = await getStreamTruncatedLogs.execute({ id: "art-attack" }, "operator");
    expect(streamRes.ok).toBe(true);
    if (!streamRes.ok) throw new Error("expected ok");
    expect(streamRes.truncated).toBe(true);
    expect(streamRes.lines).toEqual([
      "2026-12-28T22:02:00+0000 flux art-attack[101]: middle",
      "2026-12-28T22:03:00+0000 flux art-attack[101]: newest",
    ]);
  });

  test("F2 regression: get_service_logs redacts secrets BEFORE 16 KiB stdout truncation and BEFORE 180-char stderr slicing", async () => {
    // 1. Stdout: custom secret straddling the 16 KiB boundary must be redacted before truncateUtf8
    const straddlingSecret = "BOUNDARY_SECRET_TOKEN_ALPHA_OMEGA_9876543210";
    const fillerLine = `2026-12-28T22:05:00+0000 flux art-attack[101]: ${"z".repeat(100)}\n`;
    const repeatCount = Math.floor((16 * 1024 - 80) / Buffer.byteLength(fillerLine, "utf8"));
    const prefix = fillerLine.repeat(repeatCount);
    const straddleLine = `2026-12-28T22:01:00+0000 flux art-attack[101]: prefix ${straddlingSecret} suffix\n`;
    expect(Buffer.byteLength(prefix, "utf8")).toBeLessThan(16 * 1024);
    expect(Buffer.byteLength(prefix + straddleLine, "utf8")).toBeGreaterThan(16 * 1024);

    const [, , getStdoutBoundaryLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      redactError: (msg) => msg.replaceAll(straddlingSecret, "[redacted]"),
      runJournalctl: async () => ({
        ok: true,
        stdout: `${prefix}${straddleLine}2026-12-28T22:00:00+0000 flux art-attack[101]: older\n`,
      }),
    });

    const outRes = await getStdoutBoundaryLogs.execute({ id: "art-attack" }, "operator");
    expect(outRes.ok).toBe(true);
    if (!outRes.ok) throw new Error("expected ok");
    const outJoined = outRes.lines.join("\n");
    expect(outJoined).not.toContain("BOUNDARY_SECRET");
    expect(outJoined).not.toContain("ALPHA_OMEGA");

    // 2. Stderr: secret straddling the 180-char slice boundary must be redacted BEFORE .slice(0, 180)
    const stderrSecret = "STDERR_SECRET_ACROSS_180_BOUNDARY_XYZ999";
    const stderrPadding = "e".repeat(165);
    const [, , getStderrBoundaryLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      redactError: (msg) => msg.replaceAll(stderrSecret, "[redacted]"),
      runJournalctl: async () => ({
        ok: false,
        stdout: "",
        stderr: `${stderrPadding} ${stderrSecret} trailing`,
      }),
    });

    const errRes = await getStderrBoundaryLogs.execute({ id: "art-attack" }, "operator");
    expect(errRes.ok).toBe(false);
    if (errRes.ok) throw new Error("expected failure");
    expect(errRes.error).not.toContain("STDERR_SECRET");
    expect(errRes.error).toContain("[redacted]");
  });

  test("F3 regression: get_service_logs scrubs third-party secrets (URIs, cookies, KV/query params, token prefixes, PEM blocks)", async () => {
    const rawLogs = [
      "2026-12-28T22:10:09+0000 flux svc[1]: Connected postgres://admin:dbPass99@db.local:5432/prod",
      "2026-12-28T22:10:08+0000 flux svc[1]: Redis redis://:redisSecret88@127.0.0.1:6379/0",
      "2026-12-28T22:10:07+0000 flux svc[1]: Set-Cookie: sid=super_session_cookie_123; HttpOnly; Secure",
      "2026-12-28T22:10:06+0000 flux svc[1]: Cookie: auth_cookie=cookie_val_456; prefs=dark",
      '2026-12-28T22:10:05+0000 flux svc[1]: {"Set-Cookie": "json_sid=secret777", "status": 200}',
      "2026-12-28T22:10:04+0000 flux svc[1]: GET /hook?api_key=queryKey123&access_token=accTok456&page=1",
      '2026-12-28T22:10:03+0000 flux svc[1]: {"password": "myPassword!", "client_secret": "cliSec789", "refresh_token": "refTok321"}',
      "2026-12-28T22:10:03+0000 flux svc[1]: env passwd=passVal11 secret=secVal22 token=tokVal33 apikey=apiVal44 private_key=privVal55",
      "2026-12-28T22:10:02+0000 flux svc[1]: Keys sk-proj-abcdefghijklmnop1234 ghp_1234567890abcdefghij gho_abcdefghij1234567890 github_pat_11ABC_1234567890 tskey-auth-k1234567890-abcdef AIzaSyB1234567890abcdef123456 xoxb-1234567890-abcdefghij",
      "2026-12-28T22:10:01+0000 flux svc[1]: -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAs3cr3tK3yM4t3r14l\n-----END RSA PRIVATE KEY-----",
      "2026-12-28T22:10:00+0000 flux svc[1]: -----END EC PRIVATE KEY-----",
      "2026-12-28T22:10:00+0000 flux svc[1]: MHcCAQEEIReversedPemSecretBody999",
      "2026-12-28T22:10:00+0000 flux svc[1]: -----BEGIN EC PRIVATE KEY-----",
      "2026-12-28T22:10:00+0000 flux svc[1]: Normal line on /dev/nvme0n1 disk-0 ready",
    ].join("\n");

    const [, , getServiceLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      runJournalctl: async () => ({
        ok: true,
        stdout: `${rawLogs}\n`,
      }),
    });

    const res = await getServiceLogs.execute({ id: "art-attack" }, "operator");
    expect(res.ok).toBe(true);
    if (!res.ok) throw new Error("expected ok");
    const joined = res.lines.join("\n");

    for (const leaked of [
      "dbPass99",
      "redisSecret88",
      "super_session_cookie_123",
      "cookie_val_456",
      "secret777",
      "queryKey123",
      "accTok456",
      "myPassword!",
      "cliSec789",
      "refTok321",
      "passVal11",
      "secVal22",
      "tokVal33",
      "apiVal44",
      "privVal55",
      "sk-proj-abcdefghijklmnop1234",
      "ghp_1234567890abcdefghij",
      "gho_abcdefghij1234567890",
      "github_pat_11ABC_1234567890",
      "tskey-auth-k1234567890-abcdef",
      "AIzaSyB1234567890abcdef123456",
      "xoxb-1234567890-abcdefghij",
      "MIIEpAIBAAKCAQEAs3cr3tK3yM4t3r14l",
      "MHcCAQEEIReversedPemSecretBody999",
    ]) {
      expect(joined).not.toContain(leaked);
    }

    // Non-secret structure remains intact
    expect(joined).toContain("postgres://[redacted]@db.local:5432/prod");
    expect(joined).toContain("redis://[redacted]@127.0.0.1:6379/0");
    expect(joined).toContain('"status": 200');
    expect(joined).toContain("&page=1");
    expect(joined).toContain("Normal line on /dev/nvme0n1 disk-0 ready");
  });

  test("R2-F1 regression: scrubs prefixed/camelCase/env keys, quotes containing opposite quotes/escapes, and JSON array cookies", async () => {
    const rawLogs = [
      '2026-12-28T22:11:06+0000 flux svc[1]: DB_PASSWORD=dbPassEnv1 JWT_SECRET=jwtSecEnv2 AUTH_TOKEN=authTokEnv3 OPENAI_API_KEY=oaiKeyEnv4',
      '2026-12-28T22:11:05+0000 flux svc[1]: {"db_password":"jsonDbPass5","password":"don\'t-leak-me","client_secret":"say \\"quoted\\" sec6"}',
      "2026-12-28T22:11:04+0000 flux svc[1]: single='ok' DB_PASSWORD='has \"double\" quotes7' myApiKey=camelKey8 mySecret=camelSec9",
      "2026-12-28T22:11:03+0000 flux svc[1]: GET /cb?oauth_token=oauthTok10&state=safe_state",
      '2026-12-28T22:11:02+0000 flux svc[1]: {"Set-Cookie":["sid=secret123; HttpOnly","csrf=abc999"],"Cookie":["c1=cookieSecret11"],"status":200}',
      '2026-12-28T22:11:01+0000 flux svc[1]: {"token_count":42,"password_hash_rounds":12}',
    ].join("\n");

    const [, , getServiceLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      runJournalctl: async () => ({
        ok: true,
        stdout: `${rawLogs}\n`,
      }),
    });

    const res = await getServiceLogs.execute({ id: "art-attack" }, "operator");
    expect(res.ok).toBe(true);
    if (!res.ok) throw new Error("expected ok");
    const joined = res.lines.join("\n");

    for (const leaked of [
      "dbPassEnv1",
      "jwtSecEnv2",
      "authTokEnv3",
      "oaiKeyEnv4",
      "jsonDbPass5",
      "don't-leak-me",
      "sec6",
      "quotes7",
      "camelKey8",
      "camelSec9",
      "oauthTok10",
      "secret123",
      "abc999",
      "cookieSecret11",
    ]) {
      expect(joined).not.toContain(leaked);
    }

    expect(joined).toContain('{"Set-Cookie":["[redacted]"],"Cookie":["[redacted]"],"status":200}');
    expect(joined).toContain("&state=safe_state");
    expect(joined).toContain('"token_count":42');
    expect(joined).toContain('"password_hash_rounds":12');
  });

  test("R2-F2 regression: chronological PEM scrubbing handles complete, trailing unclosed, leading truncated, and combined blocks, plus 16 KiB front-drop", async () => {
    // 1. Newer unclosed PEM block following an older complete PEM block:
    //    zero key bytes leak and earliest + intervening safe logs survive!
    const combinedReverseLogs = [
      "2026-12-28T22:20:06+0000 flux svc[1]: NEWER_UNCLOSED_KEY_BODY_LINE_2",
      "2026-12-28T22:20:06+0000 flux svc[1]: NEWER_UNCLOSED_KEY_BODY_LINE_1",
      "2026-12-28T22:20:06+0000 flux svc[1]: -----BEGIN PRIVATE KEY-----",
      "2026-12-28T22:20:05+0000 flux svc[1]: intervening safe log message",
      "2026-12-28T22:20:04+0000 flux svc[1]: -----END PRIVATE KEY-----",
      "2026-12-28T22:20:04+0000 flux svc[1]: OLDER_COMPLETE_KEY_BODY",
      "2026-12-28T22:20:04+0000 flux svc[1]: -----BEGIN PRIVATE KEY-----",
      "2026-12-28T22:20:03+0000 flux svc[1]: earliest safe log message",
    ].join("\n");

    const [, , getCombinedLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      runJournalctl: async () => ({
        ok: true,
        stdout: `${combinedReverseLogs}\n`,
      }),
    });

    const combinedRes = await getCombinedLogs.execute({ id: "art-attack" }, "operator");
    expect(combinedRes.ok).toBe(true);
    if (!combinedRes.ok) throw new Error("expected ok");
    const combinedJoined = combinedRes.lines.join("\n");
    expect(combinedJoined).not.toContain("OLDER_COMPLETE_KEY_BODY");
    expect(combinedJoined).not.toContain("NEWER_UNCLOSED_KEY_BODY_LINE_1");
    expect(combinedJoined).not.toContain("NEWER_UNCLOSED_KEY_BODY_LINE_2");
    expect(combinedJoined).toContain("earliest safe log message");
    expect(combinedJoined).toContain("intervening safe log message");
    expect(combinedJoined).toContain("[redacted-private-key]");
    expect(combinedRes.lines[0]).toContain("earliest safe log message");

    // 2. Leading truncated PEM block (oldest BEGIN dropped before window, ending with END):
    //    leading key body is scrubbed while newer safe logs survive!
    const leadingTruncatedReverseLogs = [
      "2026-12-28T22:21:05+0000 flux svc[1]: newest safe log after leading key",
      "2026-12-28T22:21:04+0000 flux svc[1]: -----END RSA PRIVATE KEY-----",
      "2026-12-28T22:21:04+0000 flux svc[1]: TRUNCATED_LEADING_KEY_BODY_SECRET",
    ].join("\n");

    const [, , getLeadingLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      runJournalctl: async () => ({
        ok: true,
        stdout: `${leadingTruncatedReverseLogs}\n`,
      }),
    });

    const leadingRes = await getLeadingLogs.execute({ id: "art-attack" }, "operator");
    expect(leadingRes.ok).toBe(true);
    if (!leadingRes.ok) throw new Error("expected ok");
    const leadingJoined = leadingRes.lines.join("\n");
    expect(leadingJoined).not.toContain("TRUNCATED_LEADING_KEY_BODY_SECRET");
    expect(leadingJoined).toContain("[redacted-private-key]");
    expect(leadingJoined).toContain("newest safe log after leading key");

    // 3. Multi-line short-iso entry stays intact when reversing, and 16 KiB front-drop keeps newest lines intact
    const paddedReverse: string[] = [
      "2026-12-28T22:30:59+0000 flux svc[1]: BRAND_NEW_LINE_KEPT",
      "2026-12-28T22:30:58+0000 flux svc[1]: -----BEGIN EC PRIVATE KEY-----\nMULTILINE_INLINE_SECRET_BODY\n-----END EC PRIVATE KEY-----",
    ];
    for (let i = 200; i >= 1; i -= 1) {
      paddedReverse.push(
        `2026-12-28T22:25:${String(i % 60).padStart(2, "0")}+0000 flux svc[1]: old-${String(i).padStart(3, "0")} ${"p".repeat(120)}`,
      );
    }

    const [, , getFrontDropLogs] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      runJournalctl: async () => ({
        ok: true,
        stdout: `${paddedReverse.join("\n")}\n`,
      }),
    });

    const frontDropRes = await getFrontDropLogs.execute({ id: "art-attack" }, "operator");
    expect(frontDropRes.ok).toBe(true);
    if (!frontDropRes.ok) throw new Error("expected ok");
    expect(frontDropRes.truncated).toBe(true);
    expect(Buffer.byteLength(frontDropRes.lines.join("\n"), "utf8")).toBeLessThanOrEqual(16 * 1024);
    expect(frontDropRes.lines[frontDropRes.lines.length - 1]).toContain("BRAND_NEW_LINE_KEPT");
    expect(frontDropRes.lines.join("\n")).not.toContain("MULTILINE_INLINE_SECRET_BODY");
    expect(frontDropRes.lines.join("\n")).toContain("[redacted-private-key]");
    // Oldest entries (old-001) were dropped from the front
    expect(frontDropRes.lines.join("\n")).not.toContain("old-001");
  });

  test("control_service prevents concurrent duplicate actions on the same service ID", async () => {
    let started!: () => void;
    let release!: () => void;
    const actionStarted = new Promise<void>((resolve) => {
      started = resolve;
    });
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });

    const [, controlService] = createServicesTools({
      getServiceConfigs: () => FIXTURE_CONFIGS,
      controlSystemdUnit: async (unit) => {
        started();
        await gate;
        return { ok: true, unit };
      },
    });

    try {
      const firstPromise = controlService.execute(
        { id: "art-attack", action: "restart" },
        "operator",
      );
      await actionStarted;

      const duplicate = await controlService.execute(
        { id: "art-attack", action: "restart" },
        "operator",
      );
      expect(duplicate.ok).toBe(false);
      expect(duplicate.message).toContain("already in progress");

      release();
      const first = await firstPromise;
      expect(first.ok).toBe(true);
    } finally {
      release();
    }
  });
});

describe("chat-tools/network-tools", () => {
  test("get_tailscale_network returns Serve mappings, sanitized peers (max 50, zero keys), interfaces, and UFW/socket posture", async () => {
    const runtime = createDemoSecurityRuntime();
    try {
      const inspectCalls: boolean[] = [];
      const inspector: TailscaleInspector = {
        async inspect(opts) {
          inspectCalls.push(opts?.forceRefresh === true);
          return {
            available: true,
            magicDnsHost: "flux.example.ts.net",
            tailscaleIpv4: "100.64.10.5",
            byTargetPort: new Map([
              [
                6969,
                {
                  url: "https://flux.example.ts.net:6970",
                  kind: "https-proxy",
                  externalPort: 6970,
                },
              ],
              [
                3006,
                {
                  url: "https://flux.example.ts.net:3443",
                  kind: "https-proxy",
                  externalPort: 3443,
                },
              ],
            ]),
          };
        },
        invalidate() {},
      };

      // Build 55 synthetic peers with secret keys that MUST NOT leak
      const peerMap: Record<string, unknown> = {};
      for (let i = 1; i <= 55; i += 1) {
        peerMap[`nodekey:secret-node-key-${i}`] = {
          HostName: `peer-${String(i).padStart(2, "0")}`,
          DNSName: `peer-${String(i).padStart(2, "0")}.example.ts.net.`,
          TailscaleIPs: [`100.64.1.${i}`],
          Online: i <= 10,
          OS: i % 2 === 0 ? "macOS" : "linux",
          ExitNode: i === 1,
          PublicKey: `nodekey:public-secret-${i}`,
          AuthKey: `tskey-auth-secret-${i}`,
          MachineKey: `mkey:secret-${i}`,
          CurAddr: `198.51.100.${i}:41641`,
        };
      }

      const [getTailscaleNetwork] = createNetworkTools(runtime, {
        tailscaleInspector: inspector,
        runTailscaleStatus: async () => ({
          ok: true,
          stdout: JSON.stringify({
            BackendState: "Running",
            Peer: peerMap,
          }),
        }),
        getNetworkInterfaces: () => ({
          lo: [
            {
              address: "127.0.0.1",
              netmask: "255.0.0.0",
              family: "IPv4",
              mac: "00:00:00:00:00:00",
              internal: true,
              cidr: "127.0.0.1/8",
            },
          ],
          eth0: [
            {
              address: "192.0.2.12",
              netmask: "255.255.255.0",
              family: "IPv4",
              mac: "aa:bb:cc:dd:ee:ff",
              internal: false,
              cidr: "192.0.2.12/24",
            },
          ],
        }),
      });

      const res = await getTailscaleNetwork.execute(
        { refresh: true },
        "operator",
      );

      expect(inspectCalls).toEqual([true]);
      expect(res.demo).toBe(false);
      expect(res.tailscale.available).toBe(true);
      expect(res.tailscale.magicDnsHost).toBe("flux.example.ts.net");
      expect(res.tailscale.tailscaleIpv4).toBe("100.64.10.5");
      // Sorted ascending by targetPort
      expect(res.tailscale.serveMappings).toEqual([
        {
          targetPort: 3006,
          url: "https://flux.example.ts.net:3443",
          kind: "https-proxy",
          externalPort: 3443,
        },
        {
          targetPort: 6969,
          url: "https://flux.example.ts.net:6970",
          kind: "https-proxy",
          externalPort: 6970,
        },
      ]);

      // Peers capped at 50, online sorted first, zero sensitive fields exposed
      expect(res.tailscale.peerCount).toBe(55);
      expect(res.tailscale.peersTruncated).toBe(true);
      expect(res.tailscale.peers).toHaveLength(50);
      expect(res.tailscale.peers[0]).toEqual({
        hostName: "peer-01",
        dnsName: "peer-01.example.ts.net",
        tailscaleIps: ["100.64.1.1"],
        online: true,
        os: "linux",
        exitNode: true,
      });

      const serialized = JSON.stringify(res);
      expect(serialized).not.toContain("nodekey:");
      expect(serialized).not.toContain("tskey-auth");
      expect(serialized).not.toContain("mkey:");
      expect(serialized).not.toContain("aa:bb:cc:dd:ee:ff");
      expect(serialized).not.toContain("CurAddr");

      // Interfaces contain strictly name, family, address, internal
      expect(res.interfaces).toEqual([
        { name: "eth0", family: "IPv4", address: "192.0.2.12", internal: false },
        { name: "lo", family: "IPv4", address: "127.0.0.1", internal: true },
      ]);

      // UFW summary and listening socket count from latestScan
      expect(res.firewall.status).toBe("pass");
      expect("active" in res.firewall ? res.firewall.active : undefined).toBe(true);
      expect("defaultInput" in res.firewall ? res.firewall.defaultInput : undefined).toBe("deny");
      expect(res.listeningSockets.total).toBe(5);
      expect(res.listeningSockets.unexpected).toBe(2);
      expect(res.listeningSockets.byReachability.exposed_lan).toBe(1);

      // Pure helpers handle invalid/stopped inputs cleanly
      expect(parseTailscalePeersJson(JSON.stringify({ BackendState: "Stopped", Peer: peerMap }))).toEqual({
        peers: [],
        totalCount: 0,
        truncated: false,
      });
      expect(summarizeNetworkInterfaces({})).toEqual([]);
    } finally {
      await runtime.stop();
    }
  });

  test("get_tailscale_network in demo mode returns deterministic lab-node-01 data", async () => {
    const runtime = createDemoSecurityRuntime();
    try {
      const [getTailscaleNetwork] = createNetworkTools(runtime, { demo: true });
      const res = (await getTailscaleNetwork.execute({}, "operator")) as {
        demo: boolean;
        hostLabel: string;
        tailscale: {
          available: boolean;
          magicDnsHost: string;
          serveMappings: Array<{ targetPort: number }>;
          peers: Array<{ hostName: string }>;
        };
        interfaces: Array<{ name: string }>;
        firewall: { status: string };
        listeningSockets: { total: number };
      };
      expect(res.demo).toBe(true);
      expect(res.hostLabel).toBe("lab-node-01");
      expect(res.tailscale.available).toBe(true);
      expect(res.tailscale.magicDnsHost).toBe("lab-node-01.example.ts.net");
      expect(res.tailscale.serveMappings.length).toBe(2);
      expect(res.tailscale.peers.length).toBe(3);
      expect(res.interfaces.some((i) => i.name === "tailscale0")).toBe(true);
      expect(res.firewall.status).toBe("pass");
      expect(res.listeningSockets.total).toBe(5);
    } finally {
      await runtime.stop();
    }
  });

  test("get_tailscale_network degrades cleanly when Tailscale is unavailable", async () => {
    const runtime = createDemoSecurityRuntime();
    let statusCalled = false;
    try {
      const [getTailscaleNetwork] = createNetworkTools(runtime, {
        tailscaleInspector: {
          async inspect() {
            return {
              available: false,
              magicDnsHost: null,
              tailscaleIpv4: null,
              byTargetPort: new Map(),
            };
          },
          invalidate() {},
        },
        runTailscaleStatus: async () => {
          statusCalled = true;
          return { ok: true, stdout: "{}" };
        },
        getNetworkInterfaces: () => ({
          lo: [
            {
              address: "127.0.0.1",
              netmask: "255.0.0.0",
              family: "IPv4",
              mac: "00:00:00:00:00:00",
              internal: true,
              cidr: "127.0.0.1/8",
            },
          ],
        }),
      });

      const res = await getTailscaleNetwork.execute({}, "operator");
      expect(statusCalled).toBe(false);
      expect(res.tailscale).toEqual({
        available: false,
        magicDnsHost: null,
        tailscaleIpv4: null,
        serveMappings: [],
        peerCount: 0,
        peersTruncated: false,
        peers: [],
      });
      expect(res.interfaces).toEqual([
        { name: "lo", family: "IPv4", address: "127.0.0.1", internal: true },
      ]);
      expect(res.listeningSockets.total).toBe(5);
    } finally {
      await runtime.stop();
    }
  });
});

describe("Security Auditor agent registration, guardrails, and /api/chat integration", () => {
  test("createSecurityAuditorAgent works without deps, registers all 31 tools, sets maxToolSteps=12, and enforces toolAllowlistGuardrail", async () => {
    const runtime = createDemoSecurityRuntime();
    try {
      const agent = createSecurityAuditorAgent(runtime);
      const names = agent.tools.map((t) => t.name);
      expect(names).toEqual([
        "get_security_overview",
        "list_findings",
        "list_posture_checks",
        "list_exposure",
        "list_recent_events",
        "list_processes",
        "list_containment",
        "read_investigation_trail",
        "get_system_performance",
        "get_top_processes",
        "list_services",
        "control_service",
        "get_service_logs",
        "get_tailscale_network",
        "run_security_scan",
        "dismiss_alert",
        "send_test_alert",
        "create_containment_proposal",
        "approve_containment_proposal",
        "reject_containment_proposal",
        "rollback_containment_action",
        "get_security_settings",
        "update_security_settings",
        "get_audit_prompt",
        "update_audit_prompt",
        "reset_audit_prompt",
        "get_ai_settings",
        "set_ai_model_override",
        "update_ai_ladder",
        "set_model_disabled",
        "set_voice_override",
      ]);
      expect(agent.maxToolSteps).toBe(12);

      const prompt = typeof agent.systemPrompt === "function" ? await agent.systemPrompt("operator") : agent.systemPrompt;
      expect(prompt).toContain("UNTRUSTED");
      expect(prompt).toContain("control_service");
      expect(prompt).toContain("basho.service");

      const allowedVerdict = await runToolGuardrails(
        agent.guardrails?.tool ?? [],
        { name: "get_system_performance", phase: "before" },
        "operator",
      );
      expect(allowedVerdict.action).toBe("allow");

      const blockedVerdict = await runToolGuardrails(
        agent.guardrails?.tool ?? [],
        { name: "exec_shell_command", phase: "before" },
        "operator",
      );
      expect(blockedVerdict.action).toBe("block");
    } finally {
      await runtime.stop();
    }
  });

  test("POST /api/chat end-to-end in demo mode invokes all 6 new tools via createApp", async () => {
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

      const perfSse = await sendChatPrompt(app, authHeaders, "How are CPU, RAM, GPU, and disks performing?");
      expect(perfSse).toContain("get_system_performance");
      expect(perfSse).toContain("NVIDIA RTX 4080 Lab");
      expect(perfSse).toContain('"type":"done"');

      const topProcSse = await sendChatPrompt(app, authHeaders, "What are the top processes by memory?");
      expect(topProcSse).toContain("get_top_processes");
      expect(topProcSse).toContain("comfyui");
      expect(topProcSse).toContain('"type":"done"');

      const servicesSse = await sendChatPrompt(app, authHeaders, "List configured services");
      expect(servicesSse).toContain("list_services");
      expect(servicesSse).toContain("Ntfy Alerts");
      expect(servicesSse).toContain('"type":"done"');

      const restartOkSse = await sendChatPrompt(app, authHeaders, "Please restart comfyui");
      expect(restartOkSse).toContain("control_service");
      expect(restartOkSse).toContain("Demo mode: simulated restart");
      expect(restartOkSse).toContain('"type":"done"');

      const restartBashoSse = await sendChatPrompt(app, authHeaders, "Please restart basho");
      expect(restartBashoSse).toContain("control_service");
      expect(restartBashoSse).toContain("Controlling Basho itself is not permitted");
      expect(restartBashoSse).toContain('"type":"done"');

      const logsSse = await sendChatPrompt(app, authHeaders, "Show logs for comfyui");
      expect(logsSse).toContain("get_service_logs");
      expect(logsSse).toContain("comfyui.service");
      expect(logsSse).toContain('"type":"done"');

      const netSse = await sendChatPrompt(app, authHeaders, "Inspect Tailscale peers and network interfaces");
      expect(netSse).toContain("get_tailscale_network");
      expect(netSse).toContain("lab-node-01.example.ts.net");
      expect(netSse).toContain("workstation-01");
      expect(netSse).toContain('"type":"done"');

      // F4 regressions: general log/security prompts must NOT hijack into get_service_logs or control_service
      const showLogsSse = await sendChatPrompt(app, authHeaders, "Show logs");
      expect(showLogsSse).toContain("list_recent_events");
      expect(showLogsSse).not.toContain("get_service_logs");

      const authLogsSse = await sendChatPrompt(app, authHeaders, "Check auth logs");
      expect(authLogsSse).toContain("list_recent_events");
      expect(authLogsSse).not.toContain("get_service_logs");

      const stopBruteSse = await sendChatPrompt(app, authHeaders, "How do I stop brute force attacks?");
      expect(stopBruteSse).toContain("list_recent_events");
      expect(stopBruteSse).not.toContain("control_service");

      const stopSshSse = await sendChatPrompt(app, authHeaders, "Stop ssh attacks");
      expect(stopSshSse).toContain("list_recent_events");
      expect(stopSshSse).not.toContain("control_service");

      const blockBruteSse = await sendChatPrompt(app, authHeaders, "How do I stop and block brute force attacks?");
      expect(blockBruteSse).toContain("list_containment");
      expect(blockBruteSse).not.toContain("control_service");

      // Explicit demo service names/IDs and "service <id>" still route to get_service_logs / control_service
      const ntfyLogsSse = await sendChatPrompt(app, authHeaders, "Show Ntfy Alerts logs");
      expect(ntfyLogsSse).toContain("get_service_logs");
      expect(ntfyLogsSse).toContain("ntfy.service");

      const explicitSvcRestartSse = await sendChatPrompt(app, authHeaders, "Restart service ollama");
      expect(explicitSvcRestartSse).toContain("control_service");
      expect(explicitSvcRestartSse).toContain("ollama.service");

      // R2-F3 regressions: arbitrary words before "service" must NOT hijack into get_service_logs or control_service
      const recentSvcLogsSse = await sendChatPrompt(app, authHeaders, "Show recent service logs");
      expect(recentSvcLogsSse).toContain("list_recent_events");
      expect(recentSvcLogsSse).not.toContain("get_service_logs");

      const recentComfyLogsSse = await sendChatPrompt(
        app,
        authHeaders,
        "Show recent service logs for comfyui",
      );
      expect(recentComfyLogsSse).toContain("get_service_logs");
      expect(recentComfyLogsSse).toContain("comfyui.service");

      const tailComfyLogsSse = await sendChatPrompt(
        app,
        authHeaders,
        "Tail service logs for comfyui",
      );
      expect(tailComfyLogsSse).toContain("get_service_logs");
      expect(tailComfyLogsSse).toContain("comfyui.service");

      const systemdSvcLogsSse = await sendChatPrompt(app, authHeaders, "Show systemd service logs");
      expect(systemdSvcLogsSse).toContain("list_recent_events");
      expect(systemdSvcLogsSse).not.toContain("get_service_logs");

      const stopSshSvcAttacksSse = await sendChatPrompt(
        app,
        authHeaders,
        "How do I stop SSH service attacks?",
      );
      expect(stopSshSvcAttacksSse).not.toContain("control_service");
      expect(
        stopSshSvcAttacksSse.includes("list_recent_events") ||
          stopSshSvcAttacksSse.includes("list_containment"),
      ).toBe(true);

      const stopFailedSvcSse = await sendChatPrompt(app, authHeaders, "Stop failed service");
      expect(stopFailedSvcSse).not.toContain("control_service");
    } finally {
      await runtime.stop();
    }
  });

  test("POST /api/chat in non-demo mode shares systemProbe, servicesResolver, controlSystemdUnit, and tailscaleInspector through createApp", async () => {
    const baseDemo = createDemoSecurityRuntime();
    const store = new SecurityStore(":memory:");
    const probeCalls: Array<{ includeHostname?: boolean; enableGpu?: boolean }> = [];
    const controlCalls: Array<{ unit: string; action: ServiceLifecycleAction }> = [];
    let resolverInvalidations = 0;

    // Scripted transport that runs get_system_performance -> control_service -> get_tailscale_network
    let step = 0;
    const scriptedCalls: ToolCall[] = [
      { id: "call-1", name: "get_system_performance", arguments: "{}" },
      {
        id: "call-2",
        name: "control_service",
        arguments: JSON.stringify({ id: "art-attack", action: "restart" }),
      },
      { id: "call-3", name: "get_tailscale_network", arguments: "{}" },
    ];

    const scriptedTransport: Transport = {
      async complete(transportReq: TransportRequest): Promise<Completion> {
        const route = { provider: "scripted", model: transportReq.route.model };
        const nextCall = scriptedCalls[step];
        step += 1;
        if (nextCall) {
          return {
            text: "",
            toolCalls: [nextCall],
            finishReason: "tool_calls",
            route,
          };
        }
        return {
          text: "Checked system performance, restarted art-attack, and inspected Tailscale.",
          toolCalls: [],
          finishReason: "stop",
          route,
        };
      },
      async *stream(transportReq: TransportRequest): AsyncIterable<StreamEvent> {
        const comp = await this.complete(transportReq);
        yield { type: "start", route: comp.route };
        for (let i = 0; i < comp.toolCalls.length; i += 1) {
          const tc = comp.toolCalls[i]!;
          yield {
            type: "tool-call-delta",
            index: i,
            id: tc.id,
            name: tc.name,
            argumentsDelta: tc.arguments,
          };
          yield { type: "tool-call", toolCall: tc };
        }
        if (comp.text) {
          yield { type: "text-delta", text: comp.text };
        }
        yield { type: "finish", route: comp.route, reason: comp.finishReason };
      },
    };

    const router = pelen({
      providers: [
        custom({
          id: "scripted",
          defaultModel: "scripted-1",
          models: [{ id: "scripted-1", capabilities: { tools: true, jsonObject: true } }],
          transport: scriptedTransport,
        }),
      ],
      env: {},
    });

    const aiStores = createBashoAiSettingsStores<string>(store);
    const chatSessionStore = createBashoChatSessionStore<string>(store);
    const aiSettingsService = createAiSettingsService<string>({
      router,
      getOverride: aiStores.getOverride,
      setOverride: aiStores.setOverride,
      ladderStore: aiStores.ladderStore,
      disabledModelStore: aiStores.disabledModelStore,
    });

    const liveLikeRuntime: SecurityRuntime = {
      ...baseDemo,
      pelen: {
        router,
        aiSettingsService,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
        quickPicks: [],
        chatSessionStore,
      },
    };

    const sharedResolver: ServicesResolver = {
      async resolve() {
        return {
          services: [
            {
              id: "art-attack",
              name: "Art-Attack",
              description: "Studio UI",
              url: "https://flux.example.ts.net:3443",
              port: 3006,
              online: true,
              systemdUnit: "art-attack-ui.service",
              systemdState: "active",
              restartable: true,
            },
          ],
          tailscale: { available: true, magicDnsHost: "flux.example.ts.net" },
        };
      },
      invalidate() {
        resolverInvalidations += 1;
      },
    };

    const sharedTailscale: TailscaleInspector = {
      async inspect() {
        return {
          available: false,
          magicDnsHost: null,
          tailscaleIpv4: null,
          byTargetPort: new Map(),
        };
      },
      invalidate() {},
    };

    const auth = createSecurityAuth({});
    const app = createApp({
      runtime: liveLikeRuntime,
      auth,
      demo: false,
      peer: () => "127.0.0.1",
      systemProbe: makeFixtureProbe(probeCalls),
      getServiceConfigs: () => FIXTURE_CONFIGS,
      servicesResolver: sharedResolver,
      tailscaleInspector: sharedTailscale,
      controlSystemdUnit: async (unit, action) => {
        controlCalls.push({ unit, action });
        return { ok: true, unit };
      },
    });

    try {
      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const sse = await sendChatPrompt(
        app,
        {
          Cookie: cookie,
          Origin: ORIGIN,
          "X-CSRF-Token": csrfToken,
        },
        "Check system stats, restart art-attack, and inspect Tailscale",
      );

      expect(sse).toContain("get_system_performance");
      expect(sse).toContain("control_service");
      expect(sse).toContain("get_tailscale_network");
      expect(sse).toContain("Checked system performance, restarted art-attack, and inspected Tailscale.");
      expect(sse).toContain('"type":"done"');

      // Confirm exact shared dependencies from createApp were invoked
      expect(probeCalls).toEqual([{ includeHostname: true, enableGpu: true }]);
      expect(controlCalls).toEqual([{ unit: "art-attack-ui.service", action: "restart" }]);
      expect(resolverInvalidations).toBe(1);
    } finally {
      await baseDemo.stop();
      store.close();
    }
  });

  test("get_service_logs secret redaction runs in bounded linear time on unclosed backslash runs (no ReDoS)", async () => {
    const slashes = "\\".repeat(200);
    const adversarial = [
      `2026-12-28T23:00:01+01:00 flux svc[1]: password="${slashes}`,
      `2026-12-28T23:00:02+01:00 flux svc[1]: password='${slashes}`,
      `2026-12-28T23:00:03+01:00 flux svc[1]: "cookie":"${slashes}`,
      `2026-12-28T23:00:04+01:00 flux svc[1]: 'set-cookie':'${slashes}`,
      `2026-12-28T23:00:05+01:00 flux svc[1]: "set-cookie":["${slashes}`,
    ].join("\n");

    const tools = createServicesTools({
      getServiceConfigs: () => [
        {
          id: "svc",
          name: "Svc",
          description: "Test service",
          icon: "x",
          category: "service",
          optional: false,
          port: 8080,
          systemdUnit: "svc.service",
        },
      ],
      runJournalctl: async () => ({
        ok: true,
        stdout: adversarial,
        stderr: "",
        exitCode: 0,
        timedOut: false,
        truncated: false,
      }),
    });
    const getLogs = tools.find((t) => t.name === "get_service_logs")!;
    const t0 = performance.now();
    const res = (await getLogs.execute({ id: "svc", lines: 20 }, undefined as never)) as {
      ok: boolean;
      lines: string[];
    };
    const elapsedMs = performance.now() - t0;
    expect(res.ok).toBe(true);
    expect(res.lines.length).toBe(5);
    expect(elapsedMs).toBeLessThan(250);
  });
});
