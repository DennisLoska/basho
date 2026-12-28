import {
  arch as osArch,
  hostname as osHostname,
  loadavg as osLoadavg,
  platform as osPlatform,
  release as osRelease,
  type as osType,
  uptime as osUptime,
} from "node:os";
import { defineTool } from "@pelen/kit/ai";
import type { SystemProbe } from "@pelen/kit/system/server";
import { createBashoSystemProbe } from "../../monitors/system";
import { createDemoSystemProbe } from "../demo";
import { isPlainObject, runBoundedCommand } from "./exec";

const GiB = 1024 * 1024 * 1024;
const MiB = 1024 * 1024;
const PS_TIMEOUT_MS = 3_000;
const PS_MAX_STDOUT_BYTES = 256 * 1024;
const DEFAULT_TOP_PROCESSES_LIMIT = 10;
const MAX_TOP_PROCESSES_LIMIT = 25;

export interface SystemOsInfo {
  type(): string;
  platform(): string;
  release(): string;
  arch(): string;
  hostname(): string;
  uptime(): number;
  loadavg(): number[];
}

export interface PsCommandOutcome {
  ok: boolean;
  stdout: string;
  stderr?: string;
  timedOut?: boolean;
  unavailable?: boolean;
}

export interface TopProcessEntry {
  pid: number;
  comm: string;
  cpuPercent: number;
  memoryPercent: number;
  rssMb: number;
  elapsed: string;
}

export interface SystemToolsDeps {
  systemProbe?: SystemProbe;
  demo?: boolean;
  osInfo?: SystemOsInfo;
  runPs?: (args: readonly string[]) => Promise<PsCommandOutcome>;
  redactError?: (message: string) => string;
}

const DEFAULT_OS_INFO: SystemOsInfo = {
  type: osType,
  platform: osPlatform,
  release: osRelease,
  arch: osArch,
  hostname: osHostname,
  uptime: osUptime,
  loadavg: osLoadavg,
};

const DEMO_TOP_PROCESSES: readonly TopProcessEntry[] = [
  { pid: 4182, comm: "comfyui", cpuPercent: 42.6, memoryPercent: 18.4, rssMb: 6028.2, elapsed: "2-04:12:09" },
  { pid: 5210, comm: "ollama", cpuPercent: 21.3, memoryPercent: 14.1, rssMb: 4620.5, elapsed: "1-09:44:17" },
  { pid: 3108, comm: "prometheus", cpuPercent: 6.4, memoryPercent: 3.2, rssMb: 1048.6, elapsed: "14-05:51:02" },
  { pid: 1844, comm: "basho", cpuPercent: 3.1, memoryPercent: 1.4, rssMb: 458.8, elapsed: "14-05:58:11" },
  { pid: 2210, comm: "ntfy", cpuPercent: 1.2, memoryPercent: 0.6, rssMb: 196.4, elapsed: "14-05:57:40" },
  { pid: 1204, comm: "tailscaled", cpuPercent: 0.9, memoryPercent: 0.5, rssMb: 164.0, elapsed: "14-05:59:12" },
  { pid: 1990, comm: "portal", cpuPercent: 0.8, memoryPercent: 1.1, rssMb: 360.4, elapsed: "5-18:22:30" },
  { pid: 912, comm: "sshd", cpuPercent: 0.4, memoryPercent: 0.1, rssMb: 28.5, elapsed: "14-05:59:55" },
  { pid: 1, comm: "systemd", cpuPercent: 0.2, memoryPercent: 0.2, rssMb: 64.2, elapsed: "14-06:00:00" },
  { pid: 412, comm: "systemd-journal", cpuPercent: 0.2, memoryPercent: 0.3, rssMb: 98.1, elapsed: "14-05:59:58" },
  { pid: 2688, comm: "bun", cpuPercent: 0.1, memoryPercent: 0.7, rssMb: 229.3, elapsed: "03:14:22" },
  { pid: 730, comm: "NetworkManager", cpuPercent: 0.1, memoryPercent: 0.1, rssMb: 31.2, elapsed: "14-05:59:50" },
];

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function formatUptime(uptimeSec: number): string {
  const safe = Math.max(0, Math.floor(uptimeSec));
  const days = Math.floor(safe / 86_400);
  const hours = Math.floor((safe % 86_400) / 3_600);
  const minutes = Math.floor((safe % 3_600) / 60);
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0 || days > 0) parts.push(`${hours}h`);
  parts.push(`${minutes}m`);
  return parts.join(" ");
}

export function getDemoTopProcesses(
  sortBy: "cpu" | "memory",
  limit: number,
): TopProcessEntry[] {
  const safeLimit = Math.max(1, Math.min(MAX_TOP_PROCESSES_LIMIT, Math.trunc(limit)));
  const sorted = [...DEMO_TOP_PROCESSES].sort((a, b) =>
    sortBy === "memory"
      ? b.memoryPercent - a.memoryPercent || b.rssMb - a.rssMb
      : b.cpuPercent - a.cpuPercent || b.memoryPercent - a.memoryPercent,
  );
  return sorted.slice(0, safeLimit);
}

const PS_ROW_PATTERN = /^\s*(\d+)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+)\s+(\S+)\s+(.+)$/;

export function parsePsOutput(stdout: string, limit: number): TopProcessEntry[] {
  const safeLimit = Math.max(1, Math.min(MAX_TOP_PROCESSES_LIMIT, Math.trunc(limit)));
  const entries: TopProcessEntry[] = [];

  for (const rawLine of stdout.split(/\r?\n/)) {
    if (entries.length >= safeLimit) break;
    const match = rawLine.match(PS_ROW_PATTERN);
    if (!match) continue;

    const pid = Number.parseInt(match[1]!, 10);
    const cpuPercent = Number.parseFloat(match[2]!);
    const memoryPercent = Number.parseFloat(match[3]!);
    const rssKb = Number.parseInt(match[4]!, 10);
    const elapsed = match[5]!.trim();
    const comm = match[6]!.trim();

    if (
      !Number.isInteger(pid) ||
      pid < 1 ||
      !Number.isFinite(cpuPercent) ||
      !Number.isFinite(memoryPercent) ||
      !Number.isFinite(rssKb) ||
      comm.length === 0
    ) {
      continue;
    }

    entries.push({
      pid,
      comm,
      cpuPercent: round1(cpuPercent),
      memoryPercent: round1(memoryPercent),
      rssMb: round1(rssKb / 1024),
      elapsed,
    });
  }

  return entries;
}

async function defaultRunPs(args: readonly string[]): Promise<PsCommandOutcome> {
  const outcome = await runBoundedCommand({
    command: "ps",
    args,
    timeoutMs: PS_TIMEOUT_MS,
    maxStdoutBytes: PS_MAX_STDOUT_BYTES,
  });
  return {
    ok: outcome.ok,
    stdout: outcome.stdout,
    stderr: outcome.stderr,
    timedOut: outcome.timedOut,
    unavailable: outcome.unavailable,
  };
}

export function createSystemTools(deps: SystemToolsDeps = {}) {
  const demo = deps.demo === true;
  const osInfo = deps.osInfo ?? DEFAULT_OS_INFO;
  const runPs = deps.runPs ?? defaultRunPs;
  const safeError = (err: unknown): string => {
    const raw = err instanceof Error ? err.message : String(err);
    return deps.redactError ? deps.redactError(raw) : raw;
  };

  let fallbackProbe: SystemProbe | null = null;
  const getProbe = (): SystemProbe => {
    if (deps.systemProbe) return deps.systemProbe;
    if (!fallbackProbe) {
      fallbackProbe = demo ? createDemoSystemProbe() : createBashoSystemProbe();
    }
    return fallbackProbe;
  };

  const getSystemPerformance = defineTool({
    name: "get_system_performance",
    description:
      "Get live host OS metadata and system performance telemetry: CPU utilization (overall, per-core, model, temp, load averages), memory and swap (GB and %), GPUs (utilization, VRAM, temp, power, fan), disks and disk I/O, kernel release, and uptime.",
    activityLabel: "Sampling system performance",
    jsonSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: async () => {
      try {
        const snapshot = await getProbe().sample({
          includeHostname: true,
          enableGpu: true,
        });

        const loadRaw = demo
          ? snapshot.cpu.loadAvg
          : snapshot.cpu.loadAvg ?? osInfo.loadavg();
        const loadAvg: [number, number, number] = [
          round2(loadRaw[0] ?? 0),
          round2(loadRaw[1] ?? 0),
          round2(loadRaw[2] ?? 0),
        ];

        const uptimeSec =
          Number.isFinite(snapshot.uptimeSec) && snapshot.uptimeSec >= 0
            ? Math.floor(snapshot.uptimeSec)
            : demo
              ? 0
              : Math.max(0, Math.floor(osInfo.uptime()));

        const memTotal = snapshot.memory.totalBytes;
        const memUsed = snapshot.memory.usedBytes;
        const swapTotal = snapshot.memory.swapTotalBytes;
        const swapUsed = snapshot.memory.swapUsedBytes;

        return {
          timestamp: new Date(snapshot.timestamp).toISOString(),
          demo,
          os: {
            type: demo ? "Linux" : osInfo.type(),
            platform: snapshot.platform || (demo ? "linux" : osInfo.platform()),
            release: demo ? "6.12.8-arch1-1" : osInfo.release(),
            arch: demo ? "x64" : osInfo.arch(),
            hostname: snapshot.hostname ?? (demo ? "lab-node-01" : osInfo.hostname()),
            uptimeSec,
            uptimeFormatted: formatUptime(uptimeSec),
            loadAvg,
          },
          cpu: {
            usagePercent: round1(snapshot.cpu.usagePercent),
            coreCount: snapshot.cpu.cores.length,
            cores: snapshot.cpu.cores.map(round1),
            loadAvg,
            ...(snapshot.cpu.model !== undefined ? { model: snapshot.cpu.model } : {}),
            ...(snapshot.cpu.temperatureC !== undefined
              ? { temperatureC: round1(snapshot.cpu.temperatureC) }
              : {}),
          },
          memory: {
            usedGb: round2(memUsed / GiB),
            totalGb: round2(memTotal / GiB),
            freeGb: round2(snapshot.memory.freeBytes / GiB),
            cachedGb: round2(snapshot.memory.cachedBytes / GiB),
            usedPercent: memTotal > 0 ? round1((memUsed / memTotal) * 100) : 0,
            swapUsedGb: round2(swapUsed / GiB),
            swapTotalGb: round2(swapTotal / GiB),
            swapUsedPercent: swapTotal > 0 ? round1((swapUsed / swapTotal) * 100) : 0,
          },
          gpus: snapshot.gpus.map((gpu) => ({
            index: gpu.index,
            name: gpu.name,
            vendor: gpu.vendor,
            utilizationPercent: round1(gpu.utilizationPercent),
            vramUsedMb: Math.round(gpu.vramUsedBytes / MiB),
            vramTotalMb: Math.round(gpu.vramTotalBytes / MiB),
            vramUsedGb: round2(gpu.vramUsedBytes / GiB),
            vramTotalGb: round2(gpu.vramTotalBytes / GiB),
            vramUsedPercent:
              gpu.vramTotalBytes > 0
                ? round1((gpu.vramUsedBytes / gpu.vramTotalBytes) * 100)
                : 0,
            ...(gpu.temperatureC !== undefined ? { temperatureC: round1(gpu.temperatureC) } : {}),
            ...(gpu.powerWatts !== undefined ? { powerWatts: round1(gpu.powerWatts) } : {}),
            ...(gpu.powerLimitWatts !== undefined
              ? { powerLimitWatts: round1(gpu.powerLimitWatts) }
              : {}),
            ...(gpu.fanPercent !== undefined ? { fanPercent: round1(gpu.fanPercent) } : {}),
          })),
          disks: snapshot.disks.map((disk) => ({
            mount: disk.mount,
            ...(disk.device !== undefined ? { device: disk.device } : {}),
            ...(disk.fsType !== undefined ? { fsType: disk.fsType } : {}),
            usedGb: round1(disk.usedBytes / GiB),
            totalGb: round1(disk.totalBytes / GiB),
            availableGb: round1(disk.availableBytes / GiB),
            usedPercent:
              disk.totalBytes > 0 ? round1((disk.usedBytes / disk.totalBytes) * 100) : 0,
            ...(disk.iops !== undefined ? { iops: disk.iops } : {}),
            ...(disk.readBytesPerSec !== undefined
              ? { readMbPerSec: round2(disk.readBytesPerSec / MiB) }
              : {}),
            ...(disk.writeBytesPerSec !== undefined
              ? { writeMbPerSec: round2(disk.writeBytesPerSec / MiB) }
              : {}),
          })),
        };
      } catch (error) {
        return {
          demo,
          error: `Failed to sample system performance: ${safeError(error)}`,
        };
      }
    },
  });

  const getTopProcesses = defineTool({
    name: "get_top_processes",
    description:
      "List the top running host processes sorted by CPU or memory usage using process comm names only (never command-line arguments or environment variables).",
    activityLabel: "Checking top processes",
    jsonSchema: {
      type: "object",
      properties: {
        sortBy: {
          type: "string",
          enum: ["cpu", "memory"],
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_TOP_PROCESSES_LIMIT,
        },
      },
      additionalProperties: false,
    },
    execute: async (rawInput: { sortBy?: string; limit?: number }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const sortBy: "cpu" | "memory" = input.sortBy === "memory" ? "memory" : "cpu";
      const limit =
        typeof input.limit === "number" && Number.isFinite(input.limit)
          ? Math.max(1, Math.min(MAX_TOP_PROCESSES_LIMIT, Math.trunc(input.limit)))
          : DEFAULT_TOP_PROCESSES_LIMIT;

      if (demo) {
        const processes = getDemoTopProcesses(sortBy, limit);
        return {
          sortBy,
          limit,
          demo: true,
          returned: processes.length,
          processes,
        };
      }

      const sortField = sortBy === "memory" ? "-pmem" : "-pcpu";
      const outcome = await runPs([
        "-eo",
        "pid,pcpu,pmem,rss,etime,comm",
        `--sort=${sortField}`,
      ]);

      if (outcome.unavailable) {
        return {
          sortBy,
          limit,
          demo: false,
          returned: 0,
          processes: [],
          error: "ps is unavailable on this host.",
        };
      }
      if (outcome.timedOut) {
        return {
          sortBy,
          limit,
          demo: false,
          returned: 0,
          processes: [],
          error: "Timed out querying top processes.",
        };
      }
      if (!outcome.ok) {
        return {
          sortBy,
          limit,
          demo: false,
          returned: 0,
          processes: [],
          error: "Failed to query top processes.",
        };
      }

      const processes = parsePsOutput(outcome.stdout, limit);
      return {
        sortBy,
        limit,
        demo: false,
        returned: processes.length,
        processes,
      };
    },
  });

  return [getSystemPerformance, getTopProcesses] as const;
}
