import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import {
  hostname as osHostname,
  loadavg as osLoadavg,
  platform as osPlatform,
  uptime as osUptime,
} from "node:os";
import type { DiskTelemetry, GpuTelemetry, GpuVendor, SystemSnapshot } from "@pelen/kit/system";
import type { SystemProbe, SystemProbeOptions } from "@pelen/kit/system/server";
import si from "systeminformation";

const SECTOR_SIZE_BYTES = 512;

export interface GpuInfo {
  utilization: number;
  memoryUsed: number;
  memoryTotal: number;
  temperature: number;
  fanSpeed: number | null;
}

export interface DiskInfo {
  device: string;
  name: string;
  type: string;
  totalSize: number;
  used: number;
  usePercent: number;
  io: DiskIOInfo;
}

export interface DiskIOInfo {
  totalIO_sec: number;
  readIO_sec: number;
  writeIO_sec: number;
  readBytes_sec?: number;
  writeBytes_sec?: number;
}

export interface DiskIOCounters {
  readsCompleted: number;
  writesCompleted: number;
  sectorsRead?: number;
  sectorsWritten?: number;
}

export interface FsSizeEntry {
  fs: string;
  size: number;
  used: number;
  use: number;
}

export interface DiskLayoutEntry {
  device: string;
  name: string;
  type: string;
  size: number;
}

export interface DisksIOEntry {
  tIO_sec?: number | null;
  rIO_sec?: number | null;
  wIO_sec?: number | null;
}

export interface MapperResolverDeps {
  realpath(path: string): string;
  readDir(path: string): string[];
  readFile(path: string): string;
  runLsblk(devicePath: string): string | null;
}

export interface ResolvedMapperDevice {
  canonicalId: string;
  backingDisks: string[];
}

export interface ComputeDiskStatsParams {
  fsSize: FsSizeEntry[];
  diskLayout: DiskLayoutEntry[];
  disksIO: DisksIOEntry | null;
  perDiskIO?: ReadonlyMap<string, DiskIOInfo>;
  resolverDeps?: MapperResolverDeps;
}

export interface SystemStats {
  cpu: { cores: { usage: number }[]; average: number; count: number };
  ram: { used: number; total: number; percent: number; cached: number };
  gpu: GpuInfo | null;
  disks: DiskInfo[];
  diskIO: DiskIOInfo;
}

async function getCpuStats() {
  const load = await si.currentLoad();
  return {
    cores: load.cpus.map((c) => ({ usage: Math.round(c.load) })),
    average: Math.round(load.currentLoad),
    count: load.cpus.length,
  };
}

async function getRamStats() {
  const mem = await si.mem();
  const used = mem.total - mem.available;
  return {
    used: Math.round((used / 1024 / 1024 / 1024) * 10) / 10,
    total: Math.round((mem.total / 1024 / 1024 / 1024) * 10) / 10,
    percent: Math.round((used / mem.total) * 100),
    cached: Math.round(((mem.cached + mem.buffers) / 1024 / 1024 / 1024) * 10) / 10,
  };
}

async function getGpuStats(): Promise<GpuInfo | null> {
  try {
    const graphics = await si.graphics();
    const ctrl = graphics.controllers[0];
    if (!ctrl) return null;
    const mu = ctrl.memoryUsed ?? 0;
    const mt = ctrl.memoryTotal ?? 1;
    return {
      utilization: ctrl.utilizationGpu ?? Math.round((mu / mt) * 100),
      memoryUsed: mu,
      memoryTotal: ctrl.memoryTotal ?? 0,
      temperature: ctrl.temperatureGpu ?? 0,
      fanSpeed: ctrl.fanSpeed ?? null,
    };
  } catch {
    try {
      const proc = Bun.spawnSync([
        "nvidia-smi",
        "--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu,fan.speed",
        "--format=csv,noheader,nounits",
      ]);
      if (proc.exitCode !== 0) return null;
      const parts = proc.stdout.toString().trim().split(",").map((s) => parseFloat(s.trim()));
      if (parts.length >= 4) {
        return {
          utilization: parts[0]!,
          memoryUsed: parts[1]!,
          memoryTotal: parts[2]!,
          temperature: parts[3]!,
          fanSpeed: parts[4] ?? null,
        };
      }
      return null;
    } catch {
      return null;
    }
  }
}

function getDiskKey(partition: string): string {
  const devName = partition.replace(/^\/dev\//, "");
  const numericDiskMatch = devName.match(/^((?:nvme\d+n\d+|mmcblk\d+|loop\d+|nbd\d+))p\d+$/);
  if (numericDiskMatch?.[1]) {
    return numericDiskMatch[1];
  }
  const alphaDiskMatch = devName.match(/^([a-z]+)\d+$/);
  if (alphaDiskMatch?.[1]) {
    return alphaDiskMatch[1];
  }
  return devName;
}

export function matchPhysicalDisk(
  devicePath: string,
  layoutKeys: ReadonlySet<string>,
): string {
  const devName = devicePath.replace(/^\/dev\//, "");
  if (layoutKeys.has(devName)) {
    return devName;
  }

  let bestMatch = "";
  for (const key of layoutKeys) {
    if (!devName.startsWith(key)) continue;
    const suffix = devName.slice(key.length);
    const validSuffix = /\d$/.test(key) ? /^p\d+$/.test(suffix) : /^\d+$/.test(suffix);
    if (validSuffix && key.length > bestMatch.length) {
      bestMatch = key;
    }
  }

  if (bestMatch) {
    return bestMatch;
  }

  return getDiskKey(devName);
}

const defaultMapperResolverDeps: MapperResolverDeps = {
  realpath(path: string): string {
    return realpathSync(path);
  },
  readDir(path: string): string[] {
    return readdirSync(path);
  },
  readFile(path: string): string {
    return readFileSync(path, "utf8");
  },
  runLsblk(devicePath: string): string | null {
    try {
      const proc = Bun.spawnSync(["lsblk", "-s", "-n", "-o", "KNAME,TYPE", devicePath]);
      if (proc.exitCode !== 0) return null;
      return proc.stdout.toString();
    } catch {
      return null;
    }
  },
};

function safeReadDir(deps: MapperResolverDeps, path: string): string[] {
  try {
    return deps.readDir(path);
  } catch {
    return [];
  }
}

export function resolveMapperDevice(
  devicePath: string,
  layoutKeys: ReadonlySet<string>,
  deps: MapperResolverDeps = defaultMapperResolverDeps,
): ResolvedMapperDevice {
  let dmName: string | null = null;

  const directDmMatch = devicePath.match(/^\/dev\/(dm-\d+)$/);
  if (directDmMatch?.[1]) {
    dmName = directDmMatch[1];
  } else if (devicePath.startsWith("/dev/mapper/")) {
    try {
      const resolved = deps.realpath(devicePath);
      const baseName = resolved.slice(resolved.lastIndexOf("/") + 1);
      const dmMatch = baseName.match(/^(dm-\d+)$/);
      if (dmMatch?.[1]) {
        dmName = dmMatch[1];
      }
    } catch {
      // Fall through to /sys/block scan.
    }

    if (!dmName) {
      const mapperName = devicePath.slice("/dev/mapper/".length);
      for (const entry of safeReadDir(deps, "/sys/block")) {
        if (!/^dm-\d+$/.test(entry)) continue;
        try {
          if (deps.readFile(`/sys/block/${entry}/dm/name`).trim() === mapperName) {
            dmName = entry;
            break;
          }
        } catch {
          // Ignore unreadable dm name files and continue scanning.
        }
      }
    }
  }

  const backingDisks: string[] = [];
  const backingDiskSet = new Set<string>();

  if (dmName) {
    const visited = new Set<string>([dmName]);
    const queue: string[] = [dmName];

    while (queue.length > 0) {
      const current = queue.shift()!;
      const slaves = safeReadDir(deps, `/sys/block/${current}/slaves`);
      for (const slave of slaves) {
        if (visited.has(slave)) continue;
        visited.add(slave);

        const nestedSlaves = safeReadDir(deps, `/sys/block/${slave}/slaves`);
        if (nestedSlaves.length > 0) {
          queue.push(slave);
        } else {
          const disk = matchPhysicalDisk(slave, layoutKeys);
          if (layoutKeys.has(disk) && !backingDiskSet.has(disk)) {
            backingDiskSet.add(disk);
            backingDisks.push(disk);
          }
        }
      }
    }
  }

  if (backingDisks.length === 0) {
    let lsblkOutput: string | null = null;
    try {
      lsblkOutput = deps.runLsblk(devicePath);
    } catch {
      lsblkOutput = null;
    }

    if (lsblkOutput) {
      for (const rawLine of lsblkOutput.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) continue;
        const parts = line.split(/\s+/);
        const kname = parts[0];
        const type = parts[1];
        if (type === "disk" && kname && layoutKeys.has(kname) && !backingDiskSet.has(kname)) {
          backingDiskSet.add(kname);
          backingDisks.push(kname);
        }
      }
    }
  }

  return {
    canonicalId: dmName ? `dm:${dmName}` : devicePath,
    backingDisks,
  };
}

const genericDiskNames = new Set(["generic", "unknown", "ata"]);

function isRealModelName(name: string): boolean {
  return name.length > 1 && !genericDiskNames.has(name.trim().toLowerCase());
}

const ZERO_DISK_IO: DiskIOInfo = {
  totalIO_sec: 0,
  readIO_sec: 0,
  writeIO_sec: 0,
};

export function parseProcDiskstats(content: string): Map<string, DiskIOCounters> {
  const result = new Map<string, DiskIOCounters>();
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 8) continue;
    const device = parts[2];
    const readsCompleted = Number(parts[3]);
    const writesCompleted = Number(parts[7]);
    if (
      !device ||
      !Number.isFinite(readsCompleted) ||
      readsCompleted < 0 ||
      !Number.isFinite(writesCompleted) ||
      writesCompleted < 0
    ) {
      continue;
    }
    const sectorsRead = parts.length >= 10 ? Number(parts[5]) : Number.NaN;
    const sectorsWritten = parts.length >= 10 ? Number(parts[9]) : Number.NaN;
    const entry: DiskIOCounters = { readsCompleted, writesCompleted };
    if (Number.isFinite(sectorsRead) && sectorsRead >= 0) {
      entry.sectorsRead = sectorsRead;
    }
    if (Number.isFinite(sectorsWritten) && sectorsWritten >= 0) {
      entry.sectorsWritten = sectorsWritten;
    }
    result.set(device, entry);
  }
  return result;
}

export class PerDiskIOTracker {
  private prevTimestampMs: number | null = null;
  private prevCounters = new Map<string, DiskIOCounters>();
  private lastRates = new Map<string, DiskIOInfo>();
  private readonly minIntervalMs: number;

  constructor(minIntervalMs = 250) {
    this.minIntervalMs = minIntervalMs;
  }

  sample(
    counters: ReadonlyMap<string, DiskIOCounters>,
    nowMs: number = performance.now(),
  ): Map<string, DiskIOInfo> {
    if (this.prevTimestampMs === null) {
      this.prevTimestampMs = nowMs;
      this.prevCounters = new Map(counters);
      const initial = new Map<string, DiskIOInfo>();
      for (const [device, curr] of counters) {
        initial.set(
          device,
          curr.sectorsRead !== undefined || curr.sectorsWritten !== undefined
            ? { ...ZERO_DISK_IO, readBytes_sec: 0, writeBytes_sec: 0 }
            : { ...ZERO_DISK_IO },
        );
      }
      this.lastRates = initial;
      return new Map(initial);
    }

    const elapsedMs = nowMs - this.prevTimestampMs;
    if (elapsedMs < 0) {
      this.prevTimestampMs = nowMs;
      this.prevCounters = new Map(counters);
      return new Map(this.lastRates);
    }

    if (elapsedMs < this.minIntervalMs) {
      return new Map(this.lastRates);
    }

    const elapsedSec = elapsedMs / 1000;
    const nextRates = new Map<string, DiskIOInfo>();

    for (const [device, curr] of counters) {
      const prev = this.prevCounters.get(device);
      if (!prev) {
        nextRates.set(
          device,
          curr.sectorsRead !== undefined || curr.sectorsWritten !== undefined
            ? { ...ZERO_DISK_IO, readBytes_sec: 0, writeBytes_sec: 0 }
            : { ...ZERO_DISK_IO },
        );
        continue;
      }
      const hasSectors =
        curr.sectorsRead !== undefined &&
        curr.sectorsWritten !== undefined &&
        prev.sectorsRead !== undefined &&
        prev.sectorsWritten !== undefined;
      const readDelta = Math.max(0, curr.readsCompleted - prev.readsCompleted);
      const writeDelta = Math.max(0, curr.writesCompleted - prev.writesCompleted);
      const info: DiskIOInfo = {
        totalIO_sec: Math.round((readDelta + writeDelta) / elapsedSec),
        readIO_sec: Math.round(readDelta / elapsedSec),
        writeIO_sec: Math.round(writeDelta / elapsedSec),
      };
      if (hasSectors) {
        const readSectorDelta = Math.max(0, curr.sectorsRead! - prev.sectorsRead!);
        const writeSectorDelta = Math.max(0, curr.sectorsWritten! - prev.sectorsWritten!);
        info.readBytes_sec = Math.round((readSectorDelta * SECTOR_SIZE_BYTES) / elapsedSec);
        info.writeBytes_sec = Math.round((writeSectorDelta * SECTOR_SIZE_BYTES) / elapsedSec);
      }
      nextRates.set(device, info);
    }

    this.prevTimestampMs = nowMs;
    this.prevCounters = new Map(counters);
    this.lastRates = nextRates;
    return new Map(nextRates);
  }
}

const perDiskIOTracker = new PerDiskIOTracker();

function readPerDiskIO(): Map<string, DiskIOInfo> {
  try {
    const content = readFileSync("/proc/diskstats", "utf8");
    return perDiskIOTracker.sample(parseProcDiskstats(content));
  } catch {
    return new Map();
  }
}

interface PhysicalDiskEntry {
  device: string;
  name: string;
  type: string;
  totalBytes: number;
  usedBytes: number;
  io: DiskIOInfo;
}

function computePhysicalDiskEntries(params: ComputeDiskStatsParams): PhysicalDiskEntry[] {
  const diskMap = new Map<string, {
    device: string;
    name: string;
    type: string;
    used: number;
    totalSize: number;
  }>();

  const layoutKeys = new Set<string>();

  for (const disk of params.diskLayout) {
    const key = disk.device.replace(/^\/dev\//, "");
    layoutKeys.add(key);
    diskMap.set(key, {
      device: key,
      name: isRealModelName(disk.name) ? disk.name : key,
      type: disk.type || "Unknown",
      used: 0,
      totalSize: disk.size,
    });
  }

  const resolverDeps = params.resolverDeps ?? defaultMapperResolverDeps;
  const mapperEntries = new Map<string, { used: number; backingDisks: string[] }>();
  const nonMapperEntries = new Map<string, { used: number; size: number }>();

  for (const fs of params.fsSize) {
    if (!fs.fs.startsWith("/dev/") || !Number.isFinite(fs.size) || fs.size <= 0) continue;

    const effectiveUsed =
      Number.isFinite(fs.used) && fs.used >= 0
        ? fs.used
        : Number.isFinite(fs.use) && fs.use > 0
          ? (fs.use / 100) * fs.size
          : 0;

    if (fs.fs.startsWith("/dev/mapper/") || fs.fs.startsWith("/dev/dm-")) {
      const resolved = resolveMapperDevice(fs.fs, layoutKeys, resolverDeps);
      const existing = mapperEntries.get(resolved.canonicalId);
      if (existing) {
        if (effectiveUsed > existing.used) {
          existing.used = effectiveUsed;
        }
        for (const disk of resolved.backingDisks) {
          if (!existing.backingDisks.includes(disk)) {
            existing.backingDisks.push(disk);
          }
        }
      } else {
        mapperEntries.set(resolved.canonicalId, {
          used: effectiveUsed,
          backingDisks: [...resolved.backingDisks],
        });
      }
      continue;
    }

    const existing = nonMapperEntries.get(fs.fs);
    if (existing) {
      if (effectiveUsed > existing.used) {
        existing.used = effectiveUsed;
      }
      if (fs.size > existing.size) {
        existing.size = fs.size;
      }
    } else {
      nonMapperEntries.set(fs.fs, {
        used: effectiveUsed,
        size: fs.size,
      });
    }
  }

  for (const [fsPath, stats] of nonMapperEntries) {
    const matchedKey = matchPhysicalDisk(fsPath, layoutKeys);
    const entry = diskMap.get(matchedKey);
    if (entry) {
      entry.used += stats.used;
      if (!layoutKeys.has(matchedKey)) {
        entry.totalSize += stats.size;
      }
    } else {
      diskMap.set(matchedKey, {
        device: matchedKey,
        name: matchedKey,
        type: "Unknown",
        used: stats.used,
        totalSize: stats.size,
      });
    }
  }

  for (const { used, backingDisks } of mapperEntries.values()) {
    if (backingDisks.length === 1) {
      const target = diskMap.get(backingDisks[0]!);
      if (target) {
        target.used += used;
      }
    } else if (backingDisks.length > 1) {
      const targets = backingDisks
        .map((key) => diskMap.get(key))
        .filter((entry): entry is NonNullable<typeof entry> => entry !== undefined);
      if (targets.length === 0) continue;

      const sumSize = targets.reduce(
        (acc, entry) => acc + (entry.totalSize > 0 ? entry.totalSize : 0),
        0,
      );
      if (sumSize > 0) {
        for (const target of targets) {
          const weight = target.totalSize > 0 ? target.totalSize / sumSize : 0;
          target.used += used * weight;
        }
      } else {
        const share = used / targets.length;
        for (const target of targets) {
          target.used += share;
        }
      }
    } else if (layoutKeys.size === 1) {
      const soleKey = layoutKeys.values().next().value;
      if (soleKey) {
        const target = diskMap.get(soleKey);
        if (target) {
          target.used += used;
        }
      }
    }
  }

  return Array.from(diskMap.values())
    .filter((d) => d.totalSize > 0 && layoutKeys.has(d.device))
    .map((d) => {
      const clampedUsed = Math.min(d.used, d.totalSize);
      const rawIo = params.perDiskIO?.get(d.device) ?? ZERO_DISK_IO;
      const io: DiskIOInfo = {
        totalIO_sec: rawIo.totalIO_sec,
        readIO_sec: rawIo.readIO_sec,
        writeIO_sec: rawIo.writeIO_sec,
      };
      if (rawIo.readBytes_sec !== undefined) {
        io.readBytes_sec = rawIo.readBytes_sec;
      }
      if (rawIo.writeBytes_sec !== undefined) {
        io.writeBytes_sec = rawIo.writeBytes_sec;
      }
      return {
        device: d.device,
        name: d.name,
        type: d.type,
        totalBytes: d.totalSize,
        usedBytes: clampedUsed,
        io,
      };
    });
}

export function computeDiskStats(
  params: ComputeDiskStatsParams,
): { disks: DiskInfo[]; diskIO: DiskIOInfo } {
  const entries = computePhysicalDiskEntries(params);

  return {
    disks: entries.map((d) => ({
      device: d.device,
      name: d.name,
      type: d.type,
      totalSize: Math.round((d.totalBytes / 1024 / 1024 / 1024) * 10) / 10,
      used: Math.round((d.usedBytes / 1024 / 1024 / 1024) * 10) / 10,
      usePercent: Math.min(Math.round((d.usedBytes / d.totalBytes) * 100), 100),
      io: d.io,
    })),
    diskIO: params.disksIO
      ? {
          totalIO_sec: Math.round(params.disksIO.tIO_sec ?? 0),
          readIO_sec: Math.round(params.disksIO.rIO_sec ?? 0),
          writeIO_sec: Math.round(params.disksIO.wIO_sec ?? 0),
        }
      : { totalIO_sec: 0, readIO_sec: 0, writeIO_sec: 0 },
  };
}

export interface BashoSystemProbeDeps {
  now?: () => number;
  platform?: () => string;
  uptime?: () => number;
  loadavg?: () => [number, number, number];
  hostname?: () => string;
  readCurrentLoad?: () => Promise<{ currentLoad: number; cpus: { load: number }[] }>;
  readCpuModel?: () => Promise<string | undefined>;
  readCpuTemp?: () => Promise<number | undefined>;
  readMem?: () => Promise<{
    total: number;
    available: number;
    free: number;
    cached: number;
    buffers: number;
    swaptotal: number;
    swapused: number;
  }>;
  readGpus?: () => Promise<GpuTelemetry[]>;
  readDiskInputs?: () => Promise<ComputeDiskStatsParams>;
}

export function inferGpuVendor(raw: string | undefined): GpuVendor {
  const lower = (raw ?? "").toLowerCase();
  if (lower.includes("nvidia")) return "nvidia";
  if (lower.includes("amd") || lower.includes("radeon") || /\bati\b/.test(lower)) return "amd";
  if (lower.includes("intel")) return "intel";
  if (lower.includes("apple")) return "apple";
  return "unknown";
}

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

export interface NativeGpuController {
  model?: string;
  name?: string;
  vendor?: string;
  busAddress?: string;
  vram?: number | null;
  memoryTotal?: number | null;
  memoryUsed?: number | null;
  utilizationGpu?: number | null;
  temperatureGpu?: number | null;
  powerDraw?: number | null;
  powerLimit?: number | null;
  fanSpeed?: number | null;
}

export interface DrmGpuRow {
  gpu: GpuTelemetry;
  busId: string | null;
}

export interface ProbeLinuxDrmGpusOptions {
  drmRoot?: string;
  resolvePciName?: (pciSlot: string) => string | null;
}

export interface ReadNativeGpusDeps {
  readGraphics?: () => Promise<{ controllers: NativeGpuController[] }>;
  runNvidiaSmi?: () => string | null;
  readLinuxDrmGpus?: () => DrmGpuRow[];
}

interface NvidiaSmiRow {
  gpu: GpuTelemetry;
  busId: string | null;
}

function hasValidUtilization(ctrl: NativeGpuController): boolean {
  return typeof ctrl.utilizationGpu === "number" && Number.isFinite(ctrl.utilizationGpu);
}

function isUsableGraphicsController(ctrl: NativeGpuController): boolean {
  return (ctrl.vram ?? 0) > 0 || (ctrl.memoryTotal ?? 0) > 0 || hasValidUtilization(ctrl);
}

function controllerVendor(ctrl: NativeGpuController): GpuVendor {
  return inferGpuVendor(`${ctrl.vendor ?? ""} ${ctrl.model ?? ""} ${ctrl.name ?? ""}`);
}

function isNvidiaController(ctrl: NativeGpuController): boolean {
  return controllerVendor(ctrl) === "nvidia";
}

function normalizePciBusId(raw: string | undefined): string | null {
  const cleaned = (raw ?? "").trim().toLowerCase().replace(/^pci:/, "");
  if (!cleaned || cleaned === "n/a" || cleaned === "[n/a]" || cleaned === "[not supported]") {
    return null;
  }
  const parts = cleaned.split(":");
  if (parts.length === 3) {
    const domain = parts[0]!.replace(/^0+/, "") || "0";
    const bus = parts[1]!.padStart(2, "0");
    return `${domain}:${bus}:${parts[2]!}`;
  }
  if (parts.length === 2) {
    const bus = parts[0]!.padStart(2, "0");
    return `0:${bus}:${parts[1]!}`;
  }
  return cleaned;
}

const LEADING_GPU_BRAND_PREFIX =
  /^(?:(?:nvidia|corporation|corp|geforce|amd|ati|intel)(?:\s+|$))+/;

const GENERIC_GPU_MODEL_PATTERN = /^(?:gpu(?:\s+(?:card)?\d+)?|device\s+[0-9a-f]+)$/;

export function canonicalGpuModel(raw: string | undefined): string {
  const normalized = (raw ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
  if (!normalized) return "";
  return normalized.replace(LEADING_GPU_BRAND_PREFIX, "").trim();
}

function isGenericGpuName(raw: string | undefined): boolean {
  const canonical = canonicalGpuModel(raw);
  return canonical.length === 0 || GENERIC_GPU_MODEL_PATTERN.test(canonical);
}

function mapGraphicsController(ctrl: NativeGpuController, index: number): GpuTelemetry {
  const totalMiB = ctrl.memoryTotal ?? ctrl.vram ?? 0;
  const usedMiB = ctrl.memoryUsed ?? 0;
  const util = hasValidUtilization(ctrl) ? (ctrl.utilizationGpu as number) : 0;
  const entry: GpuTelemetry = {
    index,
    name: ctrl.model || ctrl.name || `GPU ${index}`,
    vendor: controllerVendor(ctrl),
    utilizationPercent: Math.max(0, Math.min(100, round1(util))),
    vramUsedBytes: Math.round(usedMiB * 1024 * 1024),
    vramTotalBytes: Math.round(totalMiB * 1024 * 1024),
  };
  if (typeof ctrl.temperatureGpu === "number" && Number.isFinite(ctrl.temperatureGpu)) {
    entry.temperatureC = round1(ctrl.temperatureGpu);
  }
  if (typeof ctrl.powerDraw === "number" && Number.isFinite(ctrl.powerDraw)) {
    entry.powerWatts = round1(ctrl.powerDraw);
  }
  if (typeof ctrl.powerLimit === "number" && Number.isFinite(ctrl.powerLimit)) {
    entry.powerLimitWatts = round1(ctrl.powerLimit);
  }
  if (typeof ctrl.fanSpeed === "number" && Number.isFinite(ctrl.fanSpeed)) {
    entry.fanPercent = Math.max(0, Math.min(100, round1(ctrl.fanSpeed)));
  }
  return entry;
}

function probeNvidiaSmi(runNvidiaSmi?: () => string | null): NvidiaSmiRow[] {
  try {
    let stdout: string | null;
    if (runNvidiaSmi) {
      stdout = runNvidiaSmi();
    } else {
      const proc = Bun.spawnSync([
        "nvidia-smi",
        "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit,fan.speed,pci.bus_id",
        "--format=csv,noheader,nounits",
      ]);
      stdout = proc.exitCode === 0 ? proc.stdout.toString() : null;
    }
    if (!stdout) return [];

    const lines = stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    const rows: NvidiaSmiRow[] = [];
    for (let i = 0; i < lines.length; i += 1) {
      const parts = lines[i]!.split(",").map((p) => p.trim());
      if (parts.length < 5) continue;
      const num = (idx: number): number | undefined => {
        const val = Number.parseFloat(parts[idx] ?? "");
        return Number.isFinite(val) ? val : undefined;
      };
      const util = num(1) ?? 0;
      const usedMiB = num(2) ?? 0;
      const totalMiB = num(3) ?? 0;
      const gpuIndex = rows.length;
      const gpu: GpuTelemetry = {
        index: gpuIndex,
        name: parts[0] || `NVIDIA GPU ${gpuIndex}`,
        vendor: "nvidia",
        utilizationPercent: Math.max(0, Math.min(100, round1(util))),
        vramUsedBytes: Math.round(usedMiB * 1024 * 1024),
        vramTotalBytes: Math.round(totalMiB * 1024 * 1024),
      };
      const temp = num(4);
      if (temp !== undefined) gpu.temperatureC = round1(temp);
      const power = num(5);
      if (power !== undefined) gpu.powerWatts = round1(power);
      const powerLimit = num(6);
      if (powerLimit !== undefined) gpu.powerLimitWatts = round1(powerLimit);
      const fan = num(7);
      if (fan !== undefined) gpu.fanPercent = Math.max(0, Math.min(100, round1(fan)));
      rows.push({
        gpu,
        busId: normalizePciBusId(parts[8]),
      });
    }
    return rows;
  } catch {
    return [];
  }
}

const pciDeviceNameCache = new Map<string, string | null>();

function readSysfsText(path: string): string | null {
  try {
    const raw = readFileSync(path, "utf8").trim();
    return raw.length > 0 ? raw : null;
  } catch {
    return null;
  }
}

function readSysfsNumber(path: string): number | null {
  const raw = readSysfsText(path);
  if (raw === null) return null;
  const val = Number.parseFloat(raw);
  return Number.isFinite(val) ? val : null;
}

function resolvePciDeviceName(pciSlot: string): string | null {
  const cached = pciDeviceNameCache.get(pciSlot);
  if (cached !== undefined) return cached;
  try {
    const proc = Bun.spawnSync(["lspci", "-s", pciSlot, "-vmm"]);
    if (proc.exitCode !== 0) {
      pciDeviceNameCache.set(pciSlot, null);
      return null;
    }
    let device: string | null = null;
    for (const line of proc.stdout.toString().split(/\r?\n/)) {
      const idx = line.indexOf(":");
      if (idx === -1) continue;
      const key = line.slice(0, idx).trim();
      const val = line.slice(idx + 1).trim();
      if (key === "Device" && val.length > 0) {
        device = val;
        break;
      }
    }
    pciDeviceNameCache.set(pciSlot, device);
    return device;
  } catch {
    pciDeviceNameCache.set(pciSlot, null);
    return null;
  }
}

function inferDrmVendor(
  vendorHex: string | null,
  pciId: string | undefined,
  driver: string,
  name: string,
): GpuVendor {
  const hex = (vendorHex ?? "").toLowerCase().replace(/^0x/, "");
  const pciVendor = (pciId ?? "").split(":")[0]?.toLowerCase() ?? "";
  const id = hex || pciVendor;
  if (id === "1002" || driver === "amdgpu" || driver === "radeon") return "amd";
  if (id === "8086" || driver === "i915" || driver === "xe") return "intel";
  if (id === "10de" || driver === "nvidia" || driver === "nouveau") return "nvidia";
  return inferGpuVendor(name);
}

const TWO_GIB = 2 * 1024 * 1024 * 1024;

export function probeLinuxDrmGpus(options: ProbeLinuxDrmGpusOptions = {}): DrmGpuRow[] {
  const drmRoot = options.drmRoot ?? "/sys/class/drm";
  const resolveName = options.resolvePciName ?? resolvePciDeviceName;

  let entries: string[];
  try {
    entries = readdirSync(drmRoot);
  } catch {
    return [];
  }

  const cards = entries
    .filter((entry) => /^card\d+$/.test(entry))
    .sort((a, b) => Number.parseInt(a.slice(4), 10) - Number.parseInt(b.slice(4), 10));

  const rows: DrmGpuRow[] = [];
  for (const card of cards) {
    const deviceDir = `${drmRoot}/${card}/device`;
    const ueventRaw = readSysfsText(`${deviceDir}/uevent`);
    if (!ueventRaw) continue;

    const uevent = new Map<string, string>();
    for (const line of ueventRaw.split(/\r?\n/)) {
      const eq = line.indexOf("=");
      if (eq === -1) continue;
      uevent.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
    }

    const driver = (uevent.get("DRIVER") ?? "").toLowerCase();
    // NVIDIA proprietary GPUs are queried via nvidia-smi / si.graphics().
    if (driver === "nvidia") continue;

    const gpuBusy = readSysfsNumber(`${deviceDir}/gpu_busy_percent`);
    const vramTotal = Math.max(0, readSysfsNumber(`${deviceDir}/mem_info_vram_total`) ?? 0);
    const vramUsed = Math.max(0, readSysfsNumber(`${deviceDir}/mem_info_vram_used`) ?? 0);
    const gttTotal = Math.max(0, readSysfsNumber(`${deviceDir}/mem_info_gtt_total`) ?? 0);
    const gttUsed = Math.max(0, readSysfsNumber(`${deviceDir}/mem_info_gtt_used`) ?? 0);

    if (gpuBusy === null && vramTotal <= 0 && gttTotal <= 0) continue;

    // Unified memory APUs (e.g. AMD Strix Halo) expose a small UMA carveout in vram_*
    // and the main unified GPU pool in gtt_*. Combine them so VRAM reflects usable GPU memory.
    const isUnifiedMemory =
      gttTotal > 0 &&
      (existsSync(`${deviceDir}/uma`) ||
        (vramTotal > 0 && vramTotal <= TWO_GIB && gttTotal >= vramTotal * 4));

    let vramTotalBytes: number;
    let vramUsedBytes: number;
    if (isUnifiedMemory) {
      vramTotalBytes = Math.round(vramTotal + gttTotal);
      vramUsedBytes = Math.min(vramTotalBytes, Math.round(vramUsed + gttUsed));
    } else if (vramTotal > 0) {
      vramTotalBytes = Math.round(vramTotal);
      vramUsedBytes = Math.min(vramTotalBytes, Math.round(vramUsed));
    } else {
      vramTotalBytes = Math.round(gttTotal);
      vramUsedBytes = Math.min(vramTotalBytes, Math.round(gttUsed));
    }

    const pciSlot = uevent.get("PCI_SLOT_NAME");
    const busId = normalizePciBusId(pciSlot);
    const vendorHex = readSysfsText(`${deviceDir}/vendor`);
    const rawName =
      readSysfsText(`${deviceDir}/product_name`) ??
      readSysfsText(`${deviceDir}/marketing_name`) ??
      (pciSlot ? resolveName(pciSlot) : null);
    const vendor = inferDrmVendor(vendorHex, uevent.get("PCI_ID"), driver, rawName ?? "");
    const name = rawName || `${vendor.toUpperCase()} GPU (${card})`;

    const gpu: GpuTelemetry = {
      index: rows.length,
      name,
      vendor,
      utilizationPercent: Math.max(0, Math.min(100, round1(gpuBusy ?? 0))),
      vramUsedBytes,
      vramTotalBytes,
    };

    try {
      const hwmonDir = `${deviceDir}/hwmon`;
      const hwmons = readdirSync(hwmonDir)
        .filter((d) => /^hwmon\d+$/.test(d))
        .sort((a, b) => Number.parseInt(a.slice(5), 10) - Number.parseInt(b.slice(5), 10));
      const hwmon = hwmons[0] ? `${hwmonDir}/${hwmons[0]}` : null;
      if (hwmon) {
        const tempMilliC = readSysfsNumber(`${hwmon}/temp1_input`);
        if (tempMilliC !== null && tempMilliC > 0) {
          gpu.temperatureC = round1(tempMilliC / 1000);
        }
        const powerMicroW =
          readSysfsNumber(`${hwmon}/power1_average`) ?? readSysfsNumber(`${hwmon}/power1_input`);
        if (powerMicroW !== null && powerMicroW >= 0) {
          gpu.powerWatts = round1(powerMicroW / 1_000_000);
        }
        const powerCapMicroW = readSysfsNumber(`${hwmon}/power1_cap`);
        if (powerCapMicroW !== null && powerCapMicroW > 0) {
          gpu.powerLimitWatts = round1(powerCapMicroW / 1_000_000);
        }
        const pwm = readSysfsNumber(`${hwmon}/pwm1`);
        const pwmMax = readSysfsNumber(`${hwmon}/pwm1_max`);
        if (pwm !== null && pwmMax !== null && pwmMax > 0) {
          gpu.fanPercent = Math.max(0, Math.min(100, round1((pwm / pwmMax) * 100)));
        }
      }
    } catch {
      // hwmon directory is optional on some DRM devices.
    }

    rows.push({ gpu, busId });
  }

  return rows;
}

function mergeNvidiaSmiRowsWithBus(
  controllers: NativeGpuController[],
  smiRows: NvidiaSmiRow[],
): DrmGpuRow[] {
  if (controllers.length === 0) {
    return smiRows.map((row, index) => ({ gpu: { ...row.gpu, index }, busId: row.busId }));
  }

  const nvidiaIndices: number[] = [];
  for (let i = 0; i < controllers.length; i += 1) {
    if (isNvidiaController(controllers[i]!)) {
      nvidiaIndices.push(i);
    }
  }

  const matchedRowByController = new Map<number, NvidiaSmiRow>();
  const usedRowIndices = new Set<number>();

  // Priority 1: Match by normalized PCI bus ID.
  for (const cIdx of nvidiaIndices) {
    const ctrlBusId = normalizePciBusId(controllers[cIdx]!.busAddress);
    if (!ctrlBusId) continue;
    for (let rIdx = 0; rIdx < smiRows.length; rIdx += 1) {
      if (usedRowIndices.has(rIdx)) continue;
      if (smiRows[rIdx]!.busId === ctrlBusId) {
        matchedRowByController.set(cIdx, smiRows[rIdx]!);
        usedRowIndices.add(rIdx);
        break;
      }
    }
  }

  // Priority 2: Match by canonical GPU model name, prioritizing controllers missing utilization.
  const unmatchedByPriority = [
    ...nvidiaIndices.filter(
      (cIdx) => !matchedRowByController.has(cIdx) && !hasValidUtilization(controllers[cIdx]!),
    ),
    ...nvidiaIndices.filter(
      (cIdx) => !matchedRowByController.has(cIdx) && hasValidUtilization(controllers[cIdx]!),
    ),
  ];

  for (const cIdx of unmatchedByPriority) {
    const ctrl = controllers[cIdx]!;
    const ctrlRawName = ctrl.model || ctrl.name || "";
    if (isGenericGpuName(ctrlRawName)) continue;
    const ctrlModel = canonicalGpuModel(ctrlRawName);
    if (!ctrlModel) continue;
    const ctrlBusId = normalizePciBusId(ctrl.busAddress);
    for (let rIdx = 0; rIdx < smiRows.length; rIdx += 1) {
      if (usedRowIndices.has(rIdx)) continue;
      const row = smiRows[rIdx]!;
      if (ctrlBusId !== null && row.busId !== null && ctrlBusId !== row.busId) continue;
      if (isGenericGpuName(row.gpu.name)) continue;
      if (canonicalGpuModel(row.gpu.name) === ctrlModel) {
        matchedRowByController.set(cIdx, row);
        usedRowIndices.add(rIdx);
        break;
      }
    }
  }

  // Priority 3: Positional fallback only for NVIDIA controllers still missing utilization.
  const remainingMissing = nvidiaIndices.filter(
    (cIdx) => !matchedRowByController.has(cIdx) && !hasValidUtilization(controllers[cIdx]!),
  );
  const unusedRowIndices: number[] = [];
  for (let rIdx = 0; rIdx < smiRows.length; rIdx += 1) {
    if (!usedRowIndices.has(rIdx)) {
      unusedRowIndices.push(rIdx);
    }
  }
  if (remainingMissing.length > 0 && unusedRowIndices.length >= remainingMissing.length) {
    for (const cIdx of remainingMissing) {
      const ctrl = controllers[cIdx]!;
      const ctrlBusId = normalizePciBusId(ctrl.busAddress);
      const ctrlName = ctrl.model || ctrl.name || "";
      const ctrlGeneric = isGenericGpuName(ctrlName);
      const matchIdx = unusedRowIndices.find((rIdx) => {
        if (usedRowIndices.has(rIdx)) return false;
        const row = smiRows[rIdx]!;
        const rowBusId = row.busId;
        if (ctrlBusId !== null && rowBusId !== null && ctrlBusId !== rowBusId) return false;
        return ctrlGeneric || isGenericGpuName(row.gpu.name);
      });
      if (matchIdx !== undefined) {
        matchedRowByController.set(cIdx, smiRows[matchIdx]!);
        usedRowIndices.add(matchIdx);
      }
    }
  }

  const emittedBusIds = new Set<string>();
  const merged: DrmGpuRow[] = [];
  for (let i = 0; i < controllers.length; i += 1) {
    const ctrl = controllers[i]!;
    const ctrlBusId = normalizePciBusId(ctrl.busAddress);
    const matched = matchedRowByController.get(i);
    if (matched) {
      const busId = matched.busId ?? ctrlBusId;
      merged.push({ gpu: { ...matched.gpu, index: merged.length }, busId });
      if (matched.busId !== null) emittedBusIds.add(matched.busId);
      if (ctrlBusId !== null) emittedBusIds.add(ctrlBusId);
    } else if (isUsableGraphicsController(ctrl)) {
      merged.push({ gpu: mapGraphicsController(ctrl, merged.length), busId: ctrlBusId });
      if (ctrlBusId !== null) emittedBusIds.add(ctrlBusId);
    }
  }

  for (let rIdx = 0; rIdx < smiRows.length; rIdx += 1) {
    if (usedRowIndices.has(rIdx)) continue;
    const row = smiRows[rIdx]!;
    if (row.busId !== null && emittedBusIds.has(row.busId)) continue;
    merged.push({ gpu: { ...row.gpu, index: merged.length }, busId: row.busId });
    if (row.busId !== null) emittedBusIds.add(row.busId);
  }

  return merged;
}

function mergeDrmRows(baseRows: DrmGpuRow[], drmRows: DrmGpuRow[]): GpuTelemetry[] {
  if (drmRows.length === 0) {
    return baseRows.map((row, index) => ({ ...row.gpu, index }));
  }

  const merged = baseRows.map((row) => ({ gpu: { ...row.gpu }, busId: row.busId }));
  const indexByBusId = new Map<string, number>();
  for (let i = 0; i < merged.length; i += 1) {
    const busId = merged[i]!.busId;
    if (busId !== null && !indexByBusId.has(busId)) {
      indexByBusId.set(busId, i);
    }
  }

  for (const drmRow of drmRows) {
    if (drmRow.busId !== null && indexByBusId.has(drmRow.busId)) {
      const existingIdx = indexByBusId.get(drmRow.busId)!;
      const existing = merged[existingIdx]!;
      if (existing.gpu.vendor !== "nvidia") {
        const preferredName =
          isGenericGpuName(drmRow.gpu.name) && !isGenericGpuName(existing.gpu.name)
            ? existing.gpu.name
            : drmRow.gpu.name;
        merged[existingIdx] = {
          busId: existing.busId,
          gpu: {
            ...existing.gpu,
            ...drmRow.gpu,
            name: preferredName,
          },
        };
      }
      continue;
    }

    const nextIndex = merged.length;
    merged.push({ gpu: { ...drmRow.gpu, index: nextIndex }, busId: drmRow.busId });
    if (drmRow.busId !== null) {
      indexByBusId.set(drmRow.busId, nextIndex);
    }
  }

  return merged.map((row, index) => ({ ...row.gpu, index }));
}

export async function readNativeGpus(deps: ReadNativeGpusDeps = {}): Promise<GpuTelemetry[]> {
  let rawControllers: NativeGpuController[] = [];
  let controllers: NativeGpuController[] = [];
  try {
    const graphics = await (deps.readGraphics ? deps.readGraphics() : si.graphics());
    rawControllers = graphics.controllers;
    controllers = rawControllers.filter(isUsableGraphicsController);
  } catch {
    rawControllers = [];
    controllers = [];
  }

  const needsNvidiaSmi =
    controllers.length === 0 ||
    rawControllers.some((ctrl) => isNvidiaController(ctrl) && !hasValidUtilization(ctrl));

  let baseRows: DrmGpuRow[];
  if (needsNvidiaSmi) {
    const nvidiaRows = probeNvidiaSmi(deps.runNvidiaSmi);
    if (nvidiaRows.length > 0) {
      baseRows = mergeNvidiaSmiRowsWithBus(rawControllers, nvidiaRows);
    } else {
      baseRows = controllers.map((ctrl, index) => ({
        gpu: mapGraphicsController(ctrl, index),
        busId: normalizePciBusId(ctrl.busAddress),
      }));
    }
  } else {
    baseRows = controllers.map((ctrl, index) => ({
      gpu: mapGraphicsController(ctrl, index),
      busId: normalizePciBusId(ctrl.busAddress),
    }));
  }

  const drmRows = deps.readLinuxDrmGpus
    ? deps.readLinuxDrmGpus()
    : deps.readGraphics
      ? []
      : process.platform === "linux"
        ? probeLinuxDrmGpus()
        : [];

  return mergeDrmRows(baseRows, drmRows);
}

export function createBashoSystemProbe(deps: BashoSystemProbeDeps = {}): SystemProbe {
  let cachedCpuModelPromise: Promise<string | undefined> | null = null;
  const getCpuModel = (): Promise<string | undefined> => {
    if (deps.readCpuModel) return deps.readCpuModel();
    if (!cachedCpuModelPromise) {
      cachedCpuModelPromise = si
        .cpu()
        .then((info) => {
          const model = [info.manufacturer, info.brand].filter(Boolean).join(" ").trim();
          return model.length > 0 ? model : undefined;
        })
        .catch(() => undefined);
    }
    return cachedCpuModelPromise;
  };

  return {
    async sample(options?: SystemProbeOptions): Promise<SystemSnapshot> {
      if (options?.signal?.aborted) {
        throw options.signal.reason ?? new DOMException("Aborted", "AbortError");
      }

      const [load, cpuModel, cpuTemp, mem, gpus, diskInputs] = await Promise.all([
        deps.readCurrentLoad ? deps.readCurrentLoad() : si.currentLoad(),
        getCpuModel(),
        deps.readCpuTemp
          ? deps.readCpuTemp()
          : si
              .cpuTemperature()
              .then((t) =>
                typeof t.main === "number" && Number.isFinite(t.main) && t.main > 0
                  ? round1(t.main)
                  : undefined,
              )
              .catch(() => undefined),
        deps.readMem ? deps.readMem() : si.mem(),
        options?.enableGpu === false
          ? Promise.resolve([] as GpuTelemetry[])
          : deps.readGpus
            ? deps.readGpus()
            : readNativeGpus(),
        deps.readDiskInputs
          ? deps.readDiskInputs()
          : Promise.all([
              si.fsSize().catch(() => []),
              si.diskLayout().catch(() => []),
              si.disksIO().catch(() => null),
            ]).then(([fsSize, diskLayout, disksIO]) => ({
              fsSize,
              diskLayout,
              disksIO,
              perDiskIO: readPerDiskIO(),
            })),
      ]);

      if (options?.signal?.aborted) {
        throw options.signal.reason ?? new DOMException("Aborted", "AbortError");
      }

      const rawDisks = computePhysicalDiskEntries(diskInputs);
      const disks: DiskTelemetry[] = rawDisks.map((d) => {
        const devicePath = `/dev/${d.device}`;
        const entry: DiskTelemetry = {
          mount: d.name !== d.device ? `${d.name} (${devicePath})` : devicePath,
          device: devicePath,
          fsType: d.type,
          totalBytes: Math.round(d.totalBytes),
          usedBytes: Math.round(d.usedBytes),
          availableBytes: Math.max(0, Math.round(d.totalBytes - d.usedBytes)),
          iops: d.io.totalIO_sec,
        };
        if (d.io.readBytes_sec !== undefined) {
          entry.readBytesPerSec = d.io.readBytes_sec;
        }
        if (d.io.writeBytes_sec !== undefined) {
          entry.writeBytesPerSec = d.io.writeBytes_sec;
        }
        return entry;
      });

      const loadRaw = deps.loadavg ? deps.loadavg() : osLoadavg();
      const loadAvg: [number, number, number] = [
        round2(loadRaw[0] ?? 0),
        round2(loadRaw[1] ?? 0),
        round2(loadRaw[2] ?? 0),
      ];
      const usedBytes = Math.max(0, mem.total - mem.available);
      const cachedBytes = Math.max(0, (mem.cached ?? 0) + (mem.buffers ?? 0));

      const snapshot: SystemSnapshot = {
        timestamp: (deps.now ?? Date.now)(),
        platform: (deps.platform ?? osPlatform)(),
        uptimeSec: Math.max(0, Math.floor((deps.uptime ?? osUptime)())),
        cpu: {
          usagePercent: Math.max(0, Math.min(100, round1(load.currentLoad))),
          cores: load.cpus.map((c) => Math.max(0, Math.min(100, round1(c.load)))),
          loadAvg,
          ...(cpuTemp !== undefined ? { temperatureC: cpuTemp } : {}),
          ...(cpuModel !== undefined ? { model: cpuModel } : {}),
        },
        memory: {
          totalBytes: Math.max(0, Math.round(mem.total)),
          usedBytes: Math.round(usedBytes),
          freeBytes: Math.max(0, Math.round(mem.free)),
          cachedBytes: Math.round(cachedBytes),
          swapTotalBytes: Math.max(0, Math.round(mem.swaptotal ?? 0)),
          swapUsedBytes: Math.max(0, Math.round(mem.swapused ?? 0)),
        },
        gpus,
        disks,
      };

      if (options?.includeHostname) {
        snapshot.hostname = (deps.hostname ?? osHostname)();
      }

      return snapshot;
    },
  };
}

async function getDiskStats() {
  const [fsSize, diskLayout, disksIO] = await Promise.all([
    si.fsSize().catch(() => []),
    si.diskLayout().catch(() => []),
    si.disksIO().catch(() => null),
  ]);
  const perDiskIO = readPerDiskIO();

  return computeDiskStats({ fsSize, diskLayout, disksIO, perDiskIO });
}

export async function getStats(): Promise<SystemStats> {
  const [cpu, ram, gpu, diskData] = await Promise.all([
    getCpuStats(),
    getRamStats(),
    getGpuStats(),
    getDiskStats().catch(() => ({
      disks: [] as DiskInfo[],
      diskIO: { totalIO_sec: 0, readIO_sec: 0, writeIO_sec: 0 } as DiskIOInfo,
    })),
  ]);
  return { cpu, ram, gpu, ...diskData };
}
