import { readdirSync, readFileSync, realpathSync } from "node:fs";
import si from "systeminformation";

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
}

export interface DiskIOCounters {
  readsCompleted: number;
  writesCompleted: number;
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
    result.set(device, { readsCompleted, writesCompleted });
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
      for (const device of counters.keys()) {
        initial.set(device, { ...ZERO_DISK_IO });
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
        nextRates.set(device, { ...ZERO_DISK_IO });
        continue;
      }
      const readDelta = Math.max(0, curr.readsCompleted - prev.readsCompleted);
      const writeDelta = Math.max(0, curr.writesCompleted - prev.writesCompleted);
      nextRates.set(device, {
        totalIO_sec: Math.round((readDelta + writeDelta) / elapsedSec),
        readIO_sec: Math.round(readDelta / elapsedSec),
        writeIO_sec: Math.round(writeDelta / elapsedSec),
      });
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

export function computeDiskStats(
  params: ComputeDiskStatsParams,
): { disks: DiskInfo[]; diskIO: DiskIOInfo } {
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

  return {
    disks: Array.from(diskMap.values())
      .filter((d) => d.totalSize > 0 && layoutKeys.has(d.device))
      .map((d) => {
        const clampedUsed = Math.min(d.used, d.totalSize);
        const io = params.perDiskIO?.get(d.device) ?? ZERO_DISK_IO;
        return {
          device: d.device,
          name: d.name,
          type: d.type,
          totalSize: Math.round((d.totalSize / 1024 / 1024 / 1024) * 10) / 10,
          used: Math.round((clampedUsed / 1024 / 1024 / 1024) * 10) / 10,
          usePercent: Math.min(Math.round((clampedUsed / d.totalSize) * 100), 100),
          io: {
            totalIO_sec: io.totalIO_sec,
            readIO_sec: io.readIO_sec,
            writeIO_sec: io.writeIO_sec,
          },
        };
      }),
    diskIO: params.disksIO
      ? {
          totalIO_sec: Math.round(params.disksIO.tIO_sec ?? 0),
          readIO_sec: Math.round(params.disksIO.rIO_sec ?? 0),
          writeIO_sec: Math.round(params.disksIO.wIO_sec ?? 0),
        }
      : { totalIO_sec: 0, readIO_sec: 0, writeIO_sec: 0 },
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
