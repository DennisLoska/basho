import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import type { SystemSnapshot } from "@pelen/kit/system";
import {
  computeDiskStats,
  createBashoSystemProbe,
  inferGpuVendor,
  matchPhysicalDisk,
  parseProcDiskstats,
  PerDiskIOTracker,
  probeLinuxDrmGpus,
  readNativeGpus,
  resolveMapperDevice,
} from "../../src/monitors/system";
import type {
  DiskIOInfo,
  DiskLayoutEntry,
  FsSizeEntry,
  MapperResolverDeps,
} from "../../src/monitors/system";
import { createSystemRouter } from "../../src/routes/system";
import { createDemoSystemProbe } from "../../src/security/demo";

const ZERO_IO: DiskIOInfo = { totalIO_sec: 0, readIO_sec: 0, writeIO_sec: 0 };

const GiB = 1024 * 1024 * 1024;

function enoent(path: string): Error {
  const error = new Error(`ENOENT: no such file or directory, open '${path}'`) as NodeJS.ErrnoException;
  error.code = "ENOENT";
  return error;
}

interface MockResolverConfig {
  realpaths?: Record<string, string>;
  dirs?: Record<string, string[]>;
  files?: Record<string, string>;
  lsblk?: Record<string, string | null>;
}

function createResolverDeps(config: MockResolverConfig = {}): MapperResolverDeps {
  const realpaths = config.realpaths ?? {};
  const dirs = config.dirs ?? {};
  const files = config.files ?? {};
  const lsblk = config.lsblk ?? {};

  return {
    realpath(path: string): string {
      if (Object.prototype.hasOwnProperty.call(realpaths, path)) {
        return realpaths[path]!;
      }
      throw enoent(path);
    },
    readDir(path: string): string[] {
      if (Object.prototype.hasOwnProperty.call(dirs, path)) {
        return dirs[path]!;
      }
      throw enoent(path);
    },
    readFile(path: string): string {
      if (Object.prototype.hasOwnProperty.call(files, path)) {
        return files[path]!;
      }
      throw enoent(path);
    },
    runLsblk(devicePath: string): string | null {
      if (Object.prototype.hasOwnProperty.call(lsblk, devicePath)) {
        return lsblk[devicePath] ?? null;
      }
      return null;
    },
  };
}

describe("matchPhysicalDisk", () => {
  const layoutKeys = new Set(["nvme0n1", "nvme0n10", "sda", "sdaa", "sdb", "mmcblk0"]);

  test("matches whole disks and partitions without false prefix collisions", () => {
    expect(matchPhysicalDisk("nvme0n1p2", layoutKeys)).toBe("nvme0n1");
    expect(matchPhysicalDisk("/dev/nvme0n1p2", layoutKeys)).toBe("nvme0n1");
    expect(matchPhysicalDisk("nvme0n10p1", layoutKeys)).toBe("nvme0n10");
    expect(matchPhysicalDisk("/dev/nvme0n10p1", layoutKeys)).toBe("nvme0n10");
    expect(matchPhysicalDisk("/dev/sda", layoutKeys)).toBe("sda");
    expect(matchPhysicalDisk("/dev/sda1", layoutKeys)).toBe("sda");
    expect(matchPhysicalDisk("/dev/sdaa1", layoutKeys)).toBe("sdaa");
    expect(matchPhysicalDisk("/dev/sdb3", layoutKeys)).toBe("sdb");
    expect(matchPhysicalDisk("mmcblk0p2", layoutKeys)).toBe("mmcblk0");
    expect(matchPhysicalDisk("/dev/mmcblk0p2", layoutKeys)).toBe("mmcblk0");
  });

  test("falls back to stripping partition suffixes for disks absent from layoutKeys", () => {
    expect(matchPhysicalDisk("/dev/nvme1n1", layoutKeys)).toBe("nvme1n1");
    expect(matchPhysicalDisk("/dev/nvme1n1p1", layoutKeys)).toBe("nvme1n1");
    expect(matchPhysicalDisk("/dev/sdc2", layoutKeys)).toBe("sdc");
    expect(matchPhysicalDisk("/dev/mmcblk1p3", layoutKeys)).toBe("mmcblk1");
  });
});

describe("resolveMapperDevice", () => {
  const layoutKeys = new Set(["nvme0n1", "sda", "sdb"]);

  test("resolves nested dm slaves via /dev/mapper symlink", () => {
    const deps = createResolverDeps({
      realpaths: { "/dev/mapper/vg-root": "/dev/dm-1" },
      dirs: {
        "/sys/block/dm-1/slaves": ["dm-0"],
        "/sys/block/dm-0/slaves": ["nvme0n1p2"],
      },
    });

    expect(resolveMapperDevice("/dev/mapper/vg-root", layoutKeys, deps)).toEqual({
      canonicalId: "dm:dm-1",
      backingDisks: ["nvme0n1"],
    });
  });

  test("resolves non-symlink /dev/mapper path via /sys/block/*/dm/name", () => {
    const deps = createResolverDeps({
      realpaths: { "/dev/mapper/root": "/dev/mapper/root" },
      dirs: {
        "/sys/block": ["sda", "nvme0n1", "dm-0"],
        "/sys/block/dm-0/slaves": ["nvme0n1p2"],
      },
      files: {
        "/sys/block/dm-0/dm/name": "root\n",
      },
    });

    expect(resolveMapperDevice("/dev/mapper/root", layoutKeys, deps)).toEqual({
      canonicalId: "dm:dm-0",
      backingDisks: ["nvme0n1"],
    });
  });

  test("resolves direct /dev/dm-0 path via /sys/block/dm-0/slaves", () => {
    const deps = createResolverDeps({
      realpaths: { "/dev/dm-0": "/dev/dm-0" },
      dirs: {
        "/sys/block/dm-0/slaves": ["nvme0n1p2"],
      },
    });

    expect(resolveMapperDevice("/dev/dm-0", layoutKeys, deps)).toEqual({
      canonicalId: "dm:dm-0",
      backingDisks: ["nvme0n1"],
    });
  });

  test("terminates cleanly on cyclic /sys/block slave graphs", () => {
    const deps = createResolverDeps({
      realpaths: { "/dev/mapper/cyclic": "/dev/dm-0" },
      dirs: {
        "/sys/block/dm-0/slaves": ["dm-1"],
        "/sys/block/dm-1/slaves": ["dm-0", "nvme0n1p2"],
      },
    });

    expect(resolveMapperDevice("/dev/mapper/cyclic", layoutKeys, deps)).toEqual({
      canonicalId: "dm:dm-0",
      backingDisks: ["nvme0n1"],
    });
  });

  test("falls back to lsblk when realpath and /sys/block throw ENOENT", () => {
    const deps = createResolverDeps({
      lsblk: {
        "/dev/mapper/root": "dm-0 crypt\nnvme0n1p2 part\nnvme0n1 disk\n",
      },
    });

    expect(resolveMapperDevice("/dev/mapper/root", layoutKeys, deps)).toEqual({
      canonicalId: "/dev/mapper/root",
      backingDisks: ["nvme0n1"],
    });
  });
});

describe("computeDiskStats", () => {
  test("computes accurate per-disk stats on a real-world LUKS + btrfs multi-disk host", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/sda", name: "Generic", type: "HD", size: 2000398934016 },
      { device: "/dev/sdb", name: "Extreme Pro DDE1", type: "SSD", size: 500107862016 },
      {
        device: "/dev/nvme0n1",
        name: "KINGSTON OM8TAP42048K1-A00",
        type: "NVMe",
        size: 2048408248320,
      },
    ];

    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/root", size: 1998041448448, used: 1566500081664, use: 78.4 },
      { fs: "/dev/mapper/root", size: 1998041448448, used: 1566500081664, use: 78.4 },
      { fs: "/dev/mapper/root", size: 1998041448448, used: 1566500081664, use: 78.4 },
      { fs: "/dev/mapper/root", size: 1998041448448, used: 1566500081664, use: 78.4 },
      { fs: "/dev/nvme0n1p1", size: 2143281152, used: 1057685504, use: 49.35 },
      { fs: "/dev/sda", size: 2000398934016, used: 800914014208, use: 40.04 },
      { fs: "/dev/sdb2", size: 100000000000, used: 6540910592, use: 6.54 },
      { fs: "/dev/sdb3", size: 400000000000, used: 8589549568, use: 2.15 },
      { fs: "efivarfs", size: 131072, used: 65536, use: 50 },
    ];

    const resolverDeps = createResolverDeps({
      realpaths: { "/dev/mapper/root": "/dev/dm-0" },
      dirs: { "/sys/block/dm-0/slaves": ["nvme0n1p2"] },
    });

    const result = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: null,
      resolverDeps,
    });

    expect(result.disks).toEqual([
      {
        device: "sda",
        name: "sda",
        type: "HD",
        totalSize: 1863,
        used: 745.9,
        usePercent: 40,
        io: ZERO_IO,
      },
      {
        device: "sdb",
        name: "Extreme Pro DDE1",
        type: "SSD",
        totalSize: 465.8,
        used: 14.1,
        usePercent: 3,
        io: ZERO_IO,
      },
      {
        device: "nvme0n1",
        name: "KINGSTON OM8TAP42048K1-A00",
        type: "NVMe",
        totalSize: 1907.7,
        used: 1459.9,
        usePercent: 77,
        io: ZERO_IO,
      },
    ]);
  });

  test("deduplicates mixed /dev/mapper/root and /dev/dm-0 entries for the same dm-0 device", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "Test NVMe", type: "NVMe", size: 1000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/root", size: 900 * GiB, used: 300 * GiB, use: 33.3 },
      { fs: "/dev/dm-0", size: 900 * GiB, used: 300 * GiB, use: 33.3 },
    ];
    const resolverDeps = createResolverDeps({
      realpaths: {
        "/dev/mapper/root": "/dev/dm-0",
        "/dev/dm-0": "/dev/dm-0",
      },
      dirs: {
        "/sys/block/dm-0/slaves": ["nvme0n1p2"],
      },
    });

    const { disks } = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: null,
      resolverDeps,
    });

    expect(disks).toEqual([
      {
        device: "nvme0n1",
        name: "Test NVMe",
        type: "NVMe",
        totalSize: 1000,
        used: 300,
        usePercent: 30,
        io: ZERO_IO,
      },
    ]);
  });

  test("maps multiple mapper devices backed by different physical disks independently", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "System NVMe", type: "NVMe", size: 1000 * GiB },
      { device: "/dev/sda", name: "Vault SSD", type: "SSD", size: 2000 * GiB },
      { device: "/dev/sdb", name: "Scratch HDD", type: "HD", size: 500 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/root", size: 950 * GiB, used: 400 * GiB, use: 42.1 },
      { fs: "/dev/mapper/vault", size: 1950 * GiB, used: 500 * GiB, use: 25.6 },
      { fs: "/dev/sdb1", size: 500 * GiB, used: 100 * GiB, use: 20 },
    ];
    const resolverDeps = createResolverDeps({
      realpaths: {
        "/dev/mapper/root": "/dev/dm-0",
        "/dev/mapper/vault": "/dev/dm-1",
      },
      dirs: {
        "/sys/block/dm-0/slaves": ["nvme0n1p2"],
        "/sys/block/dm-1/slaves": ["sda1"],
      },
    });

    const { disks } = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: null,
      resolverDeps,
    });

    expect(disks).toEqual([
      {
        device: "nvme0n1",
        name: "System NVMe",
        type: "NVMe",
        totalSize: 1000,
        used: 400,
        usePercent: 40,
        io: ZERO_IO,
      },
      {
        device: "sda",
        name: "Vault SSD",
        type: "SSD",
        totalSize: 2000,
        used: 500,
        usePercent: 25,
        io: ZERO_IO,
      },
      {
        device: "sdb",
        name: "Scratch HDD",
        type: "HD",
        totalSize: 500,
        used: 100,
        usePercent: 20,
        io: ZERO_IO,
      },
    ]);
  });

  test("sums distinct mapper volumes backed by the same physical disk", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "LVM NVMe", type: "NVMe", size: 1000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/vg-root", size: 200 * GiB, used: 120 * GiB, use: 60 },
      { fs: "/dev/mapper/vg-home", size: 700 * GiB, used: 380 * GiB, use: 54.3 },
    ];
    const resolverDeps = createResolverDeps({
      realpaths: {
        "/dev/mapper/vg-root": "/dev/dm-1",
        "/dev/mapper/vg-home": "/dev/dm-2",
      },
      dirs: {
        "/sys/block/dm-1/slaves": ["dm-0"],
        "/sys/block/dm-2/slaves": ["dm-0"],
        "/sys/block/dm-0/slaves": ["nvme0n1p2"],
      },
    });

    const { disks } = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: null,
      resolverDeps,
    });

    expect(disks).toEqual([
      {
        device: "nvme0n1",
        name: "LVM NVMe",
        type: "NVMe",
        totalSize: 1000,
        used: 500,
        usePercent: 50,
        io: ZERO_IO,
      },
    ]);
  });

  test("distributes a multi-disk mapper volume proportionally by backing disk capacity", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/sda", name: "Pool Disk A", type: "SSD", size: 1000 * GiB },
      { device: "/dev/sdb", name: "Pool Disk B", type: "SSD", size: 3000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/vg-pool", size: 4000 * GiB, used: 800 * GiB, use: 20 },
    ];
    const resolverDeps = createResolverDeps({
      realpaths: {
        "/dev/mapper/vg-pool": "/dev/dm-5",
      },
      dirs: {
        "/sys/block/dm-5/slaves": ["sda1", "sdb1"],
      },
    });

    const { disks } = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: null,
      resolverDeps,
    });

    expect(disks).toEqual([
      {
        device: "sda",
        name: "Pool Disk A",
        type: "SSD",
        totalSize: 1000,
        used: 200,
        usePercent: 20,
        io: ZERO_IO,
      },
      {
        device: "sdb",
        name: "Pool Disk B",
        type: "SSD",
        totalSize: 3000,
        used: 600,
        usePercent: 20,
        io: ZERO_IO,
      },
    ]);
  });

  test("falls back gracefully on a multi-disk host when slave resolution is unavailable", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/sda", name: "Data Disk", type: "HD", size: 2000 * GiB },
      { device: "/dev/nvme0n1", name: "Boot NVMe", type: "NVMe", size: 1000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/sda1", size: 2000 * GiB, used: 800 * GiB, use: 40 },
      { fs: "/dev/nvme0n1p1", size: 20 * GiB, used: 10 * GiB, use: 50 },
      { fs: "/dev/mapper/root", size: 980 * GiB, used: 750 * GiB, use: 76.5 },
    ];
    const resolverDeps = createResolverDeps();

    const { disks } = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: null,
      resolverDeps,
    });

    expect(disks).toEqual([
      {
        device: "sda",
        name: "Data Disk",
        type: "HD",
        totalSize: 2000,
        used: 800,
        usePercent: 40,
        io: ZERO_IO,
      },
      {
        device: "nvme0n1",
        name: "Boot NVMe",
        type: "NVMe",
        totalSize: 1000,
        used: 10,
        usePercent: 1,
        io: ZERO_IO,
      },
    ]);
  });

  test("attributes deduplicated mapper usage to the sole disk on a single-disk host when slave resolution is unavailable", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "Sole NVMe", type: "NVMe", size: 1000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/root", size: 990 * GiB, used: 600 * GiB, use: 60.6 },
      { fs: "/dev/mapper/root", size: 990 * GiB, used: 600 * GiB, use: 60.6 },
      { fs: "/dev/nvme0n1p1", size: 2 * GiB, used: 1 * GiB, use: 50 },
    ];
    const resolverDeps = createResolverDeps();

    const { disks } = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: null,
      resolverDeps,
    });

    expect(disks).toEqual([
      {
        device: "nvme0n1",
        name: "Sole NVMe",
        type: "NVMe",
        totalSize: 1000,
        used: 601,
        usePercent: 60,
        io: ZERO_IO,
      },
    ]);
  });

  test("deduplicates non-mapper btrfs subvolumes mounted from the same partition", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/sda", name: "Btrfs Disk", type: "SSD", size: 1000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/sda1", size: 1000 * GiB, used: 250 * GiB, use: 25 },
      { fs: "/dev/sda1", size: 1000 * GiB, used: 250 * GiB, use: 25 },
    ];

    const { disks } = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: null,
      resolverDeps: createResolverDeps(),
    });

    expect(disks).toEqual([
      {
        device: "sda",
        name: "Btrfs Disk",
        type: "SSD",
        totalSize: 1000,
        used: 250,
        usePercent: 25,
        io: ZERO_IO,
      },
    ]);
  });

  test("rounds disksIO metrics and falls back to zeros when null", () => {
    const diskLayout: DiskLayoutEntry[] = [];
    const fsSize: FsSizeEntry[] = [];
    const resolverDeps = createResolverDeps();

    const rounded = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: { tIO_sec: 123.6, rIO_sec: 45.4, wIO_sec: 78.5 },
      resolverDeps,
    });
    expect(rounded.diskIO).toEqual({
      totalIO_sec: 124,
      readIO_sec: 45,
      writeIO_sec: 79,
    });

    const nullFields = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: { tIO_sec: null, rIO_sec: null, wIO_sec: null },
      resolverDeps,
    });
    expect(nullFields.diskIO).toEqual({
      totalIO_sec: 0,
      readIO_sec: 0,
      writeIO_sec: 0,
    });

    const missing = computeDiskStats({
      fsSize,
      diskLayout,
      disksIO: null,
      resolverDeps,
    });
    expect(missing.diskIO).toEqual({
      totalIO_sec: 0,
      readIO_sec: 0,
      writeIO_sec: 0,
    });
  });

  test("attaches independent per-disk I/O rates to each physical disk", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "Primary NVMe", type: "NVMe", size: 1000 * GiB },
      { device: "/dev/sda", name: "Archive HDD", type: "HD", size: 2000 * GiB },
      { device: "/dev/sdb", name: "Scratch SSD", type: "SSD", size: 500 * GiB },
    ];
    const perDiskIO = new Map<string, DiskIOInfo>([
      ["nvme0n1", { totalIO_sec: 420, readIO_sec: 300, writeIO_sec: 120 }],
      ["sda", { totalIO_sec: 0, readIO_sec: 0, writeIO_sec: 0 }],
    ]);

    const { disks } = computeDiskStats({
      fsSize: [],
      diskLayout,
      disksIO: { tIO_sec: 420, rIO_sec: 300, wIO_sec: 120 },
      perDiskIO,
      resolverDeps: createResolverDeps(),
    });

    expect(disks.map((d) => ({ device: d.device, io: d.io }))).toEqual([
      { device: "nvme0n1", io: { totalIO_sec: 420, readIO_sec: 300, writeIO_sec: 120 } },
      { device: "sda", io: { totalIO_sec: 0, readIO_sec: 0, writeIO_sec: 0 } },
      { device: "sdb", io: { totalIO_sec: 0, readIO_sec: 0, writeIO_sec: 0 } },
    ]);
  });
});

describe("parseProcDiskstats", () => {
  test("parses completed read and write counters per block device", () => {
    const sample = [
      " 259       0 nvme0n1 1000 10 20000 500 2500 30 40000 800 0 100 1300 0 0 0 0 0 0",
      "   8       0 sda 42 0 840 12 7 1 56 3 0 5 15",
      "   8      16 sdb 0 0 0 0 0 0 0 0 0 0 0",
      "malformed short line",
      "",
    ].join("\n");

    const parsed = parseProcDiskstats(sample);
    expect(parsed.get("nvme0n1")).toEqual({
      readsCompleted: 1000,
      writesCompleted: 2500,
      sectorsRead: 20000,
      sectorsWritten: 40000,
    });
    expect(parsed.get("sda")).toEqual({
      readsCompleted: 42,
      writesCompleted: 7,
      sectorsRead: 840,
      sectorsWritten: 56,
    });
    expect(parsed.get("sdb")).toEqual({
      readsCompleted: 0,
      writesCompleted: 0,
      sectorsRead: 0,
      sectorsWritten: 0,
    });
    expect(parsed.size).toBe(3);
  });
});

describe("PerDiskIOTracker", () => {
  test("computes independent per-disk IOPS across samples and guards rapid calls and resets", () => {
    const tracker = new PerDiskIOTracker(250);

    const first = tracker.sample(
      new Map([
        ["nvme0n1", { readsCompleted: 1000, writesCompleted: 500 }],
        ["sda", { readsCompleted: 200, writesCompleted: 100 }],
      ]),
      1_000,
    );
    expect(first.get("nvme0n1")).toEqual(ZERO_IO);
    expect(first.get("sda")).toEqual(ZERO_IO);

    const second = tracker.sample(
      new Map([
        ["nvme0n1", { readsCompleted: 1400, writesCompleted: 700 }],
        ["sda", { readsCompleted: 200, writesCompleted: 100 }],
        ["sdb", { readsCompleted: 50, writesCompleted: 20 }],
      ]),
      3_000,
    );
    expect(second.get("nvme0n1")).toEqual({ totalIO_sec: 300, readIO_sec: 200, writeIO_sec: 100 });
    expect(second.get("sda")).toEqual(ZERO_IO);
    expect(second.get("sdb")).toEqual(ZERO_IO);

    // Rapid call within minIntervalMs reuses last computed rates without corrupting baseline.
    const rapid = tracker.sample(
      new Map([
        ["nvme0n1", { readsCompleted: 1405, writesCompleted: 705 }],
        ["sda", { readsCompleted: 200, writesCompleted: 100 }],
        ["sdb", { readsCompleted: 50, writesCompleted: 20 }],
      ]),
      3_050,
    );
    expect(rapid.get("nvme0n1")).toEqual({ totalIO_sec: 300, readIO_sec: 200, writeIO_sec: 100 });

    // Counter reset clamps negative deltas to zero instead of producing negative rates.
    const wrapped = tracker.sample(
      new Map([
        ["nvme0n1", { readsCompleted: 10, writesCompleted: 5 }],
        ["sda", { readsCompleted: 220, writesCompleted: 140 }],
        ["sdb", { readsCompleted: 50, writesCompleted: 20 }],
      ]),
      5_000,
    );
    expect(wrapped.get("nvme0n1")).toEqual(ZERO_IO);
    expect(wrapped.get("sda")).toEqual({ totalIO_sec: 30, readIO_sec: 10, writeIO_sec: 20 });
  });
});

describe("PerDiskIOTracker byte throughput", () => {
  test("computes readBytes_sec and writeBytes_sec from 512-byte sectors", () => {
    const tracker = new PerDiskIOTracker(250);

    const first = tracker.sample(
      new Map([
        [
          "nvme0n1",
          {
            readsCompleted: 100,
            writesCompleted: 50,
            sectorsRead: 2_000,
            sectorsWritten: 1_000,
          },
        ],
      ]),
      1_000,
    );
    expect(first.get("nvme0n1")).toEqual({
      totalIO_sec: 0,
      readIO_sec: 0,
      writeIO_sec: 0,
      readBytes_sec: 0,
      writeBytes_sec: 0,
    });

    // +4000 read sectors = 2,048,000 bytes over 2s = 1,024,000 B/s
    // +1000 write sectors = 512,000 bytes over 2s = 256,000 B/s
    const second = tracker.sample(
      new Map([
        [
          "nvme0n1",
          {
            readsCompleted: 300,
            writesCompleted: 150,
            sectorsRead: 6_000,
            sectorsWritten: 2_000,
          },
        ],
      ]),
      3_000,
    );
    expect(second.get("nvme0n1")).toEqual({
      totalIO_sec: 150,
      readIO_sec: 100,
      writeIO_sec: 50,
      readBytes_sec: 1_024_000,
      writeBytes_sec: 256_000,
    });
  });
});

describe("createBashoSystemProbe", () => {
  test("maps LVM/mapper physical disks, CPU, memory, and GPU into a canonical SystemSnapshot", async () => {
    const probe = createBashoSystemProbe({
      now: () => 1_764_000_000_000,
      platform: () => "linux",
      uptime: () => 86_400,
      loadavg: () => [1.25, 0.9, 0.75],
      hostname: () => "workstation-test",
      readCurrentLoad: async () => ({
        currentLoad: 32.4,
        cpus: [{ load: 20.1 }, { load: 44.7 }],
      }),
      readCpuModel: async () => "AMD Ryzen 9 7950X",
      readCpuTemp: async () => 58.2,
      readMem: async () => ({
        total: 32 * GiB,
        available: 20 * GiB,
        free: 12 * GiB,
        cached: 6 * GiB,
        buffers: 2 * GiB,
        swaptotal: 8 * GiB,
        swapused: 1 * GiB,
      }),
      readGpus: async () => [
        {
          index: 0,
          name: "NVIDIA GeForce RTX 4090",
          vendor: "nvidia",
          utilizationPercent: 48,
          vramUsedBytes: 8 * GiB,
          vramTotalBytes: 24 * GiB,
          temperatureC: 61,
          powerWatts: 185,
          powerLimitWatts: 450,
          fanPercent: 42,
        },
      ],
      readDiskInputs: async () => ({
        diskLayout: [
          {
            device: "/dev/nvme0n1",
            name: "Samsung 990 Pro",
            type: "NVMe",
            size: 1000 * GiB,
          },
        ],
        fsSize: [
          { fs: "/dev/mapper/root", size: 950 * GiB, used: 400 * GiB, use: 42.1 },
          { fs: "/dev/mapper/root", size: 950 * GiB, used: 400 * GiB, use: 42.1 },
        ],
        disksIO: { tIO_sec: 180, rIO_sec: 120, wIO_sec: 60 },
        perDiskIO: new Map([
          [
            "nvme0n1",
            {
              totalIO_sec: 180,
              readIO_sec: 120,
              writeIO_sec: 60,
              readBytes_sec: 2_097_152,
              writeBytes_sec: 1_048_576,
            },
          ],
        ]),
        resolverDeps: createResolverDeps({
          realpaths: { "/dev/mapper/root": "/dev/dm-0" },
          dirs: { "/sys/block/dm-0/slaves": ["nvme0n1p2"] },
        }),
      }),
    });

    const snap = await probe.sample({ includeHostname: false, enableGpu: true });
    expect(snap.timestamp).toBe(1_764_000_000_000);
    expect(snap.platform).toBe("linux");
    expect(snap.hostname).toBeUndefined();
    expect(snap.uptimeSec).toBe(86_400);
    expect(snap.cpu).toEqual({
      usagePercent: 32.4,
      cores: [20.1, 44.7],
      loadAvg: [1.25, 0.9, 0.75],
      temperatureC: 58.2,
      model: "AMD Ryzen 9 7950X",
    });
    expect(snap.memory).toEqual({
      totalBytes: 32 * GiB,
      usedBytes: 12 * GiB,
      freeBytes: 12 * GiB,
      cachedBytes: 8 * GiB,
      swapTotalBytes: 8 * GiB,
      swapUsedBytes: 1 * GiB,
    });
    expect(snap.gpus).toHaveLength(1);
    expect(snap.gpus[0]?.vendor).toBe("nvidia");
    expect(snap.disks).toEqual([
      {
        mount: "Samsung 990 Pro (/dev/nvme0n1)",
        device: "/dev/nvme0n1",
        fsType: "NVMe",
        totalBytes: 1000 * GiB,
        usedBytes: 400 * GiB,
        availableBytes: 600 * GiB,
        readBytesPerSec: 2_097_152,
        writeBytesPerSec: 1_048_576,
        iops: 180,
      },
    ]);

    const withHostNoGpu = await probe.sample({ includeHostname: true, enableGpu: false });
    expect(withHostNoGpu.hostname).toBe("workstation-test");
    expect(withHostNoGpu.gpus).toEqual([]);
  });
});

describe("createSystemRouter & createDemoSystemProbe", () => {
  test("serves GET /api/system JSON and GET /api/system/stream SSE with no-store", async () => {
    const shutdown = new AbortController();
    const router = createSystemRouter({
      probe: createDemoSystemProbe(),
      minIntervalMs: 0,
      intervalMs: 50,
      heartbeatMs: 0,
      shutdownSignal: shutdown.signal,
    });

    const jsonRes = await router.request("http://localhost/system");
    expect(jsonRes.status).toBe(200);
    expect(jsonRes.headers.get("cache-control")).toContain("no-store");
    const body = (await jsonRes.json()) as SystemSnapshot;
    expect(body.platform).toBe("linux");
    expect(body.cpu.cores).toHaveLength(8);
    expect(body.gpus).toHaveLength(1);
    expect(body.disks).toHaveLength(2);
    expect(body.disks[0]?.readBytesPerSec).toBeGreaterThan(0);

    const sseRes = await router.request("http://localhost/system/stream");
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get("content-type")).toContain("text/event-stream");
    expect(sseRes.headers.get("cache-control")).toContain("no-store");
    const reader = sseRes.body!.getReader();
    const firstChunk = new TextDecoder().decode((await reader.read()).value);
    expect(firstChunk).toContain("event: snapshot");
    expect(firstChunk).toContain('"usagePercent"');
    shutdown.abort();
    await reader.cancel();

    const afterShutdown = await router.request("http://localhost/system/stream");
    expect(afterShutdown.status).toBe(503);
  });
});

describe("inferGpuVendor", () => {
  test("classifies Intel Corporation as intel and standalone ATI as amd", () => {
    expect(inferGpuVendor("Intel Corporation UHD Graphics")).toBe("intel");
    expect(inferGpuVendor("ATI Radeon HD")).toBe("amd");
    expect(inferGpuVendor("ATI Technologies Inc. Mobility FireGL")).toBe("amd");
    expect(inferGpuVendor("Advanced Micro Devices, Inc. [AMD/ATI] Navi 31")).toBe("amd");
    expect(inferGpuVendor("NVIDIA Corporation GeForce RTX 4090")).toBe("nvidia");
    expect(inferGpuVendor("Apple M3 Max")).toBe("apple");
    expect(inferGpuVendor("Generic Corporation VGA")).toBe("unknown");
    expect(inferGpuVendor(undefined)).toBe("unknown");
  });
});

describe("readNativeGpus", () => {
  test("never substitutes VRAM occupancy for missing utilizationGpu and prefers nvidia-smi when available", async () => {
    const controllerWithMissingUtil = {
      model: "NVIDIA GeForce RTX 4090",
      vendor: "NVIDIA Corporation",
      vram: 8192,
      memoryTotal: 8192,
      memoryUsed: 4096, // 50% VRAM used
      utilizationGpu: undefined,
      temperatureGpu: 55,
    };

    // When nvidia-smi provides real telemetry, prefer it over incomplete si.graphics() data.
    let nvidiaSmiCalls = 0;
    const fromNvidiaSmi = await readNativeGpus({
      readGraphics: async () => ({ controllers: [controllerWithMissingUtil] }),
      runNvidiaSmi: () => {
        nvidiaSmiCalls += 1;
        return "NVIDIA GeForce RTX 4090, 14, 4096, 8192, 55, 120.5, 450.0, 35\n";
      },
    });
    expect(nvidiaSmiCalls).toBe(1);
    expect(fromNvidiaSmi).toHaveLength(1);
    expect(fromNvidiaSmi[0]?.utilizationPercent).toBe(14);
    expect(fromNvidiaSmi[0]?.vramUsedBytes).toBe(4096 * 1024 * 1024);
    expect(fromNvidiaSmi[0]?.vramTotalBytes).toBe(8192 * 1024 * 1024);

    // When nvidia-smi is unavailable, fall back to 0 (never 50% VRAM occupancy).
    const fallback = await readNativeGpus({
      readGraphics: async () => ({ controllers: [controllerWithMissingUtil] }),
      runNvidiaSmi: () => null,
    });
    expect(fallback).toHaveLength(1);
    expect(fallback[0]?.utilizationPercent).toBe(0);
    expect(fallback[0]?.utilizationPercent).not.toBe(50);
    expect(fallback[0]?.vramUsedBytes).toBe(4096 * 1024 * 1024);
    expect(fallback[0]?.vramTotalBytes).toBe(8192 * 1024 * 1024);

    // When si.graphics() already includes real utilizationGpu, use it without calling nvidia-smi.
    let skippedNvidiaCalls = 0;
    const withRealUtil = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [{ ...controllerWithMissingUtil, utilizationGpu: 37 }],
      }),
      runNvidiaSmi: () => {
        skippedNvidiaCalls += 1;
        return null;
      },
    });
    expect(skippedNvidiaCalls).toBe(0);
    expect(withRealUtil).toHaveLength(1);
    expect(withRealUtil[0]?.utilizationPercent).toBe(37);
  });

  test("preserves non-NVIDIA GPUs and merges nvidia-smi fallback telemetry with sequential indices", async () => {
    let nvidiaSmiCalls = 0;
    const gpus = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "Intel Iris Xe Graphics",
            vendor: "Intel Corporation",
            vram: 2048,
            memoryTotal: 2048,
            memoryUsed: 512,
            utilizationGpu: 12,
            temperatureGpu: 44,
          },
          {
            model: "NVIDIA GeForce RTX 4070",
            vendor: "NVIDIA Corporation",
            vram: 8192,
            memoryTotal: 8192,
            memoryUsed: 2048,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () => {
        nvidiaSmiCalls += 1;
        return "NVIDIA GeForce RTX 4070, 64, 3072, 8192, 68, 140.0, 200.0, 52\n";
      },
    });

    expect(nvidiaSmiCalls).toBe(1);
    expect(gpus).toEqual([
      {
        index: 0,
        name: "Intel Iris Xe Graphics",
        vendor: "intel",
        utilizationPercent: 12,
        vramUsedBytes: 512 * 1024 * 1024,
        vramTotalBytes: 2048 * 1024 * 1024,
        temperatureC: 44,
      },
      {
        index: 1,
        name: "NVIDIA GeForce RTX 4070",
        vendor: "nvidia",
        utilizationPercent: 64,
        vramUsedBytes: 3072 * 1024 * 1024,
        vramTotalBytes: 8192 * 1024 * 1024,
        temperatureC: 68,
        powerWatts: 140,
        powerLimitWatts: 200,
        fanPercent: 52,
      },
    ]);
  });

  test("skips nvidia-smi when only non-NVIDIA controllers are present and falls back when graphics returns zero controllers", async () => {
    let nvidiaSmiCalls = 0;
    const nonNvidiaOnly = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "Intel UHD Graphics 770",
            vendor: "Intel Corporation",
            vram: 1024,
            memoryTotal: 1024,
            memoryUsed: 256,
            utilizationGpu: undefined,
          },
          {
            model: "AMD Radeon RX 7900 XTX",
            vendor: "AMD",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 4096,
            utilizationGpu: 25,
          },
        ],
      }),
      runNvidiaSmi: () => {
        nvidiaSmiCalls += 1;
        return "NVIDIA GeForce RTX 4090, 99, 1024, 24576, 70, 300.0, 450.0, 60\n";
      },
    });

    expect(nvidiaSmiCalls).toBe(0);
    expect(nonNvidiaOnly).toHaveLength(2);
    expect(nonNvidiaOnly[0]).toMatchObject({
      index: 0,
      vendor: "intel",
      utilizationPercent: 0,
    });
    expect(nonNvidiaOnly[1]).toMatchObject({
      index: 1,
      vendor: "amd",
      utilizationPercent: 25,
    });

    const fromEmptyGraphics = await readNativeGpus({
      readGraphics: async () => ({ controllers: [] }),
      runNvidiaSmi: () => "NVIDIA GeForce RTX 4090, 42, 4096, 24576, 61, 180.0, 450.0, 40\n",
    });
    expect(fromEmptyGraphics).toHaveLength(1);
    expect(fromEmptyGraphics[0]).toMatchObject({
      index: 0,
      vendor: "nvidia",
      utilizationPercent: 42,
    });
  });

  test("preserves unmatched NVIDIA controllers with valid telemetry when nvidia-smi returns partial output", async () => {
    const gpus = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "NVIDIA GeForce RTX 4090",
            vendor: "NVIDIA Corporation",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 6144,
            utilizationGpu: 38,
            temperatureGpu: 61,
            powerDraw: 195,
            powerLimit: 450,
            fanSpeed: 40,
          },
          {
            model: "NVIDIA GeForce RTX 3090",
            vendor: "NVIDIA Corporation",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 2048,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        "NVIDIA GeForce RTX 3090, 72, 10240, 24576, 69, 285.5, 350.0, 64\n",
    });

    expect(gpus).toEqual([
      {
        index: 0,
        name: "NVIDIA GeForce RTX 4090",
        vendor: "nvidia",
        utilizationPercent: 38,
        vramUsedBytes: 6144 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
        temperatureC: 61,
        powerWatts: 195,
        powerLimitWatts: 450,
        fanPercent: 40,
      },
      {
        index: 1,
        name: "NVIDIA GeForce RTX 3090",
        vendor: "nvidia",
        utilizationPercent: 72,
        vramUsedBytes: 10240 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
        temperatureC: 69,
        powerWatts: 285.5,
        powerLimitWatts: 350,
        fanPercent: 64,
      },
    ]);
  });

  test("matches identical NVIDIA GPU models by normalized PCI bus ID", async () => {
    const partialBusMatch = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "NVIDIA GeForce RTX 4090",
            vendor: "NVIDIA Corporation",
            busAddress: "0000:01:00.0",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 4096,
            utilizationGpu: 27,
            temperatureGpu: 54,
          },
          {
            model: "NVIDIA GeForce RTX 4090",
            vendor: "NVIDIA Corporation",
            busAddress: "0000:0A:00.0",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 1024,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        "NVIDIA GeForce RTX 4090, 84, 16384, 24576, 73, 360.0, 450.0, 71, 00000000:0a:00.0\n",
    });

    expect(partialBusMatch).toEqual([
      {
        index: 0,
        name: "NVIDIA GeForce RTX 4090",
        vendor: "nvidia",
        utilizationPercent: 27,
        vramUsedBytes: 4096 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
        temperatureC: 54,
      },
      {
        index: 1,
        name: "NVIDIA GeForce RTX 4090",
        vendor: "nvidia",
        utilizationPercent: 84,
        vramUsedBytes: 16384 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
        temperatureC: 73,
        powerWatts: 360,
        powerLimitWatts: 450,
        fanPercent: 71,
      },
    ]);

    const reversedBusMatch = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "NVIDIA GeForce RTX 4090",
            vendor: "NVIDIA Corporation",
            busAddress: "01:00.0",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 2048,
            utilizationGpu: undefined,
          },
          {
            model: "NVIDIA GeForce RTX 4090",
            vendor: "NVIDIA Corporation",
            busAddress: "0000:02:00.0",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 8192,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        [
          "NVIDIA GeForce RTX 4090, 91, 20480, 24576, 76, 390.0, 450.0, 80, 00000000:02:00.0",
          "NVIDIA GeForce RTX 4090, 15, 2048, 24576, 48, 95.0, 450.0, 30, 00000000:01:00.0",
        ].join("\n"),
    });

    expect(reversedBusMatch.map((g) => ({ index: g.index, util: g.utilizationPercent, temp: g.temperatureC }))).toEqual([
      { index: 0, util: 15, temp: 48 },
      { index: 1, util: 91, temp: 76 },
    ]);
  });

  test("falls back by order only for missing-utilization NVIDIA controllers and appends extra nvidia-smi rows when nvidia-smi has more GPUs", async () => {
    const positionalForMissingOnly = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "NVIDIA GeForce RTX 4090",
            vendor: "NVIDIA Corporation",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 4096,
            utilizationGpu: 33,
            temperatureGpu: 58,
          },
          {
            model: "NVIDIA Device 2204",
            vendor: "NVIDIA Corporation",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 1024,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        "NVIDIA GeForce RTX 3090, 66, 8192, 24576, 65, 250.0, 350.0, 55\n",
    });

    expect(positionalForMissingOnly).toHaveLength(2);
    expect(positionalForMissingOnly[0]).toMatchObject({
      index: 0,
      name: "NVIDIA GeForce RTX 4090",
      utilizationPercent: 33,
      temperatureC: 58,
    });
    expect(positionalForMissingOnly[1]).toMatchObject({
      index: 1,
      name: "NVIDIA GeForce RTX 3090",
      utilizationPercent: 66,
      temperatureC: 65,
    });

    const extraSmiGpu = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "NVIDIA GeForce RTX 4090",
            vendor: "NVIDIA Corporation",
            busAddress: "0000:01:00.0",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 4096,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        [
          "NVIDIA GeForce RTX 4090, 44, 6144, 24576, 62, 210.0, 450.0, 45, 00000000:01:00.0",
          "NVIDIA GeForce RTX 3090, 77, 12288, 24576, 70, 300.0, 350.0, 68, 00000000:02:00.0",
        ].join("\n"),
    });

    expect(extraSmiGpu.map((g) => ({ index: g.index, name: g.name, util: g.utilizationPercent }))).toEqual([
      { index: 0, name: "NVIDIA GeForce RTX 4090", util: 44 },
      { index: 1, name: "NVIDIA GeForce RTX 3090", util: 77 },
    ]);
  });

  test("matches raw NVIDIA controllers with zero vram and missing telemetry by PCI bus ID before filtering", async () => {
    const gpus = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "NVIDIA GeForce RTX 3090",
            vendor: "NVIDIA Corporation",
            busAddress: "0000:01:00.0",
            vram: 0,
            memoryTotal: undefined,
            utilizationGpu: undefined,
          },
          {
            model: "NVIDIA GeForce RTX 4090",
            vendor: "NVIDIA Corporation",
            busAddress: "0000:02:00.0",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 6144,
            utilizationGpu: 41,
            temperatureGpu: 59,
            powerDraw: 205,
            powerLimit: 450,
            fanSpeed: 43,
          },
        ],
      }),
      runNvidiaSmi: () =>
        "NVIDIA GeForce RTX 3090, 74, 10240, 24576, 68, 290.5, 350.0, 62, 00000000:01:00.0\n",
    });

    expect(gpus).toEqual([
      {
        index: 0,
        name: "NVIDIA GeForce RTX 3090",
        vendor: "nvidia",
        utilizationPercent: 74,
        vramUsedBytes: 10240 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
        temperatureC: 68,
        powerWatts: 290.5,
        powerLimitWatts: 350,
        fanPercent: 62,
      },
      {
        index: 1,
        name: "NVIDIA GeForce RTX 4090",
        vendor: "nvidia",
        utilizationPercent: 41,
        vramUsedBytes: 6144 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
        temperatureC: 59,
        powerWatts: 205,
        powerLimitWatts: 450,
        fanPercent: 43,
      },
    ]);
  });

  test("does not overwrite a known NVIDIA model with a conflicting nvidia-smi model during positional fallback", async () => {
    const gpus = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "NVIDIA GeForce RTX 3090",
            vendor: "NVIDIA Corporation",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 4096,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        "NVIDIA GeForce RTX 4070, 63, 3072, 12288, 65, 160.0, 200.0, 50\n",
    });

    expect(gpus).toEqual([
      {
        index: 0,
        name: "NVIDIA GeForce RTX 3090",
        vendor: "nvidia",
        utilizationPercent: 0,
        vramUsedBytes: 4096 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
      },
      {
        index: 1,
        name: "NVIDIA GeForce RTX 4070",
        vendor: "nvidia",
        utilizationPercent: 63,
        vramUsedBytes: 3072 * 1024 * 1024,
        vramTotalBytes: 12288 * 1024 * 1024,
        temperatureC: 65,
        powerWatts: 160,
        powerLimitWatts: 200,
        fanPercent: 50,
      },
    ]);
  });

  test("preserves distinguishing GPU model suffixes and does not match RTX 4070 with RTX 4070 Ti", async () => {
    const gpus = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "RTX 4070",
            vendor: "NVIDIA Corporation",
            vram: 12288,
            memoryTotal: 12288,
            memoryUsed: 2048,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        "NVIDIA GeForce RTX 4070 Ti, 68, 4096, 12288, 66, 190.0, 285.0, 55\n",
    });

    expect(gpus).toEqual([
      {
        index: 0,
        name: "RTX 4070",
        vendor: "nvidia",
        utilizationPercent: 0,
        vramUsedBytes: 2048 * 1024 * 1024,
        vramTotalBytes: 12288 * 1024 * 1024,
      },
      {
        index: 1,
        name: "NVIDIA GeForce RTX 4070 Ti",
        vendor: "nvidia",
        utilizationPercent: 68,
        vramUsedBytes: 4096 * 1024 * 1024,
        vramTotalBytes: 12288 * 1024 * 1024,
        temperatureC: 66,
        powerWatts: 190,
        powerLimitWatts: 285,
        fanPercent: 55,
      },
    ]);
  });

  test("deduplicates equivalent GPU model aliases when bus IDs are unavailable", async () => {
    const gpus = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "RTX 4090",
            vendor: "NVIDIA Corporation",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 6144,
            utilizationGpu: 38,
            temperatureGpu: 61,
            powerDraw: 195,
            powerLimit: 450,
            fanSpeed: 40,
          },
          {
            model: "NVIDIA GeForce RTX 3090",
            vendor: "NVIDIA Corporation",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 2048,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        "NVIDIA GeForce RTX 4090, 42, 6144, 24576, 63, 210.0, 450.0, 44\n",
    });

    expect(gpus).toEqual([
      {
        index: 0,
        name: "NVIDIA GeForce RTX 4090",
        vendor: "nvidia",
        utilizationPercent: 42,
        vramUsedBytes: 6144 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
        temperatureC: 63,
        powerWatts: 210,
        powerLimitWatts: 450,
        fanPercent: 44,
      },
      {
        index: 1,
        name: "NVIDIA GeForce RTX 3090",
        vendor: "nvidia",
        utilizationPercent: 0,
        vramUsedBytes: 2048 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
      },
    ]);
  });

  test("preserves remaining identical busless nvidia-smi GPUs after 1:1 matching", async () => {
    const gpus = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            model: "RTX 4090",
            vendor: "NVIDIA Corporation",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 6144,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        [
          "NVIDIA GeForce RTX 4090, 42, 6144, 24576, 63, 210.0, 450.0, 44",
          "NVIDIA GeForce RTX 4090, 87, 16384, 24576, 74, 380.0, 450.0, 72",
        ].join("\n"),
    });

    expect(gpus).toEqual([
      {
        index: 0,
        name: "NVIDIA GeForce RTX 4090",
        vendor: "nvidia",
        utilizationPercent: 42,
        vramUsedBytes: 6144 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
        temperatureC: 63,
        powerWatts: 210,
        powerLimitWatts: 450,
        fanPercent: 44,
      },
      {
        index: 1,
        name: "NVIDIA GeForce RTX 4090",
        vendor: "nvidia",
        utilizationPercent: 87,
        vramUsedBytes: 16384 * 1024 * 1024,
        vramTotalBytes: 24576 * 1024 * 1024,
        temperatureC: 74,
        powerWatts: 380,
        powerLimitWatts: 450,
        fanPercent: 72,
      },
    ]);
  });

  test("appends Linux DRM GPUs missed by si.graphics() and enriches bus-matched non-NVIDIA GPUs", async () => {
    const dualGpu = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            vendor: "NVIDIA Corporation",
            model: "GB202 [GeForce RTX 5090]",
            busAddress: "03:00.0",
            vram: 32607,
            memoryTotal: 32607,
            memoryUsed: 2189,
            utilizationGpu: undefined,
          },
        ],
      }),
      runNvidiaSmi: () =>
        "NVIDIA GeForce RTX 5090, 12, 2189, 32607, 50, 22.0, 600.0, 0, 00000000:03:00.0\n",
      readLinuxDrmGpus: () => [
        {
          busId: "0:f4:00.0",
          gpu: {
            index: 0,
            name: "Strix Halo [Radeon 8060S Graphics]",
            vendor: "amd",
            utilizationPercent: 87,
            vramUsedBytes: 28379156480,
            vramTotalBytes: 113279762432,
            temperatureC: 69,
            powerWatts: 130,
          },
        },
      ],
    });

    expect(dualGpu).toEqual([
      {
        index: 0,
        name: "NVIDIA GeForce RTX 5090",
        vendor: "nvidia",
        utilizationPercent: 12,
        vramUsedBytes: 2189 * 1024 * 1024,
        vramTotalBytes: 32607 * 1024 * 1024,
        temperatureC: 50,
        powerWatts: 22,
        powerLimitWatts: 600,
        fanPercent: 0,
      },
      {
        index: 1,
        name: "Strix Halo [Radeon 8060S Graphics]",
        vendor: "amd",
        utilizationPercent: 87,
        vramUsedBytes: 28379156480,
        vramTotalBytes: 113279762432,
        temperatureC: 69,
        powerWatts: 130,
      },
    ]);

    // When si.graphics() already reported an AMD GPU on the same PCI bus without live utilization,
    // DRM enriches it in-place rather than duplicating it.
    const enriched = await readNativeGpus({
      readGraphics: async () => ({
        controllers: [
          {
            vendor: "Advanced Micro Devices, Inc.",
            model: "Radeon RX 7900 XTX",
            busAddress: "0000:0a:00.0",
            vram: 24576,
            memoryTotal: 24576,
            memoryUsed: 0,
            utilizationGpu: undefined,
          },
        ],
      }),
      readLinuxDrmGpus: () => [
        {
          busId: "0:0a:00.0",
          gpu: {
            index: 0,
            name: "AMD GPU (card0)",
            vendor: "amd",
            utilizationPercent: 64,
            vramUsedBytes: 10 * GiB,
            vramTotalBytes: 24 * GiB,
            temperatureC: 62.5,
            powerWatts: 245.2,
          },
        },
      ],
    });

    expect(enriched).toEqual([
      {
        index: 0,
        name: "Radeon RX 7900 XTX",
        vendor: "amd",
        utilizationPercent: 64,
        vramUsedBytes: 10 * GiB,
        vramTotalBytes: 24 * GiB,
        temperatureC: 62.5,
        powerWatts: 245.2,
      },
    ]);
  });
});

describe("probeLinuxDrmGpus", () => {
  test("reads AMD unified-memory APU and discrete AMD DRM sysfs while skipping NVIDIA DRM cards", () => {
    const root = mkdtempSync(join(tmpdir(), "basho-drm-test-"));
    try {
      // card0: NVIDIA proprietary driver -> skipped by DRM probe
      const card0Dev = join(root, "card0", "device");
      mkdirSync(card0Dev, { recursive: true });
      writeFileSync(
        join(card0Dev, "uevent"),
        "DRIVER=nvidia\nPCI_ID=10DE:2B85\nPCI_SLOT_NAME=0000:03:00.0\n",
      );

      // card1: AMD Strix Halo APU with UMA carveout + unified GTT pool
      const card1Dev = join(root, "card1", "device");
      mkdirSync(join(card1Dev, "uma"), { recursive: true });
      mkdirSync(join(card1Dev, "hwmon", "hwmon1"), { recursive: true });
      writeFileSync(
        join(card1Dev, "uevent"),
        "DRIVER=amdgpu\nPCI_ID=1002:1586\nPCI_SLOT_NAME=0000:f4:00.0\n",
      );
      writeFileSync(join(card1Dev, "vendor"), "0x1002\n");
      writeFileSync(join(card1Dev, "gpu_busy_percent"), "87\n");
      writeFileSync(join(card1Dev, "mem_info_vram_total"), "536870912\n");
      writeFileSync(join(card1Dev, "mem_info_vram_used"), "524201984\n");
      writeFileSync(join(card1Dev, "mem_info_gtt_total"), "112742891520\n");
      writeFileSync(join(card1Dev, "mem_info_gtt_used"), "27854954496\n");
      writeFileSync(join(card1Dev, "hwmon", "hwmon1", "temp1_input"), "69000\n");
      writeFileSync(join(card1Dev, "hwmon", "hwmon1", "power1_average"), "130003000\n");

      // card2: Discrete AMD GPU (no uma/ dir, large dedicated VRAM -> does not add GTT)
      const card2Dev = join(root, "card2", "device");
      mkdirSync(join(card2Dev, "hwmon", "hwmon2"), { recursive: true });
      writeFileSync(
        join(card2Dev, "uevent"),
        "DRIVER=amdgpu\nPCI_ID=1002:744C\nPCI_SLOT_NAME=0000:0a:00.0\n",
      );
      writeFileSync(join(card2Dev, "vendor"), "0x1002\n");
      writeFileSync(join(card2Dev, "gpu_busy_percent"), "42\n");
      writeFileSync(join(card2Dev, "mem_info_vram_total"), String(24 * GiB));
      writeFileSync(join(card2Dev, "mem_info_vram_used"), String(6 * GiB));
      writeFileSync(join(card2Dev, "mem_info_gtt_total"), String(32 * GiB));
      writeFileSync(join(card2Dev, "mem_info_gtt_used"), String(1 * GiB));
      writeFileSync(join(card2Dev, "hwmon", "hwmon2", "temp1_input"), "58500\n");
      writeFileSync(join(card2Dev, "hwmon", "hwmon2", "power1_input"), "185400000\n");
      writeFileSync(join(card2Dev, "hwmon", "hwmon2", "power1_cap"), "355000000\n");
      writeFileSync(join(card2Dev, "hwmon", "hwmon2", "pwm1"), "128\n");
      writeFileSync(join(card2Dev, "hwmon", "hwmon2", "pwm1_max"), "255\n");

      // Connector entry that should be ignored
      mkdirSync(join(root, "card1-DP-1"), { recursive: true });

      const pciNames: Record<string, string> = {
        "0000:f4:00.0": "Strix Halo [Radeon Graphics / Radeon 8050S Graphics / Radeon 8060S Graphics]",
        "0000:0a:00.0": "Navi 31 [Radeon RX 7900 XTX]",
      };
      const rows = probeLinuxDrmGpus({
        drmRoot: root,
        resolvePciName: (slot) => pciNames[slot] ?? null,
      });

      expect(rows).toEqual([
        {
          busId: "0:f4:00.0",
          gpu: {
            index: 0,
            name: "Strix Halo [Radeon Graphics / Radeon 8050S Graphics / Radeon 8060S Graphics]",
            vendor: "amd",
            utilizationPercent: 87,
            vramUsedBytes: 524201984 + 27854954496,
            vramTotalBytes: 536870912 + 112742891520,
            temperatureC: 69,
            powerWatts: 130,
          },
        },
        {
          busId: "0:0a:00.0",
          gpu: {
            index: 1,
            name: "Navi 31 [Radeon RX 7900 XTX]",
            vendor: "amd",
            utilizationPercent: 42,
            vramUsedBytes: 6 * GiB,
            vramTotalBytes: 24 * GiB,
            temperatureC: 58.5,
            powerWatts: 185.4,
            powerLimitWatts: 355,
            fanPercent: 50.2,
          },
        },
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
