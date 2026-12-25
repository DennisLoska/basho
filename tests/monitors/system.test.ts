import { describe, expect, test } from "bun:test";
import {
  computeDiskStats,
  matchPhysicalDisk,
  resolveMapperDevice,
} from "../../src/monitors/system";
import type {
  DiskLayoutEntry,
  FsSizeEntry,
  MapperResolverDeps,
} from "../../src/monitors/system";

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
      },
      {
        device: "sdb",
        name: "Extreme Pro DDE1",
        type: "SSD",
        totalSize: 465.8,
        used: 14.1,
        usePercent: 3,
      },
      {
        device: "nvme0n1",
        name: "KINGSTON OM8TAP42048K1-A00",
        type: "NVMe",
        totalSize: 1907.7,
        used: 1459.9,
        usePercent: 77,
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
      },
      {
        device: "sda",
        name: "Vault SSD",
        type: "SSD",
        totalSize: 2000,
        used: 500,
        usePercent: 25,
      },
      {
        device: "sdb",
        name: "Scratch HDD",
        type: "HD",
        totalSize: 500,
        used: 100,
        usePercent: 20,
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
      },
      {
        device: "sdb",
        name: "Pool Disk B",
        type: "SSD",
        totalSize: 3000,
        used: 600,
        usePercent: 20,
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
      },
      {
        device: "nvme0n1",
        name: "Boot NVMe",
        type: "NVMe",
        totalSize: 1000,
        used: 10,
        usePercent: 1,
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
});
