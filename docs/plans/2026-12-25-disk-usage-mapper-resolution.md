# Disk Usage Mapper Resolution Implementation Plan

> **For agentic workers:** REQUIRED SKILL: invoke the dispatch skill via the skill tool to implement this plan task-by-task. Execution is subagent-driven only: never execute inline. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Resolve `/dev/mapper/*` and `/dev/dm-*` filesystems to their backing physical disks in `src/monitors/system.ts`, deduplicate repeated mounts/subvolumes, preserve unrelated disks' real usage, and add comprehensive unit tests.

**Auto-approved:** auto-approve: true

**Architecture:** Extract pure, dependency-injectable helpers (`matchPhysicalDisk`, `resolveMapperDevice`, `computeDiskStats`) inside `src/monitors/system.ts` so `getDiskStats()` uses `/sys/block/<dm>/slaves` traversal (with `/sys/block/dm-*/dm/name` lookup and `lsblk -s -n -o KNAME,TYPE` fallback) while unit tests exercise every topology deterministically without host dependencies.

**Tech Stack:** Bun, TypeScript, `node:fs`, `systeminformation`, `bun:test`.

**Spec:** `docs/specs/2026-12-25-disk-usage-mapper-resolution-design.md`

---

### Task 1: Resolve device-mapper backing disks and deduplicate filesystem usage

**Files:**
- Modify: `src/monitors/system.ts:1-214`
- Create: `tests/monitors/system.test.ts`

- [ ] **Step 1: Write the failing unit tests (`tester` red step)**

Create `tests/monitors/system.test.ts` importing `computeDiskStats`, `matchPhysicalDisk`, and `resolveMapperDevice` from `../../src/monitors/system` and testing:

```typescript
import { describe, expect, test } from "bun:test";
import {
  computeDiskStats,
  matchPhysicalDisk,
  resolveMapperDevice,
  type DiskLayoutEntry,
  type FsSizeEntry,
  type MapperResolverDeps,
} from "../../src/monitors/system";

const GiB = 1024 * 1024 * 1024;

function makeDeps(config: {
  realpaths?: Record<string, string>;
  dirs?: Record<string, string[]>;
  files?: Record<string, string>;
  lsblk?: Record<string, string>;
}): MapperResolverDeps {
  return {
    realpath(path: string) {
      const target = config.realpaths?.[path];
      if (!target) throw new Error(`ENOENT: ${path}`);
      return target;
    },
    readDir(path: string) {
      const entries = config.dirs?.[path];
      if (!entries) throw new Error(`ENOENT: ${path}`);
      return entries;
    },
    readFile(path: string) {
      const content = config.files?.[path];
      if (content === undefined) throw new Error(`ENOENT: ${path}`);
      return content;
    },
    runLsblk(devicePath: string) {
      return config.lsblk?.[devicePath] ?? null;
    },
  };
}

describe("matchPhysicalDisk", () => {
  test("matches whole disks and partitions without false prefix collisions", () => {
    const layoutKeys = new Set(["nvme0n1", "nvme0n10", "sda", "sdaa", "sdb", "mmcblk0"]);

    expect(matchPhysicalDisk("/dev/nvme0n1p2", layoutKeys)).toBe("nvme0n1");
    expect(matchPhysicalDisk("nvme0n10p1", layoutKeys)).toBe("nvme0n10");
    expect(matchPhysicalDisk("/dev/sda", layoutKeys)).toBe("sda");
    expect(matchPhysicalDisk("/dev/sda1", layoutKeys)).toBe("sda");
    expect(matchPhysicalDisk("/dev/sdaa1", layoutKeys)).toBe("sdaa");
    expect(matchPhysicalDisk("/dev/sdb3", layoutKeys)).toBe("sdb");
    expect(matchPhysicalDisk("mmcblk0p2", layoutKeys)).toBe("mmcblk0");
    expect(matchPhysicalDisk("/dev/nvme1n1", new Set())).toBe("nvme1n1");
    expect(matchPhysicalDisk("/dev/nvme1n1p1", new Set())).toBe("nvme1n1");
  });
});

describe("resolveMapperDevice", () => {
  test("resolves /dev/mapper/* symlink via /sys/block slaves and handles stacked dm devices", () => {
    const layoutKeys = new Set(["nvme0n1", "sda"]);
    const deps = makeDeps({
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

  test("resolves non-symlink /dev/mapper/* via /sys/block/dm-*/dm/name", () => {
    const layoutKeys = new Set(["nvme0n1"]);
    const deps = makeDeps({
      dirs: {
        "/sys/block": ["dm-0", "nvme0n1"],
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

  test("guards against cyclic /sys/block slave graphs", () => {
    const layoutKeys = new Set(["nvme0n1"]);
    const deps = makeDeps({
      realpaths: { "/dev/mapper/looped": "/dev/dm-0" },
      dirs: {
        "/sys/block/dm-0/slaves": ["dm-1"],
        "/sys/block/dm-1/slaves": ["dm-0", "nvme0n1p2"],
      },
    });

    expect(resolveMapperDevice("/dev/mapper/looped", layoutKeys, deps)).toEqual({
      canonicalId: "dm:dm-0",
      backingDisks: ["nvme0n1"],
    });
  });

  test("falls back to lsblk when /sys/block resolution is unavailable", () => {
    const layoutKeys = new Set(["nvme0n1", "sda"]);
    const deps = makeDeps({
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
  test("attributes LUKS /dev/mapper/root with 4 btrfs subvolumes only to nvme0n1 while preserving sda and sdb", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/sda", name: "Generic", type: "SSD", size: 2000398934016 },
      { device: "/dev/sdb", name: "Extreme Pro DDE1", type: "HD", size: 500107862016 },
      { device: "/dev/nvme0n1", name: "KINGSTON OM8TAP42048K1-A00", type: "NVMe", size: 2048408248320 },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/root", size: 1998041448448, used: 1566500081664, use: 78.4 },
      { fs: "/dev/mapper/root", size: 1998041448448, used: 1566500081664, use: 78.4 },
      { fs: "/dev/mapper/root", size: 1998041448448, used: 1566500081664, use: 78.4 },
      { fs: "/dev/mapper/root", size: 1998041448448, used: 1566500081664, use: 78.4 },
      { fs: "/dev/nvme0n1p1", size: 2143281152, used: 1057685504, use: 49.35 },
      { fs: "/dev/sda", size: 1967847137280, used: 800914014208, use: 42.88 },
      { fs: "/dev/sdb2", size: 6540910592, used: 6540910592, use: 100 },
      { fs: "/dev/sdb3", size: 51011801088, used: 8589549568, use: 16.84 },
      { fs: "efivarfs", size: 131072, used: 49152, use: 38.71 },
    ];
    const deps = makeDeps({
      realpaths: { "/dev/mapper/root": "/dev/dm-0" },
      dirs: { "/sys/block/dm-0/slaves": ["nvme0n1p2"] },
    });

    const result = computeDiskStats({ fsSize, diskLayout, disksIO: null, resolverDeps: deps });

    expect(result.disks).toEqual([
      { device: "sda", name: "sda", type: "SSD", totalSize: 1863, used: 745.9, usePercent: 40 },
      { device: "sdb", name: "Extreme Pro DDE1", type: "HD", totalSize: 465.8, used: 14.1, usePercent: 3 },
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

  test("deduplicates mixed /dev/mapper/root and /dev/dm-0 entries pointing to the same dm device", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "Kingston", type: "NVMe", size: 1000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/root", size: 900 * GiB, used: 400 * GiB, use: 44.4 },
      { fs: "/dev/dm-0", size: 900 * GiB, used: 400 * GiB, use: 44.4 },
    ];
    const deps = makeDeps({
      realpaths: { "/dev/mapper/root": "/dev/dm-0" },
      dirs: { "/sys/block/dm-0/slaves": ["nvme0n1p2"] },
    });

    const result = computeDiskStats({ fsSize, diskLayout, disksIO: null, resolverDeps: deps });

    expect(result.disks).toEqual([
      { device: "nvme0n1", name: "Kingston", type: "NVMe", totalSize: 1000, used: 400, usePercent: 40 },
    ]);
  });

  test("maps multiple mapper devices to their respective backing physical disks", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "NVMe Root", type: "NVMe", size: 1000 * GiB },
      { device: "/dev/sda", name: "Backup SSD", type: "SSD", size: 2000 * GiB },
      { device: "/dev/sdb", name: "Scratch", type: "HD", size: 500 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/root", size: 1000 * GiB, used: 750 * GiB, use: 75 },
      { fs: "/dev/mapper/root", size: 1000 * GiB, used: 750 * GiB, use: 75 },
      { fs: "/dev/mapper/vault", size: 2000 * GiB, used: 500 * GiB, use: 25 },
      { fs: "/dev/sdb1", size: 500 * GiB, used: 100 * GiB, use: 20 },
    ];
    const deps = makeDeps({
      realpaths: {
        "/dev/mapper/root": "/dev/dm-0",
        "/dev/mapper/vault": "/dev/dm-1",
      },
      dirs: {
        "/sys/block/dm-0/slaves": ["nvme0n1p2"],
        "/sys/block/dm-1/slaves": ["sda1"],
      },
    });

    const result = computeDiskStats({ fsSize, diskLayout, disksIO: null, resolverDeps: deps });

    expect(result.disks).toEqual([
      { device: "nvme0n1", name: "NVMe Root", type: "NVMe", totalSize: 1000, used: 750, usePercent: 75 },
      { device: "sda", name: "Backup SSD", type: "SSD", totalSize: 2000, used: 500, usePercent: 25 },
      { device: "sdb", name: "Scratch", type: "HD", totalSize: 500, used: 100, usePercent: 20 },
    ]);
  });

  test("sums distinct mapper volumes backed by the same physical disk and distributes multi-disk mapper proportionally", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "NVMe", type: "NVMe", size: 1000 * GiB },
      { device: "/dev/sda", name: "Pool A", type: "SSD", size: 1000 * GiB },
      { device: "/dev/sdb", name: "Pool B", type: "SSD", size: 3000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/vg-root", size: 400 * GiB, used: 200 * GiB, use: 50 },
      { fs: "/dev/mapper/vg-home", size: 600 * GiB, used: 300 * GiB, use: 50 },
      { fs: "/dev/mapper/vg-pool", size: 4000 * GiB, used: 800 * GiB, use: 20 },
    ];
    const deps = makeDeps({
      realpaths: {
        "/dev/mapper/vg-root": "/dev/dm-0",
        "/dev/mapper/vg-home": "/dev/dm-1",
        "/dev/mapper/vg-pool": "/dev/dm-2",
      },
      dirs: {
        "/sys/block/dm-0/slaves": ["nvme0n1p2"],
        "/sys/block/dm-1/slaves": ["nvme0n1p2"],
        "/sys/block/dm-2/slaves": ["sda1", "sdb1"],
      },
    });

    const result = computeDiskStats({ fsSize, diskLayout, disksIO: null, resolverDeps: deps });

    expect(result.disks).toEqual([
      { device: "nvme0n1", name: "NVMe", type: "NVMe", totalSize: 1000, used: 500, usePercent: 50 },
      { device: "sda", name: "Pool A", type: "SSD", totalSize: 1000, used: 200, usePercent: 20 },
      { device: "sdb", name: "Pool B", type: "SSD", totalSize: 3000, used: 600, usePercent: 20 },
    ]);
  });

  test("degrades gracefully on multi-disk hosts when slave resolution is unavailable without overwriting unrelated disks", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "Kingston", type: "NVMe", size: 1000 * GiB },
      { device: "/dev/sda", name: "USB SSD", type: "SSD", size: 2000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/root", size: 1000 * GiB, used: 800 * GiB, use: 80 },
      { fs: "/dev/nvme0n1p1", size: 2 * GiB, used: 1 * GiB, use: 50 },
      { fs: "/dev/sda", size: 2000 * GiB, used: 800 * GiB, use: 40 },
    ];
    const emptyDeps = makeDeps({});

    const result = computeDiskStats({ fsSize, diskLayout, disksIO: null, resolverDeps: emptyDeps });

    expect(result.disks).toEqual([
      { device: "nvme0n1", name: "Kingston", type: "NVMe", totalSize: 1000, used: 1, usePercent: 0 },
      { device: "sda", name: "USB SSD", type: "SSD", totalSize: 2000, used: 800, usePercent: 40 },
    ]);
  });

  test("falls back to the sole physical disk on single-disk hosts when slave resolution is unavailable", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/nvme0n1", name: "Kingston", type: "NVMe", size: 1000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/mapper/root", size: 1000 * GiB, used: 790 * GiB, use: 79 },
      { fs: "/dev/mapper/root", size: 1000 * GiB, used: 790 * GiB, use: 79 },
    ];
    const emptyDeps = makeDeps({});

    const result = computeDiskStats({ fsSize, diskLayout, disksIO: null, resolverDeps: emptyDeps });

    expect(result.disks).toEqual([
      { device: "nvme0n1", name: "Kingston", type: "NVMe", totalSize: 1000, used: 790, usePercent: 79 },
    ]);
  });

  test("deduplicates non-mapper btrfs subvolumes on the same partition", () => {
    const diskLayout: DiskLayoutEntry[] = [
      { device: "/dev/sda", name: "Data SSD", type: "SSD", size: 1000 * GiB },
    ];
    const fsSize: FsSizeEntry[] = [
      { fs: "/dev/sda1", size: 1000 * GiB, used: 300 * GiB, use: 30 },
      { fs: "/dev/sda1", size: 1000 * GiB, used: 300 * GiB, use: 30 },
    ];

    const result = computeDiskStats({ fsSize, diskLayout, disksIO: null, resolverDeps: makeDeps({}) });

    expect(result.disks).toEqual([
      { device: "sda", name: "Data SSD", type: "SSD", totalSize: 1000, used: 300, usePercent: 30 },
    ]);
  });
});
```

- [ ] **Step 2: Run targeted tests to confirm red failure**

Run: `bun test tests/monitors/system.test.ts`
Expected: FAIL because `computeDiskStats`, `matchPhysicalDisk`, and `resolveMapperDevice` are not exported from `src/monitors/system.ts`.

- [ ] **Step 3: Implement mapper resolution, deduplication, and `computeDiskStats` in `src/monitors/system.ts`**

Update `src/monitors/system.ts`:
1. Import `{ readdirSync, readFileSync, realpathSync }` from `"node:fs"`.
2. Export interfaces `FsSizeEntry`, `DiskLayoutEntry`, `DisksIOEntry`, `MapperResolverDeps`, `ResolvedMapperDevice`, `ComputeDiskStatsParams`.
3. Implement and export `matchPhysicalDisk(devicePath: string, layoutKeys: ReadonlySet<string>): string`:
   - Strip leading `"/dev/"`.
   - If `layoutKeys.has(devName)` return `devName`.
   - Search `layoutKeys` for the longest `key` where `devName.startsWith(key)` and the suffix matches `/^p\d+$/` (if `key` ends in `\d`) or `/^\d+$/` (if `key` does not end in `\d`).
   - Otherwise normalize via `getDiskKey(devName)`: strip `p\d+$` after `(?:nvme\d+n\d+|mmcblk\d+|loop\d+|nbd\d+)` or trailing `\d+$` after `[a-z]+`, else return `devName`.
4. Implement default `MapperResolverDeps` backed by `realpathSync`, `readdirSync`, `readFileSync`, and `Bun.spawnSync(["lsblk", "-s", "-n", "-o", "KNAME,TYPE", devicePath])` (all wrapped in safe `try/catch`).
5. Implement and export `resolveMapperDevice(devicePath: string, layoutKeys: ReadonlySet<string>, deps = defaultMapperResolverDeps): ResolvedMapperDevice`:
   - Resolve `dmName`: direct `/dev/dm-<n>` match, else `realpath(devicePath)` basename matching `/^dm-\d+$/`, else scan `/sys/block` `dm-*` entries matching `/sys/block/<dm>/dm/name`.
   - If `dmName` is resolved, BFS/DFS over `/sys/block/<node>/slaves` with a `visited` set: any slave with non-empty `/sys/block/<slave>/slaves` is queued; otherwise map leaf through `matchPhysicalDisk(slave, layoutKeys)` and add if in `layoutKeys`.
   - If `backingDisks` is still empty, try `deps.runLsblk(devicePath)` and parse `<kname> <type>` lines where `type === "disk"` and `layoutKeys.has(kname)`.
   - Return `{ canonicalId: dmName ? `dm:${dmName}` : devicePath, backingDisks }`.
6. Implement and export `computeDiskStats(params: ComputeDiskStatsParams)`:
   - Seed `diskMap` and `layoutKeys` from `params.diskLayout`.
   - Deduplicate `/dev/mapper/*` and `/dev/dm-*` entries by `resolved.canonicalId` (taking max effective used bytes and merging `backingDisks`).
   - Deduplicate non-mapper `/dev/*` entries by `fs.fs` (taking max effective used bytes and max size).
   - Attribute non-mapper entries to `matchPhysicalDisk(fsPath, layoutKeys)`.
   - Attribute mapper entries:
     - `backingDisks.length === 1`: add `used` to that disk.
     - `backingDisks.length > 1`: split `used` proportionally by each backing disk's `totalSize` (or equally if sum is 0).
     - `backingDisks.length === 0` and `layoutKeys.size === 1`: add `used` to the sole layout disk.
     - `backingDisks.length === 0` and `layoutKeys.size > 1`: skip without modifying unrelated disks.
   - Produce `DiskInfo[]` for disks with `d.totalSize > 0 && layoutKeys.has(d.device)` using `clampedUsed = Math.min(d.used, d.totalSize)`, rounding GiB to 1 decimal and `usePercent = Math.min(Math.round((clampedUsed / d.totalSize) * 100), 100)`.
   - Remove the global `lvmUsePercent` variable completely.
7. Wire `getDiskStats()` to fetch `si.fsSize()`, `si.diskLayout()`, `si.disksIO()` and return `computeDiskStats({ fsSize, diskLayout, disksIO })`.

- [ ] **Step 4: Run targeted and full verification commands**

Run:
```bash
bun test tests/monitors/system.test.ts
bun test
./node_modules/.bin/tsc --noEmit
```
Expected: all unit tests in `tests/monitors/system.test.ts` PASS, full test suite PASS, `tsc --noEmit` exits 0.

- [ ] **Step 5: Commit tests and implementation together**

```bash
git add src/monitors/system.ts tests/monitors/system.test.ts
git commit -m "fix(monitors): resolve device-mapper backing disks for disk usage"
```
