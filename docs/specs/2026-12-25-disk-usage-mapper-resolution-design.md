# Disk Usage Resolution for Device-Mapper Filesystems

auto-approve: true - "auto-approve: skip approval gates, full autonomy through PR merge and redeploy"

## Purpose

Fix a disk usage reporting bug in `src/monitors/system.ts` where any `/dev/mapper/*` or `/dev/dm-*` filesystem (such as LUKS-encrypted `/dev/mapper/root` backed by `nvme0n1p2` with multiple btrfs subvolumes) causes its usage percentage (`lvmUsePercent`) to overwrite every physical disk returned by `si.diskLayout()`, making unrelated drives like `/dev/sda` and `/dev/sdb` appear nearly full.

## Approaches Considered

### Approach 1 (Recommended): Pure `/sys/block` slave traversal with `lsblk` fallback and injectable `computeDiskStats`

Resolve each `/dev/mapper/*` or `/dev/dm-*` device to its canonical kernel `dm-*` name (via `realpathSync` and `/sys/block/dm-*/dm/name`), walk `/sys/block/<dev>/slaves` recursively (cycle-safe) to leaf block devices, map leaves to physical disk keys in `layoutKeys`, and fall back to `lsblk -s -n -o KNAME,TYPE <device>` only if `/sys/block` yields no backing disks. Deduplicate filesystem entries by canonical device key before summing bytes onto physical disks, and expose `computeDiskStats` and `resolveMapperDevice` with injectable filesystem/command seams for deterministic unit tests.

- **Pros:** Zero subprocess overhead during the 2-second SSE loop on Linux (pure `node:fs` reads); handles stacked layouts (LVM-on-LUKS, LUKS-on-MD-RAID), direct `/dev/dm-*` paths, non-symlink `/dev/mapper/*` nodes, and btrfs subvolume deduplication; completely deterministic in unit tests without spawning real tools.
- **Cons:** Slightly more code than shelling out unconditionally to `lsblk`.

### Approach 2: Always shell out to `lsblk --json` on every `getDiskStats()` tick

Invoke `lsblk -J -o NAME,KNAME,PKNAME,TYPE` on every `getStats()` call and parse the JSON tree.

- **Pros:** Relies on `util-linux` for parent traversal.
- **Cons:** Spawns an external process every 2 seconds per SSE connection; fails whenever `lsblk` is absent or slow.

### Approach 3: Only skip overwriting disks that already have `used > 0`

Keep the global `lvmUsePercent` heuristic and only apply it to disks with `used === 0`.

- **Pros:** Minimal diff.
- **Cons:** Still misattributes usage to unmounted/empty secondary drives, clobbers `/boot` partitions on the encrypted disk, and breaks completely when two different mapper devices live on two different disks.

**Decision (auto-approved):** Approach 1.

## Design (auto-approved)

### 1. Device-to-Physical-Disk Matching (`matchPhysicalDisk`)

Given a block device name (with or without `/dev/` prefix, e.g., `nvme0n1p2`, `sda`, `sdb3`, `mmcblk0p1`) and `layoutKeys`:
1. Strip any leading `/dev/`.
2. If `layoutKeys.has(devName)`, return `devName` directly (handles whole-disk filesystems like `/dev/sda`).
3. Otherwise check `layoutKeys` for a disk key `k` where `devName` starts with `k` and the remaining suffix is a valid partition suffix:
   - If `k` ends with a digit (e.g., `nvme0n1`, `mmcblk0`, `loop0`), suffix must match `/^p\d+$/`.
   - If `k` does not end with a digit (e.g., `sda`, `sdb`, `vda`), suffix must match `/^\d+$/`.
   - Prefer the longest matching `k` if multiple could ever match.
4. If no `layoutKeys` entry matches, normalize via `getDiskKey(devName)`: strip `p\d+$` after `nvme\d+n\d+`/`mmcblk\d+`/`loop\d+`/`nbd\d+`, or trailing `\d+$` after `[a-z]+`, otherwise return `devName` unchanged (avoiding corrupting `nvme0n1` into `nvme0n`).

### 2. Mapper Device Resolution (`resolveMapperDevice`)

For any filesystem entry where `fs.fs` starts with `/dev/mapper/` or `/dev/dm-`:
1. **Canonical `dm-*` name resolution:**
   - If `fs.fs` matches `/^\/dev\/(dm-\d+)$/`, canonical `dmName` is `$1`.
   - Else if `fs.fs` starts with `/dev/mapper/`:
     - Try `deps.realpath(fs.fs)`; if its basename matches `/^dm-\d+$/`, use that as `dmName`.
     - Otherwise inspect `deps.readDir("/sys/block")` for `dm-*` directories and match `deps.readFile("/sys/block/<dm>/dm/name").trim() === mapperName`.
2. **Slave traversal via `/sys/block`:**
   - When `dmName` is known, traverse `/sys/block/<node>/slaves` with a `visited` set (BFS/DFS) to prevent cycles.
   - For each slave entry: if `/sys/block/<slave>/slaves` exists and is non-empty (stacked `dm-*` or `md*`), push `slave` to continue traversing; otherwise treat `slave` as a leaf block device, map it through `matchPhysicalDisk(slave, layoutKeys)`, and if present in `layoutKeys`, collect it into `backingDisks`.
3. **`lsblk` fallback:**
   - Only when `/sys/block` traversal yields zero backing disks (e.g., restricted `/sys` or unresolvable symlink), call optional `deps.runLsblk(fs.fs)` (`lsblk -s -n -o KNAME,TYPE <device>`). Parse lines of `<kname> <type>`, taking `kname` entries where `type === "disk"` and `layoutKeys.has(kname)`.
4. Return `{ canonicalId: dmName ? "dm:" + dmName : fs.fs, backingDisks: string[] }` (deduplicated, preserving discovery order).

### 3. Filesystem Deduplication and Usage Attribution (`computeDiskStats`)

1. Seed `diskMap` and `layoutKeys` from `diskLayout` exactly as before (preserving `device`, `name` via `isRealModelName`, `type`, `totalSize`).
2. Iterate `fsSize`, skipping entries where `!fs.fs.startsWith("/dev/")` or `!Number.isFinite(fs.size) || fs.size <= 0`.
3. Compute each entry's effective used bytes:
   - `effectiveUsed = Number.isFinite(fs.used) && fs.used >= 0 ? fs.used : (Number.isFinite(fs.use) && fs.use > 0 ? (fs.use / 100) * fs.size : 0)`.
4. Deduplicate filesystem entries before adding bytes to physical disks:
   - **Mapper entries (`/dev/mapper/*`, `/dev/dm-*`):** Resolve once via `resolveMapperDevice(fs.fs, layoutKeys, deps)`. Group by `canonicalId` (e.g., `"dm:dm-0"`, or raw `fs.fs` when unresolved), keeping the maximum `effectiveUsed` across duplicate mounts/btrfs subvolumes (and merging resolved `backingDisks`). This ensures 4 btrfs subvolumes on `/dev/mapper/root` (or mixed `/dev/mapper/root` and `/dev/dm-0` aliases) are counted exactly once.
   - **Non-mapper entries (`/dev/*`):** Group by `fs.fs`, keeping the maximum `effectiveUsed` (and maximum `fs.size`), preventing double-counting of non-mapper btrfs subvolumes or bind mounts while still summing distinct partitions (e.g., `/dev/sdb2` + `/dev/sdb3`, `/dev/nvme0n1p1` + `/dev/mapper/root`).
5. Attribute deduplicated usage to `diskMap`:
   - **Non-mapper:** Match physical disk key via `matchPhysicalDisk(fsPath, layoutKeys)`. Add `used` bytes to that disk entry (preserving existing behavior for unknown disks outside `layoutKeys`).
   - **Mapper with resolved `backingDisks.length === 1`:** Add `used` bytes to that single backing disk entry.
   - **Mapper with resolved `backingDisks.length > 1` (e.g., multi-disk LVM/RAID):** Distribute `used` proportionally by each backing disk's `totalSize` (or equally if total backing size is 0).
   - **Unresolved mapper (`backingDisks.length === 0`, graceful fallback):**
     - Never throw.
     - If `layoutKeys.size === 1`, attribute `used` bytes to the single physical disk in `layoutKeys`.
     - If `layoutKeys.size > 1`, do not overwrite or guess across unrelated physical disks; preserve each disk's own non-mapper `fsSize` usage.
6. Compute output `DiskInfo[]` for disks where `d.totalSize > 0 && layoutKeys.has(d.device)`:
   - `clampedUsed = Math.min(d.used, d.totalSize)`
   - `totalSize = Math.round((d.totalSize / 1024 / 1024 / 1024) * 10) / 10`
   - `used = Math.round((clampedUsed / 1024 / 1024 / 1024) * 10) / 10`
   - `usePercent = Math.min(Math.round((clampedUsed / d.totalSize) * 100), 100)`
   - Remove the global `lvmUsePercent` override completely.

### 4. Error Handling

- All `realpathSync`, `readdirSync`, `readFileSync`, and `Bun.spawnSync(["lsblk", ...])` calls are wrapped in `try/catch` so missing paths, permission errors, non-Linux hosts, or missing `lsblk` degrade cleanly without throwing.
- `getStats()` retains its existing outer `.catch()` fallback.

### 5. Testing Strategy

Add unit tests in `tests/monitors/system.test.ts` covering:
1. LUKS/dm-crypt `/dev/mapper/root` backed by `nvme0n1p2` (`nvme0n1`) with 4 btrfs subvolumes (`/`, `/home`, `/var/log`, `/var/cache/pacman/pkg`) plus `/dev/nvme0n1p1` (`/boot`) alongside separate unencrypted `/dev/sda` and `/dev/sdb` (`sdb2`, `sdb3`) disks, verifying:
   - `nvme0n1` counts `/dev/mapper/root` once (not 4x) plus `/boot`,
   - `sda` retains its own real usage (~40-41% / ~746 GB),
   - `sdb` retains its own real usage (sum of `sdb2` + `sdb3`).
2. Multiple mapper devices backed by different physical disks (e.g., `/dev/mapper/root` -> `dm-0` -> `nvme0n1p2`, `/dev/mapper/vault` -> `dm-1` -> `sda1`), plus direct `/dev/dm-*` and stacked LVM-on-LUKS (`dm-1` -> `dm-0` -> `nvme0n1p2`) and two mapper LVs on the same disk.
3. Deduplication when both `/dev/mapper/root` and `/dev/dm-0` appear in `fsSize`, and non-mapper btrfs subvolume deduplication.
4. Multi-disk mapper device proportional attribution across two backing physical disks.
5. Graceful fallback when slave resolution (`/sys/block` and `lsblk`) is unavailable:
   - Multi-disk host: does not overwrite unrelated disks' real usage and does not throw.
   - Single-disk host: falls back to attributing unresolved mapper usage to the sole physical disk.
   - `lsblk` fallback succeeds when `/sys/block` fails.
6. Partition-to-disk edge cases (`nvme0n1` vs `nvme0n10p1`, `sda` vs `sdaa1`, `mmcblk0p1`, cycle protection in `/sys/block` slaves).

## Assumptions

- `DiskInfo` and `SystemStats` shapes and units (GiB rounded to 1 decimal place via `1024^3`, integer `usePercent` 0..100) remain unchanged so SSE clients (`src/routes/sse.ts`, `static/handlers.js`) require no UI changes.
- No new domain glossary terms are introduced (`GLOSSARY.md` scopes the security monitoring domain).
- No new packages are required (standard `node:fs` and `Bun.spawnSync` only).
