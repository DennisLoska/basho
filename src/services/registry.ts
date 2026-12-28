import { isIP } from "node:net";

export type ServiceCategory = "service" | "dev";
export type ServiceUrlSource = "public" | "tailscale-serve" | "tailscale-direct" | "local";
export type SystemdUnitState =
  | "active"
  | "reloading"
  | "inactive"
  | "failed"
  | "activating"
  | "deactivating"
  | "unknown";

export interface ServiceConfigEntry {
  id: string;
  name: string;
  description: string;
  icon?: string;
  category: ServiceCategory;
  optional: boolean;
  port: number;
  probeUrl?: string;
  probeUrls?: string[];
  probeTailscaleIp?: boolean;
  probeTitleMatch?: string;
  publicUrl?: string;
  systemdUnit?: string;
  command?: string[];
  stopCommand?: string[];
  cwd?: string;
}

export interface ServiceEntry {
  id?: string;
  name: string;
  url: string;
  urlSource?: ServiceUrlSource;
  description: string;
  icon?: string;
  category?: ServiceCategory;
  optional?: boolean;
  port?: number;
  localUrl?: string;
  ipUrl?: string;
  publicUrl?: string;
  tailscaleServeUrl?: string;
  online?: boolean;
  probeOk?: boolean;
  systemdUnit?: string;
  systemdState?: SystemdUnitState;
  systemdSubState?: string;
  restartable?: boolean;
  demo?: boolean;
}

export interface ServicesTailscaleInfo {
  available: boolean;
  magicDnsHost: string | null;
}

export interface ServicesResolution {
  services: ServiceEntry[];
  tailscale: ServicesTailscaleInfo;
}

const SERVICE_ID_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const USER_SERVICE_UNIT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,120}\.service$/;
const SELF_PROTECTED_UNIT_PATTERN = /^basho(?:@[^/]*)?\.service$/i;

export function isValidServiceId(id: string): boolean {
  return typeof id === "string" && SERVICE_ID_PATTERN.test(id);
}

export function isValidUserServiceUnit(unit: string): boolean {
  if (typeof unit !== "string") return false;
  if (unit.startsWith("-") || unit.includes("..")) return false;
  if (!USER_SERVICE_UNIT_PATTERN.test(unit)) return false;
  return unit.length > ".service".length;
}

export function isSelfProtectedUnit(unit: string): boolean {
  return typeof unit === "string" && SELF_PROTECTED_UNIT_PATTERN.test(unit.trim());
}

export function isValidCommandArgv(raw: unknown): raw is string[] {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 32) return false;
  for (let i = 0; i < raw.length; i += 1) {
    const arg = raw[i];
    if (typeof arg !== "string" || arg.length > 1024 || arg.includes("\0")) {
      return false;
    }
    if (i === 0 && arg.trim().length === 0) {
      return false;
    }
  }
  return true;
}

export function isValidServiceCwd(raw: unknown): raw is string {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 1024) return false;
  if (trimmed.includes("\0") || /[\r\n]/.test(trimmed)) return false;
  return true;
}

function isLoopbackIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  for (let i = 0; i < 4; i += 1) {
    const part = parts[i]!;
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return false;
    if (i === 0 && octet !== 127) return false;
  }
  return true;
}

function isTailscaleIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  let o0 = -1;
  let o1 = -1;
  for (let i = 0; i < 4; i += 1) {
    const part = parts[i]!;
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return false;
    if (i === 0) o0 = octet;
    if (i === 1) o1 = octet;
  }
  return o0 === 100 && o1 >= 64 && o1 <= 127;
}

function isTailscaleIpv6(ip: string): boolean {
  return isIP(ip) === 6 && ip.toLowerCase().startsWith("fd7a:115c:a1e0:");
}

export function isAllowedLocalProbeUrl(raw: string): boolean {
  if (typeof raw !== "string" || raw.trim().length === 0) return false;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    if (parsed.username || parsed.password) return false;
    const port = parsed.port
      ? Number(parsed.port)
      : parsed.protocol === "https:"
        ? 443
        : 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535 || port === 22) {
      return false;
    }
    const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    return (
      host === "localhost" ||
      host === "::1" ||
      isLoopbackIpv4(host) ||
      isTailscaleIpv4(host) ||
      isTailscaleIpv6(host)
    );
  } catch {
    return false;
  }
}

export function isAllowedPublicUrl(raw: string): boolean {
  if (typeof raw !== "string" || raw.trim().length === 0) return false;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return false;
    if (parsed.username || parsed.password) return false;
    return parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

function normalizeUrlWithoutTrailingSlash(raw: string): string {
  const trimmed = raw.trim();
  const parsed = new URL(trimmed);
  if (parsed.pathname === "/" && !parsed.search && !parsed.hash) {
    return parsed.origin;
  }
  return parsed.toString();
}

export function parseServiceConfigs(raw: unknown): ServiceConfigEntry[] {
  if (!Array.isArray(raw)) return [];
  const seenIds = new Set<string>();
  const entries: ServiceConfigEntry[] = [];

  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;

    const id = typeof record.id === "string" ? record.id.trim() : "";
    if (!isValidServiceId(id) || seenIds.has(id)) continue;

    const name = typeof record.name === "string" ? record.name.trim() : "";
    const description =
      typeof record.description === "string" ? record.description.trim() : "";
    if (!name || !description) continue;

    const port = typeof record.port === "number" ? record.port : Number.NaN;
    if (!Number.isInteger(port) || port < 1 || port > 65535 || port === 22) {
      continue;
    }

    const category: ServiceCategory =
      record.category === "dev" ? "dev" : "service";
    const optional =
      typeof record.optional === "boolean"
        ? record.optional
        : category === "dev";

    let probeUrl: string | undefined;
    if (record.probeUrl !== undefined) {
      if (typeof record.probeUrl !== "string" || !isAllowedLocalProbeUrl(record.probeUrl)) {
        continue;
      }
      probeUrl = normalizeUrlWithoutTrailingSlash(record.probeUrl);
    }

    let probeUrls: string[] | undefined;
    if (record.probeUrls !== undefined) {
      if (!Array.isArray(record.probeUrls)) continue;
      const validUrls: string[] = [];
      let allValid = true;
      for (const candidate of record.probeUrls) {
        if (typeof candidate !== "string" || !isAllowedLocalProbeUrl(candidate)) {
          allValid = false;
          break;
        }
        validUrls.push(normalizeUrlWithoutTrailingSlash(candidate));
      }
      if (!allValid) continue;
      if (validUrls.length > 0) probeUrls = validUrls;
    }

    let publicUrl: string | undefined;
    if (record.publicUrl !== undefined) {
      if (typeof record.publicUrl !== "string" || !isAllowedPublicUrl(record.publicUrl)) {
        continue;
      }
      publicUrl = normalizeUrlWithoutTrailingSlash(record.publicUrl);
    }

    let systemdUnit: string | undefined;
    if (record.systemdUnit !== undefined) {
      if (typeof record.systemdUnit !== "string" || !isValidUserServiceUnit(record.systemdUnit.trim())) {
        continue;
      }
      systemdUnit = record.systemdUnit.trim();
    }

    let command: string[] | undefined;
    if (record.command !== undefined) {
      if (!isValidCommandArgv(record.command)) {
        continue;
      }
      command = record.command.map((arg, idx) => (idx === 0 ? arg.trim() : arg));
    }

    let stopCommand: string[] | undefined;
    if (record.stopCommand !== undefined) {
      if (!isValidCommandArgv(record.stopCommand)) {
        continue;
      }
      stopCommand = record.stopCommand.map((arg, idx) => (idx === 0 ? arg.trim() : arg));
    }

    let cwd: string | undefined;
    if (record.cwd !== undefined) {
      if (!isValidServiceCwd(record.cwd)) {
        continue;
      }
      cwd = record.cwd.trim();
    }

    const icon =
      typeof record.icon === "string" && record.icon.trim().length > 0
        ? record.icon.trim()
        : undefined;

    const probeTitleMatch =
      typeof record.probeTitleMatch === "string" && record.probeTitleMatch.trim().length > 0
        ? record.probeTitleMatch.trim()
        : undefined;

    const probeTailscaleIp = record.probeTailscaleIp === true;

    seenIds.add(id);
    entries.push({
      id,
      name,
      description,
      ...(icon ? { icon } : {}),
      category,
      optional,
      port,
      ...(probeUrl ? { probeUrl } : {}),
      ...(probeUrls ? { probeUrls } : {}),
      ...(probeTailscaleIp ? { probeTailscaleIp: true } : {}),
      ...(probeTitleMatch ? { probeTitleMatch } : {}),
      ...(publicUrl ? { publicUrl } : {}),
      ...(systemdUnit ? { systemdUnit } : {}),
      ...(command ? { command } : {}),
      ...(stopCommand ? { stopCommand } : {}),
      ...(cwd ? { cwd } : {}),
    });
  }

  return entries;
}

const DEFAULT_CONFIG_PATH = import.meta.dir + "/../../config/services.json";

let loadedConfigs: ServiceConfigEntry[] = [];

export async function loadServicesFromPath(
  configPath: string,
): Promise<ServiceConfigEntry[]> {
  try {
    const file = Bun.file(configPath);
    const parsed = JSON.parse(await file.text()) as unknown;
    return parseServiceConfigs(parsed);
  } catch {
    return [];
  }
}

export async function loadServices(
  configPath = DEFAULT_CONFIG_PATH,
): Promise<ServiceConfigEntry[]> {
  loadedConfigs = await loadServicesFromPath(configPath);
  return loadedConfigs;
}

export function getAllServiceConfigs(): ServiceConfigEntry[] {
  return loadedConfigs;
}

export function getServiceConfigById(id: string): ServiceConfigEntry | undefined {
  if (!isValidServiceId(id)) return undefined;
  return loadedConfigs.find((entry) => entry.id === id);
}

export function getAllServices(): ServiceConfigEntry[] {
  return loadedConfigs;
}
