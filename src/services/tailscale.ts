import { isIP } from "node:net";
import type { ServiceUrlSource } from "./registry";

const TRUSTED_SEARCH_PATH =
  "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const DEFAULT_TAILSCALE_TTL_MS = 15_000;
const DEFAULT_COMMAND_TIMEOUT_MS = 3_000;
const MAX_OUTPUT_BYTES = 512 * 1024;
const SAFE_HOSTNAME_PATTERN = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;
const SAFE_MOUNT_PATH_PATTERN = /^\/[A-Za-z0-9._~/%-]*$/;

export type TailscaleServeMappingKind = "https-proxy" | "http-proxy" | "tcp-forward";

export interface TailscaleServeMapping {
  url: string;
  kind: TailscaleServeMappingKind;
  externalPort: number;
}

export interface TailscaleStatusInfo {
  running: boolean;
  magicDnsHost: string | null;
  tailscaleIpv4: string | null;
}

export interface TailscaleServeInfo {
  byTargetPort: Map<number, TailscaleServeMapping>;
  inferredMagicDnsHost: string | null;
}

export interface TailscaleSnapshot {
  available: boolean;
  magicDnsHost: string | null;
  tailscaleIpv4: string | null;
  byTargetPort: Map<number, TailscaleServeMapping>;
}

export interface TailscaleCommandOutcome {
  ok: boolean;
  stdout: string;
}

export interface TailscaleInspectorOptions {
  ttlMs?: number;
  timeoutMs?: number;
  now?: () => number;
  runCommand?: (args: readonly string[]) => Promise<TailscaleCommandOutcome>;
}

export interface TailscaleInspector {
  inspect(options?: { forceRefresh?: boolean }): Promise<TailscaleSnapshot>;
  invalidate(): void;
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

function isLocalOrTailnetTargetHost(host: string): boolean {
  const normalized = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    normalized === "localhost" ||
    normalized === "::1" ||
    normalized === "0.0.0.0" ||
    normalized === "::"
  ) {
    return true;
  }
  if (normalized.startsWith("127.")) {
    return isIP(normalized) === 4;
  }
  if (isTailscaleIpv4(normalized)) {
    return true;
  }
  return isIP(normalized) === 6 && normalized.startsWith("fd7a:115c:a1e0:");
}

function sanitizeMagicDnsHost(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/\.+$/, "").toLowerCase();
  if (!trimmed || trimmed.includes("..") || !SAFE_HOSTNAME_PATTERN.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function parseTailscaleStatusJson(raw: string): TailscaleStatusInfo {
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const backendState =
      typeof parsed.BackendState === "string" ? parsed.BackendState : "";
    if (backendState && backendState !== "Running") {
      return { running: false, magicDnsHost: null, tailscaleIpv4: null };
    }

    const selfObj =
      parsed.Self && typeof parsed.Self === "object" && !Array.isArray(parsed.Self)
        ? (parsed.Self as Record<string, unknown>)
        : null;

    const magicDnsHost = sanitizeMagicDnsHost(selfObj?.DNSName);

    const ipCandidates: unknown[] = [];
    if (Array.isArray(selfObj?.TailscaleIPs)) {
      ipCandidates.push(...selfObj.TailscaleIPs);
    }
    if (Array.isArray(parsed.TailscaleIPs)) {
      ipCandidates.push(...parsed.TailscaleIPs);
    }

    let tailscaleIpv4: string | null = null;
    for (const candidate of ipCandidates) {
      if (typeof candidate === "string" && isTailscaleIpv4(candidate.trim())) {
        tailscaleIpv4 = candidate.trim();
        break;
      }
    }

    const running =
      backendState === "Running" || magicDnsHost !== null || tailscaleIpv4 !== null;
    return {
      running,
      magicDnsHost: running ? magicDnsHost : null,
      tailscaleIpv4: running ? tailscaleIpv4 : null,
    };
  } catch {
    return { running: false, magicDnsHost: null, tailscaleIpv4: null };
  }
}

function parseProxyTargetPort(rawTarget: string): number | null {
  const trimmed = rawTarget.trim();
  if (!trimmed) return null;

  // Normalize Tailscale's http+insecure:// scheme so URL() can parse it.
  const normalized = trimmed.startsWith("http+insecure://")
    ? `http://${trimmed.slice("http+insecure://".length)}`
    : trimmed.includes("://")
      ? trimmed
      : `http://${trimmed}`;

  try {
    const parsed = new URL(normalized);
    if (!isLocalOrTailnetTargetHost(parsed.hostname)) {
      return null;
    }
    const port = parsed.port
      ? Number(parsed.port)
      : parsed.protocol === "https:"
        ? 443
        : 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
    return port;
  } catch {
    return null;
  }
}

function parseHostPortKey(key: string): { host: string; port: number } | null {
  const trimmed = key.trim();
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon <= 0) return null;
  const host = sanitizeMagicDnsHost(trimmed.slice(0, lastColon));
  const portText = trimmed.slice(lastColon + 1);
  if (!host || !/^\d+$/.test(portText)) return null;
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

function formatExternalUrl(
  scheme: "https" | "http",
  host: string,
  port: number,
  mountPath = "/",
): string {
  const defaultPort = scheme === "https" ? 443 : 80;
  const authority = port === defaultPort ? host : `${host}:${port}`;
  const cleanMount =
    mountPath && mountPath !== "/"
      ? mountPath.startsWith("/")
        ? mountPath
        : `/${mountPath}`
      : "";
  return `${scheme}://${authority}${cleanMount}`;
}

export function parseTailscaleServeJson(
  raw: string,
  magicDnsHost?: string | null,
): TailscaleServeInfo {
  const byTargetPort = new Map<number, TailscaleServeMapping>();
  const ranks = new Map<number, number>();
  let inferredMagicDnsHost: string | null = null;

  const setIfHigherRank = (
    targetPort: number,
    mapping: TailscaleServeMapping,
    rank: number,
  ) => {
    const prevRank = ranks.get(targetPort) ?? -1;
    if (rank > prevRank) {
      ranks.set(targetPort, rank);
      byTargetPort.set(targetPort, mapping);
    }
  };

  let parsed: Record<string, unknown>;
  try {
    const obj = JSON.parse(raw) as unknown;
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      return { byTargetPort, inferredMagicDnsHost };
    }
    parsed = obj as Record<string, unknown>;
  } catch {
    return { byTargetPort, inferredMagicDnsHost };
  }

  const tcpMap =
    parsed.TCP && typeof parsed.TCP === "object" && !Array.isArray(parsed.TCP)
      ? (parsed.TCP as Record<string, unknown>)
      : {};
  const webMap =
    parsed.Web && typeof parsed.Web === "object" && !Array.isArray(parsed.Web)
      ? (parsed.Web as Record<string, unknown>)
      : {};

  for (const [hostPortKey, webEntry] of Object.entries(webMap)) {
    const hostPort = parseHostPortKey(hostPortKey);
    if (!hostPort) continue;
    if (!inferredMagicDnsHost && hostPort.host.endsWith(".ts.net")) {
      inferredMagicDnsHost = hostPort.host;
    }

    if (!webEntry || typeof webEntry !== "object" || Array.isArray(webEntry)) {
      continue;
    }
    const handlers = (webEntry as Record<string, unknown>).Handlers;
    if (!handlers || typeof handlers !== "object" || Array.isArray(handlers)) {
      continue;
    }

    const tcpCfg = tcpMap[String(hostPort.port)];
    const tcpObj =
      tcpCfg && typeof tcpCfg === "object" && !Array.isArray(tcpCfg)
        ? (tcpCfg as Record<string, unknown>)
        : null;
    const isHttpOnly = tcpObj?.HTTP === true && tcpObj?.HTTPS !== true;
    const scheme: "https" | "http" = isHttpOnly ? "http" : "https";
    const kind: TailscaleServeMappingKind =
      scheme === "https" ? "https-proxy" : "http-proxy";

    for (const [mountPath, handlerVal] of Object.entries(
      handlers as Record<string, unknown>,
    )) {
      if (!handlerVal || typeof handlerVal !== "object" || Array.isArray(handlerVal)) {
        continue;
      }
      const normalizedMount = mountPath === "" ? "/" : mountPath;
      if (!SAFE_MOUNT_PATH_PATTERN.test(normalizedMount)) continue;

      const proxyTarget = (handlerVal as Record<string, unknown>).Proxy;
      if (typeof proxyTarget !== "string") continue;

      const targetPort = parseProxyTargetPort(proxyTarget);
      if (targetPort === null) continue;

      const isRootMount = normalizedMount === "/";
      const rank =
        scheme === "https"
          ? isRootMount
            ? 4
            : 3
          : isRootMount
            ? 2
            : 1;

      setIfHigherRank(
        targetPort,
        {
          url: formatExternalUrl(scheme, hostPort.host, hostPort.port, normalizedMount),
          kind,
          externalPort: hostPort.port,
        },
        rank,
      );
    }
  }

  const effectiveHost = sanitizeMagicDnsHost(magicDnsHost) ?? inferredMagicDnsHost;
  if (effectiveHost) {
    for (const [externalPortKey, tcpCfg] of Object.entries(tcpMap)) {
      if (!/^\d+$/.test(externalPortKey)) continue;
      const externalPort = Number(externalPortKey);
      if (!Number.isInteger(externalPort) || externalPort < 1 || externalPort > 65535) {
        continue;
      }
      if (!tcpCfg || typeof tcpCfg !== "object" || Array.isArray(tcpCfg)) {
        continue;
      }
      const tcpForward = (tcpCfg as Record<string, unknown>).TCPForward;
      if (typeof tcpForward !== "string") continue;

      const targetPort = parseProxyTargetPort(tcpForward);
      if (targetPort === null) continue;

      setIfHigherRank(
        targetPort,
        {
          url: formatExternalUrl("http", effectiveHost, externalPort),
          kind: "tcp-forward",
          externalPort,
        },
        0,
      );
    }
  }

  return { byTargetPort, inferredMagicDnsHost };
}

export function resolveServiceUrl(params: {
  port: number;
  localUrl: string;
  publicUrl?: string;
  tailscale: TailscaleSnapshot;
}): {
  url: string;
  urlSource: ServiceUrlSource;
  tailscaleServeUrl?: string;
} {
  const serveMatch = params.tailscale.byTargetPort.get(params.port);
  const serveWebUrl =
    serveMatch && (serveMatch.kind === "https-proxy" || serveMatch.kind === "http-proxy")
      ? serveMatch.url
      : undefined;

  if (params.publicUrl) {
    return {
      url: params.publicUrl,
      urlSource: "public",
      tailscaleServeUrl: serveWebUrl,
    };
  }

  if (serveWebUrl) {
    return {
      url: serveWebUrl,
      urlSource: "tailscale-serve",
      tailscaleServeUrl: serveWebUrl,
    };
  }

  if (serveMatch && serveMatch.kind === "tcp-forward") {
    return {
      url: serveMatch.url,
      urlSource: "tailscale-direct",
      tailscaleServeUrl: undefined,
    };
  }

  if (params.tailscale.magicDnsHost) {
    return {
      url: formatExternalUrl("http", params.tailscale.magicDnsHost, params.port),
      urlSource: "tailscale-direct",
      tailscaleServeUrl: undefined,
    };
  }

  return {
    url: params.localUrl,
    urlSource: "local",
    tailscaleServeUrl: undefined,
  };
}

async function readBoundedText(
  stream: ReadableStream<Uint8Array> | number | null | undefined,
  maxBytes: number,
): Promise<{ ok: boolean; text: string }> {
  if (!stream || typeof stream === "number") {
    return { ok: true, text: "" };
  }
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        return { ok: true, text: text + decoder.decode() };
      }
      bytes += value.byteLength;
      if (bytes > maxBytes) {
        void reader.cancel().catch(() => {});
        return { ok: false, text: "" };
      }
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    return { ok: false, text: "" };
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
}

async function runTailscaleCommand(
  args: readonly string[],
  timeoutMs: number,
): Promise<TailscaleCommandOutcome> {
  const executable = Bun.which("tailscale", { PATH: TRUSTED_SEARCH_PATH });
  if (!executable) {
    return { ok: false, stdout: "" };
  }

  const useProcessGroup = process.platform !== "win32";
  let proc: ReturnType<typeof Bun.spawn>;
  try {
    proc = Bun.spawn([executable, ...args], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      env: { PATH: TRUSTED_SEARCH_PATH, LC_ALL: "C" },
      ...(useProcessGroup ? { detached: true } : {}),
    });
  } catch {
    return { ok: false, stdout: "" };
  }

  const killChild = () => {
    if (useProcessGroup && Number.isInteger(proc.pid) && proc.pid > 0) {
      try {
        process.kill(-proc.pid, "SIGKILL");
        return;
      } catch {}
    }
    try {
      proc.kill("SIGKILL");
    } catch {}
  };

  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    killChild();
  }, timeoutMs);

  try {
    const [stdoutRes, _stderrRes, exitCode] = await Promise.all([
      readBoundedText(proc.stdout, MAX_OUTPUT_BYTES),
      readBoundedText(proc.stderr, 32 * 1024),
      proc.exited,
    ]);
    if (timedOut || !stdoutRes.ok || exitCode !== 0) {
      return { ok: false, stdout: "" };
    }
    return { ok: true, stdout: stdoutRes.text };
  } catch {
    return { ok: false, stdout: "" };
  } finally {
    clearTimeout(timer);
    killChild();
  }
}

export function createTailscaleInspector(
  options: TailscaleInspectorOptions = {},
): TailscaleInspector {
  const ttlMs = options.ttlMs ?? DEFAULT_TAILSCALE_TTL_MS;
  const timeoutMs = options.timeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
  const nowFn = options.now ?? (() => Date.now());
  const runCmd =
    options.runCommand ?? ((args: readonly string[]) => runTailscaleCommand(args, timeoutMs));

  let cached: TailscaleSnapshot | null = null;
  let cachedAt = 0;
  let generation = 0;
  let cachedGeneration = 0;
  let inFlight: Promise<TailscaleSnapshot> | null = null;

  const fetchSnapshot = async (): Promise<TailscaleSnapshot> => {
    const gen = ++generation;
    const [statusOutcome, serveOutcome] = await Promise.all([
      runCmd(["status", "--json"]).catch(() => ({ ok: false, stdout: "" })),
      runCmd(["serve", "status", "--json"]).catch(() => ({ ok: false, stdout: "" })),
    ]);

    const statusInfo = statusOutcome.ok
      ? parseTailscaleStatusJson(statusOutcome.stdout)
      : { running: false, magicDnsHost: null, tailscaleIpv4: null };

    if (statusOutcome.ok && !statusInfo.running) {
      const snapshot: TailscaleSnapshot = {
        available: false,
        magicDnsHost: null,
        tailscaleIpv4: null,
        byTargetPort: new Map(),
      };
      if (gen >= cachedGeneration) {
        cached = snapshot;
        cachedAt = nowFn();
        cachedGeneration = gen;
      }
      return snapshot;
    }

    const serveInfo = serveOutcome.ok
      ? parseTailscaleServeJson(serveOutcome.stdout, statusInfo.magicDnsHost)
      : { byTargetPort: new Map<number, TailscaleServeMapping>(), inferredMagicDnsHost: null };

    const magicDnsHost = statusInfo.magicDnsHost ?? serveInfo.inferredMagicDnsHost;
    const snapshot: TailscaleSnapshot = {
      available: statusInfo.running || magicDnsHost !== null || serveInfo.byTargetPort.size > 0,
      magicDnsHost,
      tailscaleIpv4: statusInfo.tailscaleIpv4,
      byTargetPort: serveInfo.byTargetPort,
    };

    if (gen >= cachedGeneration) {
      cached = snapshot;
      cachedAt = nowFn();
      cachedGeneration = gen;
    }
    return snapshot;
  };

  return {
    async inspect(opts?: { forceRefresh?: boolean }): Promise<TailscaleSnapshot> {
      const forceRefresh = opts?.forceRefresh === true;
      if (!forceRefresh && cached && nowFn() - cachedAt < ttlMs) {
        return cached;
      }
      if (!forceRefresh && inFlight) {
        return inFlight;
      }
      const promise = fetchSnapshot();
      if (!forceRefresh) {
        inFlight = promise;
        void promise.finally(() => {
          if (inFlight === promise) {
            inFlight = null;
          }
        });
      }
      return promise;
    },

    invalidate(): void {
      cachedGeneration = ++generation;
      inFlight = null;
      cached = null;
      cachedAt = 0;
    },
  };
}
