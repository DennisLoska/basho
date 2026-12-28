import {
  getAllServiceConfigs,
  isSelfProtectedUnit,
  isValidUserServiceUnit,
  type ServiceConfigEntry,
  type ServiceEntry,
  type ServicesResolution,
} from "./registry";
import {
  createSystemdController,
  type SystemdUnitInfo,
} from "./systemd";
import {
  createTailscaleInspector,
  resolveServiceUrl,
  type TailscaleSnapshot,
} from "./tailscale";

const DEFAULT_CACHE_TTL_MS = 10_000;
const DEFAULT_PROBE_TIMEOUT_MS = 1_500;
const MAX_TITLE_BYTES = 32 * 1024;

export interface ProbeEndpointOptions {
  timeoutMs?: number;
  titleMatch?: string;
  fetchImpl?: typeof fetch;
}

async function readBoundedHead(
  stream: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<string> {
  if (!stream) return "";
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      const remaining = maxBytes - bytes;
      if (remaining <= 0) {
        void reader.cancel().catch(() => {});
        return text + decoder.decode();
      }
      if (value.byteLength > remaining) {
        text += decoder.decode(value.subarray(0, remaining), { stream: true });
        void reader.cancel().catch(() => {});
        return text + decoder.decode();
      }
      bytes += value.byteLength;
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    return text;
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
}

export async function probeLocalEndpoint(
  url: string,
  options: ProbeEndpointOptions = {},
): Promise<boolean> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchImpl(url, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
    });

    if (!options.titleMatch) {
      void response.body?.cancel().catch(() => {});
      return true;
    }

    const html = await readBoundedHead(response.body, MAX_TITLE_BYTES);
    const match = html.match(/<title[^>]*>([^<]+)<\/title>/i);
    if (!match?.[1]) {
      return false;
    }
    return match[1].toLowerCase().includes(options.titleMatch.toLowerCase());
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

function extractPortFromUrl(raw: string): number | null {
  try {
    const parsed = new URL(raw);
    const port = parsed.port
      ? Number(parsed.port)
      : parsed.protocol === "https:"
        ? 443
        : 80;
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
  } catch {
    return null;
  }
}

function buildProbeCandidates(
  config: ServiceConfigEntry,
  tailscaleIpv4: string | null,
): string[] {
  const candidates: string[] = [];
  const add = (url: string | undefined) => {
    if (!url) return;
    if (!candidates.includes(url)) {
      candidates.push(url);
    }
  };

  add(config.probeUrl);
  if (config.probeTailscaleIp && tailscaleIpv4) {
    add(`http://${tailscaleIpv4}:${config.port}`);
  }
  if (config.probeUrls) {
    for (const extra of config.probeUrls) {
      add(extra);
    }
  }
  if (candidates.length === 0) {
    add(`http://127.0.0.1:${config.port}`);
  }
  return candidates;
}

export interface ServicesResolverOptions {
  ttlMs?: number;
  now?: () => number;
  getConfigs?: () => ServiceConfigEntry[];
  inspectTailscale?: (opts?: { forceRefresh?: boolean }) => Promise<TailscaleSnapshot>;
  inspectSystemdUnits?: (units: readonly string[]) => Promise<Map<string, SystemdUnitInfo>>;
  probeUrl?: (url: string, opts?: ProbeEndpointOptions) => Promise<boolean>;
}

export interface ServicesResolver {
  resolve(opts?: { forceRefresh?: boolean }): Promise<ServicesResolution>;
  invalidate(): void;
}

export function createServicesResolver(
  options: ServicesResolverOptions = {},
): ServicesResolver {
  const ttlMs = options.ttlMs ?? DEFAULT_CACHE_TTL_MS;
  const nowFn = options.now ?? (() => Date.now());
  const getConfigs = options.getConfigs ?? getAllServiceConfigs;
  const defaultTailscale = options.inspectTailscale
    ? null
    : createTailscaleInspector();
  const inspectTailscale =
    options.inspectTailscale ?? ((opts) => defaultTailscale!.inspect(opts));
  const defaultSystemd = options.inspectSystemdUnits
    ? null
    : createSystemdController();
  const inspectSystemdUnits =
    options.inspectSystemdUnits ?? ((units) => defaultSystemd!.inspectUnits(units));
  const probeUrl = options.probeUrl ?? probeLocalEndpoint;

  let cached: ServicesResolution | null = null;
  let cachedAt = 0;
  let generation = 0;
  let cachedGeneration = 0;
  let inFlight: Promise<ServicesResolution> | null = null;

  const compute = async (forceRefresh: boolean): Promise<ServicesResolution> => {
    const gen = ++generation;
    const configs = getConfigs();
    const units = configs
      .map((c) => c.systemdUnit)
      .filter((u): u is string => typeof u === "string" && u.length > 0);

    const [tailscale, unitMap] = await Promise.all([
      inspectTailscale({ forceRefresh }),
      inspectSystemdUnits(units),
    ]);

    const services = await Promise.all(
      configs.map(async (config): Promise<ServiceEntry> => {
        const candidates = buildProbeCandidates(config, tailscale.tailscaleIpv4);
        let probeOk = false;
        let matchedUrl: string | null = null;

        for (const candidate of candidates) {
          const ok = await probeUrl(candidate, {
            titleMatch: config.probeTitleMatch,
          });
          if (ok) {
            probeOk = true;
            matchedUrl = candidate;
            break;
          }
        }

        const localUrl = matchedUrl ?? candidates[0] ?? `http://127.0.0.1:${config.port}`;
        const activePort = (matchedUrl ? extractPortFromUrl(matchedUrl) : null) ?? config.port;
        const ipUrl = tailscale.tailscaleIpv4
          ? `http://${tailscale.tailscaleIpv4}:${activePort}`
          : undefined;
        const resolved = resolveServiceUrl({
          port: activePort,
          localUrl,
          publicUrl: config.publicUrl,
          tailscale,
        });

        const unitInfo = config.systemdUnit
          ? unitMap.get(config.systemdUnit)
          : undefined;
        const systemdState = config.systemdUnit
          ? unitInfo?.activeState ?? "unknown"
          : undefined;
        const systemdSubState = config.systemdUnit
          ? unitInfo?.subState
          : undefined;

        const online = probeOk;
        const hasLoadedSystemd = Boolean(
          config.systemdUnit &&
            isValidUserServiceUnit(config.systemdUnit) &&
            !isSelfProtectedUnit(config.systemdUnit) &&
            unitInfo &&
            unitInfo.loadState !== "not-found",
        );
        const hasCommand = Boolean(config.command && config.command.length > 0);
        const restartable = hasLoadedSystemd || hasCommand;

        return {
          id: config.id,
          name: config.name,
          url: resolved.url,
          urlSource: resolved.urlSource,
          description: config.description,
          ...(config.icon ? { icon: config.icon } : {}),
          category: config.category,
          optional: config.optional,
          port: activePort,
          localUrl,
          ...(ipUrl ? { ipUrl } : {}),
          ...(config.publicUrl ? { publicUrl: config.publicUrl } : {}),
          ...(resolved.tailscaleServeUrl
            ? { tailscaleServeUrl: resolved.tailscaleServeUrl }
            : {}),
          online,
          probeOk,
          ...(config.systemdUnit ? { systemdUnit: config.systemdUnit } : {}),
          ...(systemdState ? { systemdState } : {}),
          ...(systemdSubState ? { systemdSubState } : {}),
          restartable,
        };
      }),
    );

    const resolution: ServicesResolution = {
      services,
      tailscale: {
        available: tailscale.available,
        magicDnsHost: tailscale.magicDnsHost,
      },
    };

    if (gen >= cachedGeneration) {
      cached = resolution;
      cachedAt = nowFn();
      cachedGeneration = gen;
    }

    return resolution;
  };

  return {
    async resolve(opts?: { forceRefresh?: boolean }): Promise<ServicesResolution> {
      const forceRefresh = opts?.forceRefresh === true;
      if (!forceRefresh && cached && nowFn() - cachedAt < ttlMs) {
        return cached;
      }
      if (!forceRefresh && inFlight) {
        return inFlight;
      }
      const promise = compute(forceRefresh);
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
      defaultTailscale?.invalidate();
    },
  };
}
