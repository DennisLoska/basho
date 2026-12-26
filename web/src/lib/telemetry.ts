import {
  sseSystemTelemetryClient,
  type SystemSnapshot,
  type SystemTelemetryClient,
} from "@pelen/kit/system";

export interface ReconnectingTelemetryOptions {
  baseClient?: SystemTelemetryClient;
  initialDelayMs?: number;
  maxDelayMs?: number;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export function createReconnectingTelemetryClient(
  opts: ReconnectingTelemetryOptions = {},
): SystemTelemetryClient {
  const baseClient =
    opts.baseClient ??
    sseSystemTelemetryClient("/api/system/stream", {
      snapshotEndpoint: "/api/system",
    });
  const initialDelayMs = Math.max(0, opts.initialDelayMs ?? 1_000);
  const maxDelayMs = Math.max(initialDelayMs, opts.maxDelayMs ?? 30_000);
  const sleep = opts.sleep ?? defaultSleep;

  return {
    snapshot(signal?: AbortSignal): Promise<SystemSnapshot> {
      return baseClient.snapshot(signal);
    },
    async *stream(signal?: AbortSignal): AsyncIterable<SystemSnapshot> {
      let delayMs = initialDelayMs;
      while (!signal?.aborted) {
        let yieldedAny = false;
        try {
          if (typeof baseClient.stream === "function") {
            for await (const snap of baseClient.stream(signal)) {
              if (signal?.aborted) return;
              yieldedAny = true;
              delayMs = initialDelayMs;
              yield snap;
            }
          } else {
            const snap = await baseClient.snapshot(signal);
            if (signal?.aborted) return;
            yieldedAny = true;
            delayMs = initialDelayMs;
            yield snap;
          }
        } catch {
          if (signal?.aborted) return;
        }
        if (signal?.aborted) return;
        const waitMs = yieldedAny ? initialDelayMs : delayMs;
        await sleep(waitMs, signal);
        if (signal?.aborted) return;
        delayMs = yieldedAny ? initialDelayMs : Math.min(maxDelayMs, delayMs * 2);
      }
    },
  };
}
