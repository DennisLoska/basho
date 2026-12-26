import {
  sseSystemTelemetryClient,
  type SystemSnapshot,
  type SystemTelemetryClient,
} from "@pelen/kit/system";

export interface ReconnectingTelemetryState {
  reconnecting: boolean;
  error: string | null;
}

export interface ReconnectingTelemetryOptions {
  baseClient?: SystemTelemetryClient;
  initialDelayMs?: number;
  maxDelayMs?: number;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  onStateChange?: (state: ReconnectingTelemetryState) => void;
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

  let lastReconnecting = false;
  let lastError: string | null = null;

  const emitState = (reconnecting: boolean, error: string | null): void => {
    if (reconnecting === lastReconnecting && error === lastError) return;
    lastReconnecting = reconnecting;
    lastError = error;
    opts.onStateChange?.({ reconnecting, error });
  };

  return {
    snapshot(signal?: AbortSignal): Promise<SystemSnapshot> {
      return baseClient.snapshot(signal);
    },
    async *stream(signal?: AbortSignal): AsyncIterable<SystemSnapshot> {
      let delayMs = initialDelayMs;
      try {
        while (!signal?.aborted) {
          let yieldedAny = false;
          let disconnectError: string | null = null;
          try {
            if (typeof baseClient.stream === "function") {
              for await (const snap of baseClient.stream(signal)) {
                if (signal?.aborted) {
                  emitState(false, null);
                  return;
                }
                yieldedAny = true;
                delayMs = initialDelayMs;
                emitState(false, null);
                yield snap;
              }
              disconnectError = "Telemetry stream ended. Reconnecting...";
            } else {
              const snap = await baseClient.snapshot(signal);
              if (signal?.aborted) {
                emitState(false, null);
                return;
              }
              yieldedAny = true;
              delayMs = initialDelayMs;
              emitState(false, null);
              yield snap;
            }
          } catch (err) {
            if (signal?.aborted) {
              emitState(false, null);
              return;
            }
            disconnectError =
              err instanceof Error && err.message.trim().length > 0
                ? err.message
                : "Telemetry stream disconnected. Reconnecting...";
          }
          if (signal?.aborted) {
            emitState(false, null);
            return;
          }
          if (disconnectError !== null) {
            emitState(true, disconnectError);
          }
          const waitMs = yieldedAny ? initialDelayMs : delayMs;
          await sleep(waitMs, signal);
          if (signal?.aborted) {
            emitState(false, null);
            return;
          }
          delayMs = yieldedAny ? initialDelayMs : Math.min(maxDelayMs, delayMs * 2);
        }
      } finally {
        if (signal?.aborted) {
          emitState(false, null);
        }
      }
    },
  };
}
