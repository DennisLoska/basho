import { Hono } from "hono";
import {
  createSystemHandler,
  createSystemSampler,
  createSystemSSEHandler,
  type SystemProbe,
} from "@pelen/kit/system/server";

export interface SystemRouterOptions {
  probe: SystemProbe;
  minIntervalMs?: number;
  intervalMs?: number;
  heartbeatMs?: number;
  shutdownSignal?: AbortSignal;
}

export function createSystemRouter(options: SystemRouterOptions): Hono {
  const app = new Hono();

  const sampler = createSystemSampler({
    probe: options.probe,
    minIntervalMs: options.minIntervalMs ?? 1_000,
    includeHostname: false,
    enableGpu: true,
  });

  const snapshotHandler = createSystemHandler({
    sampler,
  });

  const sseHandler = createSystemSSEHandler({
    sampler,
    intervalMs: options.intervalMs ?? 2_000,
    heartbeatMs: options.heartbeatMs ?? 15_000,
  });

  app.get("/system", (c) => snapshotHandler(c.req.raw));

  app.get("/system/stream", (c) => {
    if (options.shutdownSignal?.aborted) {
      return new Response("Service shutting down", {
        status: 503,
        headers: { "Cache-Control": "no-store" },
      });
    }
    if (!options.shutdownSignal) {
      return sseHandler(c.req.raw);
    }
    const signal = AbortSignal.any([c.req.raw.signal, options.shutdownSignal]);
    const bridgedRequest = new Request(c.req.raw, { signal });
    return sseHandler(bridgedRequest);
  });

  return app;
}
