import { Hono } from "hono";
import { serveStatic } from "hono/bun";
import type { SystemProbe } from "@pelen/kit/system/server";
import { createBashoSystemProbe } from "./monitors/system";
import { createPagesRouter } from "./routes/pages";
import { createBashoPelenRouter } from "./routes/pelen";
import { createSecurityRouter } from "./routes/security";
import { createSseRouter } from "./routes/sse";
import { createSystemRouter } from "./routes/system";
import { createSecurityAuth, type SecurityAuth } from "./security/auth";
import { loadSecurityConfig } from "./security/config";
import { createDemoSecurityRuntime, createDemoSystemProbe } from "./security/demo";
import {
  createLiveSecurityRuntime,
  type SecurityRuntime,
} from "./security/runtime";
import {
  getAllServiceConfigs,
  loadServices,
  type ServiceConfigEntry,
  type ServiceEntry,
} from "./services/registry";
import {
  createProcessServiceController,
  type ProcessServiceController,
} from "./services/process-manager";
import {
  createServicesResolver,
  type ServicesResolver,
} from "./services/resolver";
import {
  createSystemdController,
  type RestartUnitResult,
  type ServiceLifecycleAction,
} from "./services/systemd";
import {
  createTailscaleInspector,
  type TailscaleInspector,
} from "./services/tailscale";

export interface CreateAppOptions {
  runtime: SecurityRuntime;
  auth: SecurityAuth;
  peer?: (request: Request) => string | null | undefined;
  demo?: boolean;
  shutdownSignal?: AbortSignal;
  publicOrigin?: string;
  clientDistDir?: string;
  getServices?: (opts?: { forceRefresh?: boolean }) => Promise<ServiceEntry[]> | ServiceEntry[];
  getServiceConfigs?: () => ServiceConfigEntry[];
  servicesResolver?: ServicesResolver;
  tailscaleInspector?: TailscaleInspector;
  restartSystemdUnit?: (unit: string) => Promise<RestartUnitResult>;
  controlSystemdUnit?: (
    unit: string,
    action: ServiceLifecycleAction,
  ) => Promise<RestartUnitResult>;
  processController?: ProcessServiceController;
  systemProbe?: SystemProbe;
}

export interface BashoApp {
  fetch: Hono["fetch"];
  request(input: Request | string | URL, init?: RequestInit): Promise<Response>;
}

export const SERVER_IDLE_TIMEOUT_SECONDS = 60;

export interface ServeTimeoutTarget {
  timeout?: (request: Request, seconds: number) => void;
}

export function createServeOptions(params: {
  port: number;
  hostname: string;
  app: BashoApp;
}) {
  return {
    port: params.port,
    hostname: params.hostname,
    idleTimeout: SERVER_IDLE_TIMEOUT_SECONDS,
    fetch(request: Request, server: ServeTimeoutTarget): Response | Promise<Response> {
      try {
        const url = new URL(request.url);
        if (
          (url.pathname.startsWith("/sse/") ||
            url.pathname === "/api/system/stream" ||
            url.pathname === "/api/chat") &&
          typeof server.timeout === "function"
        ) {
          server.timeout(request, 0);
        }
      } catch {
        // Ignore malformed request URLs; Hono handles them normally.
      }
      return params.app.fetch(request);
    },
  };
}

export function createApp(options: CreateAppOptions): BashoApp {
  const resolvePeer = options.peer ?? (() => undefined);
  const clientDistDir = options.clientDistDir ?? "./dist/client";
  const systemProbe =
    options.systemProbe ??
    (options.demo ? createDemoSystemProbe() : createBashoSystemProbe());
  const getServiceConfigs = options.getServiceConfigs ?? getAllServiceConfigs;
  const tailscaleInspector =
    options.tailscaleInspector ?? createTailscaleInspector();
  const systemdController =
    options.controlSystemdUnit || options.restartSystemdUnit
      ? null
      : createSystemdController();
  const controlSystemdUnit =
    options.controlSystemdUnit ??
    ((unit: string, action: ServiceLifecycleAction) => {
      if (action === "restart" && options.restartSystemdUnit) {
        return options.restartSystemdUnit(unit);
      }
      const ctrl = systemdController ?? createSystemdController();
      return ctrl.controlUnit(unit, action);
    });
  const processController =
    options.processController ?? createProcessServiceController();
  const servicesResolver: ServicesResolver =
    options.servicesResolver ??
    (() => {
      const base = createServicesResolver({
        getConfigs: getServiceConfigs,
        inspectTailscale: (opts) => tailscaleInspector.inspect(opts),
      });
      return {
        resolve: (opts?: { forceRefresh?: boolean }) => base.resolve(opts),
        invalidate: () => {
          base.invalidate();
          tailscaleInspector.invalidate();
        },
      };
    })();
  const inFlightServiceActions = new Set<string>();
  const app = new Hono();

  app.use("/assets/*", serveStatic({ root: clientDistDir }));
  app.use("/favicon.svg", serveStatic({ root: clientDistDir }));

  app.route(
    "/api",
    createSystemRouter({
      probe: systemProbe,
      shutdownSignal: options.shutdownSignal,
    }),
  );

  app.route(
    "/api",
    createBashoPelenRouter({
      runtime: options.runtime,
      auth: options.auth,
      peer: resolvePeer,
      deps: {
        demo: options.demo,
        systemProbe,
        getServices: options.getServices,
        getServiceConfigs,
        servicesResolver,
        controlSystemdUnit,
        processController,
        inFlightServiceActions,
        tailscaleInspector,
      },
    }),
  );

  app.route(
    "/",
    createPagesRouter({
      demo: options.demo,
      clientDistDir: options.clientDistDir,
      auth: options.auth,
      peer: resolvePeer,
      getServices: options.getServices,
      getServiceConfigs,
      servicesResolver,
      controlSystemdUnit,
      processController,
      inFlightActions: inFlightServiceActions,
    }),
  );

  app.route(
    "/",
    createSecurityRouter({
      runtime: options.runtime,
      auth: options.auth,
      peer: resolvePeer,
      publicOrigin: options.publicOrigin,
      demo: options.demo,
      clientDistDir: options.clientDistDir,
    }),
  );

  app.route(
    "/sse",
    createSseRouter({
      runtime: options.runtime,
      auth: options.auth,
      peer: resolvePeer,
      shutdownSignal: options.shutdownSignal,
    }),
  );

  app.notFound((c) => c.text("Not found", 404));

  return {
    fetch: app.fetch,
    request: (input, init) => Promise.resolve(app.request(input, init)),
  };
}

async function startServer(): Promise<void> {
  const { settings, secrets } = loadSecurityConfig();
  const demo = settings.process.demo;

  if (!demo) {
    await loadServices();
  }

  const runtime = demo
    ? createDemoSecurityRuntime()
    : createLiveSecurityRuntime({ settings, secrets });

  const auth = createSecurityAuth({
    token: secrets.authToken,
    publicOrigin: settings.notifications.publicOrigin,
  });

  const shutdownController = new AbortController();
  let server: ReturnType<typeof Bun.serve> | null = null;

  const app = createApp({
    runtime,
    auth,
    demo,
    publicOrigin: settings.notifications.publicOrigin,
    shutdownSignal: shutdownController.signal,
    peer: (request) => server?.requestIP(request)?.address ?? null,
  });

  try {
    server = Bun.serve(
      createServeOptions({
        port: settings.process.port,
        hostname: settings.process.host,
        app,
      }),
    );
  } catch (error) {
    await runtime.stop().catch(() => {});
    throw error;
  }

  runtime.start();

  const modeLabel = demo ? " [DEMO SECURITY]" : "";
  console.log(
    `⚡ Basho running on http://${settings.process.host}:${settings.process.port}${modeLabel}`,
  );

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    try {
      server?.stop();
    } catch {}
    shutdownController.abort();
    await runtime.stop().catch(() => {});
    process.exit(0);
  };

  process.on("SIGINT", () => {
    void shutdown();
  });
  process.on("SIGTERM", () => {
    void shutdown();
  });
}

if (import.meta.main) {
  await startServer();
}
