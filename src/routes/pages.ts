import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { Hono, type Context } from "hono";
import type { SecurityAuth } from "../security/auth";
import { DEMO_TAILSCALE_HOST, getDemoServices } from "../security/demo";
import type { SecurityView } from "../security/runtime";
import {
  getAllServiceConfigs,
  isSelfProtectedUnit,
  isValidServiceId,
  isValidUserServiceUnit,
  type ServiceConfigEntry,
  type ServiceEntry,
  type ServicesTailscaleInfo,
} from "../services/registry";
import {
  createProcessServiceController,
  type ProcessServiceController,
} from "../services/process-manager";
import { createServicesResolver, type ServicesResolver } from "../services/resolver";
import {
  createSystemdController,
  type RestartUnitResult,
  type ServiceLifecycleAction,
} from "../services/systemd";

export interface SecurityDotState {
  active: boolean;
  severity?: "info" | "warning" | "critical" | "breach";
  count: number;
}

export interface PagesRouterOptions {
  demo?: boolean;
  clientDistDir?: string;
  auth?: SecurityAuth;
  peer?: (request: Request) => string | null | undefined;
  getServices?: (opts?: { forceRefresh?: boolean }) => Promise<ServiceEntry[]> | ServiceEntry[];
  getServiceConfigs?: () => ServiceConfigEntry[];
  servicesResolver?: ServicesResolver;
  restartSystemdUnit?: (unit: string) => Promise<RestartUnitResult>;
  controlSystemdUnit?: (
    unit: string,
    action: ServiceLifecycleAction,
  ) => Promise<RestartUnitResult>;
  processController?: ProcessServiceController;
  inFlightActions?: Set<string>;
}

const FALLBACK_SPA_HTML = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Basho</title>
  </head>
  <body>
    <div id="root"></div>
  </body>
</html>`;

export function deriveSecurityDot(view: SecurityView | null): SecurityDotState {
  if (!view) {
    return { active: false, count: 0 };
  }
  const activeAlerts = view.alerts.length;
  const pendingProposals = view.proposals.filter((p) => p.status === "pending").length;
  const count = activeAlerts + pendingProposals;
  if (count === 0) {
    return { active: false, count: 0 };
  }

  let severity: SecurityDotState["severity"] = "info";
  if (
    view.alerts.some((a) => a.severity === "breach") ||
    view.latestScan?.verdict?.kind === "breach"
  ) {
    severity = "breach";
  } else if (view.alerts.some((a) => a.severity === "critical")) {
    severity = "critical";
  } else if (pendingProposals > 0 || view.alerts.some((a) => a.severity === "warning")) {
    severity = "warning";
  }

  return { active: true, severity, count };
}

export function createSpaHtmlLoader(clientDistDir = resolve(process.cwd(), "dist/client")) {
  const indexPath = resolve(clientDistDir, "index.html");
  let cached: { mtimeMs: number; html: string } | null = null;

  return (): string => {
    try {
      if (!existsSync(indexPath)) {
        return FALLBACK_SPA_HTML;
      }
      const mtimeMs = statSync(indexPath).mtimeMs;
      if (cached && cached.mtimeMs === mtimeMs) {
        return cached.html;
      }
      const html = readFileSync(indexPath, "utf8");
      cached = { mtimeMs, html };
      return html;
    } catch {
      return FALLBACK_SPA_HTML;
    }
  };
}

export function renderSpaResponse(c: Context, loadHtml: () => string, status: 200 | 401 = 200) {
  c.header("Cache-Control", "no-store");
  return c.html(loadHtml(), status);
}

export function createPagesRouter(options: PagesRouterOptions = {}): Hono {
  const app = new Hono();
  const loadSpaHtml = createSpaHtmlLoader(options.clientDistDir);
  const getConfigs = options.getServiceConfigs ?? getAllServiceConfigs;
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
  const resolver =
    options.servicesResolver ??
    createServicesResolver({
      getConfigs,
    });
  const resolvePeer = options.peer ?? (() => undefined);
  const inFlightActions = options.inFlightActions ?? new Set<string>();

  app.get("/api/services", async (c) => {
    c.header("Cache-Control", "no-store");
    const forceRefresh = c.req.query("refresh") === "1";

    if (options.getServices) {
      const services = await options.getServices({ forceRefresh });
      return c.json(
        {
          services,
          demo: Boolean(options.demo),
        },
        200,
      );
    }

    if (options.demo) {
      const tailscale: ServicesTailscaleInfo = {
        available: true,
        magicDnsHost: DEMO_TAILSCALE_HOST,
      };
      return c.json(
        {
          services: getDemoServices(),
          demo: true,
          tailscale,
        },
        200,
      );
    }

    const resolution = await resolver.resolve({ forceRefresh });
    return c.json(
      {
        services: resolution.services,
        demo: false,
        tailscale: resolution.tailscale,
      },
      200,
    );
  });

  const ACTION_PAST_TENSE: Record<ServiceLifecycleAction, string> = {
    start: "Started",
    stop: "Stopped",
    restart: "Restarted",
  };

  const handleServiceAction = async (c: Context, action: ServiceLifecycleAction) => {
    c.header("Cache-Control", "no-store");
    const auth = options.auth;
    if (!auth) {
      return c.json(
        { ok: false, error: `Service ${action} endpoint is not authorized.` },
        403,
      );
    }

    const peerIp = resolvePeer(c.req.raw);
    if (!auth.authorizeRead(c.req.raw, peerIp)) {
      return c.json({ ok: false, error: "Unauthorized" }, 401);
    }
    if (!auth.authorizeMutation(c.req.raw, peerIp)) {
      return c.json(
        { ok: false, error: "Forbidden: authorization or CSRF check failed." },
        403,
      );
    }

    const id = c.req.param("id") ?? "";
    if (!isValidServiceId(id)) {
      return c.json({ ok: false, error: "Invalid service identifier." }, 400);
    }

    const csrf = auth.csrfToken(c.req.raw, peerIp);
    if (csrf?.cookie) {
      c.header("Set-Cookie", csrf.cookie, { append: true });
    }

    if (options.demo) {
      const demoService = getDemoServices().find((svc) => svc.id === id);
      if (!demoService) {
        return c.json({ ok: false, error: "Unknown service." }, 404);
      }
      if (!demoService.systemdUnit) {
        return c.json(
          { ok: false, error: "Service is not managed by systemd." },
          400,
        );
      }
      if (isSelfProtectedUnit(demoService.systemdUnit) || !demoService.restartable) {
        return c.json(
          { ok: false, error: `Running ${action} on this service is not permitted.` },
          403,
        );
      }
      return c.json(
        {
          ok: true,
          id: demoService.id,
          unit: demoService.systemdUnit,
          action,
          message: `Demo mode: simulated ${action} for ${demoService.name} (${demoService.systemdUnit}).`,
          demo: true,
          csrfToken: csrf?.token ?? null,
        },
        200,
      );
    }

    const configEntry = getConfigs().find((svc) => svc.id === id);
    if (!configEntry) {
      return c.json({ ok: false, error: "Unknown service." }, 404);
    }

    const hasSystemd = Boolean(configEntry.systemdUnit);
    const hasCommand = Boolean(configEntry.command && configEntry.command.length > 0);
    if (!hasSystemd && !hasCommand) {
      return c.json(
        { ok: false, error: "Service has no systemd unit or command configured." },
        400,
      );
    }
    if (hasSystemd && !isValidUserServiceUnit(configEntry.systemdUnit!)) {
      return c.json(
        { ok: false, error: "Configured systemd unit is invalid." },
        403,
      );
    }
    if (hasSystemd && isSelfProtectedUnit(configEntry.systemdUnit!)) {
      return c.json(
        { ok: false, error: "Controlling Basho itself is not permitted." },
        403,
      );
    }

    if (inFlightActions.has(id)) {
      return c.json(
        { ok: false, error: "A service action is already in progress for this service." },
        409,
      );
    }

    inFlightActions.add(id);
    try {
      if (hasSystemd) {
        const result = await controlSystemdUnit(configEntry.systemdUnit!, action);
        if (result.ok) {
          resolver.invalidate();
          return c.json(
            {
              ok: true,
              id: configEntry.id,
              unit: configEntry.systemdUnit,
              action,
              message: `${ACTION_PAST_TENSE[action]} ${configEntry.name} (${configEntry.systemdUnit}).`,
              csrfToken: csrf?.token ?? null,
            },
            200,
          );
        }
        // If systemd is unavailable on this host and a direct command fallback exists, use it.
        if (!(result.code === "unavailable" && hasCommand)) {
          const status =
            result.code === "forbidden_unit"
              ? 403
              : result.code === "invalid_unit"
                ? 400
                : result.code === "timeout"
                  ? 504
                  : result.code === "unavailable"
                    ? 503
                    : 502;
          return c.json(
            {
              ok: false,
              error: result.error,
              csrfToken: csrf?.token ?? null,
            },
            status,
          );
        }
      }

      const procResult = await processController.control(configEntry, action);
      if (!procResult.ok) {
        const status =
          procResult.code === "invalid_command"
            ? 400
            : procResult.code === "not_running"
              ? 409
              : procResult.code === "timeout"
                ? 504
                : 502;
        return c.json(
          {
            ok: false,
            error: procResult.error,
            csrfToken: csrf?.token ?? null,
          },
          status,
        );
      }

      resolver.invalidate();
      return c.json(
        {
          ok: true,
          id: configEntry.id,
          action,
          message: `${ACTION_PAST_TENSE[action]} ${configEntry.name}.`,
          csrfToken: csrf?.token ?? null,
        },
        200,
      );
    } finally {
      inFlightActions.delete(id);
    }
  };

  app.post("/api/services/:id/start", (c) => handleServiceAction(c, "start"));
  app.post("/api/services/:id/stop", (c) => handleServiceAction(c, "stop"));
  app.post("/api/services/:id/restart", (c) => handleServiceAction(c, "restart"));

  app.get("/", (c) => renderSpaResponse(c, loadSpaHtml));
  app.get("/services", (c) => renderSpaResponse(c, loadSpaHtml));

  return app;
}
