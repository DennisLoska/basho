import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { Hono, type Context } from "hono";
import { getDemoServices } from "../security/demo";
import type { SecurityView } from "../security/runtime";
import { getAllServices, type ServiceEntry } from "../services/registry";
import { scan } from "../services/scanner";

export interface SecurityDotState {
  active: boolean;
  severity?: "info" | "warning" | "critical" | "breach";
  count: number;
}

export interface PagesRouterOptions {
  demo?: boolean;
  clientDistDir?: string;
  getServices?: (opts?: { forceRefresh?: boolean }) => Promise<ServiceEntry[]> | ServiceEntry[];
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

async function resolveDefaultServices(forceRefresh: boolean): Promise<ServiceEntry[]> {
  const staticServices = getAllServices();
  const scanned = await scan(forceRefresh ? { forceRefresh: true } : undefined);

  const knownUrls = new Set(staticServices.map((s) => s.url));
  const uniqueScanned = scanned.filter((s) => !knownUrls.has(s.url));

  return [...staticServices, ...uniqueScanned];
}

export function createPagesRouter(options: PagesRouterOptions = {}): Hono {
  const app = new Hono();
  const loadSpaHtml = createSpaHtmlLoader(options.clientDistDir);

  app.get("/api/services", async (c) => {
    c.header("Cache-Control", "no-store");
    const forceRefresh = c.req.query("refresh") === "1";
    const services = options.getServices
      ? await options.getServices({ forceRefresh })
      : options.demo
        ? getDemoServices()
        : await resolveDefaultServices(forceRefresh);

    return c.json({ services, demo: Boolean(options.demo) }, 200);
  });

  app.get("/", (c) => renderSpaResponse(c, loadSpaHtml));
  app.get("/services", (c) => renderSpaResponse(c, loadSpaHtml));

  return app;
}
