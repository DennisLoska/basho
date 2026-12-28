import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  formatLocalMetadata,
  partitionServices,
  resolveDisplayUrl,
  resolveIpUrl,
  serviceUrlSourceLabel,
  systemdStateVariant,
} from "../../web/src/lib/format";
import { createAuthorizedPelenFetch } from "../../web/src/lib/pelen-fetch";
import { controlService, restartService } from "../../web/src/lib/security-api";
import type { ServiceEntryDto } from "../../web/src/lib/types";

describe("web/src/lib/format service helpers", () => {
  test("maps systemd states and URL sources to badge variants and labels", () => {
    expect(systemdStateVariant("active")).toBe("success");
    expect(systemdStateVariant("activating")).toBe("info");
    expect(systemdStateVariant("reloading")).toBe("info");
    expect(systemdStateVariant("deactivating")).toBe("warning");
    expect(systemdStateVariant("failed")).toBe("destructive");
    expect(systemdStateVariant("inactive")).toBe("secondary");
    expect(systemdStateVariant("unknown")).toBe("secondary");
    expect(systemdStateVariant(undefined)).toBe("secondary");

    expect(serviceUrlSourceLabel("public")).toBe("Public HTTPS");
    expect(serviceUrlSourceLabel("tailscale-serve")).toBe("Tailscale HTTPS");
    expect(serviceUrlSourceLabel("tailscale-direct")).toBe("Tailnet");
    expect(serviceUrlSourceLabel("local")).toBe("Local");
  });

  test("partitions primary hosted + running dev services separately from stopped optional dev services", () => {
    const items: ServiceEntryDto[] = [
      {
        id: "art-attack",
        name: "Art-Attack",
        url: "https://node-a.example.ts.net:3443",
        urlSource: "tailscale-serve",
        description: "Studio UI",
        category: "service",
        optional: false,
        port: 3006,
        localUrl: "http://127.0.0.1:3006",
        online: true,
        systemdUnit: "art-attack-ui.service",
        systemdState: "active",
        restartable: true,
      },
      {
        id: "voka",
        name: "Voka",
        url: "http://node-a.example.ts.net:3010",
        urlSource: "tailscale-direct",
        description: "Vocab app",
        category: "service",
        optional: false,
        port: 3010,
        localUrl: "http://127.0.0.1:3010",
        online: false,
        systemdUnit: "voka.service",
        systemdState: "inactive",
        restartable: true,
      },
      {
        id: "libre",
        name: "Libre",
        url: "http://node-a.example.ts.net:8767",
        urlSource: "tailscale-direct",
        description: "Reading studio",
        category: "dev",
        optional: true,
        port: 8767,
        localUrl: "http://100.64.0.5:8767",
        online: true,
        systemdUnit: "transcript-studio.service",
        systemdState: "active",
        restartable: true,
      },
      {
        id: "lothendil",
        name: "Lothendil",
        url: "http://node-a.example.ts.net:8081",
        urlSource: "tailscale-direct",
        description: "Local dev server",
        category: "dev",
        optional: true,
        port: 8081,
        localUrl: "http://127.0.0.1:8081",
        online: false,
        restartable: false,
      },
    ];

    const { primary, stoppedOptional } = partitionServices(items);
    expect(primary.map((s) => s.id)).toEqual(["art-attack", "voka", "libre"]);
    expect(stoppedOptional.map((s) => s.id)).toEqual(["lothendil"]);
  });

  test("resolveDisplayUrl preserves public/Tailscale URLs and rewrites fallback local URLs for remote viewers", () => {
    expect(
      resolveDisplayUrl(
        {
          name: "Telos",
          url: "https://telendil.com",
          urlSource: "public",
          description: "Live app",
        },
        "100.64.0.12",
      ),
    ).toBe("https://telendil.com");

    expect(
      resolveDisplayUrl(
        {
          name: "Art-Attack",
          url: "https://node-a.example.ts.net:3443",
          urlSource: "tailscale-serve",
          description: "Studio UI",
        },
        "100.64.0.12",
      ),
    ).toBe("https://node-a.example.ts.net:3443");

    expect(
      resolveDisplayUrl(
        {
          name: "Fallback",
          url: "http://127.0.0.1:3010",
          urlSource: "local",
          description: "Local fallback",
        },
        "100.64.0.12",
      ),
    ).toBe("http://100.64.0.12:3010");

    expect(
      formatLocalMetadata({
        name: "Art-Attack",
        url: "https://node-a.example.ts.net:3443",
        localUrl: "http://127.0.0.1:3006",
        port: 3006,
        description: "Studio UI",
      }),
    ).toBe("127.0.0.1:3006");

    expect(
      resolveIpUrl(
        {
          name: "Art-Attack",
          url: "https://node-a.example.ts.net:3443",
          urlSource: "tailscale-serve",
          ipUrl: "http://100.64.10.5:3006",
          localUrl: "http://127.0.0.1:3006",
          description: "Studio UI",
        },
        "node-a.example.ts.net",
      ),
    ).toBe("http://100.64.10.5:3006");

    expect(
      resolveIpUrl(
        {
          name: "Fallback",
          url: "http://127.0.0.1:3010",
          urlSource: "local",
          localUrl: "http://127.0.0.1:3010",
          description: "Local fallback",
        },
        "192.168.1.50",
      ),
    ).toBe("http://192.168.1.50:3010");
  });
});

describe("web/src/lib/security-api restartService", () => {
  test("posts to /api/services/:id/restart using supplied authorizedFetch and returns typed ApiResult", async () => {
    const calls: Array<{ url: string; method: string }> = [];
    const stubFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(input), method: init?.method ?? "GET" });
      return new Response(
        JSON.stringify({
          ok: true,
          id: "art-attack",
          unit: "art-attack-ui.service",
          message: "Restarted Art-Attack (art-attack-ui.service).",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const result = await restartService("art-attack", stubFetch);
    expect(calls).toEqual([{ url: "/api/services/art-attack/restart", method: "POST" }]);
    expect(result.ok).toBe(true);
    expect(result.status).toBe(200);
    expect(result.data?.unit).toBe("art-attack-ui.service");

    const startRes = await controlService("art-attack", "start", stubFetch);
    const stopRes = await controlService("art-attack", "stop", stubFetch);
    expect(startRes.ok).toBe(true);
    expect(stopRes.ok).toBe(true);
    expect(calls.slice(1)).toEqual([
      { url: "/api/services/art-attack/start", method: "POST" },
      { url: "/api/services/art-attack/stop", method: "POST" },
    ]);
  });

  test("retries once with refreshed CSRF token when authorizedFetch receives a stale 403", async () => {
    const originalFetch = globalThis.fetch;
    let currentToken = "stale-csrf-token";
    let attempts = 0;
    const seenTokens: Array<string | null> = [];

    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      attempts += 1;
      const headers = new Headers(init?.headers);
      seenTokens.push(headers.get("x-csrf-token"));
      if (attempts === 1) {
        return new Response(JSON.stringify({ ok: false, error: "Forbidden" }), {
          status: 403,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify({
          ok: true,
          id: "voka",
          unit: "voka.service",
          message: "Restarted Voka (voka.service).",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    try {
      const authorizedFetch = createAuthorizedPelenFetch({
        csrfToken: () => currentToken,
        refreshSession: async () => {
          currentToken = "fresh-csrf-token";
          return { authenticated: true, csrfToken: currentToken };
        },
      });
      const result = await restartService("voka", authorizedFetch);
      expect(result.ok).toBe(true);
      expect(result.status).toBe(200);
      expect(seenTokens).toEqual(["stale-csrf-token", "fresh-csrf-token"]);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

describe("web/src/views/ServicesView structure and hygiene", () => {
  test("uses agnostic desktop table + mobile card layout with Online/Offline status and no systemd/Tailscale UI coupling", () => {
    const viewSource = readFileSync(
      join(process.cwd(), "web/src/views/ServicesView.tsx"),
      "utf8",
    );
    expect(viewSource).toContain("<PageHeader");
    expect(viewSource).toContain("px-4 py-6 md:px-6");
    expect(viewSource).toContain("controlService");
    expect(viewSource).toContain("<Table>");
    expect(viewSource).toContain("<TableRow");
    expect(viewSource).toContain("<Card");
    expect(viewSource).toContain("lg:block");
    expect(viewSource).toContain("lg:hidden");
    expect(viewSource).toContain("Start");
    expect(viewSource).toContain("Stop");
    expect(viewSource).toContain("Restart");
    expect(viewSource).not.toContain("systemdState");
    expect(viewSource).not.toContain("serviceUrlSourceLabel");
    expect(viewSource).not.toContain("Tailscale");
    expect(viewSource).not.toContain('mode: "no-cors"');
    expect(viewSource).not.toContain("Localhost port discovery");
    expect(viewSource).not.toContain("\u2014");
  });
});
