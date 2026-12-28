import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createProcessServiceController,
  type ManagedProcessHandle,
} from "../../src/services/process-manager";
import {
  isSelfProtectedUnit,
  isValidCommandArgv,
  isValidServiceCwd,
  isValidServiceId,
  isValidUserServiceUnit,
  loadServicesFromPath,
  parseServiceConfigs,
  type ServiceConfigEntry,
} from "../../src/services/registry";
import {
  createTailscaleInspector,
  parseTailscaleServeJson,
  parseTailscaleStatusJson,
  resolveServiceUrl,
  type TailscaleSnapshot,
} from "../../src/services/tailscale";
import {
  createSystemdController,
  parseSystemdShowOutput,
} from "../../src/services/systemd";
import {
  createServicesResolver,
  probeLocalEndpoint,
} from "../../src/services/resolver";

describe("services/registry validation and loading", () => {
  test("validates service IDs, user systemd unit names, and blocks basho self-restart", () => {
    expect(isValidServiceId("art-attack")).toBe(true);
    expect(isValidServiceId("musy-eval-lab")).toBe(true);
    expect(isValidServiceId("a1")).toBe(true);
    expect(isValidServiceId("")).toBe(false);
    expect(isValidServiceId("../etc")).toBe(false);
    expect(isValidServiceId("UpperCase")).toBe(false);
    expect(isValidServiceId("-leading-dash")).toBe(false);

    expect(isValidUserServiceUnit("art-attack-ui.service")).toBe(true);
    expect(isValidUserServiceUnit("my_app@1.service")).toBe(true);
    expect(isValidUserServiceUnit("basho.service")).toBe(true);
    expect(isValidUserServiceUnit("sshd.socket")).toBe(false);
    expect(isValidUserServiceUnit("multi-user.target")).toBe(false);
    expect(isValidUserServiceUnit("-bad.service")).toBe(false);
    expect(isValidUserServiceUnit("bad..unit.service")).toBe(false);
    expect(isValidUserServiceUnit("foo;rm -rf /.service")).toBe(false);
    expect(isValidUserServiceUnit(".service")).toBe(false);

    expect(isSelfProtectedUnit("basho.service")).toBe(true);
    expect(isSelfProtectedUnit("BASHO.service")).toBe(true);
    expect(isSelfProtectedUnit("basho@prod.service")).toBe(true);
    expect(isSelfProtectedUnit("art-attack-ui.service")).toBe(false);
    expect(isSelfProtectedUnit("my-basho-helper.service")).toBe(false);
  });

  test("parseServiceConfigs keeps valid entries and rejects port 22, non-local probeUrl, invalid unit, or duplicate IDs", () => {
    const parsed = parseServiceConfigs([
      {
        id: "art-attack",
        name: "Art-Attack",
        description: "Studio dashboard",
        port: 3006,
        probeUrl: "http://127.0.0.1:3006",
        systemdUnit: "art-attack-ui.service",
      },
      {
        id: "art-attack",
        name: "Duplicate",
        description: "Duplicate ID must be dropped",
        port: 3007,
      },
      {
        id: "ssh-bad",
        name: "SSH",
        description: "Port 22 forbidden",
        port: 22,
      },
      {
        id: "ssrf-bad",
        name: "SSRF",
        description: "External probe URL forbidden",
        port: 8080,
        probeUrl: "http://169.254.169.254/latest/meta-data/",
      },
      {
        id: "bad-unit",
        name: "Bad Unit",
        description: "Shell metachar unit rejected",
        port: 9001,
        systemdUnit: "foo;id.service",
      },
      {
        id: "telos",
        name: "Telos",
        description: "Public HTTPS app",
        port: 3002,
        probeUrl: "http://127.0.0.1:3002",
        publicUrl: "https://example.test",
        systemdUnit: "telos-live.service",
      },
      {
        id: "tailnet-bound",
        name: "Tailnet App",
        description: "Bound to tailscale CGNAT IP",
        port: 4320,
        probeUrl: "http://100.64.0.15:4320",
        systemdUnit: "tailnet-app.service",
      },
    ]);

    expect(parsed.map((item) => item.id)).toEqual(["art-attack", "telos", "tailnet-bound"]);
    expect(parsed[0]?.category).toBe("service");
    expect(parsed[0]?.optional).toBe(false);
    expect(parsed[1]?.publicUrl).toBe("https://example.test");
  });

  test("loadServicesFromPath reads curated config/services.json without Silicon Seeds or real private IPs", async () => {
    const repoConfigPath = join(import.meta.dir, "../../config/services.json");
    const raw = await Bun.file(repoConfigPath).text();
    expect(raw).not.toContain("Silicon Seeds");
    expect(raw).not.toMatch(/\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b/);
    expect(raw).not.toMatch(/\bfd7a:115c:a1e0:/i);
    expect(raw).not.toMatch(/\b[a-z0-9-]+\.ts\.net\b/i);

    const entries = await loadServicesFromPath(repoConfigPath);
    const ids = entries.map((e) => e.id);
    expect(ids).toContain("brrrr");
    expect(ids).toContain("art-attack");
    expect(ids).toContain("telos");
    expect(ids).toContain("voka");
    expect(ids).toContain("ccc");
    expect(ids).toContain("musy-eval-lab");
    expect(ids).toContain("musy-web");
    expect(ids).toContain("musy-landing");
    expect(ids).toContain("libre");
    expect(ids).toContain("lothendil");
    expect(ids).toContain("local-pelen");
    expect(ids).toContain("musy-webapp-preview");
    expect(ids).toContain("musy-landing-preview");

    const telos = entries.find((e) => e.id === "telos");
    expect(telos?.publicUrl).toBe("https://telendil.com");
    expect(telos?.systemdUnit).toBe("telos-live.service");

    const dir = mkdtempSync(join(tmpdir(), "basho-services-cfg-"));
    try {
      const badPath = join(dir, "broken.json");
      writeFileSync(badPath, "{not valid json", "utf8");
      expect(await loadServicesFromPath(badPath)).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("services/tailscale parsing and URL resolution", () => {
  test("parses tailscale status --json MagicDNS hostname and Tailscale IPv4", () => {
    const parsed = parseTailscaleStatusJson(
      JSON.stringify({
        BackendState: "Running",
        TailscaleIPs: ["100.64.10.5", "fd7a:115c:a1e0::1"],
        Self: {
          HostName: "node-a",
          DNSName: "node-a.example.ts.net.",
          TailscaleIPs: ["100.64.10.5", "fd7a:115c:a1e0::1"],
          Online: true,
        },
      }),
    );

    expect(parsed).toEqual({
      running: true,
      magicDnsHost: "node-a.example.ts.net",
      tailscaleIpv4: "100.64.10.5",
    });

    expect(
      parseTailscaleStatusJson(JSON.stringify({ BackendState: "Stopped", Self: { DNSName: "node-a.example.ts.net." } })),
    ).toEqual({
      running: false,
      magicDnsHost: null,
      tailscaleIpv4: null,
    });

    expect(parseTailscaleStatusJson("{broken")).toEqual({
      running: false,
      magicDnsHost: null,
      tailscaleIpv4: null,
    });
  });

  test("parses tailscale serve status --json matching both loopback and tailnet proxy targets plus TCPForward", () => {
    const serveJson = JSON.stringify({
      TCP: {
        "3443": { HTTPS: true },
        "4319": { TCPForward: "127.0.0.1:4319" },
        "8443": { HTTPS: true },
        "8788": { HTTPS: true },
        "8789": { TCPForward: "127.0.0.1:8788" },
        "443": { HTTPS: true },
      },
      Web: {
        "node-a.example.ts.net:3443": {
          Handlers: {
            "/": { Proxy: "http://127.0.0.1:3006" },
          },
        },
        "node-a.example.ts.net:8443": {
          Handlers: {
            "/": { Proxy: "http://100.64.10.5:8082" },
          },
        },
        "node-a.example.ts.net:8788": {
          Handlers: {
            "/": { Proxy: "http://127.0.0.1:8788" },
          },
        },
        "node-a.example.ts.net:443": {
          Handlers: {
            "/": { Proxy: "http://127.0.0.1:3773" },
          },
        },
      },
    });

    const parsed = parseTailscaleServeJson(serveJson, "node-a.example.ts.net");
    expect(parsed.byTargetPort.get(3006)).toEqual({
      url: "https://node-a.example.ts.net:3443",
      kind: "https-proxy",
      externalPort: 3443,
    });
    // Matches tailnet IP target 100.64.10.5:8082 cleanly by target port
    expect(parsed.byTargetPort.get(8082)).toEqual({
      url: "https://node-a.example.ts.net:8443",
      kind: "https-proxy",
      externalPort: 8443,
    });
    // HTTPS Web proxy on :8788 wins over TCPForward on :8789 for target port 8788
    expect(parsed.byTargetPort.get(8788)).toEqual({
      url: "https://node-a.example.ts.net:8788",
      kind: "https-proxy",
      externalPort: 8788,
    });
    // Port 443 omits redundant :443
    expect(parsed.byTargetPort.get(3773)).toEqual({
      url: "https://node-a.example.ts.net",
      kind: "https-proxy",
      externalPort: 443,
    });
    // TCPForward maps to MagicDNS HTTP when no HTTPS proxy exists
    expect(parsed.byTargetPort.get(4319)).toEqual({
      url: "http://node-a.example.ts.net:4319",
      kind: "tcp-forward",
      externalPort: 4319,
    });
  });

  test("resolves URLs with priority: publicUrl > Tailscale Serve HTTPS > MagicDNS direct > local fallback", () => {
    const serve = parseTailscaleServeJson(
      JSON.stringify({
        TCP: {
          "3443": { HTTPS: true },
          "8443": { HTTPS: true },
          "4319": { TCPForward: "127.0.0.1:4319" },
        },
        Web: {
          "node-a.example.ts.net:3443": {
            Handlers: { "/": { Proxy: "http://127.0.0.1:3006" } },
          },
          "node-a.example.ts.net:8443": {
            Handlers: { "/": { Proxy: "http://100.64.10.5:8082" } },
          },
        },
      }),
      "node-a.example.ts.net",
    );

    const tsOnline: TailscaleSnapshot = {
      available: true,
      magicDnsHost: "node-a.example.ts.net",
      tailscaleIpv4: "100.64.10.5",
      byTargetPort: serve.byTargetPort,
    };

    // 1. Public URL takes highest priority even if Serve or MagicDNS exists
    expect(
      resolveServiceUrl({
        port: 3002,
        localUrl: "http://127.0.0.1:3002",
        publicUrl: "https://telendil.com",
        tailscale: tsOnline,
      }),
    ).toEqual({
      url: "https://telendil.com",
      urlSource: "public",
      tailscaleServeUrl: undefined,
    });

    // 2. Tailscale Serve HTTPS proxy wins when no publicUrl
    expect(
      resolveServiceUrl({
        port: 3006,
        localUrl: "http://127.0.0.1:3006",
        tailscale: tsOnline,
      }),
    ).toEqual({
      url: "https://node-a.example.ts.net:3443",
      urlSource: "tailscale-serve",
      tailscaleServeUrl: "https://node-a.example.ts.net:3443",
    });

    // 3. MagicDNS direct when no Serve HTTPS proxy exists (never http://localhost)
    expect(
      resolveServiceUrl({
        port: 3010,
        localUrl: "http://127.0.0.1:3010",
        tailscale: tsOnline,
      }),
    ).toEqual({
      url: "http://node-a.example.ts.net:3010",
      urlSource: "tailscale-direct",
      tailscaleServeUrl: undefined,
    });

    // 4. Graceful local fallback when tailscale is unavailable
    const tsOffline: TailscaleSnapshot = {
      available: false,
      magicDnsHost: null,
      tailscaleIpv4: null,
      byTargetPort: new Map(),
    };
    expect(
      resolveServiceUrl({
        port: 3010,
        localUrl: "http://127.0.0.1:3010",
        tailscale: tsOffline,
      }),
    ).toEqual({
      url: "http://127.0.0.1:3010",
      urlSource: "local",
      tailscaleServeUrl: undefined,
    });
  });

  test("Tailscale inspector caches with TTL and bypasses cache on forceRefresh", async () => {
    let now = 10_000;
    let statusCalls = 0;
    let serveCalls = 0;

    const inspector = createTailscaleInspector({
      ttlMs: 15_000,
      now: () => now,
      runCommand: async (args) => {
        if (args[0] === "status") {
          statusCalls += 1;
          return {
            ok: true,
            stdout: JSON.stringify({
              BackendState: "Running",
              Self: { DNSName: `host-${statusCalls}.example.ts.net.`, TailscaleIPs: ["100.64.0.9"] },
            }),
          };
        }
        serveCalls += 1;
        return { ok: true, stdout: JSON.stringify({ TCP: {}, Web: {} }) };
      },
    });

    const first = await inspector.inspect();
    expect(first.magicDnsHost).toBe("host-1.example.ts.net");
    expect(statusCalls).toBe(1);
    expect(serveCalls).toBe(1);

    now += 5_000;
    const cached = await inspector.inspect();
    expect(cached.magicDnsHost).toBe("host-1.example.ts.net");
    expect(statusCalls).toBe(1);

    const forced = await inspector.inspect({ forceRefresh: true });
    expect(forced.magicDnsHost).toBe("host-2.example.ts.net");
    expect(statusCalls).toBe(2);

    now += 20_000;
    const expired = await inspector.inspect();
    expect(expired.magicDnsHost).toBe("host-3.example.ts.net");
    expect(statusCalls).toBe(3);
  });

  test("Tailscale inspector ignores persisted Serve rules when BackendState is Stopped or NeedsLogin", async () => {
    const inspector = createTailscaleInspector({
      runCommand: async (args) => {
        if (args[0] === "status") {
          return {
            ok: true,
            stdout: JSON.stringify({
              BackendState: "Stopped",
              Self: { DNSName: "node-a.example.ts.net.", TailscaleIPs: ["100.64.10.5"] },
            }),
          };
        }
        return {
          ok: true,
          stdout: JSON.stringify({
            TCP: { "3443": { HTTPS: true } },
            Web: {
              "node-a.example.ts.net:3443": {
                Handlers: { "/": { Proxy: "http://127.0.0.1:3006" } },
              },
            },
          }),
        };
      },
    });

    const snapshot = await inspector.inspect({ forceRefresh: true });
    expect(snapshot.available).toBe(false);
    expect(snapshot.magicDnsHost).toBeNull();
    expect(snapshot.tailscaleIpv4).toBeNull();
    expect(snapshot.byTargetPort.size).toBe(0);

    expect(
      resolveServiceUrl({
        port: 3006,
        localUrl: "http://127.0.0.1:3006",
        tailscale: snapshot,
      }),
    ).toEqual({
      url: "http://127.0.0.1:3006",
      urlSource: "local",
      tailscaleServeUrl: undefined,
    });
  });

  test("Tailscale inspector invalidate() drops in-flight request and prevents stale cache repopulation", async () => {
    let callNum = 0;
    let startedFirst!: () => void;
    let releaseFirst!: () => void;
    const firstStarted = new Promise<void>((resolve) => {
      startedFirst = resolve;
    });
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const inspector = createTailscaleInspector({
      ttlMs: 30_000,
      runCommand: async (args) => {
        if (args[0] === "status") {
          callNum += 1;
          const myCall = callNum;
          if (myCall === 1) {
            startedFirst();
            await firstGate;
            return {
              ok: true,
              stdout: JSON.stringify({
                BackendState: "Running",
                Self: { DNSName: "stale.example.ts.net.", TailscaleIPs: ["100.64.0.1"] },
              }),
            };
          }
          return {
            ok: true,
            stdout: JSON.stringify({
              BackendState: "Running",
              Self: { DNSName: "fresh.example.ts.net.", TailscaleIPs: ["100.64.0.2"] },
            }),
          };
        }
        return { ok: true, stdout: JSON.stringify({ TCP: {}, Web: {} }) };
      },
    });

    try {
      const stalePromise = inspector.inspect();
      await firstStarted;

      // Invalidate while first inspect is still in flight
      inspector.invalidate();

      // Post-invalidate inspect must NOT reuse stale in-flight promise
      const fresh = await inspector.inspect();
      expect(fresh.magicDnsHost).toBe("fresh.example.ts.net");

      // Completing the earlier in-flight call must NOT overwrite cache
      releaseFirst();
      await stalePromise;
      const afterStaleDone = await inspector.inspect();
      expect(afterStaleDone.magicDnsHost).toBe("fresh.example.ts.net");
      expect(callNum).toBe(2);
    } finally {
      releaseFirst();
    }
  });
});

describe("services/systemd status inspection and allowlisted restart", () => {
  test("parses multi-unit systemctl --user show output cleanly", () => {
    const raw = [
      "Id=art-attack-ui.service",
      "LoadState=loaded",
      "ActiveState=active",
      "SubState=running",
      "",
      "Id=voka.service",
      "LoadState=loaded",
      "ActiveState=failed",
      "SubState=failed",
      "",
      "Id=missing.service",
      "LoadState=not-found",
      "ActiveState=inactive",
      "SubState=dead",
    ].join("\n");

    const map = parseSystemdShowOutput(raw);
    expect(map.get("art-attack-ui.service")).toEqual({
      unit: "art-attack-ui.service",
      loadState: "loaded",
      activeState: "active",
      subState: "running",
    });
    expect(map.get("voka.service")?.activeState).toBe("failed");
    expect(map.get("missing.service")?.loadState).toBe("not-found");
  });

  test("restartUnit blocks invalid units and basho.service before spawning systemctl", async () => {
    const spawned: (readonly string[])[] = [];
    const controller = createSystemdController({
      spawnCommand: async (args) => {
        spawned.push(args);
        return { ok: true, stdout: "", stderr: "", exitCode: 0 };
      },
    });

    const selfResult = await controller.restartUnit("basho.service");
    expect(selfResult.ok).toBe(false);
    if (!selfResult.ok) expect(selfResult.code).toBe("forbidden_unit");
    expect(spawned).toHaveLength(0);

    const invalidResult = await controller.restartUnit("bad;rm -rf /.service");
    expect(invalidResult.ok).toBe(false);
    if (!invalidResult.ok) expect(invalidResult.code).toBe("invalid_unit");
    expect(spawned).toHaveLength(0);

    const okResult = await controller.restartUnit("art-attack-ui.service");
    expect(okResult.ok).toBe(true);
    expect(spawned).toEqual([["--user", "restart", "--", "art-attack-ui.service"]]);
  });
});

describe("services/resolver local probing, title matching, and status aggregation", () => {
  test("probeLocalEndpoint treats any HTTP status as alive and verifies optional probeTitleMatch", async () => {
    const fakeFetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url === "http://127.0.0.1:8788") {
        return new Response("internal_error", { status: 500 });
      }
      if (url === "http://127.0.0.1:4173") {
        return new Response("<html><head><title>Personal Site</title></head></html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      if (url === "http://127.0.0.1:5173") {
        return new Response("<html><head><title>pelen docs</title></head></html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      throw new Error("ECONNREFUSED");
    }) as unknown as typeof fetch;

    // 500 HTTP response without title match still confirms local listener is alive
    expect(await probeLocalEndpoint("http://127.0.0.1:8788", { fetchImpl: fakeFetch })).toBe(true);
    // Unrelated title on shared port :4173 fails probeTitleMatch
    expect(
      await probeLocalEndpoint("http://127.0.0.1:4173", {
        titleMatch: "pelen",
        fetchImpl: fakeFetch,
      }),
    ).toBe(false);
    // Matching title on :5173 passes probeTitleMatch
    expect(
      await probeLocalEndpoint("http://127.0.0.1:5173", {
        titleMatch: "pelen",
        fetchImpl: fakeFetch,
      }),
    ).toBe(true);
    // Refused connection returns false
    expect(await probeLocalEndpoint("http://127.0.0.1:9999", { fetchImpl: fakeFetch })).toBe(false);
  });

  test("resolver merges curated config, Tailscale Serve URLs, fallback probe port, and systemd states", async () => {
    const configs: ServiceConfigEntry[] = [
      {
        id: "art-attack",
        name: "Art-Attack",
        description: "Studio UI",
        category: "service",
        optional: false,
        port: 3006,
        probeUrl: "http://127.0.0.1:3006",
        systemdUnit: "art-attack-ui.service",
      },
      {
        id: "telos",
        name: "Telos",
        description: "Public app",
        category: "service",
        optional: false,
        port: 3002,
        probeUrl: "http://127.0.0.1:3002",
        publicUrl: "https://telendil.com",
        systemdUnit: "telos-live.service",
      },
      {
        id: "ccc",
        name: "CCC",
        description: "Tailnet bound",
        category: "service",
        optional: false,
        port: 4320,
        probeTailscaleIp: true,
        systemdUnit: "ccc-dashboard.service",
      },
      {
        id: "local-pelen",
        name: "Local Pelen",
        description: "Local docs",
        category: "dev",
        optional: true,
        port: 4173,
        probeUrl: "http://127.0.0.1:4173",
        probeUrls: ["http://127.0.0.1:5173"],
        probeTitleMatch: "pelen",
      },
      {
        id: "basho-self",
        name: "Basho",
        description: "Self service",
        category: "service",
        optional: false,
        port: 6969,
        probeUrl: "http://127.0.0.1:6969",
        systemdUnit: "basho.service",
      },
    ];

    const probedUrls: string[] = [];
    const resolver = createServicesResolver({
      getConfigs: () => configs,
      inspectTailscale: async () => ({
        available: true,
        magicDnsHost: "node-a.example.ts.net",
        tailscaleIpv4: "100.64.10.5",
        byTargetPort: new Map([
          [
            3006,
            {
              url: "https://node-a.example.ts.net:3443",
              kind: "https-proxy",
              externalPort: 3443,
            },
          ],
        ]),
      }),
      inspectSystemdUnits: async () =>
        new Map([
          [
            "art-attack-ui.service",
            { unit: "art-attack-ui.service", loadState: "loaded", activeState: "active", subState: "running" },
          ],
          [
            "telos-live.service",
            { unit: "telos-live.service", loadState: "loaded", activeState: "active", subState: "running" },
          ],
          [
            "ccc-dashboard.service",
            { unit: "ccc-dashboard.service", loadState: "loaded", activeState: "active", subState: "running" },
          ],
          [
            "basho.service",
            { unit: "basho.service", loadState: "loaded", activeState: "active", subState: "running" },
          ],
        ]),
      probeUrl: async (url, opts) => {
        probedUrls.push(url);
        if (url === "http://127.0.0.1:3006") return true;
        if (url === "http://127.0.0.1:3002") return true;
        if (url === "http://100.64.10.5:4320") return true;
        if (url === "http://127.0.0.1:6969") return true;
        if (url === "http://127.0.0.1:5173" && opts?.titleMatch === "pelen") return true;
        return false;
      },
    });

    const result = await resolver.resolve({ forceRefresh: true });
    expect(result.tailscale).toEqual({
      available: true,
      magicDnsHost: "node-a.example.ts.net",
    });

    const byId = new Map(result.services.map((s) => [s.id, s]));
    expect(byId.get("art-attack")).toMatchObject({
      url: "https://node-a.example.ts.net:3443",
      urlSource: "tailscale-serve",
      localUrl: "http://127.0.0.1:3006",
      ipUrl: "http://100.64.10.5:3006",
      online: true,
      probeOk: true,
      systemdState: "active",
      restartable: true,
    });
    expect(byId.get("telos")).toMatchObject({
      url: "https://telendil.com",
      urlSource: "public",
      localUrl: "http://127.0.0.1:3002",
      ipUrl: "http://100.64.10.5:3002",
      online: true,
      systemdState: "active",
      restartable: true,
    });
    expect(byId.get("ccc")).toMatchObject({
      url: "http://node-a.example.ts.net:4320",
      urlSource: "tailscale-direct",
      localUrl: "http://100.64.10.5:4320",
      online: true,
      systemdState: "active",
      restartable: true,
    });
    // Fallback probe port 5173 matched, so clickable URL uses port 5173!
    expect(byId.get("local-pelen")).toMatchObject({
      url: "http://node-a.example.ts.net:5173",
      urlSource: "tailscale-direct",
      port: 5173,
      localUrl: "http://127.0.0.1:5173",
      online: true,
      restartable: false,
    });
    // basho.service is never restartable even if present in config
    expect(byId.get("basho-self")?.restartable).toBe(false);
    expect(probedUrls).toContain("http://100.64.10.5:4320");
  });

  test("resolver caches within TTL, invalidates cleanly, and guards against slow out-of-order refreshes", async () => {
    let now = 50_000;
    let probeCount = 0;
    let onlineState = false;
    let releaseSlowProbe!: () => void;
    let slowProbeStarted!: () => void;
    const slowStarted = new Promise<void>((resolve) => {
      slowProbeStarted = resolve;
    });
    const slowGate = new Promise<void>((resolve) => {
      releaseSlowProbe = resolve;
    });

    const configs: ServiceConfigEntry[] = [
      {
        id: "voka",
        name: "Voka",
        description: "Vocab app",
        category: "service",
        optional: false,
        port: 3010,
        probeUrl: "http://127.0.0.1:3010",
        systemdUnit: "voka.service",
      },
    ];

    const resolver = createServicesResolver({
      ttlMs: 10_000,
      now: () => now,
      getConfigs: () => configs,
      inspectTailscale: async () => ({
        available: true,
        magicDnsHost: "node-a.example.ts.net",
        tailscaleIpv4: "100.64.10.5",
        byTargetPort: new Map(),
      }),
      inspectSystemdUnits: async () => new Map(),
      probeUrl: async () => {
        probeCount += 1;
        if (probeCount === 1) {
          slowProbeStarted();
          await slowGate;
          return false;
        }
        return onlineState;
      },
    });

    try {
      const slowPromise = resolver.resolve({ forceRefresh: true });
      await slowStarted;

      onlineState = true;
      const fresh = await resolver.resolve({ forceRefresh: true });
      expect(fresh.services[0]?.online).toBe(true);

      releaseSlowProbe();
      await slowPromise;

      // Cache must keep newer forceRefresh result, not stale slow resolve
      const callsBeforeCached = probeCount;
      const cached = await resolver.resolve();
      expect(probeCount).toBe(callsBeforeCached);
      expect(cached.services[0]?.online).toBe(true);

      // Invalidate forces a fresh probe even within TTL
      onlineState = false;
      resolver.invalidate();
      const afterInvalidate = await resolver.resolve();
      expect(probeCount).toBeGreaterThan(callsBeforeCached);
      expect(afterInvalidate.services[0]?.online).toBe(false);

      // TTL expiry refreshes automatically
      now += 15_000;
      onlineState = true;
      const afterExpiry = await resolver.resolve();
      expect(afterExpiry.services[0]?.online).toBe(true);
    } finally {
      releaseSlowProbe();
    }
  });

  test("resolver invalidate() mid-flight drops in-flight promise and blocks stale cache repopulation", async () => {
    let probeCall = 0;
    let startedFirst!: () => void;
    let releaseFirst!: () => void;
    const firstStarted = new Promise<void>((resolve) => {
      startedFirst = resolve;
    });
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const configs: ServiceConfigEntry[] = [
      {
        id: "voka",
        name: "Voka",
        description: "Vocab app",
        category: "service",
        optional: false,
        port: 3010,
        probeUrl: "http://127.0.0.1:3010",
        systemdUnit: "voka.service",
      },
    ];

    const resolver = createServicesResolver({
      ttlMs: 30_000,
      getConfigs: () => configs,
      inspectTailscale: async () => ({
        available: true,
        magicDnsHost: "node-a.example.ts.net",
        tailscaleIpv4: "100.64.10.5",
        byTargetPort: new Map(),
      }),
      inspectSystemdUnits: async () => new Map(),
      probeUrl: async () => {
        probeCall += 1;
        const myCall = probeCall;
        if (myCall === 1) {
          startedFirst();
          await firstGate;
          return false;
        }
        return true;
      },
    });

    try {
      const preRestartPromise = resolver.resolve();
      await firstStarted;

      // Simulate restart calling invalidate() while pre-restart GET /api/services is still probing
      resolver.invalidate();

      // Post-restart caller must launch a fresh probe instead of reusing preRestartPromise
      const postRestart = await resolver.resolve();
      expect(postRestart.services[0]?.online).toBe(true);
      expect(probeCall).toBe(2);

      // Even if pre-restart finishes after post-restart (or without any caller in between),
      // cache must not be repopulated with stale pre-restart status
      releaseFirst();
      await preRestartPromise;

      const subsequent = await resolver.resolve();
      expect(subsequent.services[0]?.online).toBe(true);
      expect(probeCall).toBe(2);
    } finally {
      releaseFirst();
    }
  });

  test("resolver invalidate() prevents a sole completing pre-restart probe from caching stale status", async () => {
    let probeCall = 0;
    let startedFirst!: () => void;
    let releaseFirst!: () => void;
    const firstStarted = new Promise<void>((resolve) => {
      startedFirst = resolve;
    });
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const configs: ServiceConfigEntry[] = [
      {
        id: "voka",
        name: "Voka",
        description: "Vocab app",
        category: "service",
        optional: false,
        port: 3010,
        probeUrl: "http://127.0.0.1:3010",
      },
    ];

    const resolver = createServicesResolver({
      ttlMs: 30_000,
      getConfigs: () => configs,
      inspectTailscale: async () => ({
        available: false,
        magicDnsHost: null,
        tailscaleIpv4: null,
        byTargetPort: new Map(),
      }),
      inspectSystemdUnits: async () => new Map(),
      probeUrl: async () => {
        probeCall += 1;
        if (probeCall === 1) {
          startedFirst();
          await firstGate;
          return false;
        }
        return true;
      },
    });

    try {
      const preRestartPromise = resolver.resolve();
      await firstStarted;
      resolver.invalidate();
      releaseFirst();
      await preRestartPromise;

      // Cache must remain empty after stale pre-restart probe finishes
      const after = await resolver.resolve();
      expect(probeCall).toBe(2);
      expect(after.services[0]?.online).toBe(true);
    } finally {
      releaseFirst();
    }
  });

  test("parseTailscaleServeJson ignores external proxy targets and unsafe mount paths", () => {
    const serveJson = JSON.stringify({
      TCP: { "8443": { HTTPS: true }, "8444": { HTTPS: true } },
      Web: {
        "node-a.example.ts.net:8443": {
          Handlers: {
            "/": { Proxy: "https://external.example:8082" },
          },
        },
        "node-a.example.ts.net:8444": {
          Handlers: {
            "/bad path?x=1": { Proxy: "http://127.0.0.1:8083" },
          },
        },
      },
    });
    const parsed = parseTailscaleServeJson(serveJson, "node-a.example.ts.net");
    expect(parsed.byTargetPort.size).toBe(0);
  });

  test("resolver derives online strictly from HTTP probe and disables restartable when systemd is unavailable", async () => {
    const configs: ServiceConfigEntry[] = [
      {
        id: "web-app",
        name: "Web App",
        description: "Generic web app",
        category: "service",
        optional: false,
        port: 3000,
        systemdUnit: "web-app.service",
      },
      {
        id: "api",
        name: "API",
        description: "Generic API",
        category: "service",
        optional: false,
        port: 3001,
        systemdUnit: "api.service",
      },
    ];

    // 1. Even if systemd says active, a failed HTTP probe means offline
    const withSystemd = createServicesResolver({
      getConfigs: () => configs,
      inspectTailscale: async () => ({
        available: false,
        magicDnsHost: null,
        tailscaleIpv4: null,
        byTargetPort: new Map(),
      }),
      inspectSystemdUnits: async () =>
        new Map([
          [
            "web-app.service",
            {
              unit: "web-app.service",
              loadState: "loaded",
              activeState: "active",
              subState: "running",
            },
          ],
          [
            "api.service",
            {
              unit: "api.service",
              loadState: "loaded",
              activeState: "inactive",
              subState: "dead",
            },
          ],
        ]),
      probeUrl: async (url) => url.includes(":3001"),
    });

    const res1 = await withSystemd.resolve({ forceRefresh: true });
    expect(res1.services[0]).toMatchObject({
      id: "web-app",
      online: false,
      probeOk: false,
      restartable: true,
    });
    expect(res1.services[1]).toMatchObject({
      id: "api",
      online: true,
      probeOk: true,
      restartable: true,
    });

    // 2. When systemd is unavailable (empty map), restartable is false
    const withoutSystemd = createServicesResolver({
      getConfigs: () => configs,
      inspectTailscale: async () => ({
        available: false,
        magicDnsHost: null,
        tailscaleIpv4: null,
        byTargetPort: new Map(),
      }),
      inspectSystemdUnits: async () => new Map(),
      probeUrl: async () => true,
    });

    const res2 = await withoutSystemd.resolve({ forceRefresh: true });
    expect(res2.services[0]).toMatchObject({
      id: "web-app",
      online: true,
      restartable: false,
    });
    expect(res2.services[1]).toMatchObject({
      id: "api",
      online: true,
      restartable: false,
    });
  });

  test("parseServiceConfigs and ProcessServiceController support direct commands (bun, node, python, rust) without systemd", async () => {
    expect(isValidCommandArgv(["bun", "run", "dev"])).toBe(true);
    expect(isValidCommandArgv(["python3", "-m", "http.server", "8080"])).toBe(true);
    expect(isValidCommandArgv(["./target/release/my-server"])).toBe(true);
    expect(isValidCommandArgv([])).toBe(false);
    expect(isValidCommandArgv(["   "])).toBe(false);
    expect(isValidCommandArgv(["node", "bad\0arg"])).toBe(false);
    expect(isValidServiceCwd("~/work/my-app")).toBe(true);
    expect(isValidServiceCwd("bad\npath")).toBe(false);

    const parsed = parseServiceConfigs([
      {
        id: "py-docs",
        name: "Python Docs",
        description: "Local Python HTTP server",
        port: 8000,
        command: ["python3", "-m", "http.server", "8000"],
        cwd: "~/docs",
      },
      {
        id: "rust-api",
        name: "Rust API",
        description: "Compiled Rust HTTP binary",
        port: 8080,
        command: ["./target/release/api"],
        stopCommand: ["pkill", "-f", "api"],
      },
      {
        id: "invalid-cmd",
        name: "Invalid",
        description: "Should be skipped",
        port: 9000,
        command: [],
      },
    ]);
    expect(parsed.map((c) => c.id)).toEqual(["py-docs", "rust-api"]);
    expect(parsed[0]?.command).toEqual(["python3", "-m", "http.server", "8000"]);
    expect(parsed[0]?.cwd).toBe("~/docs");
    expect(parsed[1]?.stopCommand).toEqual(["pkill", "-f", "api"]);

    // Resolver marks command-backed services as controllable even without systemd
    const resolver = createServicesResolver({
      getConfigs: () => parsed,
      inspectTailscale: async () => ({
        available: false,
        magicDnsHost: null,
        tailscaleIpv4: null,
        byTargetPort: new Map(),
      }),
      inspectSystemdUnits: async () => new Map(),
      probeUrl: async () => false,
    });
    const resolved = await resolver.resolve({ forceRefresh: true });
    expect(resolved.services[0]?.restartable).toBe(true);
    expect(resolved.services[1]?.restartable).toBe(true);

    // ProcessServiceController start -> stop -> restart lifecycle
    const spawned: Array<{ command: readonly string[]; cwd?: string }> = [];
    const killed: Array<{ pid: number; signal: NodeJS.Signals }> = [];
    const exitResolvers = new Map<number, (code: number) => void>();
    let nextPid = 4100;

    const controller = createProcessServiceController({
      startupGraceMs: 10,
      stopTimeoutMs: 50,
      pathExists: () => true,
      spawnProcess: (command, opts): ManagedProcessHandle => {
        const pid = nextPid++;
        spawned.push({ command, cwd: opts.cwd });
        let resolveExit!: (code: number) => void;
        const exited = new Promise<number>((res) => {
          resolveExit = res;
        });
        exitResolvers.set(pid, resolveExit);
        return {
          pid,
          exited,
          kill: () => resolveExit(0),
        };
      },
      killProcessGroup: (pid, signal) => {
        killed.push({ pid, signal });
        exitResolvers.get(pid)?.(0);
      },
    });

    const spec = parsed[0]!;
    const stopBeforeStart = await controller.control(spec, "stop");
    expect(stopBeforeStart.ok).toBe(false);

    const startRes = await controller.control(spec, "start");
    expect(startRes).toEqual({ ok: true, id: "py-docs", pid: 4100 });
    expect(controller.isRunning("py-docs")).toBe(true);

    const restartRes = await controller.control(spec, "restart");
    expect(restartRes).toEqual({ ok: true, id: "py-docs", pid: 4101 });
    expect(killed).toContainEqual({ pid: 4100, signal: "SIGTERM" });
    expect(controller.isRunning("py-docs")).toBe(true);

    const stopRes = await controller.control(spec, "stop");
    expect(stopRes).toEqual({ ok: true, id: "py-docs" });
    expect(controller.isRunning("py-docs")).toBe(false);
    expect(spawned).toHaveLength(2);
  });
});
