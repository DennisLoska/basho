import { isIP } from "node:net";
import { networkInterfaces, type NetworkInterfaceInfo } from "node:os";
import { defineTool } from "@pelen/kit/ai";
import {
  createTailscaleInspector,
  type TailscaleCommandOutcome,
  type TailscaleInspector,
  type TailscaleServeMappingKind,
} from "../../services/tailscale";
import { DEMO_TAILSCALE_HOST } from "../demo";
import type { SecurityRuntime } from "../runtime";
import { isPlainObject, runBoundedCommand } from "./exec";

const TAILSCALE_TIMEOUT_MS = 3_000;
const TAILSCALE_MAX_STDOUT_BYTES = 512 * 1024;
const MAX_PEERS = 50;

export interface TailscaleServeMappingSummary {
  targetPort: number;
  url: string;
  kind: TailscaleServeMappingKind;
  externalPort: number;
}

export interface TailscalePeerSummary {
  hostName: string | null;
  dnsName: string | null;
  tailscaleIps: string[];
  online: boolean;
  os: string | null;
  exitNode: boolean;
}

export interface NetworkInterfaceSummary {
  name: string;
  family: string;
  address: string;
  internal: boolean;
}

export interface NetworkToolsDeps {
  demo?: boolean;
  tailscaleInspector?: TailscaleInspector;
  runTailscaleStatus?: () => Promise<TailscaleCommandOutcome>;
  getNetworkInterfaces?: () => NodeJS.Dict<NetworkInterfaceInfo[]>;
}

function sanitizeLabel(raw: unknown, maxLen = 128): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/\.+$/, "");
  if (!trimmed) return null;
  return trimmed.length > maxLen ? trimmed.slice(0, maxLen) : trimmed;
}

export function parseTailscalePeersJson(
  raw: string,
  maxPeers = MAX_PEERS,
): { peers: TailscalePeerSummary[]; totalCount: number; truncated: boolean } {
  const safeMax = Math.max(1, Math.min(MAX_PEERS, Math.trunc(maxPeers)));
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!isPlainObject(parsed)) {
      return { peers: [], totalCount: 0, truncated: false };
    }
    const backendState =
      typeof parsed.BackendState === "string" ? parsed.BackendState : "";
    if (backendState && backendState !== "Running") {
      return { peers: [], totalCount: 0, truncated: false };
    }
    const peerMap = parsed.Peer;
    if (!isPlainObject(peerMap)) {
      return { peers: [], totalCount: 0, truncated: false };
    }

    const extracted: TailscalePeerSummary[] = [];
    for (const value of Object.values(peerMap)) {
      if (!isPlainObject(value)) continue;
      const tailscaleIps: string[] = [];
      if (Array.isArray(value.TailscaleIPs)) {
        for (const ip of value.TailscaleIPs) {
          if (typeof ip === "string") {
            const trimmed = ip.trim();
            if (isIP(trimmed) !== 0) {
              tailscaleIps.push(trimmed);
            }
          }
        }
      }

      extracted.push({
        hostName: sanitizeLabel(value.HostName),
        dnsName: sanitizeLabel(value.DNSName),
        tailscaleIps,
        online: value.Online === true,
        os: sanitizeLabel(value.OS, 64),
        exitNode: value.ExitNode === true,
      });
    }

    extracted.sort((a, b) => {
      if (a.online !== b.online) return a.online ? -1 : 1;
      const aName = (a.hostName ?? a.dnsName ?? "").toLowerCase();
      const bName = (b.hostName ?? b.dnsName ?? "").toLowerCase();
      return aName.localeCompare(bName);
    });

    const totalCount = extracted.length;
    const peers = extracted.slice(0, safeMax);
    return {
      peers,
      totalCount,
      truncated: totalCount > safeMax,
    };
  } catch {
    return { peers: [], totalCount: 0, truncated: false };
  }
}

export function summarizeNetworkInterfaces(
  raw: NodeJS.Dict<NetworkInterfaceInfo[]>,
): NetworkInterfaceSummary[] {
  const result: NetworkInterfaceSummary[] = [];
  for (const [name, list] of Object.entries(raw)) {
    if (!Array.isArray(list)) continue;
    for (const info of list) {
      if (!info || typeof info.address !== "string") continue;
      result.push({
        name,
        family: String(info.family),
        address: info.address,
        internal: info.internal === true,
      });
    }
  }
  result.sort((a, b) => {
    if (a.internal !== b.internal) return a.internal ? 1 : -1;
    const byName = a.name.localeCompare(b.name);
    if (byName !== 0) return byName;
    return a.family.localeCompare(b.family);
  });
  return result;
}

async function defaultRunTailscaleStatus(): Promise<TailscaleCommandOutcome> {
  const outcome = await runBoundedCommand({
    command: "tailscale",
    args: ["status", "--json"],
    timeoutMs: TAILSCALE_TIMEOUT_MS,
    maxStdoutBytes: TAILSCALE_MAX_STDOUT_BYTES,
  });
  if (!outcome.ok || outcome.truncated) {
    return { ok: false, stdout: "" };
  }
  return { ok: true, stdout: outcome.stdout };
}

function summarizeSecurityNetworkPosture(runtime: SecurityRuntime) {
  const view = runtime.view();
  const scan = view.latestScan;
  if (!scan) {
    return {
      hostLabel: view.hostLabel,
      scanId: null,
      firewall: {
        status: "unknown" as const,
        summary: "No security scan available yet.",
      },
      listeningSockets: {
        total: 0,
        unexpected: 0,
        byReachability: {} as Record<string, number>,
      },
    };
  }

  const ufwCheck = scan.snapshot.checks.find((c) => c.id === "firewall_ufw") ?? null;
  const ufwEvidence = scan.snapshot.evidence.find(
    (ev) => ev.kind === "criterion" && ev.facts.criterionId === "firewall_ufw",
  );

  const byReachability: Record<string, number> = {};
  let unexpected = 0;
  for (const entry of scan.exposure) {
    byReachability[entry.reachability] = (byReachability[entry.reachability] ?? 0) + 1;
    if (!entry.expected) {
      unexpected += 1;
    }
  }

  const ufwFacts = ufwEvidence?.facts ?? {};
  return {
    hostLabel: view.hostLabel,
    scanId: scan.id,
    firewall: {
      status: ufwCheck?.status ?? "unknown",
      summary: ufwCheck?.summary ?? "UFW firewall check not present in latest scan.",
      ...(ufwCheck?.remediation ? { remediation: ufwCheck.remediation } : {}),
      ...(typeof ufwFacts.active === "boolean" ? { active: ufwFacts.active } : {}),
      ...(typeof ufwFacts.defaultInput === "string"
        ? { defaultInput: ufwFacts.defaultInput }
        : {}),
      ...(typeof ufwFacts.ipv6Enabled === "boolean"
        ? { ipv6Enabled: ufwFacts.ipv6Enabled }
        : {}),
    },
    listeningSockets: {
      total: scan.exposure.length,
      unexpected,
      byReachability,
    },
  };
}

export function createNetworkTools(
  runtime: SecurityRuntime,
  deps: NetworkToolsDeps = {},
) {
  const demo = deps.demo === true;
  const getInterfaces = deps.getNetworkInterfaces ?? networkInterfaces;
  const runTailscaleStatus = deps.runTailscaleStatus ?? defaultRunTailscaleStatus;

  let fallbackInspector: TailscaleInspector | null = null;
  const getInspector = (): TailscaleInspector => {
    if (deps.tailscaleInspector) return deps.tailscaleInspector;
    if (!fallbackInspector) {
      fallbackInspector = createTailscaleInspector();
    }
    return fallbackInspector;
  };

  const getTailscaleNetwork = defineTool({
    name: "get_tailscale_network",
    description:
      "Inspect Tailscale status, MagicDNS hostname, Tailscale IPv4, Tailscale Serve port mappings, bounded sanitized tailnet peers (up to 50, never exposing auth/node keys), local network interfaces, UFW firewall posture summary, and listening socket counts.",
    activityLabel: "Inspecting Tailscale and network",
    jsonSchema: {
      type: "object",
      properties: {
        refresh: {
          type: "boolean",
        },
      },
      additionalProperties: false,
    },
    execute: async (rawInput: { refresh?: boolean }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const forceRefresh = input.refresh === true;
      const securityPosture = summarizeSecurityNetworkPosture(runtime);

      if (demo) {
        const serveMappings: TailscaleServeMappingSummary[] = [
          {
            targetPort: 6969,
            url: `https://${DEMO_TAILSCALE_HOST}:6970`,
            kind: "https-proxy",
            externalPort: 6970,
          },
          {
            targetPort: 8091,
            url: `https://${DEMO_TAILSCALE_HOST}:8090`,
            kind: "https-proxy",
            externalPort: 8090,
          },
        ];
        const peers: TailscalePeerSummary[] = [
          {
            hostName: "workstation-01",
            dnsName: "workstation-01.example.ts.net",
            tailscaleIps: ["192.0.2.21", "2001:db8::21"],
            online: true,
            os: "linux",
            exitNode: false,
          },
          {
            hostName: "laptop-02",
            dnsName: "laptop-02.example.ts.net",
            tailscaleIps: ["192.0.2.22", "2001:db8::22"],
            online: true,
            os: "macOS",
            exitNode: false,
          },
          {
            hostName: "exit-gw-01",
            dnsName: "exit-gw-01.example.ts.net",
            tailscaleIps: ["192.0.2.25"],
            online: false,
            os: "linux",
            exitNode: true,
          },
        ];
        const interfaces: NetworkInterfaceSummary[] = [
          { name: "eth0", family: "IPv4", address: "192.0.2.12", internal: false },
          { name: "eth0", family: "IPv6", address: "2001:db8::10", internal: false },
          { name: "tailscale0", family: "IPv4", address: "192.0.2.12", internal: false },
          { name: "lo", family: "IPv4", address: "127.0.0.1", internal: true },
          { name: "lo", family: "IPv6", address: "::1", internal: true },
        ];

        return {
          demo: true,
          hostLabel: securityPosture.hostLabel,
          tailscale: {
            available: true,
            magicDnsHost: DEMO_TAILSCALE_HOST,
            tailscaleIpv4: "192.0.2.12",
            serveMappings,
            peerCount: peers.length,
            peersTruncated: false,
            peers,
          },
          interfaces,
          firewall: securityPosture.firewall,
          listeningSockets: securityPosture.listeningSockets,
        };
      }

      const snapshot = await getInspector().inspect({ forceRefresh });
      const serveMappings: TailscaleServeMappingSummary[] = Array.from(
        snapshot.byTargetPort.entries(),
      )
        .map(([targetPort, mapping]) => ({
          targetPort,
          url: mapping.url,
          kind: mapping.kind,
          externalPort: mapping.externalPort,
        }))
        .sort((a, b) => a.targetPort - b.targetPort);

      let peerSummary = {
        peers: [] as TailscalePeerSummary[],
        totalCount: 0,
        truncated: false,
      };
      if (snapshot.available) {
        const statusOutcome = await runTailscaleStatus().catch(() => ({
          ok: false,
          stdout: "",
        }));
        if (statusOutcome.ok) {
          peerSummary = parseTailscalePeersJson(statusOutcome.stdout, MAX_PEERS);
        }
      }

      const interfaces = summarizeNetworkInterfaces(getInterfaces());

      return {
        demo: false,
        hostLabel: securityPosture.hostLabel,
        tailscale: {
          available: snapshot.available,
          magicDnsHost: snapshot.magicDnsHost,
          tailscaleIpv4: snapshot.tailscaleIpv4,
          serveMappings,
          peerCount: peerSummary.totalCount,
          peersTruncated: peerSummary.truncated,
          peers: peerSummary.peers,
        },
        interfaces,
        firewall: securityPosture.firewall,
        listeningSockets: securityPosture.listeningSockets,
      };
    },
  });

  return [getTailscaleNetwork] as const;
}
