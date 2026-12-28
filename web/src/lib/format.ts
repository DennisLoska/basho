import type {
  AlertChannel,
  ContainmentTarget,
  CriterionId,
  ExposureEntry,
  LockdownAction,
  LockdownMode,
  PostureCheck,
  ScanIntensity,
  SecurityViewDto,
  ServiceEntryDto,
  ServiceUrlSource,
  Severity,
  SystemdUnitState,
} from "./types";

export const CRITERION_IDS: readonly CriterionId[] = [
  "firewall_ufw",
  "network_exposure",
  "ssh_hardening",
  "package_updates",
  "disk_and_boot",
  "kernel_sysctl",
  "systemd_health",
  "process_and_timers",
] as const;

export const CRITERION_LABELS: Record<CriterionId, string> = {
  firewall_ufw: "UFW Firewall Policy",
  network_exposure: "Network Exposure",
  ssh_hardening: "SSH Hardening",
  package_updates: "Package Updates",
  disk_and_boot: "Disk & Boot Integrity",
  kernel_sysctl: "Kernel Hardening (sysctl)",
  systemd_health: "Systemd & Snapshot Health",
  process_and_timers: "Processes & User Timers",
};

export const LOCKDOWN_MODES: readonly LockdownMode[] = [
  "monitor",
  "approve",
  "auto-lockdown",
] as const;

export const MODE_LABELS: Record<LockdownMode, string> = {
  monitor: "Monitor",
  approve: "Approve",
  "auto-lockdown": "Auto-Lockdown",
};

export const SCAN_INTENSITIES: readonly ScanIntensity[] = [
  "quick",
  "standard",
  "deep",
] as const;

export const SCAN_INTENSITY_LABELS: Record<ScanIntensity, string> = {
  quick: "Quick",
  standard: "Standard",
  deep: "Deep",
};

export const SCAN_INTENSITY_DESCRIPTIONS: Record<ScanIntensity, string> = {
  quick: "Fast triage (1 AI tool round, 2 calls, 12 KB evidence)",
  standard: "Balanced scan (3 AI tool rounds, 6 calls, 20 KB evidence)",
  deep: "Thorough investigation (5 AI tool rounds, 12 calls, 32 KB evidence)",
};

export const ALERT_CHANNELS: readonly AlertChannel[] = [
  "in-app",
  "desktop",
  "ntfy",
  "discord",
  "telegram",
] as const;

export const REACHABILITY_LABELS: Record<ExposureEntry["reachability"], string> = {
  exposed_v4_v6: "Exposed v4+v6",
  exposed_lan: "Exposed LAN",
  tailnet: "Tailnet",
  blocked_by_ufw: "Blocked",
  local_only: "Local",
  unknown: "Unknown",
};

export function formatTarget(target: ContainmentTarget): string {
  switch (target.kind) {
    case "deny_peer_ip":
      return `deny_peer_ip · ${target.ip}`;
    case "pause_workload":
      return `pause_workload · ${target.workloadId} (pid ${target.pid})`;
    case "isolate_lan_ingress":
      return "isolate_lan_ingress · enrolled LAN ports";
  }
}

export function formatUtcShort(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "--:--";
  const d = new Date(ms);
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  const ss = String(d.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}Z`;
}

export function formatDurationMs(deltaMs: number): string {
  if (!Number.isFinite(deltaMs) || deltaMs <= 0) return "due now";
  const totalSec = Math.ceil(deltaMs / 1_000);
  const hours = Math.floor(totalSec / 3_600);
  const mins = Math.floor((totalSec % 3_600) / 60);
  const secs = totalSec % 60;
  if (hours > 0) return `${hours}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function formatUptimeSec(uptimeSec: number): string {
  if (!Number.isFinite(uptimeSec) || uptimeSec <= 0) return "0m";
  const days = Math.floor(uptimeSec / 86_400);
  const hours = Math.floor((uptimeSec % 86_400) / 3_600);
  const mins = Math.floor((uptimeSec % 3_600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export function isLoopbackAddress(address: string): boolean {
  const normalized = address.trim().toLowerCase();
  return (
    normalized === "::1" ||
    normalized === "0:0:0:0:0:0:0:1" ||
    normalized === "localhost" ||
    normalized.startsWith("127.") ||
    normalized.startsWith("::ffff:127.")
  );
}

export function isLanBoundExposure(entry: ExposureEntry): boolean {
  if (entry.reachability === "local_only" || entry.reachability === "tailnet") {
    return false;
  }
  const iface = entry.listener.interfaceName?.toLowerCase();
  if (iface === "lo" || iface === "tailscale0") {
    return false;
  }
  return !isLoopbackAddress(entry.listener.address);
}

export function isDemoFixtureHost(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return (
    lower.startsWith("192.0.2.") ||
    lower.startsWith("198.51.100.") ||
    lower.startsWith("203.0.113.") ||
    lower.startsWith("2001:db8:")
  );
}

export function classifyServiceProbeStatus(
  targetHost: string,
  isDemo: boolean,
  isSameOrigin: boolean,
): "checking" | "online" | "demo" {
  if (!isDemo) return "checking";
  if (isDemoFixtureHost(targetHost)) return "demo";
  return isSameOrigin ? "online" : "demo";
}

export function isSafeHttpUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function rewriteServiceUrl(rawUrl: string, windowHostname: string): string {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    const clientHost = windowHostname.trim().toLowerCase();
    if (
      (host === "localhost" || host === "127.0.0.1") &&
      clientHost.length > 0 &&
      clientHost !== "localhost" &&
      clientHost !== "127.0.0.1" &&
      clientHost !== "::1"
    ) {
      parsed.hostname = windowHostname;
      return parsed.toString().replace(/\/$/, rawUrl.endsWith("/") ? "/" : "");
    }
    return rawUrl;
  } catch {
    return rawUrl;
  }
}

export function derivePostureSummary(view: SecurityViewDto): {
  label: string;
  tone: "normal" | "warning" | "critical";
  subtext: string;
} {
  const scan = view.latestScan;
  const checks = scan?.snapshot.checks ?? [];
  const passCount = checks.filter((c) => c.status === "pass").length;
  const failCount = checks.filter((c) => c.status === "fail").length;
  const warnCount = checks.filter((c) => c.status === "warn").length;
  const unknownCount = checks.filter((c) => c.status === "unknown").length;
  const disabledCount = checks.filter((c) => c.status === "disabled").length;
  const findingCount = scan?.findings.length ?? 0;
  const verdict = scan?.verdict?.kind;

  if (verdict === "breach" || view.alerts.some((a) => a.severity === "breach")) {
    return {
      label: "BREACH",
      tone: "critical",
      subtext: `${failCount} fail · ${warnCount} warn · ${findingCount} findings`,
    };
  }
  if (verdict === "warn" || failCount > 0 || warnCount > 0) {
    return {
      label: "WARN",
      tone: "warning",
      subtext: `${failCount} fail · ${warnCount} warn · ${findingCount} findings`,
    };
  }
  if (scan) {
    if (passCount > 0) {
      return {
        label: "HEALTHY",
        tone: "normal",
        subtext: `${checks.length} checks · ${findingCount} findings`,
      };
    }
    return {
      label: "DEGRADED",
      tone: "warning",
      subtext:
        checks.length === 0
          ? `0 active checks · ${findingCount} findings`
          : `${unknownCount} unknown · ${disabledCount} disabled · 0 passing`,
    };
  }
  return {
    label: "PENDING",
    tone: "normal",
    subtext: "Awaiting first scan",
  };
}

export function deriveUpdatesSummary(view: SecurityViewDto): {
  value: string;
  tone: "normal" | "warning" | "critical";
  kernelPending: boolean;
  kernelLabel: string;
} {
  const scan = view.latestScan;
  const pkgCheck = scan?.snapshot.checks.find((c) => c.id === "package_updates");
  const pkgEvidence = scan?.snapshot.evidence.find(
    (ev) =>
      ev.kind === "criterion" &&
      (ev.facts.criterionId ?? ev.facts.criterion) === "package_updates",
  );
  const pendingRaw = pkgEvidence?.facts.pendingCount;
  const kernelPending =
    pkgEvidence?.facts.kernelUpdatePending === true ||
    (typeof pkgEvidence?.facts.kernelUpdateCount === "number" &&
      pkgEvidence.facts.kernelUpdateCount > 0);

  if (typeof pendingRaw === "number") {
    return {
      value: pendingRaw > 0 ? `${pendingRaw} pending` : "Up to date",
      tone: pendingRaw > 0 ? "warning" : "normal",
      kernelPending,
      kernelLabel: kernelPending ? "Kernel pending" : "Kernel current",
    };
  }

  if (pkgCheck?.status === "pass") {
    return { value: "Up to date", tone: "normal", kernelPending: false, kernelLabel: "Kernel OK" };
  }
  if (pkgCheck?.status === "warn" || pkgCheck?.status === "fail") {
    return {
      value: "Updates due",
      tone: "warning",
      kernelPending: true,
      kernelLabel: "Check kernel",
    };
  }
  return { value: "Unknown", tone: "normal", kernelPending: false, kernelLabel: "No data" };
}

export function severityBadgeVariant(
  severity: Severity,
): "destructive" | "warning" | "info" {
  switch (severity) {
    case "breach":
    case "critical":
      return "destructive";
    case "warning":
      return "warning";
    case "info":
      return "info";
  }
}

export function checkStatusVariant(
  status: PostureCheck["status"],
): "success" | "warning" | "destructive" | "secondary" | "outline" {
  switch (status) {
    case "pass":
      return "success";
    case "warn":
      return "warning";
    case "fail":
      return "destructive";
    case "disabled":
      return "outline";
    case "unknown":
      return "secondary";
  }
}

export function reachabilityVariant(
  reachability: ExposureEntry["reachability"],
): "destructive" | "warning" | "info" | "success" | "secondary" {
  switch (reachability) {
    case "exposed_v4_v6":
      return "destructive";
    case "exposed_lan":
      return "warning";
    case "tailnet":
      return "info";
    case "local_only":
      return "success";
    case "blocked_by_ufw":
    case "unknown":
      return "secondary";
  }
}

export function actionStateVariant(
  state: LockdownAction["state"],
): "destructive" | "warning" | "info" | "success" {
  switch (state) {
    case "active":
    case "failed":
      return "destructive";
    case "pending":
      return "warning";
    case "rolling_back":
      return "info";
    case "rolled_back":
      return "success";
  }
}

export function systemdStateVariant(
  state: SystemdUnitState | undefined,
): "success" | "warning" | "destructive" | "info" | "secondary" {
  switch (state) {
    case "active":
      return "success";
    case "activating":
    case "reloading":
      return "info";
    case "deactivating":
      return "warning";
    case "failed":
      return "destructive";
    case "inactive":
    case "unknown":
    default:
      return "secondary";
  }
}

export function serviceUrlSourceLabel(source: ServiceUrlSource | undefined): string {
  switch (source) {
    case "public":
      return "Public HTTPS";
    case "tailscale-serve":
      return "Tailscale HTTPS";
    case "tailscale-direct":
      return "Tailnet";
    case "local":
    default:
      return "Local";
  }
}

export function resolveDisplayUrl(svc: ServiceEntryDto, windowHostname: string): string {
  if (svc.urlSource === undefined || svc.urlSource === "local") {
    return rewriteServiceUrl(svc.url, windowHostname);
  }
  return svc.url;
}

export function resolveIpUrl(svc: ServiceEntryDto, windowHostname: string): string | null {
  const raw = svc.ipUrl ?? svc.localUrl;
  if (!raw) return null;
  const resolved = rewriteServiceUrl(raw, windowHostname);
  return isSafeHttpUrl(resolved) ? resolved : null;
}

export function formatLocalMetadata(svc: ServiceEntryDto): string {
  if (svc.localUrl) {
    try {
      const parsed = new URL(svc.localUrl);
      const port = parsed.port || (parsed.protocol === "https:" ? "443" : "80");
      return `${parsed.hostname}:${port}`;
    } catch {
      return svc.localUrl;
    }
  }
  if (typeof svc.port === "number" && Number.isInteger(svc.port)) {
    return `:${svc.port}`;
  }
  return "-";
}

export function partitionServices(services: readonly ServiceEntryDto[]): {
  primary: ServiceEntryDto[];
  stoppedOptional: ServiceEntryDto[];
} {
  const primary: ServiceEntryDto[] = [];
  const stoppedOptional: ServiceEntryDto[] = [];
  for (const svc of services) {
    if (svc.optional && svc.online !== true) {
      stoppedOptional.push(svc);
    } else {
      primary.push(svc);
    }
  }
  return { primary, stoppedOptional };
}
