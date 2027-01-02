import { afterEach, describe, expect, test } from "bun:test";
import type { SystemSnapshot } from "@pelen/kit/system";
import {
  actionStateVariant,
  checkStatusVariant,
  classifyServiceProbeStatus,
  derivePostureSummary,
  deriveUpdatesSummary,
  formatDurationMs,
  formatTarget,
  formatUptimeSec,
  formatUtcShort,
  isDemoFixtureHost,
  isLanBoundExposure,
  isLoopbackAddress,
  isSafeHttpUrl,
  reachabilityVariant,
  rewriteServiceUrl,
  severityBadgeVariant,
} from "../../web/src/lib/format";
import { createAuthorizedPelenFetch } from "../../web/src/lib/pelen-fetch";
import { loginSecurity, postSecurityMutation } from "../../web/src/lib/security-api";
import {
  createReconnectingTelemetryClient,
  type ReconnectingTelemetryState,
} from "../../web/src/lib/telemetry";
import {
  DEFAULT_LOCAL_STT_MODEL_WASM,
  DEFAULT_LOCAL_STT_MODEL_WEBGPU,
  hasSynchronousWebGpuCandidate,
  resolvePreferredLocalVoiceModelId,
} from "../../web/src/lib/local-voice-models";
import { unwrapOnnxRuntimeModule } from "../../web/src/lib/onnx-runtime";
import {
  appendTranscript,
  createProviderTranscriber,
  createVoiceTranscriptMerger,
} from "../../web/src/lib/voice";
import {
  CHAT_PREFERENCES_STORAGE_KEY,
  migrateChatPreferences,
} from "../../web/src/lib/chat-preferences";
import type { ExposureEntry, SecurityViewDto } from "../../web/src/lib/types";

function makeBaseView(overrides: Partial<SecurityViewDto> = {}): SecurityViewDto {
  return {
    hostLabel: "lab-node-01",
    serverNow: 1_764_000_000_000,
    latestScan: null,
    events: [],
    hourly: [],
    proposals: [],
    actions: [],
    alerts: [],
    channelHealth: {},
    settings: {
      mode: "approve",
      scanIntervalMinutes: 60,
      scheduledScansPaused: false,
      scanIntensity: "standard",
      criteria: {
        firewall_ufw: true,
        network_exposure: true,
        ssh_hardening: true,
        package_updates: true,
        disk_and_boot: true,
        kernel_sysctl: true,
        systemd_health: true,
        process_and_timers: true,
      },
      aiSystemPrompt: null,
      defaultAiSystemPrompt: "Default security audit prompt.",
    },
    aiStatus: "ready",
    scanRunning: false,
    nextScanAt: null,
    helperReady: true,
    ...overrides,
  };
}

function makeExposure(overrides: Partial<ExposureEntry> = {}): ExposureEntry {
  return {
    id: "e1",
    listener: {
      id: "l1",
      protocol: "tcp",
      address: "0.0.0.0",
      port: 8188,
      family: 4,
    },
    reachability: "exposed_lan",
    firewallV4: "allow",
    firewallV6: "deny",
    publication: "none",
    expected: false,
    evidenceIds: [],
    ...overrides,
  };
}

function makeSnapshot(timestamp: number): SystemSnapshot {
  return {
    timestamp,
    platform: "linux",
    uptimeSec: 10,
    cpu: { usagePercent: 10, cores: [10], loadAvg: [0.1, 0.1, 0.1] },
    memory: {
      totalBytes: 1024,
      usedBytes: 512,
      freeBytes: 512,
      cachedBytes: 0,
      swapTotalBytes: 0,
      swapUsedBytes: 0,
    },
    gpus: [],
    disks: [],
  };
}

describe("web/src/lib/format", () => {
  test("formats durations, uptimes, UTC timestamps, and containment targets", () => {
    expect(formatDurationMs(0)).toBe("due now");
    expect(formatDurationMs(-5_000)).toBe("due now");
    expect(formatDurationMs(Number.NaN)).toBe("due now");
    expect(formatDurationMs(Number.POSITIVE_INFINITY)).toBe("due now");
    expect(formatDurationMs(500)).toBe("1s");
    expect(formatDurationMs(45_000)).toBe("45s");
    expect(formatDurationMs(90_000)).toBe("1m 30s");
    expect(formatDurationMs(3_720_000)).toBe("1h 2m");

    expect(formatUptimeSec(0)).toBe("0m");
    expect(formatUptimeSec(-120)).toBe("0m");
    expect(formatUptimeSec(Number.NaN)).toBe("0m");
    expect(formatUptimeSec(1_800)).toBe("30m");
    expect(formatUptimeSec(5_400)).toBe("1h 30m");
    expect(formatUptimeSec(93_600)).toBe("1d 2h");

    expect(formatUtcShort(Date.UTC(2026, 11, 26, 8, 5, 9))).toBe("08:05:09Z");
    expect(formatUtcShort(Date.UTC(2026, 0, 1, 23, 59, 59))).toBe("23:59:59Z");
    expect(formatUtcShort(0)).toBe("--:--");
    expect(formatUtcShort(-1)).toBe("--:--");
    expect(formatUtcShort(Number.NaN)).toBe("--:--");

    expect(formatTarget({ kind: "deny_peer_ip", ip: "198.51.100.42" })).toBe(
      "deny_peer_ip · 198.51.100.42",
    );
    expect(
      formatTarget({ kind: "pause_workload", workloadId: "comfyui", pid: 4182, startedAt: 1 }),
    ).toBe("pause_workload · comfyui (pid 4182)");
    expect(formatTarget({ kind: "isolate_lan_ingress" })).toBe(
      "isolate_lan_ingress · enrolled LAN ports",
    );
  });

  test("rewrites loopback service URLs for remote viewers while leaving remote and local-viewer URLs untouched", () => {
    expect(rewriteServiceUrl("http://localhost:8188/app?tab=1", "100.64.0.5")).toBe(
      "http://100.64.0.5:8188/app?tab=1",
    );
    expect(rewriteServiceUrl("http://127.0.0.1:6969/status", "studio.tailnet.ts.net")).toBe(
      "http://studio.tailnet.ts.net:6969/status",
    );
    expect(rewriteServiceUrl("http://localhost:8188/", "100.64.0.5")).toBe(
      "http://100.64.0.5:8188/",
    );
    expect(rewriteServiceUrl("http://localhost:8188", "100.64.0.5")).toBe(
      "http://100.64.0.5:8188",
    );

    expect(rewriteServiceUrl("http://127.0.0.1:6969", "localhost")).toBe(
      "http://127.0.0.1:6969",
    );
    expect(rewriteServiceUrl("http://localhost:8188/app", "127.0.0.1")).toBe(
      "http://localhost:8188/app",
    );
    expect(rewriteServiceUrl("http://localhost:8188/app", "")).toBe(
      "http://localhost:8188/app",
    );

    expect(rewriteServiceUrl("https://198.51.100.42:8443/ui", "100.64.0.5")).toBe(
      "https://198.51.100.42:8443/ui",
    );
    expect(rewriteServiceUrl("https://grafana.internal/dash", "100.64.0.5")).toBe(
      "https://grafana.internal/dash",
    );
    expect(rewriteServiceUrl("not a url", "100.64.0.5")).toBe("not a url");
  });

  test("isSafeHttpUrl accepts only http and https URLs and rejects javascript, data, file, and invalid URLs", () => {
    expect(isSafeHttpUrl("http://localhost:8188")).toBe(true);
    expect(isSafeHttpUrl("https://studio.tailnet.ts.net:8443/ui?tab=1")).toBe(true);
    expect(isSafeHttpUrl("  HTTP://127.0.0.1:6969/  ")).toBe(true);

    expect(isSafeHttpUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeHttpUrl("JAVASCRIPT:alert(document.cookie)")).toBe(false);
    expect(isSafeHttpUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(isSafeHttpUrl("file:///etc/passwd")).toBe(false);
    expect(isSafeHttpUrl("ftp://192.168.1.10/pub")).toBe(false);
    expect(isSafeHttpUrl("//evil.example/path")).toBe(false);
    expect(isSafeHttpUrl("")).toBe(false);
    expect(isSafeHttpUrl("not-a-url")).toBe(false);
  });

  test("identifies loopback addresses, LAN-bound exposures, and RFC 5737 demo fixture hosts", () => {
    expect(isLoopbackAddress("127.0.0.1")).toBe(true);
    expect(isLoopbackAddress("127.0.1.1")).toBe(true);
    expect(isLoopbackAddress("::1")).toBe(true);
    expect(isLoopbackAddress("0:0:0:0:0:0:0:1")).toBe(true);
    expect(isLoopbackAddress("localhost")).toBe(true);
    expect(isLoopbackAddress("::ffff:127.0.0.1")).toBe(true);
    expect(isLoopbackAddress("0.0.0.0")).toBe(false);
    expect(isLoopbackAddress("100.64.0.5")).toBe(false);

    expect(isLanBoundExposure(makeExposure())).toBe(true);
    expect(
      isLanBoundExposure(
        makeExposure({
          reachability: "exposed_v4_v6",
          listener: { id: "l2", protocol: "tcp", address: "::", port: 8188, family: 6 },
        }),
      ),
    ).toBe(true);
    expect(isLanBoundExposure(makeExposure({ reachability: "local_only" }))).toBe(false);
    expect(isLanBoundExposure(makeExposure({ reachability: "tailnet" }))).toBe(false);
    expect(
      isLanBoundExposure(
        makeExposure({
          listener: {
            id: "l3",
            protocol: "tcp",
            address: "0.0.0.0",
            port: 8188,
            family: 4,
            interfaceName: "lo",
          },
        }),
      ),
    ).toBe(false);
    expect(
      isLanBoundExposure(
        makeExposure({
          listener: {
            id: "l4",
            protocol: "tcp",
            address: "100.64.0.5",
            port: 8188,
            family: 4,
            interfaceName: "tailscale0",
          },
        }),
      ),
    ).toBe(false);
    expect(
      isLanBoundExposure(
        makeExposure({
          listener: { id: "l5", protocol: "tcp", address: "127.0.0.1", port: 8188, family: 4 },
        }),
      ),
    ).toBe(false);

    expect(isDemoFixtureHost("192.0.2.12")).toBe(true);
    expect(isDemoFixtureHost("198.51.100.42")).toBe(true);
    expect(isDemoFixtureHost("203.0.113.19")).toBe(true);
    expect(isDemoFixtureHost("[2001:db8::1]")).toBe(true);
    expect(isDemoFixtureHost("127.0.0.1")).toBe(false);
    expect(isDemoFixtureHost("100.64.0.5")).toBe(false);

    // Non-demo services must never be suppressed from reachability probing even on RFC 5737 hosts.
    expect(classifyServiceProbeStatus("198.51.100.42", false, false)).toBe("checking");
    expect(classifyServiceProbeStatus("192.0.2.12", false, true)).toBe("checking");
    expect(classifyServiceProbeStatus("localhost", false, true)).toBe("checking");

    // Demo mode classifies fixture hosts and non-same-origin hosts as "demo", same-origin as "online".
    expect(classifyServiceProbeStatus("198.51.100.42", true, false)).toBe("demo");
    expect(classifyServiceProbeStatus("198.51.100.42", true, true)).toBe("demo");
    expect(classifyServiceProbeStatus("localhost", true, true)).toBe("online");
    expect(classifyServiceProbeStatus("localhost", true, false)).toBe("demo");
  });

  test("derives updates summary from both criterionId and live PostureCollector criterion facts", () => {
    const liveView = makeBaseView({
      latestScan: {
        id: "s1",
        trigger: "manual",
        startedAt: 1,
        finishedAt: 2,
        snapshot: {
          id: "snap1",
          capturedAt: 1,
          checks: [
            {
              id: "package_updates",
              category: "packages",
              title: "Package Updates",
              status: "warn",
              summary: "4 pending",
              evidenceIds: ["ev1"],
              sourceCoverage: { pacman: "complete" },
            },
          ],
          evidence: [
            {
              id: "ev1",
              kind: "criterion",
              facts: {
                criterion: "package_updates",
                pendingCount: 4,
                kernelUpdateCount: 1,
              },
            },
          ],
        },
        exposure: [],
        findings: [],
        trail: { steps: [] },
        aiStatus: "ready",
      },
    });

    expect(deriveUpdatesSummary(liveView)).toEqual({
      value: "4 pending",
      tone: "warning",
      kernelPending: true,
      kernelLabel: "Kernel pending",
    });

    const fixtureUpToDate = makeBaseView({
      latestScan: {
        id: "s2",
        trigger: "scheduled",
        startedAt: 1,
        finishedAt: 2,
        snapshot: {
          id: "snap2",
          capturedAt: 1,
          checks: [
            {
              id: "package_updates",
              category: "packages",
              title: "Package Updates",
              status: "pass",
              summary: "Up to date",
              evidenceIds: ["ev2"],
              sourceCoverage: { pacman: "complete" },
            },
          ],
          evidence: [
            {
              id: "ev2",
              kind: "criterion",
              facts: {
                criterionId: "package_updates",
                pendingCount: 0,
                kernelUpdatePending: false,
              },
            },
          ],
        },
        exposure: [],
        findings: [],
        trail: { steps: [] },
        aiStatus: "ready",
      },
    });

    expect(deriveUpdatesSummary(fixtureUpToDate)).toEqual({
      value: "Up to date",
      tone: "normal",
      kernelPending: false,
      kernelLabel: "Kernel current",
    });

    const fixtureKernelPending = makeBaseView({
      latestScan: {
        id: "s3",
        trigger: "scheduled",
        startedAt: 1,
        finishedAt: 2,
        snapshot: {
          id: "snap3",
          capturedAt: 1,
          checks: [],
          evidence: [
            {
              id: "ev3",
              kind: "criterion",
              facts: {
                criterionId: "package_updates",
                pendingCount: 2,
                kernelUpdatePending: true,
              },
            },
          ],
        },
        exposure: [],
        findings: [],
        trail: { steps: [] },
        aiStatus: "ready",
      },
    });

    expect(deriveUpdatesSummary(fixtureKernelPending)).toEqual({
      value: "2 pending",
      tone: "warning",
      kernelPending: true,
      kernelLabel: "Kernel pending",
    });

    expect(deriveUpdatesSummary(makeBaseView())).toEqual({
      value: "Unknown",
      tone: "normal",
      kernelPending: false,
      kernelLabel: "No data",
    });
  });

  test("derives posture summary across PENDING, HEALTHY, WARN, and BREACH states", () => {
    expect(derivePostureSummary(makeBaseView())).toEqual({
      label: "PENDING",
      tone: "normal",
      subtext: "Awaiting first scan",
    });

    const healthyView = makeBaseView({
      latestScan: {
        id: "s1",
        trigger: "scheduled",
        startedAt: 1,
        finishedAt: 2,
        snapshot: {
          id: "snap1",
          capturedAt: 1,
          checks: [
            {
              id: "firewall_ufw",
              category: "firewall",
              title: "UFW",
              status: "pass",
              summary: "Active",
              evidenceIds: [],
              sourceCoverage: { ufw: "complete" },
            },
          ],
          evidence: [],
        },
        exposure: [],
        findings: [],
        trail: { steps: [] },
        aiStatus: "ready",
        verdict: { kind: "healthy", confidence: 0.9, summary: "All clear" },
      },
    });
    expect(derivePostureSummary(healthyView)).toEqual({
      label: "HEALTHY",
      tone: "normal",
      subtext: "1 checks · 0 findings",
    });

    const warnView = makeBaseView({
      latestScan: {
        ...healthyView.latestScan!,
        snapshot: {
          id: "snap2",
          capturedAt: 1,
          checks: [
            {
              id: "package_updates",
              category: "packages",
              title: "Updates",
              status: "warn",
              summary: "2 pending",
              evidenceIds: [],
              sourceCoverage: { pacman: "complete" },
            },
          ],
          evidence: [],
        },
        verdict: { kind: "warn", confidence: 0.7, summary: "Updates pending" },
      },
    });
    expect(derivePostureSummary(warnView)).toEqual({
      label: "WARN",
      tone: "warning",
      subtext: "0 fail · 1 warn · 0 findings",
    });

    const breachView = makeBaseView({
      latestScan: {
        ...warnView.latestScan!,
        verdict: { kind: "breach", confidence: 0.95, summary: "Active intrusion" },
      },
    });
    expect(derivePostureSummary(breachView).label).toBe("BREACH");
    expect(derivePostureSummary(breachView).tone).toBe("critical");

    const alertBreachView = makeBaseView({
      alerts: [
        {
          id: "a1",
          fingerprint: "auth:ssh_burst:198.51.100.42",
          severity: "breach",
          summary: "SSH burst",
          createdAt: 100,
        },
      ],
    });
    expect(derivePostureSummary(alertBreachView).label).toBe("BREACH");
    expect(derivePostureSummary(alertBreachView).tone).toBe("critical");

    // Disabled/unknown-only scans (or empty check lists) must NOT report HEALTHY.
    const disabledUnknownOnlyView = makeBaseView({
      latestScan: {
        ...healthyView.latestScan!,
        snapshot: {
          id: "snap-degraded",
          capturedAt: 1,
          checks: [
            {
              id: "firewall_ufw",
              category: "firewall",
              title: "UFW",
              status: "disabled",
              summary: "Disabled by operator",
              evidenceIds: [],
              sourceCoverage: {},
            },
            {
              id: "ssh_hardening",
              category: "auth",
              title: "SSH",
              status: "unknown",
              summary: "Collector unavailable",
              evidenceIds: [],
              sourceCoverage: { sshd: "unavailable" },
            },
          ],
          evidence: [],
        },
        verdict: { kind: "healthy", confidence: 0.5, summary: "No findings" },
      },
    });
    const degradedSummary = derivePostureSummary(disabledUnknownOnlyView);
    expect(degradedSummary.label).not.toBe("HEALTHY");
    expect(degradedSummary.label).toBe("DEGRADED");
    expect(degradedSummary.tone).toBe("warning");
    expect(degradedSummary.subtext).toContain("1 unknown");
    expect(degradedSummary.subtext).toContain("1 disabled");

    const emptyChecksView = makeBaseView({
      latestScan: {
        ...healthyView.latestScan!,
        snapshot: {
          id: "snap-empty",
          capturedAt: 1,
          checks: [],
          evidence: [],
        },
      },
    });
    const emptySummary = derivePostureSummary(emptyChecksView);
    expect(emptySummary.label).toBe("DEGRADED");
    expect(emptySummary.tone).toBe("warning");
  });

  test("maps severity, check status, reachability, and action state to badge variants", () => {
    expect(severityBadgeVariant("breach")).toBe("destructive");
    expect(severityBadgeVariant("critical")).toBe("destructive");
    expect(severityBadgeVariant("warning")).toBe("warning");
    expect(severityBadgeVariant("info")).toBe("info");

    expect(checkStatusVariant("pass")).toBe("success");
    expect(checkStatusVariant("warn")).toBe("warning");
    expect(checkStatusVariant("fail")).toBe("destructive");
    expect(checkStatusVariant("disabled")).toBe("outline");
    expect(checkStatusVariant("unknown")).toBe("secondary");

    expect(reachabilityVariant("exposed_v4_v6")).toBe("destructive");
    expect(reachabilityVariant("exposed_lan")).toBe("warning");
    expect(reachabilityVariant("tailnet")).toBe("info");
    expect(reachabilityVariant("local_only")).toBe("success");
    expect(reachabilityVariant("blocked_by_ufw")).toBe("secondary");
    expect(reachabilityVariant("unknown")).toBe("secondary");

    expect(actionStateVariant("active")).toBe("destructive");
    expect(actionStateVariant("failed")).toBe("destructive");
    expect(actionStateVariant("pending")).toBe("warning");
    expect(actionStateVariant("rolling_back")).toBe("info");
    expect(actionStateVariant("rolled_back")).toBe("success");
  });
});

describe("web/src/lib/telemetry", () => {
  test("forwards snapshot() calls and AbortSignal to baseClient", async () => {
    const receivedSignals: (AbortSignal | undefined)[] = [];
    const expected = makeSnapshot(42);
    const client = createReconnectingTelemetryClient({
      baseClient: {
        async snapshot(signal) {
          receivedSignals.push(signal);
          return expected;
        },
      },
    });

    const ac = new AbortController();
    const snap = await client.snapshot(ac.signal);
    expect(snap).toEqual(expected);
    expect(receivedSignals).toEqual([ac.signal]);
  });

  test("reconnects with capped exponential backoff after errors and resets delay after yielding", async () => {
    const delays: number[] = [];
    let attempt = 0;

    const client = createReconnectingTelemetryClient({
      baseClient: {
        async snapshot() {
          return makeSnapshot(1);
        },
        async *stream() {
          attempt += 1;
          if (attempt === 1) throw new Error("transient drop 1");
          if (attempt === 2) throw new Error("transient drop 2");
          if (attempt === 3) throw new Error("transient drop 3");
          if (attempt === 4) {
            yield makeSnapshot(100);
            throw new Error("drop after yield");
          }
          yield makeSnapshot(200);
        },
      },
      initialDelayMs: 1_000,
      maxDelayMs: 3_000,
      sleep: async (ms) => {
        delays.push(ms);
      },
    });

    const ac = new AbortController();
    const received: number[] = [];
    for await (const snap of client.stream!(ac.signal)) {
      received.push(snap.timestamp);
      if (received.length === 2) ac.abort();
    }

    expect(received).toEqual([100, 200]);
    expect(delays).toEqual([1_000, 2_000, 3_000, 1_000]);
    expect(attempt).toBe(5);
  });

  test("terminates cleanly without extra retries when AbortSignal aborts before start or during backoff", async () => {
    let streamCalls = 0;
    let sleepCalls = 0;

    const client = createReconnectingTelemetryClient({
      baseClient: {
        async snapshot() {
          return makeSnapshot(1);
        },
        async *stream() {
          streamCalls += 1;
          throw new Error("offline");
        },
      },
      initialDelayMs: 1_000,
      sleep: async (_ms, signal) => {
        sleepCalls += 1;
        if (signal && !signal.aborted) {
          abortedDuringSleep.abort();
        }
      },
    });

    // Already aborted before calling stream()
    const preAborted = new AbortController();
    preAborted.abort();
    const empty: number[] = [];
    for await (const snap of client.stream!(preAborted.signal)) {
      empty.push(snap.timestamp);
    }
    expect(empty).toEqual([]);
    expect(streamCalls).toBe(0);
    expect(sleepCalls).toBe(0);

    // Aborted while sleeping before retry
    const abortedDuringSleep = new AbortController();
    for await (const snap of client.stream!(abortedDuringSleep.signal)) {
      empty.push(snap.timestamp);
    }
    expect(empty).toEqual([]);
    expect(streamCalls).toBe(1);
    expect(sleepCalls).toBe(1);
  });

  test("onStateChange reports reconnecting error on stream drop and clears on snapshot recovery or abort", async () => {
    const states: ReconnectingTelemetryState[] = [];
    let attempt = 0;

    const client = createReconnectingTelemetryClient({
      baseClient: {
        async snapshot() {
          return makeSnapshot(1);
        },
        async *stream() {
          attempt += 1;
          if (attempt === 1) {
            throw new Error("SSE stream dropped");
          }
          if (attempt === 2) {
            yield makeSnapshot(100);
            // Stream ends cleanly without throwing (server EOF)
            return;
          }
          yield makeSnapshot(200);
        },
      },
      initialDelayMs: 500,
      maxDelayMs: 2_000,
      sleep: async () => {},
      onStateChange: (state) => {
        states.push({ ...state });
      },
    });

    const ac = new AbortController();
    const received: number[] = [];
    for await (const snap of client.stream!(ac.signal)) {
      received.push(snap.timestamp);
      if (received.length === 2) ac.abort();
    }

    expect(received).toEqual([100, 200]);
    expect(states).toEqual([
      { reconnecting: true, error: "SSE stream dropped" },
      { reconnecting: false, error: null },
      { reconnecting: true, error: "Telemetry stream ended. Reconnecting..." },
      { reconnecting: false, error: null },
    ]);

    // Pausing/aborting during backoff must also clear reconnecting state.
    const abortStates: ReconnectingTelemetryState[] = [];
    const abortAc = new AbortController();
    const abortClient = createReconnectingTelemetryClient({
      baseClient: {
        async snapshot() {
          return makeSnapshot(1);
        },
        async *stream() {
          throw new Error("connection lost");
        },
      },
      initialDelayMs: 500,
      sleep: async () => {
        abortAc.abort();
      },
      onStateChange: (state) => {
        abortStates.push({ ...state });
      },
    });

    for await (const _snap of abortClient.stream!(abortAc.signal)) {
      // no snapshots expected
    }
    expect(abortStates).toEqual([
      { reconnecting: true, error: "connection lost" },
      { reconnecting: false, error: null },
    ]);
  });

  test("snapshot-only fallback emits zero spurious reconnecting warnings on successful polls and only reports actual poll errors", async () => {
    const states: ReconnectingTelemetryState[] = [];
    let pollCount = 0;

    const client = createReconnectingTelemetryClient({
      baseClient: {
        async snapshot() {
          pollCount += 1;
          return makeSnapshot(pollCount * 100);
        },
      },
      initialDelayMs: 250,
      sleep: async () => {},
      onStateChange: (state) => {
        states.push({ ...state });
      },
    });

    const ac = new AbortController();
    const received: number[] = [];
    for await (const snap of client.stream!(ac.signal)) {
      received.push(snap.timestamp);
      if (received.length === 3) ac.abort();
    }

    expect(received).toEqual([100, 200, 300]);
    expect(states).toEqual([]);

    // When a snapshot poll actually fails, emit reconnecting: true and clear once a later poll succeeds.
    const errorStates: ReconnectingTelemetryState[] = [];
    let flakyCalls = 0;
    const flakyClient = createReconnectingTelemetryClient({
      baseClient: {
        async snapshot() {
          flakyCalls += 1;
          if (flakyCalls === 2) {
            throw new Error("snapshot poll failed");
          }
          return makeSnapshot(flakyCalls * 10);
        },
      },
      initialDelayMs: 250,
      sleep: async () => {},
      onStateChange: (state) => {
        errorStates.push({ ...state });
      },
    });

    const flakyAc = new AbortController();
    const flakyReceived: number[] = [];
    for await (const snap of flakyClient.stream!(flakyAc.signal)) {
      flakyReceived.push(snap.timestamp);
      if (flakyReceived.length === 3) flakyAc.abort();
    }

    expect(flakyReceived).toEqual([10, 30, 40]);
    expect(errorStates).toEqual([
      { reconnecting: true, error: "snapshot poll failed" },
      { reconnecting: false, error: null },
    ]);
  });
});

describe("web/src/lib/security-api", () => {
  const originalFetch = globalThis.fetch;

  function mockFetch(
    handler: (input: string | URL | Request, init?: RequestInit) => Promise<Response> | Response,
  ): void {
    globalThis.fetch = Object.assign(
      async (input: string | URL | Request, init?: RequestInit) => handler(input, init),
      { preconnect: originalFetch.preconnect },
    ) as typeof fetch;
  }

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  test("postSecurityMutation sends form-encoded POST with CSRF header/body and parses 200 payload", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const freshView = makeBaseView({ hostLabel: "studio-01" });
    const payload = {
      ok: true,
      message: "Scan started",
      view: freshView,
      csrfToken: "csrf-next",
      dot: { active: true, severity: "warning" as const, count: 2 },
    };

    mockFetch((input, init) => {
      calls.push({ url: String(input), init });
      return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const result = await postSecurityMutation(
      "/api/security/mode",
      { mode: "approve" },
      "csrf-initial",
    );

    expect(calls).toHaveLength(1);
    const call = calls[0]!;
    expect(call.url).toBe("/api/security/mode");
    expect(call.init?.method).toBe("POST");
    expect(call.init?.credentials).toBe("same-origin");

    const headers = new Headers(call.init?.headers);
    expect(headers.get("Content-Type")).toBe("application/x-www-form-urlencoded");
    expect(headers.get("Accept")).toBe("application/json");
    expect(headers.get("X-CSRF-Token")).toBe("csrf-initial");

    const bodyParams = new URLSearchParams(String(call.init?.body ?? ""));
    expect(bodyParams.get("mode")).toBe("approve");
    expect(bodyParams.get("csrf")).toBe("csrf-initial");

    expect(result).toEqual({
      status: 200,
      ok: true,
      data: payload,
    });
  });

  test("postSecurityMutation handles 401, 403, 409 (preserving fresh view and csrfToken), non-JSON errors, and network failures", async () => {
    mockFetch(
      () =>
        new Response(JSON.stringify({ ok: false, error: "Authentication required" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const unauth = await postSecurityMutation("/api/security/scan", {}, null);
    expect(unauth).toEqual({
      status: 401,
      ok: false,
      data: { ok: false, error: "Authentication required" },
    });

    mockFetch(
      () =>
        new Response(JSON.stringify({ ok: false, error: "Invalid CSRF token" }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const forbidden = await postSecurityMutation("/api/security/scan", {}, "stale-csrf");
    expect(forbidden).toEqual({
      status: 403,
      ok: false,
      data: { ok: false, error: "Invalid CSRF token" },
    });

    const freshView = makeBaseView({ scanRunning: true });
    mockFetch(
      () =>
        new Response(
          JSON.stringify({
            ok: false,
            error: "Proposal revision conflict",
            view: freshView,
            csrfToken: "csrf-refreshed",
          }),
          {
            status: 409,
            headers: { "Content-Type": "application/json" },
          },
        ),
    );
    const conflict = await postSecurityMutation(
      "/api/security/proposals/p1/approve",
      { revision: "1" },
      "csrf-old",
    );
    expect(conflict.status).toBe(409);
    expect(conflict.ok).toBe(false);
    expect(conflict.data?.view).toEqual(freshView);
    expect(conflict.data?.csrfToken).toBe("csrf-refreshed");

    mockFetch(() => new Response("Bad Gateway", { status: 502 }));
    const nonJson = await postSecurityMutation("/api/security/scan", {}, "csrf-1");
    expect(nonJson).toEqual({ status: 502, ok: false, data: null });

    mockFetch(() => Promise.reject(new TypeError("network down")));
    await expect(postSecurityMutation("/api/security/scan", {}, "csrf-1")).rejects.toThrow(
      "network down",
    );
  });

  test("loginSecurity sends JSON token payload and handles 200, 401, and 429 with Retry-After", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const view = makeBaseView();

    mockFetch((input, init) => {
      calls.push({ url: String(input), init });
      return new Response(
        JSON.stringify({
          ok: true,
          authenticated: true,
          csrfToken: "csrf-login",
          expiresAt: 1_800_000_000_000,
          view,
          dot: { active: false, count: 0 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const okResult = await loginSecurity("secret-token");
    expect(calls).toHaveLength(1);
    const call = calls[0]!;
    expect(call.url).toBe("/api/security/login");
    expect(call.init?.method).toBe("POST");
    expect(call.init?.credentials).toBe("same-origin");
    const headers = new Headers(call.init?.headers);
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(headers.get("Accept")).toBe("application/json");
    expect(JSON.parse(String(call.init?.body))).toEqual({ token: "secret-token" });
    expect(okResult.status).toBe(200);
    expect(okResult.ok).toBe(true);
    expect(okResult.data?.authenticated).toBe(true);
    expect(okResult.data?.csrfToken).toBe("csrf-login");
    expect(okResult.retryAfterSec).toBeUndefined();

    mockFetch(
      () =>
        new Response(JSON.stringify({ ok: false, error: "Invalid token" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const badAuth = await loginSecurity("wrong-token");
    expect(badAuth).toEqual({
      status: 401,
      ok: false,
      data: { ok: false, error: "Invalid token" },
    });

    mockFetch(
      () =>
        new Response(JSON.stringify({ ok: false, error: "Too many attempts" }), {
          status: 429,
          headers: {
            "Content-Type": "application/json",
            "Retry-After": "45",
          },
        }),
    );
    const rateLimited = await loginSecurity("wrong-token");
    expect(rateLimited).toEqual({
      status: 429,
      ok: false,
      data: { ok: false, error: "Too many attempts" },
      retryAfterSec: 45,
    });
  });
});

describe("web/src/lib/voice", () => {
  test("appendTranscript joins non-empty transcripts without double spaces", () => {
    expect(appendTranscript("", "Check open ports")).toBe("Check open ports");
    expect(appendTranscript("   ", "  Check open ports  ")).toBe("Check open ports");
    expect(appendTranscript("Check open ports", "on LAN")).toBe("Check open ports on LAN");
    expect(appendTranscript("Check open ports ", "on LAN")).toBe("Check open ports on LAN");
    expect(appendTranscript("Existing draft", "   ")).toBe("Existing draft");
  });

  test("createVoiceTranscriptMerger avoids cumulative Browser Web Speech duplication across utterances and supports fresh sessions", () => {
    const merger = createVoiceTranscriptMerger();

    // Multi-utterance continuous Browser Web Speech session on top of an existing draft
    let draft = "Audit:";
    draft = merger.apply(draft, "check port 8188", "browser");
    expect(draft).toBe("Audit: check port 8188");

    // Second utterance emits cumulative transcript from results[0]
    draft = merger.apply(draft, "check port 8188 and ssh logs", "browser");
    expect(draft).toBe("Audit: check port 8188 and ssh logs");

    // Duplicate emission is a no-op within the same session
    draft = merger.apply(draft, "check port 8188 and ssh logs", "browser");
    expect(draft).toBe("Audit: check port 8188 and ssh logs");

    // Mid-session manual user edit preserves edit and appends only the new delta
    draft = `${draft}!`;
    draft = merger.apply(draft, "check port 8188 and ssh logs now", "browser");
    expect(draft).toBe("Audit: check port 8188 and ssh logs! now");

    // After session returns to idle, a new browser recording appends cleanly
    merger.resetSession();
    draft = merger.apply(draft, "check ufw", "browser");
    expect(draft).toBe("Audit: check port 8188 and ssh logs! now check ufw");

    // Provider and local modes append once per completed recording
    draft = merger.apply(draft, "include leases", "provider");
    expect(draft).toBe("Audit: check port 8188 and ssh logs! now check ufw include leases");
    draft = merger.apply(draft, "summarize", "local");
    expect(draft).toBe(
      "Audit: check port 8188 and ssh logs! now check ufw include leases summarize",
    );
  });

  test("createProviderTranscriber works with createAuthorizedPelenFetch to attach CSRF and retry raw Blob uploads once on HTTP 403", async () => {
    let currentToken: string | null = "csrf-stale";
    let refreshCalls = 0;
    const seenTokens: Array<string | null> = [];
    const seenBodies: number[] = [];

    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const url = String(input);
      expect(url).toBe("/api/chat/transcribe");
      const headers = new Headers(init?.headers);
      const token = headers.get("X-CSRF-Token");
      seenTokens.push(token);
      expect(headers.get("Content-Type")).toBe("audio/webm");
      expect(headers.get("X-Pelen-Language")).toBe("en-US");
      const blob = init?.body as Blob;
      seenBodies.push(blob.size);

      if (token === "csrf-stale") {
        return Response.json(
          { error: { code: "unauthorized", message: "Forbidden", retryable: false } },
          { status: 403 },
        );
      }
      return Response.json({
        text: "Check exposed listeners",
        route: { provider: "openai", model: "gpt-4o-mini-transcribe" },
        language: "en",
      });
    }) as typeof fetch;

    try {
      const authorizedFetch = createAuthorizedPelenFetch({
        csrfToken: () => currentToken,
        refreshSession: async () => {
          refreshCalls += 1;
          currentToken = "csrf-fresh";
          return { authenticated: true, csrfToken: currentToken };
        },
      });

      const transcribe = createProviderTranscriber(authorizedFetch, "/api");
      const result = await transcribe(
        new Blob([new Uint8Array([10, 20, 30, 40])], { type: "audio/webm" }),
        { language: "en-US", signal: new AbortController().signal },
      );

      expect(result).toEqual({ text: "Check exposed listeners", language: "en" });
      expect(refreshCalls).toBe(1);
      expect(seenTokens).toEqual(["csrf-stale", "csrf-fresh"]);
      expect(seenBodies).toEqual([4, 4]);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  test("createProviderTranscriber forwards raw audio, language header, signal, and authorizedFetch to POST /api/chat/transcribe", async () => {
    const calls: Array<{
      url: string;
      method: string;
      contentType: string | null;
      csrf: string | null;
      language: string | null;
      filename: string | null;
    }> = [];
    const fakeAuthorizedFetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      headers.set("X-CSRF-Token", "csrf-voice-1");
      calls.push({
        url: String(input),
        method: String(init?.method ?? "GET"),
        contentType: headers.get("Content-Type"),
        csrf: headers.get("X-CSRF-Token"),
        language: headers.get("X-Pelen-Language"),
        filename: headers.get("X-Pelen-Filename"),
      });
      return Response.json({
        text: "Inspect exposed listeners",
        route: { provider: "openai", model: "gpt-4o-mini-transcribe" },
        language: "en",
      });
    }) as typeof fetch;

    const transcribe = createProviderTranscriber(fakeAuthorizedFetch, "/api");
    const ac = new AbortController();
    const result = await transcribe(
      new Blob([new Uint8Array([1, 2, 3])], { type: "audio/webm" }),
      { language: "en-US", signal: ac.signal },
    );

    expect(result).toEqual({ text: "Inspect exposed listeners", language: "en" });
    expect(calls).toEqual([
      {
        url: "/api/chat/transcribe",
        method: "POST",
        contentType: "audio/webm",
        csrf: "csrf-voice-1",
        language: "en-US",
        filename: "audio.webm",
      },
    ]);
  });
});

describe("web/src/lib/local-voice-models & onnx-runtime", () => {
  test("resolvePreferredLocalVoiceModelId selects WebGPU FP16 variants when WebGPU is available and INT8 variants otherwise", () => {
    expect(DEFAULT_LOCAL_STT_MODEL_WEBGPU).toBe("parakeet-tdt-0.6b-v2-fp16");
    expect(DEFAULT_LOCAL_STT_MODEL_WASM).toBe("parakeet-tdt-0.6b-v2-int8");

    expect(resolvePreferredLocalVoiceModelId("parakeet-tdt-0.6b-v2-int8", true)).toBe(
      "parakeet-tdt-0.6b-v2-fp16",
    );
    expect(resolvePreferredLocalVoiceModelId("whisper-base-int8", true)).toBe(
      "whisper-base-fp16",
    );
    expect(resolvePreferredLocalVoiceModelId("whisper-tiny-int8", true)).toBe(
      "whisper-tiny-fp16",
    );
    expect(resolvePreferredLocalVoiceModelId("parakeet-tdt-0.6b-v2-fp16", true)).toBe(
      "parakeet-tdt-0.6b-v2-fp16",
    );
    expect(resolvePreferredLocalVoiceModelId("whisper-base-fp16", true)).toBe(
      "whisper-base-fp16",
    );
    expect(resolvePreferredLocalVoiceModelId("whisper-tiny-fp16", true)).toBe(
      "whisper-tiny-fp16",
    );

    expect(resolvePreferredLocalVoiceModelId("parakeet-tdt-0.6b-v2-fp16", false)).toBe(
      "parakeet-tdt-0.6b-v2-int8",
    );
    expect(resolvePreferredLocalVoiceModelId("whisper-base-fp16", false)).toBe(
      "whisper-base-int8",
    );
    expect(resolvePreferredLocalVoiceModelId("whisper-tiny-fp16", false)).toBe(
      "whisper-tiny-int8",
    );
    expect(resolvePreferredLocalVoiceModelId("parakeet-tdt-0.6b-v2-int8", false)).toBe(
      "parakeet-tdt-0.6b-v2-int8",
    );

    expect(resolvePreferredLocalVoiceModelId("custom-local-model", true)).toBe(
      "custom-local-model",
    );
    expect(resolvePreferredLocalVoiceModelId("custom-local-model", false)).toBe(
      "custom-local-model",
    );
  });

  test("hasSynchronousWebGpuCandidate checks secure context and navigator.gpu.requestAdapter", () => {
    expect(
      hasSynchronousWebGpuCandidate({
        isSecureContext: true,
        navigator: { gpu: { requestAdapter: async () => null } },
      }),
    ).toBe(true);

    expect(
      hasSynchronousWebGpuCandidate({
        isSecureContext: false,
        navigator: { gpu: { requestAdapter: async () => null } },
      }),
    ).toBe(false);

    expect(
      hasSynchronousWebGpuCandidate({
        isSecureContext: true,
        navigator: {},
      }),
    ).toBe(false);

    expect(
      hasSynchronousWebGpuCandidate({
        isSecureContext: true,
        navigator: undefined,
      }),
    ).toBe(false);
  });

  test("unwrapOnnxRuntimeModule unwraps direct and default-exported onnxruntime-web modules", () => {
    const fakeOrt = {
      Tensor: function FakeTensor() {},
      InferenceSession: { create: async () => ({ run: async () => ({}) }) },
    };
    expect(unwrapOnnxRuntimeModule(fakeOrt)).toBe(fakeOrt as unknown as ReturnType<typeof unwrapOnnxRuntimeModule>);
    expect(unwrapOnnxRuntimeModule({ default: fakeOrt })).toBe(
      fakeOrt as unknown as ReturnType<typeof unwrapOnnxRuntimeModule>,
    );
    expect(() => unwrapOnnxRuntimeModule({})).toThrow(
      "Loaded onnxruntime-web module is missing Tensor or InferenceSession.create.",
    );
  });
});

describe("migrateChatPreferences", () => {
  const memoryStorage = (initial: Record<string, string>) => {
    const values = new Map(Object.entries(initial));
    return {
      values,
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => void values.set(key, value),
      removeItem: (key: string) => void values.delete(key),
    };
  };

  test("carries old choices to the new key without the never-chosen vadEnabled: false", () => {
    const storage = memoryStorage({
      "basho-chat-settings": JSON.stringify({
        showFloatingButton: false,
        sttEnabled: true,
        vadEnabled: false,
        vadShortcut: "Alt+D",
      }),
    });
    migrateChatPreferences(storage);
    expect(JSON.parse(storage.values.get(CHAT_PREFERENCES_STORAGE_KEY)!)).toEqual({
      showFloatingButton: false,
      sttEnabled: true,
      vadShortcut: "Alt+D",
    });
    expect(storage.values.has("basho-chat-settings")).toBe(false);
  });

  test("keeps vadEnabled: true, existing new choices, and survives unreadable data", () => {
    const enabled = memoryStorage({ "basho-chat-settings": JSON.stringify({ vadEnabled: true }) });
    migrateChatPreferences(enabled);
    expect(JSON.parse(enabled.values.get(CHAT_PREFERENCES_STORAGE_KEY)!)).toEqual({ vadEnabled: true });

    const existing = memoryStorage({
      "basho-chat-settings": JSON.stringify({ sttEnabled: false }),
      [CHAT_PREFERENCES_STORAGE_KEY]: '{"sttEnabled":true}',
    });
    migrateChatPreferences(existing);
    expect(existing.values.get(CHAT_PREFERENCES_STORAGE_KEY)).toBe('{"sttEnabled":true}');

    const broken = memoryStorage({ "basho-chat-settings": "not json" });
    expect(() => migrateChatPreferences(broken)).not.toThrow();
    expect(broken.values.has(CHAT_PREFERENCES_STORAGE_KEY)).toBe(false);
  });
});
