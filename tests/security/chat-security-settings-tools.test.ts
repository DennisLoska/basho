import { describe, expect, test } from "bun:test";
import {
  custom,
  memoryCooldownStore,
  pelen,
  runToolGuardrails,
  type Completion,
  type StreamEvent,
  type ToolCall,
  type Transport,
  type TransportRequest,
} from "@pelen/kit/ai";
import { CHAT_PROTOCOL_HEADER, CHAT_PROTOCOL_VERSION } from "@pelen/kit/chat";
import { createAiSettingsService } from "@pelen/kit/chat/server";
import { createApp } from "../../src/main";
import { createSecurityAiRouter } from "../../src/security/ai-provider";
import { createSecurityAuditorAgent } from "../../src/security/auditor-chat";
import { createSecurityAuth } from "../../src/security/auth";
import { createSecurityActionTools } from "../../src/security/chat-tools/security-action-tools";
import { createSettingsTools } from "../../src/security/chat-tools/settings-tools";
import { loadSecurityConfig } from "../../src/security/config";
import { createDemoSecurityRuntime } from "../../src/security/demo";
import {
  DeadMansSwitch,
  LockdownEngine,
  type LockdownAdapter,
  type ProcessIdentity,
} from "../../src/security/lockdown";
import { NotificationDispatcher } from "../../src/security/notifications";
import {
  createBashoAiSettingsStores,
  createBashoChatSessionStore,
} from "../../src/security/pelen-stores";
import {
  createSecurityRuntime,
  type RuntimeAnalyst,
  type RuntimeCollector,
  type RuntimeMonitor,
  type SecurityRuntime,
} from "../../src/security/runtime";
import { SecurityStore } from "../../src/security/store";
import {
  MAX_AI_SYSTEM_PROMPT_CHARS,
  type CommandRunner,
  type ContainmentTarget,
  type Evidence,
  type SecuritySettings,
} from "../../src/security/types";

const ORIGIN = "http://127.0.0.1:6969";

function cookiePairFromResponse(response: Response): string {
  const header = response.headers.get("set-cookie");
  if (!header) return "";
  return header.split(";")[0]?.trim() ?? "";
}

async function fetchSessionAndCsrf(
  app: ReturnType<typeof createApp>,
): Promise<{ cookie: string; csrfToken: string }> {
  const res = await app.request(`${ORIGIN}/api/security/session`, {
    headers: { Accept: "application/json" },
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { csrfToken: string | null };
  const cookie = cookiePairFromResponse(res);
  expect(body.csrfToken).toBeTruthy();
  return { cookie, csrfToken: body.csrfToken! };
}

async function sendChatPrompt(
  app: ReturnType<typeof createApp>,
  authHeaders: Record<string, string>,
  prompt: string,
): Promise<string> {
  const res = await app.request(`${ORIGIN}/api/chat`, {
    method: "POST",
    headers: {
      ...authHeaders,
      "Content-Type": "application/json",
      Accept: "text/event-stream",
      [CHAT_PROTOCOL_HEADER]: String(CHAT_PROTOCOL_VERSION),
    },
    body: JSON.stringify({
      message: { content: prompt },
    }),
  });
  expect(res.status).toBe(200);
  expect(res.headers.get("content-type")).toContain("text/event-stream");
  return res.text();
}

function createTestLiveRuntime(opts: {
  helperEnabled?: boolean;
  helperReady?: boolean;
  mode?: SecuritySettings["mode"];
  lanPolicyReady?: boolean;
  rollbackReady?: boolean;
  workloads?: SecuritySettings["workloads"];
  processMap?: Map<number, ProcessIdentity>;
  currentUid?: number;
  scanEvidence?: Evidence[];
} = {}) {
  const store = new SecurityStore(":memory:");
  let now = 1_765_000_000_000;
  const clock = { now: () => now };
  const { settings: baseSettings } = loadSecurityConfig({ env: {}, fileConfig: {} });
  const settings: SecuritySettings = {
    ...baseSettings,
    mode: opts.mode ?? "approve",
    workloads: opts.workloads ?? [],
    lockdown: {
      ...baseSettings.lockdown,
      helperEnabled: opts.helperEnabled ?? true,
    },
  };

  const preflightTargets: ContainmentTarget[] = [];
  const appliedActions: string[] = [];
  const rolledBackActions: string[] = [];

  const adapter: LockdownAdapter = {
    async preflight(target) {
      preflightTargets.push(target);
      const rollbackReady = opts.rollbackReady ?? true;
      const lanPolicyReady = opts.lanPolicyReady ?? rollbackReady;
      if (target.kind === "isolate_lan_ingress") {
        return {
          rollbackReady: rollbackReady && lanPolicyReady,
          lanPolicyReady,
          reason: lanPolicyReady ? undefined : "LAN isolation policy not verified.",
        };
      }
      return {
        rollbackReady,
        lanPolicyReady,
        reason: rollbackReady ? undefined : "Helper preflight failed.",
      };
    },
    async apply(action) {
      appliedActions.push(action.id);
      return { handle: `test-handle:${action.id}` };
    },
    async inspect() {
      return { state: "active" };
    },
    async rollback(action) {
      rolledBackActions.push(action.id);
      return { state: "absent" };
    },
  };

  const lockdown = new LockdownEngine({
    store,
    clock,
    guard: new DeadMansSwitch(),
    adapter,
    resolveProcess: async (pid) => opts.processMap?.get(pid) ?? null,
    currentUid: opts.currentUid ?? 1000,
    getMode: () => store.readOverrides().mode ?? settings.mode,
  });

  const collector: RuntimeCollector = {
    async collect(scanId) {
      return {
        snapshot: {
          id: `snap:${scanId}`,
          capturedAt: now,
          checks: [
            {
              id: "firewall_ufw",
              category: "firewall",
              title: "UFW",
              status: "pass",
              summary: "UFW active",
              evidenceIds: [],
              sourceCoverage: { ufw: "complete" },
            },
          ],
          evidence: opts.scanEvidence ?? [],
        },
        exposure: [],
        findings: [],
      };
    },
  };

  const monitor: RuntimeMonitor = {
    async pollJournal() {
      return { alerts: [], corroboration: [], coverage: "complete" as const };
    },
    async pollSockets() {
      return { alerts: [], corroboration: [], coverage: "complete" as const };
    },
  };

  const analyst: RuntimeAnalyst = {
    async investigate() {
      return {
        status: "ready",
        findings: [],
        proposals: [],
        trail: { steps: [] },
        verdict: { kind: "healthy", confidence: 0.9, summary: "Healthy." },
      };
    },
  };

  const runner: CommandRunner = {
    async run() {
      return { status: "ok", stdout: "", exitCode: 0 };
    },
  };

  const dispatcher = new NotificationDispatcher({
    store,
    clock,
    config: settings.notifications,
    secrets: {},
    runner,
  });

  const runtime = createSecurityRuntime({
    store,
    collector,
    monitor,
    analyst,
    lockdown,
    dispatcher,
    clock,
    settings,
    hostLabel: "test-host",
    helperReady: opts.helperReady ?? settings.lockdown.helperEnabled,
  });

  return {
    runtime,
    store,
    preflightTargets,
    appliedActions,
    rolledBackActions,
    advanceTime: (ms: number) => {
      now += ms;
    },
  };
}

describe("chat-tools/security-action-tools", () => {
  test("run_security_scan, dismiss_alert, and send_test_alert execute against runtime", async () => {
    const runtime = createDemoSecurityRuntime();
    try {
      const tools = createSecurityActionTools(runtime);
      const byName = new Map(tools.map((t) => [t.name, t]));

      const scanRes = (await byName.get("run_security_scan")!.execute({}, "operator")) as {
        ok: boolean;
        scanId: string;
        finishedAt: string;
        verdict: { kind: string; confidence: number } | null;
        findingsCount: number;
        exposureCount: number;
        checkCounts: Record<string, number>;
      };
      expect(scanRes.ok).toBe(true);
      expect(scanRes.scanId).toMatch(/^demo-scan-/);
      expect(scanRes.finishedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      expect(scanRes.verdict?.kind).toBe("breach");
      expect(scanRes.findingsCount).toBe(3);
      expect(scanRes.exposureCount).toBe(5);
      expect(scanRes.checkCounts.pass).toBeGreaterThan(0);

      // send_test_alert
      const testAlertRes = (await byName.get("send_test_alert")!.execute(
        { channel: "in-app" },
        "operator",
      )) as { ok: boolean; alertId: string; channel: string };
      expect(testAlertRes.ok).toBe(true);
      expect(testAlertRes.alertId).toBeTruthy();
      expect(testAlertRes.channel).toBe("in-app");
      expect(runtime.view().alerts.some((a) => a.id === testAlertRes.alertId)).toBe(true);

      // invalid channel rejected
      const badChannel = (await byName.get("send_test_alert")!.execute(
        { channel: "sms" },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(badChannel.ok).toBe(false);
      expect(badChannel.error).toBeTruthy();

      // dismiss_alert
      const dismissRes = (await byName.get("dismiss_alert")!.execute(
        { id: testAlertRes.alertId },
        "operator",
      )) as { ok: boolean; id: string };
      expect(dismissRes.ok).toBe(true);
      expect(dismissRes.id).toBe(testAlertRes.alertId);
      expect(runtime.view().alerts.some((a) => a.id === testAlertRes.alertId)).toBe(false);

      // dismissing unknown alert returns ok: false
      const dismissMissing = (await byName.get("dismiss_alert")!.execute(
        { id: "nonexistent-alert" },
        "operator",
      )) as { ok: boolean; id: string };
      expect(dismissMissing.ok).toBe(false);
      expect(dismissMissing.id).toBe("nonexistent-alert");
    } finally {
      await runtime.stop();
    }
  });

  test("create_containment_proposal enforces DeadMansSwitch on protected and malformed IPs", async () => {
    const { runtime } = createTestLiveRuntime({ helperEnabled: true, helperReady: true });
    try {
      const tools = createSecurityActionTools(runtime);
      const createProposal = tools.find((t) => t.name === "create_containment_proposal")!;

      const refusedTargets = [
        "127.0.0.1",
        "127.10.0.5",
        "100.64.0.1",
        "100.127.255.254",
        "::1",
        "fd7a:115c:a1e0::1",
        "::ffff:127.0.0.1",
        "::ffff:100.64.1.2",
        "not-an-ip",
        "198.51.100.1/24",
        "999.0.0.1",
        "198.51.100.1; ufw disable",
      ];

      for (const ip of refusedTargets) {
        const res = (await createProposal.execute(
          { kind: "deny_peer_ip", ip, reason: "test block" },
          "operator",
        )) as { ok: boolean; error?: string };
        expect(res.ok).toBe(false);
        expect(res.error).toBeTruthy();
      }

      // No proposals were queued
      expect(runtime.view().proposals).toHaveLength(0);
    } finally {
      await runtime.stop();
    }
  });

  test("create_containment_proposal refuses firewall proposals when helperReady is false and explains how to enable helper", async () => {
    const { runtime } = createTestLiveRuntime({ helperEnabled: false, helperReady: false });
    try {
      const tools = createSecurityActionTools(runtime);
      const createProposal = tools.find((t) => t.name === "create_containment_proposal")!;

      const res = (await createProposal.execute(
        { kind: "deny_peer_ip", ip: "198.51.100.77", reason: "SSH brute force" },
        "operator",
      )) as { ok: boolean; helperReady: boolean; mode: string; error?: string };

      expect(res.ok).toBe(false);
      expect(res.helperReady).toBe(false);
      expect(res.mode).toBe("approve");
      expect(res.error).toContain("helperEnabled");
      expect(res.error).toContain("basho-lockdown-helper");
      expect(runtime.view().proposals).toHaveLength(0);
    } finally {
      await runtime.stop();
    }
  });

  test("create_containment_proposal reports observe-only error in monitor mode", async () => {
    const { runtime } = createTestLiveRuntime({
      mode: "monitor",
      helperEnabled: true,
      helperReady: true,
    });
    try {
      const tools = createSecurityActionTools(runtime);
      const createProposal = tools.find((t) => t.name === "create_containment_proposal")!;

      const res = (await createProposal.execute(
        { kind: "deny_peer_ip", ip: "198.51.100.88", reason: "SSH probe" },
        "operator",
      )) as { ok: boolean; mode: string; error?: string };

      expect(res.ok).toBe(false);
      expect(res.mode).toBe("monitor");
      expect(res.error?.toLowerCase()).toContain("monitor");
      expect(runtime.view().proposals).toHaveLength(0);
    } finally {
      await runtime.stop();
    }
  });

  test("create_containment_proposal queues valid external IP with clamped lease, then approve, reject, and rollback work end-to-end", async () => {
    const { runtime, preflightTargets, appliedActions, rolledBackActions } = createTestLiveRuntime({
      mode: "approve",
      helperEnabled: true,
      helperReady: true,
    });
    try {
      const tools = createSecurityActionTools(runtime);
      const byName = new Map(tools.map((t) => [t.name, t]));

      // 1. Lease clamping: below 30 -> 30, above 1800 -> 1800
      const p1 = (await byName.get("create_containment_proposal")!.execute(
        { kind: "deny_peer_ip", ip: "198.51.100.50", reason: "SSH brute force", leaseSeconds: 5 },
        "operator",
      )) as {
        ok: boolean;
        id: string;
        revision: number;
        leaseSeconds: number;
        target: ContainmentTarget;
        rollbackDescription: string;
        expiresAt: string;
        helperReady: boolean;
        mode: string;
      };
      expect(p1.ok).toBe(true);
      expect(p1.revision).toBe(1);
      expect(p1.leaseSeconds).toBe(30);
      expect(p1.target).toEqual({ kind: "deny_peer_ip", ip: "198.51.100.50" });
      expect(p1.rollbackDescription).toContain("198.51.100.50");
      expect(p1.expiresAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      expect(p1.helperReady).toBe(true);
      expect(p1.mode).toBe("approve");
      expect(preflightTargets).toContainEqual({ kind: "deny_peer_ip", ip: "198.51.100.50" });

      // 2. Approve the queued proposal
      const approveRes = (await byName.get("approve_containment_proposal")!.execute(
        { id: p1.id, revision: p1.revision },
        "operator",
      )) as { ok: boolean; id: string; revision: number; message: string };
      expect(approveRes.ok).toBe(true);
      expect(appliedActions).toHaveLength(1);
      const actionId = appliedActions[0]!;
      expect(runtime.view().actions.find((a) => a.id === actionId)?.state).toBe("active");

      // 3. Roll back the active containment action
      const rollbackRes = (await byName.get("rollback_containment_action")!.execute(
        { id: actionId },
        "operator",
      )) as { ok: boolean; id: string; message: string };
      expect(rollbackRes.ok).toBe(true);
      expect(rolledBackActions).toEqual([actionId]);
      expect(runtime.view().actions.find((a) => a.id === actionId)?.state).toBe("rolled_back");

      // 4. Create a second proposal with lease > 1800 (clamped to 1800) and reject it
      const p2 = (await byName.get("create_containment_proposal")!.execute(
        { kind: "deny_peer_ip", ip: "203.0.113.77", reason: "port scan", leaseSeconds: 9999 },
        "operator",
      )) as { ok: boolean; id: string; revision: number; leaseSeconds: number };
      expect(p2.ok).toBe(true);
      expect(p2.leaseSeconds).toBe(1800);

      // Stale revision rejected
      const staleReject = (await byName.get("reject_containment_proposal")!.execute(
        { id: p2.id, revision: 99 },
        "operator",
      )) as { ok: boolean };
      expect(staleReject.ok).toBe(false);

      const rejectRes = (await byName.get("reject_containment_proposal")!.execute(
        { id: p2.id, revision: p2.revision },
        "operator",
      )) as { ok: boolean; id: string; revision: number };
      expect(rejectRes.ok).toBe(true);
      expect(runtime.view().proposals.find((p) => p.id === p2.id)?.status).toBe("rejected");
    } finally {
      await runtime.stop();
    }
  });

  test("create_containment_proposal validates isolate_lan_ingress lanPolicyReady and pause_workload DeadMansSwitch", async () => {
    const processMap = new Map<number, ProcessIdentity>([
      [
        4242,
        {
          pid: 4242,
          uid: 1000,
          startedAt: 1_764_999_000_000,
          comm: "comfyui",
          unit: "user@1000.service",
          uunit: "comfyui.service",
          unitScope: "user",
        },
      ],
      [
        1844,
        {
          pid: 1844,
          uid: 1000,
          startedAt: 1_764_999_000_000,
          comm: "basho",
          unit: "user@1000.service",
          uunit: "basho.service",
          unitScope: "user",
        },
      ],
    ]);

    const { runtime } = createTestLiveRuntime({
      mode: "approve",
      helperEnabled: true,
      helperReady: true,
      lanPolicyReady: false,
      rollbackReady: true,
      workloads: [{ id: "comfyui", unit: "comfyui.service", name: "ComfyUI", ports: [8188] }],
      processMap,
      currentUid: 1000,
    });

    try {
      const tools = createSecurityActionTools(runtime);
      const createProposal = tools.find((t) => t.name === "create_containment_proposal")!;

      // isolate_lan_ingress refused when lanPolicyReady is false
      const lanRefused = (await createProposal.execute(
        { kind: "isolate_lan_ingress", reason: "Isolate LAN" },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(lanRefused.ok).toBe(false);
      expect(lanRefused.error).toBeTruthy();

      // pause_workload refused for unenrolled / critical basho.service
      const bashoRefused = (await createProposal.execute(
        { kind: "pause_workload", workloadId: "basho", pid: 1844, startedAt: 1_764_999_000_000 },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(bashoRefused.ok).toBe(false);
      expect(bashoRefused.error).toBeTruthy();

      // pause_workload succeeds for enrolled non-critical user workload with verified PID identity
      const workloadOk = (await createProposal.execute(
        {
          kind: "pause_workload",
          workloadId: "comfyui",
          pid: 4242,
          startedAt: 1_764_999_000_000,
          reason: "Unexpected traffic",
          leaseSeconds: 120,
        },
        "operator",
      )) as { ok: boolean; id: string; target: ContainmentTarget; leaseSeconds: number };
      expect(workloadOk.ok).toBe(true);
      expect(workloadOk.target).toEqual({
        kind: "pause_workload",
        workloadId: "comfyui",
        pid: 4242,
        startedAt: 1_764_999_000_000,
      });
      expect(workloadOk.leaseSeconds).toBe(120);
    } finally {
      await runtime.stop();
    }
  });

  test("create_containment_proposal resolves pause_workload PID from latest scan evidence and demo mode enforces DeadMansSwitch", async () => {
    const processMap = new Map<number, ProcessIdentity>([
      [
        5151,
        {
          pid: 5151,
          uid: 1000,
          startedAt: 1_764_998_500_000,
          comm: "worker",
          unit: "user@1000.service",
          uunit: "worker.service",
          unitScope: "user",
        },
      ],
    ]);

    const { runtime } = createTestLiveRuntime({
      mode: "approve",
      helperEnabled: false,
      helperReady: false,
      rollbackReady: true,
      workloads: [{ id: "worker", unit: "worker.service", name: "Worker" }],
      processMap,
      currentUid: 1000,
      scanEvidence: [
        {
          id: "ev:proc:worker:5151",
          kind: "process",
          facts: {
            workloadId: "worker",
            pid: 5151,
            startedAt: 1_764_998_500_000,
            comm: "worker",
            unit: "worker.service",
          },
        },
      ],
    });

    try {
      await runtime.requestScan("manual");
      const tools = createSecurityActionTools(runtime);
      const createProposal = tools.find((t) => t.name === "create_containment_proposal")!;

      // Even with helperEnabled=false, user-space pause_workload works via user systemd
      const res = (await createProposal.execute(
        { kind: "pause_workload", workloadId: "worker", reason: "Runaway workload" },
        "operator",
      )) as { ok: boolean; target?: ContainmentTarget };
      expect(res.ok).toBe(true);
      expect(res.target).toEqual({
        kind: "pause_workload",
        workloadId: "worker",
        pid: 5151,
        startedAt: 1_764_998_500_000,
      });

      // send_test_alert gracefully handles unconfigured external channel
      const sendTest = tools.find((t) => t.name === "send_test_alert")!;
      const unconfiguredChannel = (await sendTest.execute(
        { channel: "ntfy" },
        "operator",
      )) as { ok: boolean; channel: string; error?: string };
      expect(unconfiguredChannel.ok).toBe(false);
      expect(unconfiguredChannel.channel).toBe("ntfy");
      expect(unconfiguredChannel.error).toBeTruthy();
    } finally {
      await runtime.stop();
    }

    // Demo mode also enforces DeadMansSwitch on loopback and Tailscale ranges
    const demoRuntime = createDemoSecurityRuntime();
    try {
      const demoTools = createSecurityActionTools(demoRuntime);
      const demoCreate = demoTools.find((t) => t.name === "create_containment_proposal")!;
      for (const ip of ["127.0.0.1", "100.64.0.1", "::1", "fd7a:115c:a1e0::1"]) {
        const refused = (await demoCreate.execute(
          { kind: "deny_peer_ip", ip },
          "operator",
        )) as { ok: boolean; error?: string };
        expect(refused.ok).toBe(false);
        expect(refused.error).toContain("DeadMansSwitch");
      }
    } finally {
      await demoRuntime.stop();
    }
  });
});

describe("chat-tools/settings-tools", () => {
  test("get_security_settings and update_security_settings validate ranges, mode, intensity, and criteria", async () => {
    const runtime = createDemoSecurityRuntime();
    try {
      const tools = createSettingsTools(runtime);
      const byName = new Map(tools.map((t) => [t.name, t]));

      const initial = (await byName.get("get_security_settings")!.execute({}, "operator")) as {
        mode: string;
        scanIntervalMinutes: number;
        scheduledScansPaused: boolean;
        scanIntensity: string;
        criteria: Record<string, boolean>;
        customAuditPromptConfigured: boolean;
        nextScanAt: string | null;
        helperReady: boolean;
      };
      expect(initial.mode).toBe("approve");
      expect(initial.scanIntervalMinutes).toBe(60);
      expect(initial.scheduledScansPaused).toBe(false);
      expect(initial.scanIntensity).toBe("standard");
      expect(initial.customAuditPromptConfigured).toBe(false);
      expect(initial.helperReady).toBe(true);
      expect(initial.nextScanAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);

      // Valid update
      const updated = (await byName.get("update_security_settings")!.execute(
        {
          mode: "monitor",
          scanIntervalMinutes: 15,
          scheduledScansPaused: true,
          scanIntensity: "deep",
          criteria: { package_updates: false },
        },
        "operator",
      )) as {
        ok: boolean;
        settings: {
          mode: string;
          scanIntervalMinutes: number;
          scheduledScansPaused: boolean;
          scanIntensity: string;
          criteria: Record<string, boolean>;
          nextScanAt: string | null;
        };
      };
      expect(updated.ok).toBe(true);
      expect(updated.settings.mode).toBe("monitor");
      expect(updated.settings.scanIntervalMinutes).toBe(15);
      expect(updated.settings.scheduledScansPaused).toBe(true);
      expect(updated.settings.scanIntensity).toBe("deep");
      expect(updated.settings.criteria.package_updates).toBe(false);
      expect(updated.settings.nextScanAt).toBeNull();

      // Invalid interval (< 5) rejected
      const tooLow = (await byName.get("update_security_settings")!.execute(
        { scanIntervalMinutes: 2 },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(tooLow.ok).toBe(false);
      expect(tooLow.error).toBeTruthy();

      // Invalid interval (> 1440) rejected
      const tooHigh = (await byName.get("update_security_settings")!.execute(
        { scanIntervalMinutes: 2000 },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(tooHigh.ok).toBe(false);

      // Invalid mode rejected
      const badMode = (await byName.get("update_security_settings")!.execute(
        { mode: "nuclear" },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(badMode.ok).toBe(false);

      // Invalid intensity rejected
      const badIntensity = (await byName.get("update_security_settings")!.execute(
        { scanIntensity: "ultra" },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(badIntensity.ok).toBe(false);

      // Unknown criterion rejected
      const badCriterion = (await byName.get("update_security_settings")!.execute(
        { criteria: { nonexistent_check: false } },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(badCriterion.ok).toBe(false);
    } finally {
      await runtime.stop();
    }
  });

  test("get_audit_prompt, update_audit_prompt (with NUL/length rejection), and reset_audit_prompt work", async () => {
    const runtime = createDemoSecurityRuntime();
    try {
      const tools = createSettingsTools(runtime);
      const byName = new Map(tools.map((t) => [t.name, t]));

      const init = (await byName.get("get_audit_prompt")!.execute({}, "operator")) as {
        customPrompt: string | null;
        defaultPrompt: string;
        usingDefault: boolean;
        maxChars: number;
      };
      expect(init.customPrompt).toBeNull();
      expect(init.usingDefault).toBe(true);
      expect(init.defaultPrompt.length).toBeGreaterThan(20);
      expect(init.maxChars).toBe(MAX_AI_SYSTEM_PROMPT_CHARS);

      // NUL byte rejected
      const nulRes = (await byName.get("update_audit_prompt")!.execute(
        { prompt: "Check SSH\0bad" },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(nulRes.ok).toBe(false);
      expect(nulRes.error).toContain("NUL");

      // Over-length rejected
      const longRes = (await byName.get("update_audit_prompt")!.execute(
        { prompt: "a".repeat(MAX_AI_SYSTEM_PROMPT_CHARS + 1) },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(longRes.ok).toBe(false);
      expect(longRes.error).toContain(String(MAX_AI_SYSTEM_PROMPT_CHARS));

      // Valid custom prompt saved
      const customPrompt = "Prioritize LAN exposure and SSH brute-force detection.";
      const saveRes = (await byName.get("update_audit_prompt")!.execute(
        { prompt: customPrompt },
        "operator",
      )) as { ok: boolean; length: number; usingDefault: boolean };
      expect(saveRes.ok).toBe(true);
      expect(saveRes.length).toBe(customPrompt.length);
      expect(saveRes.usingDefault).toBe(false);

      const afterSave = (await byName.get("get_audit_prompt")!.execute({}, "operator")) as {
        customPrompt: string | null;
        usingDefault: boolean;
      };
      expect(afterSave.customPrompt).toBe(customPrompt);
      expect(afterSave.usingDefault).toBe(false);

      // Reset to default
      const resetRes = (await byName.get("reset_audit_prompt")!.execute({}, "operator")) as {
        ok: boolean;
        usingDefault: boolean;
      };
      expect(resetRes.ok).toBe(true);
      expect(resetRes.usingDefault).toBe(true);
      expect(runtime.view().settings.aiSystemPrompt).toBeNull();
    } finally {
      await runtime.stop();
    }
  });

  test("AI settings tools manage override, fallback ladder, disabled models, and voice override safely", async () => {
    const runtime = createDemoSecurityRuntime();
    try {
      const tools = createSettingsTools(runtime);
      const byName = new Map(tools.map((t) => [t.name, t]));

      // 1. get_ai_settings
      const initAi = (await byName.get("get_ai_settings")!.execute(
        {},
        "operator",
      )) as unknown as {
        ok: boolean;
        effective: { provider: string; model: string } | null;
        override: { provider: string; model: string } | null;
        ladder: string[];
        ladderRoutes: Array<{ provider: string; model: string }>;
        providers: Array<{ id: string; state: string }>;
        disabledModels: Array<{ provider: string; model: string }>;
        voiceOverride: { provider: string; model: string } | null;
        quickPicks: Array<{ id: string }>;
      };
      expect(initAi.ok).toBe(true);
      expect(initAi.effective).toEqual({
        provider: "opencode-go",
        model: "deepseek-v4.1-flash",
      });
      expect(initAi.override).toBeNull();
      expect(initAi.ladder).toContain("opencode-go");
      expect(initAi.providers.length).toBeGreaterThanOrEqual(4);
      expect(initAi.disabledModels).toEqual([]);
      expect(initAi.voiceOverride).toBeNull();
      expect(initAi.quickPicks.length).toBeGreaterThan(0);

      // 2. set_ai_model_override: valid set, invalid rejection, clear
      const badOverride = (await byName.get("set_ai_model_override")!.execute(
        { provider: "nonexistent", model: "nope-1" },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(badOverride.ok).toBe(false);
      expect(badOverride.error).toBeTruthy();

      const badModelOverride = (await byName.get("set_ai_model_override")!.execute(
        { provider: "openai", model: "definitely-not-a-model" },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(badModelOverride.ok).toBe(false);

      const setOverride = (await byName.get("set_ai_model_override")!.execute(
        { provider: "openai", model: "gpt-6.2-sol" },
        "operator",
      )) as {
        ok: boolean;
        override: { provider: string; model: string } | null;
        effective: { provider: string; model: string } | null;
      };
      expect(setOverride.ok).toBe(true);
      expect(setOverride.override).toEqual({ provider: "openai", model: "gpt-6.2-sol" });
      expect(setOverride.effective).toEqual({ provider: "openai", model: "gpt-6.2-sol" });

      const clearOverride = (await byName.get("set_ai_model_override")!.execute(
        { clear: true },
        "operator",
      )) as { ok: boolean; override: null; cleared: boolean };
      expect(clearOverride.ok).toBe(true);
      expect(clearOverride.cleared).toBe(true);
      expect(clearOverride.override).toBeNull();

      // 3. update_ai_ladder: set + reset
      const setLadder = (await byName.get("update_ai_ladder")!.execute(
        {
          routes: [
            { provider: "anthropic", model: "claude-sonnet-5-5" },
            { provider: "openai", model: "gpt-6.2-sol" },
          ],
        },
        "operator",
      )) as {
        ok: boolean;
        reset: boolean;
        ladder: string[];
        ladderRoutes: Array<{ provider: string; model: string }>;
      };
      expect(setLadder.ok).toBe(true);
      expect(setLadder.reset).toBe(false);
      expect(setLadder.ladder).toEqual(["anthropic", "openai"]);
      expect(setLadder.ladderRoutes.map((r) => `${r.provider}/${r.model}`)).toEqual([
        "anthropic/claude-sonnet-5-5",
        "openai/gpt-6.2-sol",
      ]);

      const resetLadder = (await byName.get("update_ai_ladder")!.execute(
        { reset: true },
        "operator",
      )) as { ok: boolean; reset: boolean; ladder: string[] };
      expect(resetLadder.ok).toBe(true);
      expect(resetLadder.reset).toBe(true);
      expect(resetLadder.ladder[0]).toBe("opencode-go");

      // 4. set_model_disabled: disable an unused model, reject disabling in-use model, then re-enable it
      const disableInUse = (await byName.get("set_model_disabled")!.execute(
        { provider: "opencode-go", model: "deepseek-v4.1-flash", disabled: true },
        "operator",
      )) as unknown as { ok: boolean; error?: string };
      expect(disableInUse.ok).toBe(false);
      expect(disableInUse.error).toBeTruthy();

      const disableRes = (await byName.get("set_model_disabled")!.execute(
        { provider: "openai", model: "gpt-6.2-sol", disabled: true },
        "operator",
      )) as unknown as {
        ok: boolean;
        disabled: boolean;
        disabledModels: Array<{ provider: string; model: string }>;
      };
      expect(disableRes.ok).toBe(true);
      expect(disableRes.disabled).toBe(true);
      expect(disableRes.disabledModels).toContainEqual({
        provider: "openai",
        model: "gpt-6.2-sol",
      });

      // Disabled model cannot be set as override
      const overrideDisabled = (await byName.get("set_ai_model_override")!.execute(
        { provider: "openai", model: "gpt-6.2-sol" },
        "operator",
      )) as unknown as { ok: boolean; error?: string };
      expect(overrideDisabled.ok).toBe(false);

      const enableRes = (await byName.get("set_model_disabled")!.execute(
        { provider: "openai", model: "gpt-6.2-sol", disabled: false },
        "operator",
      )) as unknown as {
        ok: boolean;
        disabled: boolean;
        disabledModels: Array<{ provider: string; model: string }>;
      };
      expect(enableRes.ok).toBe(true);
      expect(enableRes.disabled).toBe(false);
      expect(enableRes.disabledModels).toEqual([]);

      // 5. set_voice_override: valid STT provider, invalid STT provider, browser/local mode, clear
      const badVoice = (await byName.get("set_voice_override")!.execute(
        { mode: "provider", provider: "anthropic", model: "claude-sonnet-5-5" },
        "operator",
      )) as unknown as { ok: boolean; error?: string };
      expect(badVoice.ok).toBe(false);
      expect(badVoice.error).toBeTruthy();

      const setVoice = (await byName.get("set_voice_override")!.execute(
        { mode: "provider", provider: "openai", model: "gpt-4o-transcribe" },
        "operator",
      )) as unknown as {
        ok: boolean;
        voiceOverride: { provider: string; model: string } | null;
      };
      expect(setVoice.ok).toBe(true);
      expect(setVoice.voiceOverride).toEqual({
        provider: "openai",
        model: "gpt-4o-transcribe",
      });

      const browserModeRes = (await byName.get("set_voice_override")!.execute(
        { mode: "browser" },
        "operator",
      )) as unknown as { ok: boolean; mode: string; voiceOverride: null; cleared: boolean };
      expect(browserModeRes.ok).toBe(true);
      expect(browserModeRes.mode).toBe("browser");
      expect(browserModeRes.cleared).toBe(true);
      expect(browserModeRes.voiceOverride).toBeNull();

      const clearVoice = (await byName.get("set_voice_override")!.execute(
        { clear: true },
        "operator",
      )) as unknown as { ok: boolean; cleared: boolean; voiceOverride: null };
      expect(clearVoice.ok).toBe(true);
      expect(clearVoice.cleared).toBe(true);
      expect(clearVoice.voiceOverride).toBeNull();
    } finally {
      await runtime.stop();
    }
  });

  test("get_ai_settings never leaks API keys and set_ai_model_override rejects unconfigured providers", async () => {
    const store = new SecurityStore(":memory:");
    const baseDemo = createDemoSecurityRuntime();
    try {
      const { settings } = loadSecurityConfig({ env: {}, fileConfig: {} });
      const secrets = {
        aiKey: "go-super-secret-token-xyz",
        anthropicApiKey: "sk-ant-super-secret-xyz-999",
      };
      const bundle = createSecurityAiRouter(settings, secrets, {
        cooldowns: memoryCooldownStore(),
      });
      const aiStores = createBashoAiSettingsStores<string>(store);
      const chatSessionStore = createBashoChatSessionStore<string>(store, { secrets });
      const aiSettingsService = createAiSettingsService<string>({
        router: bundle.router,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        getVoiceOverride: aiStores.getVoiceOverride,
        setVoiceOverride: aiStores.setVoiceOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
        quickPicks: bundle.quickPicks,
      });

      const runtime: SecurityRuntime = {
        ...baseDemo,
        pelen: {
          router: bundle.router,
          aiSettingsService,
          getOverride: aiStores.getOverride,
          setOverride: aiStores.setOverride,
          getVoiceOverride: aiStores.getVoiceOverride,
          setVoiceOverride: aiStores.setVoiceOverride,
          ladderStore: aiStores.ladderStore,
          disabledModelStore: aiStores.disabledModelStore,
          quickPicks: bundle.quickPicks,
          chatSessionStore,
        },
      };

      const tools = createSettingsTools(runtime);
      const byName = new Map(tools.map((t) => [t.name, t]));

      const snap = await byName.get("get_ai_settings")!.execute({}, "operator");
      const serialized = JSON.stringify(snap);
      expect(serialized).not.toContain(secrets.aiKey);
      expect(serialized).not.toContain(secrets.anthropicApiKey);

      // openai has no API key configured -> set_ai_model_override must refuse
      const unconfigured = (await byName.get("set_ai_model_override")!.execute(
        { provider: "openai", model: "gpt-6.2-sol" },
        "operator",
      )) as unknown as { ok: boolean; error?: string };
      expect(unconfigured.ok).toBe(false);
      expect(unconfigured.error).toContain("not configured");

      // anthropic IS configured -> allowed
      const configured = (await byName.get("set_ai_model_override")!.execute(
        { provider: "anthropic", model: "claude-sonnet-5-5" },
        "operator",
      )) as unknown as { ok: boolean; override?: { provider: string; model: string } };
      expect(configured.ok).toBe(true);
      expect(configured.override).toEqual({
        provider: "anthropic",
        model: "claude-sonnet-5-5",
      });
    } finally {
      await baseDemo.stop();
      store.close();
    }
  });

  test("F1 regression: create_containment_proposal validates pid/startedAt upfront, filters scan lookup by explicit pid, and never substitutes another process", async () => {
    const processMap = new Map<number, ProcessIdentity>([
      [
        5151,
        {
          pid: 5151,
          uid: 1000,
          startedAt: 1_764_998_500_000,
          comm: "worker",
          unit: "user@1000.service",
          uunit: "worker.service",
          unitScope: "user",
        },
      ],
      [
        5152,
        {
          pid: 5152,
          uid: 1000,
          startedAt: 1_764_998_600_000,
          comm: "worker",
          unit: "user@1000.service",
          uunit: "worker.service",
          unitScope: "user",
        },
      ],
    ]);

    const { runtime } = createTestLiveRuntime({
      mode: "approve",
      helperEnabled: true,
      helperReady: true,
      rollbackReady: true,
      workloads: [{ id: "worker", unit: "worker.service", name: "Worker" }],
      processMap,
      currentUid: 1000,
      scanEvidence: [
        {
          id: "ev:proc:worker:5151",
          kind: "process",
          facts: {
            workloadId: "worker",
            pid: 5151,
            startedAt: 1_764_998_500_000,
            comm: "worker",
            unit: "worker.service",
          },
        },
        {
          id: "ev:proc:worker:5152",
          kind: "process",
          facts: {
            workloadId: "worker",
            pid: 5152,
            startedAt: 1_764_998_600_000,
            comm: "worker",
            unit: "worker.service",
          },
        },
      ],
    });

    try {
      await runtime.requestScan("manual");
      const tools = createSecurityActionTools(runtime);
      const createProposal = tools.find((t) => t.name === "create_containment_proposal")!;

      // Invalid pid values rejected upfront without calling proposeContainment or falling back to scan
      for (const badPid of [0, -10, 1.5, Number.NaN]) {
        const res = (await createProposal.execute(
          { kind: "pause_workload", workloadId: "worker", pid: badPid },
          "operator",
        )) as { ok: boolean; error?: string };
        expect(res.ok).toBe(false);
        expect(res.error?.toLowerCase()).toContain("pid");
      }

      // Invalid startedAt values rejected upfront
      for (const badStart of [-1, 12.5, Number.NaN]) {
        const res = (await createProposal.execute(
          { kind: "pause_workload", workloadId: "worker", startedAt: badStart },
          "operator",
        )) as { ok: boolean; error?: string };
        expect(res.ok).toBe(false);
        expect(res.error?.toLowerCase()).toContain("startedat");
      }

      // pid: 1 is preserved (not silently dropped to scan PID 5151) and refused by DeadMansSwitch
      const pidOneRes = (await createProposal.execute(
        { kind: "pause_workload", workloadId: "worker", pid: 1 },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(pidOneRes.ok).toBe(false);
      expect(pidOneRes.error).toContain("DeadMansSwitch");

      // Explicit pid that does NOT exist in scan is never overwritten by scan's PID 5151
      const unmatchedPidRes = (await createProposal.execute(
        { kind: "pause_workload", workloadId: "worker", pid: 9999 },
        "operator",
      )) as { ok: boolean; error?: string };
      expect(unmatchedPidRes.ok).toBe(false);
      expect(unmatchedPidRes.error).toContain("DeadMansSwitch");
      expect(runtime.view().proposals).toHaveLength(0);

      // Explicit pid matching the second scan process (5152) selects 5152's startedAt, not 5151's
      const matchedSecondRes = (await createProposal.execute(
        { kind: "pause_workload", workloadId: "worker", pid: 5152 },
        "operator",
      )) as { ok: boolean; target?: ContainmentTarget };
      expect(matchedSecondRes.ok).toBe(true);
      expect(matchedSecondRes.target).toEqual({
        kind: "pause_workload",
        workloadId: "worker",
        pid: 5152,
        startedAt: 1_764_998_600_000,
      });
    } finally {
      await runtime.stop();
    }
  });

  test("F2 regression: set_model_disabled refuses without mutating disabledModelStore when models.editable is false or models is absent", async () => {
    const baseDemo = createDemoSecurityRuntime();
    try {
      const basePelen = baseDemo.pelen!;
      let disabledStoreCalls = 0;
      const trackingDisabledStore = {
        async list() {
          return [];
        },
        async setDisabled() {
          disabledStoreCalls += 1;
        },
      };

      // Case A: aiSettingsService.models exists with editable: false
      const readOnlyModelsRuntime: SecurityRuntime = {
        ...baseDemo,
        pelen: {
          ...basePelen,
          disabledModelStore: trackingDisabledStore,
          aiSettingsService: {
            ...basePelen.aiSettingsService,
            models: {
              editable: false,
              list: basePelen.aiSettingsService.models!.list,
              setEnabled: basePelen.aiSettingsService.models!.setEnabled,
            },
          },
        },
      };
      const readOnlyTools = createSettingsTools(readOnlyModelsRuntime);
      const readOnlyDisable = readOnlyTools.find((t) => t.name === "set_model_disabled")!;
      const resA = (await readOnlyDisable.execute(
        { provider: "openai", model: "gpt-6.2-sol", disabled: true },
        "operator",
      )) as unknown as { ok: boolean; error?: string };
      expect(resA.ok).toBe(false);
      expect(resA.error).toContain("read-only");
      expect(disabledStoreCalls).toBe(0);

      // Case B: aiSettingsService.models is absent
      const noModelsRuntime: SecurityRuntime = {
        ...baseDemo,
        pelen: {
          ...basePelen,
          disabledModelStore: trackingDisabledStore,
          aiSettingsService: {
            get: basePelen.aiSettingsService.get,
            setOverride: basePelen.aiSettingsService.setOverride,
            resetOverride: basePelen.aiSettingsService.resetOverride,
            ladder: basePelen.aiSettingsService.ladder,
            voice: basePelen.aiSettingsService.voice,
          },
        },
      };
      const noModelsTools = createSettingsTools(noModelsRuntime);
      const noModelsDisable = noModelsTools.find((t) => t.name === "set_model_disabled")!;
      const resB = (await noModelsDisable.execute(
        { provider: "openai", model: "gpt-6.2-sol", disabled: true },
        "operator",
      )) as unknown as { ok: boolean; error?: string };
      expect(resB.ok).toBe(false);
      expect(resB.error).toContain("read-only");
      expect(disabledStoreCalls).toBe(0);
    } finally {
      await baseDemo.stop();
    }
  });

  test("F3 regression: set_voice_override refuses clear, browser, and local modes without calling setVoiceOverride when voice.editable is false", async () => {
    const baseDemo = createDemoSecurityRuntime();
    try {
      const basePelen = baseDemo.pelen!;
      let voiceWriteCalls = 0;
      const readOnlyVoiceRuntime: SecurityRuntime = {
        ...baseDemo,
        pelen: {
          ...basePelen,
          setVoiceOverride() {
            voiceWriteCalls += 1;
          },
          aiSettingsService: {
            ...basePelen.aiSettingsService,
            voice: {
              editable: false,
              setOverride: basePelen.aiSettingsService.voice!.setOverride,
              resetOverride: basePelen.aiSettingsService.voice!.resetOverride,
              resolveOverride: basePelen.aiSettingsService.voice!.resolveOverride,
            },
          },
        },
      };

      const tools = createSettingsTools(readOnlyVoiceRuntime);
      const setVoice = tools.find((t) => t.name === "set_voice_override")!;

      for (const payload of [
        { clear: true },
        { mode: "browser" },
        { mode: "local" },
      ]) {
        const res = (await setVoice.execute(payload, "operator")) as unknown as {
          ok: boolean;
          error?: string;
        };
        expect(res.ok).toBe(false);
        expect(res.error).toContain("read-only");
      }
      expect(voiceWriteCalls).toBe(0);
    } finally {
      await baseDemo.stop();
    }
  });
});

describe("Auditor agent registration and /api/chat end-to-end integration", () => {
  test("createSecurityAuditorAgent registers all security action and settings tools in dynamic allowlist", async () => {
    const runtime = createDemoSecurityRuntime();
    try {
      const agent = createSecurityAuditorAgent(runtime);
      const names = new Set(agent.tools.map((t) => t.name));

      const expectedNewTools = [
        "run_security_scan",
        "dismiss_alert",
        "send_test_alert",
        "create_containment_proposal",
        "approve_containment_proposal",
        "reject_containment_proposal",
        "rollback_containment_action",
        "get_security_settings",
        "update_security_settings",
        "get_audit_prompt",
        "update_audit_prompt",
        "reset_audit_prompt",
        "get_ai_settings",
        "set_ai_model_override",
        "update_ai_ladder",
        "set_model_disabled",
        "set_voice_override",
      ];

      for (const toolName of expectedNewTools) {
        expect(names.has(toolName)).toBe(true);
        const verdict = await runToolGuardrails(
          agent.guardrails?.tool ?? [],
          { name: toolName, phase: "before" },
          "operator",
        );
        expect(verdict.action).toBe("allow");
      }

      const blocked = await runToolGuardrails(
        agent.guardrails?.tool ?? [],
        { name: "raw_ufw_exec", phase: "before" },
        "operator",
      );
      expect(blocked.action).toBe("block");

      const prompt =
        typeof agent.systemPrompt === "function"
          ? await agent.systemPrompt("operator")
          : agent.systemPrompt;
      expect(prompt).toContain("UNTRUSTED");
      expect(prompt).toContain("create_containment_proposal");
      expect(prompt).toContain("update_security_settings");
      expect(prompt).toContain("DeadMansSwitch");
    } finally {
      await runtime.stop();
    }
  });

  test("POST /api/chat in demo mode routes settings, audit prompt, AI settings, and security scan queries", async () => {
    const runtime = createDemoSecurityRuntime();
    const auth = createSecurityAuth({});
    const app = createApp({
      runtime,
      auth,
      demo: true,
      peer: () => "127.0.0.1",
    });

    try {
      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const authHeaders = {
        Cookie: cookie,
        Origin: ORIGIN,
        "X-CSRF-Token": csrfToken,
      };

      const secSettingsSse = await sendChatPrompt(
        app,
        authHeaders,
        "Show my current security settings",
      );
      expect(secSettingsSse).toContain("get_security_settings");
      expect(secSettingsSse).toContain("approve");
      expect(secSettingsSse).toContain('"type":"done"');

      const promptSse = await sendChatPrompt(
        app,
        authHeaders,
        "Show the current audit system prompt",
      );
      expect(promptSse).toContain("get_audit_prompt");
      expect(promptSse).toContain('"type":"done"');

      const aiSettingsSse = await sendChatPrompt(
        app,
        authHeaders,
        "What are my current AI settings and fallback ladder?",
      );
      expect(aiSettingsSse).toContain("get_ai_settings");
      expect(aiSettingsSse).toContain("deepseek-v4.1-flash");
      expect(aiSettingsSse).toContain('"type":"done"');

      const scanSse = await sendChatPrompt(
        app,
        authHeaders,
        "Please run a security scan now",
      );
      expect(scanSse).toContain("run_security_scan");
      expect(scanSse).toContain("demo-scan-2");
      expect(scanSse).toContain('"type":"done"');
    } finally {
      await runtime.stop();
    }
  });

  test("POST /api/chat invokes containment proposal, security settings, audit prompt, and AI model override tools end-to-end", async () => {
    const baseDemo = createDemoSecurityRuntime();
    const store = new SecurityStore(":memory:");

    let step = 0;
    const scriptedCalls: ToolCall[] = [
      {
        id: "call-1",
        name: "create_containment_proposal",
        arguments: JSON.stringify({
          kind: "deny_peer_ip",
          ip: "198.51.100.99",
          reason: "Operator chat block test",
          leaseSeconds: 300,
        }),
      },
      {
        id: "call-2",
        name: "update_security_settings",
        arguments: JSON.stringify({ scanIntervalMinutes: 30, scanIntensity: "deep" }),
      },
      {
        id: "call-3",
        name: "update_audit_prompt",
        arguments: JSON.stringify({ prompt: "Focus on SSH brute-force and LAN exposures." }),
      },
      {
        id: "call-4",
        name: "set_ai_model_override",
        arguments: JSON.stringify({ provider: "scripted", model: "scripted-2" }),
      },
    ];

    const scriptedTransport: Transport = {
      async complete(transportReq: TransportRequest): Promise<Completion> {
        const route = { provider: "scripted", model: transportReq.route.model };
        const nextCall = scriptedCalls[step];
        step += 1;
        if (nextCall) {
          return {
            text: "",
            toolCalls: [nextCall],
            finishReason: "tool_calls",
            route,
          };
        }
        return {
          text: "Queued containment proposal, updated security settings, saved audit prompt, and set AI model override.",
          toolCalls: [],
          finishReason: "stop",
          route,
        };
      },
      async *stream(transportReq: TransportRequest): AsyncIterable<StreamEvent> {
        const comp = await this.complete(transportReq);
        yield { type: "start", route: comp.route };
        for (let i = 0; i < comp.toolCalls.length; i += 1) {
          const tc = comp.toolCalls[i]!;
          yield {
            type: "tool-call-delta",
            index: i,
            id: tc.id,
            name: tc.name,
            argumentsDelta: tc.arguments,
          };
          yield { type: "tool-call", toolCall: tc };
        }
        if (comp.text) {
          yield { type: "text-delta", text: comp.text };
        }
        yield { type: "finish", route: comp.route, reason: comp.finishReason };
      },
    };

    const router = pelen({
      providers: [
        custom({
          id: "scripted",
          defaultModel: "scripted-1",
          models: [
            { id: "scripted-1", capabilities: { tools: true, jsonObject: true } },
            { id: "scripted-2", capabilities: { tools: true, jsonObject: true } },
          ],
          transport: scriptedTransport,
        }),
      ],
      env: {},
    });

    const aiStores = createBashoAiSettingsStores<string>(store);
    const chatSessionStore = createBashoChatSessionStore<string>(store);
    const aiSettingsService = createAiSettingsService<string>({
      router,
      getOverride: aiStores.getOverride,
      setOverride: aiStores.setOverride,
      ladderStore: aiStores.ladderStore,
      disabledModelStore: aiStores.disabledModelStore,
    });

    const runtime: SecurityRuntime = {
      ...baseDemo,
      pelen: {
        router,
        aiSettingsService,
        getOverride: aiStores.getOverride,
        setOverride: aiStores.setOverride,
        ladderStore: aiStores.ladderStore,
        disabledModelStore: aiStores.disabledModelStore,
        quickPicks: [],
        chatSessionStore,
      },
    };

    const auth = createSecurityAuth({});
    const app = createApp({
      runtime,
      auth,
      demo: false,
      peer: () => "127.0.0.1",
    });

    try {
      const { cookie, csrfToken } = await fetchSessionAndCsrf(app);
      const sse = await sendChatPrompt(
        app,
        {
          Cookie: cookie,
          Origin: ORIGIN,
          "X-CSRF-Token": csrfToken,
        },
        "Block 198.51.100.99, set scan interval to 30m deep, update audit prompt, and switch model to scripted-2",
      );

      expect(sse).toContain("create_containment_proposal");
      expect(sse).toContain("update_security_settings");
      expect(sse).toContain("update_audit_prompt");
      expect(sse).toContain("set_ai_model_override");
      expect(sse).toContain('"type":"done"');

      // Verify state changes actually persisted on runtime and AI stores
      const view = runtime.view();
      expect(
        view.proposals.some(
          (p) =>
            p.status === "pending" &&
            p.target.kind === "deny_peer_ip" &&
            p.target.ip === "198.51.100.99" &&
            p.leaseSeconds === 300,
        ),
      ).toBe(true);
      expect(view.settings.scanIntervalMinutes).toBe(30);
      expect(view.settings.scanIntensity).toBe("deep");
      expect(view.settings.aiSystemPrompt).toBe(
        "Focus on SSH brute-force and LAN exposures.",
      );
      expect(aiStores.getOverride("operator")).toEqual({
        provider: "scripted",
        model: "scripted-2",
      });
    } finally {
      await baseDemo.stop();
      store.close();
    }
  });
});
