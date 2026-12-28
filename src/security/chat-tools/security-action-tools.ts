import { defineTool } from "@pelen/kit/ai";
import { redactSecrets } from "../config";
import { canonicalizeIp, clampContainmentLeaseSeconds } from "../lockdown";
import type { SecurityRuntime } from "../runtime";
import {
  alertChannels,
  type AlertChannel,
  type ContainmentTarget,
} from "../types";
import { isPlainObject } from "./exec";

const ALERT_CHANNEL_SET = new Set<string>(alertChannels);
const CONTAINMENT_KINDS = new Set<string>([
  "deny_peer_ip",
  "isolate_lan_ingress",
  "pause_workload",
]);
const DEFAULT_LEASE_FALLBACK_SECONDS = 600;

export interface SecurityActionToolsDeps {
  redactError?: (message: string) => string;
}

function sanitizeErrorMessage(
  error: unknown,
  redactError?: (message: string) => string,
): string {
  const raw = error instanceof Error ? error.message : String(error);
  const afterCustom = redactError ? redactError(raw) : raw;
  return redactSecrets(afterCustom, {});
}

function resolveWorkloadIdentityFromScan(
  runtime: SecurityRuntime,
  workloadId: string,
  filter?: { pid?: number; startedAt?: number },
): { pid: number; startedAt: number } | null {
  const scan = runtime.view().latestScan;
  if (!scan) return null;
  for (const ev of scan.snapshot.evidence) {
    if (ev.kind !== "process") continue;
    if (ev.facts.workloadId !== workloadId) continue;
    const pid = ev.facts.pid;
    const startedAt = ev.facts.startedAt;
    if (
      typeof pid === "number" &&
      Number.isSafeInteger(pid) &&
      pid > 1 &&
      typeof startedAt === "number" &&
      Number.isSafeInteger(startedAt) &&
      startedAt > 0
    ) {
      if (filter?.pid !== undefined && pid !== filter.pid) {
        continue;
      }
      if (filter?.startedAt !== undefined && startedAt !== filter.startedAt) {
        continue;
      }
      return { pid, startedAt };
    }
  }
  return null;
}

export function createSecurityActionTools(
  runtime: SecurityRuntime,
  deps: SecurityActionToolsDeps = {},
) {
  const redactError = deps.redactError ?? runtime.pelen?.redactError;

  const runSecurityScan = defineTool({
    name: "run_security_scan",
    description:
      "Trigger an immediate manual host security posture and AI scan and return the scan summary, verdict, findings count, exposure count, and check status counts. Only invoke when the operator explicitly asks.",
    activityLabel: "Running manual security scan",
    jsonSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: async () => {
      try {
        const scan = await runtime.requestScan("manual");
        const checkCounts = { pass: 0, warn: 0, fail: 0, unknown: 0, disabled: 0 };
        for (const check of scan.snapshot.checks) {
          checkCounts[check.status] += 1;
        }
        return {
          ok: true,
          scanId: scan.id,
          finishedAt: new Date(scan.finishedAt).toISOString(),
          verdict: scan.verdict ?? null,
          findingsCount: scan.findings.length,
          exposureCount: scan.exposure.length,
          checkCounts,
          aiStatus: scan.aiStatus,
        };
      } catch (error) {
        return {
          ok: false,
          error: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const dismissAlert = defineTool({
    name: "dismiss_alert",
    description:
      "Dismiss an active security alert by its alert ID. Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      const id = typeof rec.id === "string" && rec.id.trim() ? rec.id.trim() : "alert";
      return `Dismissing alert ${id}`;
    },
    jsonSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
      },
      required: ["id"],
      additionalProperties: false,
    },
    execute: (rawInput: { id?: string }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const id = typeof input.id === "string" ? input.id.trim() : "";
      if (!id) {
        return {
          ok: false,
          id: "",
          error: "A non-empty alert id is required.",
        };
      }
      try {
        const ok = runtime.dismissAlert(id);
        return ok
          ? { ok: true, id, message: `Dismissed alert ${id}.` }
          : {
              ok: false,
              id,
              error: `Alert "${id}" was not found or has already been dismissed.`,
            };
      } catch (error) {
        return {
          ok: false,
          id,
          error: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const sendTestAlert = defineTool({
    name: "send_test_alert",
    description:
      "Send a test security alert through a configured notification channel (in-app, desktop, ntfy, discord, or telegram), or all ready configured channels when omitted. Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      const ch = typeof rec.channel === "string" && rec.channel ? rec.channel : "default";
      return `Sending test alert (${ch})`;
    },
    jsonSchema: {
      type: "object",
      properties: {
        channel: {
          type: "string",
          enum: ["in-app", "desktop", "ntfy", "discord", "telegram"],
        },
      },
      additionalProperties: false,
    },
    execute: (rawInput: { channel?: string }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      let channel: AlertChannel | undefined;
      if (input.channel !== undefined) {
        if (typeof input.channel !== "string" || !ALERT_CHANNEL_SET.has(input.channel)) {
          return {
            ok: false,
            channel: typeof input.channel === "string" ? input.channel : "",
            error: `Invalid alert channel. Expected one of: ${alertChannels.join(", ")}.`,
          };
        }
        channel = input.channel as AlertChannel;
      }

      try {
        const alertId = runtime.sendTestAlert(channel);
        return {
          ok: true,
          alertId,
          channel: channel ?? "default",
        };
      } catch (error) {
        return {
          ok: false,
          channel: channel ?? "default",
          error: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const createContainmentProposal = defineTool({
    name: "create_containment_proposal",
    description:
      "Create a guardrailed, lease-backed containment proposal (deny_peer_ip, isolate_lan_ingress, or pause_workload) routed through DeadMansSwitch and LockdownAdapter preflight. Protected ranges (loopback, Tailscale tailnet, basho.service, sshd, critical units) are always refused. Queues a pending proposal for operator approval. Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      const kind = typeof rec.kind === "string" ? rec.kind : "containment";
      return `Creating ${kind} containment proposal`;
    },
    jsonSchema: {
      type: "object",
      properties: {
        kind: {
          type: "string",
          enum: ["deny_peer_ip", "isolate_lan_ingress", "pause_workload"],
        },
        ip: { type: "string" },
        workloadId: { type: "string" },
        pid: { type: "integer", minimum: 2 },
        startedAt: { type: "integer", minimum: 1 },
        reason: { type: "string" },
        leaseSeconds: { type: "integer", minimum: 30, maximum: 1800 },
      },
      required: ["kind"],
      additionalProperties: false,
    },
    execute: async (rawInput: {
      kind?: string;
      ip?: string;
      workloadId?: string;
      pid?: number;
      startedAt?: number;
      reason?: string;
      leaseSeconds?: number;
    }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const view = runtime.view();
      const mode = view.settings.mode;
      const helperReady = view.helperReady;

      const kind = typeof input.kind === "string" ? input.kind.trim() : "";
      if (!CONTAINMENT_KINDS.has(kind)) {
        return {
          ok: false,
          error:
            'Invalid containment kind. Expected one of: "deny_peer_ip", "isolate_lan_ingress", "pause_workload".',
          helperReady,
          mode,
        };
      }

      let leaseSeconds: number | undefined;
      if (input.leaseSeconds !== undefined) {
        if (typeof input.leaseSeconds !== "number" || !Number.isFinite(input.leaseSeconds)) {
          return {
            ok: false,
            error: "leaseSeconds must be a finite number between 30 and 1800.",
            helperReady,
            mode,
          };
        }
        leaseSeconds = clampContainmentLeaseSeconds(
          input.leaseSeconds,
          DEFAULT_LEASE_FALLBACK_SECONDS,
        );
      }

      const reason =
        typeof input.reason === "string" && input.reason.trim().length > 0
          ? input.reason.trim().slice(0, 500)
          : "Operator requested containment via chat.";

      let target: ContainmentTarget;
      if (kind === "deny_peer_ip") {
        const rawIp = typeof input.ip === "string" ? input.ip.trim() : "";
        if (!rawIp) {
          return {
            ok: false,
            error: "A valid IPv4 or IPv6 address is required for deny_peer_ip.",
            helperReady,
            mode,
          };
        }
        const canonical = canonicalizeIp(rawIp);
        if (!canonical) {
          return {
            ok: false,
            error:
              "Invalid IP address: expected a strict IPv4 or IPv6 address (no CIDR suffix, zone ID, or whitespace).",
            helperReady,
            mode,
          };
        }
        target = { kind: "deny_peer_ip", ip: canonical };
      } else if (kind === "pause_workload") {
        const workloadId =
          typeof input.workloadId === "string" ? input.workloadId.trim() : "";
        if (!workloadId) {
          return {
            ok: false,
            error: "An enrolled workloadId is required for pause_workload.",
            helperReady,
            mode,
          };
        }
        let explicitPid: number | undefined;
        if (input.pid !== undefined) {
          if (
            typeof input.pid !== "number" ||
            !Number.isSafeInteger(input.pid) ||
            input.pid < 1
          ) {
            return {
              ok: false,
              error: "Invalid pid: expected a positive safe integer.",
              helperReady,
              mode,
            };
          }
          explicitPid = input.pid;
        }

        let explicitStartedAt: number | undefined;
        if (input.startedAt !== undefined) {
          if (
            typeof input.startedAt !== "number" ||
            !Number.isSafeInteger(input.startedAt) ||
            input.startedAt < 0
          ) {
            return {
              ok: false,
              error: "Invalid startedAt: expected a non-negative safe integer timestamp.",
              helperReady,
              mode,
            };
          }
          explicitStartedAt = input.startedAt;
        }

        const fromScan =
          explicitPid !== undefined && explicitStartedAt !== undefined
            ? null
            : resolveWorkloadIdentityFromScan(runtime, workloadId, {
                ...(explicitPid !== undefined ? { pid: explicitPid } : {}),
                ...(explicitStartedAt !== undefined ? { startedAt: explicitStartedAt } : {}),
              });
        target = {
          kind: "pause_workload",
          workloadId,
          pid: explicitPid ?? fromScan?.pid ?? 0,
          startedAt: explicitStartedAt ?? fromScan?.startedAt ?? 0,
        };
      } else {
        target = { kind: "isolate_lan_ingress" };
      }

      if (typeof runtime.proposeContainment !== "function") {
        return {
          ok: false,
          error: "Containment proposal creation is not supported by this runtime.",
          helperReady,
          mode,
        };
      }

      try {
        const res = await runtime.proposeContainment({
          target,
          reason,
          ...(leaseSeconds !== undefined ? { leaseSeconds } : {}),
        });
        if (!res.ok || !res.proposal) {
          return {
            ok: false,
            error: res.error
              ? sanitizeErrorMessage(res.error, redactError)
              : "Containment proposal was refused.",
            helperReady: res.helperReady,
            mode: res.mode,
          };
        }

        const formattedProposal = {
          id: res.proposal.id,
          revision: res.proposal.revision,
          status: res.proposal.status,
          target: res.proposal.target,
          leaseSeconds: res.proposal.leaseSeconds,
          createdAt: new Date(res.proposal.createdAt).toISOString(),
          expiresAt: new Date(res.proposal.expiresAt).toISOString(),
          rollbackDescription: res.proposal.rollbackDescription,
        };

        return {
          ok: true,
          id: formattedProposal.id,
          revision: formattedProposal.revision,
          status: formattedProposal.status,
          target: formattedProposal.target,
          leaseSeconds: formattedProposal.leaseSeconds,
          expiresAt: formattedProposal.expiresAt,
          rollbackDescription: formattedProposal.rollbackDescription,
          helperReady: res.helperReady,
          mode: res.mode,
          proposal: formattedProposal,
          ...(res.action
            ? {
                action: {
                  id: res.action.id,
                  state: res.action.state,
                  expiresAt: new Date(res.action.expiresAt).toISOString(),
                },
              }
            : {}),
          message: `Queued containment proposal ${formattedProposal.id} (revision ${formattedProposal.revision}). Approve via approve_containment_proposal or the Security dashboard to apply.`,
        };
      } catch (error) {
        return {
          ok: false,
          error: sanitizeErrorMessage(error, redactError),
          helperReady,
          mode,
        };
      }
    },
  });

  const approveContainmentProposal = defineTool({
    name: "approve_containment_proposal",
    description:
      "Approve and apply a pending containment proposal by proposal ID and exact revision number. Only invoke when the operator explicitly confirms approval.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      const id = typeof rec.id === "string" && rec.id.trim() ? rec.id.trim() : "proposal";
      return `Approving containment proposal ${id}`;
    },
    jsonSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        revision: { type: "integer", minimum: 1 },
      },
      required: ["id", "revision"],
      additionalProperties: false,
    },
    execute: async (rawInput: { id?: string; revision?: number }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const id = typeof input.id === "string" ? input.id.trim() : "";
      const revision = input.revision;
      if (!id) {
        return {
          ok: false,
          id: "",
          revision: typeof revision === "number" ? revision : 0,
          message: "A non-empty proposal id is required.",
        };
      }
      if (typeof revision !== "number" || !Number.isSafeInteger(revision) || revision < 1) {
        return {
          ok: false,
          id,
          revision: 0,
          message: "A positive integer revision is required.",
        };
      }

      try {
        const ok = await runtime.approve(id, revision);
        if (ok) {
          return {
            ok: true,
            id,
            revision,
            message: `Approved and applied containment proposal ${id} (revision ${revision}).`,
          };
        }
        const view = runtime.view();
        const proposal = view.proposals.find((p) => p.id === id);
        let reason: string;
        if (view.settings.mode === "monitor") {
          reason = 'Cannot approve containment proposals while mode is "monitor" (observe-only).';
        } else if (!proposal) {
          reason = `Containment proposal "${id}" was not found.`;
        } else if (proposal.status !== "pending") {
          reason = `Containment proposal "${id}" is already ${proposal.status}.`;
        } else if (proposal.revision !== revision) {
          reason = `Stale revision ${revision}; current revision is ${proposal.revision}.`;
        } else {
          reason =
            "Proposal could not be approved (expired, conflicting active containment, DeadMansSwitch refusal, or lockdown helper/rollback preflight not ready).";
        }
        return {
          ok: false,
          id,
          revision,
          message: reason,
        };
      } catch (error) {
        return {
          ok: false,
          id,
          revision,
          message: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const rejectContainmentProposal = defineTool({
    name: "reject_containment_proposal",
    description:
      "Reject a pending containment proposal by proposal ID and exact revision number. Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      const id = typeof rec.id === "string" && rec.id.trim() ? rec.id.trim() : "proposal";
      return `Rejecting containment proposal ${id}`;
    },
    jsonSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        revision: { type: "integer", minimum: 1 },
      },
      required: ["id", "revision"],
      additionalProperties: false,
    },
    execute: (rawInput: { id?: string; revision?: number }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const id = typeof input.id === "string" ? input.id.trim() : "";
      const revision = input.revision;
      if (!id) {
        return {
          ok: false,
          id: "",
          revision: typeof revision === "number" ? revision : 0,
          message: "A non-empty proposal id is required.",
        };
      }
      if (typeof revision !== "number" || !Number.isSafeInteger(revision) || revision < 1) {
        return {
          ok: false,
          id,
          revision: 0,
          message: "A positive integer revision is required.",
        };
      }

      try {
        const ok = runtime.reject(id, revision);
        return ok
          ? {
              ok: true,
              id,
              revision,
              message: `Rejected containment proposal ${id} (revision ${revision}).`,
            }
          : {
              ok: false,
              id,
              revision,
              message: `Proposal "${id}" at revision ${revision} is stale, missing, expired, or already settled.`,
            };
      } catch (error) {
        return {
          ok: false,
          id,
          revision,
          message: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const rollbackContainmentAction = defineTool({
    name: "rollback_containment_action",
    description:
      "Immediately unlock and roll back an active or pending containment action by action ID. Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      const id = typeof rec.id === "string" && rec.id.trim() ? rec.id.trim() : "action";
      return `Rolling back containment action ${id}`;
    },
    jsonSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
      },
      required: ["id"],
      additionalProperties: false,
    },
    execute: async (rawInput: { id?: string }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const id = typeof input.id === "string" ? input.id.trim() : "";
      if (!id) {
        return {
          ok: false,
          id: "",
          message: "A non-empty containment action id is required.",
        };
      }

      try {
        const ok = await runtime.unlock(id);
        return ok
          ? {
              ok: true,
              id,
              message: `Rolled back containment action ${id}.`,
            }
          : {
              ok: false,
              id,
              message: `Containment action "${id}" was not found or could not be rolled back.`,
            };
      } catch (error) {
        return {
          ok: false,
          id,
          message: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  return [
    runSecurityScan,
    dismissAlert,
    sendTestAlert,
    createContainmentProposal,
    approveContainmentProposal,
    rejectContainmentProposal,
    rollbackContainmentAction,
  ] as const;
}
