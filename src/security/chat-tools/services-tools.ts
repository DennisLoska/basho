import { defineTool } from "@pelen/kit/ai";
import {
  getAllServiceConfigs,
  isSelfProtectedUnit,
  isValidServiceId,
  isValidUserServiceUnit,
  type ServiceConfigEntry,
  type ServiceEntry,
  type ServicesTailscaleInfo,
} from "../../services/registry";
import {
  createProcessServiceController,
  type ProcessServiceController,
} from "../../services/process-manager";
import {
  createServicesResolver,
  type ServicesResolver,
} from "../../services/resolver";
import {
  createSystemdController,
  type RestartUnitResult,
  type ServiceLifecycleAction,
} from "../../services/systemd";
import { redactSecrets } from "../config";
import { DEMO_TAILSCALE_HOST, getDemoServices } from "../demo";
import { isPlainObject, runBoundedCommand, truncateUtf8 } from "./exec";

const JOURNAL_TIMEOUT_MS = 3_000;
const MAX_JOURNAL_OUTPUT_BYTES = 16 * 1024;
const DEFAULT_LOG_LINES = 40;
const MAX_LOG_LINES = 100;

const ACTION_PAST_TENSE: Record<ServiceLifecycleAction, string> = {
  start: "Started",
  stop: "Stopped",
  restart: "Restarted",
};

export interface JournalCommandOutcome {
  ok: boolean;
  stdout: string;
  stderr?: string;
  truncated?: boolean;
  timedOut?: boolean;
  unavailable?: boolean;
}

export interface ServicesToolsDeps {
  demo?: boolean;
  getServices?: (opts?: { forceRefresh?: boolean }) => Promise<ServiceEntry[]> | ServiceEntry[];
  getServiceConfigs?: () => ServiceConfigEntry[];
  servicesResolver?: ServicesResolver;
  controlSystemdUnit?: (
    unit: string,
    action: ServiceLifecycleAction,
  ) => Promise<RestartUnitResult>;
  processController?: ProcessServiceController;
  inFlightActions?: Set<string>;
  runJournalctl?: (args: readonly string[]) => Promise<JournalCommandOutcome>;
  redactError?: (message: string) => string;
}

function isServiceAction(value: unknown): value is ServiceLifecycleAction {
  return value === "start" || value === "stop" || value === "restart";
}

const SENSITIVE_PARAM_KEYS =
  "(?:password|passwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key)";

const PEM_PRIVATE_KEY_CLOSED_FORWARD_PATTERN =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

const PEM_PRIVATE_KEY_CLOSED_REVERSE_PATTERN =
  /-----END [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;

const PEM_PRIVATE_KEY_OPEN_FORWARD_PATTERN =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*$/g;

const PEM_PRIVATE_KEY_OPEN_REVERSE_PATTERN =
  /-----END [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*$/g;

const CREDENTIALED_URI_PATTERN =
  /\b([a-zA-Z][a-zA-Z0-9+.-]{1,20}:\/\/)([^\s/@"'<>]*):([^\s/@"'<>]+)@/g;

const QUOTED_COOKIE_PATTERN =
  /(["'](?:set-)?cookie["']\s*:\s*)(["'])([^"'\r\n]*)\2/gi;

const HEADER_COOKIE_PATTERN =
  /\b((?:set-)?cookie\s*[:=]\s*)(?!\[redacted\])([^\r\n]+)/gi;

const QUOTED_SENSITIVE_PARAM_PATTERN = new RegExp(
  `(["']?\\b${SENSITIVE_PARAM_KEYS}["']?\\s*[:=]\\s*)(["'])(?!\\[redacted\\])([^"'\\r\\n]+)\\2`,
  "gi",
);

const UNQUOTED_SENSITIVE_PARAM_PATTERN = new RegExp(
  `(\\b${SENSITIVE_PARAM_KEYS}\\s*[:=]\\s*)(?!\\[redacted\\])([^\\s&"'\\r\\n,;}]+)`,
  "gi",
);

const COMMON_SECRET_PREFIX_PATTERN =
  /\b(?:sk-[A-Za-z0-9_-]{12,}|gh[po]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|tskey-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|xox[baprs]-[0-9A-Za-z-]{10,})\b/g;

function scrubLogSecrets(text: string): string {
  if (!text) return text;
  let result = text;
  result = result.replace(PEM_PRIVATE_KEY_CLOSED_FORWARD_PATTERN, "[redacted]");
  result = result.replace(PEM_PRIVATE_KEY_CLOSED_REVERSE_PATTERN, "[redacted]");
  result = result.replace(PEM_PRIVATE_KEY_OPEN_FORWARD_PATTERN, "[redacted]");
  result = result.replace(PEM_PRIVATE_KEY_OPEN_REVERSE_PATTERN, "[redacted]");
  result = result.replace(CREDENTIALED_URI_PATTERN, "$1[redacted]@");
  result = result.replace(QUOTED_COOKIE_PATTERN, "$1$2[redacted]$2");
  result = result.replace(HEADER_COOKIE_PATTERN, "$1[redacted]");
  result = result.replace(QUOTED_SENSITIVE_PARAM_PATTERN, "$1$2[redacted]$2");
  result = result.replace(UNQUOTED_SENSITIVE_PARAM_PATTERN, "$1[redacted]");
  result = result.replace(COMMON_SECRET_PREFIX_PATTERN, "[redacted]");
  return result;
}

function sanitizeText(text: string, redactError?: (message: string) => string): string {
  const afterCustom = redactError ? redactError(text) : text;
  const afterBasho = redactSecrets(afterCustom, {});
  return scrubLogSecrets(afterBasho);
}

function dropIncompleteTrailingLine(text: string): string {
  if (!text || text.endsWith("\n")) return text;
  const lastNewline = text.lastIndexOf("\n");
  return lastNewline === -1 ? "" : text.slice(0, lastNewline + 1);
}

export function getDemoServiceLogs(
  id: string,
  unit: string,
  name: string,
  lines: number,
): string[] {
  const safeLines = Math.max(1, Math.min(MAX_LOG_LINES, Math.trunc(lines)));
  const templates = [
    `2026-12-28T22:10:01+0000 lab-node-01 systemd[1000]: Started ${name} (${unit}).`,
    `2026-12-28T22:10:02+0000 lab-node-01 ${id}[4182]: Service ${name} initialized cleanly.`,
    `2026-12-28T22:15:30+0000 lab-node-01 ${id}[4182]: Health probe succeeded (200 OK).`,
    `2026-12-28T22:25:14+0000 lab-node-01 ${id}[4182]: Active listener verified for ${unit}.`,
    `2026-12-28T22:40:00+0000 lab-node-01 ${id}[4182]: Periodic housekeeping completed with 0 errors.`,
  ];
  return templates.slice(-safeLines);
}

async function defaultRunJournalctl(
  args: readonly string[],
): Promise<JournalCommandOutcome> {
  const outcome = await runBoundedCommand({
    command: "journalctl",
    args,
    timeoutMs: JOURNAL_TIMEOUT_MS,
    maxStdoutBytes: MAX_JOURNAL_OUTPUT_BYTES,
    includeUserRuntimeEnv: true,
  });
  return {
    ok: outcome.ok,
    stdout: outcome.stdout,
    stderr: outcome.stderr,
    truncated: outcome.truncated,
    timedOut: outcome.timedOut,
    unavailable: outcome.unavailable,
  };
}

export function createServicesTools(deps: ServicesToolsDeps = {}) {
  const demo = deps.demo === true;
  const getConfigs = deps.getServiceConfigs ?? getAllServiceConfigs;
  const inFlightActions = deps.inFlightActions ?? new Set<string>();
  const runJournalctl = deps.runJournalctl ?? defaultRunJournalctl;

  let fallbackSystemd: ReturnType<typeof createSystemdController> | null = null;
  const controlSystemdUnit =
    deps.controlSystemdUnit ??
    ((unit: string, action: ServiceLifecycleAction) => {
      if (!fallbackSystemd) {
        fallbackSystemd = createSystemdController();
      }
      return fallbackSystemd.controlUnit(unit, action);
    });

  let fallbackProcessController: ProcessServiceController | null = null;
  const getProcessController = (): ProcessServiceController => {
    if (deps.processController) return deps.processController;
    if (!fallbackProcessController) {
      fallbackProcessController = createProcessServiceController();
    }
    return fallbackProcessController;
  };

  let fallbackResolver: ServicesResolver | null = null;
  const getResolver = (): ServicesResolver => {
    if (deps.servicesResolver) return deps.servicesResolver;
    if (!fallbackResolver) {
      fallbackResolver = createServicesResolver({ getConfigs });
    }
    return fallbackResolver;
  };

  const listServices = defineTool({
    name: "list_services",
    description:
      "List configured Basho services with live online/offline status, ports, resolved URLs (public, Tailscale Serve, local, IP), systemd unit and state, category, restartability, and Tailscale status.",
    activityLabel: "Listing configured services",
    jsonSchema: {
      type: "object",
      properties: {
        status: {
          type: "string",
          enum: ["all", "online", "offline"],
        },
        query: {
          type: "string",
        },
        refresh: {
          type: "boolean",
        },
      },
      additionalProperties: false,
    },
    execute: async (rawInput: {
      status?: string;
      query?: string;
      refresh?: boolean;
    }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const statusFilter =
        input.status === "online" || input.status === "offline"
          ? input.status
          : "all";
      const query =
        typeof input.query === "string" ? input.query.trim().toLowerCase() : "";
      const forceRefresh = input.refresh === true;

      let allServices: ServiceEntry[];
      let tailscale: ServicesTailscaleInfo;

      if (deps.getServices) {
        allServices = await deps.getServices({ forceRefresh });
        tailscale = demo
          ? { available: true, magicDnsHost: DEMO_TAILSCALE_HOST }
          : { available: false, magicDnsHost: null };
      } else if (demo) {
        allServices = getDemoServices();
        tailscale = { available: true, magicDnsHost: DEMO_TAILSCALE_HOST };
      } else {
        const resolution = await getResolver().resolve({ forceRefresh });
        allServices = resolution.services;
        tailscale = resolution.tailscale;
      }

      const filtered = allServices
        .filter((svc) => {
          if (statusFilter === "online") return svc.online === true;
          if (statusFilter === "offline") return svc.online !== true;
          return true;
        })
        .filter((svc) => {
          if (query.length === 0) return true;
          const haystack = [
            svc.id ?? "",
            svc.name,
            svc.description ?? "",
            svc.systemdUnit ?? "",
            svc.category ?? "",
          ]
            .join(" ")
            .toLowerCase();
          return haystack.includes(query);
        });

      const onlineCount = allServices.filter((svc) => svc.online === true).length;

      return {
        demo,
        totalCount: allServices.length,
        onlineCount,
        offlineCount: allServices.length - onlineCount,
        returned: filtered.length,
        tailscale,
        services: filtered.map((svc) => ({
          id: svc.id ?? null,
          name: svc.name,
          description: svc.description,
          online: svc.online === true,
          port: svc.port ?? null,
          url: svc.url,
          urlSource: svc.urlSource ?? null,
          localUrl: svc.localUrl ?? null,
          ipUrl: svc.ipUrl ?? null,
          publicUrl: svc.publicUrl ?? null,
          tailscaleServeUrl: svc.tailscaleServeUrl ?? null,
          systemdUnit: svc.systemdUnit ?? null,
          systemdState: svc.systemdState ?? null,
          systemdSubState: svc.systemdSubState ?? null,
          category: svc.category ?? "service",
          optional: svc.optional === true,
          restartable: svc.restartable === true,
        })),
      };
    },
  });

  const controlService = defineTool({
    name: "control_service",
    description:
      "Start, stop, or restart an allowlisted configured Basho service by its configured service ID. Controlling basho.service itself is always refused. Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      const action = typeof rec.action === "string" ? rec.action : "controlling";
      const id = typeof rec.id === "string" ? rec.id : "service";
      return `Running ${action} on ${id}`;
    },
    jsonSchema: {
      type: "object",
      properties: {
        id: {
          type: "string",
        },
        action: {
          type: "string",
          enum: ["start", "stop", "restart"],
        },
      },
      required: ["id", "action"],
      additionalProperties: false,
    },
    execute: async (rawInput: { id?: string; action?: string }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const id = typeof input.id === "string" ? input.id.trim() : "";
      const rawAction = input.action;

      if (!isServiceAction(rawAction)) {
        return {
          ok: false,
          id,
          name: null,
          action: typeof rawAction === "string" ? rawAction : "",
          message: "Invalid service action. Expected start, stop, or restart.",
        };
      }
      const action: ServiceLifecycleAction = rawAction;

      if (!isValidServiceId(id)) {
        return {
          ok: false,
          id,
          name: null,
          action,
          message: "Invalid service identifier.",
        };
      }

      if (demo) {
        const demoService = getDemoServices().find((svc) => svc.id === id);
        if (!demoService) {
          return {
            ok: false,
            id,
            name: null,
            action,
            message: "Unknown service.",
          };
        }
        if (!demoService.systemdUnit) {
          return {
            ok: false,
            id: demoService.id ?? id,
            name: demoService.name,
            action,
            message: "Service is not managed by systemd.",
          };
        }
        if (isSelfProtectedUnit(demoService.systemdUnit)) {
          return {
            ok: false,
            id: demoService.id ?? id,
            name: demoService.name,
            action,
            message: "Controlling Basho itself is not permitted.",
          };
        }
        if (!demoService.restartable) {
          return {
            ok: false,
            id: demoService.id ?? id,
            name: demoService.name,
            action,
            message: `Running ${action} on this service is not permitted.`,
          };
        }
        return {
          ok: true,
          id: demoService.id ?? id,
          name: demoService.name,
          unit: demoService.systemdUnit,
          action,
          demo: true,
          message: `Demo mode: simulated ${action} for ${demoService.name} (${demoService.systemdUnit}).`,
        };
      }

      const configEntry = getConfigs().find((svc) => svc.id === id);
      if (!configEntry) {
        return {
          ok: false,
          id,
          name: null,
          action,
          message: "Unknown service.",
        };
      }

      const hasSystemd = Boolean(configEntry.systemdUnit);
      const hasCommand = Boolean(configEntry.command && configEntry.command.length > 0);
      if (!hasSystemd && !hasCommand) {
        return {
          ok: false,
          id: configEntry.id,
          name: configEntry.name,
          action,
          message: "Service has no systemd unit or command configured.",
        };
      }
      if (hasSystemd && !isValidUserServiceUnit(configEntry.systemdUnit!)) {
        return {
          ok: false,
          id: configEntry.id,
          name: configEntry.name,
          action,
          message: "Configured systemd unit is invalid.",
        };
      }
      if (hasSystemd && isSelfProtectedUnit(configEntry.systemdUnit!)) {
        return {
          ok: false,
          id: configEntry.id,
          name: configEntry.name,
          action,
          message: "Controlling Basho itself is not permitted.",
        };
      }

      if (inFlightActions.has(id)) {
        return {
          ok: false,
          id: configEntry.id,
          name: configEntry.name,
          action,
          message: "A service action is already in progress for this service.",
        };
      }

      inFlightActions.add(id);
      try {
        if (hasSystemd) {
          const result = await controlSystemdUnit(configEntry.systemdUnit!, action);
          if (result.ok) {
            deps.servicesResolver?.invalidate();
            fallbackResolver?.invalidate();
            return {
              ok: true,
              id: configEntry.id,
              name: configEntry.name,
              unit: configEntry.systemdUnit,
              action,
              message: `${ACTION_PAST_TENSE[action]} ${configEntry.name} (${configEntry.systemdUnit}).`,
            };
          }
          if (!(result.code === "unavailable" && hasCommand)) {
            return {
              ok: false,
              id: configEntry.id,
              name: configEntry.name,
              unit: configEntry.systemdUnit,
              action,
              message: sanitizeText(result.error, deps.redactError),
            };
          }
        }

        const procResult = await getProcessController().control(configEntry, action);
        if (!procResult.ok) {
          return {
            ok: false,
            id: configEntry.id,
            name: configEntry.name,
            action,
            message: sanitizeText(procResult.error, deps.redactError),
          };
        }

        deps.servicesResolver?.invalidate();
        fallbackResolver?.invalidate();
        return {
          ok: true,
          id: configEntry.id,
          name: configEntry.name,
          action,
          message: `${ACTION_PAST_TENSE[action]} ${configEntry.name}.`,
        };
      } finally {
        inFlightActions.delete(id);
      }
    },
  });

  const getServiceLogs = defineTool({
    name: "get_service_logs",
    description:
      "Read recent bounded user systemd journal logs (journalctl --user) for a configured Basho service with a valid systemdUnit. Output is capped at 16 KiB and scrubbed for known secrets.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      const id = typeof rec.id === "string" ? rec.id : "service";
      return `Reading logs for ${id}`;
    },
    jsonSchema: {
      type: "object",
      properties: {
        id: {
          type: "string",
        },
        lines: {
          type: "integer",
          minimum: 1,
          maximum: MAX_LOG_LINES,
        },
      },
      required: ["id"],
      additionalProperties: false,
    },
    execute: async (rawInput: { id?: string; lines?: number }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      const id = typeof input.id === "string" ? input.id.trim() : "";
      const requestedLines =
        typeof input.lines === "number" && Number.isFinite(input.lines)
          ? Math.max(1, Math.min(MAX_LOG_LINES, Math.trunc(input.lines)))
          : DEFAULT_LOG_LINES;

      if (!isValidServiceId(id)) {
        return {
          ok: false,
          id,
          name: null,
          unit: null,
          lines: [] as string[],
          error: "Invalid service identifier.",
        };
      }

      if (demo) {
        const demoService = getDemoServices().find((svc) => svc.id === id);
        if (!demoService) {
          return {
            ok: false,
            id,
            name: null,
            unit: null,
            lines: [] as string[],
            error: "Unknown service.",
          };
        }
        if (!demoService.systemdUnit || !isValidUserServiceUnit(demoService.systemdUnit)) {
          return {
            ok: false,
            id: demoService.id ?? id,
            name: demoService.name,
            unit: null,
            lines: [] as string[],
            error: "Service has no valid systemd user unit configured.",
          };
        }
        const synthetic = getDemoServiceLogs(
          demoService.id ?? id,
          demoService.systemdUnit,
          demoService.name,
          requestedLines,
        ).map((line) => sanitizeText(line, deps.redactError));
        return {
          ok: true,
          id: demoService.id ?? id,
          name: demoService.name,
          unit: demoService.systemdUnit,
          requestedLines,
          lineCount: synthetic.length,
          truncated: false,
          demo: true,
          lines: synthetic,
        };
      }

      const configEntry = getConfigs().find((svc) => svc.id === id);
      if (!configEntry) {
        return {
          ok: false,
          id,
          name: null,
          unit: null,
          lines: [] as string[],
          error: "Unknown service.",
        };
      }
      if (!configEntry.systemdUnit || !isValidUserServiceUnit(configEntry.systemdUnit)) {
        return {
          ok: false,
          id: configEntry.id,
          name: configEntry.name,
          unit: null,
          lines: [] as string[],
          error: "Service has no valid systemd user unit configured.",
        };
      }

      const unit = configEntry.systemdUnit;
      const outcome = await runJournalctl([
        "--user",
        "-u",
        unit,
        "-n",
        String(requestedLines),
        "--reverse",
        "--no-pager",
        "--output=short-iso",
      ]);

      if (outcome.unavailable) {
        return {
          ok: false,
          id: configEntry.id,
          name: configEntry.name,
          unit,
          lines: [] as string[],
          error: "journalctl is unavailable on this host.",
        };
      }
      if (outcome.timedOut) {
        return {
          ok: false,
          id: configEntry.id,
          name: configEntry.name,
          unit,
          lines: [] as string[],
          error: `Timed out reading logs for ${unit}.`,
        };
      }
      if (!outcome.ok) {
        const sanitizedStderr = sanitizeText(outcome.stderr ?? "", deps.redactError);
        const stderrLine = sanitizedStderr
          .split(/\r?\n/)
          .map((line) => line.trim())
          .find((line) => line.length > 0);
        const safeErr = stderrLine
          ? stderrLine.slice(0, 180)
          : "journalctl returned an error.";
        return {
          ok: false,
          id: configEntry.id,
          name: configEntry.name,
          unit,
          lines: [] as string[],
          error: `Failed to read logs for ${unit}: ${safeErr}`,
        };
      }

      const completeRaw = outcome.truncated
        ? dropIncompleteTrailingLine(outcome.stdout)
        : outcome.stdout;
      const sanitized = sanitizeText(completeRaw, deps.redactError);
      const bounded = truncateUtf8(sanitized, MAX_JOURNAL_OUTPUT_BYTES);
      const truncated = Boolean(outcome.truncated || bounded.truncated);
      const finalText = bounded.truncated
        ? dropIncompleteTrailingLine(bounded.text)
        : bounded.text;
      const lines = finalText
        .split(/\r?\n/)
        .map((line) => line.trimEnd())
        .filter((line) => line.length > 0)
        .reverse();

      return {
        ok: true,
        id: configEntry.id,
        name: configEntry.name,
        unit,
        requestedLines,
        lineCount: lines.length,
        truncated,
        demo: false,
        lines,
      };
    },
  });

  return [listServices, controlService, getServiceLogs] as const;
}
