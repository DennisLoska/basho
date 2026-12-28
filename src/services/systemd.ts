import {
  isSelfProtectedUnit,
  isValidUserServiceUnit,
  type SystemdUnitState,
} from "./registry";

const TRUSTED_SEARCH_PATH =
  "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const DEFAULT_INSPECT_TIMEOUT_MS = 4_000;
const DEFAULT_RESTART_TIMEOUT_MS = 15_000;
const MAX_OUTPUT_BYTES = 128 * 1024;
const MAX_ERROR_BYTES = 16 * 1024;

const USER_RUNTIME_ENV_KEYS = [
  "XDG_RUNTIME_DIR",
  "DBUS_SESSION_BUS_ADDRESS",
] as const;

export interface SystemdUnitInfo {
  unit: string;
  loadState: string;
  activeState: SystemdUnitState;
  subState: string;
  transient?: boolean;
}

export type ServiceLifecycleAction = "start" | "stop" | "restart";

export type RestartUnitFailureCode =
  | "invalid_unit"
  | "forbidden_unit"
  | "unavailable"
  | "timeout"
  | "failed";

export type RestartUnitResult =
  | { ok: true; unit: string }
  | { ok: false; code: RestartUnitFailureCode; error: string };

export interface SystemdCommandOutcome {
  ok: boolean;
  stdout: string;
  stderr: string;
  exitCode: number | null;
  timedOut?: boolean;
  unavailable?: boolean;
}

export interface SystemdControllerOptions {
  inspectTimeoutMs?: number;
  restartTimeoutMs?: number;
  spawnCommand?: (
    args: readonly string[],
    timeoutMs: number,
  ) => Promise<SystemdCommandOutcome>;
}

export interface SystemdController {
  inspectUnits(units: readonly string[]): Promise<Map<string, SystemdUnitInfo>>;
  controlUnit(unit: string, action: ServiceLifecycleAction): Promise<RestartUnitResult>;
  restartUnit(unit: string): Promise<RestartUnitResult>;
}

function normalizeActiveState(raw: string | undefined): SystemdUnitState {
  switch (raw?.trim().toLowerCase()) {
    case "active":
      return "active";
    case "reloading":
      return "reloading";
    case "inactive":
      return "inactive";
    case "failed":
      return "failed";
    case "activating":
      return "activating";
    case "deactivating":
      return "deactivating";
    default:
      return "unknown";
  }
}

export function parseSystemdShowOutput(raw: string): Map<string, SystemdUnitInfo> {
  const result = new Map<string, SystemdUnitInfo>();
  if (!raw.trim()) return result;

  const blocks = raw.split(/\r?\n\s*\r?\n/);
  for (const block of blocks) {
    const props = new Map<string, string>();
    for (const line of block.split(/\r?\n/)) {
      const eq = line.indexOf("=");
      if (eq <= 0) continue;
      props.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
    }
    const unit = props.get("Id");
    if (!unit) continue;
    const transientRaw = props.get("Transient");
    result.set(unit, {
      unit,
      loadState: props.get("LoadState") ?? "unknown",
      activeState: normalizeActiveState(props.get("ActiveState")),
      subState: props.get("SubState") ?? "unknown",
      ...(transientRaw !== undefined ? { transient: transientRaw === "yes" } : {}),
    });
  }

  return result;
}

function buildUserSystemdEnv(): Record<string, string> {
  const env: Record<string, string> = {
    PATH: TRUSTED_SEARCH_PATH,
    LC_ALL: "C",
  };
  for (const key of USER_RUNTIME_ENV_KEYS) {
    const val = process.env[key];
    if (val !== undefined && val !== "") {
      env[key] = val;
    }
  }
  if (!env.XDG_RUNTIME_DIR && typeof process.getuid === "function") {
    env.XDG_RUNTIME_DIR = `/run/user/${process.getuid()}`;
  }
  return env;
}

async function readBoundedText(
  stream: ReadableStream<Uint8Array> | number | null | undefined,
  maxBytes: number,
): Promise<string> {
  if (!stream || typeof stream === "number") return "";
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      bytes += value.byteLength;
      if (bytes > maxBytes) {
        void reader.cancel().catch(() => {});
        return text;
      }
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    return text;
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
}

async function spawnSystemctl(
  args: readonly string[],
  timeoutMs: number,
): Promise<SystemdCommandOutcome> {
  const executable = Bun.which("systemctl", { PATH: TRUSTED_SEARCH_PATH });
  if (!executable) {
    return { ok: false, stdout: "", stderr: "", exitCode: null, unavailable: true };
  }

  const useProcessGroup = process.platform !== "win32";
  let proc: ReturnType<typeof Bun.spawn>;
  try {
    proc = Bun.spawn([executable, ...args], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      env: buildUserSystemdEnv(),
      ...(useProcessGroup ? { detached: true } : {}),
    });
  } catch {
    return { ok: false, stdout: "", stderr: "", exitCode: null, unavailable: true };
  }

  const killChild = () => {
    if (useProcessGroup && Number.isInteger(proc.pid) && proc.pid > 0) {
      try {
        process.kill(-proc.pid, "SIGKILL");
        return;
      } catch {}
    }
    try {
      proc.kill("SIGKILL");
    } catch {}
  };

  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    killChild();
  }, timeoutMs);

  try {
    const [stdout, stderr, exitCode] = await Promise.all([
      readBoundedText(proc.stdout, MAX_OUTPUT_BYTES),
      readBoundedText(proc.stderr, MAX_ERROR_BYTES),
      proc.exited,
    ]);
    if (timedOut) {
      return { ok: false, stdout, stderr, exitCode: null, timedOut: true };
    }
    return {
      ok: exitCode === 0,
      stdout,
      stderr,
      exitCode,
    };
  } catch {
    return { ok: false, stdout: "", stderr: "", exitCode: null };
  } finally {
    clearTimeout(timer);
    killChild();
  }
}

export function createSystemdController(
  options: SystemdControllerOptions = {},
): SystemdController {
  const inspectTimeoutMs = options.inspectTimeoutMs ?? DEFAULT_INSPECT_TIMEOUT_MS;
  const restartTimeoutMs = options.restartTimeoutMs ?? DEFAULT_RESTART_TIMEOUT_MS;
  const spawn = options.spawnCommand ?? spawnSystemctl;

  return {
    async inspectUnits(units: readonly string[]): Promise<Map<string, SystemdUnitInfo>> {
      const validUnits = Array.from(
        new Set(units.map((u) => u.trim()).filter((u) => isValidUserServiceUnit(u))),
      );
      if (validUnits.length === 0) {
        return new Map();
      }

      const outcome = await spawn(
        [
          "--user",
          "show",
          "--property=Id,LoadState,ActiveState,SubState,Transient",
          "--no-pager",
          "--",
          ...validUnits,
        ],
        inspectTimeoutMs,
      );

      if (!outcome.ok) {
        return new Map();
      }
      return parseSystemdShowOutput(outcome.stdout);
    },

    async controlUnit(
      unit: string,
      action: ServiceLifecycleAction,
    ): Promise<RestartUnitResult> {
      const trimmed = typeof unit === "string" ? unit.trim() : "";
      if (!isValidUserServiceUnit(trimmed)) {
        return {
          ok: false,
          code: "invalid_unit",
          error: "Invalid systemd user service unit name.",
        };
      }
      if (isSelfProtectedUnit(trimmed)) {
        return {
          ok: false,
          code: "forbidden_unit",
          error: "Controlling Basho itself is not permitted.",
        };
      }

      const outcome = await spawn(
        ["--user", action, "--", trimmed],
        restartTimeoutMs,
      );

      if (outcome.unavailable) {
        return {
          ok: false,
          code: "unavailable",
          error: "systemctl is unavailable on this host.",
        };
      }
      if (outcome.timedOut) {
        return {
          ok: false,
          code: "timeout",
          error: `Timed out running ${action} on ${trimmed}.`,
        };
      }
      if (!outcome.ok) {
        const firstLine = outcome.stderr
          .split(/\r?\n/)
          .map((line) => line.trim())
          .find((line) => line.length > 0);
        return {
          ok: false,
          code: "failed",
          error: firstLine
            ? `Failed to ${action} ${trimmed}: ${firstLine.slice(0, 180)}`
            : `Failed to ${action} ${trimmed} (exit ${outcome.exitCode ?? "unknown"}).`,
        };
      }

      return { ok: true, unit: trimmed };
    },

    async restartUnit(unit: string): Promise<RestartUnitResult> {
      return this.controlUnit(unit, "restart");
    },
  };
}
