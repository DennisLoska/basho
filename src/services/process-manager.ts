import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";
import { isValidCommandArgv, isValidServiceCwd, type ServiceConfigEntry } from "./registry";
import type { ServiceLifecycleAction } from "./systemd";

const DEFAULT_STARTUP_GRACE_MS = 150;
const DEFAULT_STOP_TIMEOUT_MS = 3_000;
const DEFAULT_STOP_COMMAND_TIMEOUT_MS = 10_000;

export type ProcessControlFailureCode =
  | "invalid_command"
  | "not_running"
  | "timeout"
  | "failed";

export type ProcessControlResult =
  | { ok: true; id: string; pid?: number }
  | { ok: false; code: ProcessControlFailureCode; error: string };

export interface ManagedProcessHandle {
  pid: number;
  exited: Promise<number>;
  kill(signal?: number | NodeJS.Signals): void;
}

export interface ProcessServiceControllerOptions {
  startupGraceMs?: number;
  stopTimeoutMs?: number;
  stopCommandTimeoutMs?: number;
  spawnProcess?: (
    command: readonly string[],
    options: { cwd?: string },
  ) => ManagedProcessHandle;
  killProcessGroup?: (pid: number, signal: NodeJS.Signals) => void;
  pathExists?: (path: string) => boolean;
}

export type ProcessServiceSpec = Pick<
  ServiceConfigEntry,
  "id" | "command" | "stopCommand" | "cwd"
>;

export interface ProcessServiceController {
  isRunning(id: string): boolean;
  control(
    spec: ProcessServiceSpec,
    action: ServiceLifecycleAction,
  ): Promise<ProcessControlResult>;
  stopAll(): Promise<void>;
}

interface TrackedProcess {
  id: string;
  handle: ManagedProcessHandle;
  exited: boolean;
}

export function resolveServiceCwd(rawCwd: string | undefined): string | undefined {
  if (!rawCwd) return undefined;
  const trimmed = rawCwd.trim();
  if (!trimmed) return undefined;
  if (trimmed === "~") return homedir();
  if (trimmed.startsWith("~/")) {
    return resolve(homedir(), trimmed.slice(2));
  }
  return resolve(trimmed);
}

function defaultSpawnProcess(
  command: readonly string[],
  options: { cwd?: string },
): ManagedProcessHandle {
  const useProcessGroup = process.platform !== "win32";
  const proc = Bun.spawn([...command], {
    ...(options.cwd ? { cwd: options.cwd } : {}),
    stdin: "ignore",
    stdout: "ignore",
    stderr: "ignore",
    ...(useProcessGroup ? { detached: true } : {}),
  });
  return {
    pid: proc.pid,
    exited: proc.exited,
    kill: (signal) => {
      try {
        proc.kill(signal);
      } catch {}
    },
  };
}

function defaultKillProcessGroup(pid: number, signal: NodeJS.Signals): void {
  if (process.platform !== "win32" && Number.isInteger(pid) && pid > 0) {
    try {
      process.kill(-pid, signal);
      return;
    } catch {}
  }
  try {
    process.kill(pid, signal);
  } catch {}
}

async function waitWithTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
): Promise<{ settled: true; value: T } | { settled: false }> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([
      promise.then((value) => ({ settled: true as const, value })),
      new Promise<{ settled: false }>((res) => {
        timer = setTimeout(() => res({ settled: false }), timeoutMs);
      }),
    ]);
    return result;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export function createProcessServiceController(
  options: ProcessServiceControllerOptions = {},
): ProcessServiceController {
  const startupGraceMs = options.startupGraceMs ?? DEFAULT_STARTUP_GRACE_MS;
  const stopTimeoutMs = options.stopTimeoutMs ?? DEFAULT_STOP_TIMEOUT_MS;
  const stopCommandTimeoutMs =
    options.stopCommandTimeoutMs ?? DEFAULT_STOP_COMMAND_TIMEOUT_MS;
  const spawnProcess = options.spawnProcess ?? defaultSpawnProcess;
  const killProcessGroup = options.killProcessGroup ?? defaultKillProcessGroup;
  const pathExists = options.pathExists ?? existsSync;

  const tracked = new Map<string, TrackedProcess>();

  const terminateTracked = async (
    entry: TrackedProcess,
  ): Promise<ProcessControlResult> => {
    if (entry.exited) {
      tracked.delete(entry.id);
      return { ok: true, id: entry.id };
    }

    killProcessGroup(entry.handle.pid, "SIGTERM");
    const graceful = await waitWithTimeout(entry.handle.exited, stopTimeoutMs);
    if (!graceful.settled) {
      killProcessGroup(entry.handle.pid, "SIGKILL");
      await waitWithTimeout(entry.handle.exited, 1_000);
    }
    entry.exited = true;
    tracked.delete(entry.id);
    return { ok: true, id: entry.id };
  };

  const runStopCommand = async (
    spec: ProcessServiceSpec,
    cwd: string | undefined,
  ): Promise<ProcessControlResult> => {
    if (!spec.stopCommand || !isValidCommandArgv(spec.stopCommand)) {
      return {
        ok: false,
        code: "invalid_command",
        error: "Configured stopCommand is invalid.",
      };
    }

    let handle: ManagedProcessHandle;
    try {
      handle = spawnProcess(spec.stopCommand, { cwd });
    } catch (err) {
      return {
        ok: false,
        code: "failed",
        error:
          err instanceof Error
            ? `Failed to run stopCommand: ${err.message}`
            : "Failed to run stopCommand.",
      };
    }

    const done = await waitWithTimeout(handle.exited, stopCommandTimeoutMs);
    if (!done.settled) {
      killProcessGroup(handle.pid, "SIGKILL");
      return {
        ok: false,
        code: "timeout",
        error: `Timed out running stopCommand for ${spec.id}.`,
      };
    }
    if (done.value !== 0) {
      return {
        ok: false,
        code: "failed",
        error: `stopCommand exited with code ${done.value}.`,
      };
    }
    return { ok: true, id: spec.id };
  };

  const startService = async (
    spec: ProcessServiceSpec,
  ): Promise<ProcessControlResult> => {
    if (!spec.command || !isValidCommandArgv(spec.command)) {
      return {
        ok: false,
        code: "invalid_command",
        error: "Service has no valid start command configured.",
      };
    }
    if (spec.cwd !== undefined && !isValidServiceCwd(spec.cwd)) {
      return {
        ok: false,
        code: "invalid_command",
        error: "Service working directory is invalid.",
      };
    }

    const existing = tracked.get(spec.id);
    if (existing && !existing.exited) {
      return { ok: true, id: spec.id, pid: existing.handle.pid };
    }

    const cwd = resolveServiceCwd(spec.cwd);
    if (cwd && !pathExists(cwd)) {
      return {
        ok: false,
        code: "failed",
        error: `Working directory does not exist: ${cwd}`,
      };
    }

    let handle: ManagedProcessHandle;
    try {
      handle = spawnProcess(spec.command, { cwd });
    } catch (err) {
      return {
        ok: false,
        code: "failed",
        error:
          err instanceof Error
            ? `Failed to start ${spec.id}: ${err.message}`
            : `Failed to start ${spec.id}.`,
      };
    }

    const entry: TrackedProcess = {
      id: spec.id,
      handle,
      exited: false,
    };
    tracked.set(spec.id, entry);

    void handle.exited.then(() => {
      entry.exited = true;
      if (tracked.get(spec.id) === entry) {
        tracked.delete(spec.id);
      }
    });

    const earlyExit = await waitWithTimeout(handle.exited, startupGraceMs);
    if (earlyExit.settled) {
      entry.exited = true;
      if (tracked.get(spec.id) === entry) {
        tracked.delete(spec.id);
      }
      if (earlyExit.value !== 0) {
        return {
          ok: false,
          code: "failed",
          error: `Process exited immediately with code ${earlyExit.value}.`,
        };
      }
    }

    return { ok: true, id: spec.id, pid: handle.pid };
  };

  const stopService = async (
    spec: ProcessServiceSpec,
  ): Promise<ProcessControlResult> => {
    const cwd = resolveServiceCwd(spec.cwd);
    const existing = tracked.get(spec.id);

    if (spec.stopCommand) {
      const stopCmdRes = await runStopCommand(spec, cwd);
      if (existing && !existing.exited) {
        await terminateTracked(existing);
      }
      return stopCmdRes;
    }

    if (!existing || existing.exited) {
      tracked.delete(spec.id);
      return {
        ok: false,
        code: "not_running",
        error: "Service was not started by Basho (no managed process to stop).",
      };
    }

    return terminateTracked(existing);
  };

  return {
    isRunning(id: string): boolean {
      const entry = tracked.get(id);
      return Boolean(entry && !entry.exited);
    },

    async control(
      spec: ProcessServiceSpec,
      action: ServiceLifecycleAction,
    ): Promise<ProcessControlResult> {
      if (action === "start") {
        return startService(spec);
      }
      if (action === "stop") {
        return stopService(spec);
      }
      // restart
      const existing = tracked.get(spec.id);
      if (spec.stopCommand || (existing && !existing.exited)) {
        const stopRes = await stopService(spec);
        if (!stopRes.ok && stopRes.code !== "not_running") {
          return stopRes;
        }
      }
      return startService(spec);
    },

    async stopAll(): Promise<void> {
      const entries = Array.from(tracked.values());
      await Promise.all(entries.map((entry) => terminateTracked(entry)));
    },
  };
}
