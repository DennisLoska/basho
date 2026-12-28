export const TRUSTED_SEARCH_PATH =
  "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const USER_RUNTIME_ENV_KEYS = [
  "XDG_RUNTIME_DIR",
  "DBUS_SESSION_BUS_ADDRESS",
] as const;

export interface BoundedCommandOptions {
  command: string;
  args: readonly string[];
  timeoutMs?: number;
  maxStdoutBytes: number;
  maxStderrBytes?: number;
  includeUserRuntimeEnv?: boolean;
}

export interface BoundedCommandOutcome {
  ok: boolean;
  stdout: string;
  stderr: string;
  exitCode: number | null;
  truncated: boolean;
  timedOut: boolean;
  unavailable: boolean;
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function buildTrustedEnv(includeUserRuntimeEnv = false): Record<string, string> {
  const env: Record<string, string> = {
    PATH: TRUSTED_SEARCH_PATH,
    LC_ALL: "C",
  };
  if (includeUserRuntimeEnv) {
    for (const key of USER_RUNTIME_ENV_KEYS) {
      const value = process.env[key];
      if (value !== undefined && value !== "") {
        env[key] = value;
      }
    }
    if (!env.XDG_RUNTIME_DIR && typeof process.getuid === "function") {
      env.XDG_RUNTIME_DIR = `/run/user/${process.getuid()}`;
    }
  }
  return env;
}

async function readBoundedStream(
  stream: ReadableStream<Uint8Array> | number | null | undefined,
  maxBytes: number,
  onTruncated?: () => void,
): Promise<{ text: string; truncated: boolean }> {
  if (!stream || typeof stream === "number") {
    return { text: "", truncated: false };
  }
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        return { text: text + decoder.decode(), truncated: false };
      }
      const remaining = maxBytes - bytes;
      if (value.byteLength > remaining) {
        if (remaining > 0) {
          text += decoder.decode(value.subarray(0, remaining), { stream: true });
        }
        onTruncated?.();
        void reader.cancel().catch(() => {});
        return { text: text + decoder.decode(), truncated: true };
      }
      bytes += value.byteLength;
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    return { text: text + decoder.decode(), truncated: false };
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
}

export async function runBoundedCommand(
  options: BoundedCommandOptions,
): Promise<BoundedCommandOutcome> {
  const timeoutMs = options.timeoutMs ?? 3_000;
  const maxStderrBytes = options.maxStderrBytes ?? 16 * 1024;
  const executable = Bun.which(options.command, { PATH: TRUSTED_SEARCH_PATH });
  if (!executable) {
    return {
      ok: false,
      stdout: "",
      stderr: "",
      exitCode: null,
      truncated: false,
      timedOut: false,
      unavailable: true,
    };
  }

  const useProcessGroup = process.platform !== "win32";
  let proc: ReturnType<typeof Bun.spawn>;
  try {
    proc = Bun.spawn([executable, ...options.args], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      env: buildTrustedEnv(options.includeUserRuntimeEnv === true),
      ...(useProcessGroup ? { detached: true } : {}),
    });
  } catch {
    return {
      ok: false,
      stdout: "",
      stderr: "",
      exitCode: null,
      truncated: false,
      timedOut: false,
      unavailable: true,
    };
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
  let stoppedByCap = false;
  const timer = setTimeout(() => {
    timedOut = true;
    killChild();
  }, timeoutMs);

  try {
    const [stdoutRes, stderrRes, exitCode] = await Promise.all([
      readBoundedStream(proc.stdout, options.maxStdoutBytes, () => {
        stoppedByCap = true;
        killChild();
      }),
      readBoundedStream(proc.stderr, maxStderrBytes),
      proc.exited,
    ]);

    if (timedOut) {
      return {
        ok: false,
        stdout: stdoutRes.text,
        stderr: stderrRes.text,
        exitCode: null,
        truncated: stdoutRes.truncated,
        timedOut: true,
        unavailable: false,
      };
    }

    const ok = stoppedByCap ? true : exitCode === 0;
    return {
      ok,
      stdout: stdoutRes.text,
      stderr: stderrRes.text,
      exitCode,
      truncated: stdoutRes.truncated || stoppedByCap,
      timedOut: false,
      unavailable: false,
    };
  } catch {
    return {
      ok: false,
      stdout: "",
      stderr: "",
      exitCode: null,
      truncated: false,
      timedOut: false,
      unavailable: false,
    };
  } finally {
    clearTimeout(timer);
    killChild();
  }
}

export function truncateUtf8(text: string, maxBytes: number): { text: string; truncated: boolean } {
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes <= maxBytes) {
    return { text, truncated: false };
  }
  const encoded = new TextEncoder().encode(text);
  const decoder = new TextDecoder("utf-8", { fatal: false });
  return {
    text: decoder.decode(encoded.subarray(0, maxBytes)),
    truncated: true,
  };
}
