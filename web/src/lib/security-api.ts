import type {
  SecurityLoginResponseDto,
  SecurityMutationResponseDto,
  SecurityPromptResponseDto,
  SecuritySessionDto,
  SecurityViewDto,
  ServiceLifecycleAction,
  ServiceRestartResponseDto,
  ServicesResponseDto,
} from "./types";

export interface ApiResult<T> {
  status: number;
  ok: boolean;
  data: T | null;
  retryAfterSec?: number;
}

async function parseJsonSafe<T>(response: Response): Promise<T | null> {
  try {
    return (await response.json()) as T;
  } catch {
    return null;
  }
}

function parseRetryAfterSec(response: Response): number | undefined {
  const retryRaw = response.headers.get("retry-after");
  if (retryRaw === null || retryRaw.trim() === "") return undefined;
  const retryAfter = Number(retryRaw);
  return Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : undefined;
}

export async function fetchServices(forceRefresh = false): Promise<ServicesResponseDto> {
  const url = forceRefresh ? "/api/services?refresh=1" : "/api/services";
  const res = await fetch(url, {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch services (HTTP ${res.status})`);
  }
  return (await res.json()) as ServicesResponseDto;
}

export async function controlService(
  id: string,
  action: ServiceLifecycleAction,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<ApiResult<ServiceRestartResponseDto>> {
  const res = await fetchImpl(`/api/services/${encodeURIComponent(id)}/${action}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { Accept: "application/json" },
    ...(signal ? { signal } : {}),
  });
  const data = await parseJsonSafe<ServiceRestartResponseDto>(res);
  return { status: res.status, ok: res.ok, data };
}

export async function restartService(
  id: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<ApiResult<ServiceRestartResponseDto>> {
  return controlService(id, "restart", fetchImpl, signal);
}

export async function fetchSecuritySession(signal?: AbortSignal): Promise<SecuritySessionDto> {
  const res = await fetch("/api/security/session", {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
    ...(signal ? { signal } : {}),
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch security session (HTTP ${res.status})`);
  }
  return (await res.json()) as SecuritySessionDto;
}

export async function fetchSecurityStatus(
  signal?: AbortSignal,
): Promise<ApiResult<SecurityViewDto>> {
  const res = await fetch("/api/security/status", {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
    ...(signal ? { signal } : {}),
  });
  const data = await parseJsonSafe<SecurityViewDto>(res);
  return { status: res.status, ok: res.ok, data };
}

export async function loginSecurity(
  token: string,
  signal?: AbortSignal,
): Promise<ApiResult<SecurityLoginResponseDto>> {
  const res = await fetch("/api/security/login", {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({ token }),
    ...(signal ? { signal } : {}),
  });
  const retryAfterSec = parseRetryAfterSec(res);
  const data = await parseJsonSafe<SecurityLoginResponseDto>(res);
  return {
    status: res.status,
    ok: res.ok,
    data,
    ...(retryAfterSec !== undefined ? { retryAfterSec } : {}),
  };
}

export async function postSecurityMutation(
  path: string,
  fields: Record<string, string>,
  csrfToken: string | null,
  signal?: AbortSignal,
): Promise<ApiResult<SecurityMutationResponseDto>> {
  const params = new URLSearchParams(fields);
  if (csrfToken) {
    params.set("csrf", csrfToken);
  }
  const headers: Record<string, string> = {
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  };
  if (csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: params.toString(),
    ...(signal ? { signal } : {}),
  });
  const retryAfterSec = parseRetryAfterSec(res);
  const data = await parseJsonSafe<SecurityMutationResponseDto>(res);
  return {
    status: res.status,
    ok: res.ok,
    data,
    ...(retryAfterSec !== undefined ? { retryAfterSec } : {}),
  };
}

export async function saveSecurityPrompt(
  systemPrompt: string | null,
  csrfToken: string | null,
  signal?: AbortSignal,
): Promise<ApiResult<SecurityPromptResponseDto>> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }
  const res = await fetch("/api/security/prompt", {
    method: "PUT",
    credentials: "same-origin",
    headers,
    body: JSON.stringify({ systemPrompt }),
    ...(signal ? { signal } : {}),
  });
  const data = await parseJsonSafe<SecurityPromptResponseDto>(res);
  return { status: res.status, ok: res.ok, data };
}

export async function resetSecurityPrompt(
  csrfToken: string | null,
  signal?: AbortSignal,
): Promise<ApiResult<SecurityPromptResponseDto>> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }
  const res = await fetch("/api/security/prompt", {
    method: "DELETE",
    credentials: "same-origin",
    headers,
    ...(signal ? { signal } : {}),
  });
  const data = await parseJsonSafe<SecurityPromptResponseDto>(res);
  return { status: res.status, ok: res.ok, data };
}
