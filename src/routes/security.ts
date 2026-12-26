import { Hono, type Context } from "hono";
import type { SecurityAuth } from "../security/auth";
import { validateAiSystemPrompt } from "../security/config";
import type { SecurityRuntime } from "../security/runtime";
import {
  alertChannels,
  criterionIds,
  lockdownModes,
  MAX_AI_SYSTEM_PROMPT_CHARS,
  scanIntensities,
  type AlertChannel,
  type CriterionId,
  type LockdownMode,
  type RuntimeOverrides,
  type ScanIntensity,
} from "../security/types";
import {
  createSpaHtmlLoader,
  deriveSecurityDot,
  renderSpaResponse,
} from "./pages";

const MAX_FORM_BYTES = 16 * 1024;
const MAX_PROMPT_BODY_BYTES = 64 * 1024;
const MAX_FORM_FIELDS = 64;
const LOGIN_MAX_FAILURES = 5;
const LOGIN_WINDOW_MS = 5 * 60 * 1_000;
const LOGIN_TRACKER_MAX_PEERS = 512;

const MODE_SET = new Set<string>(lockdownModes);
const CRITERION_SET = new Set<string>(criterionIds);
const CHANNEL_SET = new Set<string>(alertChannels);
const SCAN_INTENSITY_SET = new Set<string>(scanIntensities);
const CSRF_FIELD_NAMES = new Set(["csrf", "_csrf", "csrfToken"]);
const EMPTY_FIELD_SET: ReadonlySet<string> = new Set();
const MODE_FIELD_SET: ReadonlySet<string> = new Set(["mode"]);
const REVISION_FIELD_SET: ReadonlySet<string> = new Set(["revision"]);
const CHANNEL_FIELD_SET: ReadonlySet<string> = new Set(["channel"]);

export interface SecurityRouterOptions {
  runtime: SecurityRuntime;
  auth: SecurityAuth;
  peer: (request: Request) => string | null | undefined;
  publicOrigin?: string;
  demo?: boolean;
  clientDistDir?: string;
}

type ParsedFormResult =
  | { ok: true; fields: Map<string, string> }
  | { ok: false; status: 400 | 413 | 415; message: string };

type ParsedLoginResult =
  | { ok: true; token: string }
  | { ok: false; status: 400 | 413 | 415; message: string };

function normalizeOrigin(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function isSameBrowserOrigin(
  request: Request,
  configuredPublicOrigin?: string,
): boolean {
  const allowed = new Set<string>();
  const reqOrigin = normalizeOrigin(request.url);
  if (reqOrigin) allowed.add(reqOrigin);
  const pubOrigin = normalizeOrigin(configuredPublicOrigin);
  if (pubOrigin) allowed.add(pubOrigin);
  if (allowed.size === 0) return false;

  const originHeader = request.headers.get("origin");
  if (originHeader !== null) {
    const trimmed = originHeader.trim();
    if (!trimmed || trimmed.toLowerCase() === "null") return false;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
      return parsed.origin === trimmed && allowed.has(parsed.origin);
    } catch {
      return false;
    }
  }

  const refererHeader = request.headers.get("referer");
  if (refererHeader !== null) {
    const parsed = normalizeOrigin(refererHeader);
    return parsed !== null && allowed.has(parsed);
  }

  return false;
}

function isFormUrlEncoded(contentType: string | null): boolean {
  if (!contentType) return false;
  const mime = contentType.split(";")[0]?.trim().toLowerCase();
  return mime === "application/x-www-form-urlencoded";
}

function isJsonContentType(contentType: string | null): boolean {
  if (!contentType) return false;
  const mime = contentType.split(";")[0]?.trim().toLowerCase();
  return mime === "application/json";
}

function wantsJson(c: Context, forceJson = false): boolean {
  if (forceJson) return true;
  return c.req.header("accept")?.toLowerCase().includes("application/json") ?? false;
}

async function readBoundedText(
  request: Request,
  maxBytes: number,
): Promise<
  | { ok: true; text: string; byteLength: number }
  | { ok: false; status: 400 | 413; message: string }
> {
  const clHeader = request.headers.get("content-length");
  if (clHeader !== null) {
    const parsedLen = Number(clHeader);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { ok: false, status: 413, message: "Request body exceeds size limit." };
    }
  }

  const body = request.body;
  if (!body) {
    return { ok: true, text: "", byteLength: 0 };
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, status: 413, message: "Request body exceeds size limit." };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, message: "Unable to read request body." };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(merged);
    return { ok: true, text, byteLength: total };
  } catch {
    return { ok: false, status: 400, message: "Invalid UTF-8 form body." };
  }
}

function parseUrlEncodedFields(text: string): ParsedFormResult {
  const params = new URLSearchParams(text);
  const fields = new Map<string, string>();
  let count = 0;
  for (const [key, value] of params.entries()) {
    count += 1;
    if (count > MAX_FORM_FIELDS) {
      return { ok: false, status: 400, message: "Too many form fields." };
    }
    if (fields.has(key)) {
      return { ok: false, status: 400, message: "Duplicate form field rejected." };
    }
    fields.set(key, value);
  }

  return { ok: true, fields };
}

async function parseUrlEncodedForm(request: Request): Promise<ParsedFormResult> {
  if (!isFormUrlEncoded(request.headers.get("content-type"))) {
    return {
      ok: false,
      status: 415,
      message: "Expected application/x-www-form-urlencoded body.",
    };
  }

  const read = await readBoundedText(request, MAX_FORM_BYTES);
  if (!read.ok) {
    return read;
  }

  return parseUrlEncodedFields(read.text);
}

function hasUnexpectedField(
  fields: Map<string, string>,
  allowed: ReadonlySet<string> = EMPTY_FIELD_SET,
): boolean {
  for (const key of fields.keys()) {
    if (!CSRF_FIELD_NAMES.has(key) && !allowed.has(key)) {
      return true;
    }
  }
  return false;
}

function isJsonWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

function skipJsonWhitespace(text: string, index: number): number {
  let i = index;
  while (i < text.length && isJsonWhitespace(text[i]!)) {
    i += 1;
  }
  return i;
}

function scanJsonStringEnd(text: string, quoteIndex: number): number {
  if (text[quoteIndex] !== '"') return -1;
  let i = quoteIndex + 1;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === '"') {
      return i + 1;
    }
    i += 1;
  }
  return -1;
}

function skipJsonValue(text: string, index: number): number {
  let i = skipJsonWhitespace(text, index);
  if (i >= text.length) return -1;
  const first = text[i]!;
  if (first === '"') {
    return scanJsonStringEnd(text, i);
  }
  if (first === "{" || first === "[") {
    let depth = 0;
    while (i < text.length) {
      const ch = text[i]!;
      if (ch === '"') {
        const next = scanJsonStringEnd(text, i);
        if (next === -1) return -1;
        i = next;
        continue;
      }
      if (ch === "{" || ch === "[") {
        depth += 1;
      } else if (ch === "}" || ch === "]") {
        depth -= 1;
        if (depth === 0) {
          return i + 1;
        }
      }
      i += 1;
    }
    return -1;
  }
  const start = i;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === "," || ch === "}" || ch === "]" || isJsonWhitespace(ch)) {
      break;
    }
    i += 1;
  }
  return i > start ? i : -1;
}

function parseTopLevelJsonObjectKeys(
  text: string,
  maxFields: number,
): { ok: true; keys: Set<string> } | { ok: false; status: 400; message: string } {
  let i = skipJsonWhitespace(text, 0);
  if (text[i] !== "{") {
    return { ok: false, status: 400, message: "Invalid JSON body." };
  }
  i = skipJsonWhitespace(text, i + 1);
  const keys = new Set<string>();
  if (text[i] === "}") {
    return { ok: true, keys };
  }

  let count = 0;
  while (i < text.length) {
    i = skipJsonWhitespace(text, i);
    const keyEnd = scanJsonStringEnd(text, i);
    if (keyEnd === -1) {
      return { ok: false, status: 400, message: "Invalid JSON body." };
    }
    let key: unknown;
    try {
      key = JSON.parse(text.slice(i, keyEnd));
    } catch {
      return { ok: false, status: 400, message: "Invalid JSON body." };
    }
    if (typeof key !== "string") {
      return { ok: false, status: 400, message: "Invalid JSON body." };
    }

    count += 1;
    if (count > maxFields) {
      return { ok: false, status: 400, message: "Too many login fields." };
    }
    if (keys.has(key)) {
      return { ok: false, status: 400, message: "Duplicate login field rejected." };
    }
    keys.add(key);

    i = skipJsonWhitespace(text, keyEnd);
    if (text[i] !== ":") {
      return { ok: false, status: 400, message: "Invalid JSON body." };
    }
    const valueEnd = skipJsonValue(text, i + 1);
    if (valueEnd === -1) {
      return { ok: false, status: 400, message: "Invalid JSON body." };
    }
    i = skipJsonWhitespace(text, valueEnd);
    if (text[i] === ",") {
      i += 1;
      continue;
    }
    if (text[i] === "}") {
      return { ok: true, keys };
    }
    return { ok: false, status: 400, message: "Invalid JSON body." };
  }

  return { ok: false, status: 400, message: "Invalid JSON body." };
}

function parseLoginBody(
  contentType: string | null,
  text: string,
  opts: { requireToken: boolean },
): ParsedLoginResult {
  if (isJsonContentType(contentType)) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return { ok: false, status: 400, message: "Invalid JSON body." };
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { ok: false, status: 400, message: "Expected JSON object with string token." };
    }
    const keyScan = parseTopLevelJsonObjectKeys(text, MAX_FORM_FIELDS);
    if (!keyScan.ok) {
      return keyScan;
    }
    for (const key of keyScan.keys) {
      if (key !== "token") {
        return { ok: false, status: 400, message: "Unexpected login field." };
      }
    }
    const hasToken = Object.prototype.hasOwnProperty.call(parsed, "token");
    if (hasToken) {
      if (typeof (parsed as Record<string, unknown>).token !== "string") {
        return { ok: false, status: 400, message: "Expected JSON object with string token." };
      }
      return { ok: true, token: (parsed as { token: string }).token };
    }
    if (opts.requireToken) {
      return { ok: false, status: 400, message: "Expected JSON object with string token." };
    }
    return { ok: true, token: "" };
  }

  if (isFormUrlEncoded(contentType)) {
    const parsed = parseUrlEncodedFields(text);
    if (!parsed.ok) {
      return parsed;
    }
    for (const key of parsed.fields.keys()) {
      if (key !== "token") {
        return { ok: false, status: 400, message: "Unexpected login field." };
      }
    }
    return { ok: true, token: parsed.fields.get("token") ?? "" };
  }

  return {
    ok: false,
    status: 415,
    message: "Expected application/json or application/x-www-form-urlencoded body.",
  };
}

async function parseLoginToken(request: Request): Promise<ParsedLoginResult> {
  const contentType = request.headers.get("content-type");
  if (!isJsonContentType(contentType) && !isFormUrlEncoded(contentType)) {
    return {
      ok: false,
      status: 415,
      message: "Expected application/json or application/x-www-form-urlencoded body.",
    };
  }
  const read = await readBoundedText(request, MAX_FORM_BYTES);
  if (!read.ok) {
    return read;
  }
  return parseLoginBody(contentType, read.text, { requireToken: true });
}

function extractSubmittedCsrf(
  fields: Map<string, string>,
  request: Request,
): string | undefined {
  for (const name of CSRF_FIELD_NAMES) {
    const val = fields.get(name);
    if (val !== undefined) return val;
  }
  return request.headers.get("x-csrf-token") ?? undefined;
}

function parsePositiveInt(raw: string | undefined): number | null {
  if (raw === undefined || !/^[1-9]\d*$/.test(raw)) return null;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) return null;
  return parsed;
}

function parseBooleanChoice(raw: string): boolean | null {
  const normalized = raw.trim().toLowerCase();
  if (normalized === "on" || normalized === "true" || normalized === "1") return true;
  if (normalized === "off" || normalized === "false" || normalized === "0") return false;
  return null;
}

function buildMutationCheckRequest(
  request: Request,
  setCookieHeader?: string,
): Request {
  const headers = new Headers();
  request.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (
      lower === "origin" ||
      lower === "referer" ||
      lower === "authorization" ||
      lower === "forwarded" ||
      lower === "x-real-ip" ||
      lower.startsWith("x-forwarded-")
    ) {
      headers.set(key, value);
    }
  });

  if (!headers.has("origin") && !headers.has("referer")) {
    const reqOrigin = normalizeOrigin(request.url);
    if (reqOrigin) {
      headers.set("origin", reqOrigin);
    }
  }

  const existingCookie = request.headers.get("cookie")?.trim() ?? "";
  const newCookiePair = setCookieHeader?.split(";")[0]?.trim() ?? "";
  const mergedCookie = [existingCookie, newCookiePair]
    .filter((part) => part.length > 0)
    .join("; ");
  if (mergedCookie) {
    headers.set("cookie", mergedCookie);
  }

  return new Request(request.url, { headers });
}

function issueCsrfForSessionCookie(
  auth: SecurityAuth,
  request: Request,
  setCookieHeader: string,
  peerIp: string | null | undefined,
): { csrfToken: string | null; expiresAt: number | null } {
  const cookiePair = setCookieHeader.split(";")[0]?.trim() ?? "";
  if (!cookiePair) {
    return { csrfToken: null, expiresAt: null };
  }
  const syntheticRequest = new Request(request.url, {
    headers: { cookie: cookiePair },
  });
  const csrf = auth.csrfToken(syntheticRequest, peerIp);
  const expiresAt = auth.sessionExpiresAt(syntheticRequest, peerIp);
  return {
    csrfToken: csrf?.token ?? null,
    expiresAt,
  };
}

export function createSecurityRouter(options: SecurityRouterOptions): Hono {
  const { runtime, auth, peer, publicOrigin } = options;
  const app = new Hono();
  const loadSpaHtml = createSpaHtmlLoader(options.clientDistDir);
  const loginFailures = new Map<string, { count: number; resetAt: number }>();

  const nowMs = (): number => (typeof auth.now === "function" ? auth.now() : Date.now());

  const normalizePeerKey = (rawPeer: string | null | undefined): string => {
    const trimmed = typeof rawPeer === "string" ? rawPeer.trim() : "";
    return trimmed.length > 0 ? trimmed : "unknown";
  };

  const getActiveLoginFailure = (
    key: string,
    now: number,
  ): { count: number; resetAt: number } | undefined => {
    const entry = loginFailures.get(key);
    if (!entry) return undefined;
    if (now >= entry.resetAt) {
      loginFailures.delete(key);
      return undefined;
    }
    return entry;
  };

  const recordLoginFailure = (key: string, now: number): void => {
    const existing = getActiveLoginFailure(key, now);
    if (existing) {
      loginFailures.delete(key);
      loginFailures.set(key, { count: existing.count + 1, resetAt: existing.resetAt });
      return;
    }

    if (loginFailures.size >= LOGIN_TRACKER_MAX_PEERS) {
      for (const [k, entry] of loginFailures) {
        if (now >= entry.resetAt) {
          loginFailures.delete(k);
        }
      }
      while (loginFailures.size >= LOGIN_TRACKER_MAX_PEERS) {
        const oldestKey = loginFailures.keys().next().value;
        if (oldestKey === undefined) break;
        loginFailures.delete(oldestKey);
      }
    }

    loginFailures.set(key, { count: 1, resetAt: now + LOGIN_WINDOW_MS });
  };

  const respondSuccess = (c: Context, message: string) => {
    c.header("Cache-Control", "no-store");
    if (wantsJson(c)) {
      const peerIp = peer(c.req.raw);
      const csrf = auth.csrfToken(c.req.raw, peerIp);
      if (csrf?.cookie) {
        c.header("Set-Cookie", csrf.cookie, { append: true });
      }
      const view = runtime.view();
      return c.json(
        {
          ok: true,
          message,
          view,
          csrfToken: csrf?.token ?? null,
          dot: deriveSecurityDot(view),
        },
        200,
      );
    }
    return c.redirect("/security", 303);
  };

  const respondError = (
    c: Context,
    status: 400 | 403 | 404 | 409 | 413 | 415,
    message: string,
    opts: { authenticated?: boolean } = {},
  ) => {
    c.header("Cache-Control", "no-store");
    if (wantsJson(c)) {
      if (
        opts.authenticated === true &&
        (status === 400 || status === 404 || status === 409)
      ) {
        const peerIp = peer(c.req.raw);
        const csrf = auth.csrfToken(c.req.raw, peerIp);
        if (csrf?.cookie) {
          c.header("Set-Cookie", csrf.cookie, { append: true });
        }
        const view = runtime.view();
        return c.json(
          {
            ok: false,
            error: message,
            view,
            csrfToken: csrf?.token ?? null,
            dot: deriveSecurityDot(view),
          },
          status,
        );
      }
      return c.json({ ok: false, error: message }, status);
    }
    return c.text(message, status);
  };

  const guardMutation = async (
    c: Context,
  ): Promise<
    { ok: true; fields: Map<string, string> } | { ok: false; response: Response | Promise<Response> }
  > => {
    c.header("Cache-Control", "no-store");

    const peerIp = peer(c.req.raw);
    if (!auth.authorizeRead(c.req.raw, peerIp)) {
      return {
        ok: false,
        response: respondError(c, 403, "Forbidden: authorization required.", {
          authenticated: false,
        }),
      };
    }

    const parsed = await parseUrlEncodedForm(c.req.raw);
    if (!parsed.ok) {
      return {
        ok: false,
        response: respondError(c, parsed.status, parsed.message, { authenticated: false }),
      };
    }

    const csrf = extractSubmittedCsrf(parsed.fields, c.req.raw);
    if (!auth.authorizeMutation(c.req.raw, peerIp, csrf)) {
      return {
        ok: false,
        response: respondError(c, 403, "Forbidden: authorization or CSRF check failed.", {
          authenticated: false,
        }),
      };
    }

    return { ok: true, fields: parsed.fields };
  };

  const handleLogin = async (c: Context, forceJson: boolean) => {
    c.header("Cache-Control", "no-store");
    const json = wantsJson(c, forceJson);

    if (!isSameBrowserOrigin(c.req.raw, publicOrigin)) {
      return json
        ? c.json({ ok: false, error: "Forbidden origin." }, 403)
        : c.text("Forbidden origin.", 403);
    }

    if (!auth.tokenConfigured) {
      const read = await readBoundedText(c.req.raw, MAX_FORM_BYTES);
      if (!read.ok) {
        return json
          ? c.json({ ok: false, error: read.message }, read.status)
          : c.text(read.message, read.status);
      }

      if (read.byteLength > 0) {
        const parsed = parseLoginBody(
          c.req.raw.headers.get("content-type"),
          read.text,
          { requireToken: false },
        );
        if (!parsed.ok) {
          return json
            ? c.json({ ok: false, error: parsed.message }, parsed.status)
            : c.text(parsed.message, parsed.status);
        }
      }

      if (json) {
        const peerIp = peer(c.req.raw);
        const csrf = auth.csrfToken(c.req.raw, peerIp);
        if (csrf?.cookie) {
          c.header("Set-Cookie", csrf.cookie, { append: true });
        }
        const view = runtime.view();
        return c.json(
          {
            ok: true,
            authenticated: true,
            csrfToken: csrf?.token ?? null,
            expiresAt: null,
            view,
            dot: deriveSecurityDot(view),
          },
          200,
        );
      }
      return c.redirect("/security", 303);
    }

    const peerIp = peer(c.req.raw);
    const key = normalizePeerKey(peerIp);
    const now = nowMs();
    const activeFailure = getActiveLoginFailure(key, now);
    if (activeFailure && activeFailure.count >= LOGIN_MAX_FAILURES) {
      const retryAfterSec = Math.max(1, Math.ceil((activeFailure.resetAt - now) / 1_000));
      c.header("Retry-After", String(retryAfterSec));
      const msg = "Too many failed login attempts. Try again later.";
      return json ? c.json({ ok: false, error: msg }, 429) : c.text(msg, 429);
    }

    // Reserve an attempt slot synchronously before yielding to async body parsing
    // so concurrent login bursts cannot bypass LOGIN_MAX_FAILURES.
    recordLoginFailure(key, now);

    const parsed = await parseLoginToken(c.req.raw);
    if (!parsed.ok) {
      return json
        ? c.json({ ok: false, error: parsed.message }, parsed.status)
        : c.text(parsed.message, parsed.status);
    }

    const result = auth.login(c.req.raw, parsed.token);
    if (!result.ok || !result.cookie) {
      const msg = "Invalid access token.";
      return json ? c.json({ ok: false, error: msg }, 401) : c.text(msg, 401);
    }

    loginFailures.delete(key);
    c.header("Set-Cookie", result.cookie);

    if (json) {
      const { csrfToken, expiresAt } = issueCsrfForSessionCookie(
        auth,
        c.req.raw,
        result.cookie,
        peerIp,
      );
      const view = runtime.view();
      return c.json(
        {
          ok: true,
          authenticated: true,
          csrfToken,
          expiresAt,
          view,
          dot: deriveSecurityDot(view),
        },
        200,
      );
    }

    return c.redirect("/security", 303);
  };

  // -------------------------------------------------------------------------
  // Session & status API routes
  // -------------------------------------------------------------------------

  app.get("/api/security/session", (c) => {
    c.header("Cache-Control", "no-store");
    const peerIp = peer(c.req.raw);
    const authenticated = auth.authorizeRead(c.req.raw, peerIp);
    if (!authenticated) {
      return c.json(
        {
          authenticated: false,
          tokenConfigured: auth.tokenConfigured,
          canMutate: false,
          csrfToken: null,
          expiresAt: null,
          demo: Boolean(options.demo),
          dot: { active: false, count: 0 },
        },
        200,
      );
    }

    const csrf = auth.csrfToken(c.req.raw, peerIp);
    if (csrf?.cookie) {
      c.header("Set-Cookie", csrf.cookie, { append: true });
    }
    const canMutate =
      csrf !== null
        ? auth.authorizeMutation(
            buildMutationCheckRequest(c.req.raw, csrf.cookie),
            peerIp,
            csrf.token,
          )
        : auth.authorizeMutation(c.req.raw, peerIp, undefined);
    const view = runtime.view();
    return c.json(
      {
        authenticated: true,
        tokenConfigured: auth.tokenConfigured,
        canMutate,
        csrfToken: csrf?.token ?? null,
        expiresAt: auth.sessionExpiresAt(c.req.raw, peerIp),
        demo: Boolean(options.demo),
        dot: deriveSecurityDot(view),
      },
      200,
    );
  });

  app.get("/api/security/status", (c) => {
    c.header("Cache-Control", "no-store");
    const peerIp = peer(c.req.raw);
    if (!auth.authorizeRead(c.req.raw, peerIp)) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    return c.json(runtime.view(), 200);
  });

  // -------------------------------------------------------------------------
  // Audit system prompt API routes (GET / PUT / DELETE)
  // -------------------------------------------------------------------------

  app.get("/api/security/prompt", (c) => {
    c.header("Cache-Control", "no-store");
    const peerIp = peer(c.req.raw);
    if (!auth.authorizeRead(c.req.raw, peerIp)) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    const view = runtime.view();
    return c.json(
      {
        systemPrompt: view.settings.aiSystemPrompt,
        defaultSystemPrompt: view.settings.defaultAiSystemPrompt,
        maxLength: MAX_AI_SYSTEM_PROMPT_CHARS,
      },
      200,
    );
  });

  app.put("/api/security/prompt", async (c) => {
    c.header("Cache-Control", "no-store");
    const peerIp = peer(c.req.raw);
    if (!auth.authorizeRead(c.req.raw, peerIp)) {
      return c.json({ ok: false, error: "Unauthorized" }, 401);
    }
    if (!auth.authorizeMutation(c.req.raw, peerIp)) {
      return c.json({ ok: false, error: "Forbidden: authorization or CSRF check failed." }, 403);
    }
    if (!isJsonContentType(c.req.raw.headers.get("content-type"))) {
      return c.json({ ok: false, error: "Expected application/json body." }, 415);
    }
    const read = await readBoundedText(c.req.raw, MAX_PROMPT_BODY_BYTES);
    if (!read.ok) {
      return c.json({ ok: false, error: read.message }, read.status);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(read.text);
    } catch {
      return c.json({ ok: false, error: "Invalid JSON body." }, 400);
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return c.json({ ok: false, error: "Expected JSON object with systemPrompt." }, 400);
    }
    const keys = Object.keys(parsed);
    if (keys.some((k) => k !== "systemPrompt") || !Object.prototype.hasOwnProperty.call(parsed, "systemPrompt")) {
      return c.json({ ok: false, error: "Expected JSON object containing only systemPrompt." }, 400);
    }

    const rawPrompt = (parsed as { systemPrompt: unknown }).systemPrompt;
    let validated: string | undefined;
    try {
      validated = validateAiSystemPrompt(rawPrompt, "systemPrompt");
    } catch (error) {
      return c.json(
        { ok: false, error: error instanceof Error ? error.message : "Invalid system prompt." },
        400,
      );
    }

    try {
      runtime.updateSettings({ aiSystemPrompt: validated ?? null });
    } catch {
      return c.json({ ok: false, error: "Unable to save audit system prompt." }, 400);
    }

    const csrf = auth.csrfToken(c.req.raw, peerIp);
    if (csrf?.cookie) {
      c.header("Set-Cookie", csrf.cookie, { append: true });
    }
    const view = runtime.view();
    return c.json(
      {
        ok: true,
        message: validated ? "Audit system prompt saved." : "Audit system prompt reset to default.",
        systemPrompt: view.settings.aiSystemPrompt,
        defaultSystemPrompt: view.settings.defaultAiSystemPrompt,
        maxLength: MAX_AI_SYSTEM_PROMPT_CHARS,
        view,
        csrfToken: csrf?.token ?? null,
        dot: deriveSecurityDot(view),
      },
      200,
    );
  });

  app.delete("/api/security/prompt", (c) => {
    c.header("Cache-Control", "no-store");
    const peerIp = peer(c.req.raw);
    if (!auth.authorizeRead(c.req.raw, peerIp)) {
      return c.json({ ok: false, error: "Unauthorized" }, 401);
    }
    if (!auth.authorizeMutation(c.req.raw, peerIp)) {
      return c.json({ ok: false, error: "Forbidden: authorization or CSRF check failed." }, 403);
    }
    try {
      runtime.updateSettings({ aiSystemPrompt: null });
    } catch {
      return c.json({ ok: false, error: "Unable to reset audit system prompt." }, 400);
    }

    const csrf = auth.csrfToken(c.req.raw, peerIp);
    if (csrf?.cookie) {
      c.header("Set-Cookie", csrf.cookie, { append: true });
    }
    const view = runtime.view();
    return c.json(
      {
        ok: true,
        message: "Audit system prompt reset to default.",
        systemPrompt: view.settings.aiSystemPrompt,
        defaultSystemPrompt: view.settings.defaultAiSystemPrompt,
        maxLength: MAX_AI_SYSTEM_PROMPT_CHARS,
        view,
        csrfToken: csrf?.token ?? null,
        dot: deriveSecurityDot(view),
      },
      200,
    );
  });

  // -------------------------------------------------------------------------
  // Login routes
  // -------------------------------------------------------------------------

  app.get("/security/login", (c) => {
    c.header("Cache-Control", "no-store");
    if (!auth.tokenConfigured) {
      return c.redirect("/security", 303);
    }
    if (auth.authorizeRead(c.req.raw, peer(c.req.raw))) {
      return c.redirect("/security", 303);
    }
    return renderSpaResponse(c, loadSpaHtml);
  });

  app.post("/api/security/login", (c) => handleLogin(c, true));
  app.post("/security/login", (c) => handleLogin(c, false));

  // -------------------------------------------------------------------------
  // Security, Settings & Chat SPA document routes
  // -------------------------------------------------------------------------

  const serveProtectedSpa = (c: Context) => {
    c.header("Cache-Control", "no-store");
    const peerIp = peer(c.req.raw);
    if (!auth.authorizeRead(c.req.raw, peerIp)) {
      return c.redirect("/security/login", 303);
    }

    const csrf = auth.csrfToken(c.req.raw, peerIp);
    if (csrf?.cookie) {
      c.header("Set-Cookie", csrf.cookie, { append: true });
    }
    return renderSpaResponse(c, loadSpaHtml);
  };

  app.get("/security", serveProtectedSpa);
  app.get("/settings", serveProtectedSpa);
  app.get("/chat", serveProtectedSpa);

  // -------------------------------------------------------------------------
  // Mutation routes (all routed through guardMutation)
  // -------------------------------------------------------------------------

  app.post("/security/scan", async (c) => {
    const guarded = await guardMutation(c);
    if (!guarded.ok) return guarded.response;

    if (hasUnexpectedField(guarded.fields)) {
      return respondError(c, 400, "Unexpected form field.", { authenticated: true });
    }

    void runtime.requestScan("manual").catch(() => {});
    return respondSuccess(c, "Security scan queued.");
  });

  app.post("/security/mode", async (c) => {
    const guarded = await guardMutation(c);
    if (!guarded.ok) return guarded.response;

    if (hasUnexpectedField(guarded.fields, MODE_FIELD_SET)) {
      return respondError(c, 400, "Unexpected form field.", { authenticated: true });
    }

    const mode = guarded.fields.get("mode");
    if (!mode || !MODE_SET.has(mode)) {
      return respondError(c, 400, "Invalid lockdown mode.", { authenticated: true });
    }

    try {
      runtime.updateSettings({ mode: mode as LockdownMode });
    } catch {
      return respondError(c, 400, "Unable to update lockdown mode.", { authenticated: true });
    }
    return respondSuccess(c, `Lockdown mode updated to ${mode}.`);
  });

  app.post("/security/settings", async (c) => {
    const guarded = await guardMutation(c);
    if (!guarded.ok) return guarded.response;

    const overrides: RuntimeOverrides = {};
    const criteriaUpdates: Partial<Record<CriterionId, boolean>> = {};
    let hasCriteria = false;
    let hasAnyField = false;

    for (const [key, value] of guarded.fields.entries()) {
      if (CSRF_FIELD_NAMES.has(key)) continue;

      if (key === "scanIntervalMinutes") {
        const minutes = parsePositiveInt(value);
        if (minutes === null || minutes < 1 || minutes > 1440) {
          return respondError(
            c,
            400,
            "Scan interval must be an integer between 1 and 1440 minutes.",
            { authenticated: true },
          );
        }
        overrides.scanIntervalMinutes = minutes;
        hasAnyField = true;
        continue;
      }

      if (key === "scheduledScansPaused") {
        const parsedBool = parseBooleanChoice(value);
        if (parsedBool === null) {
          return respondError(c, 400, "Invalid scheduledScansPaused value.", {
            authenticated: true,
          });
        }
        overrides.scheduledScansPaused = parsedBool;
        hasAnyField = true;
        continue;
      }

      if (key === "scanIntensity") {
        if (!SCAN_INTENSITY_SET.has(value)) {
          return respondError(
            c,
            400,
            "Scan intensity must be one of quick, standard, or deep.",
            { authenticated: true },
          );
        }
        overrides.scanIntensity = value as ScanIntensity;
        hasAnyField = true;
        continue;
      }

      if (key.startsWith("criteria.")) {
        const criterionId = key.slice("criteria.".length);
        if (!CRITERION_SET.has(criterionId)) {
          return respondError(c, 400, "Unknown security criterion.", { authenticated: true });
        }
        const parsedBool = parseBooleanChoice(value);
        if (parsedBool === null) {
          return respondError(c, 400, "Invalid criterion toggle value.", { authenticated: true });
        }
        criteriaUpdates[criterionId as CriterionId] = parsedBool;
        hasCriteria = true;
        hasAnyField = true;
        continue;
      }

      return respondError(c, 400, "Unknown settings field.", { authenticated: true });
    }

    if (!hasAnyField) {
      return respondError(c, 400, "No settings fields submitted.", { authenticated: true });
    }
    if (hasCriteria) {
      overrides.criteria = criteriaUpdates;
    }

    try {
      runtime.updateSettings(overrides);
    } catch {
      return respondError(c, 400, "Invalid security settings.", { authenticated: true });
    }
    return respondSuccess(c, "Security settings saved.");
  });

  app.post("/security/proposals/:id/approve", async (c) => {
    const guarded = await guardMutation(c);
    if (!guarded.ok) return guarded.response;

    if (hasUnexpectedField(guarded.fields, REVISION_FIELD_SET)) {
      return respondError(c, 400, "Unexpected form field.", { authenticated: true });
    }

    const revision = parsePositiveInt(guarded.fields.get("revision"));
    if (revision === null) {
      return respondError(c, 400, "A positive integer proposal revision is required.", {
        authenticated: true,
      });
    }

    const id = c.req.param("id");
    let approved: boolean;
    try {
      approved = await runtime.approve(id, revision);
    } catch {
      return respondError(c, 409, "Unable to approve containment proposal.", {
        authenticated: true,
      });
    }
    if (!approved) {
      return respondError(
        c,
        409,
        "Proposal is stale, already settled, or ineligible in the current mode.",
        { authenticated: true },
      );
    }
    return respondSuccess(c, "Containment proposal approved.");
  });

  app.post("/security/proposals/:id/reject", async (c) => {
    const guarded = await guardMutation(c);
    if (!guarded.ok) return guarded.response;

    if (hasUnexpectedField(guarded.fields, REVISION_FIELD_SET)) {
      return respondError(c, 400, "Unexpected form field.", { authenticated: true });
    }

    const revision = parsePositiveInt(guarded.fields.get("revision"));
    if (revision === null) {
      return respondError(c, 400, "A positive integer proposal revision is required.", {
        authenticated: true,
      });
    }

    const id = c.req.param("id");
    let rejected: boolean;
    try {
      rejected = runtime.reject(id, revision);
    } catch {
      return respondError(c, 409, "Unable to reject containment proposal.", {
        authenticated: true,
      });
    }
    if (!rejected) {
      return respondError(c, 409, "Proposal is stale or already settled.", {
        authenticated: true,
      });
    }
    return respondSuccess(c, "Containment proposal rejected.");
  });

  app.post("/security/actions/:id/unlock", async (c) => {
    const guarded = await guardMutation(c);
    if (!guarded.ok) return guarded.response;

    if (hasUnexpectedField(guarded.fields)) {
      return respondError(c, 400, "Unexpected form field.", { authenticated: true });
    }

    const id = c.req.param("id");
    let unlocked: boolean;
    try {
      unlocked = await runtime.unlock(id);
    } catch {
      return respondError(c, 409, "Containment action rollback failed.", {
        authenticated: true,
      });
    }
    if (!unlocked) {
      return respondError(c, 409, "Containment action could not be rolled back.", {
        authenticated: true,
      });
    }
    return respondSuccess(c, "Containment action rolled back.");
  });

  app.post("/security/test-alert", async (c) => {
    const guarded = await guardMutation(c);
    if (!guarded.ok) return guarded.response;

    if (hasUnexpectedField(guarded.fields, CHANNEL_FIELD_SET)) {
      return respondError(c, 400, "Unexpected form field.", { authenticated: true });
    }

    const channelRaw = guarded.fields.get("channel");
    let channel: AlertChannel | undefined;
    if (channelRaw !== undefined && channelRaw !== "") {
      if (!CHANNEL_SET.has(channelRaw)) {
        return respondError(c, 400, "Alert channel is not eligible.", { authenticated: true });
      }
      channel = channelRaw as AlertChannel;
    }

    try {
      runtime.sendTestAlert(channel);
    } catch {
      return respondError(c, 400, "Selected alert channel is not ready for delivery.", {
        authenticated: true,
      });
    }
    return respondSuccess(
      c,
      channel ? `Test alert queued for ${channel}.` : "Test alert queued.",
    );
  });

  app.post("/security/alerts/:id/dismiss", async (c) => {
    const guarded = await guardMutation(c);
    if (!guarded.ok) return guarded.response;

    if (hasUnexpectedField(guarded.fields)) {
      return respondError(c, 400, "Unexpected form field.", { authenticated: true });
    }

    const id = c.req.param("id");
    let dismissed: boolean;
    try {
      dismissed = runtime.dismissAlert(id);
    } catch {
      return respondError(c, 409, "Unable to dismiss security alert.", {
        authenticated: true,
      });
    }
    if (!dismissed) {
      return respondError(c, 404, "Alert not found or already dismissed.", {
        authenticated: true,
      });
    }
    return respondSuccess(c, "Security alert dismissed.");
  });

  return app;
}
