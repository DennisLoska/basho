import type { AiModelOverride, AiVoiceOverride, ChatUsage, StoredChatMessage } from "@pelen/kit/chat";
import {
  ChatSessionNotFoundError,
  type AiDisabledModelStore,
  type AiLadderStore,
  type ChatSessionStore,
  type StoredAiLadder,
} from "@pelen/kit/chat/server";
import { redactSecrets } from "./config";
import type { SecurityStore } from "./store";
import type { SecuritySecrets } from "./types";

const KEY_AI_MODEL_OVERRIDE = "ai_model_override";
const KEY_AI_VOICE_OVERRIDE = "ai_voice_override";
const KEY_AI_LADDER = "ai_ladder";
const KEY_AI_DISABLED_MODELS = "ai_disabled_models";

function isValidRoute(value: unknown): value is AiModelOverride {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    typeof (value as AiModelOverride).provider === "string" &&
    (value as AiModelOverride).provider.trim().length > 0 &&
    typeof (value as AiModelOverride).model === "string" &&
    (value as AiModelOverride).model.trim().length > 0
  );
}

function cloneRoute(route: AiModelOverride): AiModelOverride {
  return { provider: route.provider, model: route.model };
}

const STRUCTURAL_ENVELOPE_KEYS = new Set([
  "id",
  "role",
  "type",
  "kind",
  "toolCallId",
  "toolName",
  "status",
  "provider",
  "model",
  "mimeType",
  "finishReason",
  "createdAt",
]);

const FORCE_REDACT_SUBTREE_KEYS = new Set([
  "args",
  "arguments",
  "result",
  "data",
  "content",
  "summary",
  "attachments",
  "parts",
]);

function redactChatValue(
  value: unknown,
  secrets: SecuritySecrets | undefined,
  parentKey?: string,
  forceRedact = false,
): unknown {
  if (!secrets) return value;
  if (typeof value === "string") {
    if (!forceRedact && parentKey !== undefined && STRUCTURAL_ENVELOPE_KEYS.has(parentKey)) {
      return value;
    }
    return redactSecrets(value, secrets);
  }
  if (Array.isArray(value)) {
    const nextForce = forceRedact || (parentKey !== undefined && FORCE_REDACT_SUBTREE_KEYS.has(parentKey));
    return value.map((item) => redactChatValue(item, secrets, undefined, nextForce));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      const childForce = forceRedact || FORCE_REDACT_SUBTREE_KEYS.has(k);
      out[k] = redactChatValue(v, secrets, k, childForce);
    }
    return out;
  }
  return value;
}

function aggregateChatUsage(turns: readonly ChatUsage[]): ChatUsage | undefined {
  const result: ChatUsage = {};
  let total = 0;
  let missingCost = false;
  let explicitTotal = false;
  for (const turn of turns) {
    const tokens = turn.totalTokens ?? (turn.inputTokens ?? 0) + (turn.outputTokens ?? 0);
    explicitTotal ||= turn.totalTokens !== undefined;
    total += tokens;
    missingCost ||=
      turn.estimatedCostUsd === undefined &&
      (tokens > 0 || (turn.cachedInputTokens ?? 0) > 0);
    if (turn.costIncomplete) result.costIncomplete = true;
    for (const key of [
      "inputTokens",
      "outputTokens",
      "cachedInputTokens",
      "estimatedCostUsd",
    ] as const) {
      if (turn[key] !== undefined) {
        result[key] = (result[key] ?? 0) + turn[key]!;
      }
    }
  }
  if (explicitTotal) result.totalTokens = total;
  if (missingCost && result.estimatedCostUsd !== undefined) result.costIncomplete = true;
  return Object.keys(result).length > 0 ? result : undefined;
}

export interface BashoAiSettingsStores<Ctx = string> {
  getOverride(ctx: Ctx): AiModelOverride | null;
  setOverride(ctx: Ctx, override: AiModelOverride | null): void;
  getVoiceOverride(ctx: Ctx): AiVoiceOverride | null;
  setVoiceOverride(ctx: Ctx, override: AiVoiceOverride | null): void;
  ladderStore: AiLadderStore<Ctx>;
  disabledModelStore: AiDisabledModelStore<Ctx>;
}

export function createBashoAiSettingsStores<Ctx = string>(
  store: SecurityStore,
): BashoAiSettingsStores<Ctx> {
  const getOverride = (): AiModelOverride | null => {
    try {
      const raw = store.readSetting<unknown>(KEY_AI_MODEL_OVERRIDE);
      return isValidRoute(raw) ? cloneRoute(raw) : null;
    } catch {
      return null;
    }
  };

  const setOverride = (_ctx: Ctx, override: AiModelOverride | null): void => {
    if (override === null) {
      store.deleteSetting(KEY_AI_MODEL_OVERRIDE);
      return;
    }
    store.writeSetting(KEY_AI_MODEL_OVERRIDE, cloneRoute(override));
  };

  const getVoiceOverride = (): AiVoiceOverride | null => {
    try {
      const raw = store.readSetting<unknown>(KEY_AI_VOICE_OVERRIDE);
      return isValidRoute(raw) ? cloneRoute(raw) : null;
    } catch {
      return null;
    }
  };

  const setVoiceOverride = (_ctx: Ctx, override: AiVoiceOverride | null): void => {
    if (override === null) {
      store.deleteSetting(KEY_AI_VOICE_OVERRIDE);
      return;
    }
    store.writeSetting(KEY_AI_VOICE_OVERRIDE, cloneRoute(override));
  };

  const normalizeStoredLadder = (raw: unknown): StoredAiLadder => {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      return { revision: "0", routes: null };
    }
    const candidate = raw as { revision?: unknown; routes?: unknown };
    const revision =
      typeof candidate.revision === "string" && candidate.revision.length > 0
        ? candidate.revision
        : "0";
    if (candidate.routes === null || candidate.routes === undefined) {
      return { revision, routes: null };
    }
    if (Array.isArray(candidate.routes) && candidate.routes.every(isValidRoute)) {
      return { revision, routes: candidate.routes.map(cloneRoute) };
    }
    return { revision, routes: null };
  };

  const ladderStore: AiLadderStore<Ctx> = {
    read(): StoredAiLadder {
      try {
        return normalizeStoredLadder(store.readSetting<unknown>(KEY_AI_LADDER));
      } catch {
        return { revision: "0", routes: null };
      }
    },
    compareAndSet(_ctx, input) {
      return store.compareAndSetSetting<StoredAiLadder>(KEY_AI_LADDER, (currentRaw) => {
        const current = normalizeStoredLadder(currentRaw);
        if (current.revision !== input.expectedRevision) {
          return { ok: false };
        }
        const next: StoredAiLadder = {
          revision: crypto.randomUUID(),
          routes: input.routes ? input.routes.map(cloneRoute) : null,
        };
        return { ok: true, value: next };
      });
    },
  };

  const readDisabledList = (): AiModelOverride[] => {
    try {
      const raw = store.readSetting<unknown>(KEY_AI_DISABLED_MODELS);
      if (!Array.isArray(raw)) return [];
      return raw.filter(isValidRoute).map(cloneRoute);
    } catch {
      return [];
    }
  };

  const disabledModelStore: AiDisabledModelStore<Ctx> = {
    list() {
      return readDisabledList();
    },
    setDisabled(_ctx, model, disabled) {
      store.compareAndSetSetting<AiModelOverride[]>(KEY_AI_DISABLED_MODELS, (currentRaw) => {
        const list = Array.isArray(currentRaw)
          ? currentRaw.filter(isValidRoute).map(cloneRoute)
          : [];
        const key = `${model.provider}\0${model.model}`;
        const map = new Map<string, AiModelOverride>(
          list.map((entry) => [`${entry.provider}\0${entry.model}`, entry]),
        );
        if (disabled) {
          map.set(key, cloneRoute(model));
        } else {
          map.delete(key);
        }
        const next = [...map.values()].sort(
          (a, b) => a.provider.localeCompare(b.provider) || a.model.localeCompare(b.model),
        );
        return { ok: true, value: next };
      });
    },
  };

  return {
    getOverride,
    setOverride,
    getVoiceOverride,
    setVoiceOverride,
    ladderStore,
    disabledModelStore,
  };
}

function extractUserPreview(rawJson: string | null): string {
  if (!rawJson) return "New chat";
  try {
    const parsed = JSON.parse(rawJson) as { content?: unknown };
    let text = "";
    if (typeof parsed.content === "string") {
      text = parsed.content;
    } else if (Array.isArray(parsed.content)) {
      text = parsed.content
        .map((part) =>
          typeof part === "object" &&
          part !== null &&
          (part as { type?: unknown }).type === "text" &&
          typeof (part as { text?: unknown }).text === "string"
            ? (part as { text: string }).text
            : "",
        )
        .join(" ");
    }
    const normalized = text.trim().replace(/\s+/g, " ");
    if (!normalized) return "New chat";
    return normalized.length > 60 ? `${normalized.slice(0, 59)}...` : normalized;
  } catch {
    return "New chat";
  }
}

export function createBashoChatSessionStore<Ctx = string>(
  store: SecurityStore,
  options: {
    principal?: (ctx: Ctx) => string;
    secrets?: SecuritySecrets;
  } = {},
): ChatSessionStore<Ctx> {
  const resolvePrincipal = (ctx: Ctx): string => {
    if (options.principal) return options.principal(ctx);
    if (typeof ctx === "string" && ctx.length > 0) return ctx;
    return "operator";
  };

  return {
    principal: resolvePrincipal,
    async create(ctx, init) {
      const safeTitle =
        init?.title !== undefined && options.secrets
          ? redactSecrets(init.title, options.secrets)
          : (init?.title ?? null);
      const id = store.createChatSession(resolvePrincipal(ctx), safeTitle);
      return { id };
    },
    async load(ctx, id) {
      const rawMessages = store.loadChatSessionMessages(resolvePrincipal(ctx), id);
      if (rawMessages === null) return null;
      return rawMessages.map((raw) => JSON.parse(raw) as StoredChatMessage);
    },
    async append(ctx, id, messages) {
      const serialized = messages.map((msg) =>
        JSON.stringify(redactChatValue(msg, options.secrets)),
      );
      const ok = store.appendChatSessionMessages(resolvePrincipal(ctx), id, serialized);
      if (!ok) {
        throw new ChatSessionNotFoundError();
      }
    },
    async truncate(ctx, id, count) {
      const ok = store.truncateChatSessionMessages(resolvePrincipal(ctx), id, count);
      if (!ok) {
        throw new ChatSessionNotFoundError();
      }
    },
    async list(ctx) {
      const rows = store.listChatSessions(resolvePrincipal(ctx));
      return rows.map((row) => {
        const turns: ChatUsage[] = [];
        try {
          const parsedUsage = JSON.parse(row.assistantUsageJson) as unknown;
          if (Array.isArray(parsedUsage)) {
            for (const entry of parsedUsage) {
              if (typeof entry === "string") {
                try {
                  const nested = JSON.parse(entry) as ChatUsage;
                  if (nested && typeof nested === "object") turns.push(nested);
                } catch {
                  // Ignore malformed usage JSON strings.
                }
              } else if (entry && typeof entry === "object") {
                turns.push(entry as ChatUsage);
              }
            }
          }
        } catch {
          // Ignore malformed usage arrays.
        }
        const usage = aggregateChatUsage(turns);
        return {
          id: row.id,
          title: row.title ?? extractUserPreview(row.firstUserMessageJson),
          updatedAt: row.updatedAt,
          messageCount: row.messageCount,
          ...(usage ? { usage } : {}),
        };
      });
    },
    async delete(ctx, id) {
      return store.deleteChatSession(resolvePrincipal(ctx), id);
    },
    async rename(ctx, id, title) {
      const safeTitle = options.secrets ? redactSecrets(title, options.secrets) : title;
      return store.renameChatSession(resolvePrincipal(ctx), id, safeTitle);
    },
  };
}
