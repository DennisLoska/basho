import type { AiRoute, ChatUsage, StoredChatMessage } from "@pelen/kit/chat";
import {
  AiSettingsError,
  ChatSessionNotFoundError,
  type AiSettingsService,
  type AiSettingsStore,
  type ChatSessionStore,
  type StoredAiLadder,
} from "@pelen/kit/chat/server";
import { redactSecrets } from "./config";
import type { SecurityStore } from "./store";
import type { SecuritySecrets } from "./types";

// The chat key predates the per-capability ladders and is kept so saved ladders survive.
const KEY_AI_LADDER = "ai_ladder";
const KEY_AI_TRANSCRIPTION_LADDER = "ai_ladder_transcription";
const KEY_AI_DISABLED_MODELS = "ai_disabled_models";

function isValidRoute(value: unknown): value is AiRoute {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    typeof (value as AiRoute).provider === "string" &&
    (value as AiRoute).provider.trim().length > 0 &&
    typeof (value as AiRoute).model === "string" &&
    (value as AiRoute).model.trim().length > 0
  );
}

function cloneRoute(route: AiRoute): AiRoute {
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

function ladderKey(capability: string): string {
  if (capability === "chat") return KEY_AI_LADDER;
  if (capability === "transcription") return KEY_AI_TRANSCRIPTION_LADDER;
  return `${KEY_AI_LADDER}_${capability}`;
}

function normalizeStoredLadder(raw: unknown): StoredAiLadder {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { revision: "0", routes: null };
  }
  const candidate = raw as { revision?: unknown; routes?: unknown };
  const revision =
    typeof candidate.revision === "string" && candidate.revision.length > 0
      ? candidate.revision
      : "0";
  if (Array.isArray(candidate.routes) && candidate.routes.every(isValidRoute)) {
    return { revision, routes: candidate.routes.map(cloneRoute) };
  }
  return { revision, routes: null };
}

/** The operator's saved ladders and disabled models, persisted in the security database. */
export function createBashoAiSettingsStore<Ctx = string>(
  store: SecurityStore,
): AiSettingsStore<Ctx> {
  const readDisabledList = (raw: unknown): AiRoute[] =>
    Array.isArray(raw) ? raw.filter(isValidRoute).map(cloneRoute) : [];

  return {
    readLadder(_ctx, capability) {
      try {
        return normalizeStoredLadder(store.readSetting<unknown>(ladderKey(capability)));
      } catch {
        return { revision: "0", routes: null };
      }
    },
    saveLadder(_ctx, write) {
      return store.compareAndSetSetting<StoredAiLadder>(ladderKey(write.capability), (currentRaw) => {
        if (normalizeStoredLadder(currentRaw).revision !== write.expectedRevision) {
          return { ok: false };
        }
        return {
          ok: true,
          value: {
            revision: crypto.randomUUID(),
            routes: write.routes ? write.routes.map(cloneRoute) : null,
          },
        };
      });
    },
    listDisabledModels() {
      try {
        return readDisabledList(store.readSetting<unknown>(KEY_AI_DISABLED_MODELS));
      } catch {
        return [];
      }
    },
    setModelDisabled(_ctx, route, disabled) {
      store.compareAndSetSetting<AiRoute[]>(KEY_AI_DISABLED_MODELS, (currentRaw) => {
        const map = new Map(
          readDisabledList(currentRaw).map((entry) => [`${entry.provider}\0${entry.model}`, entry]),
        );
        const key = `${route.provider}\0${route.model}`;
        if (disabled) {
          map.set(key, cloneRoute(route));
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
}

/**
 * Removes the model overrides of earlier versions. An override becomes the first step of the
 * capability's ladder when the settings service accepts that ladder, and is dropped otherwise.
 */
export async function migrateModelOverrides(
  store: SecurityStore,
  service: AiSettingsService<string>,
  principal = "operator",
): Promise<void> {
  const legacy = [
    { key: "ai_model_override", capability: "chat" },
    { key: "ai_voice_override", capability: "transcription" },
  ] as const;
  for (const { key, capability } of legacy) {
    const raw = store.readSetting<unknown>(key);
    if (raw === null || raw === undefined) continue;
    if (isValidRoute(raw)) {
      const ladder = (await service.get(principal)).capabilities[capability]?.ladder;
      if (!ladder) continue;
      const routes = [
        cloneRoute(raw),
        // A stale saved ladder is not in use and would get the override rejected with it.
        ...((ladder.invalid ? null : ladder.saved) ?? ladder.deployment)
          .filter((route) => route.provider !== raw.provider || route.model !== raw.model)
          .map(cloneRoute),
      ];
      const label = `${capability} override ${raw.provider}/${raw.model}`;
      try {
        await service.saveLadder(principal, { capability, expectedRevision: ladder.revision, routes });
        console.info(`[pelen:migration] ${label} is now the first ladder step`);
      } catch (error) {
        // Keep the override for the next start when the check itself could not run.
        if (!(error instanceof AiSettingsError) || error.code === "unavailable") {
          console.warn(`[pelen:migration] ${label} not migrated yet, retrying on the next start`);
          continue;
        }
        console.warn(`[pelen:migration] ${label} dropped: ${error.code}`);
      }
    }
    store.deleteSetting(key);
  }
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
