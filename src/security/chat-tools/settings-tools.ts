import { defineTool } from "@pelen/kit/ai";
import type { AiRoute, AiSettingsSnapshot } from "@pelen/kit/chat";
import { redactSecrets, validateAiSystemPrompt } from "../config";
import type { SecurityRuntime } from "../runtime";
import {
  criterionIds,
  lockdownModes,
  MAX_AI_SYSTEM_PROMPT_CHARS,
  scanIntensities,
  type CriterionId,
  type LockdownMode,
  type RuntimeOverrides,
  type ScanIntensity,
} from "../types";
import { isPlainObject } from "./exec";

const MODE_SET = new Set<string>(lockdownModes);
const SCAN_INTENSITY_SET = new Set<string>(scanIntensities);
const CRITERION_SET = new Set<string>(criterionIds);
const SECURITY_SETTINGS_UPDATE_KEYS = new Set<string>([
  "mode",
  "scanIntervalMinutes",
  "scheduledScansPaused",
  "scanIntensity",
  "criteria",
]);
const MIN_CHAT_SCAN_INTERVAL_MINUTES = 5;
const MAX_CHAT_SCAN_INTERVAL_MINUTES = 1_440;
type LadderCapability = "chat" | "transcription";
const MAX_CATALOG_RETURNED = 50;
const OPERATOR_PRINCIPAL = "operator";

export interface SettingsToolsDeps {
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

function formatSecuritySettings(runtime: SecurityRuntime) {
  const view = runtime.view();
  return {
    hostLabel: view.hostLabel,
    mode: view.settings.mode,
    scanIntervalMinutes: view.settings.scanIntervalMinutes,
    scheduledScansPaused: view.settings.scheduledScansPaused,
    scanIntensity: view.settings.scanIntensity,
    criteria: { ...view.settings.criteria },
    customAuditPromptConfigured: view.settings.aiSystemPrompt !== null,
    nextScanAt: view.nextScanAt !== null ? new Date(view.nextScanAt).toISOString() : null,
    helperReady: view.helperReady,
  };
}

export function createSettingsTools(
  runtime: SecurityRuntime,
  deps: SettingsToolsDeps = {},
) {
  const redactError = deps.redactError ?? runtime.pelen?.redactError;

  const getSecuritySettings = defineTool({
    name: "get_security_settings",
    description:
      "Read current host security settings including lockdown mode, scan interval, scheduled scan pause state, scan intensity, enabled posture criteria, custom audit prompt status, next scan time, and lockdown helper readiness.",
    activityLabel: "Reading security settings",
    jsonSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: () => formatSecuritySettings(runtime),
  });

  const updateSecuritySettings = defineTool({
    name: "update_security_settings",
    description:
      "Update host security settings (mode, scanIntervalMinutes 5..1440, scheduledScansPaused, scanIntensity, or posture criteria toggles). Only invoke when the operator explicitly asks.",
    activityLabel: "Updating security settings",
    jsonSchema: {
      type: "object",
      properties: {
        mode: {
          type: "string",
          enum: ["monitor", "approve", "auto-lockdown"],
        },
        scanIntervalMinutes: {
          type: "integer",
          minimum: MIN_CHAT_SCAN_INTERVAL_MINUTES,
          maximum: MAX_CHAT_SCAN_INTERVAL_MINUTES,
        },
        scheduledScansPaused: { type: "boolean" },
        scanIntensity: {
          type: "string",
          enum: ["quick", "standard", "deep"],
        },
        criteria: {
          type: "object",
          additionalProperties: { type: "boolean" },
        },
      },
      additionalProperties: false,
    },
    execute: (rawInput: {
      mode?: string;
      scanIntervalMinutes?: number;
      scheduledScansPaused?: boolean;
      scanIntensity?: string;
      criteria?: Record<string, unknown>;
    }) => {
      if (!isPlainObject(rawInput)) {
        return { ok: false, error: "Invalid input: expected a settings object." };
      }

      for (const key of Object.keys(rawInput)) {
        if (!SECURITY_SETTINGS_UPDATE_KEYS.has(key)) {
          return {
            ok: false,
            error: `Unknown security settings field "${key}".`,
          };
        }
      }

      const overrides: RuntimeOverrides = {};
      let hasAnyField = false;

      if (rawInput.mode !== undefined) {
        if (typeof rawInput.mode !== "string" || !MODE_SET.has(rawInput.mode)) {
          return {
            ok: false,
            error: `Invalid mode "${String(rawInput.mode)}". Expected one of: ${lockdownModes.join(", ")}.`,
          };
        }
        overrides.mode = rawInput.mode as LockdownMode;
        hasAnyField = true;
      }

      if (rawInput.scanIntervalMinutes !== undefined) {
        const val = rawInput.scanIntervalMinutes;
        if (
          typeof val !== "number" ||
          !Number.isInteger(val) ||
          val < MIN_CHAT_SCAN_INTERVAL_MINUTES ||
          val > MAX_CHAT_SCAN_INTERVAL_MINUTES
        ) {
          return {
            ok: false,
            error: `Invalid scanIntervalMinutes: expected integer between ${MIN_CHAT_SCAN_INTERVAL_MINUTES} and ${MAX_CHAT_SCAN_INTERVAL_MINUTES}.`,
          };
        }
        overrides.scanIntervalMinutes = val;
        hasAnyField = true;
      }

      if (rawInput.scheduledScansPaused !== undefined) {
        if (typeof rawInput.scheduledScansPaused !== "boolean") {
          return {
            ok: false,
            error: "Invalid scheduledScansPaused: expected boolean.",
          };
        }
        overrides.scheduledScansPaused = rawInput.scheduledScansPaused;
        hasAnyField = true;
      }

      if (rawInput.scanIntensity !== undefined) {
        if (
          typeof rawInput.scanIntensity !== "string" ||
          !SCAN_INTENSITY_SET.has(rawInput.scanIntensity)
        ) {
          return {
            ok: false,
            error: `Invalid scanIntensity "${String(rawInput.scanIntensity)}". Expected one of: ${scanIntensities.join(", ")}.`,
          };
        }
        overrides.scanIntensity = rawInput.scanIntensity as ScanIntensity;
        hasAnyField = true;
      }

      if (rawInput.criteria !== undefined) {
        if (!isPlainObject(rawInput.criteria)) {
          return {
            ok: false,
            error: "Invalid criteria: expected an object mapping criterion IDs to booleans.",
          };
        }
        const entries = Object.entries(rawInput.criteria);
        if (entries.length === 0) {
          return {
            ok: false,
            error: "Invalid criteria: provide at least one criterion toggle.",
          };
        }
        const criteriaPatch: Partial<Record<CriterionId, boolean>> = {};
        for (const [key, value] of entries) {
          if (!CRITERION_SET.has(key)) {
            return {
              ok: false,
              error: `Unknown security criterion "${key}". Valid criteria: ${criterionIds.join(", ")}.`,
            };
          }
          if (typeof value !== "boolean") {
            return {
              ok: false,
              error: `Invalid value for criterion "${key}": expected boolean.`,
            };
          }
          criteriaPatch[key as CriterionId] = value;
        }
        overrides.criteria = criteriaPatch;
        hasAnyField = true;
      }

      if (!hasAnyField) {
        return {
          ok: false,
          error:
            "Provide at least one setting to update (mode, scanIntervalMinutes, scheduledScansPaused, scanIntensity, or criteria).",
        };
      }

      try {
        runtime.updateSettings(overrides);
        return {
          ok: true,
          settings: formatSecuritySettings(runtime),
        };
      } catch (error) {
        return {
          ok: false,
          error: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const getAuditPrompt = defineTool({
    name: "get_audit_prompt",
    description:
      "Read the current custom AI security audit system prompt, the built-in default audit prompt, whether the default is active, and the character limit.",
    activityLabel: "Reading AI audit system prompt",
    jsonSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: () => {
      const view = runtime.view();
      return {
        customPrompt: view.settings.aiSystemPrompt,
        defaultPrompt: view.settings.defaultAiSystemPrompt,
        usingDefault: view.settings.aiSystemPrompt === null,
        maxChars: MAX_AI_SYSTEM_PROMPT_CHARS,
      };
    },
  });

  const updateAuditPrompt = defineTool({
    name: "update_audit_prompt",
    description:
      "Set a custom AI security audit system prompt used during host security scans. Validates length and disallows NUL bytes. Only invoke when the operator explicitly asks.",
    activityLabel: "Updating AI audit system prompt",
    jsonSchema: {
      type: "object",
      properties: {
        prompt: { type: "string" },
      },
      required: ["prompt"],
      additionalProperties: false,
    },
    execute: (rawInput: { prompt?: string }) => {
      const input = isPlainObject(rawInput) ? rawInput : {};
      if (typeof input.prompt !== "string") {
        return {
          ok: false,
          error: "prompt must be a non-empty string.",
        };
      }

      let validated: string | undefined;
      try {
        validated = validateAiSystemPrompt(input.prompt, "prompt");
      } catch (error) {
        return {
          ok: false,
          error: sanitizeErrorMessage(error, redactError),
        };
      }

      if (!validated) {
        return {
          ok: false,
          error:
            "Audit prompt cannot be empty. Use reset_audit_prompt to restore the default audit prompt.",
        };
      }

      try {
        runtime.updateSettings({ aiSystemPrompt: validated });
        return {
          ok: true,
          length: validated.length,
          usingDefault: false,
          maxChars: MAX_AI_SYSTEM_PROMPT_CHARS,
        };
      } catch (error) {
        return {
          ok: false,
          error: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const resetAuditPrompt = defineTool({
    name: "reset_audit_prompt",
    description:
      "Reset the AI security audit system prompt back to Basho's built-in default. Only invoke when the operator explicitly asks.",
    activityLabel: "Resetting AI audit system prompt",
    jsonSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: () => {
      try {
        runtime.updateSettings({ aiSystemPrompt: null });
        return {
          ok: true,
          usingDefault: true,
        };
      } catch (error) {
        return {
          ok: false,
          error: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const describeCapability = (snap: AiSettingsSnapshot, capability: LadderCapability) => {
    const state = snap.capabilities[capability];
    if (!state) return undefined;
    return {
      effective: state.effective,
      ...(state.effectiveStatus ? { effectiveStatus: state.effectiveStatus } : {}),
      savedLadder: state.ladder?.saved ?? null,
      deploymentLadder: state.ladder?.deployment ?? [],
      routes: state.routes,
      providers: state.providers,
      catalogCount: state.catalog.length,
      catalogTruncated: state.catalog.length > MAX_CATALOG_RETURNED,
      catalog: state.catalog.slice(0, MAX_CATALOG_RETURNED).map((item) => ({
        provider: item.provider,
        model: item.model,
        ...(item.label ? { label: item.label } : {}),
      })),
    };
  };

  const getAiSettings = defineTool({
    name: "get_ai_settings",
    description:
      "Read secret-free AI routing settings per capability (chat and speech-to-text transcription): effective model, saved fallback ladder (first step is the chosen model), deployment ladder, provider statuses, catalog, and disabled models.",
    activityLabel: "Reading AI settings",
    jsonSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: async () => {
      const pelenCtx = runtime.pelen;
      if (!pelenCtx) {
        return {
          ok: false,
          error: "AI settings are unavailable in this runtime.",
        };
      }
      try {
        const snap = await pelenCtx.aiSettingsService.get(OPERATOR_PRINCIPAL);
        return {
          ok: true,
          chat: describeCapability(snap, "chat"),
          transcription: describeCapability(snap, "transcription"),
          providers: snap.providers,
          disabledModels: snap.models.disabled,
          inUseModels: snap.models.inUse,
          updatedAt: snap.updatedAt,
        };
      } catch (error) {
        return {
          ok: false,
          error: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const updateAiLadder = defineTool({
    name: "update_ai_ladder",
    description:
      "Update the ordered fallback ladder (array of { provider, model }, first step is the chosen model) of one capability, chat (default) or transcription (speech-to-text), or reset it to the deployment ladder (reset: true). Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      return rec.reset === true ? "Resetting AI fallback ladder" : "Updating AI fallback ladder";
    },
    jsonSchema: {
      type: "object",
      properties: {
        capability: { type: "string", enum: ["chat", "transcription"] },
        routes: {
          type: "array",
          items: {
            type: "object",
            properties: {
              provider: { type: "string" },
              model: { type: "string" },
            },
            required: ["provider", "model"],
            additionalProperties: false,
          },
        },
        reset: { type: "boolean" },
      },
      additionalProperties: false,
    },
    execute: async (rawInput: {
      capability?: string;
      routes?: Array<{ provider?: string; model?: string }> | null;
      reset?: boolean;
    }) => {
      const pelenCtx = runtime.pelen;
      if (!pelenCtx) {
        return {
          ok: false,
          error: "AI settings are unavailable in this runtime.",
        };
      }
      const input = isPlainObject(rawInput) ? rawInput : {};
      const shouldReset = input.reset === true || input.routes === null;
      const capability = input.capability ?? "chat";
      if (capability !== "chat" && capability !== "transcription") {
        return { ok: false, error: 'capability must be "chat" or "transcription".' };
      }

      const save = async (routes: AiRoute[] | null) => {
        const current = await pelenCtx.aiSettingsStore.readLadder(OPERATOR_PRINCIPAL, capability);
        const snap = await pelenCtx.aiSettingsService.saveLadder(OPERATOR_PRINCIPAL, {
          capability,
          expectedRevision: current.revision,
          routes,
        });
        return {
          ok: true,
          reset: routes === null,
          capability,
          savedLadder: snap.capabilities[capability]?.ladder?.saved ?? null,
          effective: snap.capabilities[capability]?.effective ?? null,
        };
      };

      if (shouldReset) {
        try {
          return await save(null);
        } catch (error) {
          return {
            ok: false,
            error: sanitizeErrorMessage(error, redactError),
          };
        }
      }

      if (!Array.isArray(input.routes) || input.routes.length === 0) {
        return {
          ok: false,
          error:
            "Provide a non-empty routes array of { provider, model } entries, or pass reset: true to restore defaults.",
        };
      }

      const parsedRoutes: AiRoute[] = [];
      for (let i = 0; i < input.routes.length; i += 1) {
        const entry = input.routes[i];
        if (!isPlainObject(entry)) {
          return {
            ok: false,
            error: `Invalid route at index ${i}: expected an object with provider and model.`,
          };
        }
        const provider = typeof entry.provider === "string" ? entry.provider.trim() : "";
        const model = typeof entry.model === "string" ? entry.model.trim() : "";
        if (!provider || !model) {
          return {
            ok: false,
            error: `Invalid route at index ${i}: provider and model must be non-empty strings.`,
          };
        }
        parsedRoutes.push({ provider, model });
      }

      try {
        return await save(parsedRoutes);
      } catch (error) {
        return {
          ok: false,
          error: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  const setModelDisabled = defineTool({
    name: "set_model_disabled",
    description:
      "Disable or re-enable a specific provider/model in AI settings. Models currently referenced by an active ladder cannot be disabled until removed from it. Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      const action = rec.disabled === true ? "Disabling" : "Enabling";
      const provider = typeof rec.provider === "string" ? rec.provider : "";
      const model = typeof rec.model === "string" ? rec.model : "";
      return provider && model ? `${action} ${provider}/${model}` : `${action} AI model`;
    },
    jsonSchema: {
      type: "object",
      properties: {
        provider: { type: "string" },
        model: { type: "string" },
        disabled: { type: "boolean" },
      },
      required: ["provider", "model", "disabled"],
      additionalProperties: false,
    },
    execute: async (rawInput: {
      provider?: string;
      model?: string;
      disabled?: boolean;
    }) => {
      const pelenCtx = runtime.pelen;
      if (!pelenCtx) {
        return {
          ok: false,
          error: "AI settings are unavailable in this runtime.",
        };
      }
      const input = isPlainObject(rawInput) ? rawInput : {};
      const provider = typeof input.provider === "string" ? input.provider.trim() : "";
      const model = typeof input.model === "string" ? input.model.trim() : "";
      if (!provider || !model) {
        return {
          ok: false,
          provider,
          model,
          disabled: input.disabled === true,
          error: "Both provider and model must be non-empty strings.",
        };
      }
      if (typeof input.disabled !== "boolean") {
        return {
          ok: false,
          provider,
          model,
          disabled: false,
          error: "disabled must be a boolean.",
        };
      }

      const disabled = input.disabled;
      try {
        const snap = await pelenCtx.aiSettingsService.setModelEnabled(
          OPERATOR_PRINCIPAL,
          {
            provider,
            model,
            enabled: !disabled,
          },
        );
        return {
          ok: true,
          provider,
          model,
          disabled,
          disabledModels: snap.models.disabled,
        };
      } catch (error) {
        return {
          ok: false,
          provider,
          model,
          disabled,
          error: sanitizeErrorMessage(error, redactError),
        };
      }
    },
  });

  return [
    getSecuritySettings,
    updateSecuritySettings,
    getAuditPrompt,
    updateAuditPrompt,
    resetAuditPrompt,
    getAiSettings,
    updateAiLadder,
    setModelDisabled,
  ] as const;
}
