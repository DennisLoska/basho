import { defineTool } from "@pelen/kit/ai";
import type { AiModelOverride } from "@pelen/kit/chat";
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
const VOICE_MODES = new Set<string>(["browser", "local", "provider"]);
const MIN_CHAT_SCAN_INTERVAL_MINUTES = 5;
const MAX_CHAT_SCAN_INTERVAL_MINUTES = 1_440;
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

  const getAiSettings = defineTool({
    name: "get_ai_settings",
    description:
      "Read secret-free AI routing settings: effective model route, active model override, fallback ladder, provider statuses, disabled models, voice transcription override and status, quick picks, and available catalog models.",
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
        const [snap, storedVoiceOverride] = await Promise.all([
          pelenCtx.aiSettingsService.get(OPERATOR_PRINCIPAL),
          pelenCtx.getVoiceOverride
            ? Promise.resolve(pelenCtx.getVoiceOverride(OPERATOR_PRINCIPAL))
            : Promise.resolve(null),
        ]);
        const catalog = snap.catalog.slice(0, MAX_CATALOG_RETURNED).map((item) => ({
          provider: item.provider,
          model: item.model,
          ...(item.label ? { label: item.label } : {}),
        }));
        return {
          ok: true,
          source: snap.source,
          effective: snap.effective,
          ...(snap.effectiveStatus ? { effectiveStatus: snap.effectiveStatus } : {}),
          override: snap.override,
          ladder: snap.ladder,
          ladderRoutes: snap.ladderRoutes ?? [],
          ...(snap.ladderSettings ? { ladderSettings: snap.ladderSettings } : {}),
          providers: snap.providers,
          disabledModels: snap.modelSettings?.disabled ?? [],
          inUseModels: snap.modelSettings?.inUse ?? [],
          voiceOverride: snap.voiceSettings?.override ?? storedVoiceOverride ?? null,
          ...(snap.voiceSettings ? { voiceSettings: snap.voiceSettings } : {}),
          quickPicks: snap.quickPicks,
          catalogCount: snap.catalog.length,
          catalogTruncated: snap.catalog.length > MAX_CATALOG_RETURNED,
          catalog,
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

  const setAiModelOverride = defineTool({
    name: "set_ai_model_override",
    description:
      "Pin an explicit AI provider and model override (validating against configured providers and router policy), or clear the override (clear: true) to return to automatic fallback ladder routing. Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      if (rec.clear === true) return "Clearing AI model override";
      const provider = typeof rec.provider === "string" ? rec.provider : "";
      const model = typeof rec.model === "string" ? rec.model : "";
      return provider && model
        ? `Setting AI model override to ${provider}/${model}`
        : "Updating AI model override";
    },
    jsonSchema: {
      type: "object",
      properties: {
        provider: { type: "string" },
        model: { type: "string" },
        clear: { type: "boolean" },
      },
      additionalProperties: false,
    },
    execute: async (rawInput: {
      provider?: string | null;
      model?: string | null;
      clear?: boolean;
    }) => {
      const pelenCtx = runtime.pelen;
      if (!pelenCtx) {
        return {
          ok: false,
          error: "AI settings are unavailable in this runtime.",
        };
      }
      const input = isPlainObject(rawInput) ? rawInput : {};
      const shouldClear =
        input.clear === true ||
        (input.provider === null && (input.model === null || input.model === undefined));

      if (shouldClear) {
        try {
          const snap = await pelenCtx.aiSettingsService.resetOverride(OPERATOR_PRINCIPAL);
          return {
            ok: true,
            cleared: true,
            source: snap.source,
            override: snap.override,
            effective: snap.effective,
          };
        } catch (error) {
          return {
            ok: false,
            error: sanitizeErrorMessage(error, redactError),
          };
        }
      }

      const provider = typeof input.provider === "string" ? input.provider.trim() : "";
      const model = typeof input.model === "string" ? input.model.trim() : "";
      if (!provider || !model) {
        return {
          ok: false,
          error:
            "Provide both non-empty provider and model to set an override, or pass clear: true to reset.",
        };
      }

      const candidate: AiModelOverride = { provider, model };

      try {
        const status = await pelenCtx.router.status();
        const providerEntry = status.providers.find(
          (entry) => String(entry.provider) === provider,
        );
        if (!providerEntry) {
          return {
            ok: false,
            error: `Unknown AI provider "${provider}".`,
          };
        }
        if (!providerEntry.configured) {
          return {
            ok: false,
            error: `AI provider "${provider}" is not configured (credentials missing).`,
          };
        }
        if (pelenCtx.router.modelSettings?.allows(candidate) === false) {
          return {
            ok: false,
            error: `Model "${provider}/${model}" is not allowed by router policy.`,
          };
        }

        const snap = await pelenCtx.aiSettingsService.setOverride(
          OPERATOR_PRINCIPAL,
          candidate,
        );
        return {
          ok: true,
          cleared: false,
          source: snap.source,
          override: snap.override,
          effective: snap.effective,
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
      "Update the ordered AI fallback routing ladder (array of { provider, model }) or reset it to the deployment default ladder (reset: true). Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      return rec.reset === true ? "Resetting AI fallback ladder" : "Updating AI fallback ladder";
    },
    jsonSchema: {
      type: "object",
      properties: {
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
      const ladderService = pelenCtx.aiSettingsService.ladder;
      if (!ladderService) {
        return {
          ok: false,
          error: "AI fallback ladder editing is unavailable in this runtime.",
        };
      }

      const input = isPlainObject(rawInput) ? rawInput : {};
      const shouldReset = input.reset === true || input.routes === null;

      if (shouldReset) {
        try {
          const current = await pelenCtx.ladderStore.read(OPERATOR_PRINCIPAL);
          const snap = await ladderService.save(OPERATOR_PRINCIPAL, {
            expectedRevision: current.revision,
            routes: null,
          });
          return {
            ok: true,
            reset: true,
            ladder: snap.ladder,
            ladderRoutes: snap.ladderRoutes ?? [],
            effective: snap.effective,
          };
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

      const parsedRoutes: AiModelOverride[] = [];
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
        const current = await pelenCtx.ladderStore.read(OPERATOR_PRINCIPAL);
        const snap = await ladderService.save(OPERATOR_PRINCIPAL, {
          expectedRevision: current.revision,
          routes: parsedRoutes,
        });
        return {
          ok: true,
          reset: false,
          ladder: snap.ladder,
          ladderRoutes: snap.ladderRoutes ?? [],
          effective: snap.effective,
        };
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
      "Disable or re-enable a specific provider/model in AI settings. Models currently referenced by an active override or ladder cannot be disabled until removed from active routing. Only invoke when the operator explicitly asks.",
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
        if (pelenCtx.aiSettingsService.models?.editable) {
          const snap = await pelenCtx.aiSettingsService.models.setEnabled(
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
            disabledModels: snap.modelSettings?.disabled ?? [],
          };
        }

        if (
          disabled &&
          pelenCtx.router.modelSettings?.allows({ provider, model }) === false
        ) {
          return {
            ok: false,
            provider,
            model,
            disabled,
            error: `Model "${provider}/${model}" is not allowed by router policy.`,
          };
        }
        await pelenCtx.disabledModelStore.setDisabled(
          OPERATOR_PRINCIPAL,
          { provider, model },
          disabled,
        );
        const disabledModels = await pelenCtx.disabledModelStore.list(OPERATOR_PRINCIPAL);
        return {
          ok: true,
          provider,
          model,
          disabled,
          disabledModels,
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

  const setVoiceOverride = defineTool({
    name: "set_voice_override",
    description:
      "Set or clear the server-side voice transcription (STT) provider and model override (mode: provider with provider and model, clear: true to reset, or browser/local to clear the server override). Only invoke when the operator explicitly asks.",
    activityLabel: (input) => {
      const rec = isPlainObject(input) ? input : {};
      if (rec.clear === true) return "Clearing voice transcription override";
      return "Updating voice transcription override";
    },
    jsonSchema: {
      type: "object",
      properties: {
        mode: {
          type: "string",
          enum: ["browser", "local", "provider"],
        },
        provider: { type: "string" },
        model: { type: "string" },
        clear: { type: "boolean" },
      },
      additionalProperties: false,
    },
    execute: async (rawInput: {
      mode?: string;
      provider?: string;
      model?: string;
      clear?: boolean;
    }) => {
      const pelenCtx = runtime.pelen;
      if (!pelenCtx) {
        return {
          ok: false,
          error: "AI settings are unavailable in this runtime.",
        };
      }

      const input = isPlainObject(rawInput) ? rawInput : {};
      const mode = input.mode !== undefined ? String(input.mode).trim() : undefined;
      if (mode !== undefined && !VOICE_MODES.has(mode)) {
        return {
          ok: false,
          error: 'Invalid voice mode. Expected "browser", "local", or "provider".',
        };
      }

      const provider = typeof input.provider === "string" ? input.provider.trim() : "";
      const model = typeof input.model === "string" ? input.model.trim() : "";

      const clearVoiceOverride = async () => {
        if (pelenCtx.aiSettingsService.voice?.editable) {
          const snap = await pelenCtx.aiSettingsService.voice.resetOverride(
            OPERATOR_PRINCIPAL,
          );
          return {
            voiceOverride: snap.voiceSettings?.override ?? null,
            effective: snap.voiceSettings?.effective ?? null,
            source: snap.voiceSettings?.source ?? "defaults",
          };
        }
        if (pelenCtx.setVoiceOverride) {
          await pelenCtx.setVoiceOverride(OPERATOR_PRINCIPAL, null);
          return {
            voiceOverride: null,
            effective: null,
            source: "defaults" as const,
          };
        }
        throw new Error("Voice override persistence is not configured in this runtime.");
      };

      if (input.clear === true) {
        try {
          const cleared = await clearVoiceOverride();
          return {
            ok: true,
            cleared: true,
            ...cleared,
          };
        } catch (error) {
          return {
            ok: false,
            error: sanitizeErrorMessage(error, redactError),
          };
        }
      }

      if (mode === "browser" || mode === "local") {
        if (provider || model) {
          return {
            ok: false,
            error: `provider and model only apply to server-side "provider" voice transcription, not "${mode}" mode.`,
          };
        }
        try {
          const cleared = await clearVoiceOverride();
          return {
            ok: true,
            cleared: true,
            mode,
            ...cleared,
            note: `Cleared server-side provider voice override. Voice mode "${mode}" is controlled in the browser under Settings -> Voice.`,
          };
        } catch (error) {
          return {
            ok: false,
            error: sanitizeErrorMessage(error, redactError),
          };
        }
      }

      if (!provider || !model) {
        return {
          ok: false,
          error:
            'Provide both provider and model for server-side voice transcription, mode ("browser" or "local"), or clear: true to reset.',
        };
      }

      try {
        if (pelenCtx.aiSettingsService.voice) {
          if (!pelenCtx.aiSettingsService.voice.editable) {
            return {
              ok: false,
              error: "Voice override editing is not enabled in this runtime.",
            };
          }
          const snap = await pelenCtx.aiSettingsService.voice.setOverride(
            OPERATOR_PRINCIPAL,
            { provider, model },
          );
          return {
            ok: true,
            cleared: false,
            mode: "provider",
            source: snap.voiceSettings?.source ?? "override",
            voiceOverride: snap.voiceSettings?.override ?? { provider, model },
            effective: snap.voiceSettings?.effective ?? null,
          };
        }

        return {
          ok: false,
          error: "Server-side speech-to-text transcription is not configured on this router.",
        };
      } catch (error) {
        return {
          ok: false,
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
    setAiModelOverride,
    updateAiLadder,
    setModelDisabled,
    setVoiceOverride,
  ] as const;
}
