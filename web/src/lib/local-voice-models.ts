import type { LocalVoiceRuntimeEnv } from "@pelen/kit/ui";

export const DEFAULT_LOCAL_STT_MODEL_WEBGPU = "parakeet-tdt-0.6b-v2-fp16";
export const DEFAULT_LOCAL_STT_MODEL_WASM = "parakeet-tdt-0.6b-v2-int8";

export const WEBGPU_FP16_MODEL_VARIANTS: Readonly<Record<string, string>> = Object.freeze({
  "parakeet-tdt-0.6b-v2-int8": "parakeet-tdt-0.6b-v2-fp16",
  "whisper-base-int8": "whisper-base-fp16",
  "whisper-tiny-int8": "whisper-tiny-fp16",
});

export const WASM_INT8_MODEL_VARIANTS: Readonly<Record<string, string>> = Object.freeze({
  "parakeet-tdt-0.6b-v2-fp16": "parakeet-tdt-0.6b-v2-int8",
  "whisper-base-fp16": "whisper-base-int8",
  "whisper-tiny-fp16": "whisper-tiny-int8",
});

/**
 * Maps a catalog local STT model ID to its WebGPU-native FP16 variant when WebGPU is
 * available, or to its WASM INT8 variant when WebGPU is unavailable.
 */
export function resolvePreferredLocalVoiceModelId(
  modelId: string,
  webgpuAvailable: boolean,
): string {
  if (webgpuAvailable) {
    return WEBGPU_FP16_MODEL_VARIANTS[modelId] ?? modelId;
  }
  return WASM_INT8_MODEL_VARIANTS[modelId] ?? modelId;
}

/**
 * Synchronous heuristic for whether the current browser context exposes WebGPU
 * (`navigator.gpu.requestAdapter` in a secure context) before async adapter probing completes.
 */
export function hasSynchronousWebGpuCandidate(env?: LocalVoiceRuntimeEnv): boolean {
  const globalScope =
    typeof globalThis !== "undefined"
      ? (globalThis as {
          isSecureContext?: unknown;
          navigator?: LocalVoiceRuntimeEnv["navigator"];
        })
      : undefined;
  const isSecureContext =
    env?.isSecureContext ??
    (typeof globalScope?.isSecureContext === "boolean"
      ? globalScope.isSecureContext
      : undefined);
  if (isSecureContext === false) {
    return false;
  }
  const nav = env && "navigator" in env ? env.navigator : globalScope?.navigator;
  return typeof nav?.gpu?.requestAdapter === "function";
}
