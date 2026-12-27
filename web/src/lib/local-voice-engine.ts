import {
  createLocalWebGpuEngine,
  type LocalWebGpuEngine,
  type OnnxRuntimeWebLike,
} from "@pelen/kit/ui";

export function unwrapOnnxRuntimeModule(raw: unknown): OnnxRuntimeWebLike {
  const rec = raw as {
    Tensor?: unknown;
    InferenceSession?: { create?: unknown };
    default?: {
      Tensor?: unknown;
      InferenceSession?: { create?: unknown };
    };
  } | null;
  const candidate =
    typeof rec?.Tensor === "function" && typeof rec?.InferenceSession?.create === "function"
      ? rec
      : rec?.default;
  if (
    typeof candidate?.Tensor !== "function" ||
    typeof candidate?.InferenceSession?.create !== "function"
  ) {
    throw new Error(
      "Loaded onnxruntime-web module is missing Tensor or InferenceSession.create.",
    );
  }
  return candidate as unknown as OnnxRuntimeWebLike;
}

export async function loadOnnxRuntimeWeb(): Promise<OnnxRuntimeWebLike> {
  const raw = await import("onnxruntime-web");
  return unwrapOnnxRuntimeModule(raw);
}

export function createBashoLocalVoiceEngine(): LocalWebGpuEngine {
  return createLocalWebGpuEngine({
    loadOrt: loadOnnxRuntimeWeb,
  });
}
