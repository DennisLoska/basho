import {
  createLocalWebGpuEngine,
  type LocalWebGpuEngine,
  type OnnxRuntimeWebLike,
} from "@pelen/kit/ui";

export async function loadOnnxRuntimeWeb(): Promise<OnnxRuntimeWebLike> {
  const mod = await import("onnxruntime-web");
  return mod as unknown as OnnxRuntimeWebLike;
}

export function createBashoLocalVoiceEngine(): LocalWebGpuEngine {
  return createLocalWebGpuEngine({
    loadOrt: loadOnnxRuntimeWeb,
  });
}
