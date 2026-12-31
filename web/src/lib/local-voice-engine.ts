import {
  createLocalWebGpuEngine,
  createWorkerOnnxRuntime,
  type LocalVoiceModel,
  type LocalVoiceRuntimeEnv,
  type LocalWebGpuEngine,
  type LocalWebGpuEngineOptions,
  type OnnxRuntimeWebLike,
  type OnnxWorkerLike,
} from "@pelen/kit/ui";
import {
  DEFAULT_LOCAL_STT_MODEL_WASM,
  DEFAULT_LOCAL_STT_MODEL_WEBGPU,
  WASM_INT8_MODEL_VARIANTS,
  WEBGPU_FP16_MODEL_VARIANTS,
  hasSynchronousWebGpuCandidate,
  resolvePreferredLocalVoiceModelId,
} from "./local-voice-models";
import { unwrapOnnxRuntimeModule } from "./onnx-runtime";

export {
  DEFAULT_LOCAL_STT_MODEL_WASM,
  DEFAULT_LOCAL_STT_MODEL_WEBGPU,
  WASM_INT8_MODEL_VARIANTS,
  WEBGPU_FP16_MODEL_VARIANTS,
  hasSynchronousWebGpuCandidate,
  resolvePreferredLocalVoiceModelId,
  unwrapOnnxRuntimeModule,
};

export async function loadOnnxRuntimeWeb(): Promise<OnnxRuntimeWebLike> {
  const raw = await import("onnxruntime-web");
  return unwrapOnnxRuntimeModule(raw);
}

export function createOnnxVoiceWorker(): OnnxWorkerLike {
  return new Worker(new URL("./onnx-voice.worker.ts", import.meta.url), {
    type: "module",
  });
}

export interface BashoLocalVoiceEngineOptions
  extends Omit<LocalWebGpuEngineOptions, "loadOrt" | "model"> {
  /** Initial catalog model ID or custom model metadata. Defaults to Parakeet FP16 on WebGPU or INT8 on WASM. */
  model?: string | LocalVoiceModel;
  /** Optional custom worker factory (for tests). Defaults to Basho's dedicated module worker when `Worker` is available. */
  spawnWorker?: () => OnnxWorkerLike;
  /** Optional custom ONNX runtime loader overriding the worker runtime. */
  loadOrt?: () => Promise<OnnxRuntimeWebLike>;
  /** Optional environment override for synchronous WebGPU detection (for tests). */
  runtimeEnv?: LocalVoiceRuntimeEnv;
}

export function createBashoLocalVoiceEngine(
  options: BashoLocalVoiceEngineOptions = {},
): LocalWebGpuEngine {
  const { model, spawnWorker, loadOrt, runtimeEnv, ...rest } = options;
  const webgpuCandidate = hasSynchronousWebGpuCandidate(runtimeEnv);
  const initialModel: string | LocalVoiceModel =
    model === undefined
      ? webgpuCandidate
        ? DEFAULT_LOCAL_STT_MODEL_WEBGPU
        : DEFAULT_LOCAL_STT_MODEL_WASM
      : typeof model === "string"
        ? resolvePreferredLocalVoiceModelId(model, webgpuCandidate)
        : model;

  const resolvedLoadOrt: () => Promise<OnnxRuntimeWebLike> =
    loadOrt ??
    (async () => {
      if (spawnWorker) {
        return createWorkerOnnxRuntime(spawnWorker);
      }
      if (typeof Worker === "function") {
        return createWorkerOnnxRuntime(createOnnxVoiceWorker);
      }
      return loadOnnxRuntimeWeb();
    });

  return createLocalWebGpuEngine({
    ...rest,
    model: initialModel,
    loadOrt: resolvedLoadOrt,
  });
}
