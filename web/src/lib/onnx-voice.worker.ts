import * as ort from "onnxruntime-web";
import { restoreWorkerGlobalWindow } from "./onnx-worker-dom-shim";
import { attachOnnxWorkerHandler } from "@pelen/kit/ui";
import { unwrapOnnxRuntimeModule } from "./onnx-runtime";

restoreWorkerGlobalWindow();
attachOnnxWorkerHandler(unwrapOnnxRuntimeModule(ort));
