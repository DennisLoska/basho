// @pelen/kit/ui bundles SolidJS UI components alongside attachOnnxWorkerHandler,
// so evaluating @pelen/kit/ui inside a Web Worker triggers solid-js/web's top-level
// delegateEvents() call, which reads window.document.addEventListener.
// Provide a minimal temporary stub only during worker module evaluation, then clean it up.
let installedTemporaryWindow = false;

if (typeof globalThis !== "undefined" && !("window" in globalThis)) {
  try {
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      writable: true,
      value: {
        document: {
          addEventListener() {},
        },
      },
    });
    installedTemporaryWindow = true;
  } catch {
    // Ignore if globalThis is non-extensible.
  }
}

export function restoreWorkerGlobalWindow(): void {
  if (!installedTemporaryWindow) return;
  installedTemporaryWindow = false;
  try {
    delete (globalThis as { window?: unknown }).window;
  } catch {
    // Ignore cleanup errors on restricted globals.
  }
}
