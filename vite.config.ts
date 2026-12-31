import tailwindcss from "@tailwindcss/vite";
import { themeInlineScript } from "@pelen/kit/themes";
import { defineConfig, type Plugin } from "vite";
import solid from "vite-plugin-solid";

const prepaintScript = themeInlineScript({
  storageKey: "pelen-theme",
  legacyKeys: ["basho-theme"],
  defaultPreference: "matte-black",
});

const pelenPrepaintPlugin: Plugin = {
  name: "basho-pelen-prepaint",
  transformIndexHtml(html) {
    return html.replace(
      "<!--pelen-prepaint-->",
      `<script>${prepaintScript}</script>`,
    );
  },
};

export default defineConfig({
  root: "web",
  plugins: [solid(), tailwindcss(), pelenPrepaintPlugin],
  resolve: {
    dedupe: ["solid-js", "@kobalte/core"],
  },
  optimizeDeps: {
    exclude: ["onnxruntime-web"],
  },
  worker: {
    format: "es",
    plugins: () => [solid()],
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:6969",
        changeOrigin: false,
      },
      "/sse": {
        target: "http://127.0.0.1:6969",
        changeOrigin: false,
      },
      "/security": {
        target: "http://127.0.0.1:6969",
        changeOrigin: false,
        bypass(req) {
          if (req.method === "GET" && req.headers.accept?.includes("text/html")) {
            return "/index.html";
          }
          return undefined;
        },
      },
    },
  },
  build: {
    outDir: "../dist/client",
    emptyOutDir: true,
  },
});
