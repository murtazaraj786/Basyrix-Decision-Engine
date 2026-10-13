import { readFileSync } from "node:fs";
import { defineConfig } from "vite";
import { createBrowserViteConfig } from "../build/vite.js";
import { resolveAllowedHosts } from "../build/allowedHosts.js";
import { localProviderPlugins } from "../server/providers/local.js";
import { apiNotFoundPlugin } from "../server/standalone/api-not-found.js";
import { standaloneVoiceTools } from "../server/standalone/voiceTools.js";
// The complete upstream browser and provider catalog stays intact. Host-only
// credential editing and the local MCP listener are not exposed on the web.
export default defineConfig(({ command }) => {
  const config = createBrowserViteConfig({
    command, host: "0.0.0.0", port: 4173,
    allowedHosts: resolveAllowedHosts("godseye.basyrix.com"),
    plugins: [
      ...localProviderPlugins({ realtime: { tools: standaloneVoiceTools() } }),
      apiNotFoundPlugin(),
      {
        name: "basyrix-godseye",
        transform(code, id) {
          if (id.endsWith("/src/layers/submarineCables/bundledSource.js")) return 'export function createBundledCableSource() { return { label: "Own cable data", async fetch() { throw new Error("Import your own cable GeoJSON in the Basyrix console"); } }; }';
          if (id.includes("/src/") && (code.includes("import.meta.env.MAPILLARY_CLIENT_TOKEN") || code.includes("import.meta.env?.MAPILLARY_CLIENT_TOKEN"))) return code.replaceAll("import.meta.env.MAPILLARY_CLIENT_TOKEN", "window.BASYRIX_CONFIG?.mapillaryToken").replaceAll("import.meta.env?.MAPILLARY_CLIENT_TOKEN", "window.BASYRIX_CONFIG?.mapillaryToken");
          if (id.endsWith("/src/maps/defaultSources.js")) return readFileSync(new URL("./maps.js", import.meta.url), "utf8");
          if (id.endsWith("/src/app/controls.js")) {
            const scene = "scene: { viewer, mapStackController, operations },";
            const flight = "if (!styleManager.hasShareState) {";
            if (!code.includes(scene) || !code.includes(flight)) throw new Error("Review upstream camera startup changes");
            return code.replace(scene, "scene: { viewer, tileset, mapStackController, operations },").replace(flight, "if (!styleManager.hasShareState && tileset) {");
          }
          if (id.endsWith("/src/main.js")) return code.replace(/import\.meta\.env\.GOOGLE_MAPS_API_KEY/g, "window.BASYRIX_CONFIG?.googleApiKey").replace(/import\.meta\.env\.CESIUM_ION_TOKEN/g, "window.BASYRIX_CONFIG?.cesiumToken") + '\nimport { enhance } from "../.basyrix/client.js"; enhance(application);';
        },
        transformIndexHtml: {
          order: "pre",
          handler(html) {
            return html.replace(/<link[^>]+href="https:\/\/fonts\.(?:googleapis|gstatic)\.com[^>]*>/g, "").replace('src="/src/main.js"', 'src="/.basyrix/bootstrap.js"').replace("<title>God's Eye View</title>", "<title>Basyrix | God's Eye View</title>")
              .replace("</head>", '<link rel="stylesheet" href="/.basyrix/theme.css"></head>');
          },
        },
      },
    ],
  });
  // Configuration is delivered only through the authenticated Worker. Never
  // embed provider secrets into build artifacts; browser tokens are explicit.
  config.preview = { ...config.preview, host: "0.0.0.0", port: 4173, allowedHosts: ["localhost", "127.0.0.1", "godseye.basyrix.com"] };
  // Current satellite.js workers use ES modules and top-level await.
  config.worker = { ...config.worker, format: "es" };
  return config;
});
