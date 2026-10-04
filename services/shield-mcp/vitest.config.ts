import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  // The tests drive the real spyshield-api app (services/spyshield-api/src) behind the service
  // binding, so detection and plan gating are exercised for real. That source imports "hono",
  // which CI only installs here -- point it at this package's copy.
  resolve: { alias: { hono: fileURLToPath(new URL("./node_modules/hono/dist/index.js", import.meta.url)) } },
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
  },
});
