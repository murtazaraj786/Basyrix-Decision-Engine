import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  page: "/monitor.html",
  aliases: ["/monitor", "/secops"],
  apiRoutes: [
    {
      binding: "SECOPS_PORTAL",
      prefixes: [
        "/dashboard",
        "/indicators",
        "/council-reviews",
        "/ingest",
        "/integrations",
        "/findings",
        "/assets",
        "/cases",
        "/customers",
        "/actions",
        "/health",
        "/version",
      ],
    },
  ],
});
