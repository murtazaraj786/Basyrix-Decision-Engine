import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  requiredSurface: "secops",
  page: "/monitor.html",
  aliases: ["/monitor", "/secops"],
  redirects: {
    "/automation": "https://auto.basyrix.com/",
    "/automation.html": "https://auto.basyrix.com/",
    "/auto": "https://auto.basyrix.com/",
    "/council": "https://council.basyrix.com/",
    "/council.html": "https://council.basyrix.com/",
    "/fabric": "https://deceng.basyrix.com/",
    "/fabric.html": "https://deceng.basyrix.com/",
    "/deceng": "https://deceng.basyrix.com/",
    "/atlas": "https://atlas.basyrix.com/",
    "/atlas.html": "https://atlas.basyrix.com/",
  },
  apiRoutes: [
    {
      binding: "SECOPS_PORTAL",
      prefixes: [
        "/dashboard",
        "/situations",
        "/metrics",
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
    { binding: "SECOPS_API", prefixes: ["/baselines"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
});
