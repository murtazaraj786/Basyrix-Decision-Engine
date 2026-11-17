import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  requiredSurface: "secops",
  page: "/monitor.html",
  aliases: ["/monitor", "/secops"],
  pages: { "/search": "/secops-search.html", "/marketplace": "/marketplace.html", "/connectors": "/connectors.html" },
  protectedRoutes: [
    { exact: ["/marketplace", "/marketplace.html"], surface: "atlas", need: "write", page: true, label: "Community workspace" },
    { exact: ["/connectors", "/connectors.html"], surface: "secops", need: "write", page: true, label: "Connector management" },
    { exact: ["/search", "/secops-search", "/secops-search.html"], surface: "secops", need: "read", page: true, label: "SecOps log search" },
  ],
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
    { binding: "SECOPS_DATA", prefixes: ["/hub/v1"] },
    { binding: "SECOPS_DATA", prefixes: ["/siem/v1"] },
    {
      binding: "SECOPS_PORTAL",
      prefixes: [
        "/dashboard",
        "/situations",
        "/metrics",
        "/bashir",
        "/samples",
        "/lab",
        "/cspm",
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
    // God's Eye inside SecOps: the same fleet aggregate spyshield-api serves Shield for Business.
    // The fleet aggregate and phone enrollment are proxied, so God's Eye works end to end inside
    // SecOps; scanning and platform admin stay on spyshield.basyrix.com.
    { binding: "SPYSHIELD_API", exact: ["/spyshield/godseye"], prefixes: ["/spyshield/enrollments"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
});
