import { createFrontendWorker } from "../../shared/frontend.js";
import { withAccessPerimeter } from "../../shared/access-perimeter.js";

// Internal app: behind Basyrix Zero Trust (shared/access-perimeter.js), then its own session.
// The two machine ingest routes (Torq, MISP) skip Access: SOAR and feed callers have no browser,
// and secops-portal checks their ingest API key itself (isMachineIngestPath). The secops.basyrix.com
// Access setup carries a matching Bypass application on the same paths.
export default withAccessPerimeter(createFrontendWorker({
  requiredSurface: "secops",
  page: "/monitor.html",
  connectorSettings: true,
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
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
}), { bypass: ["/ingest/torq", "/ingest/misp/indicator"] });
