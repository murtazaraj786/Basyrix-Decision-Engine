import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  requiredSurface: "atlas",
  // The Atlas static build's own homepage -- see wrangler.toml. "/atlas"
  // stays as a convenience alias to the same homepage for anyone with an old bookmark/link.
  page: "/index.html",
  aliases: ["/atlas"],
  redirects: {
    "/automation": "https://auto.basyrix.com/",
    "/automation.html": "https://auto.basyrix.com/",
    "/auto": "https://auto.basyrix.com/",
    "/council": "https://council.basyrix.com/",
    "/council.html": "https://council.basyrix.com/",
    "/monitor": "https://secops.basyrix.com/",
    "/monitor.html": "https://secops.basyrix.com/",
    "/secops": "https://secops.basyrix.com/",
    "/fabric": "https://deceng.basyrix.com/",
    "/fabric.html": "https://deceng.basyrix.com/",
    "/deceng": "https://deceng.basyrix.com/",
    // The Atlas layout used to link to these two shared utility pages; keep them redirecting to the
    // app family rather than duplicating them into Atlas's own build output.
    "/login.html": "https://secops.basyrix.com/login.html",
    "/access-denied.html": "https://secops.basyrix.com/access-denied.html",
  },
  apiRoutes: [
    { binding: "AUTH_API", prefixes: ["/auth"] },
    { binding: "SECOPS_DATA", exact: ["/hub/v1/me"], prefixes: ["/hub/v1/atlas"] },
  ],
  // Browsing Atlas (the ATT&CK matrix, technique pages and /api) is public: the anonymous guest
  // identity holds atlas:read. The detection generator is the one part that needs an account, and
  // an account is whoever holds atlas:write (everyone who has signed up and been approved, but not
  // the read-only demo role). These paths exist as static assets, so they are guarded here, before
  // the asset store is asked for them.
  protectedRoutes: [
    { prefixes: ["/detections"], surface: "atlas", need: "write", page: true, label: "Detection generator" },
    { exact: ["/assets/detections.js"], prefixes: ["/api/detections"], surface: "atlas", need: "write", label: "Detection generator" },
  ],
});
