import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  requiredSurface: "mail",
  page: "/mail.html",
  // auth-api's Hono app is mounted at basePath("/auth"), so every route -- including the
  // /inbound-email* ones this page calls -- only exists under /auth/*; there's no bare
  // /inbound-email route to proxy separately (see services/auth-api/src/index.ts).
  apiRoutes: [{ binding: "AUTH_API", prefixes: ["/auth"] }],
});
