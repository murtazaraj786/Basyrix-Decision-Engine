import { createFrontendWorker } from "../../shared/frontend.js";

// code.basyrix.com: Basyrix Code (app/code.html, API in services/code-api).
export default createFrontendWorker({
  requiredSurface: "code",
  page: "/code.html",
  protectedRoutes: [{ exact: ["/", "/code", "/code.html"], surface: "code", need: "read", page: true, label: "Code" }],
  apiRoutes: [
    { binding: "CODE_API", startsWith: ["/code/"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
});
