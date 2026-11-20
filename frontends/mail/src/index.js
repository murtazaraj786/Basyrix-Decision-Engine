import { createFrontendWorker } from "../../shared/frontend.js";
import { withAccessPerimeter } from "../../shared/access-perimeter.js";

// Internal app: behind Basyrix Zero Trust (shared/access-perimeter.js), then its own session.
// The secure-message page and its envelope API stay reachable without Access, because their
// recipients are outside Basyrix. The mail.basyrix.com Access application needs a Bypass policy on
// the same paths: /secure.html and /mail/secure/*.
export default withAccessPerimeter(createFrontendWorker({
  requiredSurface: "mail",
  page: "/mail.html",
  apiRoutes: [
    // The mail surface's own backend (services/mail-api): folders, messages, drafts, composer
    // media, the key ring, send, and the secure-link routes. Mounted at /mail on that side too,
    // because this proxy forwards the path unchanged.
    { binding: "MAIL_API", prefixes: ["/mail"] },
    // auth-api's Hono app is mounted at basePath("/auth"), so every route -- including the
    // /inbound-email* ones the raw inbound log still uses -- only exists under /auth/*; there's
    // no bare /inbound-email route to proxy separately (see services/auth-api/src/index.ts).
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
  // /secure.html is deliberately NOT listed as an alias: unlisted paths are served straight from
  // the asset binding without the surface guard, which is what an external recipient with no
  // Basyrix account needs. The page holds nothing sensitive on its own -- it fetches the sealed
  // envelope from /mail/secure/:token, which enforces the link's expiry and open count, and the
  // ciphertext it returns is one the server cannot read either.
}), { bypass: ["/secure", "/mail/secure"] });
