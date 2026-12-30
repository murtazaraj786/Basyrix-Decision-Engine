/**
 * spyshield-business-api -- Basyrix Shield for Business.
 *
 * Fleet enrollment, enrolled-device scan submission, webhooks, SecOps forwarding and God's Eye.
 * The consumer Shield (scanner, malware checks, Family Shield and location) stays in spyshield-api,
 * so a change to either ships without the other.
 *
 * The routes themselves are shared with spyshield-api (services/spyshield-api/src/business.ts) and
 * both Workers read and write the same spyshield D1 database. Nothing is routed here until the
 * cutover in docs/shield-split.md: the Shield frontend and God's Eye still call spyshield-api.
 */
import { business, fleetScan } from "../../spyshield-api/src/business";
import type { Env } from "../../spyshield-api/src/env";
import { accountAuth, Hono, type Vars } from "../../spyshield-api/src/shared";
import { rateLimit } from "../../shared/rate-limit";
import { inputGuard } from "../../shared/validate";

const app = new Hono<{ Bindings: Env; Variables: Vars }>();
app.use("*", rateLimit());
app.use("*", inputGuard({ maxBytes: 4 * 1024 * 1024, lenientPaths: [/^\/spyshield\/scans/], deferToHandler: true }));

app.get("/spyshield/health", (c) => c.json({ service: "spyshield-business-api", status: "ok" }));

// Enrolled devices authenticate with their enrollment code, before account auth.
app.route("/", fleetScan);
app.use("/spyshield/*", accountAuth);
app.route("/", business);

export { app };
export default {
  fetch: app.fetch,
};
