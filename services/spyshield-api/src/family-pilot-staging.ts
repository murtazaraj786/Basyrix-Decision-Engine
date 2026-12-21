import { authenticate, requireSurfaceAccess } from "../../shared/auth";
import { handleFamilyAdultPilot } from "./family-adult-pilot";
import type { Env } from "./env";

const stagingOrigins = new Set([
  "https://shield-family-pilot-staging.basyrix.com",
  "https://shield-family-pilot.test",
]);

const notFound = () => Response.json({ error: "not_found" }, { status: 404, headers: { "cache-control": "no-store" } });

export async function handleStagingFamilyPilot(request: Request, env: Env): Promise<Response> {
  const origin = env.FAMILY_PILOT_ORIGIN;
  if (env.FAMILY_PILOT_MODE !== "disposable-staging" || !origin ||
      !stagingOrigins.has(origin) || new URL(request.url).origin !== origin) {
    return notFound();
  }
  const marker = await env.AUTH_DB.prepare("SELECT mode FROM family_pilot_disposable_marker WHERE mode = ?")
    .bind("disposable-staging").first().catch(() => null);
  if (!marker) return notFound();
  const context = {
    env,
    req: { header: (name: string) => request.headers.get(name) ?? undefined },
    json: (body: unknown, status = 200) => Response.json(body, { status }),
  };
  return handleFamilyAdultPilot(request, {
    // Auth and synthetic Family fixture tables must use the SAME disposable D1.
    db: env.AUTH_DB,
    enabled: true,
    enforceStoredLogin: true,
    verifyPersonalSession: async () => {
      let sid: string | undefined;
      const actor = await authenticate(context, id => { sid = id; });
      if (actor instanceof Response || actor.kind !== "session" || !sid ||
          requireSurfaceAccess(context, actor, "spyshield", request.method === "GET" ? "read" : "write")) return null;
      return { subject: actor.subject, sessionKey: sid };
    },
    allowMutation: async () => request.headers.get("origin") === origin &&
      ["same-origin", null].includes(request.headers.get("sec-fetch-site")),
  });
}
