import { describe, expect, it } from "vitest";
// @ts-expect-error -- plain JS module shared by the frontend Workers
import spyshield from "../../../frontends/spyshield/src/index.js";

// Keep old Shield map bookmarks on the Shield fleet map.
const env = {
  ASSETS: {
    async fetch(req: Request) {
      const path = new URL(req.url).pathname;
      const pages: Record<string, string> = { "/spyshield": "<title>Basyrix Shield</title>", "/spyshield-godseye": "<title>Basyrix | Fleet detections</title>" };
      return pages[path] ? new Response(pages[path], { headers: { "content-type": "text/html" } }) : new Response("nf", { status: 404 });
    },
  },
};

describe("frontend page routes", () => {
  it("redirects legacy Shield map bookmarks to fleet detections", async () => {
    const res = await spyshield.fetch(new Request("https://spyshield.basyrix.com/godseye", { headers: { accept: "text/html" } }), env, {});
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("https://spyshield.basyrix.com/fleet-map");
  });

  it("retains the fleet aggregate/demo fallback", async () => {
    const res = await spyshield.fetch(new Request("https://spyshield.basyrix.com/fleet-map?demo", { headers: { accept: "text/html" } }), env, {});
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("Fleet detections");
  });

  it("still serves the scanner at /", async () => {
    const res = await spyshield.fetch(new Request("https://spyshield.basyrix.com/", { headers: { accept: "text/html" } }), env, {});
    expect(await res.text()).toContain("Basyrix Shield");
  });
});
