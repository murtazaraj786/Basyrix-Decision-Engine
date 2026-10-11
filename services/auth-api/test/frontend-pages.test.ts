import { describe, expect, it } from "vitest";
// @ts-expect-error -- plain JS module shared by the frontend Workers
import spyshield from "../../../frontends/spyshield/src/index.js";

// spyshield.basyrix.com/godseye used to fall through to the scanner homepage because nothing
// routed it, so every "Open God's Eye" link landed on the wrong page.
const env = {
  ASSETS: {
    async fetch(req: Request) {
      const path = new URL(req.url).pathname;
      const pages: Record<string, string> = { "/spyshield": "<title>Basyrix Shield</title>", "/spyshield-godseye": "<title>Basyrix | God's Eye</title>" };
      return pages[path] ? new Response(pages[path], { headers: { "content-type": "text/html" } }) : new Response("nf", { status: 404 });
    },
  },
};

describe("frontend page routes", () => {
  it("routes God's Eye to the full application", async () => {
    const res = await spyshield.fetch(new Request("https://spyshield.basyrix.com/godseye", { headers: { accept: "text/html" } }), env, {});
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("https://godseye.basyrix.com/");
  });

  it("retains the fleet aggregate/demo fallback", async () => {
    const res = await spyshield.fetch(new Request("https://spyshield.basyrix.com/fleet-map?demo", { headers: { accept: "text/html" } }), env, {});
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("God's Eye");
  });

  it("still serves the scanner at /", async () => {
    const res = await spyshield.fetch(new Request("https://spyshield.basyrix.com/", { headers: { accept: "text/html" } }), env, {});
    expect(await res.text()).toContain("Basyrix Shield");
  });
});
