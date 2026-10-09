import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { alertFlows, isPrivateIp, isUnlocatableIp } from "../src/flows";
import { app } from "../src/index";
import { resetSchemaCacheForTests } from "../src/store";
import { sqliteD1 } from "./sqlite-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../../../services/shared/auth";
import type { Env } from "../src/env";

const ev = (title: string, linked_records: Record<string, unknown>, summary = "") => ({ event_id: "e1", title, summary, category: "threat", linked_records });

describe("alert flows", () => {
  it("uses recorded source and destination when the alert has them", () => {
    const [f] = alertFlows(ev("Port scan", { src_ip: "45.61.136.7", DestinationIp: "10.0.0.5" }));
    expect(f).toMatchObject({ basis: "recorded", src: { value: "45.61.136.7", internal: false }, dst: { value: "10.0.0.5", internal: true } });
  });

  it("infers outbound for a beacon and inbound for a sign-in", () => {
    const [beacon] = alertFlows(ev("Beaconing to known C2 infrastructure", { host: "fin-ws-114", ip: "45.61.136.7" }));
    expect(beacon).toMatchObject({ basis: "inferred", src: { kind: "host", value: "fin-ws-114" }, dst: { kind: "ip", value: "45.61.136.7" } });
    const [signin] = alertFlows(ev("Sign-in approved after repeated MFA denials", { user: "ap-lead@northwind.example", ip: "185.220.101.42" }));
    expect(signin).toMatchObject({ src: { kind: "ip", value: "185.220.101.42" }, dst: { kind: "user" } });
  });

  it("draws one arc for a URL and its own domain", () => {
    const flows = alertFlows(ev("User opened a phishing page", { user: "k.ito@x.example", url: "https://bad.example.com/login", domain: "bad.example.com" }));
    expect(flows).toHaveLength(1);
    expect(flows[0].dst.kind).toBe("domain");
  });

  it("keeps private addresses internal and documentation ranges off the map", () => {
    expect(isPrivateIp("192.168.1.4")).toBe(true);
    expect(isPrivateIp("172.20.0.1")).toBe(true);
    expect(isPrivateIp("8.8.8.8")).toBe(false);
    expect(isUnlocatableIp("203.0.113.77")).toBe(true);
    expect(isUnlocatableIp("100.64.1.1")).toBe(true);
    const [f] = alertFlows(ev("Access denied on ListUsers", { user: "ci-deploy", ip: "203.0.113.77" }));
    expect(f.src.locatable).toBe(false);
    expect(alertFlows(ev("x", { domain: "update-cdn.example", host: "h" }))[0].dst.locatable).toBe(false);
  });

  it("has nothing to draw without an external party", () => {
    expect(alertFlows(ev("Volume shadow copies deleted", { host: "srv-file-01" }))).toEqual([]);
  });
});

describe("GET /situations/flows", () => {
  beforeEach(() => {
    resetSchemaCacheForTests();
    vi.stubGlobal("fetch", async (url: string) => {
      const u = String(url);
      if (u.startsWith("https://cloudflare-dns.com")) return Response.json({ Answer: [{ type: 1, data: "93.184.216.34" }] });
      const ip = u.split("/").pop();
      const geo: Record<string, object> = {
        "45.61.136.7": { latitude: 40.7, longitude: -74, countryName: "United States", cityName: "New York" },
        "185.220.101.42": { latitude: 52.5, longitude: 13.4, countryName: "Germany", cityName: "Berlin" },
      };
      return geo[ip!] ? Response.json(geo[ip!]) : new Response("no", { status: 404 });
    });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("returns located arcs per situation with the viewer's network as home", async () => {
    const auth = new FakeAuthD1() as unknown as D1Database;
    await createApiKey(auth, { tenant_id: "t", key_hash: await hashApiKey("k-t"), label: "t", roles: ["customer"] });
    const e = { SOC_MONITOR_DB: sqliteD1(), AUTH_DB: auth, JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long", TORQ_INGEST_API_KEY: "k", MISP_INGEST_API_KEY: "k" } as unknown as Env;
    const H = { "content-type": "application/json", "X-Api-Key": "k-t" };
    // Use the lab to put real alerts in: the BEC scenario signs in from a Tor exit.
    await app.request("/lab/runs", { method: "POST", headers: H, body: JSON.stringify({ scenario: "mfa-fatigue-bec", speed: 20, noise: false }) }, e);

    const req = new Request("http://x/situations/flows", { headers: H });
    Object.defineProperty(req, "cf", { value: { latitude: "51.5", longitude: "-0.12", city: "London", country: "GB" } });
    const out = (await (await app.fetch(req, e)).json()) as any;
    expect(out.home).toMatchObject({ lat: 51.5, lng: -0.12, label: "London, GB" });
    const tor = out.flows.find((f: any) => f.src.value === "185.220.101.42");
    expect(tor).toMatchObject({ direction: "inbound", basis: "inferred", src: { lat: 52.5, label: "Berlin, Germany" }, dst: { label: "Your network", lat: 51.5 } });
  });
});
