/**
 * Stands in for Cloudflare Turnstile's siteverify API in every suite: the token
 * TEST_TURNSTILE_PASS succeeds, anything else fails. Other fetches go to the real fetch.
 */
import { vi } from "vitest";

export const TEST_TURNSTILE_PASS = "test-turnstile-pass";
export const TEST_TURNSTILE_SECRET = "test-turnstile-secret";

const realFetch = globalThis.fetch;
vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  if (url === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
    const form = init?.body as FormData;
    const ok = form.get("secret") === TEST_TURNSTILE_SECRET && form.get("response") === TEST_TURNSTILE_PASS;
    return Response.json(ok ? { success: true } : { success: false, "error-codes": ["invalid-input-response"] });
  }
  // DNS-over-HTTPS for the signup mail-domain check (src/signup-guard.ts): every domain has an MX
  // except ones named "nomail" (NXDOMAIN) and "nullmx" (RFC 7505 null MX).
  if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
    const name = new URL(url).searchParams.get("name") ?? "";
    if (name.includes("nomail")) return Response.json({ Status: 3 });
    if (name.includes("nullmx")) return Response.json({ Status: 0, Answer: [{ type: 15, data: "0 ." }] });
    return Response.json({ Status: 0, Answer: [{ type: 15, data: `10 mx.${name}.` }] });
  }
  return realFetch(input, init);
});
