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
  return realFetch(input, init);
});
