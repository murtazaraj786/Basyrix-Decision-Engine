import { expect, test } from "@playwright/test";

// The page used to show nothing until the Cloudflare Email Routing API had been paged through.
// It now draws the portal's own mailboxes from ?upstream=0 straight away and fills in the routing
// view when the slow call answers.
test("mail admin draws mailboxes before the Cloudflare routing view arrives", async ({ page }) => {
  const MAILBOX = { id: "mb-1", address: "hello@basyrix.com", display_name: "Hello", kind: "routing", backend: "cloudflare", status: "active", provider_id: "rule-1", manual_steps: [], members: [], upstream_missing: false, upstream_state: null };
  const base = { provisioner: { available: true, backend: "cloudflare", display: "Cloudflare Email Routing", fullyAutomated: true, supportedKinds: ["routing"], notes: ["Free and unlimited on every Cloudflare plan."] }, domain: "basyrix.com", oversight: false, mailboxes: [MAILBOX] };
  let releaseUpstream: () => void = () => {};
  const upstreamGate = new Promise<void>((resolve) => (releaseUpstream = resolve));
  await page.route(/\/mail\/admin\/mailboxes(\?.*)?$/, async (route) => {
    if (route.request().url().includes("upstream=0")) {
      return route.fulfill({ json: { ...base, upstream_checked: false, upstream: { supported: true, external: [], warnings: [], error: null } } });
    }
    await upstreamGate;
    return route.fulfill({ json: { ...base, upstream_checked: true, upstream: { supported: true, external: [{ provider_id: "r-ext", address: "old@basyrix.com", enabled: true, reaches_portal: false, destinations: ["x@example.com"], blocker: null }], warnings: [], error: null } } });
  });
  await page.route(/\/auth\/users$/, (route) => route.fulfill({ json: [] }));
  await page.route(/\/mail\/admin\/licenses$/, (route) => route.fulfill({ json: [] }));

  await page.goto("/mail-admin.html");
  await expect(page.locator("#mailboxList")).toContainText("hello@basyrix.com");
  await expect(page.locator("#externalList")).toContainText("Checking");
  releaseUpstream();
  await expect(page.locator("#externalList")).toContainText("old@basyrix.com");
  await expect(page.locator("#gate")).toBeEmpty();
});
