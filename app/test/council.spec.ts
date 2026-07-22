import { expect, test } from "@playwright/test";

test.describe("council.html — Basyrix Council designer", () => {
  test("loads with no console/page exceptions", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().startsWith("Failed to load resource")) errors.push(msg.text());
    });

    await page.goto("/council.html");
    await expect(page).toHaveTitle(/Basyrix Council/);
    await page.waitForLoadState("networkidle");

    expect(errors, `console/page errors: ${errors.join("; ")}`).toHaveLength(0);
  });

  // This static-file test server has no council-api backend behind it (that only exists via
  // functions/[[path]].ts -> COUNCIL_API in a real Pages deploy), so the initial
  // GET /workspaces/main and GET /council/chat calls both 404 -- this asserts the page surfaces
  // that failure instead of silently showing empty state as if it were real. Both loads race the
  // same #banner element, so whichever fails last wins the exact wording -- assert either.
  test("surfaces a banner when the backend can't be reached", async ({ page }) => {
    await page.goto("/council.html");
    const banner = page.locator("#banner");
    await expect(banner).toHaveClass(/error/, { timeout: 5000 });
    await expect(banner).toContainText(/council API|shared chat/i);
  });

  test("defaults to a 3-member council and enforces a 2-member minimum", async ({ page }) => {
    await page.goto("/council.html");
    const rows = page.locator("#member-list .member-row");
    await expect(rows).toHaveCount(3);

    await rows.nth(0).locator(".rm").click();
    await expect(rows).toHaveCount(2);

    await rows.nth(0).locator(".rm").click();
    await expect(rows).toHaveCount(2); // refused to go below 2
    const banner = page.locator("#banner");
    await expect(banner).toContainText(/at least 2 members/i);
  });

  test("adding a member appends a row with the default workers_ai model", async ({ page }) => {
    await page.goto("/council.html");
    await page.locator("#add-member-btn").click();
    const rows = page.locator("#member-list .member-row");
    await expect(rows).toHaveCount(4);
    await expect(rows.nth(3).locator(".m-model")).toHaveValue("@cf/meta/llama-3.1-8b-instruct-fast");
  });

  test("Ask the Council attempts a live deliberation and surfaces the failure without a backend", async ({ page }) => {
    await page.goto("/council.html");
    await page.locator("#query-input").fill("Should we isolate host-42?");
    await page.locator("#deliberate-btn").click();
    const banner = page.locator("#banner");
    await expect(banner).toContainText(/Deliberation failed/i, { timeout: 5000 });
  });

  test("provider settings modal saves keys to localStorage only", async ({ page }) => {
    await page.goto("/council.html");
    await page.locator("#settings-btn").click();
    await expect(page.locator("#settings-veil")).toHaveClass(/show/);
    await page.locator("#key-anthropic").fill("sk-ant-test-key");
    await page.locator("#settings-save").click();
    await expect(page.locator("#settings-veil")).not.toHaveClass(/show/);
    const stored = await page.evaluate(() => localStorage.getItem("basyrix_key_anthropic"));
    expect(stored).toBe("sk-ant-test-key");
  });

  test("Chat tab switches panes and attempts to send without a backend", async ({ page }) => {
    await page.goto("/council.html");
    await expect(page.locator("#pane-deliberate")).toBeVisible();
    await expect(page.locator("#pane-chat")).toBeHidden();

    await page.locator("#mode-chat-btn").click();
    await expect(page.locator("#pane-chat")).toBeVisible();
    await expect(page.locator("#pane-deliberate")).toBeHidden();

    await page.locator("#chat-input").fill("hello group");
    await page.locator("#chat-send-btn").click();
    const banner = page.locator("#banner");
    await expect(banner).toContainText(/couldn't send that message/i, { timeout: 5000 });
  });
});
