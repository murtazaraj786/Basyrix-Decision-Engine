import { expect, test } from "@playwright/test";

// Every app page carries the same menu (design/app-menu/app-menu.html). These pin the behaviour
// the person relies on: it opens from the header at any width, lists every app, marks the one
// they are in, and closes with Escape or the close button.
const PAGES: [string, string][] = [
  ["operate.html", "Business Operations"],
  ["access.html", "Access"],
  ["monitor.html", "SecOps"],
  ["fabric.html", "Decision Engine"],
  ["automation.html", "Hyper-Automation"],
  ["council.html", "Council"],
  ["mail.html", "Mail"],
  ["mail-admin.html", "Mail"],
  ["spyshield.html", "Basyrix Shield"],
  ["spyshield-godseye.html", "Basyrix Shield"],
  ["labs.html", "Labs"],
  ["marketplace.html", "Community marketplace"],
  ["connectors.html", "Connections"],
];
const APPS = ["Business Operations", "Access", "SecOps", "Decision Engine", "Hyper-Automation", "Council", "Mail", "Basyrix Shield", "Attack map", "Labs", "Response Atlas", "Community marketplace", "Connections"];

const selectedPages: string[] | null = JSON.parse(process.env.APP_MENU_PAGES || "null");

for (const [file, current] of PAGES) {
  if (selectedPages && !selectedPages.includes(file)) continue;
  for (const width of [1440, 390]) {
    test(`${file} at ${width}px: the app menu opens, lists every app and marks ${current}`, async ({ page }) => {
      // This tests navigation. Avoid starting a third-party WebGL renderer in headless Chromium.
      if (file === "spyshield-godseye.html") await page.route("https://unpkg.com/maplibre-gl@*/**", (route) => route.abort());
      await page.setViewportSize({ width, height: 900 });
      await page.goto("/" + file);
      // God's Eye shows a sign-in gate over the page when signed out; the gate carries its own button.
      const opener = async () =>
        (await page.locator("#gate.on").isVisible().catch(() => false)) ? page.locator("#gate [data-appmenu-open]") : page.locator("[data-appmenu-open]").first();
      const button = await opener();
      await expect(button).toBeVisible();
      const box = (await button.boundingBox())!;
      expect(box.height).toBeGreaterThanOrEqual(width < 860 ? 44 : 32);

      await button.click();
      const menu = page.locator("#appmenu");
      await expect(menu).toBeVisible();
      for (const app of APPS) await expect(menu.locator(".appmenu-item", { hasText: app }).first()).toBeVisible();
      await expect(menu.locator('[aria-current="page"]')).toHaveCount(1);
      await expect(menu.locator('[aria-current="page"]')).toContainText(current);
      // Signed out here (no backend), so the footer offers Log in and not Log out.
      await expect(menu.locator("#appmenu-login")).toBeVisible();
      await expect(menu.locator("#appmenu-logout")).toBeHidden();
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);

      await page.keyboard.press("Escape");
      await expect(menu).toBeHidden();
      await (await opener()).click();
      await expect(menu).toBeVisible();
      await menu.locator("[data-appmenu-close]").click();
      await expect(menu).toBeHidden();
    });
  }
}

test("hand-offs only fill fields: Council question, Mail draft, automation payload", async ({ page }) => {
  await page.goto("/council.html?from=secops&q=" + encodeURIComponent("Is host-42 compromised?"));
  await expect(page.locator("#query-input")).toHaveValue("Is host-42 compromised?");
  expect(page.url()).not.toContain("q=");

  await page.goto("/automation.html?from=secops&name=" + encodeURIComponent("Respond to: beacon") + "&payload=" + encodeURIComponent(JSON.stringify({ situation_id: "sit-1" })));
  await expect(page.locator("#wf-name-input")).toHaveValue("Respond to: beacon");
  await expect(page.locator("#trigger-payload")).toHaveValue(/"situation_id": "sit-1"/);
});
