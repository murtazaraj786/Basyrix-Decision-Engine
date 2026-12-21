import { expect, test } from "@playwright/test";

const endpoint = "**/spyshield/security/edr/findings";
const fixture = {
  id: "finding-1", device_label: "<span>Fixture laptop</span>", status: "open", revision: 0,
  evidence: { rule_id: "process_tampering", severity: "high", pid: 23, image: "fixture.exe" },
};

test("shows literal evidence, refreshes conflicts, and sends the current revision on retry", async ({ page }) => {
  let row = { ...fixture };
  const writes: object[] = [];
  await page.setViewportSize({ width: 360, height: 740 });
  await page.route(endpoint, route => route.fulfill({ json: { findings: [row] } }));
  await page.route(endpoint + "/finding-1", async route => {
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) {
      row = { ...row, status: "investigating", revision: 1 };
      return route.fulfill({ status: 409, json: {} });
    }
    row = { ...row, status: "resolved", revision: 2 };
    return route.fulfill({ json: row });
  });
  await page.goto("/spyshield-edr.html");
  const card = page.getByRole("article");
  await expect(card).toContainText("<span>Fixture laptop</span>");
  await expect(card.locator("span")).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await card.getByLabel("New review state").selectOption("resolved");
  await card.getByRole("button", { name: "Save review" }).click();
  await expect(page.getByRole("status")).toContainText("Another review changed");
  await expect(card).toContainText("Investigating");
  await card.getByLabel("New review state").selectOption("resolved");
  await card.getByRole("button", { name: "Save review" }).click();
  await expect(page.getByRole("status")).toHaveText("Review saved.");
  expect(writes).toEqual([{ status: "resolved", revision: 0 }, { status: "resolved", revision: 1 }]);
  await page.getByLabel("Review state", { exact: true }).selectOption("open");
  await expect(card).toHaveCount(0);
});

test("has no evidence or controls without entitlement", async ({ page }) => {
  await page.route(endpoint, route => route.fulfill({ status: 403, json: {} }));
  await page.goto("/spyshield-edr.html");
  await expect(page.getByRole("status")).toContainText("Enterprise EDR add-on and fleet administrator access");
  await expect(page.getByRole("article")).toHaveCount(0);
  await expect(page.getByLabel("Review state", { exact: true })).toBeHidden();
});

test("links to sign-in after a missing session", async ({ page }) => {
  await page.route(endpoint, route => route.fulfill({ status: 401, json: {} }));
  await page.goto("/spyshield-edr.html");
  await expect(page.getByRole("link", { name: "Sign in to Basyrix" })).toHaveAttribute("href", "/login.html");
});
