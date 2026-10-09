import { expect, test } from "@playwright/test";

const labs = ["aws", "gcp", "azure", "oci"].map((provider) => ({
  id: `${provider}-lab`, provider, title: `${provider.toUpperCase()} practice`, track: "Cloud security", level: "Beginner", minutes: 20,
  brief: "Inspect and repair a cloud control.", objectives: [{ id: "network", title: "Close public SSH", check: "network", resource: "lab-resource", guidance: "Restrict public ingress.", inspect: "/basyrix-lab-bucket?policy" }],
}));

for (const width of [1440, 390]) test(`lab curriculum and verification at ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  let repaired = false;
  await page.route("**/api/labs**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    const session = { id: "session-1", exercise_id: "aws-lab", status: repaired ? "complete" : "active", actions: repaired ? ["network"] : [], score: repaired ? 100 : 0, exercise: labs[0] };
    const results = { objectives: [{ ...labs[0].objectives[0], status: repaired ? "pass" : "fail", detail: repaired ? "No public ingress" : "SSH open to the Internet", severity: "critical", remediation: "Restrict ingress.", cis: "5.2" }], passed: repaired ? 1 : 0, total: 1, score: repaired ? 100 : 0, complete: repaired };
    if (path === "/api/labs" && route.request().method() === "GET") return route.fulfill({ json: { exercises: labs, sessions: [] } });
    if (path === "/api/labs" && route.request().method() === "POST") return route.fulfill({ json: session, status: 201 });
    if (path.endsWith("/fix")) { repaired = true; return route.fulfill({ json: { applied: true } }); }
    if (path.endsWith("/scan")) return route.fulfill({ json: { ...session, results } });
    if (path.endsWith("/inspect")) return route.fulfill({ json: { status: 200, body: '{"rules":[]}' } });
    return route.fulfill({ json: session });
  });
  await page.goto("/labs.html");
  await expect(page).toHaveTitle("Basyrix | Labs");
  await expect(page.locator("#labCards .card")).toHaveCount(4);
  await page.getByRole("button", { name: "Start lab" }).first().click();
  await expect(page.locator("#sessionScore")).toHaveText("0%");
  await expect(page.locator("#objectives")).toContainText("SSH open to the Internet");
  await page.getByRole("button", { name: "Inspect", exact: true }).click();
  await expect(page.locator("#inspectOutput")).toContainText('"rules":[]');
  await page.getByRole("button", { name: "Apply repair" }).click();
  await expect(page.locator("#sessionScore")).toHaveText("100%");
  await expect(page.locator("#notice")).toContainText("Exercise complete");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("opens a saved assessment after termination and downloads its report", async ({ page }) => {
  const session = { id: "saved-1", exercise_id: "aws-lab", status: "ended", actions: ["network"], score: 100, updated_at: "2026-10-09T12:00:00Z", exercise: labs[0], results: { objectives: [{ ...labs[0].objectives[0], status: "pass", detail: "No public ingress", remediation: "Restrict ingress.", cis: "5.2" }], passed: 1, total: 1, score: 100, complete: true } };
  await page.route("**/api/labs**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/report")) return route.fulfill({ body: JSON.stringify(session.results), contentType: "application/json", headers: { "content-disposition": 'attachment; filename="assessment.json"' } });
    return route.fulfill({ json: path === "/api/labs" ? { exercises: labs, sessions: [session] } : session });
  });
  await page.goto("/labs.html");
  await expect(page.locator("#catalogCount")).toHaveText("1 of 4 exercises completed");
  await page.getByRole("button", { name: "View assessment" }).click();
  await expect(page.locator("#sessionScore")).toHaveText("100%");
  await expect(page.locator("#scanButton")).toBeDisabled();
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download assessment" }).click();
  expect((await download).suggestedFilename()).toBe("assessment.json");
  await page.getByRole("button", { name: "All labs" }).click();
  await expect(page.locator("#practiceHistory")).toBeVisible();
});
