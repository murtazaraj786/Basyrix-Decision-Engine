import { expect, test } from "@playwright/test";
import worker from "../../frontends/secops/src/index.js";

test("connection settings disable and delete through the workspace API", async ({ page }) => {
  const identity = { kind: "session", subject: "operator", roles: ["admin"], tenant_id: "workspace" };
  const settings = await worker.fetch(new Request("https://secops.basyrix.com/settings"), {
    AUTH_API: { fetch: async () => Response.json(identity) },
  });
  expect(settings.status).toBe(200);
  const html = await settings.text();
  let connections = [{ id: "connection", label: "Defender", provider: "defender", status: "enabled", revision: 3 }];
  const mutations: unknown[] = [];

  await page.route("**/settings", (route) => route.fulfill({ contentType: "text/html", body: html }));
  await page.route("**/auth/**", (route) => route.fulfill({
    json: { user: { email: "operator@example.test", roles: ["admin"] }, tenant: { name: "Workspace" } },
  }));
  await page.route("**/hub/v1/connections**", (route) => {
    const request = route.request();
    if (request.method() === "POST") {
      mutations.push(request.postDataJSON());
      connections[0].status = "paused";
    }
    if (request.method() === "DELETE") {
      mutations.push("deleted");
      connections = [];
    }
    return route.fulfill({ json: { connections } });
  });

  await page.goto("/settings#connection-settings");
  await expect(page.getByRole("heading", { name: "Advanced connection settings" })).toBeVisible();
  await page.getByRole("button", { name: "Disable", exact: true }).click();
  await expect(page.getByText("Defender · paused")).toBeVisible();
  expect(mutations).toEqual([{ enabled: false, revision: 3 }]);

  page.once("dialog", (dialog) => dialog.dismiss());
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  expect(mutations).toHaveLength(1);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await expect(page.getByText("No connections in this workspace.")).toBeVisible();
  expect(mutations).toEqual([{ enabled: false, revision: 3 }, "deleted"]);
});
