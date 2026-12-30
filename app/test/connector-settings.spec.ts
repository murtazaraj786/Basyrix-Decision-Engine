import { expect, test } from "@playwright/test";
import worker from "../../frontends/secops/src/index.js";

test("connection settings disable and delete through the workspace API", async ({ page }) => {
  const identity = { kind: "session", subject: "operator", roles: ["admin"], tenant_id: "workspace" };
  const settings = await worker.fetch(new Request("https://secops.basyrix.com/settings", { headers: { cookie: "session=test" } }), {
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

test("app setup saves credentials to the vault without retaining browser keys", async ({ page }) => {
  const identity = { kind: "session", subject: "operator", roles: ["admin"], tenant_id: "workspace" };
  const setup = await worker.fetch(new Request("https://secops.basyrix.com/connections/setup", { headers: { cookie: "session=test" } }), {
    AUTH_API: { fetch: async () => Response.json(identity) },
  });
  expect(setup.status).toBe(200);
  let settings = { environments: { production: {} }, automation_tools: {}, council: {} };
  await page.route("**/connections/setup", async (route) => route.fulfill({ contentType: "text/html", body: await setup.text() }));
  await page.route("**/auth/profile", (route) => route.fulfill({ json: { user: identity } }));
  await page.route("**/auth/settings", (route) => {
    if (route.request().method() === "PATCH") settings = route.request().postDataJSON().settings;
    return route.fulfill({ json: { settings } });
  });

  let savedCredential: unknown;
  await page.route("**/auth/setup-credentials", (route) => route.fulfill({ json: { configured: savedCredential ? ["openai"] : [] } }));
  await page.route("**/auth/setup-credentials/openai", (route) => {
    savedCredential = route.request().postDataJSON();
    return route.fulfill({ status: 204 });
  });
  await page.goto("/connections/setup#automation");
  await expect(page.getByRole("heading", { name: "Automation tools" })).toBeVisible();
  await page.getByLabel("Automation tools JSON").fill('{"torq":{"enabled":true}}');
  await page.locator('[data-save="automation_tools"]').click();
  await expect.poll(() => settings.automation_tools).toEqual({ torq: { enabled: true } });
  expect(settings.environments).toEqual({ production: {} });

  await page.getByRole("button", { name: "Council and Chat" }).click();
  await page.getByLabel("OpenAI API key").fill("test-key");
  await page.locator("#saveProviderKeys").click();
  await expect.poll(() => savedCredential).toEqual({ value: "test-key" });
  await expect(page.getByLabel("OpenAI API key")).toHaveValue("");
  expect(await page.evaluate(() => localStorage.getItem("basyrix_key_openai"))).toBeNull();
  expect(JSON.stringify(settings)).not.toContain("test-key");
});
