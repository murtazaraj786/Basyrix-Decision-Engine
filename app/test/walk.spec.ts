import { expect, test } from "@playwright/test";

test("GPS only displays location after starting and clears it when stopped", async ({ context, page }) => {
  await context.grantPermissions(["geolocation"]);
  await context.setGeolocation({ latitude: 51.5, longitude: -0.12, accuracy: 8 });
  await page.goto("/walk.html");
  await expect(page.locator("#readings")).toBeHidden();
  await page.getByRole("button", { name: "Start GPS" }).click();
  await expect(page.locator("#position")).toHaveText("51.50000, -0.12000");
  await expect(page.locator("#accuracy")).toHaveText("±8 m");
  await expect(page.locator("#distance")).toHaveText("0 m");
  await context.setGeolocation({ latitude: 51.501, longitude: -0.12, accuracy: 8 });
  await expect(page.locator("#distance")).toHaveText("111 m");
  await page.getByRole("button", { name: "Stop GPS" }).click();
  await expect(page.locator("#readings")).toBeHidden();
  await expect(page.locator("#position")).toBeEmpty();
});
