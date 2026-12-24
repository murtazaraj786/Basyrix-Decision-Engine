import { expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import worker from "../../frontends/spyshield/src/index.js";

const HOST = "https://spyshield.basyrix.com";
const ROOT = resolve(__dirname, "..");
const STATIC: Record<string,string> = {
  "/spyshield-web/own-location": "text/html; charset=utf-8",
  "/spyshield-web/own-location.css": "text/css",
  "/spyshield-web/own-location.js": "text/javascript",
  "/spyshield-web/location-roads.generated.js": "text/javascript",
};
const ALLOWED = ["/my-location", "/spyshield-web/own-location.css", "/spyshield-web/own-location.js", "/spyshield-web/location-roads.generated.js"];

test.beforeAll(() => { execFileSync(process.execPath, [resolve(ROOT, "../frontends/spyshield/prepare-own-location-map.mjs")]); });

async function install(page, { failPack = false } = {}) {
  const traffic: string[] = [];
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    traffic.push(url.origin + url.pathname + url.search);
    if (url.origin !== HOST) return route.abort();
    const request = new Request(url, { method: route.request().method() });
    const response = await worker.fetch(request, {
      ASSETS: { async fetch(req) {
        const path = new URL(req.url).pathname;
        if (!Object.hasOwn(STATIC, path) || failPack && path.endsWith(".generated.js")) return new Response(null, {status:404});
        const name = path.endsWith("/own-location") ? path + ".html" : path;
        return new Response(await readFile(resolve(ROOT, "." + name)), { headers: { "content-type":STATIC[path] } });
      }},
    }, {});
    await route.fulfill({ status: response.status, headers: Object.fromEntries(response.headers),
      body: Buffer.from(await response.arrayBuffer()) });
  });
  await page.addInitScript(() => {
    const state = { starts: 0, clears: 0, success: null, failure: null, watchOptions: null,
      push(lat: number, lon: number, accuracy: number, age = 0) {
        this.success?.({ coords: { latitude: lat, longitude: lon, accuracy }, timestamp: Date.now() - age });
      },
      error(code: number) { this.failure?.({code}); },
    };
    Object.defineProperty(window, "__mapTest", { value: state });
    Object.defineProperty(navigator, "geolocation", { value: {
      watchPosition(ok, fail, options) {
        state.starts++; state.success = ok; state.failure = fail; state.watchOptions = options; return 42;
      },
      clearWatch(id) { if (id === 42) state.clears++; },
    }});
    Object.defineProperty(navigator, "permissions", { value: {
      async query() { return Object.assign(new EventTarget(), {state: "granted"}); },
    }});
  });
  const response = await page.goto(HOST + "/my-location");
  await expect(page.getByRole("button", {name:"Start GPS"})).toBeEnabled();
  return { response, traffic };
}

const push = (page, latitude, longitude, accuracy, age = 0) =>
  page.evaluate(([lat, lon, acc, lag]) => (window as any).__mapTest.push(lat, lon, acc, lag), [latitude, longitude, accuracy, age]);
const count = (page, name) => page.evaluate((key) => (window as any).__mapTest[key], name);

test("production route has one explicit permission and local-only CSP; real pack renders", async ({ page }) => {
  const {response, traffic} = await install(page);
  expect(response?.headers()["permissions-policy"]).toMatch(/geolocation=\(self\)/);
  expect(response?.headers()["content-security-policy"]).toContain("connect-src 'none'");
  expect(await count(page, "starts")).toBe(0);
  await expect(page.locator("#readings")).toBeHidden();
  await page.getByRole("button", {name:"Start GPS"}).click();
  expect(await count(page, "watchOptions")).toEqual({enableHighAccuracy:true,maximumAge:0,timeout:20000});
  // Synthetic location fixture in mapped Mauritius geography, not a user's position.
  await push(page, -20.31321, 57.52670, 24);
  await expect(page.locator("#coverage")).toContainText("Offline Mauritius streets");
  await expect(page.locator("#accuracy")).toHaveText("±24 m");
  await page.getByRole("button", {name:"Zoom in"}).click();
  await page.getByRole("button", {name:"Stop and clear"}).click();
  expect(await count(page, "clears")).toBe(1);
  await push(page, -20.321, 57.529, 15);
  await expect(page.locator("#position")).toBeEmpty();
  await expect(page.locator("#map-empty")).toBeVisible();
  expect([...new Set(traffic)].sort()).toEqual(ALLOWED.map(p => HOST+p).sort());
});

test("narrow mobile fits, distinguishes uncovered GPS, clears on focus loss, no restart", async ({page}) => {
  await page.setViewportSize({width:360,height:740});
  await install(page);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
  await page.getByRole("button", {name:"Start GPS"}).click();
  await push(page, 51.5, -0.12, 8);
  await expect(page.locator("#coverage")).toContainText("Coordinate grid");
  await expect(page.locator("#distance")).toHaveText("0 m");
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await expect(page.locator("#status")).toContainText("lost focus");
  await expect(page.locator("#position")).toBeEmpty();
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  expect(await count(page, "starts")).toBe(1);
});

test("missing pack falls back, provider/permission errors clear, and expiry stops", async ({page}) => {
  await page.clock.install();
  await install(page, {failPack:true});
  const begin = () => page.getByRole("button", {name:"Start GPS"}).click();
  await begin();
  await push(page, -20.31321, 57.52670, 24);
  await expect(page.locator("#coverage")).toContainText("Coordinate grid");
  await page.evaluate(() => (window as any).__mapTest.error(2));
  await expect(page.locator("#position")).toBeEmpty();
  await expect(page.locator("#status")).toContainText("provider unavailable");
  await begin();
  await page.evaluate(() => (window as any).__mapTest.error(1));
  await expect(page.locator("#status")).toContainText("permission denied or revoked");
  await begin();
  for (let n = 0; n < 30; n++) {
    await push(page, 51.5, -0.12, 8);
    await page.clock.fastForward(10000);
  }
  await expect(page.locator("#status")).toContainText("Five-minute session ended");
  await expect(page.locator("#position")).toBeEmpty();
  expect(await count(page, "clears")).toBe(3);
});

test("stale fixes are not shown, pagehide and visibility changes clear each watch", async ({page}) => {
  await install(page);
  const begin = () => page.getByRole("button", {name:"Start GPS"}).click();
  await begin();
  await push(page, 51.5, -0.12, 8, 21000);
  await expect(page.locator("#status")).toContainText("No usable fresh position");
  await expect(page.locator("#position")).toBeEmpty();
  await begin();
  await push(page, 51.5, -0.12, 8);
  await expect(page.locator("#position")).not.toBeEmpty();
  await page.evaluate(() => window.dispatchEvent(new Event("pagehide")));
  await expect(page.locator("#position")).toBeEmpty();
  await begin();
  await push(page, 51.5, -0.12, 8);
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", {value:true, configurable:true});
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect(page.locator("#position")).toBeEmpty();
  expect(await count(page, "clears")).toBe(3);
});

test("the UK and worldwide overviews are explicit local choices, not street-level or network requests", async ({page}) => {
  const {traffic} = await install(page);
  const initialTraffic = [...traffic];
  const begin = () => page.getByRole("button", {name:"Start GPS"}).click();
  const select = page.getByLabel("Offline map");
  await select.selectOption("uk");
  await begin();
  // Synthetic Belfast and Sydney fixtures, from public city geography.
  await push(page, 54.6, -5.93, 30);
  await expect(page.locator("#coverage")).toContainText("UK and Ireland overview · major roads, not streets");
  await select.selectOption("world");
  await expect(page.locator("#position")).toBeEmpty();
  await begin();
  await push(page, -33.87, 151.21, 15);
  await expect(page.locator("#coverage")).toContainText("worldwide overview · major roads, not streets");
  await select.selectOption("grid");
  await begin();
  await push(page, 51.5, -0.12, 8);
  await expect(page.locator("#coverage")).toContainText("Coordinate grid");
  expect(await count(page, "clears")).toBe(2);
  expect(traffic).toEqual(initialTraffic);
});
