import { expect, test, type Page } from "@playwright/test";

async function mockAuth(page: Page) {
  const calls: { path: string; body: any }[] = [];
  await page.route("**/auth/signup-config", (r) => r.fulfill({ json: { turnstile_site_key: "test-site-key" } }));
  await page.route("https://challenges.cloudflare.com/turnstile/v0/api.js*", (r) =>
    r.fulfill({
      contentType: "application/javascript",
      body: "window.turnstile={render:function(el,o){var n=document.querySelector(el);n.textContent='Security check';setTimeout(function(){o.callback('test-turnstile-token')},0);return 'w'+Math.random()},reset:function(){}};",
    })
  );
  for (const path of ["signup", "verify-email", "verify-email/resend", "login"]) {
    await page.route(`**/auth/${path}`, (r) => {
      const body = r.request().postDataJSON();
      calls.push({ path, body });
      if (path === "signup") return r.fulfill({ status: 202, json: { approval_required: true, email_verification_required: true } });
      if (path === "verify-email") return body.token === "good" ? r.fulfill({ json: { verified: true } }) : r.fulfill({ status: 400, json: { detail: "verification link is invalid or expired; sign in to get a new one" } });
      if (path === "verify-email/resend") return r.fulfill({ status: 202, json: { detail: "If that address has an account waiting for confirmation, a new link is on its way." } });
      return r.fulfill({ status: 403, json: { detail: "confirm your email address before signing in; check your inbox for the link", email_verification_required: true } });
    });
  }
  return calls;
}

test.describe("login.html signup with CAPTCHA and email confirmation", () => {
  test("signs up with a CAPTCHA token, then points the person at their inbox", async ({ page }) => {
    const calls = await mockAuth(page);
    await page.goto("/login.html?mode=signup");
    await expect(page.locator("#signup-captcha")).toHaveText("Security check");
    await page.fill("#signup-email", "new@example.com");
    await page.fill("#signup-password", "correct horse battery");
    await page.click("#signup-submit");
    await expect(page.locator("#banner")).toContainText("Check your inbox");
    expect(calls.find((c) => c.path === "signup")!.body.turnstile_token).toBe("test-turnstile-token");
    await expect(page.locator("#login-email")).toHaveValue("new@example.com");
    await expect(page.locator("#form-resend")).toBeVisible();
  });

  test("confirms the email from the link by POST, and strips the token from the address bar", async ({ page }) => {
    const calls = await mockAuth(page);
    await page.goto("/login.html?verify_token=good&email=new%40example.com");
    await expect(page.locator("#banner")).toContainText("Email confirmed");
    expect(calls.find((c) => c.path === "verify-email")!.body).toEqual({ token: "good" });
    expect(page.url()).not.toContain("verify_token");
    await expect(page.locator("#login-email")).toHaveValue("new@example.com");
  });

  test("offers a new link when sign-in is refused for an unconfirmed email", async ({ page }) => {
    const calls = await mockAuth(page);
    await page.goto("/login.html");
    await page.fill("#login-email", "new@example.com");
    await page.fill("#login-password", "correct horse battery");
    await page.click("#login-submit");
    await expect(page.locator("#banner")).toContainText("confirm your email");
    await expect(page.locator("#resend-captcha")).toHaveText("Security check");
    await page.click("#resend-submit");
    await expect(page.locator("#banner")).toContainText("new link");
    expect(calls.find((c) => c.path === "verify-email/resend")!.body).toEqual({ email: "new@example.com", turnstile_token: "test-turnstile-token" });
  });

  test("shows a security check only after wrong passwords, and sends its token on the next try", async ({ page }) => {
    await mockAuth(page);
    const logins: any[] = [];
    await page.unroute("**/auth/login");
    await page.route("**/auth/login", (r) => {
      const body = r.request().postDataJSON();
      logins.push(body);
      if (logins.length === 1) return r.fulfill({ status: 401, json: { detail: "invalid email or password", attempts_remaining: 3, captcha_required: true } });
      return r.fulfill({ status: 401, json: { detail: "invalid email or password", attempts_remaining: 2, captcha_required: true } });
    });
    await page.goto("/login.html");
    await expect(page.locator("#login-captcha")).toBeHidden();
    await page.fill("#login-email", "someone@example.com");
    await page.fill("#login-password", "wrong");
    await page.click("#login-submit");
    await expect(page.locator("#login-captcha")).toHaveText("Security check");
    expect(logins[0].turnstile_token).toBeUndefined();
    await page.click("#login-submit");
    await expect.poll(() => logins.length).toBe(2);
    expect(logins[1].turnstile_token).toBe("test-turnstile-token");
  });

  test("sends a security-check token with a password-reset request", async ({ page }) => {
    await mockAuth(page);
    let resetBody: any;
    await page.route("**/auth/password-reset/request", (r) => {
      resetBody = r.request().postDataJSON();
      return r.fulfill({ status: 202, json: { detail: "If an active account exists for that email, password reset instructions have been issued." } });
    });
    await page.goto("/login.html?mode=reset");
    await expect(page.locator("#reset-captcha")).toHaveText("Security check");
    await page.fill("#reset-email", "someone@example.com");
    await page.click("#reset-request-submit");
    await expect(page.locator("#banner")).toContainText("reset instructions");
    expect(resetBody).toEqual({ email: "someone@example.com", turnstile_token: "test-turnstile-token" });
  });

  test("fits a phone screen", async ({ page }) => {
    await mockAuth(page);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/login.html?mode=signup");
    await expect(page.locator("#signup-captcha")).toHaveText("Security check");
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
});
