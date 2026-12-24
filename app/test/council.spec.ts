import { expect, test } from "@playwright/test";

test.describe("council.html — Basyrix Council designer", () => {
  test("loads with no console/page exceptions", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().startsWith("Failed to load resource")) errors.push(msg.text());
    });

    await page.goto("/council.html");
    await expect(page).toHaveTitle("Basyrix | Council");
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

  // Composition moved to Profile Settings so that one tenant-wide panel is used by both this page
  // and SecOps enrichment. This page now only displays it -- there is deliberately no editor here.
  test("shows the council read-only, with the chairman, and no inline model editor", async ({ page }) => {
    await page.goto("/council.html");
    const rows = page.locator("#member-list .member-row-static");
    await expect(rows).toHaveCount(6); // 5 default members + the chairman row
    await expect(rows.last()).toContainText("chairman");

    // The old editing affordances must be gone, not merely hidden.
    await expect(page.locator("#add-member-btn")).toHaveCount(0);
    await expect(page.locator("#chairman-model")).toHaveCount(0);
    await expect(page.locator("#member-list .m-model")).toHaveCount(0);
  });

  test("falls back to sensible defaults and points at Connections when nothing is configured", async ({ page }) => {
    await page.goto("/council.html");
    // No backend here, so /auth/settings 404s -- the page must still show a usable council rather
    // than an empty one, and say which it is using.
    await expect(page.locator("#member-list")).toContainText(/default members/i);
    // Scoped to the composition panel: the header also links to Settings, so an unscoped locator
    // matches two elements and trips strict mode.
    await expect(page.locator('.col-right a[href="/connections/setup#council"]')).toBeVisible();
  });

  test("uses the council configured in Connections when one exists", async ({ page }) => {
    await page.route(/\/auth\/settings$/, async (route) => {
      await route.fulfill({
        json: {
          settings: {
            council: {
              members: [
                { id: "m1", provider: "workers_ai", model: "@cf/ibm-granite/granite-4.0-h-micro" },
                { id: "m2", provider: "workers_ai", model: "@cf/qwen/qwen3.8-27b" },
              ],
              chairman: { id: "chairman", provider: "workers_ai", model: "@cf/google/gemma-4-26b-a4b-it" },
            },
          },
        },
      });
    });
    await page.goto("/council.html");
    const rows = page.locator("#member-list .member-row-static");
    await expect(rows).toHaveCount(3); // 2 configured members + chairman
    await expect(page.locator("#member-list")).toContainText("granite-4.0-h-micro");
    await expect(page.locator("#member-list")).toContainText("qwen3.8-27b");
    await expect(rows.last()).toContainText("gemma-4-26b-a4b-it");
    await expect(page.locator("#member-list")).toContainText(/from Connection setup/i);
  });

  test("warns about retired saved models without silently replacing them", async ({ page }) => {
    const retired = "@cf/deepseek-ai/deepseek-v4-pro-0813";
    await page.route("**/auth/settings", (route) => route.fulfill({ json: { settings: { council: {
      members: [{ id: "m1", provider: "workers_ai", model: retired },
        { id: "m2", provider: "workers_ai", model: "@cf/openai/gpt-oss-20b" }],
      chairman: { id: "chair", provider: "workers_ai", model: retired },
    } } } }));
    await page.route("**/council/models", (route) => route.fulfill({ json: { retired_workers_ai: [retired] } }));
    await page.goto("/council.html");
    const warning = page.locator("#member-list [role=alert]");
    await expect(warning).toContainText("Retired Workers AI");
    await expect(warning).toContainText("deepseek-v4-pro-0813");
    await expect(page.locator("#member-list .member-row-static")).toHaveCount(3);
  });

  test("warns about an unlisted but not confirmed retired saved model without blocking the selection", async ({ page }) => {
    const unlisted = "@cf/meta/llama-3.1-8b-instruct-fast";
    await page.route("**/auth/settings", (route) => route.fulfill({ json: { settings: { council: {
      members: [{ id: "m1", provider: "workers_ai", model: unlisted },
        { id: "m2", provider: "workers_ai", model: "@cf/openai/gpt-oss-20b" }],
      chairman: { id: "chair", provider: "workers_ai", model: "@cf/zai-org/glm-4.7-flash" },
    } } } }));
    await page.route("**/council/models", (route) => route.fulfill({ json: { retired_workers_ai: [], unlisted_workers_ai: [unlisted] } }));
    await page.goto("/council.html");
    await expect(page.locator("#member-list [role=status]")).toContainText("no longer listed");
    await expect(page.locator("#member-list .member-row-static").first()).toContainText("llama-3.1-8b-instruct-fast");
    await expect(page.locator("#member-list [role=alert]")).toHaveCount(0);
  });

  test("Ask the Council attempts a live deliberation and surfaces the failure without a backend", async ({ page }) => {
    await page.goto("/council.html");
    await page.locator("#query-input").fill("Should we isolate host-42?");
    await page.locator("#deliberate-btn").click();
    const banner = page.locator("#banner");
    await expect(banner).toContainText(/Deliberation failed/i, { timeout: 5000 });
  });

  test("provider settings opens the Council setup in Connections", async ({ page }) => {
    await page.goto("/council.html");
    const providers = page.locator("#settings-btn");
    await expect(providers).toHaveAttribute("href", "/connections/setup#council");
    await expect(providers).toContainText("Providers");
    await expect(page.locator("#settings-veil")).toHaveCount(0);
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

  // Clearing is unrecoverable, so the confirm is part of the feature, not decoration: the first
  // half of this test is the one that matters -- declining must dispatch nothing.
  test("clears the chat only after the confirm is accepted", async ({ page }) => {
    const thread = {
      thread_id: "main:t1",
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
      messages: [
        { id: "1", role: "user", content: "a conversation that went badly", created_at: "2026-01-01T00:00:00Z" },
        { id: "2", role: "member", member_id: "council-member-1", content: "some earlier reply", created_at: "2026-01-01T00:00:00Z" },
      ],
    };
    let deletes = 0;
    await page.route("**/council/chat", async (route) => {
      if (route.request().method() === "DELETE") {
        deletes += 1;
        return route.fulfill({ json: { ...thread, messages: [] } });
      }
      return route.fulfill({ json: thread });
    });

    await page.goto("/council.html");
    await page.locator("#mode-chat-btn").click();
    await expect(page.locator("#chat-thread")).toContainText("went badly");

    page.once("dialog", (d) => d.dismiss());
    await page.locator("#chat-clear-btn").click();
    await expect(page.locator("#chat-thread")).toContainText("went badly");
    expect(deletes, "declining the confirm must not dispatch a DELETE").toBe(0);

    page.once("dialog", (d) => d.accept());
    await page.locator("#chat-clear-btn").click();
    await expect(page.locator("#chat-thread")).toContainText("No messages yet");
    expect(deletes).toBe(1);
  });

  test("deletes one reply, or one question with its replies", async ({ page }) => {
    const t = "2026-01-01T00:00:00Z";
    let messages = [
      { id: "q1", role: "user", content: "first question", created_at: t },
      { id: "r1", role: "member", member_id: "council-member-1", content: "keep this reply", created_at: t },
      { id: "r2", role: "member", member_id: "council-member-2", content: "drop this reply", created_at: t },
      { id: "q2", role: "user", content: "second question", created_at: t },
      { id: "r3", role: "member", member_id: "council-member-1", content: "second answer", created_at: t },
    ];
    const thread = () => ({ thread_id: "main:t1", created_at: t, updated_at: t, messages });
    const deleted: string[] = [];
    await page.route("**/council/chat", (route) => route.fulfill({ json: thread() }));
    await page.route("**/council/chat/messages/*", (route) => {
      expect(route.request().method()).toBe("DELETE");
      const id = decodeURIComponent(route.request().url().split("/").pop()!);
      deleted.push(id);
      const i = messages.findIndex((m) => m.id === id);
      let end = i + 1;
      if (messages[i].role === "user") while (end < messages.length && messages[end].role === "member") end++;
      messages = [...messages.slice(0, i), ...messages.slice(end)];
      return route.fulfill({ json: thread() });
    });

    await page.goto("/council.html");
    await page.locator("#mode-chat-btn").click();
    const chat = page.locator("#chat-thread");
    await expect(chat).toContainText("drop this reply");

    await page.getByRole("button", { name: "Delete this reply from council-member-2" }).click();
    await expect(chat).not.toContainText("drop this reply");
    await expect(chat).toContainText("keep this reply");

    // No confirm on a single message: a dialog here would hang this test.
    await page.locator('[data-delete="q2"]').click();
    await expect(chat).not.toContainText("second question");
    await expect(chat).not.toContainText("second answer");
    await expect(chat).toContainText("first question");
    expect(deleted).toEqual(["r2", "q2"]);
  });

  test("deletes single tasks and notes, and Delete all asks first", async ({ page }) => {
    const t = "2026-01-01T00:00:00Z";
    const ws = {
      workspace_id: "main:t1", name: "Shared workspace", participants: [], created_at: t, updated_at: t,
      tasks: [
        { id: "t1", title: "patch host-42", status: "pending", created_at: t, updated_at: t },
        { id: "t2", title: "rotate keys", status: "pending", created_at: t, updated_at: t },
      ],
      context: [
        { id: "c1", type: "note", content: "keep this note", added_by: "me", created_at: t },
        { id: "c2", type: "note", content: "drop this note", added_by: "me", created_at: t },
      ],
    };
    const calls: string[] = [];
    await page.route("**/workspaces/main", (route) => route.fulfill({ json: ws }));
    await page.route(/\/workspaces\/main\/(tasks|context)(\/[^/]+)?$/, (route) => {
      if (route.request().method() !== "DELETE") return route.fallback();
      const [, kind, idPart] = route.request().url().match(/\/(tasks|context)(?:\/([^/]+))?$/)!;
      calls.push(kind + ":" + (idPart ?? "*"));
      const list = kind === "tasks" ? "tasks" : "context";
      (ws as Record<string, unknown>)[list] = idPart ? (ws[list] as { id: string }[]).filter((x) => x.id !== idPart) : [];
      return route.fulfill({ json: ws });
    });

    await page.goto("/council.html");
    await page.locator("#mode-tasks-btn").click();
    const tasks = page.locator("#task-list");
    await expect(tasks).toContainText("rotate keys");
    await page.getByRole("button", { name: "Delete task: rotate keys" }).click();
    await expect(tasks).not.toContainText("rotate keys");
    await expect(tasks).toContainText("patch host-42");

    page.once("dialog", (d) => d.dismiss());
    await page.locator("#tasks-clear-btn").click();
    await expect(tasks).toContainText("patch host-42");
    page.once("dialog", (d) => d.accept());
    await page.locator("#tasks-clear-btn").click();
    await expect(tasks).toContainText("No tasks yet");
    await expect(page.locator("#tasks-clear-btn")).toBeDisabled();

    await page.locator("#mode-context-btn").click();
    const ctx = page.locator("#ctx-list");
    await ctx.locator('[data-id="c2"]').click();
    await expect(ctx).not.toContainText("drop this note");
    await expect(ctx).toContainText("keep this note");
    expect(calls).toEqual(["tasks:t2", "tasks:*", "context:c2"]);
  });

  test("chat on a phone: long lines wrap, replies name their model, a fallback answer says so", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const t = "2026-01-01T00:00:00Z";
    await page.route("**/council/chat", (route) => route.fulfill({ json: { thread_id: "m", created_at: t, updated_at: t, messages: [
      { id: "q", role: "user", content: "https://example.com/" + "a".repeat(200), created_at: t },
      { id: "r1", role: "member", member_id: "member-1", content: "Here is my take.", answered_by: "@cf/openai/gpt-oss-20b", fallback_reason: "timed out", created_at: t },
      { id: "r2", role: "member", member_id: "member-2", content: "x".repeat(300), created_at: t },
    ] } }));
    await page.goto("/council.html");
    await page.locator("#mode-chat-btn").click();
    const chat = page.locator("#chat-thread");
    await expect(chat).toContainText("Answered by gpt-oss-20b because glm-5.3 did not answer.");
    await expect(chat).toContainText("gpt-oss-120b");
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    const bubble = await page.locator(".chat-turn-user").boundingBox();
    expect(bubble!.x + bubble!.width).toBeLessThanOrEqual(390);
  });
});
