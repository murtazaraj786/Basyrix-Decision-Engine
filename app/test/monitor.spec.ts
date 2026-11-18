import { expect, test } from "@playwright/test";

test.describe("monitor.html — SecOps Monitor dashboard", () => {
  test("loads with no console/page exceptions", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().startsWith("Failed to load resource")) errors.push(msg.text());
    });

    // globe.gl and maplibre-gl come from unpkg. On CI runners that download is sometimes cut
    // short, and the truncated script throws "Unexpected end of input" -- an unpkg failure, not
    // ours (it turned main, #51 and #57 red). This test is about the page's own code, so take the
    // CDN out of it: the page already copes with both libraries being missing.
    await page.route("https://unpkg.com/**", (route) => route.abort());

    await page.goto("/monitor.html");
    await expect(page).toHaveTitle(/Basyrix \| SecOps/);
    await page.waitForLoadState("networkidle");

    expect(errors, `console/page errors: ${errors.join("; ")}`).toHaveLength(0);
  });

  // This static-file test server has no soc-monitor backend behind it (that only exists via
  // functions/[[path]].ts -> SOC_MONITOR_API in a real Pages deploy), so the initial
  // GET /dashboard/summary and GET /integrations/misp/status calls both 404 -- this asserts the
  // page surfaces that failure instead of silently showing empty state as if it were real.
  test("surfaces a banner when the backend can't be reached", async ({ page }) => {
    await page.goto("/monitor.html");
    const banner = page.locator("#banner");
    await expect(banner).toHaveClass(/error/, { timeout: 5000 });
    await expect(banner).toContainText(/SecOps Monitor API/i);
  });

  // The map plotted at most one indicator before this: geoPoints() returned an array of length 0
  // or 1. These stub the two endpoints the selection uses so the multi-select behaviour can be
  // exercised without a backend.
  test.describe("map multi-select", () => {
    const INDICATORS = [
      { id: "i-1", value: "alpha.example", indicator_type: "domain", threat_level: "critical", confidence: 0.9, source: "urlhaus", feed_source: "URLhaus", region: null, first_seen: null, last_seen: null, ingested_at: null },
      { id: "i-2", value: "alpha-two.example", indicator_type: "domain", threat_level: "high", confidence: 0.8, source: "urlhaus", feed_source: "URLhaus", region: null, first_seen: null, last_seen: null, ingested_at: null },
      { id: "i-3", value: "beta.example", indicator_type: "domain", threat_level: "low", confidence: 0.4, source: "threatfox", feed_source: "ThreatFox", region: null, first_seen: null, last_seen: null, ingested_at: null },
    ];

    // Routes are matched most-recently-registered first, so the batch-geo route is added last to
    // take precedence over the broader /indicators one.
    async function stubBackend(page: import("@playwright/test").Page) {
      await page.route(/\/indicators(\?.*)?$/, async (route) => {
        await route.fulfill({ json: INDICATORS });
      });
      await page.route(/\/indicators\/geo\?/, async (route) => {
        const ids = new URL(route.request().url()).searchParams.get("ids")!.split(",").filter(Boolean);
        await route.fulfill({
          json: {
            requested: ids.length,
            results: ids.map((id, n) => ({ located: true, indicator_id: id, value: id, severity: "high", ip: "1.2.3.4", lat: 51 + n, lng: -0.1 - n, country: "United Kingdom", city: "London", provider: "freeipapi.com", cached: false })),
          },
        });
      });
    }

    test("selects several indicators, shows a chip each, and clears them together", async ({ page }) => {
      await stubBackend(page);
      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      await page.click('#map-mode [data-mode="indicators"]');
      // loadMapTab fetches /indicators asynchronously and the search only re-renders on input, so
      // filling before the cache lands would search an empty list and never retry.
      await expect(page.locator("#map-stats")).toContainText("3");

      await page.fill("#map-search", "alpha");
      await expect(page.locator("#map-results .geo-result")).toHaveCount(2);

      await page.locator('#map-results .geo-result[data-id="i-1"]').click();
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(1);
      await page.locator('#map-results .geo-result[data-id="i-2"]').click();
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(2);

      // Selected results are marked, so it's visible which of the matches are already plotted.
      await expect(page.locator('#map-results .geo-result[data-id="i-1"]')).toHaveAttribute("aria-pressed", "true");

      // Clicking a selected result again deselects it rather than re-selecting.
      await page.locator('#map-results .geo-result[data-id="i-1"]').click();
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(1);

      await page.click("#map-clear");
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(0);
      await expect(page.locator("#map-search")).toHaveValue("");
    });

    test("Select all matches adds every match at once", async ({ page }) => {
      await stubBackend(page);
      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      await page.click('#map-mode [data-mode="indicators"]');
      // loadMapTab fetches /indicators asynchronously and the search only re-renders on input, so
      // filling before the cache lands would search an empty list and never retry.
      await expect(page.locator("#map-stats")).toContainText("3");
      await page.fill("#map-search", "example");
      await page.click("#map-select-all");
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(3);
    });

    test("enriches a selection via Council and shows the verdict", async ({ page }) => {
      await stubBackend(page);
      const dispatched: string[] = [];
      await page.route(/\/indicators\/enrichment\?/, async (route) => {
        await route.fulfill({ json: { requested: 1, reviews: {} } });
      });
      await page.route(/\/indicators\/[^/]+\/council-review$/, async (route) => {
        dispatched.push(route.request().url());
        await route.fulfill({
          json: { id: "rev-1", indicator_id: "i-1", verdict: "escalate", synthesis: "VERDICT: escalate\n\nActive C2 infrastructure.", consensus_score: 0.9, verification_score: 0.85, session_id: "s-1", created_at: new Date().toISOString(), cached: false },
        });
      });

      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      await page.click('#map-mode [data-mode="indicators"]');
      await expect(page.locator("#map-stats")).toContainText("3");
      await page.fill("#map-search", "alpha.example");
      await page.locator('#map-results .geo-result[data-id="i-1"]').click();
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(1);

      // The cost must be stated before anything is spent, and confirmed explicitly.
      await expect(page.locator("#map-enrich-bar")).toContainText("model calls");
      let prompt = "";
      page.on("dialog", (dialog) => { prompt = dialog.message(); dialog.accept(); });
      await page.click("#map-enrich");

      await expect(page.locator("#map-detail")).toContainText("escalate");
      await expect(page.locator("#map-detail")).toContainText("Active C2");
      expect(prompt).toMatch(/live model calls/i);
      expect(dispatched).toHaveLength(1);
    });

    test("declining the cost prompt dispatches nothing", async ({ page }) => {
      await stubBackend(page);
      const dispatched: string[] = [];
      await page.route(/\/indicators\/enrichment\?/, async (route) => route.fulfill({ json: { requested: 1, reviews: {} } }));
      await page.route(/\/indicators\/[^/]+\/council-review$/, async (route) => {
        dispatched.push(route.request().url());
        await route.fulfill({ json: {} });
      });

      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      await page.click('#map-mode [data-mode="indicators"]');
      await expect(page.locator("#map-stats")).toContainText("3");
      await page.fill("#map-search", "alpha.example");
      await page.locator('#map-results .geo-result[data-id="i-1"]').click();

      page.on("dialog", (dialog) => dialog.dismiss());
      await page.click("#map-enrich");
      await expect(page.locator("#map-detail")).toContainText("Not enriched");
      expect(dispatched, "cancelling the prompt must not spend a deliberation").toHaveLength(0);
    });

    // The link the Indicators table never had -- previously you had to retype a value into the
    // map's search box to plot something you were already looking at.
    test("Plot on an indicator row hands off to the map tab", async ({ page }) => {
      await stubBackend(page);
      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="indicators"]');
      await page.locator("#tbl-indicators tbody tr").first().locator(".plot-btn").click();

      await expect(page.locator("#pane-map")).toHaveClass(/on/);
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(1);
    });
  });

  test("defaults to the Overview tab and switches tabs on click", async ({ page }) => {
    await page.goto("/monitor.html");
    await expect(page.locator("#pane-overview")).toHaveClass(/on/);
    await expect(page.locator("#pane-threats")).not.toHaveClass(/on/);

    await page.locator('.mode-tab[data-tab="threats"]').click();
    await expect(page.locator("#pane-threats")).toHaveClass(/on/);
    await expect(page.locator("#pane-overview")).not.toHaveClass(/on/);

    // Switching to a data tab without a backend also surfaces a failure banner, not a silent empty table.
    const banner = page.locator("#banner");
    await expect(banner).toContainText(/couldn't load threats/i, { timeout: 5000 });
  });

  test("adding an indicator without a backend surfaces a failure, not a silent no-op", async ({ page }) => {
    await page.goto("/monitor.html");
    await page.locator('.mode-tab[data-tab="indicators"]').click();
    await page.locator("#ind-value").fill("185.220.101.4");
    await page.locator("#ind-add-btn").click();
    const banner = page.locator("#banner");
    await expect(banner).toContainText(/couldn't add indicator/i, { timeout: 5000 });
  });

  test("the app menu links to the other Basyrix surfaces", async ({ page }) => {
    await page.goto("/monitor.html");
    await page.locator("[data-appmenu-open]").click();
    await expect(page.locator('#appmenu a[href="https://auto.basyrix.com/"]')).toBeVisible();
    await expect(page.locator('#appmenu a[href="https://council.basyrix.com/"]')).toBeVisible();
    await expect(page.locator('#appmenu a[href="https://deceng.basyrix.com/"]')).toBeVisible();
  });

  // The Baselines tab is the one view here backed by secops-api rather than secops-portal, so
  // its stubs are the engine's shapes, not the dashboard's.
  test.describe("baselines", () => {
    const SUMMARY = {
      source: { repo: "murtazaraj786/SecurityBaselines", commit: "550dc4646f05d8a483dde225a3a5de9e1cb59822", item_count: 2 },
      total: 2, mapped: 1, unmapped: 1, policies: 1,
      by_product: [{ product: "mde", label: "Defender for Endpoint", items: 2, mapped: 1, policies: 1, platforms: ["windows"] }],
      frameworks: [{ framework: "ISO_27001_2022", controls: 1, policies: 1 }],
    };
    const CATALOG = {
      source: SUMMARY.source,
      count: 2,
      items: [
        {
          id: "mde.windows.settingscatalog.asr", product: "mde", platform: "windows", category: "Settings catalog profile",
          area: "Attack Surface Reduction", name: "ASR Rules and Controlled Folder Access", description: "18 ASR rules",
          scope: "device", baseline_version: "1.0", enforcement: "intune_profile", sources: [],
          policy_refs: ["governance.security.mde.asr_v1"], severity: "critical", controls: ["ISO_27001_2022:A.8.7"],
          source: { path: "DEFENDER_ENDPOINT/IntuneDelivered/WINDOWS/SettingsCatalog/asr.json", bytes: 10, sha256: "a".repeat(64) },
        },
        {
          id: "mde.portal.alert-suppression", product: "mde", platform: null, category: "Alert suppression",
          area: null, name: "Alert suppression rules", description: "No generic recommended rule set",
          scope: null, baseline_version: null, enforcement: "portal_manifest", sources: [],
          policy_refs: [], severity: null, controls: [],
          source: { path: "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml", bytes: 10, sha256: "b".repeat(64) },
        },
      ],
    };
    const POSTURE = {
      tenant_id: "tenant-a", source: SUMMARY.source,
      summary: { compliant: 1, violation: 0, drift: 0, unproven: 0, total: 1 },
      by_product: [{ product: "mde", label: "Defender for Endpoint", compliant: 1, violation: 0, drift: 0, unproven: 0 }],
      policies: [{
        policy_ref: "governance.security.mde.asr_v1", product: "mde", severity: "critical",
        requirement: "18 ASR rules configured, at least 3 enforcing Block.", description: "ASR baseline",
        status: "compliant", last_evaluated_at: "2026-08-12T10:00:00Z", last_result: "allow",
        evaluation_window_hours: 24, evidence_fields: [], compliance_controls: [{ framework: "ISO_27001_2022", control: "A.8.7" }],
        remediation: { workflow_ref: "wf-011", description: "re-apply" }, backed_by_count: 1,
      }],
    };

    async function stubBaselines(page: import("@playwright/test").Page) {
      await page.route(/\/baselines\/posture$/, (route) => route.fulfill({ json: POSTURE }));
      await page.route(/\/baselines\/summary$/, (route) => route.fulfill({ json: SUMMARY }));
      await page.route(/\/baselines(\?.*)?$/, (route) => route.fulfill({ json: CATALOG }));
    }

    test("shows posture and the catalog, and marks an ungated baseline unmapped", async ({ page }) => {
      await stubBaselines(page);
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="baselines"]').click();
      await expect(page.locator("#pane-baselines")).toHaveClass(/on/);

      await expect(page.locator("#tbl-baseline-posture tbody")).toContainText("governance.security.mde.asr_v1");
      await expect(page.locator("#tbl-baseline-posture tbody")).toContainText("compliant");
      await expect(page.locator("#baseline-tiles")).toContainText("Unproven");

      const catalog = page.locator("#tbl-baseline-catalog tbody");
      await expect(catalog).toContainText("ASR Rules and Controlled Folder Access");
      await expect(catalog).toContainText("unmapped");
      await expect(page.locator("#baseline-source-note")).toContainText("murtazaraj786/SecurityBaselines");
    });

    test("filters the catalog down to baselines no policy gates", async ({ page }) => {
      await stubBaselines(page);
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="baselines"]').click();
      const catalog = page.locator("#tbl-baseline-catalog tbody");
      await expect(catalog).toContainText("ASR Rules and Controlled Folder Access");

      await page.locator("#baseline-unmapped").click();
      await expect(catalog).not.toContainText("ASR Rules and Controlled Folder Access");
      await expect(catalog).toContainText("Alert suppression rules");
    });

    test("surfaces a banner when the baselines engine can't be reached", async ({ page }) => {
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="baselines"]').click();
      await expect(page.locator("#banner")).toContainText(/couldn't load baselines/i, { timeout: 5000 });
    });
  });

  // The Situations tab is the grouped queue: one row per operational situation, with the
  // relief metrics above it and the analyst actions (status, Council, policy) in the row. These
  // stub secops-portal's /situations and /metrics routes and assert the page renders what the
  // backend says and posts the right calls back.
  test.describe("situations queue", () => {
    const SITUATION = {
      id: "sit-1",
      tenant_id: "tenant-a",
      correlation_id: "sit-1",
      customer_id: "customer-a",
      title: "Impossible travel for user",
      category: "threat",
      severity: "critical",
      confidence: 0.9,
      status: "open",
      entities: [{ kind: "user", value: "alice@example.com" }, { kind: "ip", value: "203.0.113.9" }],
      source_systems: ["sentinel", "defender"],
      alert_ids: ["evt-1", "evt-2", "evt-3"],
      duplicate_alert_ids: ["evt-2"],
      indicator_ids: [],
      workflow_result_ids: [],
      council_review_ids: [],
      decision_audit_ids: [],
      case_id: null,
      grouping_reasons: ["opened by evt-1: no open situation shares user 'alice@example.com' within 24h", "suppressed evt-2: duplicate of evt-1", "grouped evt-3: shares user 'alice@example.com' with 2 earlier alerts within 24h"],
      first_seen: "2026-09-15T10:00:00.000Z",
      last_seen: "2026-09-15T10:20:00.000Z",
      created_at: "2026-09-15T10:00:00.000Z",
      updated_at: "2026-09-15T10:20:00.000Z",
    };
    const RELIEF = { raw_alerts: 3, situations: 1, situations_open: 1, situations_acknowledged: 0, situations_closed: 0, alerts_grouped: 2, duplicates_suppressed: 1, queue_reduction: 0.667, situations_with_council_review: 0, situations_with_policy_decision: 0, situations_with_workflow_run: 0 };

    async function stubBackend(page: import("@playwright/test").Page, posted: Array<{ url: string; body: unknown }>) {
      await page.route(/\/metrics\/relief$/, (route) => route.fulfill({ json: RELIEF }));
      await page.route(/\/situations(\?.*)?$/, (route) => route.fulfill({ json: [SITUATION] }));
      await page.route(/\/situations\/sit-1$/, (route) => route.fulfill({ json: { ...SITUATION, evidence: { alerts: [{ event_id: "evt-1", timestamp: SITUATION.first_seen, title: "Impossible travel for user", severity: "high", summary: "two countries" }], indicators: [], workflow_results: [], council_reviews: [] } } }));
      await page.route(/\/situations\/sit-1\/(status|decide|council-review)$/, async (route) => {
        posted.push({ url: route.request().url(), body: route.request().postDataJSON() });
        const url = route.request().url();
        if (url.endsWith("/decide")) return route.fulfill({ json: { situation: SITUATION, decision: { policy_id: "governance.identity.auto_isolate_v2", result: "deny", reason: "triage.decision missing", audit_id: "aud-1" }, context: {} } });
        return route.fulfill({ json: { ...SITUATION, status: "acknowledged" } });
      });
    }

    test("a situation hands off to Council, Hyper-Automation and Mail with its details filled in", async ({ page }) => {
      await stubBackend(page, []);
      await page.goto("/monitor.html#situation=sit-1");
      const detail = page.locator('.sit-detail[data-for="sit-1"]');
      await expect(detail).toBeVisible();
      const council = new URL(await detail.getByRole("link", { name: "Ask the Council" }).getAttribute("href") as string);
      expect(council.host).toBe("council.basyrix.com");
      expect(council.searchParams.get("q")).toContain("Impossible travel for user (sit-1)");
      const auto = new URL(await detail.getByRole("link", { name: "Automate a response" }).getAttribute("href") as string);
      expect(JSON.parse(auto.searchParams.get("payload")!)).toMatchObject({ situation_id: "sit-1", severity: "critical" });
      const mail = new URL(await detail.getByRole("link", { name: "Email a summary" }).getAttribute("href") as string);
      expect(mail.searchParams.get("compose")).toBe("1");
      expect(mail.searchParams.get("subject")).toBe("[CRITICAL] Impossible travel for user");
      expect(mail.searchParams.get("body")).toContain("https://secops.basyrix.com/#situation=sit-1");
      await page.screenshot({ path: "/tmp/claude-0/-home-claude/1c20e1c8-868e-587b-bdeb-bbc530e5e0fa/scratchpad/handoff.png" });
    });

    test("renders the grouped queue with relief tiles and grouping reasons", async ({ page }) => {
      const posted: Array<{ url: string; body: unknown }> = [];
      await stubBackend(page, posted);
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="situations"]').click();

      const row = page.locator('#tbl-situations tbody tr[data-id="sit-1"]');
      await expect(row).toContainText("Impossible travel for user");
      await expect(row).toContainText("critical");
      await expect(row).toContainText("1 dup");
      await expect(row).toContainText("user alice@example.com");
      await expect(page.locator("#relief-tiles")).toContainText("Queue reduction");
      await expect(page.locator("#relief-tiles")).toContainText("67%");

      await row.click();
      const detail = page.locator('.sit-detail[data-for="sit-1"]');
      await expect(detail).toBeVisible();
      await expect(detail).toContainText("suppressed evt-2: duplicate of evt-1");
      await expect(detail).toContainText("two countries");
    });

    test("posts status changes and policy evaluations back to the portal", async ({ page }) => {
      const posted: Array<{ url: string; body: unknown }> = [];
      await stubBackend(page, posted);
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="situations"]').click();
      const row = page.locator('#tbl-situations tbody tr[data-id="sit-1"]');

      await row.click();
      const panel = page.locator("#sit-panel");
      await panel.locator('.sit-btn[data-action="acknowledged"]').click();
      await expect.poll(() => posted.length).toBe(1);
      expect(posted[0].url).toMatch(/\/situations\/sit-1\/status$/);
      expect(posted[0].body).toEqual({ status: "acknowledged" });

      await panel.locator('.sit-btn[data-action="decide"]').click();
      await expect.poll(() => posted.length).toBe(2);
      expect(posted[1].url).toMatch(/\/situations\/sit-1\/decide$/);
      expect(posted[1].body).toEqual({ policy_ref: "governance.identity.auto_isolate_v2" });
      await expect(page.locator("#banner")).toContainText(/DENY/);
      await expect(page.locator("#banner")).toContainText(/aud-1/);
      // The verdict also lands in the case workspace, on the Gate step of the lane.
      await expect(panel.locator(".verdict.deny")).toContainText("triage.decision missing");
      await expect(panel.locator(".lane-step.blocked")).toContainText("DENY");
    });

    test("keyboard triage: j selects, a acknowledges", async ({ page }) => {
      const posted: Array<{ url: string; body: unknown }> = [];
      await stubBackend(page, posted);
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="situations"]').click();
      await expect(page.locator('#tbl-situations tbody tr[data-id="sit-1"]')).toBeVisible();
      await page.keyboard.press("j");
      await expect(page.locator('.sit-detail[data-for="sit-1"]')).toBeVisible();
      await page.keyboard.press("a");
      await expect.poll(() => posted.length).toBe(1);
      expect(posted[0].body).toEqual({ status: "acknowledged" });
    });

    test("Bashir recalls similar situations and records the analyst's verdict", async ({ page }) => {
      const posted: Array<{ url: string; body: unknown }> = [];
      await stubBackend(page, posted);
      await page.route(/\/situations\/sit-1\/bashir$/, (route) => route.fulfill({ json: {
        situation_id: "sit-1",
        precedents: [{ id: "sit-9", title: "Token replay from Tor exit node", severity: "critical", status: "closed", category: "identity", last_seen: "2026-09-01T00:00:00.000Z", verdict: "true_positive", score: 0.7, why: ["shares ip 185.220.101.42"] }],
        memory: [{ kind: "ip", value: "185.220.101.42", seen_in: 1, open: 0, verdicts: { true_positive: 1, false_positive: 0, benign: 0 }, last_seen: null, situation_ids: ["sit-9"] }],
        outlook: { labelled: 1, verdicts: { true_positive: 1, false_positive: 0, benign: 0 }, lean: null, confidence: 0, summary: "1 of 3 labelled precedents needed before Bashir leans either way." },
        guardrail: "Bashir suggests, it never acts.", verdict: null,
      } }));
      await page.route(/\/situations\/sit-1\/verdict$/, async (route) => {
        posted.push({ url: route.request().url(), body: route.request().postDataJSON() });
        return route.fulfill({ json: { verdict: "false_positive" } });
      });
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="situations"]').click();
      await page.locator('#tbl-situations tbody tr[data-id="sit-1"]').click();
      const bx = page.locator("#sp-bashir");
      await expect(bx).toContainText("Token replay from Tor exit node");
      await expect(bx).toContainText("shares ip 185.220.101.42");
      await expect(bx).toContainText("never acts");
      await bx.locator('.bx-verdict[data-verdict="false_positive"]').click();
      await expect.poll(() => posted.length).toBe(1);
      expect(posted[0].body).toEqual({ verdict: "false_positive" });
      await expect(bx.locator('.bx-verdict[data-verdict="false_positive"]')).toHaveClass(/on/);
    });

    test("Bashir view shows campaigns that link situations", async ({ page }) => {
      await stubBackend(page, []);
      await page.route(/\/\/[^/]+\/bashir$/, (route) => route.fulfill({ json: {
        learning: { situations: 2, labelled: 1, verdicts: { true_positive: 1, false_positive: 0, benign: 0 }, closed_unlabelled: 0 },
        campaigns: [{ id: "sit-1", severity: "critical", open: 1, first_seen: "2026-09-01T00:00:00.000Z", last_seen: "2026-09-15T00:00:00.000Z",
          situations: [{ id: "sit-1", title: "Impossible travel for user", severity: "critical", status: "open", verdict: null, last_seen: "2026-09-15T00:00:00.000Z" }, { id: "sit-9", title: "Token replay", severity: "high", status: "closed", verdict: "true_positive", last_seen: "2026-09-01T00:00:00.000Z" }],
          shared_entities: [{ kind: "user", value: "alice@example.com", situations: 2 }] }],
        recurring_entities: [{ kind: "user", value: "alice@example.com", situations: 2, open: 1, verdicts: { true_positive: 1, false_positive: 0, benign: 0 } }],
        ignored_common_entities: [],
      } }));
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="bashir"]').click();
      const body = page.locator("#bx-body");
      await expect(body).toContainText("2 situations");
      await expect(body.locator(".camp-graph")).toBeVisible();
      await expect(body).toContainText("alice@example.com");
      await body.locator('.sn[data-open="sit-1"]').click();
      await expect(page.locator('.sit-detail[data-for="sit-1"]')).toBeVisible();
    });

    test("overview lists open situations by risk and opens one in the workspace", async ({ page }) => {
      const posted: Array<{ url: string; body: unknown }> = [];
      await stubBackend(page, posted);
      await page.goto("/monitor.html");
      const item = page.locator('#ov-queue [data-open="sit-1"]');
      await expect(item).toContainText("Impossible travel for user");
      await expect(page.locator("#relief-overview")).toContainText("67%");
      await item.click();
      await expect(page.locator("#pane-situations")).toBeVisible();
      await expect(page.locator('.sit-detail[data-for="sit-1"]')).toBeVisible();
    });
  });
  // The threat map opens on situations as source -> destination flows.
  test("lists situation flows and opens the situation", async ({ page }) => {
    const SIT = { id: "sit-f", tenant_id: "t", correlation_id: "sit-f", customer_id: "c", title: "Beaconing to known C2 infrastructure", category: "threat", severity: "critical", confidence: 0.9, status: "open", entities: [], source_systems: ["defender"], alert_ids: ["e1"], duplicate_alert_ids: [], indicator_ids: [], workflow_result_ids: [], council_review_ids: [], decision_audit_ids: [], case_id: null, grouping_reasons: [], first_seen: new Date().toISOString(), last_seen: new Date().toISOString(), created_at: new Date().toISOString(), updated_at: new Date().toISOString() };
    await page.route(/\/indicators(\?.*)?$/, (route) => route.fulfill({ json: [] }));
    await page.route(/\/situations\/flows/, (route) => route.fulfill({ json: {
      home: { lat: 51.5, lng: -0.12, label: "London, GB", basis: "approximate" }, situations: 2, unplaced: 1, internal_only: 0, lookups_capped: false,
      flows: [{ situation_id: "sit-f", title: SIT.title, severity: "critical", status: "open", direction: "outbound", basis: "inferred", alerts: 4, last_seen: SIT.last_seen,
        src: { kind: "host", value: "fin-ws-114", internal: true, lat: 51.5, lng: -0.12, label: "Your network" },
        dst: { kind: "ip", value: "45.61.136.7", internal: false, lat: 40.7, lng: -74, label: "New York, United States" } }],
    } }));
    await page.route(/\/situations(\?.*)?$/, (route) => route.fulfill({ json: [SIT] }));
    await page.route(/\/situations\/sit-f$/, (route) => route.fulfill({ json: { ...SIT, evidence: { alerts: [], indicators: [], workflow_results: [], council_reviews: [] } } }));
    await page.goto("/monitor.html#attack-map");
    await expect(page.locator("#page-title")).toHaveText("Attack map");
    await expect(page.locator("#flow-note")).toContainText("Source → Destination");
    await expect(page.locator("#flow-note")).toContainText("London, GB");
    const row = page.locator('#flow-list .flow-row[data-open="sit-f"]');
    await expect(row).toContainText("fin-ws-114 → 45.61.136.7 (New York, United States)");
    await expect(page.locator("#flow-list")).toContainText("1 not mappable");
    await row.click();
    await expect(page.locator("#page-title")).toHaveText("Situations");
  });

  // God's Eye inside SecOps reads the Shield for Business fleet aggregate through this app's proxy.
  test.describe("God's Eye", () => {
    test("renders the fleet aggregate", async ({ page }) => {
      await page.route(/\/spyshield\/godseye/, (route) => route.fulfill({ json: {
        scope: "tenant", window_days: 30,
        totals: { scans: 40, compromised: 1, suspicious: 2, clean: 37, ios: 25, android: 15 },
        countries: [{ country: "GB", scans: 40, compromised: 1, suspicious: 2 }],
        families: [{ family: "Predator", hits: 1 }],
        recent: [{ ts: new Date().toISOString(), country: "GB", platform: "ios", verdict: "compromised", families: ["Predator"] }],
      } }));
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="godseye"]').click();
      const body = page.locator("#ge-body");
      await expect(body).toContainText("Phones scanned");
      await expect(body).toContainText("Predator");
      await expect(body).toContainText("compromised");
      await expect(page.locator("#page-title")).toHaveText("Fleet detections");
    });

    test("enrolls a phone without leaving SecOps", async ({ page }) => {
      const posted: unknown[] = [];
      await page.route(/\/spyshield\/godseye/, (route) => route.fulfill({ json: { scope: "tenant", window_days: 30, totals: { scans: 0 }, countries: [], families: [], recent: [] } }));
      await page.route(/\/spyshield\/enrollments$/, async (route) => {
        if (route.request().method() === "POST") { posted.push(route.request().postDataJSON()); return route.fulfill({ status: 201, json: { id: "e1", label: "CFO iPhone", code: "ss_enr_test", created_at: new Date().toISOString() } }); }
        return route.fulfill({ json: posted.length ? [{ id: "e1", label: "CFO iPhone", created_at: new Date().toISOString(), revoked_at: null }] : [] });
      });
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="godseye"]').click();
      const body = page.locator("#ge-body");
      await expect(body).toContainText("No phone in this fleet has sent a scan");
      await expect(body).toContainText("No phones enrolled yet");
      await page.fill("#ge-enroll-label", "CFO iPhone");
      await page.locator("#ge-enroll-form button").click();
      await expect(body.locator(".ge-code")).toContainText("ss_enr_test");
      expect(posted).toEqual([{ label: "CFO iPhone", forward_secops: true }]);
      await expect(body.locator('[data-revoke="e1"]')).toBeVisible();
    });

    test("explains the business plan when the workspace doesn't have it", async ({ page }) => {
      await page.route(/\/spyshield\/godseye/, (route) => route.fulfill({ status: 403, json: { detail: "God's Eye is part of Basyrix Shield for business" } }));
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="godseye"]').click();
      await expect(page.locator("#ge-body")).toContainText("Shield for Business");
    });
  });
  // Production had no alerts at all, which made the queue and Bashir look broken. An empty
  // workspace now says why and offers marked sample situations.
  test.describe("empty workspace", () => {
    async function stubEmpty(page: import("@playwright/test").Page, posted: string[]) {
      const RELIEF0 = { raw_alerts: 0, situations: 0, situations_open: 0, situations_acknowledged: 0, situations_closed: 0, alerts_grouped: 0, duplicates_suppressed: 0, queue_reduction: 0, situations_with_council_review: 0, situations_with_policy_decision: 0, situations_with_workflow_run: 0 };
      await page.route(/\/metrics\/relief$/, (route) => route.fulfill({ json: RELIEF0 }));
      await page.route(/\/situations(\?.*)?$/, (route) => route.fulfill({ json: [] }));
      await page.route(/\/samples$/, (route) => { posted.push(route.request().method()); return route.fulfill({ json: { loaded: 15, situations: 13 } }); });
      await page.route(/\/\/[^/]+\/bashir$/, (route) => route.fulfill({ json: { learning: { situations: 0, labelled: 0, verdicts: { true_positive: 0, false_positive: 0, benign: 0 }, closed_unlabelled: 0 }, campaigns: [], recurring_entities: [], ignored_common_entities: [], indicators: 61234 } }));
    }

    test("overview and Bashir explain the empty workspace and offer samples", async ({ page }) => {
      const posted: string[] = [];
      await stubEmpty(page, posted);
      await page.goto("/monitor.html");
      await expect(page.locator("#ov-queue")).toContainText("No alerts have reached SecOps yet");
      await page.locator('.mode-tab[data-tab="bashir"]').click();
      await expect(page.locator("#bx-body")).toContainText("Bashir has nothing to learn from yet");
      await expect(page.locator("#bx-body")).toContainText("61,234 indicators");
      await page.locator("#bx-body .load-samples").click();
      await expect.poll(() => posted).toEqual(["POST"]);
      await expect(page.locator("#banner")).toContainText("Loaded 13 sample situations");
    });
  });

  // The lab: scenarios, simulated agents and a scorecard per run.
  test.describe("lab", () => {
    const now = Date.now();
    const iso = (ms: number) => new Date(now + ms).toISOString();
    const LAB = {
      speeds: [1, 5, 20], max_active_runs: 3,
      scenarios: [
        { id: "cloud-key-leak", name: "Leaked CI key to S3 data theft", brief: "A leaked key.", objectives: ["Link the alerts by IP"], stages: [{ at: 0, agent: "aws", step: "Validate the key", technique: { id: "T1078.004", name: "Valid Accounts" } }, { at: 250, agent: "aws", step: "Stop CloudTrail", technique: { id: "T1562.008", name: "Disable Cloud Logs" } }] },
        { id: "mfa-fatigue-bec", name: "MFA fatigue to invoice fraud", brief: "Prompt bombing.", objectives: ["Spot the fatigue"], stages: [{ at: 0, agent: "idp", step: "Flood prompts", technique: { id: "T1621", name: "MFA Request Generation" } }] },
      ],
      agents: [
        { id: "aws", kind: "cloud", name: "AWS account 000000000000", platform: "CloudTrail, us-east-1", watches: "IAM", alerts: 1, last_alert_at: iso(-60_000), active: true },
        { id: "idp", kind: "identity", name: "Identity provider", platform: "SSO and MFA sign-in logs", watches: "Sign-ins", alerts: 0, last_alert_at: null, active: false },
      ],
      runs: [{
        id: "r1", tenant_id: "t", scenario: "cloud-key-leak", scenario_name: "Leaked CI key to S3 data theft", speed: 5, noise: true, started_at: iso(-120_000), emitted: 2, total: 4, status: "completed", intel: {}, next_at: null, ends_at: iso(-10_000),
        stages: [
          { index: 0, at: iso(-120_000), agent: "aws", step: "Validate the key", technique: { id: "T1078.004", name: "Valid Accounts" }, state: "missed", gap: "the detection rules did not match this activity", alert_ids: [], situation_ids: [] },
          { index: 1, at: iso(-70_000), agent: "aws", step: "Stop CloudTrail", technique: { id: "T1562.008", name: "Disable Cloud Logs" }, state: "detected", gap: null, alert_ids: ["lab-t-r1-1"], situation_ids: ["sit-lab"] },
        ],
        score: { stages_total: 2, stages_happened: 2, detected: 1, missed: 1, situations: 1, noise_alerts: 2, verdicts: [{ situation_id: "sit-lab", verdict: "true_positive", correct: true, decided_at: iso(-5000) }], time_to_verdict_seconds: 65 },
      }],
    };

    test("shows the scorecard, the coverage gap and starts a scenario at the chosen speed", async ({ page }) => {
      const posted: unknown[] = [];
      await page.route(/\/lab$/, (route) => route.fulfill({ json: LAB }));
      await page.route(/\/lab\/runs$/, async (route) => { posted.push(route.request().postDataJSON()); await route.fulfill({ status: 201, json: { id: "r2" } }); });
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="lab"]').click();
      const body = page.locator("#lab-body");
      await expect(body).toContainText("Simulated agents");
      await expect(body).toContainText("AWS account 000000000000");
      await expect(body.locator(".stage.missed")).toContainText("Why: the detection rules did not match this activity");
      await expect(body.locator(".stage.detected button[data-open='sit-lab']")).toBeVisible();
      // Technique chips open the Atlas response pack; sub-techniques open their parent technique.
      await expect(body.locator(".stage.missed a.chip-link")).toHaveAttribute("href", "https://atlas.basyrix.com/attack/T1078");
      await expect(body.locator(".stage.missed a.chip-link")).toHaveText("T1078.004");
      await expect(body.locator(".stage.missed .gap a")).toHaveAttribute("href", "https://atlas.basyrix.com/attack/T1078");
      await expect(body.locator(".tile").filter({ hasText: "Your verdict" })).toContainText("Correct");
      await expect(body.locator(".tile").filter({ hasText: "Time to verdict" })).toContainText("1:05");
      await body.locator('#lab-speed [data-speed="20"]').click();
      await body.locator('.lab-start[data-scenario="mfa-fatigue-bec"]').click();
      await expect.poll(() => posted).toEqual([{ scenario: "mfa-fatigue-bec", speed: 20, noise: true }]);
      await expect(page.locator("#banner")).toContainText("Scenario started");
    });

    test("fits a phone screen", async ({ page }) => {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.route(/\/lab$/, (route) => route.fulfill({ json: LAB }));
      await page.goto("/monitor.html");
      await page.locator('.mode-tab[data-tab="lab"]').click();
      await expect(page.locator("#lab-body .stage").first()).toBeVisible();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow).toBeLessThanOrEqual(0);
    });
  });

  test("the case panel lists threat-feed matches", async ({ page }) => {
    const SIT = { id: "sit-9", tenant_id: "t", correlation_id: "sit-9", customer_id: "c", title: "Beaconing to known C2 infrastructure", category: "threat", severity: "high", confidence: 0.88, status: "open", entities: [{ kind: "ip", value: "45.61.136.7" }], source_systems: ["defender", "basyrix-sample"], alert_ids: ["e1"], duplicate_alert_ids: [], indicator_ids: [], workflow_result_ids: [], council_review_ids: [], decision_audit_ids: [], case_id: null, grouping_reasons: [], first_seen: new Date().toISOString(), last_seen: new Date().toISOString(), created_at: new Date().toISOString(), updated_at: new Date().toISOString() };
    await page.route(/\/metrics\/relief$/, (route) => route.fulfill({ json: { raw_alerts: 1, situations: 1, situations_open: 1 } }));
    await page.route(/\/situations(\?.*)?$/, (route) => route.fulfill({ json: [SIT] }));
    await page.route(/\/situations\/sit-9$/, (route) => route.fulfill({ json: { ...SIT, evidence: { alerts: [], indicators: [], workflow_results: [], council_reviews: [] } } }));
    await page.route(/\/situations\/sit-9\/bashir$/, (route) => route.fulfill({ json: {
      situation_id: "sit-9", precedents: [], memory: [],
      intel: [{ kind: "ip", value: "45.61.136.7", source: "Feodo Tracker", family: "QakBot", indicator_type: "ip:port", indicator_value: "45.61.136.7:443", threat_level: "critical", confidence: 0.95, last_seen: null, actionable: true }],
      outlook: { labelled: 0, verdicts: { true_positive: 0, false_positive: 0, benign: 0 }, lean: null, confidence: 0, summary: "ip 45.61.136.7 is listed by Feodo Tracker as QakBot." },
      proposal: { policy_ref: "governance.network.c2_block_v1", action: "Block 45.61.136.7", why: "Feodo Tracker lists 45.61.136.7 as QakBot." },
      guardrail: "Bashir suggests, it never acts.", verdict: null,
    } }));
    await page.goto("/monitor.html");
    await page.locator('.mode-tab[data-tab="situations"]').click();
    await expect(page.locator("#sample-note")).toBeVisible();
    await page.locator('#tbl-situations tbody tr[data-id="sit-9"]').click();
    const bx = page.locator("#sp-bashir");
    await expect(bx).toContainText("In the threat feeds");
    await expect(bx).toContainText("Feodo Tracker · QakBot");
    await expect(bx).toContainText("Block 45.61.136.7");
  });
});

test("feed budget pauses are distinct from upstream errors", async ({ page }) => {
  // The page fetches feed status itself on load. With no backend that request fails and writes
  // "Feed status unavailable." into #feed-status; if it lands after the render below, it wipes it
  // out (about 1 run in 5). Wait for the page's own attempt to finish before rendering.
  const ownFeedLoad = page.waitForResponse((res) => res.url().includes("/integrations/feeds/status"));
  await page.goto("/monitor.html");
  await ownFeedLoad;
  await expect(page.locator("#feed-status")).toContainText("Feed status unavailable.");
  await page.evaluate(() => {
    (window as any).renderFeedStatus({ scheduler_enabled: true, interval_seconds: 21600, last_sync_completed_at: new Date().toISOString(), last_sync_upserts: 100, last_error: null, sync_note: "Daily sync budget reached. Remaining indicators resume after midnight UTC." });
  });
  await expect(page.locator("#feed-status")).toContainText("Indicators processed");
  await expect(page.locator("#feed-status")).toContainText("midnight UTC");
  await expect(page.locator("#feed-status .feed-err")).toHaveCount(0);
  await expect(page.locator("#live-text")).toHaveText("Feed sync paused by daily budget");
});
