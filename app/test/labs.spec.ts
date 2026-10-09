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
    if (path === "/api/labs/pricing") return route.fulfill({ json: { options: [{ provider: 'aws', regions: ['us-east-1'], compute: 'EC2 t3.micro', storage: 'S3 Standard' }] } });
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
    if (path === "/api/labs/pricing") return route.fulfill({ json: { options: [] } });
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

for (const width of [1440, 390]) test(`engineering playground and live cost estimates at ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 1000 });
  const playground = { ...labs[0], id: 'aws-playground', track: 'Cloud engineering', title: 'AWS engineering sandbox', objectives: [] };
  const plan = { name: 'Storage test', requests: [{ method: 'PUT', path: '/engineering-storage', service: 's3', expected_status: 200 }] };
  const session = { id: 'engineering-1', exercise_id: playground.id, status: 'active', exercise: playground, score: null, results: null, actions: [] };
  await page.route('**/api/labs**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/labs/pricing') {
      if (route.request().method() === 'GET') return route.fulfill({ json: { options: ['aws', 'gcp'].map((provider) => ({ provider, regions: [provider === 'aws' ? 'us-east-1' : 'us-central1'], compute: 'Small compute preset', storage: 'Standard capacity' })) } });
      const body = route.request().postDataJSON();
      if (body.provider === 'gcp') return route.fulfill({ json: { status: 'unavailable', total_usd: null, setup_required: 'Configure GCP_PRICING_API_KEY on the labs Worker.' } });
      return route.fulfill({ json: { status: 'available', total_usd: 7.592, retrieved_at: '2026-10-09T00:00:00Z', cache_minutes: 15, billing: 'Public list prices; cloud charges are estimated.', lines: [{ label: 'EC2 t3.micro', unit: 'instance-hour', quantity: 730, usd: .0104, cost_usd: 7.592, source: 'https://pricing.us-east-1.amazonaws.com/', provider_date: '2026-10-01', date_kind: 'catalog published' }] } });
    }
    if (path === '/api/labs' && route.request().method() === 'GET') return route.fulfill({ json: { exercises: labs, playgrounds: [playground], playground_recipes: { aws: plan }, sessions: [] } });
    if (path.endsWith('/deploy')) return route.fulfill({ json: { passed: true, completed: 1, total: 1, results: [{ response: { status: 200 } }] } });
    if (path.endsWith('/playground')) return route.fulfill({ json: { operations: [{ request: plan.requests[0] }] } });
    return route.fulfill({ json: session });
  });
  await page.goto('/labs.html');
  await page.getByRole('button', { name: 'Get live estimate' }).click();
  await expect(page.locator('#costResult')).toContainText('$7.592');
  await expect(page.locator('#costResult')).toContainText('instance-hour');
  await expect(page.locator('#costResult')).toContainText('catalog published 2026-10-01');
  await page.locator('#costCloud').selectOption('gcp');
  await page.getByRole('button', { name: 'Get live estimate' }).click();
  await expect(page.locator('#costResult')).toContainText('GCP_PRICING_API_KEY');
  await expect(page.locator('#costResult')).not.toContainText('$0');
  await page.getByRole('button', { name: 'Start playground' }).click();
  await expect(page.locator('#deploymentPlan')).toHaveValue(JSON.stringify(plan, null, 2));
  await expect(page.locator('#scanButton')).toBeHidden();
  await page.getByRole('button', { name: 'Deploy and test' }).click();
  await expect(page.locator('#deployStatus')).toHaveText('All 1 deployment checks passed.');
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export plan and journal' }).click();
  expect((await download).suggestedFilename()).toBe('basyrix-deployment-plan.json');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: `/tmp/basyrix-engineering-${width}.png`, fullPage: true });
});

test("opens a separate authenticated console and clears its iframe when leaving the lab", async ({page})=>{
 const id='12345678-1234-1234-1234-123456789abc';
 const session={id,exercise_id:labs[0].id,status:'active',exercise:labs[0],score:0,results:null,actions:[]};
 await page.route('https://sandbox.basyrix.com/**',route=>route.fulfill({body:'<html><body>Private console</body></html>',contentType:'text/html'}));
 await page.route('**/api/labs**',route=>{const path=new URL(route.request().url()).pathname;if(path.endsWith('/pricing'))return route.fulfill({json:{options:[]}});return route.fulfill({json:path==='/api/labs'&&route.request().method()==='GET'?{exercises:labs,sessions:[]}:path.endsWith('/scan')?{...session,results:{score:0,passed:0,total:1,objectives:[],complete:false}}:session});});
 await page.goto('/labs.html');await page.getByRole('button',{name:'Start lab'}).first().click();
 await page.getByRole('button',{name:'Open cloud console'}).click();
 await expect(page.locator('#cloudConsole')).toHaveAttribute('src','https://sandbox.basyrix.com/?lab='+id);
 await expect(page.frameLocator('#cloudConsole').getByText('Private console')).toBeVisible();
 await expect(page.locator('#cloudConsole')).toHaveAttribute('sandbox','allow-scripts allow-same-origin allow-forms allow-downloads');
 await page.getByRole('button',{name:'All labs'}).click();await expect(page.locator('#cloudConsole')).toHaveAttribute('src','about:blank');
});
