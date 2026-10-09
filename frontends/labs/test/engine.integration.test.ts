/** Live emulator contract. Set FLOCI_LABS=1 with four fresh Floci instances. */
import { describe, expect, it } from "vitest";
import { PLAYGROUND_RECIPES, runCloudRequest, seedPlayground, validatePlan } from "../src/playground";
import { EXERCISES } from "../src/catalog";
import { assessLab, inspectLab, labExists, repairLab, seedLab } from "../src/engine";

describe.skipIf(!process.env.FLOCI_LABS)("live Floci training labs", () => {
  for (const lab of EXERCISES) it(lab.provider, async () => {
    const fetcher = (request: Request) => {
      const target = new URL(request.url);
      const local = new URL(process.env[`FLOCI_LAB_${lab.provider.toUpperCase()}_URL`] ?? `http://127.0.0.1:${target.port}`);
      target.protocol = local.protocol;
      target.hostname = local.hostname;
      target.port = local.port;
      return fetch(new Request(target, request));
    };
    expect(await labExists(lab.provider, fetcher)).toBe(false);
    let writes = 0;
    const interrupted = (request: Request) => {
      if (["POST", "PUT", "PATCH"].includes(request.method) && ++writes === 2) throw new Error("Interrupted startup");
      return fetcher(request);
    };
    await expect(seedLab(lab.provider, interrupted)).rejects.toThrow("Interrupted startup");
    expect(await labExists(lab.provider, fetcher)).toBe(false);
    await seedLab(lab.provider, fetcher);
    expect(await labExists(lab.provider, fetcher)).toBe(true);
    const first = await assessLab(lab, fetcher);
    expect(first.objectives.map((o) => [o.id, o.status])).toEqual(lab.objectives.map((o) => [o.id, "fail"]));
    for (const objective of [...lab.objectives].reverse()) await repairLab(lab.provider, objective.id, fetcher);
    const last = await assessLab(lab, fetcher);
    expect(last.objectives.map((o) => [o.id, o.status])).toEqual(lab.objectives.map((o) => [o.id, "pass"]));
    for (const objective of lab.objectives) await repairLab(lab.provider, objective.id, fetcher);
    expect((await assessLab(lab, fetcher)).complete).toBe(true);
    for (const objective of lab.objectives) expect((await inspectLab(lab.provider, objective.inspect, fetcher)).status).toBe(200);
    if (process.env.FLOCI_CONSOLES) {
      const endpoint = process.env[`FLOCI_CONSOLE_${lab.provider.toUpperCase()}_URL`];
      // The upstream console's networking list is VNets, not NSGs; OCI lists
      // tenancy buckets, while the guided exercise uses a child compartment.
      const path = lab.provider === "oci" ? "/storage/resources/basyrix-lab-bucket" : lab.provider === "azure" ? "/database/resources" : "/storage/resources";
      const response = await fetch(`${endpoint}/api/clouds/${lab.provider}/services${path}`);
      const body = await response.text();
      expect(response.status, body).toBe(200);
      expect(body).toContain(lab.provider === "azure" ? "basyrix-lab-sql" : "basyrix-lab-bucket");
      const storage = `${endpoint}/api/clouds/${lab.provider}/services/storage/resources`;
      const values = lab.provider === "azure" ? {containerName: "console-created"} : {bucketName: "console-created"};
      const created = await fetch(storage, {method: "POST", headers: {"content-type": "application/json"}, body: JSON.stringify(values)});
      const resource = await created.json() as {id: string};
      expect(created.status, JSON.stringify(resource)).toBe(201);
      expect(await (await fetch(storage)).text()).toContain("console-created");
      expect((await fetch(storage+"/"+encodeURIComponent(resource.id), {method: "DELETE"})).ok).toBe(true);
    }
    await seedPlayground(lab.provider, fetcher);
    const plan = validatePlan(lab.provider, PLAYGROUND_RECIPES[lab.provider]);
    for (const request of plan.requests) {
      const result = await runCloudRequest(lab.provider, request, fetcher);
      expect(result, JSON.stringify({ request, result })).toMatchObject({ passed: true });
    }
  }, 120_000);
});
