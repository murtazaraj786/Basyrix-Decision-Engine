// Fetches real ATT&CK-to-D3FEND inferred relationships from MITRE's own D3FEND API
// (the same data backing https://d3fend.mitre.org/offensive-technique/attack/<id>/) for one
// technique ID, dedupes to distinct D3FEND techniques, and prints them for a human to review
// and fold into a recommendation pack's d3fend_mappings -- this does not write YAML directly
// because practical_action/tooling are Basyrix's own authored SOC translation layer, not
// something D3FEND's API provides.
//
// Usage: npx tsx scripts/fetch-d3fend-mapping.ts T1078

interface SparqlBinding {
  def_tech_id?: { value: string };
  def_tech_label?: { value: string };
  def_tactic_label?: { value: string };
}

interface OffToDef {
  results: { bindings: SparqlBinding[] };
}

async function main() {
  const techniqueId = process.argv[2];
  if (!techniqueId) {
    console.error("Usage: npx tsx scripts/fetch-d3fend-mapping.ts <ATT&CK technique id, e.g. T1078>");
    process.exit(1);
  }

  const url = `https://d3fend.mitre.org/api/offensive-technique/attack/${techniqueId}.json`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Failed to fetch ${url}: ${res.status} ${res.statusText}`);
  const data = (await res.json()) as { off_to_def: OffToDef };

  const seen = new Map<string, { id: string; name: string; tactics: Set<string> }>();
  for (const binding of data.off_to_def.results.bindings) {
    const id = binding.def_tech_id?.value;
    const name = binding.def_tech_label?.value;
    const tactic = binding.def_tactic_label?.value;
    if (!id || !name) continue;
    const entry = seen.get(id) ?? { id, name, tactics: new Set<string>() };
    if (tactic) entry.tactics.add(tactic);
    seen.set(id, entry);
  }

  console.log(`${seen.size} distinct D3FEND techniques mapped from ATT&CK ${techniqueId}:\n`);
  for (const { id, name, tactics } of seen.values()) {
    console.log(`  ${id}  ${name}  [${Array.from(tactics).join(", ")}]`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
