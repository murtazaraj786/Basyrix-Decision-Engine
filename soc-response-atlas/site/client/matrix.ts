import MiniSearch from "minisearch";

interface Entry { technique_id: string; name: string; tactics: string[]; keywords: string[] }

const input = document.getElementById("matrix-search") as HTMLInputElement | null;
const count = document.getElementById("matrix-search-count");
const tiles = Array.from(document.querySelectorAll<HTMLElement>("[data-technique-id]"));

if (input && count) {
  fetch("/api/search-index.json")
    .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
    .then((entries: Entry[]) => {
      const index = new MiniSearch<Entry>({
        idField: "technique_id",
        fields: ["technique_id", "name", "tactics", "keywords"],
        storeFields: ["technique_id"],
        searchOptions: { prefix: true, boost: { technique_id: 3, name: 2 } },
        extractField: (e, f) => {
          const v = (e as unknown as Record<string, unknown>)[f];
          return Array.isArray(v) ? v.join(" ") : (v as string);
        },
      });
      index.addAll(entries);
      input.addEventListener("input", () => {
        const q = input.value.trim();
        if (!q) { tiles.forEach((t) => (t.hidden = false)); count.textContent = ""; return; }
        const hits = new Set(index.search(q).map((r) => String(r.id)));
        let shown = 0;
        for (const t of tiles) { const m = hits.has(t.dataset.techniqueId!); t.hidden = !m; if (m) shown++; }
        count.textContent = `${shown} matching technique${shown === 1 ? "" : "s"}`;
      });
    })
    .catch(() => { count.textContent = "Search is unavailable right now."; });
}
