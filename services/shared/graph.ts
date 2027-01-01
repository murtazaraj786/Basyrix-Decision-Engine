/**
 * Context graph: what happened, as nodes and edges, kept in each service's own D1 with one shared shape so the
 * services' graphs can be unioned later (for export and for training our own models).
 *
 * The graph holds structure and ids, not content. A node says "a run with exit code 3 happened in this
 * session"; the run's output stays in the source table and is joined by `ref`. That keeps secrets and customer
 * text out of the graph by default, so callers pass only ids, paths, codes and short labels in `props`.
 *
 * Every row carries `tenant_id`, so a workspace can be excluded from an export, and a `scope` (a session id, an
 * incident id) so everything a source object produced is erased with it: deleting a session removes its graph.
 * Never put Shield Family or guardian data here; the graph is for the workspace products only.
 */
export const GRAPH_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS graph_nodes (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL, ref TEXT NOT NULL, scope TEXT NOT NULL, props TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS graph_edges (src TEXT NOT NULL, rel TEXT NOT NULL, dst TEXT NOT NULL, tenant_id TEXT NOT NULL, scope TEXT NOT NULL, props TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (src, rel, dst))`,
  `CREATE INDEX IF NOT EXISTS graph_nodes_tenant ON graph_nodes (tenant_id, kind)`,
  `CREATE INDEX IF NOT EXISTS graph_nodes_scope ON graph_nodes (tenant_id, scope)`,
  `CREATE INDEX IF NOT EXISTS graph_edges_scope ON graph_edges (tenant_id, scope)`,
  `CREATE INDEX IF NOT EXISTS graph_edges_dst ON graph_edges (dst, rel)`,
];

export type Props = Record<string, string | number | boolean | null>;
export interface GraphNode {
  kind: string;
  /** The id of the thing in its own table (a session id, a repository name, a file path). */
  ref: string;
  props?: Props;
  /** A repository or a file is used by many sessions, so it belongs to the workspace and outlives any one of them. */
  shared?: boolean;
}
export interface GraphEdge {
  from: GraphNode;
  rel: string;
  to: GraphNode;
  props?: Props;
}

const MAX_PROP = 300;
/** Keeps a prop small and flat. Long text belongs in the source table, not the graph. */
function clean(props: Props | undefined): string {
  const out: Props = {};
  for (const [k, v] of Object.entries(props ?? {})) out[k] = typeof v === "string" ? v.slice(0, MAX_PROP) : v;
  return JSON.stringify(out);
}
/** Stable across services: the same repository or file is the same node for one workspace. */
export const nodeId = (tenant: string, n: Pick<GraphNode, "kind" | "ref">) => `${n.kind}:${tenant}:${n.ref}`;

/** Adds nodes and edges in one batch. Re-recording the same thing updates the node and leaves the edge alone. */
export async function link(db: D1Database, tenant: string, scope: string, edges: GraphEdge[], alone: GraphNode[] = []): Promise<void> {
  const at = new Date().toISOString();
  const nodes = new Map<string, GraphNode>();
  for (const n of alone) nodes.set(nodeId(tenant, n), n);
  for (const e of edges) {
    nodes.set(nodeId(tenant, e.from), e.from);
    nodes.set(nodeId(tenant, e.to), e.to);
  }
  const statements = [
    ...[...nodes].map(([id, n]) =>
      db
        .prepare("INSERT INTO graph_nodes (id, tenant_id, kind, ref, scope, props, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET props = excluded.props")
        .bind(id, tenant, n.kind, n.ref.slice(0, 500), n.shared ? "" : scope, clean(n.props), at)
    ),
    ...edges.map((e) =>
      db
        .prepare("INSERT OR IGNORE INTO graph_edges (src, rel, dst, tenant_id, scope, props, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(nodeId(tenant, e.from), e.rel, nodeId(tenant, e.to), tenant, scope, clean(e.props), at)
    ),
  ];
  if (statements.length) await db.batch(statements);
}

/** Everything a workspace has in the graph, for when the workspace is erased or excluded. */
export const forgetTenantStatements = (db: D1Database, tenant: string) => [
  db.prepare("DELETE FROM graph_edges WHERE tenant_id = ?").bind(tenant),
  db.prepare("DELETE FROM graph_nodes WHERE tenant_id = ?").bind(tenant),
];

/** Statements that erase what one source object (a session, an incident) put in the graph. For a batch with its own delete. */
export const forgetStatements = (db: D1Database, tenant: string, scope: string) => [
  db.prepare("DELETE FROM graph_edges WHERE tenant_id = ? AND scope = ?").bind(tenant, scope),
  db.prepare("DELETE FROM graph_nodes WHERE tenant_id = ? AND scope = ?").bind(tenant, scope),
];

export async function graphOf(db: D1Database, tenant: string, scope: string) {
  const [nodes, edges] = await Promise.all([
    // The scope's own nodes, plus the shared ones (a repository, a file, a person) that its edges point at.
    db
      .prepare(
        `SELECT id, kind, ref, props FROM graph_nodes WHERE tenant_id = ? AND (scope = ? OR id IN (SELECT src FROM graph_edges WHERE tenant_id = ? AND scope = ?) OR id IN (SELECT dst FROM graph_edges WHERE tenant_id = ? AND scope = ?)) ORDER BY id`
      )
      .bind(tenant, scope, tenant, scope, tenant, scope)
      .all<{ id: string; kind: string; ref: string; props: string }>(),
    db.prepare("SELECT src, rel, dst, props FROM graph_edges WHERE tenant_id = ? AND scope = ? ORDER BY src, rel, dst").bind(tenant, scope).all<{ src: string; rel: string; dst: string; props: string }>(),
  ]);
  return {
    nodes: nodes.results.map((n) => ({ ...n, props: JSON.parse(n.props) as Props })),
    edges: edges.results.map((e) => ({ ...e, props: JSON.parse(e.props) as Props })),
  };
}
