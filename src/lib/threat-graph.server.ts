/**
 * Graph projector (design document 6.4): the graph store is a derived copy that can be
 * rebuilt completely from PostgreSQL at any time. One sync reads SBOM matches, CVE intel,
 * stored feed items, attack trees and attack-path decisions from PostgreSQL plus the
 * topology configuration, and writes them to Neo4j (model in threat-graph.ts). Server-only.
 *
 * Each sync is one Neo4j transaction. Model nodes and relationships are MERGEd and stamped
 * with a sync id; relationships from earlier syncs are deleted, and so are earlier-sync
 * nodes left with no relationship. Attack trees and attack paths are then replaced from
 * PostgreSQL. Items from feeds that are switched off are left out.
 */
import type { SupabaseClient } from "@supabase/supabase-js";
import { readProducts } from "@/lib/products.server";
import { applyAssessments, REQUIREMENTS, summarise, type Assessment } from "@/lib/compliance";
import { feeds, resolveFeedStates } from "@/lib/feed-registry";
import { cypher, isNeo4jConfigured, type Statement } from "@/lib/neo4j.server";
import { ratePath } from "@/lib/attack-path";
import { topology } from "@/lib/topology";
import {
  buildThreatGraph,
  graphStats,
  NODE_LABELS,
  type CveRow,
  type GraphPayload,
  type IntelRow,
  type MatchRow,
  type RegulationRow,
  type SbomRow,
} from "@/lib/threat-graph";

type Admin = SupabaseClient;

/** Rows per UNWIND statement. */
const UNWIND_CHUNK = 1000;
/** A full sync may take longer than an interactive query. */
const SYNC_TIMEOUT_MS = 120_000;

async function readAll<T>(
  page: (
    from: number,
    to: number,
  ) => PromiseLike<{ data: unknown; error: { message: string } | null }>,
): Promise<T[]> {
  const out: T[] = [];
  for (;;) {
    const { data, error } = await page(out.length, out.length + 999);
    if (error) throw new Error(error.message);
    const rows = (data ?? []) as T[];
    out.push(...rows);
    if (rows.length < 1000) return out;
  }
}

/** Everything the graph is built from, read from the database. */
export async function readGraphInput(admin: Admin) {
  const sbomRows = await readAll<{ id: string; product_id: string; release: string }>((from, to) =>
    admin
      .from("sboms")
      .select("id, product_id, release")
      .order("uploaded_at", { ascending: false })
      .range(from, to),
  );
  const seen = new Set<string>();
  const sboms: SbomRow[] = sbomRows.map((s) => {
    const latest = !seen.has(s.product_id);
    seen.add(s.product_id);
    return { ...s, latest };
  });

  const matches = await readAll<MatchRow>((from, to) =>
    admin
      .from("sbom_matches")
      .select(
        "sbom_id, advisory_id, cve, fixed, cvss, severity, summary, matched_at, component:sbom_components(name, version, purl, supplier)",
      )
      .order("id")
      .range(from, to),
  );

  const active = resolveFeedStates(feeds, process.env["VSOC_FEEDS_DISABLE"])
    .filter((s) => s.active)
    .map((s) => s.id);
  const intel =
    active.length === 0
      ? []
      : await readAll<IntelRow>((from, to) =>
          admin
            .from("intel_items")
            .select("source_id, item_id, kind, title, url, published_at, cves, severity, data")
            .in("source_id", active)
            .order("source_id")
            .order("item_id")
            .range(from, to),
        );

  // CVEs in SBOMs, and CVEs threat actors are documented exploiting.
  const cveIds = [
    ...new Set([
      ...matches.map((m) => m.cve).filter((c): c is string => !!c),
      ...intel.filter((i) => i.kind === "actor").flatMap((i) => i.cves),
    ]),
  ];
  const cves: CveRow[] = [];
  for (let i = 0; i < cveIds.length; i += 200) {
    const { data, error } = await admin
      .from("cves")
      .select("id, title, cvss, epss, kev, ransomware")
      .in("id", cveIds.slice(i, i + 200));
    if (error) throw new Error(error.message);
    cves.push(...((data ?? []) as CveRow[]));
  }

  // Compliance status per regulation: catalog defaults with stored assessments applied.
  const { data: assessed, error: assessError } = await admin
    .from("compliance_assessments")
    .select("requirement_id, status, note, updated_by, updated_at");
  if (assessError) throw new Error(assessError.message);
  const regulations: RegulationRow[] = summarise(
    applyAssessments(REQUIREMENTS, (assessed ?? []) as Assessment[]),
  ).standards.map((r) => ({
    id: r.id,
    name: r.name,
    short: r.short,
    ref: r.ref,
    met: r.met,
    open: r.open,
    notMet: r["not-met"],
    coverage: r.coverage,
  }));

  return {
    products: (await readProducts(admin)).map((p) => ({ id: p.id, name: p.name, type: p.type })),
    sboms,
    matches,
    cves,
    intel,
    topology,
    regulations,
  };
}

const chunks = <T>(list: readonly T[], size: number) =>
  Array.from({ length: Math.ceil(list.length / size) }, (_, i) =>
    list.slice(i * size, i * size + size),
  );

/** Cypher for one full sync. Labels and types come from fixed lists, never from data. */
export function syncStatements(g: GraphPayload, syncId: string, syncedAt: string): Statement[] {
  const out: Statement[] = [];
  for (const label of NODE_LABELS) {
    const rows = g.nodes
      .filter((n) => n.label === label)
      .map((n) => ({ id: n.id, props: n.props }));
    for (const part of chunks(rows, UNWIND_CHUNK))
      out.push({
        statement: `UNWIND $rows AS r MERGE (n:${label} {id: r.id}) SET n += r.props, n.syncId = $sync`,
        parameters: { rows: part, sync: syncId },
      });
  }
  const groups = new Map<string, GraphPayload["rels"]>();
  for (const r of g.rels) {
    const k = `${r.type}|${r.from.label}|${r.to.label}`;
    groups.set(k, [...(groups.get(k) ?? []), r]);
  }
  for (const [k, list] of groups) {
    const [type, from, to] = k.split("|");
    const rows = list.map((r) => ({ from: r.from.id, to: r.to.id, props: r.props }));
    for (const part of chunks(rows, UNWIND_CHUNK))
      out.push({
        statement: `UNWIND $rows AS r
          MATCH (a:${from} {id: r.from}) MATCH (b:${to} {id: r.to})
          MERGE (a)-[x:${type}]->(b) SET x += r.props, x.syncId = $sync`,
        parameters: { rows: part, sync: syncId },
      });
  }
  out.push(
    {
      statement: "MATCH ()-[x]->() WHERE x.syncId IS NOT NULL AND x.syncId <> $sync DELETE x",
      parameters: { sync: syncId },
    },
    {
      statement:
        "MATCH (n) WHERE n.syncId IS NOT NULL AND n.syncId <> $sync AND NOT (n)--() DELETE n",
      parameters: { sync: syncId },
    },
    {
      statement: `MERGE (s:GraphSync {id: 'threat'})
        SET s.syncId = $sync, s.syncedAt = $at, s.nodes = $nodes, s.rels = $rels`,
      parameters: { sync: syncId, at: syncedAt, nodes: g.nodes.length, rels: g.rels.length },
    },
  );
  return out;
}

/** Labels of earlier graph versions, before the model followed the design document. */
const LEGACY_CONSTRAINTS = [
  "vulnerability_id",
  "actor_id",
  "exploit_id",
  "advisory_id",
  "event_id",
];

let schemaReady: Promise<void> | null = null;
/** Unique ids per label and lookup indexes, once per server instance. */
export function ensureGraphSchema() {
  schemaReady ??= cypher([
    ...LEGACY_CONSTRAINTS.map((name) => ({ statement: `DROP CONSTRAINT ${name} IF EXISTS` })),
    ...[...NODE_LABELS, "AttackTree", "AttackPath"].map((label) => ({
      statement: `CREATE CONSTRAINT ${label.toLowerCase()}_id IF NOT EXISTS FOR (n:${label}) REQUIRE n.id IS UNIQUE`,
    })),
    { statement: "CREATE INDEX attack_node_tree IF NOT EXISTS FOR (n:AttackNode) ON (n.treeId)" },
    { statement: "CREATE INDEX path_step_path IF NOT EXISTS FOR (n:PathStep) ON (n.pathId)" },
  ])
    .then(() => undefined)
    .catch((e: unknown) => {
      schemaReady = null;
      throw e;
    });
  return schemaReady;
}

export type GraphSyncResult =
  | {
      ok: true;
      skipped?: undefined;
      syncedAt: string;
      ms: number;
      stats: ReturnType<typeof graphStats>;
      trees: number;
      paths: number;
    }
  | { ok: true; skipped: "not-configured" }
  | { ok: false; skipped?: undefined; error: string };

let running: Promise<GraphSyncResult> | null = null;

/** Rebuild the threat graph from the database. Concurrent calls share one run. */
export function syncThreatGraph(admin: Admin): Promise<GraphSyncResult> {
  if (!isNeo4jConfigured()) return Promise.resolve({ ok: true, skipped: "not-configured" });
  running ??= (async (): Promise<GraphSyncResult> => {
    const started = Date.now();
    try {
      const { readTrees, treeStatements, pruneTreesStatement } =
        await import("@/lib/attack-tree.server");
      const { readStoredPaths, pathStatements, prunePathsStatement } =
        await import("@/lib/attack-path.server");
      const [input, trees, paths] = await Promise.all([
        readGraphInput(admin),
        readTrees(admin),
        readStoredPaths(admin),
      ]);
      const graph = buildThreatGraph(input);
      await ensureGraphSchema();
      const syncedAt = new Date().toISOString();
      await cypher(
        [
          ...syncStatements(graph, crypto.randomUUID(), syncedAt),
          pruneTreesStatement(trees.map((t) => t.id)),
          ...trees.flatMap(treeStatements),
          prunePathsStatement(paths.map((p) => p.id)),
          ...(paths.length ? pathStatements(paths.map((p) => ratePath(p))) : []),
        ],
        SYNC_TIMEOUT_MS,
      );
      return {
        ok: true,
        syncedAt,
        ms: Date.now() - started,
        stats: graphStats(graph),
        trees: trees.length,
        paths: paths.length,
      };
    } catch (e) {
      console.error("[threat-graph] sync failed:", e);
      return { ok: false, error: e instanceof Error ? e.message : String(e) };
    } finally {
      running = null;
    }
  })();
  return running;
}

/**
 * Rebuild the graph so it includes a change just written to the database (an SBOM upload or
 * re-check). A run already under way may have read the database before the change, so it is
 * waited for and a new one started. Never throws: returns the error message, or null.
 */
export async function refreshThreatGraph(admin: Admin): Promise<string | null> {
  try {
    if (running) await running;
    const r = await syncThreatGraph(admin);
    return r.ok ? null : r.error;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}
