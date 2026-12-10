import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { SBOM_EDITOR_ROLES } from "@/lib/auth/roles";
import { ATTACK_EXPOSURE_QUERY, attackExposure, type ExposureGraph } from "@/lib/attack-exposure";
import {
  collapseFirmware,
  displayName,
  growNeighbourhood,
  MAX_DEPTH,
  neighboursQuery,
  OVERVIEW_QUERIES,
  RELATIONSHIP_LABELS,
  searchQuery,
  startNeighbourhood,
  viewKey,
  type NodeLabel,
  type Props,
  type RelationshipLabel,
  type ViewEdge,
  type ViewNode,
} from "@/lib/threat-graph";

// Relationship graph reads (design document 6.1). The graph lives in Neo4j and is rebuilt
// from the database after each feed run (threat-graph.server.ts); these functions only
// read it, except `rebuildThreatGraph`, which an SBOM editor can run on demand.

const neo = () => import("@/lib/neo4j.server");

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** A query row of `label, id, properties` as a drawable node. */
function rowNode(row: unknown[]): ViewNode | null {
  const [label, id, raw] = row as [string | null, string, Props];
  if (!label || !(RELATIONSHIP_LABELS as readonly string[]).includes(label)) return null;
  const { syncId: _sync, ...props } = raw ?? {};
  const l = label as NodeLabel;
  return { key: viewKey(l, id), label: l, id, name: displayName(l, id, props), props };
}

export type GraphOverview = {
  configured: boolean;
  error: string | null;
  syncedAt: string | null;
  nodes: number | null;
  rels: number | null;
  counts: Partial<Record<RelationshipLabel, number>>;
  seeds: ViewNode[];
};

/** Legend counts, suggested starting points and when the graph was last synced. */
export const getGraphOverview = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<GraphOverview> => {
    const empty = { syncedAt: null, nodes: null, rels: null, counts: {}, seeds: [] };
    const { cypher, isNeo4jConfigured, Neo4jNotConfiguredError } = await neo();
    if (!isNeo4jConfigured())
      return { configured: false, error: new Neo4jNotConfiguredError().message, ...empty };
    try {
      const [status, counts, seeds] = await cypher([
        { statement: "MATCH (s:GraphSync {id: 'threat'}) RETURN s.syncedAt, s.nodes, s.rels" },
        OVERVIEW_QUERIES.counts,
        OVERVIEW_QUERIES.seeds,
      ]);
      const s = status?.rows[0] as [string | null, number | null, number | null] | undefined;
      return {
        configured: true,
        error: null,
        syncedAt: s?.[0] ?? null,
        nodes: s?.[1] ?? null,
        rels: s?.[2] ?? null,
        counts: Object.fromEntries(
          (counts?.rows ?? []).map((r) => [String(r[0]), Number(r[1])]),
        ) as GraphOverview["counts"],
        seeds: (seeds?.rows ?? []).map(rowNode).filter((n): n is ViewNode => !!n),
      };
    } catch (e) {
      return { configured: true, error: errText(e), ...empty };
    }
  });

const graphInput = z.object({
  label: z.enum(RELATIONSHIP_LABELS),
  id: z.string().trim().min(1).max(300),
  depth: z.number().int().min(1).max(MAX_DEPTH).default(3),
});

export type RelationshipGraph = {
  error: string | null;
  seed: ViewNode | null;
  nodes: ViewNode[];
  edges: ViewEdge[];
  /** Steps from the seed, per node key, for the layout. */
  depth: Record<string, number>;
  truncated: boolean;
};

/** Everything within `depth` steps of one node, grown a step at a time. */
export const getRelationshipGraph = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof graphInput>) => graphInput.parse(input))
  .handler(async ({ data }): Promise<RelationshipGraph> => {
    const empty = { seed: null, nodes: [], edges: [], depth: {}, truncated: false };
    const { cypher } = await neo();
    try {
      const [found] = await cypher([
        {
          statement:
            "MATCH (n {id: $id}) WHERE $label IN labels(n) RETURN $label, n.id, properties(n)",
          parameters: { id: data.id, label: data.label },
        },
      ]);
      const seed = found?.rows[0] ? rowNode(found.rows[0]) : null;
      if (!seed) return { error: `${data.id} is not in the graph`, ...empty };
      const hood = startNeighbourhood(seed);
      let frontier: ViewNode[] = [seed];
      // Firmware adds no depth, so allow a few extra rounds to walk through it.
      for (let round = 0; frontier.length > 0 && round < data.depth * 2 + 1; round++) {
        const [res] = await cypher([neighboursQuery(frontier)]);
        frontier = growNeighbourhood(hood, res?.rows ?? [], data.depth);
      }
      const view = collapseFirmware({
        nodes: [...hood.nodes.values()],
        edges: [...hood.edges.values()],
      });
      return {
        error: null,
        seed,
        nodes: view.nodes,
        edges: view.edges,
        depth: Object.fromEntries(view.nodes.map((n) => [n.key, hood.depth.get(n.key) ?? 0])),
        truncated: hood.truncated,
      };
    } catch (e) {
      return { error: errText(e), ...empty };
    }
  });

const searchInput = z.object({ q: z.string().trim().min(2).max(100) });

/** Products, CVEs, components, suppliers, actors, techniques and regulations by text. */
export const searchGraph = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof searchInput>) => searchInput.parse(input))
  .handler(async ({ data }): Promise<{ error: string | null; results: ViewNode[] }> => {
    const { cypher } = await neo();
    try {
      const [res] = await cypher([searchQuery(data.q)]);
      return {
        error: null,
        results: (res?.rows ?? []).map(rowNode).filter((n): n is ViewNode => !!n),
      };
    } catch (e) {
      return { error: errText(e), results: [] };
    }
  });

const exposureInput = z.object({ limit: z.number().int().min(1).max(1000).default(25) });

/** ATT&CK exposure: products -> CVEs -> actors exploiting them -> techniques -> tactics. */
export const getAttackExposure = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof exposureInput>) => exposureInput.parse(input))
  .handler(
    async ({
      data,
    }): Promise<{ configured: boolean; error: string | null; graph: ExposureGraph | null }> => {
      const { cypher, isNeo4jConfigured, Neo4jNotConfiguredError } = await neo();
      if (!isNeo4jConfigured())
        return { configured: false, error: new Neo4jNotConfiguredError().message, graph: null };
      try {
        const [res] = await cypher([{ statement: ATTACK_EXPOSURE_QUERY }]);
        return {
          configured: true,
          error: null,
          graph: attackExposure(res?.rows ?? [], data.limit),
        };
      } catch (e) {
        return { configured: true, error: errText(e), graph: null };
      }
    },
  );

/** Rebuild the graph from the database now instead of waiting for the next feed run. */
export const rebuildThreatGraph = createServerFn({ method: "POST" })
  .middleware([requireRole(SBOM_EDITOR_ROLES)])
  .handler(async () => {
    const admin = (await import("@/integrations/supabase/client.server")).supabaseAdmin;
    const { syncThreatGraph } = await import("@/lib/threat-graph.server");
    return syncThreatGraph(admin);
  });
