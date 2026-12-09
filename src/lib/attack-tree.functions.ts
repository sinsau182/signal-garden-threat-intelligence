import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { ATTACK_TREE_EDITOR_ROLES } from "@/lib/auth/roles";
import {
  countNodes,
  feasibility,
  flatten,
  treeSchema,
  unflatten,
  type AttackTree,
  type Feasibility,
  type FlatNode,
} from "@/lib/attack-tree";
import { products } from "@/lib/data";

// Attack trees live in Neo4j:
//   (:Product)-[:HAS_TREE]->(:AttackTree)-[:ROOT]->(:AttackNode)-[:CHILD {ord}]->(:AttackNode)
//   (:AttackNode)-[:EXPLOITS]->(:Vulnerability {id: CVE})
//   (:AttackNode)-[:USES]->(:Technique {id: ATT&CK id})
// so cross-tree questions ("which trees rely on CVE-X?") are one graph query.

const neo = () => import("@/lib/neo4j.server");

let schemaReady: Promise<void> | null = null;
/** Constraints and indexes, once per server instance. Schema changes need their own transaction. */
function ensureSchema() {
  schemaReady ??= neo()
    .then(({ cypher }) =>
      cypher([
        {
          statement:
            "CREATE CONSTRAINT attack_tree_id IF NOT EXISTS FOR (t:AttackTree) REQUIRE t.id IS UNIQUE",
        },
        {
          statement: "CREATE INDEX attack_node_tree IF NOT EXISTS FOR (n:AttackNode) ON (n.treeId)",
        },
        {
          statement:
            "CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.id IS UNIQUE",
        },
        {
          statement:
            "CREATE CONSTRAINT technique_id IF NOT EXISTS FOR (t:Technique) REQUIRE t.id IS UNIQUE",
        },
      ]),
    )
    .then(() => undefined)
    .catch((e: unknown) => {
      schemaReady = null;
      throw e;
    });
  return schemaReady;
}

export type TreeSummary = {
  id: string;
  productId: string;
  name: string;
  version: number;
  updatedAt: string | null;
  updatedBy: string | null;
  nodes: number;
  feasibility: Feasibility | null;
};

type Status<T> =
  { configured: false; error: string } | { configured: true; error: string | null; data: T };

const notConfigured = async <T>(): Promise<Status<T> | null> => {
  const { isNeo4jConfigured, Neo4jNotConfiguredError } = await neo();
  return isNeo4jConfigured()
    ? null
    : { configured: false, error: new Neo4jNotConfiguredError().message };
};

const productInput = z.object({ productId: z.string().trim().min(1).max(64).optional() });

/** Trees, optionally for one product, newest first. */
export const listAttackTrees = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof productInput>) => productInput.parse(input))
  .handler(async ({ data }): Promise<Status<TreeSummary[]>> => {
    const off = await notConfigured<TreeSummary[]>();
    if (off) return off;
    const { cypher, records } = await neo();
    try {
      await ensureSchema();
      const [r] = await cypher([
        {
          statement: `MATCH (t:AttackTree)
            WHERE $productId IS NULL OR t.productId = $productId
            RETURN t.id AS id, t.productId AS productId, t.name AS name, t.version AS version,
                   t.updatedAt AS updatedAt, t.updatedBy AS updatedBy, t.nodes AS nodes,
                   t.feasibility AS feasibility
            ORDER BY t.updatedAt DESC`,
          parameters: { productId: data.productId ?? null },
        },
      ]);
      return { configured: true, error: null, data: records<TreeSummary>(r) };
    } catch (e) {
      return { configured: true, error: e instanceof Error ? e.message : String(e), data: [] };
    }
  });

const idInput = z.object({ id: z.string().uuid() });

/** One tree with all its nodes. */
export const getAttackTree = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof idInput>) => idInput.parse(input))
  .handler(async ({ data }): Promise<AttackTree> => {
    const { cypher, records } = await neo();
    const [meta, nodes] = await cypher([
      {
        statement: `MATCH (t:AttackTree {id: $id})
          RETURN t.id AS id, t.productId AS productId, t.name AS name, t.description AS description,
                 t.version AS version, t.updatedAt AS updatedAt, t.updatedBy AS updatedBy`,
        parameters: { id: data.id },
      },
      {
        statement: `MATCH (n:AttackNode {treeId: $id})
          OPTIONAL MATCH (p:AttackNode {treeId: $id})-[r:CHILD]->(n)
          RETURN n.id AS id, n.label AS label, n.kind AS kind, n.feasibility AS feasibility,
                 n.potential AS potential, n.cve AS cve, n.technique AS technique, n.threat AS threat,
                 n.note AS note, p.id AS parentId, coalesce(r.ord, 0) AS ord`,
        parameters: { id: data.id },
      },
    ]);
    const t = records<Omit<AttackTree, "root">>(meta)[0];
    if (!t) throw new Error("Attack tree not found");
    const root = unflatten(records<FlatNode>(nodes));
    if (!root) throw new Error("Attack tree has no root node");
    return { ...t, root };
  });

/**
 * Create or replace a tree. Rejected when someone else saved a newer version since it was
 * loaded (`version` is the version the editor started from).
 */
export const saveAttackTree = createServerFn({ method: "POST" })
  .middleware([requireRole(ATTACK_TREE_EDITOR_ROLES)])
  .validator((input: z.input<typeof treeSchema>) => treeSchema.parse(input))
  .handler(async ({ data, context }): Promise<{ id: string; version: number }> => {
    if (!products.some((p) => p.id === data.productId))
      throw new Error(`Unknown product ${data.productId}`);
    const { cypher, records } = await neo();
    await ensureSchema();
    const [current] = await cypher([
      {
        statement: "MATCH (t:AttackTree {id: $id}) RETURN t.version AS version",
        parameters: { id: data.id },
      },
    ]);
    const stored = records<{ version: number }>(current)[0]?.version ?? 0;
    if (stored !== data.version)
      throw new Error(
        `This tree was changed by someone else (version ${stored}, you edited ${data.version}). Reload it and reapply your changes.`,
      );

    const flat = flatten(data.root);
    const next = stored + 1;
    const props = {
      name: data.name,
      description: data.description,
      productId: data.productId,
      version: next,
      updatedAt: new Date().toISOString(),
      updatedBy: context.user.email ?? context.user.id,
      nodes: countNodes(data.root),
      feasibility: feasibility(data.root),
    };
    const p = { id: data.id, rootId: data.root.id };
    await cypher([
      {
        statement: `MERGE (t:AttackTree {id: $id}) SET t += $props
          MERGE (p:Product {id: $props.productId})
          MERGE (p)-[:HAS_TREE]->(t)`,
        parameters: { ...p, props },
      },
      { statement: "MATCH (n:AttackNode {treeId: $id}) DETACH DELETE n", parameters: p },
      {
        statement: `UNWIND $nodes AS n
          CREATE (x:AttackNode)
          SET x = n { .id, .label, .kind, .feasibility, .potential, .cve, .technique, .threat, .note }, x.treeId = $id`,
        parameters: { ...p, nodes: flat },
      },
      {
        statement: `UNWIND $nodes AS n
          WITH n WHERE n.parentId IS NOT NULL
          MATCH (parent:AttackNode {treeId: $id, id: n.parentId}), (child:AttackNode {treeId: $id, id: n.id})
          CREATE (parent)-[:CHILD {ord: n.ord}]->(child)`,
        parameters: { ...p, nodes: flat },
      },
      {
        statement: `MATCH (t:AttackTree {id: $id}) OPTIONAL MATCH (t)-[old:ROOT]->() DELETE old
          WITH t MATCH (r:AttackNode {treeId: $id, id: $rootId}) CREATE (t)-[:ROOT]->(r)`,
        parameters: p,
      },
      {
        statement: `MATCH (x:AttackNode {treeId: $id}) WHERE x.cve IS NOT NULL
          MERGE (v:Vulnerability {id: x.cve}) MERGE (x)-[:EXPLOITS]->(v)`,
        parameters: p,
      },
      {
        statement: `MATCH (x:AttackNode {treeId: $id}) WHERE x.technique IS NOT NULL
          MERGE (te:Technique {id: x.technique}) MERGE (x)-[:USES]->(te)`,
        parameters: p,
      },
    ]);
    return { id: data.id, version: next };
  });

export const deleteAttackTree = createServerFn({ method: "POST" })
  .middleware([requireRole(ATTACK_TREE_EDITOR_ROLES)])
  .validator((input: z.input<typeof idInput>) => idInput.parse(input))
  .handler(async ({ data }) => {
    const { cypher } = await neo();
    await cypher([
      { statement: "MATCH (n:AttackNode {treeId: $id}) DETACH DELETE n", parameters: data },
      { statement: "MATCH (t:AttackTree {id: $id}) DETACH DELETE t", parameters: data },
    ]);
    return { deleted: data.id };
  });

const cveInput = z.object({ cve: z.string().regex(/^CVE-\d{4}-\d{4,}$/i) });

/** Trees with a step that exploits one CVE: what a new KEV entry puts at risk. */
export const treesForCve = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof cveInput>) => cveInput.parse(input))
  .handler(
    async ({
      data,
    }): Promise<Status<{ id: string; name: string; productId: string; step: string }[]>> => {
      const off =
        await notConfigured<{ id: string; name: string; productId: string; step: string }[]>();
      if (off) return off;
      const { cypher, records } = await neo();
      const [r] = await cypher([
        {
          statement: `MATCH (x:AttackNode)-[:EXPLOITS]->(:Vulnerability {id: $cve})
          MATCH (t:AttackTree {id: x.treeId})
          RETURN t.id AS id, t.name AS name, t.productId AS productId, x.label AS step`,
          parameters: { cve: data.cve.toUpperCase() },
        },
      ]);
      return { configured: true, error: null, data: records(r) };
    },
  );
