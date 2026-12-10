/**
 * Attack trees in PostgreSQL (design document 6.2, 6.4) and their projection into Neo4j:
 *   (:Product)-[:HAS_TREE]->(:AttackTree)-[:ROOT]->(:AttackNode)-[:CHILD {ord}]->(:AttackNode)
 *   (:AttackNode)-[:EXPLOITS]->(:CVE)       (:AttackNode)-[:USES]->(:Technique)
 * PostgreSQL is the source of truth; the graph copy is rebuilt from it by every full sync
 * and refreshed after each save. Server-only.
 */
import type { SupabaseClient } from "@supabase/supabase-js";
import { countNodes, feasibility, flatten, type AttackTree } from "@/lib/attack-tree";
import type { Statement } from "@/lib/neo4j.server";

type Admin = SupabaseClient;

export type TreeRow = {
  id: string;
  product_id: string;
  name: string;
  description: string | null;
  version: number;
  tree: AttackTree["root"];
  nodes: number;
  feasibility: string | null;
  updated_by: string;
  updated_at: string;
};

export const rowToTree = (r: TreeRow): AttackTree => ({
  id: r.id,
  productId: r.product_id,
  name: r.name,
  description: r.description,
  version: r.version,
  updatedAt: r.updated_at,
  updatedBy: r.updated_by,
  root: r.tree,
});

export async function readTrees(admin: Admin): Promise<AttackTree[]> {
  const { data, error } = await admin
    .from("attack_trees")
    .select("*")
    .order("updated_at", { ascending: false })
    .limit(1000);
  if (error) throw new Error(error.message);
  return ((data ?? []) as TreeRow[]).map(rowToTree);
}

/** Cypher that replaces one tree's graph copy. */
export function treeStatements(t: AttackTree): Statement[] {
  const flat = flatten(t.root);
  const p = { id: t.id, rootId: t.root.id };
  const props = {
    name: t.name,
    description: t.description,
    productId: t.productId,
    version: t.version,
    updatedAt: t.updatedAt,
    updatedBy: t.updatedBy,
    nodes: countNodes(t.root),
    feasibility: feasibility(t.root),
  };
  return [
    { statement: "MATCH (n:AttackNode {treeId: $id}) DETACH DELETE n", parameters: p },
    {
      statement: `MERGE (t:AttackTree {id: $id}) SET t = $props, t.id = $id
        WITH t OPTIONAL MATCH (old:Product)-[h:HAS_TREE]->(t) DELETE h
        WITH t MERGE (p:Product {id: $props.productId}) MERGE (p)-[:HAS_TREE]->(t)`,
      parameters: { ...p, props },
    },
    {
      statement: `UNWIND $nodes AS n
        CREATE (x:AttackNode)
        SET x = n { .id, .label, .kind, .feasibility, .potential, .cve, .technique, .threat, .note },
            x.treeId = $id`,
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
      statement: `MATCH (t:AttackTree {id: $id}) MATCH (r:AttackNode {treeId: $id, id: $rootId})
        CREATE (t)-[:ROOT]->(r)`,
      parameters: p,
    },
    {
      statement: `MATCH (x:AttackNode {treeId: $id}) WHERE x.cve IS NOT NULL
        MERGE (v:CVE {id: x.cve}) MERGE (x)-[:EXPLOITS]->(v)`,
      parameters: p,
    },
    {
      statement: `MATCH (x:AttackNode {treeId: $id}) WHERE x.technique IS NOT NULL
        MERGE (te:Technique {id: x.technique}) MERGE (x)-[:USES]->(te)`,
      parameters: p,
    },
  ];
}

/** Remove graph copies of trees that no longer exist in PostgreSQL. */
export function pruneTreesStatement(keep: readonly string[]): Statement {
  return {
    statement: `MATCH (t:AttackTree) WHERE NOT t.id IN $keep
      OPTIONAL MATCH (n:AttackNode {treeId: t.id})
      DETACH DELETE n, t`,
    parameters: { keep: [...keep] },
  };
}

export const deleteTreeStatements = (id: string): Statement[] => [
  { statement: "MATCH (n:AttackNode {treeId: $id}) DETACH DELETE n", parameters: { id } },
  { statement: "MATCH (t:AttackTree {id: $id}) DETACH DELETE t", parameters: { id } },
];

/**
 * Refresh one tree's graph copy after a save. The tree is already stored in PostgreSQL, so
 * a Neo4j failure only delays the copy until the next full sync; it is reported, not thrown.
 */
export async function projectTree(t: AttackTree): Promise<string | null> {
  const { cypher, isNeo4jConfigured } = await import("@/lib/neo4j.server");
  if (!isNeo4jConfigured()) return null;
  try {
    await cypher(treeStatements(t));
    return null;
  } catch (e) {
    console.error("[attack-tree] graph copy not updated:", e);
    return e instanceof Error ? e.message : String(e);
  }
}
