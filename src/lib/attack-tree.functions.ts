import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { ATTACK_TREE_EDITOR_ROLES } from "@/lib/auth/roles";
import {
  countNodes,
  feasibility,
  treeSchema,
  type AttackTree,
  type Feasibility,
} from "@/lib/attack-tree";

// Attack trees are TARA work products stored in PostgreSQL (design document 6.2). Neo4j
// holds a derived copy (6.4) that every full sync rebuilds and every save refreshes, so
// cross-tree questions ("which trees rely on CVE-X?") stay one graph query:
//   (:Product)-[:HAS_TREE]->(:AttackTree)-[:ROOT]->(:AttackNode)-[:CHILD {ord}]->(:AttackNode)
//   (:AttackNode)-[:EXPLOITS]->(:CVE)   (:AttackNode)-[:USES]->(:Technique)

const db = async () => (await import("@/integrations/supabase/client.server")).supabaseAdmin;
const neo = () => import("@/lib/neo4j.server");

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

export type TreeList = {
  trees: TreeSummary[];
  /** Whether the Neo4j copy exists; trees are saved either way. */
  graph: boolean;
};

const productInput = z.object({ productId: z.string().trim().min(1).max(64).optional() });

/** Trees, optionally for one product, newest first. */
export const listAttackTrees = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof productInput>) => productInput.parse(input))
  .handler(async ({ data }): Promise<TreeList> => {
    let q = (await db())
      .from("attack_trees" as never)
      .select("id, product_id, name, version, updated_at, updated_by, nodes, feasibility")
      .order("updated_at", { ascending: false })
      .limit(500);
    if (data.productId) q = q.eq("product_id", data.productId);
    const { data: rows, error } = await q;
    if (error) throw new Error(`Could not load attack trees: ${error.message}`);
    const { isNeo4jConfigured } = await neo();
    return {
      graph: isNeo4jConfigured(),
      trees: (
        rows as unknown as {
          id: string;
          product_id: string;
          name: string;
          version: number;
          updated_at: string;
          updated_by: string;
          nodes: number;
          feasibility: Feasibility | null;
        }[]
      ).map((r) => ({
        id: r.id,
        productId: r.product_id,
        name: r.name,
        version: r.version,
        updatedAt: r.updated_at,
        updatedBy: r.updated_by,
        nodes: r.nodes,
        feasibility: r.feasibility,
      })),
    };
  });

const idInput = z.object({ id: z.string().uuid() });

/** One tree with all its nodes. */
export const getAttackTree = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof idInput>) => idInput.parse(input))
  .handler(async ({ data }): Promise<AttackTree> => {
    const { data: row, error } = await (
      await db()
    )
      .from("attack_trees" as never)
      .select("*")
      .eq("id", data.id)
      .maybeSingle();
    if (error) throw new Error(error.message);
    if (!row) throw new Error("Attack tree not found");
    const { rowToTree } = await import("@/lib/attack-tree.server");
    return rowToTree(row as never);
  });

/**
 * Create or replace a tree. Rejected when someone else saved a newer version since it was
 * loaded (`version` is the version the editor started from).
 */
export const saveAttackTree = createServerFn({ method: "POST" })
  .middleware([requireRole(ATTACK_TREE_EDITOR_ROLES)])
  .validator((input: z.input<typeof treeSchema>) => treeSchema.parse(input))
  .handler(
    async ({
      data,
      context,
    }): Promise<{ id: string; version: number; graphError: string | null }> => {
      const admin = await db();
      const { productExists } = await import("@/lib/products.server");
      if (!(await productExists(admin, data.productId)))
        throw new Error(`Unknown product ${data.productId}`);
      const { data: current, error: readError } = await admin
        .from("attack_trees" as never)
        .select("version")
        .eq("id", data.id)
        .maybeSingle();
      if (readError) throw new Error(readError.message);
      const stored = (current as { version: number } | null)?.version ?? 0;
      if (stored !== data.version)
        throw new Error(
          `This tree was changed by someone else (version ${stored}, you edited ${data.version}). Reload it and reapply your changes.`,
        );

      const next = stored + 1;
      const row = {
        id: data.id,
        product_id: data.productId,
        name: data.name,
        description: data.description,
        version: next,
        tree: data.root,
        nodes: countNodes(data.root),
        feasibility: feasibility(data.root),
        updated_by: context.user.email ?? context.user.id,
        updated_at: new Date().toISOString(),
      };
      // Compare-and-set on the version, so two concurrent saves cannot both win.
      const write =
        stored === 0
          ? admin.from("attack_trees" as never).insert(row as never)
          : admin
              .from("attack_trees" as never)
              .update(row as never)
              .eq("id", data.id)
              .eq("version", stored);
      const { error } = await write;
      if (error)
        throw new Error(
          error.code === "23505"
            ? "This tree was created by someone else at the same time. Reload it."
            : error.message,
        );
      await audit(admin, context.user.id, "attack_tree.save", data.id, {
        product: data.productId,
        version: next,
        nodes: row.nodes,
        feasibility: row.feasibility,
      });

      const { projectTree, rowToTree } = await import("@/lib/attack-tree.server");
      const graphError = await projectTree(rowToTree(row));
      return { id: data.id, version: next, graphError };
    },
  );

export const deleteAttackTree = createServerFn({ method: "POST" })
  .middleware([requireRole(ATTACK_TREE_EDITOR_ROLES)])
  .validator((input: z.input<typeof idInput>) => idInput.parse(input))
  .handler(async ({ data, context }) => {
    const admin = await db();
    const { error } = await admin
      .from("attack_trees" as never)
      .delete()
      .eq("id", data.id);
    if (error) throw new Error(error.message);
    await audit(admin, context.user.id, "attack_tree.delete", data.id, {});
    const { cypher, isNeo4jConfigured } = await neo();
    if (isNeo4jConfigured()) {
      const { deleteTreeStatements } = await import("@/lib/attack-tree.server");
      // The next full sync removes the copy if this fails.
      await cypher(deleteTreeStatements(data.id)).catch((e: unknown) =>
        console.error("[attack-tree] graph copy not removed:", e),
      );
    }
    return { deleted: data.id };
  });

const cveInput = z.object({ cve: z.string().regex(/^CVE-\d{4}-\d{4,}$/i) });

export type TreeForCve = { id: string; name: string; productId: string; step: string };

/** Trees with a step that exploits one CVE: what a new KEV entry puts at risk (graph query). */
export const treesForCve = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof cveInput>) => cveInput.parse(input))
  .handler(async ({ data }): Promise<{ graph: boolean; trees: TreeForCve[] }> => {
    const { cypher, records, isNeo4jConfigured } = await neo();
    if (!isNeo4jConfigured()) return { graph: false, trees: [] };
    const [r] = await cypher([
      {
        statement: `MATCH (x:AttackNode)-[:EXPLOITS]->(:CVE {id: $cve})
          MATCH (t:AttackTree {id: x.treeId})
          RETURN t.id AS id, t.name AS name, t.productId AS productId, x.label AS step`,
        parameters: { cve: data.cve.toUpperCase() },
      },
    ]);
    return { graph: true, trees: records<TreeForCve>(r) };
  });

async function audit(
  admin: Awaited<ReturnType<typeof db>>,
  actor: string,
  action: string,
  entityId: string,
  diff: Record<string, unknown>,
) {
  const { error } = await admin.from("audit_log").insert({
    actor,
    action,
    entity: "attack_trees",
    entity_id: entityId,
    diff: JSON.parse(JSON.stringify(diff)),
  });
  if (error) console.error("[attack-tree] audit log write failed:", error.message);
}
