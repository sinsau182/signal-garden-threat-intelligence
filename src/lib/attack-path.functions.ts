import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { ATTACK_TREE_EDITOR_ROLES } from "@/lib/auth/roles";
import {
  attackPathSchema,
  byRisk,
  mergePaths,
  pathKey,
  ratePath,
  type AttackPath,
  type RatedPath,
} from "@/lib/attack-path";
import { topologyIndex } from "@/lib/topology";

// Attack-path analysis (design document 5.6). Candidates are generated from the topology
// graph in Neo4j; analyst decisions (accept, modify, reject) are stored in PostgreSQL
// (6.2 attack_path) and projected back into the graph (6.4).

const db = async () => (await import("@/integrations/supabase/client.server")).supabaseAdmin;

export type PathList = {
  /** False when Neo4j is not configured: only stored paths are listed, none generated. */
  graph: boolean;
  error: string | null;
  paths: RatedPath[];
};

/** Candidate and stored paths, rated and ordered by risk value (5.6.4). */
export const listAttackPaths = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<PathList> => {
    const { readStoredPaths, generateCandidates } = await import("@/lib/attack-path.server");
    const { isNeo4jConfigured } = await import("@/lib/neo4j.server");
    const stored = await readStoredPaths(await db());
    let candidates: AttackPath[] = [];
    let error: string | null = null;
    const graph = isNeo4jConfigured();
    if (graph) {
      try {
        candidates = await generateCandidates();
      } catch (e) {
        error = e instanceof Error ? e.message : String(e);
      }
    }
    return {
      graph,
      error,
      paths: mergePaths(candidates, stored)
        .map((p) => ratePath(p))
        .sort(byRisk),
    };
  });

const saveInput = z.object({
  path: attackPathSchema,
  /** The candidate this path replaces when an analyst changed its steps (new identity). */
  replaces: attackPathSchema.nullable().default(null),
});

/** Accept, reject or modify a path. Stored in PostgreSQL, then projected into Neo4j. */
export const saveAttackPath = createServerFn({ method: "POST" })
  .middleware([requireRole(ATTACK_TREE_EDITOR_ROLES)])
  .validator((input: z.input<typeof saveInput>) => saveInput.parse(input))
  .handler(async ({ data, context }): Promise<{ id: string; graphError: string | null }> => {
    const idx = topologyIndex();
    const { path } = data;
    if (!idx.interfaces.has(path.entry.interfaceId))
      throw new Error(`Unknown entry point ${path.entry.interfaceId}`);
    if (!idx.assets.has(path.target.assetId))
      throw new Error(`Unknown TARA asset ${path.target.assetId}`);
    for (const s of path.steps)
      if (s.ecuId !== null && !idx.ecus.has(s.ecuId)) throw new Error(`Unknown ECU ${s.ecuId}`);

    const by = context.user.email ?? context.user.id;
    const now = new Date().toISOString();
    // Identity is entry point, ordered steps and target (5.6.3), so it is recomputed here.
    const saved: AttackPath = {
      ...path,
      id: pathKey(path),
      decidedBy: path.status === "candidate" ? null : by,
      decidedAt: path.status === "candidate" ? null : now,
    };
    const rows = [saved];
    if (data.replaces && data.replaces.id !== saved.id)
      rows.push({
        ...data.replaces,
        status: "rejected",
        decidedBy: by,
        decidedAt: now,
        threatScenario: data.replaces.threatScenario,
      });

    const rated = rows.map((p) => ratePath(p));
    const admin = await db();
    const { error } = await admin.from("attack_paths" as never).upsert(
      rated.map((p) => ({
        id: p.id,
        vehicle_id: p.vehicleId,
        entry: p.entry,
        steps: p.steps,
        target: p.target,
        status: p.status,
        owner: p.owner,
        threat_scenario: p.threatScenario,
        feasibility: p.feasibility,
        risk: p.risk,
        decided_by: p.decidedBy,
        decided_at: p.decidedAt,
        updated_at: now,
      })) as never,
      { onConflict: "id" },
    );
    if (error) throw new Error(`Could not save the attack path: ${error.message}`);
    for (const p of rated) {
      const { error: auditError } = await admin.from("audit_log").insert({
        actor: context.user.id,
        action: `attack_path.${p.status}`,
        entity: "attack_paths",
        entity_id: p.id,
        diff: JSON.parse(
          JSON.stringify({ risk: p.risk, feasibility: p.feasibility, owner: p.owner }),
        ),
      });
      if (auditError) console.error("[attack-path] audit log write failed:", auditError.message);
    }

    const { cypher, isNeo4jConfigured } = await import("@/lib/neo4j.server");
    let graphError: string | null = null;
    if (isNeo4jConfigured()) {
      const { pathStatements } = await import("@/lib/attack-path.server");
      try {
        await cypher(pathStatements(rated));
      } catch (e) {
        // Stored in PostgreSQL already; the next full sync rebuilds the graph copy.
        graphError = e instanceof Error ? e.message : String(e);
      }
    }
    return { id: saved.id, graphError };
  });
