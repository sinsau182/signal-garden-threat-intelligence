import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { COMPLIANCE_EDITOR_ROLES } from "@/lib/auth/roles";
import { REQUIREMENTS, STATUSES, type Assessment } from "@/lib/compliance";

// Compliance assessments override the catalog's default status per requirement.
// Reading needs a vSOC role; changing a status needs a compliance officer or an admin.

const db = async () =>
  (await import("@/integrations/supabase/client.server"))
    .supabaseAdmin as unknown as import("@supabase/supabase-js").SupabaseClient;

const KNOWN = new Set(REQUIREMENTS.map((r) => r.id));

/** Every stored assessment. When the table is unavailable the catalog defaults still show. */
export const listAssessments = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<{ assessments: Assessment[]; error: string | null }> => {
    const { data, error } = await (
      await db()
    )
      .from("compliance_assessments")
      .select("requirement_id, status, note, updated_by, updated_at");
    if (error) return { assessments: [], error: error.message };
    return { assessments: (data ?? []) as Assessment[], error: null };
  });

const changeSchema = z.object({
  requirementId: z
    .string()
    .trim()
    .refine((id) => KNOWN.has(id), "unknown requirement id"),
  status: z.enum(STATUSES),
  note: z.string().trim().max(2000).nullable().default(null),
});

const saveInput = z.object({ changes: z.array(changeSchema).min(1).max(1000) });

/** Set the status of one or many requirements (single edit or Excel import). */
export const saveAssessments = createServerFn({ method: "POST" })
  .middleware([requireRole(COMPLIANCE_EDITOR_ROLES)])
  .validator((input: z.input<typeof saveInput>) => saveInput.parse(input))
  .handler(async ({ data, context }) => {
    const admin = await db();
    const now = new Date().toISOString();
    const rows = data.changes.map((c) => ({
      requirement_id: c.requirementId,
      status: c.status,
      note: c.note,
      updated_by: context.user.email ?? context.user.id,
      updated_at: now,
    }));
    const { error } = await admin
      .from("compliance_assessments")
      .upsert(rows, { onConflict: "requirement_id" });
    if (error) throw new Error(`Could not save assessments: ${error.message}`);
    const { error: auditError } = await admin.from("audit_log").insert({
      actor: context.user.id,
      action: rows.length === 1 ? "compliance.assess" : "compliance.import",
      entity: "compliance_assessments",
      entity_id: rows.length === 1 ? rows[0]!.requirement_id : null,
      diff: { changes: data.changes },
    });
    if (auditError) console.error(`[audit] compliance: ${auditError.message}`);
    return { saved: rows.length };
  });

export type ComplianceEvidence = {
  /** Each product's latest SBOM; products without one are absent. */
  sboms: {
    product_id: string;
    release: string;
    issues: import("@/lib/sbom").SbomIssue[];
    match_status: string;
    matched_at: string | null;
  }[];
  /** Last successful run per monitoring feed; null when it never ran or is switched off. */
  feeds: Record<string, string | null>;
};

/** Evidence for the automatic per-product checks (compliance/auto.ts). */
export const getComplianceEvidence = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<ComplianceEvidence> => {
    const admin = await db();
    const { MONITORING_FEEDS } = await import("@/lib/compliance/auto");
    const { feeds, resolveFeedStates } = await import("@/lib/feed-registry");
    const active = new Set(
      resolveFeedStates(feeds, process.env["VSOC_FEEDS_DISABLE"])
        .filter((s) => s.active)
        .map((s) => s.id),
    );
    const [sboms, runs] = await Promise.all([
      admin
        .from("sboms")
        .select("product_id, release, issues, match_status, matched_at, uploaded_at")
        .order("uploaded_at", { ascending: false })
        .limit(1000),
      admin
        .from("feed_runs")
        .select("source_id, finished_at")
        .eq("status", "ok")
        .in("source_id", [...MONITORING_FEEDS])
        .order("finished_at", { ascending: false })
        .limit(200),
    ]);
    if (sboms.error) throw new Error(`Could not load SBOMs: ${sboms.error.message}`);
    if (runs.error) throw new Error(`Could not load feed runs: ${runs.error.message}`);
    const latest = new Map<string, ComplianceEvidence["sboms"][number]>();
    for (const s of (sboms.data ?? []) as (ComplianceEvidence["sboms"][number] & {
      uploaded_at: string;
    })[])
      if (!latest.has(s.product_id)) {
        const { uploaded_at: _u, ...rest } = s;
        latest.set(s.product_id, rest);
      }
    const lastOk: Record<string, string | null> = {};
    for (const f of MONITORING_FEEDS) {
      const run = (runs.data ?? []).find(
        (r: { source_id: string; finished_at: string | null }) => r.source_id === f,
      );
      lastOk[f] = active.has(f) ? (run?.finished_at ?? null) : null;
    }
    return { sboms: [...latest.values()], feeds: lastOk };
  });
