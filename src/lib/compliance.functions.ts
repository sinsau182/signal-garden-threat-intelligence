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
