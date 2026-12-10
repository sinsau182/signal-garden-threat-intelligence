import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { SBOM_EDITOR_ROLES } from "@/lib/auth/roles";
import { diffSboms, SBOM_MAX_BYTES, SBOM_SOURCES, type SbomDiff, type SbomIssue } from "@/lib/sbom";

// SBOM management (design document 5.2). The browser never reaches the database; every
// function checks the session, and filing or re-checking needs an SBOM editor role.

const db = async () => (await import("@/integrations/supabase/client.server")).supabaseAdmin;

export type SbomSummary = {
  id: string;
  product_id: string;
  release: string;
  source: (typeof SBOM_SOURCES)[number];
  format: "cyclonedx" | "spdx";
  encoding: import("@/lib/sbom").SbomEncoding;
  spec_version: string;
  filename: string | null;
  author: string | null;
  doc_timestamp: string | null;
  component_count: number;
  quality_score: number;
  issues: SbomIssue[];
  uploaded_by: string;
  uploaded_at: string;
  match_status: "pending" | "running" | "ok" | "error" | "skipped";
  match_error: string | null;
  matched_at: string | null;
};

const SUMMARY_COLUMNS =
  "id, product_id, release, source, format, encoding, spec_version, filename, author, doc_timestamp, component_count, quality_score, issues, uploaded_by, uploaded_at, match_status, match_error, matched_at";

const productInput = z.object({ productId: z.string().trim().min(1).max(64) });

/** Every SBOM filed for one product, newest first. */
export const listSboms = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof productInput>) => productInput.parse(input))
  .handler(async ({ data }): Promise<SbomSummary[]> => {
    const { data: rows, error } = await (
      await db()
    )
      .from("sboms" as never)
      .select(SUMMARY_COLUMNS)
      .eq("product_id", data.productId)
      .order("uploaded_at", { ascending: false })
      .limit(100);
    if (error) throw new Error(`Could not load SBOMs: ${error.message}`);
    return rows as unknown as SbomSummary[];
  });

export type LatestSbom = {
  product_id: string;
  release: string;
  component_count: number;
  uploaded_at: string;
};

/** Each product's newest SBOM: the one its findings and counts come from. */
export const listLatestSboms = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<LatestSbom[]> => {
    const { data: rows, error } = await (
      await db()
    )
      .from("sboms" as never)
      .select("product_id, release, component_count, uploaded_at")
      .order("uploaded_at", { ascending: false })
      .limit(1000);
    if (error) throw new Error(`Could not load SBOMs: ${error.message}`);
    const latest = new Map<string, LatestSbom>();
    for (const r of rows as unknown as LatestSbom[])
      if (!latest.has(r.product_id)) latest.set(r.product_id, r);
    return [...latest.values()];
  });

const idInput = z.object({ id: z.string().uuid() });

export type SbomComponentRow = {
  id: number;
  name: string;
  version: string | null;
  supplier: string | null;
  purl: string | null;
  cpe: string | null;
  flags: string[];
};

export type SbomMatchRow = {
  advisory_id: string;
  cve: string | null;
  summary: string | null;
  fixed: string | null;
  cvss: number | null;
  severity: string | null;
  matched_at: string;
  component: string;
  version: string | null;
};

/** Components shown per SBOM; flagged ones first. The full list stays in the database. */
const COMPONENT_LIMIT = 500;

/** One SBOM: summary, components, matched advisories and the diff to the previous SBOM. */
export const getSbom = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof idInput>) => idInput.parse(input))
  .handler(async ({ data }) => {
    const admin = await db();
    const { data: sbom, error } = await admin
      .from("sboms" as never)
      .select(SUMMARY_COLUMNS)
      .eq("id", data.id)
      .maybeSingle();
    if (error) throw new Error(error.message);
    if (!sbom) throw new Error("SBOM not found");
    const s = sbom as unknown as SbomSummary;

    const [components, matches, previous] = await Promise.all([
      admin
        .from("sbom_components" as never)
        .select("id, name, version, supplier, purl, cpe, flags")
        .eq("sbom_id", s.id)
        .order("flags", { ascending: false })
        .order("name")
        .limit(COMPONENT_LIMIT),
      admin
        .from("sbom_matches" as never)
        .select(
          "advisory_id, cve, summary, fixed, cvss, severity, matched_at, sbom_components(name, version)",
        )
        .eq("sbom_id", s.id)
        .order("cvss", { ascending: false, nullsFirst: false })
        .limit(1000),
      admin
        .from("sboms" as never)
        .select("id, release, uploaded_at")
        .eq("product_id", s.product_id)
        .lt("uploaded_at", s.uploaded_at)
        .order("uploaded_at", { ascending: false })
        .limit(1)
        .maybeSingle(),
    ]);
    for (const r of [components, matches, previous]) if (r.error) throw new Error(r.error.message);

    let diff: (SbomDiff & { release: string }) | null = null;
    const prev = previous.data as { id: string; release: string } | null;
    if (prev) {
      const [a, b] = await Promise.all([allComponents(admin, prev.id), allComponents(admin, s.id)]);
      diff = { release: prev.release, ...diffSboms(a, b) };
    }

    type RawMatch = Omit<SbomMatchRow, "component" | "version"> & {
      sbom_components: { name: string; version: string | null } | null;
    };
    return {
      sbom: s,
      components: components.data as unknown as SbomComponentRow[],
      componentsShown: Math.min(COMPONENT_LIMIT, s.component_count),
      matches: (matches.data as unknown as RawMatch[]).map(({ sbom_components, ...m }) => ({
        ...m,
        component: sbom_components?.name ?? "unknown",
        version: sbom_components?.version ?? null,
      })) as SbomMatchRow[],
      diff,
    };
  });

/** Every component of an SBOM, for diffs. Paged: hosted PostgREST caps a response at 1000 rows. */
async function allComponents(admin: Awaited<ReturnType<typeof db>>, sbomId: string) {
  const out: { name: string; version: string | null; purl: string | null; cpe: string | null }[] =
    [];
  for (;;) {
    const { data, error } = await admin
      .from("sbom_components" as never)
      .select("name, version, purl, cpe")
      .eq("sbom_id", sbomId)
      .order("id")
      .range(out.length, out.length + 999);
    if (error) throw new Error(error.message);
    const rows = (data ?? []) as unknown as typeof out;
    out.push(...rows);
    if (rows.length < 1000) return out;
  }
}

const uploadInput = z.object({
  productId: z.string().trim().min(1).max(64),
  release: z.string().trim().min(1).max(64),
  source: z.enum(SBOM_SOURCES),
  filename: z.string().trim().max(255).nullable().default(null),
  text: z.string().min(2).max(SBOM_MAX_BYTES),
  fromSpreadsheet: z.boolean().optional(),
});

export type UploadResult =
  | {
      ok: true;
      filed: import("@/lib/sbom.server").FiledSbom;
      /** Set when the threat graph could not be refreshed after filing. */
      graphError: string | null;
    }
  | { ok: false; error: string; issues: SbomIssue[] };

/** File an SBOM for a product release and match it against OSV.dev. */
export const uploadSbom = createServerFn({ method: "POST" })
  .middleware([requireRole(SBOM_EDITOR_ROLES)])
  .validator((input: z.input<typeof uploadInput>) => uploadInput.parse(input))
  .handler(async ({ data, context }): Promise<UploadResult> => {
    const admin = await db();
    const { fileSbom, SbomRejectedError } = await import("@/lib/sbom.server");
    try {
      const filed = await fileSbom(admin, { ...data, uploadedBy: context.user.id });
      await audit(
        admin,
        context.user.id,
        filed.duplicate ? "sbom.upload.duplicate" : "sbom.upload",
        filed.id,
        {
          product: data.productId,
          release: data.release,
          source: data.source,
          components: filed.componentCount,
          quality: filed.qualityScore,
          match: filed.match,
        },
      );
      // Refresh the graph so the ATT&CK and Graph tabs show the new SBOM straight away.
      const graphError = filed.duplicate ? null : await refreshGraph(admin);
      return { ok: true, filed, graphError };
    } catch (e) {
      if (e instanceof SbomRejectedError) {
        await audit(admin, context.user.id, "sbom.reject", null, {
          product: data.productId,
          release: data.release,
          reason: e.message,
          issues: e.issues,
        });
        return { ok: false, error: e.message, issues: e.issues };
      }
      throw e;
    }
  });

/** Match an SBOM against OSV.dev again now, instead of waiting for the scheduled run. */
export const rematchSbom = createServerFn({ method: "POST" })
  .middleware([requireRole(SBOM_EDITOR_ROLES)])
  .validator((input: z.input<typeof idInput>) => idInput.parse(input))
  .handler(async ({ data, context }) => {
    const admin = await db();
    const { matchSbom } = await import("@/lib/sbom.server");
    const result = await matchSbom(admin, data.id);
    await audit(admin, context.user.id, "sbom.rematch", data.id, { result });
    const graphError = result.status === "ok" ? await refreshGraph(admin) : null;
    return { ...result, graphError };
  });

async function refreshGraph(admin: Awaited<ReturnType<typeof db>>) {
  const { refreshThreatGraph } = await import("@/lib/threat-graph.server");
  return refreshThreatGraph(admin);
}

async function audit(
  admin: Awaited<ReturnType<typeof db>>,
  actor: string,
  action: string,
  entityId: string | null,
  diff: Record<string, unknown>,
) {
  const { error } = await admin.from("audit_log").insert({
    actor,
    action,
    entity: "sboms",
    entity_id: entityId,
    diff: JSON.parse(JSON.stringify(diff)),
  });
  if (error) console.error(`[audit] could not record ${action}: ${error.message}`);
}

const affectedInput = z.object({ id: z.string().trim().min(3).max(64) });

export type AffectedResult = {
  id: string;
  intel: {
    title: string | null;
    cvss: number | null;
    epss: number | null;
    kev: boolean;
  } | null;
  rows: import("@/lib/affected").AffectedRow[];
  /** Set when more matches exist than were read. */
  truncated: boolean;
  /**
   * Vehicles, ECUs and firmware the vulnerability reaches, from the graph (design document
   * 6.1 affected-product query). Null when Neo4j is not configured or could not be read.
   */
  vehicles: { model: string; variant: string; ecus: string[]; firmware: string[] }[] | null;
  graphError: string | null;
};

/** Most match rows read for one advisory. */
const AFFECTED_LIMIT = 2000;

/**
 * Every product release whose SBOM contains a component affected by one advisory
 * (design document 5.3.1, FR-VX-01). Accepts a CVE id or an OSV/GHSA advisory id.
 */
export const findAffected = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof affectedInput>) => affectedInput.parse(input))
  .handler(async ({ data }): Promise<AffectedResult> => {
    const { normalizeAdvisoryId } = await import("@/lib/affected");
    const id = normalizeAdvisoryId(data.id);
    if (!id) throw new Error("Enter a CVE id such as CVE-2021-44228, or an OSV/GHSA id");
    const admin = await db();
    const { latestSbomIds } = await import("@/lib/sbom.server");

    // `id` matches ADVISORY_ID_RE, so it cannot break out of the `or` filter.
    const [matches, latest, intel] = await Promise.all([
      admin
        .from("sbom_matches" as never)
        .select("advisory_id, cve, fixed, sbom_id, sbom_components(name, version, purl)")
        .or(`cve.eq.${id},advisory_id.eq.${id}`)
        .order("id")
        .limit(AFFECTED_LIMIT + 1),
      latestSbomIds(admin),
      admin.from("cves").select("title, cvss, epss, kev").eq("id", id).maybeSingle(),
    ]);
    if (matches.error) throw new Error(matches.error.message);
    if (intel.error) throw new Error(intel.error.message);

    type Raw = {
      advisory_id: string;
      cve: string | null;
      fixed: string | null;
      sbom_id: string;
      sbom_components: { name: string; version: string | null; purl: string | null } | null;
    };
    const raw = (matches.data ?? []) as unknown as Raw[];
    const truncated = raw.length > AFFECTED_LIMIT;
    const list = raw.slice(0, AFFECTED_LIMIT);

    const sbomIds = [...new Set(list.map((m) => m.sbom_id))];
    const sboms = new Map<string, { product_id: string; release: string }>();
    for (let i = 0; i < sbomIds.length; i += 200) {
      const { data: rows, error } = await admin
        .from("sboms" as never)
        .select("id, product_id, release")
        .in("id", sbomIds.slice(i, i + 200));
      if (error) throw new Error(error.message);
      for (const r of rows as unknown as { id: string; product_id: string; release: string }[])
        sboms.set(r.id, r);
    }
    const latestIds = new Set(latest.values());

    const rows: AffectedResult["rows"] = list.flatMap((m) => {
      const s = sboms.get(m.sbom_id);
      if (!s) return [];
      return [
        {
          product: s.product_id,
          release: s.release,
          latest: latestIds.has(m.sbom_id),
          component: m.sbom_components?.name ?? "unknown",
          version: m.sbom_components?.version ?? null,
          purl: m.sbom_components?.purl ?? null,
          fixed: m.fixed,
          advisory: m.advisory_id,
        },
      ];
    });
    let vehicles: AffectedResult["vehicles"] = null;
    let graphError: string | null = null;
    const { cypher, isNeo4jConfigured } = await import("@/lib/neo4j.server");
    if (isNeo4jConfigured()) {
      const { AFFECTED_VEHICLES_QUERY } = await import("@/lib/threat-graph");
      try {
        const [r] = await cypher([
          { statement: AFFECTED_VEHICLES_QUERY, parameters: { cveId: id } },
        ]);
        vehicles = (r?.rows ?? []).map((x) => {
          const [model, variant, ecus, firmware] = x as [string, string, string[], string[]];
          return { model, variant, ecus, firmware };
        });
      } catch (e) {
        graphError = e instanceof Error ? e.message : String(e);
      }
    }
    return { id, intel: intel.data ?? null, rows, truncated, vehicles, graphError };
  });
