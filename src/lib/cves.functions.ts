import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";
import { findings as inventory } from "@/lib/data";
import { mergeInventory, overlayFindings, type LiveFinding } from "@/lib/findings";

// Reads of ingested intel. The browser never reaches the database; see vsoc.functions.ts.

const admin = async () => (await import("@/integrations/supabase/client.server")).supabaseAdmin;

export type FindingsResult = {
  findings: LiveFinding[];
  /** Newest intel behind these scores; null when none has been ingested. */
  updatedAt: string | null;
  /** Set when the database could not be read and seed scores are shown instead. */
  error: string | null;
};

/** Findings from uploaded SBOMs (seed inventory where a product has none), scored with ingested intel. */
export const getFindings = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<FindingsResult> => {
    const fallback = (error: string): FindingsResult => ({
      findings: overlayFindings(inventory, []),
      updatedAt: null,
      error,
    });
    try {
      const db = await admin();
      const { sbomFindings } = await import("@/lib/sbom.server");
      const merged = mergeInventory(inventory, await sbomFindings(db));
      const ids = [...new Set(merged.map((f) => f.cve).filter((c) => c.startsWith("CVE-")))];
      const data = [];
      // Ids travel in the query string, so read them in slices.
      for (let i = 0; i < ids.length; i += 200) {
        const { data: rows, error } = await db
          .from("cves")
          .select("id,cvss,epss,kev,updated_at")
          .in("id", ids.slice(i, i + 200));
        if (error) throw new Error(error.message);
        data.push(...rows);
      }
      return {
        findings: overlayFindings(merged, data),
        updatedAt:
          data
            .map((c) => c.updated_at)
            .sort()
            .at(-1) ?? null,
        error: null,
      };
    } catch (e) {
      console.error("[findings] using seed scores:", e);
      return fallback("Threat database unavailable");
    }
  });

export const CATALOG_PAGE_SIZE = 50;

const catalogInput = z.object({
  q: z.string().trim().max(100).default(""),
  kevOnly: z.boolean().default(true),
  sort: z.enum(["kev_added", "epss", "cvss", "updated_at"]).default("kev_added"),
  page: z.number().int().min(0).max(10_000).default(0),
});

/** Strip characters that carry meaning in a PostgREST `or` filter or a LIKE pattern. */
export const sanitizeSearch = (q: string) =>
  q
    .replace(/[^\p{L}\p{N} .\-/]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();

/** Ingested CVEs, searchable and paged. */
export const getCveCatalog = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof catalogInput>) => catalogInput.parse(input))
  .handler(async ({ data }) => {
    const db = await admin();
    let query = db
      .from("cves")
      .select("id,title,description,vendor,product,cvss,epss,kev,kev_added,ransomware,updated_at", {
        count: "exact",
      });
    if (data.kevOnly) query = query.eq("kev", true);
    const q = sanitizeSearch(data.q);
    if (q) {
      const like = `"*${q}*"`;
      query = query.or(
        ["id", "vendor", "product", "title", "description"].map((c) => `${c}.ilike.${like}`).join(),
      );
    }
    const from = data.page * CATALOG_PAGE_SIZE;
    const {
      data: items,
      count,
      error,
    } = await query
      .order(data.sort, { ascending: false, nullsFirst: false })
      .order("id", { ascending: false })
      .range(from, from + CATALOG_PAGE_SIZE - 1);
    if (error) throw new Error(`Could not load CVEs: ${error.message}`);
    return { items, total: count ?? 0 };
  });
