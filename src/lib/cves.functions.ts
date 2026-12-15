import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";
import { overlayFindings, placeFindings, type LiveFinding } from "@/lib/findings";

// Reads of ingested intel. The browser never reaches the database; see vsoc.functions.ts.

const admin = async () => (await import("@/integrations/supabase/client.server")).supabaseAdmin;

export type FindingsResult = {
  findings: LiveFinding[];
  /** Newest intel behind these scores; null when none has been ingested. */
  updatedAt: string | null;
  /** Set when the database could not be read; the list is then empty. */
  error: string | null;
};

/** Findings from each product's latest uploaded SBOM, scored with ingested intel. */
export const getFindings = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<FindingsResult> => {
    const fallback = (error: string): FindingsResult => ({ findings: [], updatedAt: null, error });
    try {
      const db = await admin();
      const { sbomFindings } = await import("@/lib/sbom.server");
      const merged = (await sbomFindings(db)).findings;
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
      const { readProducts } = await import("@/lib/products.server");
      const importance = new Map((await readProducts(db)).map((p) => [p.id, p.criticality]));
      return {
        findings: placeFindings(overlayFindings(merged, data), await priorityFacts(db, ids)).map(
          (f) => ({ ...f, criticality: importance.get(f.product) ?? "medium" }),
        ),
        updatedAt:
          data
            .map((c) => c.updated_at)
            .sort()
            .at(-1) ?? null,
        error: null,
      };
    } catch (e) {
      console.error("[findings] could not read findings:", e);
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

/**
 * Facts for the 5.3.2 rules that live outside `cves`: CVEs with a public exploit or PoC
 * (stored items of switched-on feeds) and accepted attack paths' risk per ECU (5.6).
 */
async function priorityFacts(db: Awaited<ReturnType<typeof admin>>, ids: readonly string[]) {
  const { feeds, resolveFeedStates } = await import("@/lib/feed-registry");
  const active = resolveFeedStates(feeds, process.env["VSOC_FEEDS_DISABLE"])
    .filter((s) => s.active && (s.id === "exploitdb" || s.id === "github-poc"))
    .map((s) => s.id);
  const wanted = new Set(ids);
  const exploitCves = new Set<string>();
  for (let i = 0; active.length > 0 && i < ids.length; i += 100) {
    const { data, error } = await db
      .from("intel_items" as never)
      .select("cves")
      .in("source_id", active)
      .overlaps("cves", ids.slice(i, i + 100) as never);
    if (error) throw new Error(error.message);
    for (const r of (data ?? []) as { cves: string[] }[])
      for (const c of r.cves) if (wanted.has(c)) exploitCves.add(c);
  }
  const pathRiskByEcu = new Map<string, number>();
  const { data: paths, error } = await db
    .from("attack_paths" as never)
    .select("risk, steps")
    .eq("status", "accepted")
    .not("risk", "is", null);
  if (error) throw new Error(error.message);
  for (const p of (paths ?? []) as { risk: number; steps: { ecuId: string | null }[] }[])
    for (const s of p.steps)
      if (s.ecuId) pathRiskByEcu.set(s.ecuId, Math.max(pathRiskByEcu.get(s.ecuId) ?? 0, p.risk));
  return { exploitCves, pathRiskByEcu };
}
