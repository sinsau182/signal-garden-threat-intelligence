// Server-only feed adapters. Each adapter fetches a public source and upserts into `cves`.
// Which adapters actually run is decided by the master feed registry (config/threat-feeds.json):
// `runFeeds` skips anything an admin has switched off there or via VSOC_FEEDS_DISABLE.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Database } from "@/integrations/supabase/types";
import { feeds, resolveFeedStates, type FeedState } from "@/lib/feed-registry";
import { EPSS_BATCH_SIZE, fetchEpss, fetchKevCatalog } from "@/lib/upstream";

type Admin = SupabaseClient<Database>;

export type FeedRunResult = {
  source: string;
  ok: boolean;
  itemsIn?: number;
  itemsNew?: number;
  error?: string;
  /** Set when the adapter did not run: the feed is off in the registry, or has no adapter yet. */
  skipped?: "disabled" | "no-adapter";
};
type RunCounts = { itemsIn: number; itemsNew: number };

const UPSERT_CHUNK = 500;

/**
 * Wrap one adapter run in a `feed_runs` row. A failure anywhere, including recording
 * the run itself, is returned as `{ ok: false }` so one broken feed never aborts the batch.
 */
async function run(
  admin: Admin,
  sourceId: string,
  fn: () => Promise<RunCounts>,
): Promise<FeedRunResult> {
  const { data: runRow, error: insertError } = await admin
    .from("feed_runs")
    .insert({ source_id: sourceId })
    .select("id")
    .single();
  if (insertError || !runRow) {
    return {
      source: sourceId,
      ok: false,
      error: `could not record run: ${insertError?.message ?? "no row returned"}`,
    };
  }

  const finish = async (patch: Partial<Database["public"]["Tables"]["feed_runs"]["Update"]>) => {
    const { error } = await admin
      .from("feed_runs")
      .update({ finished_at: new Date().toISOString(), ...patch })
      .eq("id", runRow.id);
    if (error)
      console.error(`[feeds] could not finish run ${runRow.id} for ${sourceId}: ${error.message}`);
  };

  try {
    const r = await fn();
    await finish({ items_in: r.itemsIn, items_new: r.itemsNew, status: "ok" });
    return { source: sourceId, ok: true, ...r };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    await finish({ status: "error", error: msg.slice(0, 500) });
    return { source: sourceId, ok: false, error: msg };
  }
}

export async function syncKev(admin: Admin) {
  return run(admin, "kev", async () => {
    const catalog = await fetchKevCatalog();
    const { count: before, error: countError } = await admin
      .from("cves")
      .select("id", { count: "exact", head: true })
      .eq("kev", true);
    if (countError) throw new Error(countError.message);

    const now = new Date().toISOString();
    const rows = catalog.vulnerabilities.map((v) => ({
      id: v.cveID,
      vendor: v.vendorProject,
      product: v.product,
      title: v.vulnerabilityName,
      description: v.shortDescription,
      cwe: v.cwes?.[0] ?? null,
      kev: true,
      kev_added: v.dateAdded,
      kev_due: v.dueDate,
      ransomware: v.knownRansomwareCampaignUse === "Known",
      updated_at: now,
    }));
    for (let i = 0; i < rows.length; i += UPSERT_CHUNK) {
      const { error } = await admin
        .from("cves")
        .upsert(rows.slice(i, i + UPSERT_CHUNK), { onConflict: "id" });
      if (error) throw new Error(error.message);
    }
    return { itemsIn: rows.length, itemsNew: Math.max(0, rows.length - (before ?? 0)) };
  });
}

/**
 * Enrich KEV CVEs with EPSS in batches of 100. A failed batch fails the run
 * (after the other batches are tried), so a partial sync is never reported as success.
 */
export async function syncEpss(admin: Admin) {
  return run(admin, "epss", async () => {
    const { data: ids, error } = await admin.from("cves").select("id").eq("kev", true).limit(5000);
    if (error) throw new Error(error.message);

    const all = (ids ?? []).map((r) => r.id);
    const failures: string[] = [];
    let updated = 0;
    for (let i = 0; i < all.length; i += EPSS_BATCH_SIZE) {
      try {
        const scores = await fetchEpss(all.slice(i, i + EPSS_BATCH_SIZE));
        if (scores.length === 0) continue;
        const now = new Date().toISOString();
        const rows = scores.map((d) => ({
          id: d.cve,
          epss: d.epss,
          epss_pct: d.percentile,
          updated_at: now,
        }));
        const { error: upsertError } = await admin.from("cves").upsert(rows, { onConflict: "id" });
        if (upsertError) throw new Error(upsertError.message);
        updated += rows.length;
      } catch (e) {
        failures.push(
          `batch ${i / EPSS_BATCH_SIZE + 1}: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
    }
    if (failures.length > 0) {
      throw new Error(
        `${failures.length} EPSS batch(es) failed, ${updated} rows updated. ${failures.join("; ")}`,
      );
    }
    return { itemsIn: all.length, itemsNew: updated };
  });
}

/** Ingestion adapters keyed by registry id. A registry feed without an adapter is catalog-only for now. */
export const ADAPTERS: Record<string, (admin: Admin) => Promise<FeedRunResult>> = {
  kev: syncKev,
  epss: syncEpss,
};

/** Mirror the registry into `intel_sources` so the DB (and Settings › Feed health) reflects the config file. */
export async function syncRegistry(admin: Admin, states: readonly FeedState[]) {
  const rows = states.map((s) => ({
    id: s.id,
    name: s.name,
    category: s.category,
    access: s.access,
    cadence: s.cadence,
    enabled: s.active,
  }));
  const { error } = await admin.from("intel_sources").upsert(rows, { onConflict: "id" });
  if (error) throw new Error(error.message);
}

/**
 * Run ingestion for feeds that are switched on in the master registry.
 * `wanted` narrows to specific ids (e.g. from the cron body); by default every enabled feed with an adapter runs.
 * Disabled feeds are reported as skipped — they are never fetched.
 */
export async function runFeeds(admin: Admin, wanted?: readonly string[]): Promise<FeedRunResult[]> {
  const states = resolveFeedStates(feeds, process.env["VSOC_FEEDS_DISABLE"]);
  await syncRegistry(admin, states);

  const byId = new Map(states.map((s) => [s.id, s]));
  const ids = wanted && wanted.length > 0 ? wanted : Object.keys(ADAPTERS);
  const results: FeedRunResult[] = [];
  for (const id of ids) {
    const state = byId.get(id);
    if (!state) {
      results.push({
        source: id,
        ok: false,
        error: "unknown feed id (not in config/threat-feeds.json)",
      });
      continue;
    }
    const adapter = ADAPTERS[id];
    if (!adapter) {
      results.push({
        source: id,
        ok: false,
        skipped: "no-adapter",
        error: "no ingestion adapter yet",
      });
      continue;
    }
    if (!state.active) {
      results.push({
        source: id,
        ok: true,
        skipped: "disabled",
        error: `switched off (${state.disabledBy})`,
      });
      continue;
    }
    results.push(await adapter(admin));
  }
  return results;
}
