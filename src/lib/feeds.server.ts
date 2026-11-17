// Server-only feed adapters. Each adapter fetches a public source and upserts into `cves`.
// Which adapters actually run is decided by the master feed registry (config/threat-feeds.json):
// `runFeeds` skips anything an admin has switched off there or via VSOC_FEEDS_DISABLE.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Database } from "@/integrations/supabase/types";
import { feeds, resolveFeedStates, type FeedState } from "@/lib/feed-registry";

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
type KevItem = {
  cveID: string; vendorProject: string; product: string; vulnerabilityName: string;
  dateAdded: string; dueDate: string; knownRansomwareCampaignUse: string; shortDescription: string; cwes?: string[];
};

async function run(admin: Admin, sourceId: string, fn: () => Promise<{ itemsIn: number; itemsNew: number }>): Promise<FeedRunResult> {
  const { data: runRow } = await admin.from("feed_runs").insert({ source_id: sourceId }).select("id").single();
  try {
    const r = await fn();
    await admin.from("feed_runs").update({ finished_at: new Date().toISOString(), items_in: r.itemsIn, items_new: r.itemsNew, status: "ok" }).eq("id", runRow!.id);
    return { source: sourceId, ok: true, ...r };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    await admin.from("feed_runs").update({ finished_at: new Date().toISOString(), status: "error", error: msg.slice(0, 500) }).eq("id", runRow!.id);
    return { source: sourceId, ok: false, error: msg };
  }
}

export async function syncKev(admin: Admin) {
  return run(admin, "kev", async () => {
    const res = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { headers: { "user-agent": "vsoc-intel/1.0" } });
    if (!res.ok) throw new Error(`KEV HTTP ${res.status}`);
    const j = (await res.json()) as { vulnerabilities: KevItem[] };
    const { count: before } = await admin.from("cves").select("id", { count: "exact", head: true }).eq("kev", true);
    const rows = j.vulnerabilities.map((v) => ({
      id: v.cveID, vendor: v.vendorProject, product: v.product, title: v.vulnerabilityName, description: v.shortDescription,
      cwe: v.cwes?.[0] ?? null, kev: true, kev_added: v.dateAdded, kev_due: v.dueDate,
      ransomware: v.knownRansomwareCampaignUse === "Known", updated_at: new Date().toISOString(),
    }));
    for (let i = 0; i < rows.length; i += 500) {
      const { error } = await admin.from("cves").upsert(rows.slice(i, i + 500), { onConflict: "id" });
      if (error) throw new Error(error.message);
    }
    return { itemsIn: rows.length, itemsNew: Math.max(0, rows.length - (before ?? 0)) };
  });
}

/** Enrich KEV CVEs with EPSS in batches of 100 (FIRST API limit-friendly). */
export async function syncEpss(admin: Admin) {
  return run(admin, "epss", async () => {
    const { data: ids, error } = await admin.from("cves").select("id").eq("kev", true).limit(5000);
    if (error) throw new Error(error.message);
    let updated = 0;
    const all = (ids ?? []).map((r) => r.id);
    for (let i = 0; i < all.length; i += 100) {
      const batch = all.slice(i, i + 100);
      const r = await fetch(`https://api.first.org/data/v1/epss?cve=${batch.join(",")}&limit=100`);
      if (!r.ok) continue;
      const j = (await r.json()) as { data: { cve: string; epss: string; percentile: string }[] };
      const rows = j.data.map((d) => ({ id: d.cve, epss: Number(d.epss), epss_pct: Number(d.percentile), updated_at: new Date().toISOString() }));
      if (rows.length) {
        const { error: e2 } = await admin.from("cves").upsert(rows, { onConflict: "id" });
        if (e2) throw new Error(e2.message);
        updated += rows.length;
      }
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
  const rows = states.map((s) => ({ id: s.id, name: s.name, category: s.category, access: s.access, cadence: s.cadence, enabled: s.active }));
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
    if (!state) { results.push({ source: id, ok: false, error: "unknown feed id (not in config/threat-feeds.json)" }); continue; }
    const adapter = ADAPTERS[id];
    if (!adapter) { results.push({ source: id, ok: false, skipped: "no-adapter", error: "no ingestion adapter yet" }); continue; }
    if (!state.active) { results.push({ source: id, ok: true, skipped: "disabled", error: `switched off (${state.disabledBy})` }); continue; }
    results.push(await adapter(admin));
  }
  return results;
}
