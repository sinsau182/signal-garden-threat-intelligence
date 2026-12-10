// Server-only feed adapters. Each adapter fetches a public source and upserts into `cves`.
// Which adapters actually run is decided by the master feed registry (config/threat-feeds.json):
// `runFeeds` skips anything an admin has switched off there or via VSOC_FEEDS_DISABLE.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Database } from "@/integrations/supabase/types";
import { cadenceMs, feeds, resolveFeedStates, type FeedState } from "@/lib/feed-registry";
import { matchedCveIds, rematchLatest } from "@/lib/sbom.server";
import { INTEL_FEEDS } from "@/lib/intel-feeds";
import type { IntelItem } from "@/lib/intel-parsers";
import {
  EPSS_BATCH_SIZE,
  fetchEpss,
  fetchKevCatalog,
  fetchNvd,
  nvdCvss,
  nvdCwe,
  nvdSummary,
  nvdWindow,
  NVD_MAX_RANGE_DAYS,
  type NvdCve,
} from "@/lib/upstream";

type Admin = SupabaseClient<Database>;

export type FeedRunResult = {
  source: string;
  ok: boolean;
  itemsIn?: number;
  itemsNew?: number;
  error?: string;
  /** Set when the adapter did not run: feed off in the registry, no adapter yet, or not due yet. */
  skipped?: "disabled" | "no-adapter" | "not-due" | "key-required";
};
type RunCounts = { itemsIn: number; itemsNew: number };

type CveInsert = Database["public"]["Tables"]["cves"]["Insert"];

const UPSERT_CHUNK = 500;
/** Hosted PostgREST caps a response at 1000 rows, so larger reads must be paged. */
const READ_PAGE = 1000;

/** Upsert in chunks. Every row in one call must have the same keys, or absent ones become null. */
async function upsertCves(admin: Admin, rows: CveInsert[]) {
  for (let i = 0; i < rows.length; i += UPSERT_CHUNK) {
    const { error } = await admin
      .from("cves")
      .upsert(rows.slice(i, i + UPSERT_CHUNK), { onConflict: "id" });
    if (error) throw new Error(error.message);
  }
}

/** Read ids page by page until exhausted or `max` is reached. */
async function collectIds(
  page: (
    from: number,
    to: number,
  ) => PromiseLike<{ data: { id: string }[] | null; error: { message: string } | null }>,
  max = Infinity,
): Promise<string[]> {
  const ids: string[] = [];
  while (ids.length < max) {
    const { data, error } = await page(ids.length, ids.length + READ_PAGE - 1);
    if (error) throw new Error(error.message);
    ids.push(...(data ?? []).map((r) => r.id));
    if (!data || data.length < READ_PAGE) break;
  }
  return ids.slice(0, max);
}

const kevIds = (admin: Admin) =>
  collectIds((from, to) =>
    admin.from("cves").select("id").eq("kev", true).order("id").range(from, to),
  );

async function countCves(admin: Admin): Promise<number> {
  const { count, error } = await admin.from("cves").select("id", { count: "exact", head: true });
  if (error) throw new Error(error.message);
  return count ?? 0;
}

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
    if (catalog.vulnerabilities.length === 0) throw new Error("KEV catalog is empty");
    const before = new Set(await kevIds(admin));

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
    await upsertCves(admin, rows);

    // CISA occasionally withdraws an entry; clear the flag so it stops boosting risk scores.
    const listed = new Set(rows.map((r) => r.id));
    const withdrawn = [...before].filter((id) => !listed.has(id));
    for (let i = 0; i < withdrawn.length; i += 100) {
      const { error } = await admin
        .from("cves")
        .update({ kev: false, kev_added: null, kev_due: null, ransomware: false, updated_at: now })
        .in("id", withdrawn.slice(i, i + 100));
      if (error) throw new Error(error.message);
    }
    return { itemsIn: rows.length, itemsNew: rows.filter((r) => !before.has(r.id)).length };
  });
}

// ---------------------------------------------------------------- NVD

const DAY_MS = 86_400_000;
const NVD_PAGE = 1000;
const NVD_BULK_THRESHOLD = 10;
/** Window for the first ever run; later runs continue from the last successful one. */
const NVD_FIRST_RUN_DAYS = 7;
/** Re-read a little of the previous window, so nothing is lost to upstream publishing delay. */
const NVD_OVERLAP_MS = 3_600_000;

/** Start of the next NVD window, given when the last successful run began. */
export function nvdSince(lastOk: string | null, now: Date): Date {
  const start = lastOk
    ? new Date(lastOk).getTime() - NVD_OVERLAP_MS
    : now.getTime() - NVD_FIRST_RUN_DAYS * DAY_MS;
  return new Date(Math.max(start, now.getTime() - NVD_MAX_RANGE_DAYS * DAY_MS));
}

/**
 * NVD changes as `cves` rows. KEV supplies its own description and CWE, so KEV rows
 * take only the CVSS score from NVD. Rejected CVEs are dropped.
 */
export function nvdRows(cves: readonly NvdCve[], kev: ReadonlySet<string>, now: string) {
  const full: CveInsert[] = [];
  const scoreOnly: CveInsert[] = [];
  for (const cve of cves) {
    if (cve.vulnStatus === "Rejected") continue;
    const base = { id: cve.id, cvss: nvdCvss(cve)?.score ?? null, updated_at: now };
    if (kev.has(cve.id)) scoreOnly.push(base);
    else full.push({ ...base, description: nvdSummary(cve), cwe: nvdCwe(cve) });
  }
  return { full, scoreOnly };
}

/**
 * NVD: CVEs changed since the last successful run, plus scores for any KEV or tracked
 * CVE that still has none. Requests are spaced to stay inside NVD's rate limit
 * (5 per 30s without a key, 50 with one).
 */
export async function syncNvd(admin: Admin) {
  return run(admin, "nvd", async () => {
    const key = process.env["NVD_API_KEY"] || undefined;
    const pauseMs = key ? 700 : 6_500;
    let first = true;
    const request = async (params: string, timeoutMs?: number) => {
      if (!first) await new Promise((r) => setTimeout(r, pauseMs));
      first = false;
      return fetchNvd(key, params, timeoutMs);
    };

    const { data: last, error: lastError } = await admin
      .from("feed_runs")
      .select("started_at")
      .eq("source_id", "nvd")
      .eq("status", "ok")
      .order("started_at", { ascending: false })
      .limit(1);
    if (lastError) throw new Error(lastError.message);

    const now = new Date();
    const before = await countCves(admin);
    const kev = new Set(await kevIds(admin));
    let itemsIn = 0;
    const save = async (cves: NvdCve[]) => {
      const { full, scoreOnly } = nvdRows(cves, kev, new Date().toISOString());
      await upsertCves(admin, full);
      await upsertCves(admin, scoreOnly);
      itemsIn += full.length + scoreOnly.length;
    };

    const window = nvdWindow("lastMod", nvdSince(last?.[0]?.started_at ?? null, now), now);
    for (let start = 0, total = 1; start < total; start += NVD_PAGE) {
      const page = await request(
        `${window}&resultsPerPage=${NVD_PAGE}&startIndex=${start}`,
        60_000,
      );
      total = page.totalResults;
      await save(page.vulnerabilities.map((v) => v.cve));
    }

    // Older KEV entries fall outside the window. NVD serves the whole KEV set in one query.
    // That is about 20 MB, so a handful of stragglers are fetched one by one instead.
    const unscoredKev = await collectIds(
      (from, to) =>
        admin
          .from("cves")
          .select("id")
          .eq("kev", true)
          .is("cvss", null)
          .order("id")
          .range(from, to),
      NVD_BULK_THRESHOLD + 1,
    );
    if (unscoredKev.length > NVD_BULK_THRESHOLD) {
      for (let start = 0, total = 1; start < total; start += NVD_PAGE) {
        const page = await request(`hasKev&resultsPerPage=${NVD_PAGE}&startIndex=${start}`, 60_000);
        total = page.totalResults;
        // NVD may list an entry before our KEV copy does; only score rows we already hold.
        await save(page.vulnerabilities.map((v) => v.cve).filter((c) => kev.has(c.id)));
      }
    }

    // CVEs on our own components (matched on a product's latest SBOM) are always kept
    // scored, whatever their age.
    const tracked = await matchedCveIds(admin);
    const have = new Set<string>();
    for (let i = 0; i < tracked.length; i += 200) {
      const { data: scored, error: scoredError } = await admin
        .from("cves")
        .select("id")
        .in("id", tracked.slice(i, i + 200))
        .not("cvss", "is", null);
      if (scoredError) throw new Error(scoredError.message);
      for (const r of scored ?? []) have.add(r.id);
    }
    const stragglers = unscoredKev.length > NVD_BULK_THRESHOLD ? [] : unscoredKev;
    const missing = new Set([...tracked.filter((c) => !have.has(c)), ...stragglers]);
    for (const id of missing) {
      const page = await request(`cveId=${encodeURIComponent(id)}`);
      await save(page.vulnerabilities.map((v) => v.cve));
    }

    return { itemsIn, itemsNew: Math.max(0, (await countCves(admin)) - before) };
  });
}

/** Unscored CVEs picked up per run, on top of every KEV and tracked CVE. */
const EPSS_BACKFILL = 5000;

/**
 * Refresh EPSS for every KEV and tracked CVE, and score CVEs that have none yet,
 * in batches of 100. A failed batch fails the run
 * (after the other batches are tried), so a partial sync is never reported as success.
 */
export async function syncEpss(admin: Admin) {
  return run(admin, "epss", async () => {
    const unscored = await collectIds(
      (from, to) =>
        admin
          .from("cves")
          .select("id")
          .is("epss", null)
          .order("id", { ascending: false })
          .range(from, to),
      EPSS_BACKFILL,
    );
    const all = [
      ...new Set([...(await kevIds(admin)), ...(await matchedCveIds(admin)), ...unscored]),
    ];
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

/**
 * OSV.dev has no bulk feed: it is queried by the PURLs in our SBOMs. Each run re-checks
 * every product's latest SBOM, so a newly published advisory becomes a finding.
 */
export async function syncOsv(admin: Admin) {
  return run(admin, "osv", async () => {
    const results = await rematchLatest(admin);
    const failed = results.filter((r) => r.status === "error");
    if (failed.length > 0)
      throw new Error(
        `${failed.length} of ${results.length} SBOM(s) failed: ${failed.map((r) => r.note).join("; ")}`,
      );
    return {
      itemsIn: results.reduce((n, r) => n + r.checked, 0),
      itemsNew: results.reduce((n, r) => n + r.newMatches, 0),
    };
  });
}

// ---------------------------------------------------------------- intel items

/** Rows per `intel_items` upsert. */
const ITEM_CHUNK = 500;

/**
 * Most URL-encoded characters of ids in one `in.(...)` filter. PostgREST echoes the query
 * in a response header, and nginx (the local gateway, and most proxies) rejects headers
 * over 4 KB by default; 200 UUID-style ids (MISP) came to about 7.5 KB.
 */
const IN_FILTER_MAX_CHARS = 1500;

/** Split ids into groups whose URL-encoded `in.(...)` list stays under `maxChars`. */
export function chunkByUrlLength(ids: readonly string[], maxChars = IN_FILTER_MAX_CHARS) {
  const chunks: string[][] = [];
  let current: string[] = [];
  let size = 0;
  for (const id of ids) {
    // `%2C` separator plus the id, plus PostgREST quoting for ids with reserved characters.
    const len = encodeURIComponent(id).length + 9;
    if (current.length > 0 && size + len > maxChars) {
      chunks.push(current);
      current = [];
      size = 0;
    }
    current.push(id);
    size += len;
  }
  if (current.length > 0) chunks.push(current);
  return chunks;
}

/** Upsert parsed items; returns how many were not stored before. */
export async function storeIntelItems(admin: Admin, source: string, items: readonly IntelItem[]) {
  // `intel_items` is newer than the generated types.
  const db = admin as unknown as SupabaseClient;
  const unique = [...new Map(items.map((i) => [i.id, i])).values()];
  const known = new Set<string>();
  for (const ids of chunkByUrlLength(unique.map((x) => x.id))) {
    const { data, error } = await db
      .from("intel_items")
      .select("item_id")
      .eq("source_id", source)
      .in("item_id", ids);
    if (error) throw new Error(error.message);
    for (const r of (data ?? []) as { item_id: string }[]) known.add(r.item_id);
  }
  const now = new Date().toISOString();
  const rows = unique.map((i) => ({
    source_id: source,
    item_id: i.id,
    kind: i.kind,
    title: i.title.slice(0, 1000),
    url: i.url,
    published_at: i.published,
    cves: i.cves,
    severity: i.severity,
    summary: i.summary,
    data: i.data ?? {},
    last_seen: now,
  }));
  for (let i = 0; i < rows.length; i += ITEM_CHUNK) {
    const { error } = await db
      .from("intel_items")
      .upsert(rows.slice(i, i + ITEM_CHUNK), { onConflict: "source_id,item_id" });
    if (error) throw new Error(error.message);
  }
  return { itemsIn: rows.length, itemsNew: rows.filter((r) => !known.has(r.item_id)).length };
}

const env = (name: string) => process.env[name] || undefined;

/** Generic adapter for a feed implemented in `intel-feeds.ts`. */
const intelAdapter = (id: string) => (admin: Admin) =>
  run(admin, id, async () => {
    const feed = INTEL_FEEDS[id]!;
    const items = await feed.fetch(env);
    if (items.length === 0) throw new Error("feed returned no items");
    return storeIntelItems(admin, id, items);
  });

/**
 * Ingestion adapters keyed by registry id, in run order: EPSS last, so it scores new CVEs
 * (including those OSV has just matched).
 * A registry feed without an adapter is catalog-only for now.
 */
export const ADAPTERS: Record<string, (admin: Admin) => Promise<FeedRunResult>> = {
  kev: syncKev,
  nvd: syncNvd,
  osv: syncOsv,
  ...Object.fromEntries(Object.keys(INTEL_FEEDS).map((id) => [id, intelAdapter(id)])),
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

/** A run still marked `running` after this long is treated as crashed. */
const STALE_RUN_MS = 15 * 60_000;

type RunInfo = { started_at: string; status: string };

/**
 * Whether a feed should run now: its cadence has passed since the last success and no run
 * is in progress. Failures do not reset the clock, so the next scheduler tick retries.
 */
export function isDue(cadence: string, runs: readonly RunInfo[], now: number): boolean {
  const every = cadenceMs(cadence);
  if (every === null) return false;
  const age = (r: RunInfo) => now - new Date(r.started_at).getTime();
  if (runs.some((r) => r.status === "running" && age(r) < STALE_RUN_MS)) return false;
  return !runs.some((r) => r.status === "ok" && age(r) < every);
}

/**
 * Run ingestion for feeds that are switched on in the master registry.
 * `wanted` narrows to specific ids (e.g. from the cron body); by default every enabled feed with an adapter runs.
 * `dueOnly` also skips feeds whose registry cadence has not passed (used by the scheduler).
 * Disabled feeds are reported as skipped — they are never fetched.
 */
export async function runFeeds(
  admin: Admin,
  wanted?: readonly string[],
  { dueOnly = false }: { dueOnly?: boolean } = {},
): Promise<FeedRunResult[]> {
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
    const required = INTEL_FEEDS[id]?.requiresKey;
    if (required && !process.env[required]) {
      results.push({ source: id, ok: true, skipped: "key-required", error: `set ${required}` });
      continue;
    }
    if (dueOnly) {
      const { data: runs, error } = await admin
        .from("feed_runs")
        .select("started_at,status")
        .eq("source_id", id)
        .in("status", ["ok", "running"])
        .order("started_at", { ascending: false })
        .limit(20);
      if (error) {
        results.push({ source: id, ok: false, error: error.message });
        continue;
      }
      if (!isDue(state.cadence, runs ?? [], Date.now())) {
        results.push({ source: id, ok: true, skipped: "not-due" });
        continue;
      }
    }
    results.push(await adapter(admin));
  }
  return results;
}
