import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { ADMIN_ROLES } from "@/lib/auth/roles";
import { INTEL_FEEDS, ON_DEMAND, validateFeed, type FeedCheck } from "@/lib/intel-feeds";
import { INTEL_KINDS, type IntelKind } from "@/lib/intel-parsers";
import { rowToActor, type ThreatActor } from "@/lib/threat-actors";
import { rowToTechnique, type AttackTechnique } from "@/lib/attack-matrix";
import { feeds, isFeedActive, resolveFeedStates, type FeedState } from "@/lib/feed-registry";
import {
  UPSTREAM,
  cached,
  fetchEpss,
  fetchJson,
  fetchKevCatalog,
  fetchNvdRecent,
  fetchWithTimeout,
  nvdCvss,
  nvdSummary,
  NVD_RECENT_DAYS,
  queryOsvPackage,
  type KevItem as UpstreamKevItem,
  type OsvVuln,
} from "@/lib/upstream";

// Every function here requires a signed-in user: they make the server call third-party
// APIs (and spend the NVD key quota), so they must not be reachable anonymously.
// Responses are cached per server instance to keep upstream load bounded.

const errorMessage = (err: unknown) => (err instanceof Error ? err.message : "fetch failed");

// Admin switches apply to live reads too, not only to ingestion. Checked per request,
// outside the cache, so a switched-off feed is neither fetched nor served from cache.
const active = (id: string) => isFeedActive(id, process.env["VSOC_FEEDS_DISABLE"]);
const switchedOff = (name: string) => `${name} is switched off in the feed registry`;

// ---------------------------------------------------------------- KEV + EPSS

export type KevItem = UpstreamKevItem & { epss?: number; percentile?: number };

const LATEST_KEV_COUNT = 40;

const loadLiveIntel = (withEpss: boolean) => (withEpss ? loadKevWithEpss() : loadKevOnly());
const loadKevWithEpss = cached(10 * 60_000, () => buildLiveIntel(true));
const loadKevOnly = cached(10 * 60_000, () => buildLiveIntel(false));

async function buildLiveIntel(withEpss: boolean) {
  const catalog = await fetchKevCatalog();
  const latest: KevItem[] = [...catalog.vulnerabilities]
    .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
    .slice(0, LATEST_KEV_COUNT)
    .map((v) => ({ ...v }));

  let epssOk = false;
  if (withEpss) {
    try {
      const scores = new Map((await fetchEpss(latest.map((v) => v.cveID))).map((s) => [s.cve, s]));
      for (const v of latest) {
        const s = scores.get(v.cveID);
        if (s) {
          v.epss = s.epss;
          v.percentile = s.percentile;
        }
      }
      epssOk = true;
    } catch {
      // EPSS enrichment is optional; the page shows KEV without it.
    }
  }

  const byMonth = new Map<string, number>();
  const vendors = new Map<string, number>();
  for (const v of catalog.vulnerabilities) {
    const month = v.dateAdded.slice(0, 7);
    byMonth.set(month, (byMonth.get(month) ?? 0) + 1);
    vendors.set(v.vendorProject, (vendors.get(v.vendorProject) ?? 0) + 1);
  }

  return {
    catalogVersion: catalog.catalogVersion,
    total: catalog.count,
    ransomware: catalog.vulnerabilities.filter((v) => v.knownRansomwareCampaignUse === "Known")
      .length,
    latest,
    monthly: [...byMonth.entries()]
      .sort()
      .slice(-12)
      .map(([month, count]) => ({ month, count })),
    topVendors: [...vendors.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8)
      .map(([vendor, count]) => ({ vendor, count })),
    epssOk,
  };
}

/** Live: CISA KEV (latest additions) enriched with FIRST EPSS. */
export const getLiveIntel = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async () => {
    const fetchedAt = new Date().toISOString();
    if (!active("kev")) return { ok: false as const, fetchedAt, error: switchedOff("CISA KEV") };
    try {
      return { ok: true as const, fetchedAt, ...(await loadLiveIntel(active("epss"))) };
    } catch (err) {
      return { ok: false as const, fetchedAt, error: errorMessage(err) };
    }
  });

// ---------------------------------------------------------------- NVD

export type NvdItem = {
  id: string;
  published: string;
  summary: string;
  cvss: number | null;
  severity: string | null;
};

const NVD_PAGE_SIZE = 20;

const loadNvdRecent = cached(10 * 60_000, async () => {
  const key = process.env["NVD_API_KEY"];
  const json = await fetchNvdRecent(key, NVD_PAGE_SIZE);
  const items: NvdItem[] = json.vulnerabilities.map(({ cve }) => {
    const metric = nvdCvss(cve);
    return {
      id: cve.id,
      published: cve.published,
      summary: nvdSummary(cve),
      cvss: metric?.score ?? null,
      severity: metric?.severity ?? null,
    };
  });
  items.sort((a, b) => b.published.localeCompare(a.published));
  return {
    /** CVEs published in the last `windowDays` days. */
    total: json.totalResults,
    windowDays: NVD_RECENT_DAYS,
    items: items.slice(0, NVD_PAGE_SIZE),
    keyed: Boolean(key),
  };
});

/** Live: NVD API 2.0, most recently published CVEs. Set NVD_API_KEY to raise rate limits. */
export const getNvdRecent = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async () => {
    const fetchedAt = new Date().toISOString();
    if (!active("nvd")) return { ok: false as const, fetchedAt, error: switchedOff("NVD") };
    try {
      return { ok: true as const, fetchedAt, ...(await loadNvdRecent()) };
    } catch (err) {
      return { ok: false as const, fetchedAt, error: errorMessage(err) };
    }
  });

// ---------------------------------------------------------------- feed status

export type FeedStatus = FeedState & {
  status: "live" | "unreachable" | "key-required" | "on-demand" | "planned" | "disabled";
  ms: number | null;
};

/** Probe one URL with a short timeout; returns reachability and latency. */
async function probe(url: string, init?: RequestInit): Promise<{ ok: boolean; ms: number }> {
  const started = Date.now();
  try {
    const res = await fetchWithTimeout(url, init, 7_000);
    return { ok: res.ok, ms: Date.now() - started };
  } catch {
    return { ok: false, ms: Date.now() - started };
  }
}

/** Keyless, Worker-safe feeds we probe live, keyed by registry id. */
const PROBES: Record<string, () => Promise<{ ok: boolean; ms: number }>> = {
  kev: () => probe(UPSTREAM.kev, { method: "HEAD" }),
  epss: () => probe(`${UPSTREAM.epss}?limit=1`),
  osv: () =>
    probe(UPSTREAM.osv, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ package: { name: "left-pad", ecosystem: "npm" }, version: "0.0.1" }),
    }),
  nvd: () => probe(`${UPSTREAM.nvd}?resultsPerPage=1`),
  // Every other implemented feed: a GET of its probe URL. Key-gated feeds are probed only
  // once their key is set (see loadFeedStatus).
  ...Object.fromEntries(
    Object.values(INTEL_FEEDS).map((f) => [
      f.id,
      () =>
        probe(
          f.probe,
          f.requiresKey
            ? {
                headers: {
                  "x-otx-api-key": process.env[f.requiresKey] ?? "",
                  authorization: `Bearer ${process.env[f.requiresKey] ?? ""}`,
                },
              }
            : undefined,
        ),
    ]),
  ),
};

const loadFeedStatus = cached(5 * 60_000, async () => {
  const states = resolveFeedStates(feeds, process.env["VSOC_FEEDS_DISABLE"]);
  const keyMissing = (id: string) => {
    const k = INTEL_FEEDS[id]?.requiresKey;
    return k !== undefined && !process.env[k];
  };
  const toProbe = states.filter((s) => s.active && PROBES[s.id] !== undefined && !keyMissing(s.id));
  const results = await Promise.all(toProbe.map((s) => PROBES[s.id]!()));
  const live = new Map(toProbe.map((s, i) => [s.id, results[i]!]));

  const out: FeedStatus[] = states.map((s) => {
    if (!s.active) return { ...s, status: "disabled", ms: null };
    const r = live.get(s.id);
    if (r) return { ...s, status: r.ok ? "live" : "unreachable", ms: r.ms };
    if (ON_DEMAND.has(s.id))
      return {
        ...s,
        status: s.authEnv && !process.env[s.authEnv] ? "key-required" : "on-demand",
        ms: null,
      };
    if (keyMissing(s.id) || (s.authEnv && !process.env[s.authEnv] && !PROBES[s.id]))
      return { ...s, status: "key-required", ms: null };
    return { ...s, status: "planned", ms: null };
  });
  return {
    fetchedAt: new Date().toISOString(),
    feeds: out,
    liveCount: out.filter((f) => f.status === "live").length,
    enabledCount: states.filter((s) => s.active).length,
    total: out.length,
  };
});

/**
 * Live reachability for the master feed registry (config/threat-feeds.json).
 * Feeds switched off there (or via VSOC_FEEDS_DISABLE) are reported as `disabled` and never probed.
 */
export const getFeedStatus = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(() => loadFeedStatus());

// ---------------------------------------------------------------- OSV

export const OSV_ECOSYSTEMS = [
  "Maven",
  "npm",
  "PyPI",
  "Go",
  "crates.io",
  "Debian",
  "Alpine",
  "NuGet",
] as const;

const osvInput = z.object({
  name: z.string().trim().min(1).max(200),
  version: z.string().trim().min(1).max(50),
  ecosystem: z.enum(OSV_ECOSYSTEMS),
});

/** Live: OSV.dev lookup for one package version. */
export const queryOsv = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof osvInput>) => osvInput.parse(input))
  .handler(async ({ data }): Promise<{ vulns: OsvVuln[]; error: string | null }> => {
    if (!active("osv")) return { vulns: [], error: switchedOff("OSV.dev") };
    try {
      const vulns = await queryOsvPackage(data);
      return {
        vulns: vulns
          .slice(0, 30)
          .map((v) => ({ id: v.id, summary: v.summary, aliases: v.aliases })),
        error: null,
      };
    } catch (err) {
      return { vulns: [], error: errorMessage(err) };
    }
  });

// ---------------------------------------------------------------- ingested intel

const itemsInput = z.object({
  source: z.string().trim().max(64).optional(),
  kind: z.enum(INTEL_KINDS).optional(),
  q: z.string().trim().max(100).optional(),
  limit: z.number().int().min(1).max(500).default(100),
});

export type IntelItemRow = {
  source_id: string;
  item_id: string;
  kind: IntelKind;
  title: string;
  url: string | null;
  published_at: string | null;
  cves: string[];
  severity: string | null;
  summary: string | null;
};

/** MITRE ATT&CK groups stored by the "attack" feed (Threat intel › Actors). */
export const listThreatActors = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<{ actors: ThreatActor[]; error: string | null }> => {
    const { data, error } = await (
      await import("@/integrations/supabase/client.server")
    ).supabaseAdmin
      .from("intel_items" as never)
      .select("item_id, title, url, cves, summary, data")
      .eq("source_id", "attack")
      .eq("kind", "actor")
      .limit(2000);
    if (error) return { actors: [], error: error.message };
    return { actors: (data as never[]).map(rowToActor), error: null };
  });

/** MITRE ATT&CK techniques stored by the "attack" feed (Threat intel › ATT&CK matrix). */
export const listAttackTechniques = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<{ techniques: AttackTechnique[]; error: string | null }> => {
    const { data, error } = await (
      await import("@/integrations/supabase/client.server")
    ).supabaseAdmin
      .from("intel_items" as never)
      .select("item_id, title, url, data")
      .eq("source_id", "attack")
      .eq("kind", "ttp")
      .limit(5000);
    if (error) return { techniques: [], error: error.message };
    return { techniques: (data as never[]).map(rowToTechnique), error: null };
  });

/** Items stored by the feed adapters, newest first. */
export const listIntelItems = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof itemsInput>) => itemsInput.parse(input))
  .handler(async ({ data }): Promise<{ items: IntelItemRow[]; error: string | null }> => {
    const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
    let q = (supabaseAdmin as unknown as import("@supabase/supabase-js").SupabaseClient)
      .from("intel_items")
      .select("source_id, item_id, kind, title, url, published_at, cves, severity, summary")
      .order("published_at", { ascending: false, nullsFirst: false })
      .limit(data.limit);
    if (data.source) q = q.eq("source_id", data.source);
    if (data.kind) q = q.eq("kind", data.kind);
    if (data.q) {
      const cve = /^CVE-\d{4}-\d{4,}$/i.test(data.q) ? data.q.toUpperCase() : null;
      // Only letters, digits and a few separators reach the filter string.
      q = cve
        ? q.contains("cves", [cve])
        : q.ilike("title", `%${data.q.replace(/[^\p{L}\p{N} ._-]/gu, "")}%`);
    }
    const { data: rows, error } = await q;
    if (error) return { items: [], error: error.message };
    return { items: (rows ?? []) as IntelItemRow[], error: null };
  });

/** Admin: fetch one feed live and report whether it parses. Nothing is stored. */
export const testFeed = createServerFn({ method: "POST" })
  .middleware([requireRole(ADMIN_ROLES)])
  .validator((input: { id: string }) =>
    z.object({ id: z.string().trim().min(1).max(64) }).parse(input),
  )
  .handler(async ({ data }): Promise<FeedCheck> => {
    if (!feeds.some((f) => f.id === data.id)) throw new Error(`Unknown feed ${data.id}`);
    return validateFeed(data.id, (n) => process.env[n] || undefined);
  });

// ---------------------------------------------------------------- on-demand IOC lookup

const iocInput = z.object({ value: z.string().trim().min(3).max(256) });

export type IocVerdict = {
  source: "greynoise" | "virustotal";
  ok: boolean;
  verdict: string | null;
  detail: string | null;
  url: string | null;
  error?: string;
};

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const HASH = /^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;
const DOMAIN = /^(?=.{3,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/i;

/**
 * Look one indicator up in the on-demand services (GreyNoise Community, VirusTotal).
 * Each runs only when it is switched on in the registry and its key is set.
 */
export const lookupIoc = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof iocInput>) => iocInput.parse(input))
  .handler(async ({ data }): Promise<{ type: string; results: IocVerdict[] }> => {
    const v = data.value;
    const type = IPV4.test(v) ? "ip" : HASH.test(v) ? "hash" : DOMAIN.test(v) ? "domain" : null;
    if (!type) throw new Error("Enter an IPv4 address, a domain, or an MD5/SHA-1/SHA-256 hash");
    const results: IocVerdict[] = [];

    const gn = process.env["GREYNOISE_API_KEY"];
    if (type === "ip" && active("greynoise")) {
      if (!gn)
        results.push({
          source: "greynoise",
          ok: false,
          verdict: null,
          detail: null,
          url: null,
          error: "set GREYNOISE_API_KEY",
        });
      else
        try {
          const j = await fetchJson<{
            classification?: string;
            name?: string;
            noise?: boolean;
            riot?: boolean;
            last_seen?: string;
            message?: string;
          }>("GreyNoise", `https://api.greynoise.io/v3/community/${v}`, { headers: { key: gn } });
          results.push({
            source: "greynoise",
            ok: true,
            verdict:
              j.classification ?? (j.riot ? "benign (RIOT)" : j.noise ? "noise" : "not observed"),
            detail:
              [j.name, j.last_seen && `last seen ${j.last_seen}`, j.message]
                .filter(Boolean)
                .join(" · ") || null,
            url: `https://viz.greynoise.io/ip/${v}`,
          });
        } catch (e) {
          results.push({
            source: "greynoise",
            ok: false,
            verdict: null,
            detail: null,
            url: null,
            error: errorMessage(e),
          });
        }
    }

    const vt = process.env["VT_API_KEY"];
    if (active("virustotal")) {
      if (!vt)
        results.push({
          source: "virustotal",
          ok: false,
          verdict: null,
          detail: null,
          url: null,
          error: "set VT_API_KEY",
        });
      else
        try {
          const path = type === "ip" ? "ip_addresses" : type === "hash" ? "files" : "domains";
          const j = await fetchJson<{
            data?: {
              attributes?: { last_analysis_stats?: Record<string, number>; reputation?: number };
            };
          }>("VirusTotal", `https://www.virustotal.com/api/v3/${path}/${encodeURIComponent(v)}`, {
            headers: { "x-apikey": vt },
          });
          const st = j.data?.attributes?.last_analysis_stats ?? {};
          const mal = st["malicious"] ?? 0;
          const sus = st["suspicious"] ?? 0;
          results.push({
            source: "virustotal",
            ok: true,
            verdict: mal > 0 ? "malicious" : sus > 0 ? "suspicious" : "no detections",
            detail: `${mal} malicious, ${sus} suspicious, ${st["harmless"] ?? 0} harmless engines`,
            url: `https://www.virustotal.com/gui/search/${encodeURIComponent(v)}`,
          });
        } catch (e) {
          results.push({
            source: "virustotal",
            ok: false,
            verdict: null,
            detail: null,
            url: null,
            error: errorMessage(e),
          });
        }
    }
    return { type, results };
  });
