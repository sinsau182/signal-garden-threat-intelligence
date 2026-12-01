import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";
import { feeds, isFeedActive, resolveFeedStates, type FeedState } from "@/lib/feed-registry";
import {
  UPSTREAM,
  cached,
  fetchEpss,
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
  status: "live" | "unreachable" | "key-required" | "planned" | "disabled";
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
};

const loadFeedStatus = cached(5 * 60_000, async () => {
  const states = resolveFeedStates(feeds, process.env["VSOC_FEEDS_DISABLE"]);
  const toProbe = states.filter((s) => s.active && PROBES[s.id] !== undefined);
  const results = await Promise.all(toProbe.map((s) => PROBES[s.id]!()));
  const live = new Map(toProbe.map((s, i) => [s.id, results[i]!]));

  const out: FeedStatus[] = states.map((s) => {
    if (!s.active) return { ...s, status: "disabled", ms: null };
    const r = live.get(s.id);
    if (r) return { ...s, status: r.ok ? "live" : "unreachable", ms: r.ms };
    if (s.authEnv && !process.env[s.authEnv]) return { ...s, status: "key-required", ms: null };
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
