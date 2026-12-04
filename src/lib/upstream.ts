/**
 * Shared clients for the public upstream feeds (CISA KEV, FIRST EPSS, NVD, OSV).
 * Single source of truth for URLs, timeouts and response types, used by both the
 * live intel server functions and the ingestion adapters. Holds no secrets.
 */

export const USER_AGENT = "vsoc-intel/1.0";

export const UPSTREAM = {
  kev: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  epss: "https://api.first.org/data/v1/epss",
  nvd: "https://services.nvd.nist.gov/rest/json/cves/2.0",
  osv: "https://api.osv.dev/v1/query",
  osvBatch: "https://api.osv.dev/v1/querybatch",
} as const;

const DEFAULT_TIMEOUT_MS = 15_000;

/** fetch with a hard timeout and our user agent. The timer is always cleared. */
export async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = DEFAULT_TIMEOUT_MS,
): Promise<Response> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const headers = new Headers(init.headers);
    if (!headers.has("user-agent")) headers.set("user-agent", USER_AGENT);
    return await fetch(url, { ...init, headers, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

/** Fetch and parse JSON, throwing `<label> HTTP <status>` on a non-2xx response. */
export async function fetchJson<T>(
  label: string,
  url: string,
  init?: RequestInit,
  timeoutMs?: number,
): Promise<T> {
  const res = await fetchWithTimeout(url, init, timeoutMs);
  if (!res.ok) throw new Error(`${label} HTTP ${res.status}`);
  return (await res.json()) as T;
}

// ---------------------------------------------------------------- CISA KEV

export type KevItem = {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  shortDescription: string;
  cwes?: string[];
};

export type KevCatalog = { catalogVersion: string; count: number; vulnerabilities: KevItem[] };

export function fetchKevCatalog(): Promise<KevCatalog> {
  return fetchJson<KevCatalog>("KEV", UPSTREAM.kev, undefined, 30_000);
}

// ---------------------------------------------------------------- FIRST EPSS

export type EpssScore = { cve: string; epss: number; percentile: number };

/** FIRST accepts up to 100 CVEs per request. */
export const EPSS_BATCH_SIZE = 100;

export async function fetchEpss(cves: readonly string[]): Promise<EpssScore[]> {
  if (cves.length === 0) return [];
  if (cves.length > EPSS_BATCH_SIZE)
    throw new Error(`EPSS batch too large (${cves.length} > ${EPSS_BATCH_SIZE})`);
  const url = `${UPSTREAM.epss}?cve=${cves.map(encodeURIComponent).join(",")}&limit=${EPSS_BATCH_SIZE}`;
  const json = await fetchJson<{ data: { cve: string; epss: string; percentile: string }[] }>(
    "EPSS",
    url,
  );
  return json.data.map((d) => ({
    cve: d.cve,
    epss: Number(d.epss),
    percentile: Number(d.percentile),
  }));
}

// ---------------------------------------------------------------- NVD

type NvdCvss = { cvssData: { baseScore: number; baseSeverity: string } };

export type NvdCve = {
  id: string;
  published: string;
  vulnStatus?: string;
  descriptions: { lang: string; value: string }[];
  metrics?: { cvssMetricV31?: NvdCvss[]; cvssMetricV30?: NvdCvss[]; cvssMetricV40?: NvdCvss[] };
  weaknesses?: { description: { lang: string; value: string }[] }[];
};

export type NvdResponse = { totalResults: number; vulnerabilities: { cve: NvdCve }[] };

/** CVSS v3.1, else v3.0, else v4.0. Null while a CVE awaits scoring. */
export function nvdCvss(cve: NvdCve): { score: number; severity: string } | null {
  const m =
    cve.metrics?.cvssMetricV31?.[0] ??
    cve.metrics?.cvssMetricV30?.[0] ??
    cve.metrics?.cvssMetricV40?.[0];
  return m ? { score: m.cvssData.baseScore, severity: m.cvssData.baseSeverity } : null;
}

export function nvdSummary(cve: NvdCve): string {
  return cve.descriptions.find((d) => d.lang === "en")?.value ?? cve.descriptions[0]?.value ?? "";
}

/** First real CWE id; NVD also uses placeholders such as `NVD-CWE-noinfo`. */
export function nvdCwe(cve: NvdCve): string | null {
  for (const w of cve.weaknesses ?? [])
    for (const d of w.description) if (d.value.startsWith("CWE-")) return d.value;
  return null;
}

/** NVD rejects date ranges longer than 120 days. */
export const NVD_MAX_RANGE_DAYS = 120;
export const NVD_RECENT_DAYS = 7;
const DAY_MS = 86_400_000;

/** Query string for a date window; `kind` is the NVD parameter prefix. */
export function nvdWindow(kind: "pub" | "lastMod", start: Date, end: Date): string {
  return `${kind}StartDate=${start.toISOString()}&${kind}EndDate=${end.toISOString()}`;
}

/** One raw NVD query. `params` is a query string without the leading `?`. */
export function fetchNvd(
  apiKey: string | undefined,
  params: string,
  timeoutMs = 30_000,
): Promise<NvdResponse> {
  const headers: Record<string, string> = {};
  if (apiKey) headers["apiKey"] = apiKey;
  return fetchJson<NvdResponse>("NVD", `${UPSTREAM.nvd}?${params}`, { headers }, timeoutMs);
}

/**
 * The most recently published CVEs. NVD has no sort option and returns oldest first, so
 * this reads the size of a recent window and then fetches its last page.
 */
export async function fetchNvdRecent(
  apiKey: string | undefined,
  pageSize = 20,
  now = new Date(),
): Promise<NvdResponse> {
  const window = nvdWindow("pub", new Date(now.getTime() - NVD_RECENT_DAYS * DAY_MS), now);
  const { totalResults } = await fetchNvd(apiKey, `${window}&resultsPerPage=1`);
  if (totalResults === 0) return { totalResults, vulnerabilities: [] };
  const startIndex = Math.max(0, totalResults - pageSize);
  return fetchNvd(apiKey, `${window}&resultsPerPage=${pageSize}&startIndex=${startIndex}`);
}

// ---------------------------------------------------------------- OSV

export type OsvVuln = { id: string; summary?: string | undefined; aliases?: string[] | undefined };

export async function queryOsvPackage(pkg: {
  name: string;
  ecosystem: string;
  version: string;
}): Promise<OsvVuln[]> {
  const json = await fetchJson<{ vulns?: OsvVuln[] }>("OSV", UPSTREAM.osv, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      package: { name: pkg.name, ecosystem: pkg.ecosystem },
      version: pkg.version,
    }),
  });
  return json.vulns ?? [];
}

/** A full OSV record, as `/v1/query` returns it. Only the fields we use are typed. */
export type OsvRecord = OsvVuln & {
  severity?: { type: string; score: string }[];
  affected?: {
    package?: { name?: string; ecosystem?: string; purl?: string };
    ranges?: { type: string; events: Record<string, string>[] }[];
    database_specific?: { severity?: string };
  }[];
  database_specific?: { severity?: string };
};

/** OSV accepts up to 1000 queries in one batch. */
export const OSV_BATCH_SIZE = 1000;

/**
 * Which PURLs (each carrying a version) have any known vulnerability. One request per
 * 1000 PURLs; returns the indexes of PURLs with at least one hit.
 */
export async function osvAffectedIndexes(purls: readonly string[]): Promise<Set<number>> {
  const hits = new Set<number>();
  for (let i = 0; i < purls.length; i += OSV_BATCH_SIZE) {
    const chunk = purls.slice(i, i + OSV_BATCH_SIZE);
    const json = await fetchJson<{ results: { vulns?: { id: string }[] }[] }>(
      "OSV",
      UPSTREAM.osvBatch,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ queries: chunk.map((purl) => ({ package: { purl } })) }),
      },
      30_000,
    );
    json.results.forEach((r, j) => {
      if (r.vulns?.length) hits.add(i + j);
    });
  }
  return hits;
}

/** Full OSV records affecting one versioned PURL, following pagination. */
export async function osvRecordsForPurl(purl: string, maxPages = 5): Promise<OsvRecord[]> {
  const out: OsvRecord[] = [];
  let pageToken: string | undefined;
  for (let page = 0; page < maxPages; page++) {
    const json = await fetchJson<{ vulns?: OsvRecord[]; next_page_token?: string }>(
      "OSV",
      UPSTREAM.osv,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          package: { purl },
          ...(pageToken ? { page_token: pageToken } : {}),
        }),
      },
    );
    out.push(...(json.vulns ?? []));
    pageToken = json.next_page_token;
    if (!pageToken) break;
  }
  return out;
}

// ---------------------------------------------------------------- cache

/**
 * Tiny per-instance TTL cache with in-flight de-duplication. Protects upstream quotas
 * (NVD in particular) from repeated page loads. Failures are never cached.
 */
export function cached<T>(ttlMs: number, load: () => Promise<T>): () => Promise<T> {
  let value: { at: number; data: T } | null = null;
  let inflight: Promise<T> | null = null;
  return async () => {
    if (value && Date.now() - value.at < ttlMs) return value.data;
    if (inflight) return inflight;
    inflight = load()
      .then((data) => {
        value = { at: Date.now(), data };
        return data;
      })
      .finally(() => {
        inflight = null;
      });
    return inflight;
  };
}
