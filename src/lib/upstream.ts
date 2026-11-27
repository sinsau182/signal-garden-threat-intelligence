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

export type NvdResponse = {
  totalResults: number;
  vulnerabilities: {
    cve: {
      id: string;
      published: string;
      descriptions: { lang: string; value: string }[];
      metrics?: { cvssMetricV31?: NvdCvss[]; cvssMetricV30?: NvdCvss[] };
    };
  }[];
};

export function fetchNvdRecent(apiKey: string | undefined, pageSize = 20): Promise<NvdResponse> {
  const headers: Record<string, string> = {};
  if (apiKey) headers["apiKey"] = apiKey;
  return fetchJson<NvdResponse>("NVD", `${UPSTREAM.nvd}?resultsPerPage=${pageSize}&startIndex=0`, {
    headers,
  });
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
