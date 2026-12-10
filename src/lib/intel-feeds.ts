/**
 * Fetchers for every threat feed in config/threat-feeds.json that has an implementation.
 * Holds URLs, auth headers and limits; parsing lives in `intel-parsers.ts`. No database
 * access, so the same code serves ingestion (feeds.server.ts), status probes, the admin
 * "Test" button and `bun run feeds:validate`.
 *
 * Secrets are read through `env`, never imported, so this module stays runtime-neutral.
 */
import {
  feedItems,
  mergeAttackItems,
  parseAttackBundle,
  parseCsafChanges,
  parseCsafDocument,
  parseCveDelta,
  parseEuvd,
  parseExploitDb,
  parseFeodo,
  parseGhsa,
  parseGithubPoc,
  parseMispManifest,
  parseOtx,
  parseRolieFeed,
  parseThreatFox,
  parseVulnCheckKev,
  type IntelItem,
} from "@/lib/intel-parsers";
import {
  fetchEpss,
  fetchJson,
  fetchKevCatalog,
  fetchNvd,
  fetchWithTimeout,
  queryOsvPackage,
  UPSTREAM,
} from "@/lib/upstream";

export type Env = (name: string) => string | undefined;

export type IntelFeed = {
  /** Registry id. */
  id: string;
  /** Env var without which the feed cannot run at all. Optional keys are read in `fetch`. */
  requiresKey?: string;
  /** Cheap reachability check URL (GET), for the feed status page. */
  probe: string;
  fetch: (env: Env) => Promise<IntelItem[]>;
};

const DAY_MS = 86_400_000;

async function fetchText(label: string, url: string, init?: RequestInit, timeoutMs = 30_000) {
  const res = await fetchWithTimeout(url, init, timeoutMs);
  if (!res.ok) throw new Error(`${label} HTTP ${res.status}`);
  return res.text();
}

/** Run `fn` over `items` with at most `n` in flight; failures are collected, not thrown. */
async function pool<T, R>(items: readonly T[], n: number, fn: (t: T) => Promise<R>) {
  const ok: R[] = [];
  const failed: string[] = [];
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(n, items.length) }, async () => {
      while (next < items.length) {
        const item = items[next++]!;
        try {
          ok.push(await fn(item));
        } catch (e) {
          failed.push(e instanceof Error ? e.message : String(e));
        }
      }
    }),
  );
  return { ok, failed };
}

/** Fetch several sub-feeds; fail only if every one failed. */
async function allOf(parts: (() => Promise<IntelItem[]>)[]): Promise<IntelItem[]> {
  const { ok, failed } = await pool(parts, parts.length, (p) => p());
  if (ok.length === 0) throw new Error(failed.join("; ") || "no sub-feed returned data");
  // A partial result is still useful; the failure is logged so it shows in the run output.
  for (const f of failed) console.warn(`[feeds] sub-feed failed: ${f}`);
  return ok.flat();
}

const githubHeaders = (env: Env): Record<string, string> => {
  const token = env("GITHUB_TOKEN");
  return {
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  };
};

// ---------------------------------------------------------------- CSAF providers

/**
 * CSAF 2.0 trusted providers polled by the `vendor-csaf` feed. Directory providers publish
 * `changes.csv`; ROLIE providers publish a JSON feed. Bosch PSIRT publishes no CSAF
 * provider-metadata.json yet, so it cannot be polled automatically.
 */
export const CSAF_PROVIDERS = [
  {
    vendor: "Siemens",
    rolie: "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json",
  },
  {
    vendor: "Red Hat",
    changes: "https://security.access.redhat.com/data/csaf/v2/advisories/changes.csv",
  },
  { vendor: "Cisco", changes: "https://www.cisco.com/.well-known/csaf/changes.csv" },
] as const;

/** Advisory documents fetched per provider per run (each is one request). */
const CSAF_DOCS_PER_PROVIDER = 10;

async function csafProvider(p: (typeof CSAF_PROVIDERS)[number]): Promise<IntelItem[]> {
  const latest =
    "rolie" in p
      ? parseRolieFeed(
          await fetchJson("CSAF ROLIE", p.rolie, undefined, 30_000),
          CSAF_DOCS_PER_PROVIDER,
        )
      : parseCsafChanges(
          await fetchText("CSAF changes", p.changes),
          p.changes,
          CSAF_DOCS_PER_PROVIDER,
        );
  const { ok, failed } = await pool(latest, 4, async (e) =>
    parseCsafDocument(await fetchJson("CSAF", e.url, undefined, 45_000), e.url, p.vendor),
  );
  if (ok.length === 0 && failed.length > 0) throw new Error(`${p.vendor}: ${failed[0]}`);
  if (failed.length > 0)
    console.warn(`[csaf] ${p.vendor}: ${failed.length} document(s) failed: ${failed[0]}`);
  return ok;
}

// ---------------------------------------------------------------- feeds

const rss =
  (source: string, kind: IntelItem["kind"], url: string, limit = 60) =>
  async () =>
    feedItems(source, kind, await fetchText(source, url), limit);

export const INTEL_FEEDS: Record<string, IntelFeed> = {
  cvelist: {
    id: "cvelist",
    probe: "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json",
    fetch: async () =>
      parseCveDelta(
        await fetchJson(
          "cvelistV5",
          "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json",
        ),
      ),
  },
  exploitdb: {
    id: "exploitdb",
    probe: "https://www.exploit-db.com/",
    fetch: async () =>
      parseExploitDb(
        await fetchText(
          "Exploit-DB",
          "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
          undefined,
          60_000,
        ),
        new Date(Date.now() - 60 * DAY_MS),
      ),
  },
  "distro-trackers": {
    id: "distro-trackers",
    probe: "https://www.debian.org/security/dsa.rdf",
    fetch: () =>
      allOf([
        rss("distro-trackers", "advisory", "https://www.debian.org/security/dsa.rdf"),
        rss("distro-trackers", "advisory", "https://ubuntu.com/security/notices/rss.xml"),
      ]),
  },
  "cisa-ics": {
    id: "cisa-ics",
    probe: "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
    fetch: rss(
      "cisa-ics",
      "advisory",
      "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
      100,
    ),
  },
  euvd: {
    id: "euvd",
    probe: "https://euvdservices.enisa.europa.eu/api/lastvulnerabilities",
    fetch: () =>
      allOf([
        async () =>
          parseEuvd(
            await fetchJson("EUVD", "https://euvdservices.enisa.europa.eu/api/lastvulnerabilities"),
          ),
        async () =>
          parseEuvd(
            await fetchJson(
              "EUVD",
              "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities",
            ),
            true,
          ),
      ]),
  },
  "cert-bund": {
    id: "cert-bund",
    probe: "https://wid.cert-bund.de/content/public/securityAdvisory/rss",
    fetch: () =>
      allOf([
        rss(
          "cert-bund",
          "advisory",
          "https://wid.cert-bund.de/content/public/securityAdvisory/rss",
          100,
        ),
        rss("cert-bund", "advisory", "https://www.kb.cert.org/vuls/atomfeed/"),
      ]),
  },
  "vendor-csaf": {
    id: "vendor-csaf",
    probe: "https://www.cisco.com/.well-known/csaf/provider-metadata.json",
    fetch: () => allOf(CSAF_PROVIDERS.map((p) => () => csafProvider(p))),
  },
  attack: {
    id: "attack",
    probe: "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json",
    // ICS and Mobile model vehicles, ECUs and head units; Enterprise is the only matrix
    // whose groups cite the CVEs they exploit (threat actor graph). Enterprise is ~55 MB:
    // fine on the vSOC server, set VSOC_ATTACK_ENTERPRISE=0 where memory is tight.
    fetch: async () =>
      mergeAttackItems(
        await allOf(
          (process.env["VSOC_ATTACK_ENTERPRISE"] === "0"
            ? (["ics", "mobile"] as const)
            : (["ics", "mobile", "enterprise"] as const)
          ).map(
            (m) => async () =>
              parseAttackBundle(
                await fetchJson(
                  "ATT&CK",
                  `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/${m}-attack/${m}-attack.json`,
                  undefined,
                  120_000,
                ),
                m,
              ),
          ),
        ),
      ),
  },
  "misp-circl": {
    id: "misp-circl",
    probe: "https://www.circl.lu/doc/misp/feed-osint/",
    fetch: async () =>
      parseMispManifest(
        await fetchJson(
          "CIRCL",
          "https://www.circl.lu/doc/misp/feed-osint/manifest.json",
          undefined,
          60_000,
        ),
      ),
  },
  "news-rss": {
    id: "news-rss",
    probe: "https://www.bleepingcomputer.com/feed/",
    fetch: () =>
      allOf([
        rss("news-rss", "news", "https://www.bleepingcomputer.com/feed/", 40),
        rss("news-rss", "news", "https://therecord.media/feed", 40),
        rss("news-rss", "news", "https://www.securityweek.com/feed/", 40),
      ]),
  },
  ghsa: {
    id: "ghsa",
    // GITHUB_TOKEN is optional: anonymous calls work at 60 requests/hour.
    probe: "https://api.github.com/advisories?per_page=1",
    fetch: async (env) =>
      parseGhsa(
        await fetchJson(
          "GHSA",
          "https://api.github.com/advisories?per_page=100&sort=updated&direction=desc",
          {
            headers: githubHeaders(env),
          },
        ),
      ),
  },
  "github-poc": {
    id: "github-poc",
    probe: "https://api.github.com/rate_limit",
    fetch: async (env) => {
      const since = new Date(Date.now() - 3 * DAY_MS).toISOString().slice(0, 10);
      const q = encodeURIComponent(`CVE- in:name,description created:>=${since}`);
      return parseGithubPoc(
        await fetchJson(
          "GitHub search",
          `https://api.github.com/search/repositories?q=${q}&sort=updated&order=desc&per_page=100`,
          { headers: githubHeaders(env) },
        ),
      );
    },
  },
  abusech: {
    id: "abusech",
    // Feodo Tracker is keyless; ThreatFox joins in when ABUSECH_AUTH_KEY is set.
    probe: "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
    fetch: (env) => {
      const key = env("ABUSECH_AUTH_KEY");
      return allOf([
        async () =>
          parseFeodo(
            await fetchJson("Feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.json"),
          ),
        ...(key
          ? [
              async () =>
                parseThreatFox(
                  await fetchJson("ThreatFox", "https://threatfox-api.abuse.ch/api/v1/", {
                    method: "POST",
                    headers: { "auth-key": key, "content-type": "application/json" },
                    body: JSON.stringify({ query: "get_iocs", days: 1 }),
                  }),
                ),
            ]
          : []),
      ]);
    },
  },
  otx: {
    id: "otx",
    requiresKey: "OTX_API_KEY",
    probe: "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=1",
    fetch: async (env) => {
      const since = new Date(Date.now() - 7 * DAY_MS).toISOString();
      return parseOtx(
        await fetchJson(
          "OTX",
          `https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=${encodeURIComponent(since)}`,
          { headers: { "x-otx-api-key": env("OTX_API_KEY") ?? "" } },
        ),
      );
    },
  },
  "vulncheck-kev": {
    id: "vulncheck-kev",
    requiresKey: "VULNCHECK_API_KEY",
    probe: "https://api.vulncheck.com/v3/index",
    fetch: async (env) =>
      parseVulnCheckKev(
        await fetchJson("VulnCheck", "https://api.vulncheck.com/v3/index/vulncheck-kev?limit=100", {
          headers: { authorization: `Bearer ${env("VULNCHECK_API_KEY") ?? ""}` },
        }),
      ),
  },
};

// ---------------------------------------------------------------- validation

export type FeedCheck = {
  id: string;
  ok: boolean;
  /** Set when the feed could not be tried. */
  skipped?: "no-implementation" | "key-required" | "on-demand";
  items: number;
  ms: number;
  sample: { title: string; url: string | null; published: string | null; cves: string[] }[];
  error?: string;
};

/** On-demand lookup services: they have no feed to poll, only per-indicator queries. */
export const ON_DEMAND = new Set(["greynoise", "virustotal"]);

/** Live checks for the four core feeds, which ingest through dedicated adapters. */
const CORE_CHECKS: Record<string, (env: Env) => Promise<FeedCheck["sample"]>> = {
  kev: async () => {
    const c = await fetchKevCatalog();
    if (c.vulnerabilities.length === 0) throw new Error("KEV catalog is empty");
    return c.vulnerabilities.slice(-5).map((v) => ({
      title: `${v.cveID} ${v.vulnerabilityName}`,
      url: UPSTREAM.kev,
      published: v.dateAdded,
      cves: [v.cveID],
    }));
  },
  epss: async () => {
    const s = await fetchEpss(["CVE-2021-44228", "CVE-2014-0160"]);
    if (s.length === 0) throw new Error("EPSS returned no scores");
    return s.map((x) => ({
      title: `${x.cve} EPSS ${x.epss}`,
      url: UPSTREAM.epss,
      published: null,
      cves: [x.cve],
    }));
  },
  nvd: async (env) => {
    const r = await fetchNvd(env("NVD_API_KEY") || undefined, "cveId=CVE-2021-44228");
    if (r.totalResults === 0) throw new Error("NVD returned no record for CVE-2021-44228");
    return r.vulnerabilities.map(({ cve }) => ({
      title: cve.id,
      url: UPSTREAM.nvd,
      published: cve.published,
      cves: [cve.id],
    }));
  },
  osv: async () => {
    const v = await queryOsvPackage({
      name: "org.apache.logging.log4j:log4j-core",
      ecosystem: "Maven",
      version: "2.14.1",
    });
    if (v.length === 0) throw new Error("OSV returned no advisories for log4j-core 2.14.1");
    return v
      .slice(0, 5)
      .map((x) => ({ title: x.id, url: UPSTREAM.osv, published: null, cves: x.aliases ?? [] }));
  },
};

/** Whether a feed has any implementation: an ingestion fetcher or a core adapter. */
export const isImplemented = (id: string) => id in INTEL_FEEDS || id in CORE_CHECKS;

/**
 * Fetch one feed live and check it parses into at least one item. Nothing is stored.
 * Used by the admin "Test" button and `bun run feeds:validate`.
 */
export async function validateFeed(id: string, env: Env): Promise<FeedCheck> {
  const started = Date.now();
  const base = { id, items: 0, sample: [] as FeedCheck["sample"] };
  if (ON_DEMAND.has(id)) return { ...base, ok: true, skipped: "on-demand", ms: 0 };
  const feed = INTEL_FEEDS[id];
  const core = CORE_CHECKS[id];
  if (!feed && !core) return { ...base, ok: false, skipped: "no-implementation", ms: 0 };
  if (feed?.requiresKey && !env(feed.requiresKey))
    return { ...base, ok: true, skipped: "key-required", ms: 0, error: `set ${feed.requiresKey}` };
  try {
    if (core) {
      const sample = await core(env);
      return { ...base, ok: true, items: sample.length, sample, ms: Date.now() - started };
    }
    const items = await feed!.fetch(env);
    const ms = Date.now() - started;
    if (items.length === 0)
      return { ...base, ok: false, ms, error: "feed parsed but returned no items" };
    const bad = items.find((i) => !i.id || !i.title);
    if (bad)
      return { ...base, ok: false, ms, items: items.length, error: "item without id or title" };
    return {
      ...base,
      ok: true,
      ms,
      items: items.length,
      sample: items
        .slice(0, 5)
        .map((i) => ({ title: i.title, url: i.url, published: i.published, cves: i.cves })),
    };
  } catch (e) {
    return {
      ...base,
      ok: false,
      ms: Date.now() - started,
      error: e instanceof Error ? e.message : String(e),
    };
  }
}
