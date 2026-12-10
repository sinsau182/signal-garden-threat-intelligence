/**
 * Pure parsers for the threat feeds in config/threat-feeds.json. Each turns one upstream
 * payload into `IntelItem`s, the common shape stored in `intel_items`. No I/O here, so every
 * parser is unit-tested against fixtures (src/test/intel-parsers.test.ts).
 */
import { XMLParser } from "fast-xml-parser";

export const INTEL_KINDS = [
  "advisory",
  "cve",
  "exploit",
  "poc",
  "ioc",
  "ttp",
  "actor",
  "news",
] as const;
export type IntelKind = (typeof INTEL_KINDS)[number];

export type IntelItem = {
  /** Registry feed id (config/threat-feeds.json). */
  source: string;
  /** Upstream id, unique within the source. */
  id: string;
  kind: IntelKind;
  title: string;
  url: string | null;
  /** ISO timestamp, or null when the upstream gives none. */
  published: string | null;
  cves: string[];
  severity: string | null;
  summary: string | null;
  data?: Record<string, unknown>;
};

// ---------------------------------------------------------------- helpers

const CVE_RE = /CVE-\d{4}-\d{4,}/gi;

/** Unique, upper-cased CVE ids found anywhere in the given strings. */
export function extractCves(...texts: (string | null | undefined)[]): string[] {
  const out = new Set<string>();
  for (const t of texts) for (const m of (t ?? "").match(CVE_RE) ?? []) out.add(m.toUpperCase());
  return [...out];
}

const ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
};

/** Plain text from an HTML fragment, collapsed and cut to `max` characters. */
export function stripHtml(html: string | null | undefined, max = 500): string | null {
  if (!html) return null;
  const s = html
    .replace(/<!\[CDATA\[|\]\]>/g, "")
    .replace(/<[^>]*>/g, " ")
    .replace(/&(#\d+|#x[0-9a-f]+|[a-z]+);/gi, (m, e: string) => {
      if (e[0] === "#") {
        const code = e[1]?.toLowerCase() === "x" ? parseInt(e.slice(2), 16) : Number(e.slice(1));
        return Number.isFinite(code) ? String.fromCodePoint(code) : m;
      }
      return ENTITIES[e.toLowerCase()] ?? m;
    })
    .replace(/\s+/g, " ")
    .trim();
  if (!s) return null;
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** ISO string for any parseable date, else null. */
export function isoDate(v: unknown): string | null {
  if (typeof v !== "string" && typeof v !== "number") return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const arr = <T = unknown>(v: unknown): T[] =>
  v === undefined || v === null ? [] : Array.isArray(v) ? (v as T[]) : [v as T];

/** Text content of a parsed XML node: a string, `{ "#text" }`, or the first of an array. */
function text(v: unknown): string | null {
  if (v === undefined || v === null) return null;
  if (typeof v === "string") return v.trim() || null;
  if (typeof v === "number") return String(v);
  if (Array.isArray(v)) return text(v[0]);
  if (isObj(v)) return text(v["#text"]);
  return null;
}

function str(v: unknown): string | null {
  return typeof v === "string" && v.trim() ? v.trim() : null;
}

const xml = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  removeNSPrefix: true,
  processEntities: true,
  htmlEntities: true,
});

/** Parse untrusted XML. Throws on input that is not XML at all. */
export function parseXml(body: string): Record<string, unknown> {
  const out = xml.parse(body) as unknown;
  if (!isObj(out)) throw new Error("not an XML document");
  return out;
}

// ---------------------------------------------------------------- RSS / RDF / Atom

export type FeedEntry = {
  id: string;
  title: string;
  url: string | null;
  published: string | null;
  summary: string | null;
  /** Raw description/content HTML, for CVE extraction. */
  body: string;
};

function atomLink(v: unknown): string | null {
  const links = arr<unknown>(v);
  const pick =
    links.find((l) => isObj(l) && (l["@_rel"] === undefined || l["@_rel"] === "alternate")) ??
    links[0];
  if (isObj(pick)) return str(pick["@_href"]);
  return text(pick);
}

/** Entries of an RSS 2.0, RSS 1.0 (RDF) or Atom document, newest first when dated. */
export function parseFeed(body: string): FeedEntry[] {
  const doc = parseXml(body);
  let raw: Record<string, unknown>[] = [];
  const rss = doc["rss"];
  const rdf = doc["RDF"];
  const atom = doc["feed"];
  if (isObj(rss) && isObj(rss["channel"])) raw = arr(rss["channel"]["item"]);
  else if (isObj(rdf)) raw = arr(rdf["item"]);
  else if (isObj(atom)) raw = arr(atom["entry"]);
  else throw new Error("not an RSS, RDF or Atom feed");

  const entries = raw.filter(isObj).map((it, i) => {
    const url = isObj(atom) ? atomLink(it["link"]) : (text(it["link"]) ?? atomLink(it["link"]));
    const bodyHtml =
      text(it["encoded"]) ?? text(it["description"]) ?? text(it["summary"]) ?? text(it["content"]);
    const title = stripHtml(text(it["title"]), 300) ?? "(untitled)";
    const about = isObj(it) ? str(it["@_about"]) : null;
    return {
      id: text(it["guid"]) ?? text(it["id"]) ?? about ?? url ?? `${title}#${i}`,
      title,
      url,
      published: isoDate(
        text(it["pubDate"]) ??
          text(it["date"]) ??
          text(it["published"]) ??
          text(it["updated"]) ??
          text(it["issued"]),
      ),
      summary: stripHtml(bodyHtml),
      body: bodyHtml ?? "",
    };
  });
  return entries.sort((a, b) => (b.published ?? "").localeCompare(a.published ?? ""));
}

/** A feed as `IntelItem`s of one kind. */
export function feedItems(
  source: string,
  kind: IntelKind,
  body: string,
  limit = 100,
  extra?: (e: FeedEntry) => Partial<IntelItem>,
): IntelItem[] {
  return parseFeed(body)
    .slice(0, limit)
    .map((e) => ({
      source,
      id: e.id.slice(0, 500),
      kind,
      title: e.title,
      url: e.url,
      published: e.published,
      cves: extractCves(e.title, e.body),
      severity: null,
      summary: e.summary,
      ...extra?.(e),
    }));
}

// ---------------------------------------------------------------- CSV

/** RFC 4180 CSV: quoted fields may hold commas, quotes ("") and newlines. */
export function parseCsv(body: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (quoted) {
      if (c === '"') {
        if (body[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && body[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += c;
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.length > 1 || r[0] !== "");
}

/** CSV with a header row, as objects keyed by header. */
export function csvObjects(body: string): Record<string, string>[] {
  const [head, ...rows] = parseCsv(body);
  if (!head) return [];
  return rows.map((r) => Object.fromEntries(head.map((h, i) => [h.trim(), r[i] ?? ""])));
}

// ---------------------------------------------------------------- cvelistV5

type CveDelta = {
  fetchTime?: string;
  new?: { cveId: string; cveOrgLink?: string; dateUpdated?: string }[];
  updated?: { cveId: string; cveOrgLink?: string; dateUpdated?: string }[];
};

/** cvelistV5 `cves/delta.json`: CVE records published or changed in the latest sync. */
export function parseCveDelta(json: unknown): IntelItem[] {
  if (!isObj(json)) throw new Error("cvelist delta is not an object");
  const d = json as CveDelta;
  const out: IntelItem[] = [];
  for (const [change, list] of [
    ["new", d.new],
    ["updated", d.updated],
  ] as const) {
    for (const c of list ?? []) {
      if (!/^CVE-\d{4}-\d{4,}$/.test(c.cveId)) continue;
      out.push({
        source: "cvelist",
        id: c.cveId,
        kind: "cve",
        title: `${c.cveId} ${change === "new" ? "published" : "updated"}`,
        url: c.cveOrgLink ?? `https://www.cve.org/CVERecord?id=${c.cveId}`,
        published: isoDate(c.dateUpdated) ?? isoDate(d.fetchTime),
        cves: [c.cveId],
        severity: null,
        summary: null,
        data: { change },
      });
    }
  }
  return out;
}

// ---------------------------------------------------------------- Exploit-DB

/** Exploit-DB `files_exploits.csv`: exploits added on or after `since`, newest first. */
export function parseExploitDb(body: string, since: Date, limit = 300): IntelItem[] {
  const cutoff = since.toISOString().slice(0, 10);
  return csvObjects(body)
    .filter((r) => r["id"] && (r["date_added"] ?? "") >= cutoff)
    .sort((a, b) => (b["date_added"] ?? "").localeCompare(a["date_added"] ?? ""))
    .slice(0, limit)
    .map((r) => ({
      source: "exploitdb",
      id: `EDB-${r["id"]}`,
      kind: "exploit" as const,
      title: r["description"] || `Exploit ${r["id"]}`,
      url: `https://www.exploit-db.com/exploits/${r["id"]}`,
      published: isoDate(r["date_published"] || r["date_added"]),
      cves: extractCves(r["codes"]),
      severity: null,
      summary: [r["type"], r["platform"]].filter(Boolean).join(" · ") || null,
      data: { verified: r["verified"] === "1", author: r["author"] || null },
    }));
}

// ---------------------------------------------------------------- ENISA EUVD

type EuvdRecord = {
  id: string;
  description?: string;
  datePublished?: string;
  dateUpdated?: string;
  baseScore?: number;
  aliases?: string;
  references?: string;
  exploitedSince?: string;
};

const cvss3Band = (s: number | null | undefined) =>
  s === null || s === undefined || s <= 0
    ? null
    : s >= 9
      ? "critical"
      : s >= 7
        ? "high"
        : s >= 4
          ? "medium"
          : "low";

/** EUVD `/api/lastvulnerabilities` or `/api/exploitedvulnerabilities`. */
export function parseEuvd(json: unknown, exploited = false): IntelItem[] {
  if (!Array.isArray(json)) throw new Error("EUVD response is not an array");
  return (json as EuvdRecord[])
    .filter((r) => isObj(r) && typeof r.id === "string")
    .map((r) => ({
      source: "euvd",
      id: r.id,
      kind: "advisory" as const,
      title: `${r.id}${extractCves(r.aliases)[0] ? ` (${extractCves(r.aliases)[0]})` : ""}`,
      url: `https://euvd.enisa.europa.eu/vulnerability/${r.id}`,
      published: isoDate(r.datePublished) ?? isoDate(r.dateUpdated),
      cves: extractCves(r.aliases),
      severity: cvss3Band(r.baseScore),
      summary: stripHtml(r.description),
      data: {
        cvss: r.baseScore ?? null,
        exploited: exploited || Boolean(r.exploitedSince),
      },
    }));
}

// ---------------------------------------------------------------- CSAF

/** Newest advisory URLs from a CSAF `changes.csv` (path,timestamp), resolved against `base`. */
export function parseCsafChanges(body: string, base: string, limit: number) {
  return parseCsv(body)
    .filter((r) => r[0] && r[1])
    .map((r) => ({ url: new URL(r[0]!, base).toString(), updated: isoDate(r[1]) }))
    .sort((a, b) => (b.updated ?? "").localeCompare(a.updated ?? ""))
    .slice(0, limit);
}

/** Newest advisory URLs from a CSAF ROLIE feed. */
export function parseRolieFeed(json: unknown, limit: number) {
  const feed = isObj(json) && isObj(json["feed"]) ? json["feed"] : null;
  if (!feed) throw new Error("not a ROLIE feed");
  return arr<Record<string, unknown>>(feed["entry"])
    .filter(isObj)
    .map((e) => {
      const content = isObj(e["content"]) ? e["content"] : {};
      const link = arr<Record<string, unknown>>(e["link"]).find(
        (l) => isObj(l) && l["rel"] === "self",
      );
      return {
        url: str(content["src"]) ?? (link ? str(link["href"]) : null),
        updated: isoDate(e["updated"]) ?? isoDate(e["published"]),
      };
    })
    .filter((e): e is { url: string; updated: string | null } => e.url !== null)
    .sort((a, b) => (b.updated ?? "").localeCompare(a.updated ?? ""))
    .slice(0, limit);
}

/** One CSAF 2.0 document as an advisory item. */
export function parseCsafDocument(json: unknown, url: string, vendor: string): IntelItem {
  if (!isObj(json) || !isObj(json["document"])) throw new Error("not a CSAF document");
  const doc = json["document"];
  const tracking = isObj(doc["tracking"]) ? doc["tracking"] : {};
  const vulns = arr<Record<string, unknown>>(json["vulnerabilities"]).filter(isObj);
  let maxScore: number | null = null;
  for (const v of vulns)
    for (const s of arr<Record<string, unknown>>(v["scores"]).filter(isObj)) {
      const c = isObj(s["cvss_v3"]) ? s["cvss_v3"] : isObj(s["cvss_v4"]) ? s["cvss_v4"] : null;
      const score = c ? Number(c["baseScore"]) : NaN;
      if (Number.isFinite(score)) maxScore = Math.max(maxScore ?? 0, score);
    }
  const aggregate = isObj(doc["aggregate_severity"])
    ? str(doc["aggregate_severity"]["text"])
    : null;
  const id = str(tracking["id"]) ?? url;
  const self = arr<Record<string, unknown>>(doc["references"]).find(
    (r) => isObj(r) && r["category"] === "self" && String(r["url"]).startsWith("http"),
  );
  return {
    source: "vendor-csaf",
    id: `${vendor}:${id}`,
    kind: "advisory",
    title: (() => {
      const t = str(doc["title"]) ?? "CSAF advisory";
      return t.toLowerCase().startsWith(id.toLowerCase()) ? t : `${id}: ${t}`;
    })(),
    url: (self ? str(self["url"]) : null) ?? url,
    published:
      isoDate(tracking["current_release_date"]) ?? isoDate(tracking["initial_release_date"]),
    cves: [...new Set(vulns.map((v) => str(v["cve"])).filter((c): c is string => !!c))],
    severity: cvss3Band(maxScore) ?? aggregate?.toLowerCase() ?? null,
    summary: stripHtml(
      arr<Record<string, unknown>>(doc["notes"])
        .filter(isObj)
        .find((n) => n["category"] === "summary" || n["category"] === "description")?.["text"] as
        string | undefined,
    ),
    data: { vendor, cvss: maxScore },
  };
}

// ---------------------------------------------------------------- MITRE ATT&CK (STIX 2.1)

type StixObject = Record<string, unknown> & { type: string; id: string };

/**
 * Techniques and groups from an ATT&CK STIX bundle, skipping revoked and deprecated objects.
 * A group's `data.uses` lists the technique ids its STIX "uses" relationships point to.
 */
export function parseAttackBundle(json: unknown, matrix: string): IntelItem[] {
  if (!isObj(json) || !Array.isArray(json["objects"])) throw new Error("not a STIX bundle");
  const objects = (json["objects"] as StixObject[]).filter(
    (o) => isObj(o) && o["revoked"] !== true && o["x_mitre_deprecated"] !== true,
  );
  const extIds = new Map<string, string>();
  const uses = new Map<string, Set<string>>();
  // CVEs a group is documented exploiting: ATT&CK has no CVE field, but its own text cites
  // them ("APT41 exploited CVE-2019-19781"), on the group, on its "uses" relationships and
  // on campaigns attributed to it.
  const cveText = new Map<string, string[]>();
  const addText = (ref: string, text: unknown) => {
    if (typeof text !== "string" || !/CVE-/i.test(text)) return;
    cveText.set(ref, [...(cveText.get(ref) ?? []), text]);
  };
  const campaignOf = new Map<string, string>();
  for (const o of objects) {
    if (o.type !== "relationship") continue;
    const src = o["source_ref"];
    const dst = o["target_ref"];
    if (typeof src !== "string" || typeof dst !== "string") continue;
    if (o["relationship_type"] === "attributed-to" && src.startsWith("campaign--"))
      campaignOf.set(src, dst);
  }
  /** The group a STIX object speaks for: a group itself, or the group a campaign is attributed to. */
  const groupOf = (ref: string) =>
    ref.startsWith("intrusion-set--")
      ? ref
      : ref.startsWith("campaign--")
        ? (campaignOf.get(ref) ?? null)
        : null;
  for (const o of objects) {
    if (o.type === "relationship" && o["relationship_type"] === "uses") {
      const src = o["source_ref"];
      const dst = o["target_ref"];
      if (typeof src !== "string" || typeof dst !== "string") continue;
      const group = groupOf(src);
      if (!group) continue;
      addText(group, o["description"]);
      if (src === group && dst.startsWith("attack-pattern--")) {
        let set = uses.get(group);
        if (!set) uses.set(group, (set = new Set()));
        set.add(dst);
      }
    } else if (o.type === "intrusion-set") addText(o.id, o["description"]);
    else if (o.type === "campaign") {
      const group = groupOf(o.id);
      if (group) addText(group, o["description"]);
    }
  }
  const out: IntelItem[] = [];
  for (const o of objects) {
    const kind = o.type === "attack-pattern" ? "ttp" : o.type === "intrusion-set" ? "actor" : null;
    if (!kind) continue;
    const ref = arr<Record<string, unknown>>(o["external_references"]).find(
      (r) =>
        isObj(r) && r["source_name"] === "mitre-attack" && typeof r["external_id"] === "string",
    );
    if (!ref) continue;
    const extId = String(ref["external_id"]);
    extIds.set(o.id, extId);
    const tactics = arr<Record<string, unknown>>(o["kill_chain_phases"])
      .filter(isObj)
      .map((p) => String(p["phase_name"]));
    out.push({
      source: "attack",
      id: extId,
      kind,
      title: `${extId} ${str(o["name"]) ?? ""}`.trim(),
      url: str(ref["url"]),
      published: isoDate(o["modified"]) ?? isoDate(o["created"]),
      cves: kind === "actor" ? extractCves(...(cveText.get(o.id) ?? [])).sort() : [],
      severity: null,
      summary: stripHtml(str(o["description"]), 400),
      data: {
        matrix,
        tactics,
        aliases: arr<string>(o["aliases"]),
        platforms: arr<string>(o["x_mitre_platforms"]),
        ...(kind === "actor" ? { stixId: o.id } : {}),
      },
    });
  }
  // Resolve relationships once every kept technique has its ATT&CK id.
  for (const item of out) {
    const stixId = item.data?.["stixId"];
    if (typeof stixId !== "string") continue;
    const ids = [...(uses.get(stixId) ?? [])]
      .map((ref) => extIds.get(ref))
      .filter((t): t is string => !!t && t.startsWith("T"));
    delete item.data!["stixId"];
    item.data!["uses"] = [...new Set(ids)].sort();
  }
  return out;
}

/**
 * One item per ATT&CK id across matrices. A group (G0034 Sandworm) appears in several
 * matrices with different techniques; keep the union of techniques, CVEs and matrices.
 */
export function mergeAttackItems(items: readonly IntelItem[]): IntelItem[] {
  const out = new Map<string, IntelItem>();
  const list = (v: unknown) => (Array.isArray(v) ? (v as string[]) : []);
  for (const i of items) {
    const prev = out.get(i.id);
    const matrices = [...new Set([...list(prev?.data?.["matrices"]), String(i.data?.["matrix"])])];
    if (!prev) {
      out.set(i.id, { ...i, data: { ...i.data, matrices } });
      continue;
    }
    const union = (k: string) =>
      [...new Set([...list(prev.data?.[k]), ...list(i.data?.[k])])].sort();
    out.set(i.id, {
      ...prev,
      cves: [...new Set([...prev.cves, ...i.cves])].sort(),
      data: {
        ...prev.data,
        matrices,
        uses: union("uses"),
        tactics: union("tactics"),
        aliases: union("aliases"),
        platforms: union("platforms"),
      },
    });
  }
  return [...out.values()];
}

// ---------------------------------------------------------------- MISP / CIRCL OSINT

type MispManifestEvent = {
  info?: string;
  date?: string;
  timestamp?: string | number;
  threat_level_id?: string | number;
  Orgc?: { name?: string };
  Tag?: { name?: string }[];
};

const MISP_THREAT: Record<string, string> = { "1": "high", "2": "medium", "3": "low" };

/** CIRCL OSINT feed `manifest.json`: the newest events (by timestamp). */
export function parseMispManifest(json: unknown, limit = 100): IntelItem[] {
  if (!isObj(json)) throw new Error("MISP manifest is not an object");
  return Object.entries(json as Record<string, MispManifestEvent>)
    .filter(([, e]) => isObj(e))
    .map(([uuid, e]) => ({ uuid, e, ts: Number(e.timestamp ?? 0) }))
    .sort((a, b) => b.ts - a.ts)
    .slice(0, limit)
    .map(({ uuid, e, ts }) => ({
      source: "misp-circl",
      id: uuid,
      kind: "ioc" as const,
      title: e.info?.trim() || `MISP event ${uuid}`,
      url: `https://www.circl.lu/doc/misp/feed-osint/${uuid}.json`,
      published: ts > 0 ? new Date(ts * 1000).toISOString() : isoDate(e.date),
      cves: extractCves(e.info),
      severity: MISP_THREAT[String(e.threat_level_id ?? "")] ?? null,
      summary: e.Orgc?.name ? `Shared by ${e.Orgc.name}` : null,
      data: {
        tags: (e.Tag ?? []).map((t) => t.name).filter(Boolean),
      },
    }));
}

// ---------------------------------------------------------------- GitHub

type GhsaRecord = {
  ghsa_id: string;
  cve_id?: string | null;
  html_url?: string;
  summary?: string;
  description?: string;
  severity?: string;
  published_at?: string;
  updated_at?: string;
  cvss?: { score?: number | null } | null;
  vulnerabilities?: { package?: { ecosystem?: string; name?: string } }[];
};

/** GitHub global advisories (`GET /advisories`). */
export function parseGhsa(json: unknown): IntelItem[] {
  if (!Array.isArray(json)) throw new Error("GHSA response is not an array");
  return (json as GhsaRecord[])
    .filter((a) => isObj(a) && typeof a.ghsa_id === "string")
    .map((a) => ({
      source: "ghsa",
      id: a.ghsa_id,
      kind: "advisory" as const,
      title: `${a.ghsa_id}: ${a.summary ?? ""}`.trim(),
      url: a.html_url ?? `https://github.com/advisories/${a.ghsa_id}`,
      published: isoDate(a.updated_at) ?? isoDate(a.published_at),
      cves: a.cve_id ? [a.cve_id] : [],
      severity: a.severity && a.severity !== "unknown" ? a.severity : null,
      summary: stripHtml(a.description, 400),
      data: {
        cvss: a.cvss?.score ?? null,
        packages: (a.vulnerabilities ?? [])
          .map((v) => (v.package ? `${v.package.ecosystem}:${v.package.name}` : null))
          .filter(Boolean),
      },
    }));
}

type GhRepo = {
  id: number;
  full_name: string;
  html_url: string;
  description?: string | null;
  created_at?: string;
  stargazers_count?: number;
};

/** GitHub repository search for new CVE proof-of-concept repositories. */
export function parseGithubPoc(json: unknown): IntelItem[] {
  if (!isObj(json) || !Array.isArray(json["items"]))
    throw new Error("GitHub search response has no items");
  return (json["items"] as GhRepo[])
    .map((r) => ({ r, cves: extractCves(r.full_name, r.description) }))
    .filter(({ cves }) => cves.length > 0)
    .map(({ r, cves }) => ({
      source: "github-poc",
      id: String(r.id),
      kind: "poc" as const,
      title: r.full_name,
      url: r.html_url,
      published: isoDate(r.created_at),
      cves,
      severity: null,
      summary: stripHtml(r.description, 300),
      data: { stars: r.stargazers_count ?? 0 },
    }));
}

// ---------------------------------------------------------------- abuse.ch

type FeodoEntry = {
  ip_address: string;
  port?: number;
  status?: string;
  malware?: string;
  first_seen?: string;
  last_online?: string;
  country?: string;
};

/** Feodo Tracker botnet C2 blocklist (keyless JSON). */
export function parseFeodo(json: unknown): IntelItem[] {
  if (!Array.isArray(json)) throw new Error("Feodo blocklist is not an array");
  return (json as FeodoEntry[])
    .filter((e) => isObj(e) && typeof e.ip_address === "string")
    .map((e) => ({
      source: "abusech",
      id: `feodo:${e.ip_address}:${e.port ?? ""}`,
      kind: "ioc" as const,
      title: `${e.malware ?? "Botnet"} C2 ${e.ip_address}${e.port ? `:${e.port}` : ""}`,
      url: `https://feodotracker.abuse.ch/browse/host/${e.ip_address}/`,
      published: isoDate(e.first_seen?.replace(" ", "T") + "Z"),
      cves: [],
      severity: e.status === "online" ? "high" : "low",
      summary: [e.status, e.country].filter(Boolean).join(" · ") || null,
      data: { ioc: e.ip_address, type: "ip:port", tracker: "feodo" },
    }));
}

type ThreatFoxIoc = {
  id: string | number;
  ioc: string;
  ioc_type?: string;
  threat_type?: string;
  malware_printable?: string;
  confidence_level?: number;
  first_seen?: string;
  tags?: string[] | null;
};

/** ThreatFox API `get_iocs` (needs ABUSECH_AUTH_KEY). */
export function parseThreatFox(json: unknown): IntelItem[] {
  if (!isObj(json)) throw new Error("ThreatFox response is not an object");
  if (json["query_status"] !== "ok")
    throw new Error(`ThreatFox query_status ${String(json["query_status"])}`);
  return arr<ThreatFoxIoc>(json["data"])
    .filter((i) => isObj(i) && typeof i.ioc === "string")
    .map((i) => ({
      source: "abusech",
      id: `threatfox:${i.id}`,
      kind: "ioc" as const,
      title: `${i.malware_printable ?? "Malware"} ${i.ioc_type ?? "IOC"} ${i.ioc}`,
      url: `https://threatfox.abuse.ch/ioc/${i.id}/`,
      published: isoDate(i.first_seen?.replace(" UTC", "Z").replace(" ", "T")),
      cves: [],
      severity: (i.confidence_level ?? 0) >= 75 ? "high" : "medium",
      summary: i.threat_type ?? null,
      data: { ioc: i.ioc, type: i.ioc_type ?? null, tracker: "threatfox", tags: i.tags ?? [] },
    }));
}

// ---------------------------------------------------------------- AlienVault OTX

type OtxPulse = {
  id: string;
  name: string;
  description?: string;
  modified?: string;
  created?: string;
  tags?: string[];
  attack_ids?: { id?: string }[] | string[];
  indicators?: { type?: string; indicator?: string }[];
  adversary?: string;
};

/** OTX `/api/v1/pulses/subscribed`. */
export function parseOtx(json: unknown): IntelItem[] {
  if (!isObj(json) || !Array.isArray(json["results"]))
    throw new Error("OTX response has no results");
  return (json["results"] as OtxPulse[]).map((p) => ({
    source: "otx",
    id: p.id,
    kind: "ioc" as const,
    title: p.name,
    url: `https://otx.alienvault.com/pulse/${p.id}`,
    published: isoDate(p.modified) ?? isoDate(p.created),
    cves: extractCves(
      p.name,
      p.description,
      ...(p.indicators ?? []).filter((i) => i.type === "CVE").map((i) => i.indicator),
    ),
    severity: null,
    summary: stripHtml(p.description, 400),
    data: {
      tags: p.tags ?? [],
      adversary: p.adversary || null,
      indicators: (p.indicators ?? []).length,
      attack: (p.attack_ids ?? []).map((a) => (typeof a === "string" ? a : a.id)).filter(Boolean),
    },
  }));
}

// ---------------------------------------------------------------- VulnCheck KEV

type VulnCheckKev = {
  cve?: string[];
  vendorProject?: string;
  product?: string;
  shortDescription?: string;
  vulnerabilityName?: string;
  date_added?: string;
  knownRansomwareCampaignUse?: string;
};

/** VulnCheck KEV index (`/v3/index/vulncheck-kev`). */
export function parseVulnCheckKev(json: unknown): IntelItem[] {
  if (!isObj(json) || !Array.isArray(json["data"]))
    throw new Error("VulnCheck response has no data");
  return (json["data"] as VulnCheckKev[])
    .filter((k) => isObj(k) && (k.cve ?? []).length > 0)
    .map((k) => ({
      source: "vulncheck-kev",
      id: k.cve![0]!,
      kind: "cve" as const,
      title:
        `${k.cve![0]} ${k.vulnerabilityName ?? [k.vendorProject, k.product].filter(Boolean).join(" ")}`.trim(),
      url: `https://vulncheck.com/browse/cve/${k.cve![0]}`,
      published: isoDate(k.date_added),
      cves: k.cve!,
      severity: "high",
      summary: stripHtml(k.shortDescription, 400),
      data: { exploited: true, ransomware: k.knownRansomwareCampaignUse === "Known" },
    }));
}
