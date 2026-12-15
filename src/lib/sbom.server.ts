// Server-only SBOM pipeline: file a received SBOM, match its components against OSV.dev,
// and turn matches into findings. Used by the upload server functions, the CI endpoint
// (/api/public/sbom) and the `osv` feed adapter, which re-checks every product's latest SBOM.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Finding } from "@/lib/data";
import { ensureRelease, productExists } from "@/lib/products.server";
import { cvss3BaseScore } from "@/lib/cvss";
import { isFeedActive } from "@/lib/feed-registry";
import {
  readSbomText,
  parsePurl,
  purlBase,
  SbomFormatError,
  SBOM_MAX_BYTES,
  type ParsedSbom,
  type SbomIssue,
  type SbomSource,
} from "@/lib/sbom";
import { osvAffectedIndexes, osvRecordsForPurl, type OsvRecord } from "@/lib/upstream";

// The SBOM tables are newer than the generated Supabase types, so they are typed here.
type Admin = SupabaseClient;

const INSERT_CHUNK = 500;
const READ_PAGE = 1000;
/**
 * Affected components fetched in full per match run. Each is one OSV request, and the
 * hosted runtime limits outbound requests per invocation; the rest wait for the next run.
 */
export const MATCH_DETAIL_LIMIT = 150;
const MATCH_CONCURRENCY = 6;

export class SbomRejectedError extends Error {
  override name = "SbomRejectedError";
  constructor(
    message: string,
    readonly issues: SbomIssue[] = [],
  ) {
    super(message);
  }
}

// ---------------------------------------------------------------- filing

export type FileSbomInput = {
  productId: string;
  release: string;
  source: SbomSource;
  filename: string | null;
  text: string;
  uploadedBy: string;
  /** The text is CycloneDX JSON the browser built from an uploaded spreadsheet. */
  fromSpreadsheet?: boolean | undefined;
};

export type FiledSbom = {
  id: string;
  duplicate: boolean;
  componentCount: number;
  qualityScore: number;
  issues: SbomIssue[];
  match: MatchResult | null;
};

/**
 * Validate and store one SBOM, then match it. The received document is archived
 * unchanged; a document failing the NTIA rejection rules is not stored at all.
 */
export async function fileSbom(admin: Admin, input: FileSbomInput): Promise<FiledSbom> {
  if (!(await productExists(admin, input.productId)))
    throw new SbomRejectedError(`Unknown product: ${input.productId}`);
  if (new TextEncoder().encode(input.text).length > SBOM_MAX_BYTES)
    throw new SbomRejectedError(`SBOM larger than ${SBOM_MAX_BYTES / 1024 / 1024} MB`);

  let doc: unknown;
  let parsed: ParsedSbom;
  try {
    ({ parsed, raw: doc } = readSbomText(input.text));
  } catch (e) {
    if (e instanceof SbomFormatError) throw new SbomRejectedError(e.message);
    throw new SbomRejectedError(
      `Could not read the SBOM: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  // A spreadsheet is converted to CycloneDX JSON in the browser; record where it came from.
  const encoding = input.fromSpreadsheet ? "spreadsheet" : parsed.encoding;
  if (!parsed.accepted)
    throw new SbomRejectedError(
      "SBOM rejected by the minimum-element checks",
      parsed.issues.filter((i) => i.level === "error"),
    );

  const sha256 = await sha256Hex(input.text);
  const { data: existing, error: findError } = await admin
    .from("sboms")
    .select("id, component_count, quality_score, issues")
    .eq("product_id", input.productId)
    .eq("release", input.release)
    .eq("sha256", sha256)
    .maybeSingle();
  if (findError) throw new Error(findError.message);
  if (existing)
    return {
      id: existing.id,
      duplicate: true,
      componentCount: existing.component_count,
      qualityScore: existing.quality_score,
      issues: existing.issues as SbomIssue[],
      match: null,
    };

  const { data: row, error } = await admin
    .from("sboms")
    .insert({
      product_id: input.productId,
      release: input.release,
      source: input.source,
      format: parsed.format,
      encoding,
      spec_version: parsed.specVersion,
      filename: input.filename,
      sha256,
      raw: doc,
      author: parsed.author,
      doc_timestamp: parsed.timestamp,
      component_count: parsed.components.length,
      quality_score: parsed.qualityScore,
      issues: parsed.issues,
      uploaded_by: input.uploadedBy,
    })
    .select("id")
    .single();
  if (error || !row) throw new Error(`Could not store SBOM: ${error?.message ?? "no row"}`);
  await ensureRelease(admin, input.productId, input.release, input.uploadedBy);

  const rows = parsed.components.map((c) => ({
    sbom_id: row.id,
    ref: c.ref,
    name: c.name,
    version: c.version,
    supplier: c.supplier,
    purl: c.purl,
    cpe: c.cpe,
    ecosystem: c.ecosystem,
    hashes: c.hashes,
    flags: c.flags,
  }));
  for (let i = 0; i < rows.length; i += INSERT_CHUNK) {
    const { error: compError } = await admin
      .from("sbom_components")
      .insert(rows.slice(i, i + INSERT_CHUNK));
    if (compError) {
      // The SBOM row cannot be deleted (evidence), so mark it and surface the failure.
      await setMatch(admin, row.id, { match_status: "error", match_error: compError.message });
      throw new Error(`Could not store components: ${compError.message}`);
    }
  }

  const match = await matchSbom(admin, row.id);
  return {
    id: row.id,
    duplicate: false,
    componentCount: parsed.components.length,
    qualityScore: parsed.qualityScore,
    issues: parsed.issues,
    match,
  };
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------------------------------------------------------------- matching

export type MatchResult = {
  status: "ok" | "error" | "skipped";
  /** Components with a PURL, sent to OSV. */
  checked: number;
  /** Components without a PURL, which OSV cannot match (CPE matching is not built yet). */
  unchecked: number;
  affected: number;
  advisories: number;
  newMatches: number;
  note: string | null;
};

type ComponentRow = { id: number; name: string; version: string | null; purl: string | null };

/** A PURL carrying the component's version, which OSV needs to match version ranges. */
export function versionedPurl(c: Pick<ComponentRow, "purl" | "version">): string | null {
  if (!c.purl) return null;
  const p = parsePurl(c.purl);
  if (!p) return null;
  if (p.version) return c.purl;
  if (!c.version) return null;
  const base = c.purl.replace(/[?#].*$/, "");
  const rest = c.purl.slice(base.length);
  return `${base}@${encodeURIComponent(c.version)}${rest}`;
}

/** First CVE id for an OSV record: its own id, else an alias. */
export function osvCve(r: Pick<OsvRecord, "id" | "aliases">): string | null {
  if (r.id.startsWith("CVE-")) return r.id;
  return r.aliases?.find((a) => a.startsWith("CVE-")) ?? null;
}

/**
 * Loose version order for picking an upgrade target: numeric parts compare as numbers,
 * the rest as text. Good enough for the semver-like versions OSV lists; not an
 * ecosystem-exact comparator (Debian epochs, Maven qualifiers).
 */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.\-+_~]/);
  const pb = b.split(/[.\-+_~]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? "0";
    const y = pb[i] ?? "0";
    const nx = /^\d+$/.test(x) ? Number(x) : NaN;
    const ny = /^\d+$/.test(y) ? Number(y) : NaN;
    const c = !Number.isNaN(nx) && !Number.isNaN(ny) ? nx - ny : x.localeCompare(y);
    if (c !== 0) return c;
  }
  return 0;
}

/**
 * The version to upgrade to for this package: the lowest fixed version above the
 * installed one. Falls back to every listed fix when the installed version is unknown
 * or newer than all of them. Git commit ranges are ignored.
 */
export function osvFixed(r: OsvRecord, purl: string, installed?: string | null): string | null {
  const base = purlBase(purl).toLowerCase();
  const parsed = parsePurl(purl);
  const name = parsed?.name.toLowerCase();
  const entries = (r.affected ?? []).filter((a) => {
    const p = a.package;
    if (!p) return false;
    if (p.purl) return purlBase(p.purl).toLowerCase() === base;
    return !!name && p.name?.toLowerCase().split(/[:/]/).pop() === name;
  });
  const fixed = new Set<string>();
  for (const a of entries)
    for (const range of a.ranges ?? [])
      if (range.type !== "GIT")
        for (const ev of range.events) if (ev["fixed"]) fixed.add(ev["fixed"]);
  if (fixed.size === 0) return null;
  const version = installed ?? parsed?.version ?? null;
  const above = version
    ? [...fixed].filter((f) => compareVersions(f, version) > 0).sort(compareVersions)
    : [];
  return above[0] ?? [...fixed].sort(compareVersions).slice(0, 3).join(", ");
}

/** CVSS v3 score from the record's vector, and its severity label when one is given. */
export function osvSeverity(r: OsvRecord): { cvss: number | null; severity: string | null } {
  const vector = r.severity?.find((s) => s.type === "CVSS_V3")?.score;
  const cvss = vector ? cvss3BaseScore(vector) : null;
  const label =
    r.database_specific?.severity ??
    r.affected?.find((a) => a.database_specific?.severity)?.database_specific?.severity ??
    null;
  return { cvss, severity: label ? label.toUpperCase() : null };
}

async function setMatch(admin: Admin, id: string, patch: Record<string, unknown>) {
  const { error } = await admin.from("sboms").update(patch).eq("id", id);
  if (error) console.error(`[sbom] could not update match status of ${id}: ${error.message}`);
}

async function readAll<T>(
  page: (
    from: number,
    to: number,
  ) => PromiseLike<{ data: T[] | null; error: { message: string } | null }>,
): Promise<T[]> {
  const out: T[] = [];
  for (;;) {
    const { data, error } = await page(out.length, out.length + READ_PAGE - 1);
    if (error) throw new Error(error.message);
    out.push(...(data ?? []));
    if (!data || data.length < READ_PAGE) return out;
  }
}

async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (t: T) => Promise<R>) {
  const out: R[] = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

/**
 * Match one SBOM's components against OSV.dev by PURL. Existing matches keep their
 * first-seen time (it drives the SLA); advisories no longer reported are removed.
 * Honours the `osv` switch in the feed registry: when it is off, nothing is fetched.
 */
export async function matchSbom(admin: Admin, sbomId: string): Promise<MatchResult> {
  const components = await readAll<ComponentRow>((from, to) =>
    admin
      .from("sbom_components")
      .select("id, name, version, purl")
      .eq("sbom_id", sbomId)
      .order("id")
      .range(from, to),
  );
  const queryable = components
    .map((c) => ({ c, purl: versionedPurl(c) }))
    .filter((x): x is { c: ComponentRow; purl: string } => x.purl !== null);
  const base = {
    checked: queryable.length,
    unchecked: components.length - queryable.length,
    affected: 0,
    advisories: 0,
    newMatches: 0,
  };

  if (!isFeedActive("osv", process.env["VSOC_FEEDS_DISABLE"])) {
    const note = "OSV.dev is switched off in the feed registry";
    await setMatch(admin, sbomId, { match_status: "skipped", match_error: note });
    return { status: "skipped", ...base, note };
  }

  await setMatch(admin, sbomId, { match_status: "running", match_error: null });
  try {
    const hits = [...(await osvAffectedIndexes(queryable.map((q) => q.purl)))].map(
      (i) => queryable[i]!,
    );
    const batch = hits.slice(0, MATCH_DETAIL_LIMIT);
    const records = await mapLimit(batch, MATCH_CONCURRENCY, (h) => osvRecordsForPurl(h.purl));

    const found = new Map<string, Record<string, unknown>>();
    batch.forEach((h, i) => {
      for (const r of records[i]!) {
        const { cvss, severity } = osvSeverity(r);
        found.set(`${h.c.id}|${r.id}`, {
          sbom_id: sbomId,
          component_id: h.c.id,
          advisory_id: r.id,
          cve: osvCve(r),
          summary: r.summary?.slice(0, 500) ?? null,
          fixed: osvFixed(r, h.purl, h.c.version),
          cvss,
          severity,
          source: "osv",
        });
      }
    });

    const existing = await readAll<{ id: number; component_id: number; advisory_id: string }>(
      (from, to) =>
        admin
          .from("sbom_matches")
          .select("id, component_id, advisory_id")
          .eq("sbom_id", sbomId)
          .order("id")
          .range(from, to),
    );
    const existingKeys = new Set(existing.map((m) => `${m.component_id}|${m.advisory_id}`));
    const fresh = [...found.keys()].filter((k) => !existingKeys.has(k));
    // Upsert refreshes advisory details (fixes, scores) on known matches. `matched_at` is
    // not sent, so a known match keeps its first-seen time and its SLA does not restart.
    const all = [...found.values()];
    for (let i = 0; i < all.length; i += INSERT_CHUNK) {
      const { error } = await admin
        .from("sbom_matches")
        .upsert(all.slice(i, i + INSERT_CHUNK), { onConflict: "component_id,advisory_id" });
      if (error) throw new Error(error.message);
    }
    // Only prune when every affected component was checked; otherwise matches of the
    // components left for the next run would be dropped.
    if (hits.length === batch.length) {
      const stale = existing
        .filter((m) => !found.has(`${m.component_id}|${m.advisory_id}`))
        .map((m) => m.id);
      for (let i = 0; i < stale.length; i += INSERT_CHUNK) {
        const { error } = await admin
          .from("sbom_matches")
          .delete()
          .in("id", stale.slice(i, i + INSERT_CHUNK));
        if (error) throw new Error(error.message);
      }
    }

    await registerCves(admin, [...found.values()]);

    const note =
      hits.length > batch.length
        ? `${batch.length} of ${hits.length} affected components checked; the rest on the next run`
        : null;
    await setMatch(admin, sbomId, {
      match_status: "ok",
      match_error: note,
      matched_at: new Date().toISOString(),
    });
    return {
      status: "ok",
      ...base,
      affected: hits.length,
      advisories: found.size,
      newMatches: fresh.length,
      note,
    };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    await setMatch(admin, sbomId, { match_status: "error", match_error: msg.slice(0, 500) });
    return { status: "error", ...base, note: msg };
  }
}

/**
 * Make matched CVEs known to the intel store, so KEV and EPSS ingestion score them.
 * Existing rows are left alone: feed data always wins over advisory data.
 */
async function registerCves(admin: Admin, matches: Record<string, unknown>[]) {
  const rows = new Map<string, { id: string; title: string | null; cvss: number | null }>();
  for (const m of matches) {
    const id = m["cve"] as string | null;
    if (id && !rows.has(id))
      rows.set(id, {
        id,
        title: (m["summary"] as string | null) ?? null,
        cvss: m["cvss"] as number | null,
      });
  }
  const list = [...rows.values()];
  for (let i = 0; i < list.length; i += INSERT_CHUNK) {
    const { error } = await admin
      .from("cves")
      .upsert(list.slice(i, i + INSERT_CHUNK), { onConflict: "id", ignoreDuplicates: true });
    if (error) throw new Error(`Could not register CVEs: ${error.message}`);
  }
}

/** The newest SBOM of every product: the one that defines its current findings. */
export async function latestSbomIds(admin: Admin): Promise<Map<string, string>> {
  const rows = await readAll<{ id: string; product_id: string }>((from, to) =>
    admin
      .from("sboms")
      .select("id, product_id")
      .order("uploaded_at", { ascending: false })
      .range(from, to),
  );
  const latest = new Map<string, string>();
  for (const r of rows) if (!latest.has(r.product_id)) latest.set(r.product_id, r.id);
  return latest;
}

/** Re-match every product's latest SBOM. Used by the `osv` feed adapter. */
export async function rematchLatest(admin: Admin) {
  const ids = [...(await latestSbomIds(admin)).values()];
  const results: MatchResult[] = [];
  for (const id of ids) results.push(await matchSbom(admin, id));
  return results;
}

/** CVE ids matched on any product's latest SBOM, so EPSS keeps them scored. */
export async function matchedCveIds(admin: Admin): Promise<string[]> {
  const ids = [...(await latestSbomIds(admin)).values()];
  if (ids.length === 0) return [];
  const rows = await readAll<{ cve: string | null }>((from, to) =>
    admin.from("sbom_matches").select("cve").in("sbom_id", ids).order("id").range(from, to),
  );
  return [...new Set(rows.map((r) => r.cve).filter((c): c is string => !!c))];
}

// ---------------------------------------------------------------- findings

/** Days to remediate by CVSS, until configurable SLAs exist (design document 5.9). */
export function slaDays(cvss: number): number {
  if (cvss >= 9) return 7;
  if (cvss >= 7) return 30;
  if (cvss >= 4) return 90;
  return 180;
}

/** Lower bound of the CVSS band for a severity label, when no score is known. */
const SEVERITY_FLOOR: Record<string, number> = {
  CRITICAL: 9,
  HIGH: 7,
  MODERATE: 4,
  MEDIUM: 4,
  LOW: 0.1,
};

export type SbomFinding = Finding & { advisory: string };

type MatchRow = {
  sbom_id: string;
  advisory_id: string;
  cve: string | null;
  fixed: string | null;
  cvss: number | null;
  severity: string | null;
  matched_at: string;
  sbom_components: { name: string; version: string | null } | null;
};

/**
 * Findings from each product's latest SBOM. Scores here are advisory scores; the caller
 * overlays NVD, EPSS and KEV data from `cves`. Exposure and reachability need the
 * topology model (5.2.1), so they are neutral (1.0) until it exists.
 */
export async function sbomFindings(
  admin: Admin,
  now = Date.now(),
): Promise<{ products: Set<string>; findings: SbomFinding[] }> {
  const latest = await latestSbomIds(admin);
  if (latest.size === 0) return { products: new Set(), findings: [] };
  const productOf = new Map([...latest].map(([p, s]) => [s, p]));
  const rows = await readAll<MatchRow>(
    (from, to) =>
      admin
        .from("sbom_matches")
        .select(
          "sbom_id, advisory_id, cve, fixed, cvss, severity, matched_at, sbom_components(name, version)",
        )
        .in("sbom_id", [...latest.values()])
        .order("id")
        .range(from, to) as unknown as PromiseLike<{
        data: MatchRow[] | null;
        error: { message: string } | null;
      }>,
  );
  const findings = dedupeFindings(
    rows.map((m): SbomFinding => {
      const cvss = Number(m.cvss ?? SEVERITY_FLOOR[m.severity ?? ""] ?? 0);
      const due = new Date(m.matched_at).getTime() + slaDays(cvss) * 86_400_000;
      return {
        cve: m.cve ?? m.advisory_id,
        advisory: m.advisory_id,
        component: m.sbom_components?.name ?? "unknown",
        version: m.sbom_components?.version ?? "",
        product: productOf.get(m.sbom_id)!,
        cvss,
        epss: 0,
        kev: false,
        actor: false,
        exposure: 1,
        reach: 1,
        fix: m.fixed ?? "none listed",
        status: "Open",
        sla: Math.ceil((due - now) / 86_400_000),
      };
    }),
  );
  return { products: new Set(latest.keys()), findings };
}

/**
 * One finding per product, component, version and vulnerability. OSV often reports one
 * CVE through several advisories (GHSA, PYSEC, ...); the highest score and the
 * earliest deadline are kept.
 */
export function dedupeFindings(list: readonly SbomFinding[]): SbomFinding[] {
  const out = new Map<string, SbomFinding>();
  for (const f of list) {
    const k = `${f.product}|${f.component}|${f.version}|${f.cve}`;
    const prev = out.get(k);
    if (!prev) out.set(k, f);
    else
      out.set(k, {
        ...prev,
        cvss: Math.max(prev.cvss, f.cvss),
        sla: Math.min(prev.sla, f.sla),
        fix: prev.fix === "none listed" ? f.fix : prev.fix,
      });
  }
  return [...out.values()];
}
