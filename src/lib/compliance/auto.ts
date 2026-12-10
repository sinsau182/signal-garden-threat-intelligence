/**
 * Automatic, per-product compliance (design document 5.8.1, FR-CM-02): requirements whose
 * evidence the platform produces itself are rated for each product from live data — its
 * latest SBOM, its findings and the feed runs. Every other requirement stays a manual
 * assessment. Pure and client-safe; the data is read by `getComplianceEvidence`.
 */
import type { Finding } from "@/lib/data";
import type { SbomIssue } from "@/lib/sbom";
import type { StandardId } from "@/lib/compliance/requirements";

export const AUTO_STATUSES = ["met", "partial", "not-met", "n/a"] as const;
export type AutoStatus = (typeof AUTO_STATUSES)[number];

export const AUTO_STATUS_LABEL: Record<AutoStatus, string> = {
  met: "Met",
  partial: "Partially met",
  "not-met": "Not met",
  "n/a": "Not in scope",
};

/** Feeds whose runs prove that vulnerabilities are being monitored. */
export const MONITORING_FEEDS = ["kev", "nvd", "epss", "osv"] as const;
/** A monitoring feed counts as running when its last successful run is this recent. */
export const FEED_FRESH_DAYS = 3;
/** An SBOM counts as monitored when it was matched against OSV this recently. */
export const MATCH_FRESH_DAYS = 7;

export type ProductEvidence = {
  productId: string;
  /** Standards the product is subject to (config/vehicle-topology.json `products`). */
  regulations: readonly StandardId[];
  /** The product's latest SBOM, or null when none is filed. */
  sbom: {
    release: string;
    issues: readonly SbomIssue[];
    matchStatus: string;
    matchedAt: string | null;
  } | null;
  /** The product's open findings. */
  findings: readonly Pick<Finding, "cve" | "cvss" | "kev" | "sla" | "status">[];
  /** Last successful run per monitoring feed; null when it never ran or is switched off. */
  feeds: Partial<Record<(typeof MONITORING_FEEDS)[number], string | null>>;
};

export type AutoResult = { status: AutoStatus; reason: string };

type Check = (e: ProductEvidence, now: number) => AutoResult;

const DAY = 86_400_000;
const ago = (iso: string, now: number) => Math.floor((now - Date.parse(iso)) / DAY);
const NO_SBOM: AutoResult = { status: "not-met", reason: "No SBOM filed for this product" };
const open = (e: ProductEvidence) => e.findings.filter((f) => f.status !== "Closed");

/** A current SBOM is filed. */
const sbomFiled: Check = (e) =>
  e.sbom ? { status: "met", reason: `SBOM ${e.sbom.release} is filed` } : NO_SBOM;

/** The latest SBOM passes one quality rule (codes from `checkQuality` in sbom.ts). */
const sbomField =
  (code: string, what: string): Check =>
  (e) => {
    if (!e.sbom) return NO_SBOM;
    const issue = e.sbom.issues.find((i) => i.code === code);
    if (!issue) return { status: "met", reason: `SBOM ${e.sbom.release}: ${what} present` };
    return {
      status: issue.level === "error" ? "not-met" : "partial",
      reason: `SBOM ${e.sbom.release}: ${issue.message}`,
    };
  };

/** Components are matched against advisories and the vulnerability feeds are running. */
const monitored: Check = (e, now) => {
  if (!e.sbom) return NO_SBOM;
  const { matchStatus, matchedAt } = e.sbom;
  if (matchStatus !== "ok" || !matchedAt || ago(matchedAt, now) > MATCH_FRESH_DAYS)
    return {
      status: "not-met",
      reason: matchedAt
        ? `SBOM last matched ${ago(matchedAt, now)} days ago (${matchStatus})`
        : `SBOM not matched yet (${matchStatus})`,
    };
  const stale = MONITORING_FEEDS.filter((f) => {
    const at = e.feeds[f];
    return !at || ago(at, now) > FEED_FRESH_DAYS;
  });
  return stale.length === 0
    ? { status: "met", reason: "SBOM matched recently; KEV, NVD, EPSS and OSV feeds running" }
    : {
        status: "partial",
        reason: `SBOM matched; feeds not running recently: ${stale.join(", ")}`,
      };
};

/** No open finding on the CISA KEV list. */
const noKnownExploited: Check = (e) => {
  if (!e.sbom) return NO_SBOM;
  const kev = open(e).filter((f) => f.kev);
  return kev.length === 0
    ? { status: "met", reason: "No known exploited vulnerability in the latest SBOM" }
    : {
        status: "not-met",
        reason: `${kev.length} known exploited: ${[...new Set(kev.map((f) => f.cve))].slice(0, 3).join(", ")}`,
      };
};

/** Open findings are fixed within their remediation deadline. */
const remediated: Check = (e) => {
  if (!e.sbom) return NO_SBOM;
  const overdue = open(e).filter((f) => f.sla < 0);
  if (overdue.length === 0) return { status: "met", reason: "No finding past its deadline" };
  const severe = overdue.filter((f) => f.kev || f.cvss >= 9);
  return severe.length
    ? {
        status: "not-met",
        reason: `${overdue.length} past deadline, ${severe.length} of them KEV or critical`,
      }
    : { status: "partial", reason: `${overdue.length} past deadline (none KEV or critical)` };
};

/** Requirement id → the check that rates it. Ids must exist in REQUIREMENTS (tested). */
export const AUTO_CHECKS: Record<string, { check: Check; evidence: string }> = {
  // SBOM filed
  "cra-Annex-I-II-1": { check: sbomFiled, evidence: "Current SBOM" },
  "cra-Annex-VII-2-b": { check: sbomFiled, evidence: "Current SBOM" },
  "cra-Annex-VII-8": { check: sbomFiled, evidence: "Current SBOM" },
  "r156-7-1-1-2": { check: sbomFiled, evidence: "Current SBOM" },
  "tr03183-4": { check: sbomFiled, evidence: "Current SBOM" },
  "tr03183-5-1": { check: sbomFiled, evidence: "Current SBOM" },
  "ntia-Automation": { check: sbomFiled, evidence: "Current SBOM" },
  "ntia-Practice": { check: sbomFiled, evidence: "Current SBOM" },
  "ntia-Practice-4": { check: sbomFiled, evidence: "Current SBOM" },
  // SBOM quality, one rule each
  "ntia-Data-field": { check: sbomField("supplier", "supplier names"), evidence: "SBOM quality" },
  "tr03183-5-2-2": { check: sbomField("supplier", "supplier names"), evidence: "SBOM quality" },
  "r155-7-2-2-5": { check: sbomField("supplier", "supplier names"), evidence: "SBOM quality" },
  "r155-7-3-2": { check: sbomField("supplier", "supplier names"), evidence: "SBOM quality" },
  "ntia-Data-field-2": {
    check: sbomField("component-name", "component names"),
    evidence: "SBOM quality",
  },
  "tr03183-5-2-2-2": {
    check: sbomField("component-name", "component names"),
    evidence: "SBOM quality",
  },
  "ntia-Data-field-3": { check: sbomField("version", "versions"), evidence: "SBOM quality" },
  "tr03183-5-2-2-3": { check: sbomField("version", "versions"), evidence: "SBOM quality" },
  "ntia-Data-field-4": {
    check: sbomField("identifier", "PURL or CPE identifiers"),
    evidence: "SBOM quality",
  },
  "tr03183-5-2-4": {
    check: sbomField("identifier", "PURL or CPE identifiers"),
    evidence: "SBOM quality",
  },
  "ntia-Data-field-5": {
    check: sbomField("dependencies", "dependency relationships"),
    evidence: "SBOM quality",
  },
  "tr03183-5-2-2-5": {
    check: sbomField("dependencies", "dependency relationships"),
    evidence: "SBOM quality",
  },
  "ntia-Practice-2": {
    check: sbomField("dependencies", "dependency relationships"),
    evidence: "SBOM quality",
  },
  "ntia-Data-field-6": { check: sbomField("author", "author"), evidence: "SBOM quality" },
  "tr03183-5-2-1": { check: sbomField("author", "author"), evidence: "SBOM quality" },
  "ntia-Data-field-7": { check: sbomField("timestamp", "timestamp"), evidence: "SBOM quality" },
  "tr03183-5-2-1-2": { check: sbomField("timestamp", "timestamp"), evidence: "SBOM quality" },
  // Vulnerability monitoring
  "r155-7-2-2-2-g": { check: monitored, evidence: "SBOM matching + feed runs" },
  "r155-Annex-5-A-4-3-7": { check: monitored, evidence: "SBOM matching + feed runs" },
  "iso21434-8-3": { check: monitored, evidence: "SBOM matching + feed runs" },
  "iso21434-8-5": { check: monitored, evidence: "SBOM matching + feed runs" },
  "iso21434-6-4-6": { check: monitored, evidence: "SBOM matching + feed runs" },
  "iec62443-SVV-3": { check: monitored, evidence: "SBOM matching + feed runs" },
  "iec62443-DM-1": { check: monitored, evidence: "SBOM matching + feed runs" },
  "iec62443-SM-9": { check: monitored, evidence: "SBOM matching + feed runs" },
  "cra-Art-13-5": { check: monitored, evidence: "SBOM matching + feed runs" },
  // Known exploited
  "cra-Annex-I-I-2-a": { check: noKnownExploited, evidence: "Findings vs CISA KEV" },
  // Remediation deadlines
  "cra-Annex-I-II-2": { check: remediated, evidence: "Finding deadlines" },
  "r155-7-2-2-3": { check: remediated, evidence: "Finding deadlines" },
  "iso21434-8-6": { check: remediated, evidence: "Finding deadlines" },
  "iec62443-DM-4": { check: remediated, evidence: "Finding deadlines" },
  "iec62443-SUM-5": { check: remediated, evidence: "Finding deadlines" },
};

/** Rate one automatically checked requirement for one product. */
export function assessRequirement(
  req: { id: string; standard: StandardId },
  e: ProductEvidence,
  now = Date.now(),
): AutoResult | null {
  const auto = AUTO_CHECKS[req.id];
  if (!auto) return null;
  if (!e.regulations.includes(req.standard))
    return { status: "n/a", reason: "Standard not in this product's regulations" };
  return auto.check(e, now);
}

export type ProductScore = Record<AutoStatus, number> & {
  /** Met share of in-scope checks, partial counting half; null when none is in scope. */
  score: number | null;
};

export function scoreResults(results: readonly AutoResult[]): ProductScore {
  const c = { met: 0, partial: 0, "not-met": 0, "n/a": 0 };
  for (const r of results) c[r.status]++;
  const inScope = results.length - c["n/a"];
  return {
    ...c,
    score: inScope === 0 ? null : Math.round(((c.met + c.partial / 2) / inScope) * 100),
  };
}
