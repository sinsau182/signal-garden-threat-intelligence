// Clear web incidents (xNexus teardown 4.2): curated automotive security incidents and news,
// each joined to our own fleet. The join is the point: "did our IDS see this attack vector,
// on how many vehicles; does our topology expose it; do our SBOMs carry its CVEs". Pure and
// client-safe; database access lives in clear-web.functions.ts.
import * as z from "zod";
import {
  classifyText,
  interfaceVector,
  taxonomy as defaultTaxonomy,
  type Taxonomy,
} from "@/lib/attack-vectors";
import { topology as defaultTopology, type Topology } from "@/lib/topology";
import { eventAttackVector, type IdsEventRow } from "@/lib/fleet";
import type { Sev } from "@/lib/data";

export const INCIDENT_KINDS = ["incident", "news"] as const;
export type IncidentKind = (typeof INCIDENT_KINDS)[number];

export const INCIDENT_SEVERITIES = ["critical", "high", "medium", "low"] as const;

/** Relevance scale from the xNexus teardown (5.2), highest first. */
export const RELEVANCE_LEVELS = ["extremely_high", "high", "medium", "low", "none"] as const;
export type Relevance = (typeof RELEVANCE_LEVELS)[number];

/** Days of IDS events checked for each incident's attack vectors. */
export const DETECTION_WINDOW_DAYS = 30;

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const TECHNIQUE_RE = /^(T\d{4}(\.\d{3})?|ATM-T\d{4})$/;
const shortList = (max: number, item = z.string().trim().min(1).max(120)) =>
  z.array(item).max(max).default([]);

export const incidentInputSchema = z
  .object({
    /** Present when editing an existing incident. */
    id: z.string().uuid().optional(),
    kind: z.enum(INCIDENT_KINDS).default("incident"),
    title: z.string().trim().min(3).max(200),
    description: z.string().trim().max(4000).default(""),
    occurredAt: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "date as YYYY-MM-DD"),
    sourceName: z.string().trim().max(120).default(""),
    url: z
      .string()
      .trim()
      .url()
      .refine((u) => /^https?:\/\//i.test(u), "http or https link")
      .nullable()
      .default(null),
    severity: z.enum(INCIDENT_SEVERITIES),
    /** CVSS-like base score; when set it decides the severity shown. */
    baseScore: z.number().min(0).max(10).nullable().default(null),
    attackVectors: shortList(12, z.string()).refine(
      (vs) => vs.every((v) => defaultTaxonomy.vectors.has(v)),
      "unknown attack vector (see config/attack-vectors.json)",
    ),
    relatedCves: shortList(50, z.string().trim().toUpperCase().regex(CVE_RE, "CVE-YYYY-NNNN")),
    affectedOems: shortList(20),
    affectedModels: shortList(30),
    targetComponents: shortList(20),
    techniques: shortList(20, z.string().trim().regex(TECHNIQUE_RE, "T0866 or ATM-T0001")),
    suggestion: z.string().trim().max(2000).default(""),
    /** "<feed>|<item>" when promoted from an ingested feed item; keeps promotion idempotent. */
    sourceRef: z.string().max(300).nullable().default(null),
  })
  .strict();
export type IncidentInput = z.infer<typeof incidentInputSchema>;

export type Incident = Omit<IncidentInput, "id"> & {
  id: string;
  createdAt: string;
  updatedAt: string;
  updatedBy: string | null;
};

/** Database row (snake_case) to the app shape. */
export type IncidentRow = {
  id: string;
  kind: IncidentKind;
  title: string;
  description: string;
  occurred_at: string;
  source_name: string;
  url: string | null;
  severity: Sev;
  base_score: number | string | null;
  attack_vectors: string[];
  related_cves: string[];
  affected_oems: string[];
  affected_models: string[];
  target_components: string[];
  techniques: string[];
  suggestion: string;
  source_ref: string | null;
  created_at: string;
  updated_at: string;
  updated_by: string | null;
};

export function rowToIncident(r: IncidentRow): Incident {
  return {
    id: r.id,
    kind: r.kind,
    title: r.title,
    description: r.description,
    occurredAt: r.occurred_at.slice(0, 10),
    sourceName: r.source_name,
    url: r.url,
    severity: r.severity,
    baseScore: r.base_score === null ? null : Number(r.base_score),
    attackVectors: r.attack_vectors ?? [],
    relatedCves: r.related_cves ?? [],
    affectedOems: r.affected_oems ?? [],
    affectedModels: r.affected_models ?? [],
    targetComponents: r.target_components ?? [],
    techniques: r.techniques ?? [],
    suggestion: r.suggestion,
    sourceRef: r.source_ref,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    updatedBy: r.updated_by,
  };
}

export function incidentToRow(i: IncidentInput) {
  return {
    kind: i.kind,
    title: i.title,
    description: i.description,
    occurred_at: i.occurredAt,
    source_name: i.sourceName,
    url: i.url,
    severity: i.severity,
    base_score: i.baseScore,
    attack_vectors: [...new Set(i.attackVectors)],
    related_cves: [...new Set(i.relatedCves)],
    affected_oems: i.affectedOems,
    affected_models: i.affectedModels,
    target_components: i.targetComponents,
    techniques: [...new Set(i.techniques)],
    suggestion: i.suggestion,
    source_ref: i.sourceRef,
  };
}

/** Severity shown: from the base score when there is one (CVSS bands), else the curated value. */
export function incidentSeverity(i: Pick<Incident, "baseScore" | "severity">): Sev {
  const s = i.baseScore;
  if (s === null || s === undefined || Number.isNaN(s)) return i.severity;
  if (s >= 9) return "critical";
  if (s >= 7) return "high";
  if (s >= 4) return "medium";
  return "low";
}

// ---------- Fleet join ----------

export type DetectionEvent = Pick<
  IdsEventRow,
  "vehicle_id" | "platform" | "interface_id" | "network_id" | "context" | "count" | "occurred_at"
> & { category?: string };

/** Per-vehicle-platform list of attack vectors its interfaces and networks expose. */
export function platformVectors(
  t: Topology = defaultTopology,
  tax: Taxonomy = defaultTaxonomy,
): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const v of t.vehicles) {
    const set = new Set<string>();
    for (const ecu of v.ecus)
      for (const iface of ecu.interfaces) {
        const vec = interfaceVector(iface, tax);
        if (vec) set.add(vec.id);
      }
    for (const net of v.networks) {
      const vec = tax.byKind.get(net.kind);
      if (vec) set.add(vec.id);
    }
    out.set(v.id, set);
  }
  return out;
}

export type FleetImpact = {
  /** IDS events (sum of count) in the window whose vector is one of the incident's. */
  detections: number;
  /** Distinct vehicles with such events. */
  detectedVehicles: number;
  /** Vectors that fired, with their event totals. */
  detectedVectors: Record<string, number>;
  lastDetectedAt: string | null;
  /** Vehicle platforms (topology) that expose at least one of the incident's vectors. */
  exposedPlatforms: string[];
  /** Incident CVEs found in our latest SBOMs. */
  cveHits: string[];
  relevance: Relevance;
  /** Plain-language reasons for the relevance, strongest first. */
  reasons: string[];
};

/**
 * Relevance of an incident to our fleet, deterministic (xNexus uses an LLM; rules first):
 * - extremely_high: our IDS saw its vector AND our SBOMs carry one of its CVEs.
 * - high: our IDS saw its vector, or our SBOMs carry one of its CVEs.
 * - medium: our topology exposes one of its vectors.
 * - low: it is tagged, but nothing in our fleet matches.
 * - none: no vector and no CVE to match on.
 */
export function relevanceOf(f: {
  detections: number;
  cveHits: number;
  exposedPlatforms: number;
  tagged: boolean;
}): Relevance {
  if (f.detections > 0 && f.cveHits > 0) return "extremely_high";
  if (f.detections > 0 || f.cveHits > 0) return "high";
  if (f.exposedPlatforms > 0) return "medium";
  return f.tagged ? "low" : "none";
}

/** Prepared once per request: event vectors resolved and platform exposure computed. */
export function fleetIndex(
  events: readonly DetectionEvent[],
  ourCves: ReadonlySet<string>,
  t: Topology = defaultTopology,
  tax: Taxonomy = defaultTaxonomy,
) {
  return {
    events: events.map((e) => ({ ...e, vector: eventAttackVector(e, t, tax) })),
    platforms: platformVectors(t, tax),
    ourCves,
  };
}
export type FleetIndex = ReturnType<typeof fleetIndex>;

export function fleetImpact(
  i: Pick<Incident, "attackVectors" | "relatedCves">,
  idx: FleetIndex,
): FleetImpact {
  const vectors = new Set(i.attackVectors);
  const detectedVectors: Record<string, number> = {};
  const vehicles = new Set<string>();
  let detections = 0;
  let last: string | null = null;
  for (const e of idx.events) {
    if (!e.vector || !vectors.has(e.vector)) continue;
    detections += e.count;
    detectedVectors[e.vector] = (detectedVectors[e.vector] ?? 0) + e.count;
    vehicles.add(e.vehicle_id);
    if (!last || e.occurred_at > last) last = e.occurred_at;
  }
  const exposedPlatforms = [...idx.platforms]
    .filter(([, set]) => [...vectors].some((v) => set.has(v)))
    .map(([id]) => id);
  const cveHits = i.relatedCves.filter((c) => idx.ourCves.has(c));

  const reasons: string[] = [];
  if (detections > 0)
    reasons.push(
      `IDS saw ${detections} event${detections === 1 ? "" : "s"} on ${vehicles.size} vehicle${
        vehicles.size === 1 ? "" : "s"
      } through ${Object.keys(detectedVectors).join(", ")} in the last ${DETECTION_WINDOW_DAYS} days`,
    );
  if (cveHits.length > 0) reasons.push(`Our SBOMs carry ${cveHits.join(", ")}`);
  if (exposedPlatforms.length > 0)
    reasons.push(`Topology exposes these vectors on ${exposedPlatforms.join(", ")}`);
  if (reasons.length === 0)
    reasons.push(
      vectors.size || i.relatedCves.length
        ? "Nothing in our fleet, topology or SBOMs matches"
        : "Not tagged with an attack vector or CVE yet",
    );

  return {
    detections,
    detectedVehicles: vehicles.size,
    detectedVectors,
    lastDetectedAt: last,
    exposedPlatforms,
    cveHits,
    relevance: relevanceOf({
      detections,
      cveHits: cveHits.length,
      exposedPlatforms: exposedPlatforms.length,
      tagged: vectors.size > 0 || i.relatedCves.length > 0,
    }),
    reasons,
  };
}

// ---------- Candidates from ingested feed items ----------

export type FeedItemLike = {
  source_id: string;
  item_id: string;
  title: string;
  url: string | null;
  published_at: string | null;
  cves: string[];
  severity: string | null;
  summary: string | null;
};

/** A draft incident from a feed item, or null when the text names no attack vector. */
export function draftFromFeedItem(
  item: FeedItemLike,
  sourceName: string,
  tax: Taxonomy = defaultTaxonomy,
  today = new Date().toISOString().slice(0, 10),
): IncidentInput | null {
  const vectors = classifyText(`${item.title} ${item.summary ?? ""}`, tax).map((v) => v.id);
  if (vectors.length === 0) return null;
  const sev = (INCIDENT_SEVERITIES as readonly string[]).includes(item.severity ?? "")
    ? (item.severity as Sev)
    : "medium";
  return {
    kind: "news",
    title: item.title.slice(0, 200),
    description: (item.summary ?? "").slice(0, 4000),
    occurredAt: (item.published_at ?? today).slice(0, 10),
    sourceName: sourceName.slice(0, 120),
    url: item.url && /^https?:\/\//i.test(item.url) ? item.url : null,
    severity: sev,
    baseScore: null,
    attackVectors: vectors.slice(0, 12),
    relatedCves: item.cves.filter((c) => CVE_RE.test(c)).slice(0, 50),
    affectedOems: [],
    affectedModels: [],
    targetComponents: [],
    techniques: [],
    suggestion: "",
    sourceRef: feedItemRef(item),
  };
}

export const feedItemRef = (i: Pick<FeedItemLike, "source_id" | "item_id">) =>
  `${i.source_id}|${i.item_id}`.slice(0, 300);

// ---------- Vector distribution and monthly trend ----------

/** "YYYY-MM" for the last `months` months, oldest first, ending with the month of `now`. */
export function lastMonths(months: number, now = new Date()): string[] {
  const out: string[] = [];
  for (let k = months - 1; k >= 0; k--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - k, 1));
    out.push(d.toISOString().slice(0, 7));
  }
  return out;
}

export type TrendRow = { month: string } & Record<string, number | string>;

/**
 * Count per attack vector group per month. An item with vectors in several groups counts once
 * in each of those groups (not once per vector), so a month's bars show "how many incidents
 * touched this group".
 */
export function monthlyGroupTrend(
  items: readonly { date: string; vectors: readonly (string | null)[]; weight?: number }[],
  months: readonly string[],
  tax: Taxonomy = defaultTaxonomy,
): TrendRow[] {
  const rows = new Map<string, TrendRow>(
    months.map((m) => [
      m,
      { month: m, ...Object.fromEntries(tax.config.groups.map((g) => [g.id, 0])) } as TrendRow,
    ]),
  );
  for (const it of items) {
    const row = rows.get(it.date.slice(0, 7));
    if (!row) continue;
    const groups = new Set<string>();
    for (const v of it.vectors) {
      const vec = v ? tax.vectors.get(v) : undefined;
      vec?.groups.forEach((g) => groups.add(g));
    }
    for (const g of groups) row[g] = (row[g] as number) + (it.weight ?? 1);
  }
  return [...rows.values()];
}
