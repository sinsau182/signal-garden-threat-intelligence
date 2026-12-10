/**
 * Graph model (design document 6.1). Pure and client-safe: turns PostgreSQL rows and the
 * topology configuration into the nodes and relationships `threat-graph.server.ts`
 * writes to Neo4j, and shapes query results for the graph views.
 *
 * Asset hierarchy (5.2.1, 6.1 affected-product query):
 *   (:Vehicle)-[:CONTAINS]->(:ECU)-[:RUNS]->(:Firmware)-[:CONTAINS]->(:Component)
 *   (:Component)-[:HAS_VULN {advisories, fixed}]->(:CVE)
 *   (:Product)-[:HAS_FIRMWARE]->(:Firmware)          every SBOM, also for ECUs in no vehicle
 * Network topology (5.2.1, 5.6.2 path generation over CONNECTS|ROUTES_TO):
 *   (:ECU)-[:HAS_INTERFACE]->(:Interface {exposure})
 *   (:Interface)-[:CONNECTS]->(:ECU)                 an entry point leads into its ECU
 *   (:ECU)-[:CONNECTS]->(:Network)  (:Network)-[:CONNECTS]->(:ECU)
 *   (:Network)-[:ROUTES_TO {via}]->(:Network)        routing permitted between networks
 *   (:ECU)-[:CONNECTS]->(:TaraAsset)                 a TARA asset is reached through its ECU
 * Threat intelligence (feed appendix):
 *   (:ThreatActor)-[:USES]->(:Technique)             MITRE ATT&CK
 *   (:ThreatActor)-[:EXPLOITS]->(:CVE)               CVEs ATT&CK cites a group exploiting
 * Supply chain and compliance (relationship graph):
 *   (:ECU)-[:SUPPLIED_BY]->(:Supplier)               Tier-1, from the topology config
 *   (:Component)-[:SUPPLIED_BY]->(:Supplier)         from the SBOM's supplier field
 *   (:Vehicle|Product)-[:SUBJECT_TO]->(:Regulation)  from the topology config
 *   exploit maturity is a property of (:CVE), not a node ("set exploit_maturity on the cve")
 *
 * Attack trees and attack paths are projected separately (attack-tree.server.ts,
 * attack-path.server.ts) and share the CVE, Technique, ECU and TaraAsset nodes.
 * Only components with at least one matched vulnerability are in the graph.
 */
import type { Topology } from "@/lib/topology";

export const NODE_LABELS = [
  "Vehicle",
  "ECU",
  "Interface",
  "Network",
  "TaraAsset",
  "Product",
  "Firmware",
  "Component",
  "CVE",
  "ThreatActor",
  "Technique",
  "Supplier",
  "Regulation",
] as const;
export type NodeLabel = (typeof NODE_LABELS)[number];

export const REL_TYPES = [
  "CONTAINS",
  "RUNS",
  "HAS_FIRMWARE",
  "HAS_VULN",
  "HAS_INTERFACE",
  "CONNECTS",
  "ROUTES_TO",
  "USES",
  "EXPLOITS",
  "SUPPLIED_BY",
  "SUBJECT_TO",
] as const;
export type RelType = (typeof REL_TYPES)[number];

export type Props = Record<string, string | number | boolean | string[] | null>;
export type GraphNode = { label: NodeLabel; id: string; props: Props };
export type GraphRel = {
  type: RelType;
  from: { label: NodeLabel; id: string };
  to: { label: NodeLabel; id: string };
  props: Props;
};
export type GraphPayload = { nodes: GraphNode[]; rels: GraphRel[] };

// ---------------------------------------------------------------- input rows

export type ProductRow = { id: string; name: string; type?: string | null };
export type SbomRow = { id: string; product_id: string; release: string; latest: boolean };
export type MatchRow = {
  sbom_id: string;
  advisory_id: string;
  cve: string | null;
  fixed: string | null;
  cvss: number | null;
  severity: string | null;
  summary: string | null;
  matched_at?: string | null;
  component: {
    name: string;
    version: string | null;
    purl: string | null;
    supplier?: string | null;
  } | null;
};
export type CveRow = {
  id: string;
  title: string | null;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  ransomware: boolean;
};
export type IntelRow = {
  source_id: string;
  item_id: string;
  kind: string;
  title: string;
  url: string | null;
  published_at: string | null;
  cves: string[];
  severity: string | null;
  data: Record<string, unknown> | null;
};

/** A regulation or standard with the tool's compliance status counts. */
export type RegulationRow = {
  id: string;
  name: string;
  short: string;
  ref: string;
  met: number;
  open: number;
  notMet: number;
  coverage: number;
};

export type GraphInput = {
  products: readonly ProductRow[];
  sboms: readonly SbomRow[];
  matches: readonly MatchRow[];
  cves: readonly CveRow[];
  intel: readonly IntelRow[];
  topology: Topology;
  regulations: readonly RegulationRow[];
};

// ---------------------------------------------------------------- helpers

/** One component node per package version, shared by every firmware that ships it. */
export function componentId(c: { name: string; version: string | null; purl: string | null }) {
  if (c.purl) return c.purl.split("#")[0]!.split("?")[0]!;
  return c.version ? `${c.name}@${c.version}` : c.name;
}

/** One supplier node per name, case and punctuation folded ("OpenSSL Project"). */
export const supplierId = (name: string) =>
  name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "") || "unknown";

export const firmwareId = (productId: string, release: string) => `${productId}@${release}`;

const strs = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

/** ATT&CK titles are "T0866 Exploit Remote Services"; keep the name part. */
const attackName = (title: string, id: string) =>
  title.startsWith(id) ? title.slice(id.length).trim() || id : title;

/** Exploit maturity per CVE from stored feed items (feed appendix: poc from Exploit-DB). */
const POC_SOURCES = new Set(["exploitdb", "github-poc"]);

/**
 * Firmware each ECU runs: the configured release, else its product's latest SBOM.
 * ECUs without a product, or whose product has no SBOM, run no known firmware.
 */
export function ecuFirmware(topology: Topology, sboms: readonly SbomRow[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const v of topology.vehicles)
    for (const e of v.ecus) {
      if (!e.productId) continue;
      const own = sboms.filter((s) => s.product_id === e.productId);
      const s = e.firmware ? own.find((x) => x.release === e.firmware) : own.find((x) => x.latest);
      if (s) out.set(e.id, firmwareId(s.product_id, s.release));
    }
  return out;
}

// ---------------------------------------------------------------- build

/** Nodes and relationships for one full sync. Deterministic for the same input. */
export function buildThreatGraph(input: GraphInput): GraphPayload {
  const nodes = new Map<string, GraphNode>();
  const rels = new Map<string, GraphRel>();
  const key = (label: string, id: string) => `${label}\u0000${id}`;
  const node = (label: NodeLabel, id: string, props: Props) => {
    const k = key(label, id);
    const prev = nodes.get(k);
    nodes.set(k, { label, id, props: prev ? { ...prev.props, ...props } : props });
  };
  const relKey = (type: RelType, from: [NodeLabel, string], to: [NodeLabel, string]) =>
    `${type}\u0000${key(...from)}\u0000${key(...to)}`;
  const rel = (
    type: RelType,
    from: [NodeLabel, string],
    to: [NodeLabel, string],
    props: Props = {},
  ) => {
    rels.set(relKey(type, from, to), {
      type,
      from: { label: from[0], id: from[1] },
      to: { label: to[0], id: to[1] },
      props,
    });
  };

  // Products and every firmware version with an SBOM ---------------------------------
  const productById = new Map(input.products.map((p) => [p.id, p]));
  for (const p of input.products) node("Product", p.id, { name: p.name, type: p.type ?? null });
  const sboms = new Map(input.sboms.map((s) => [s.id, s]));
  for (const s of input.sboms) {
    const p = productById.get(s.product_id);
    node("Product", s.product_id, { name: p?.name ?? s.product_id, type: p?.type ?? null });
    const fw = firmwareId(s.product_id, s.release);
    node("Firmware", fw, {
      productId: s.product_id,
      version: s.release,
      latest: s.latest,
      sbomId: s.id,
    });
    rel("HAS_FIRMWARE", ["Product", s.product_id], ["Firmware", fw]);
  }

  // Vulnerable components and their CVEs -------------------------------------------------
  const cves = new Map(input.cves.map((c) => [c.id, c]));
  const maturity = new Map<string, "poc">();
  for (const i of input.intel)
    if (POC_SOURCES.has(i.source_id)) for (const c of i.cves) maturity.set(c, "poc");
  /** CVE properties from the `cves` table (NVD, KEV, EPSS), for CVEs reached by any path. */
  const cveNode = (id: string, fallback: { title?: string | null; cvss?: number | null } = {}) => {
    const c = cves.get(id);
    node("CVE", id, {
      title: c?.title ?? fallback.title ?? null,
      cvss: c?.cvss ?? fallback.cvss ?? null,
      epss: c?.epss ?? null,
      kev: c?.kev ?? false,
      ransomware: c?.ransomware ?? false,
      exploitMaturity: maturity.get(id) ?? null,
    });
  };
  const supplier = (name: string | null | undefined, from: [NodeLabel, string]) => {
    if (!name?.trim()) return;
    const sid = supplierId(name);
    node("Supplier", sid, { name: name.trim() });
    rel("SUPPLIED_BY", from, ["Supplier", sid]);
  };

  for (const m of input.matches) {
    const s = sboms.get(m.sbom_id);
    if (!s || !m.component) continue;
    const fw = firmwareId(s.product_id, s.release);
    const comp = componentId(m.component);
    node("Component", comp, {
      name: m.component.name,
      version: m.component.version,
      purl: m.component.purl,
    });
    rel("CONTAINS", ["Firmware", fw], ["Component", comp]);
    supplier(m.component.supplier, ["Component", comp]);

    const vid = m.cve ?? m.advisory_id;
    // NVD data in `cves` wins over the advisory's own score, as in findings.
    cveNode(vid, { title: m.summary, cvss: m.cvss });
    node("CVE", vid, { severity: m.severity });
    const k = relKey("HAS_VULN", ["Component", comp], ["CVE", vid]);
    const prev = rels.get(k);
    const firstSeen = [prev?.props["firstSeen"], m.matched_at]
      .filter((x): x is string => typeof x === "string")
      .sort()[0];
    rel("HAS_VULN", ["Component", comp], ["CVE", vid], {
      advisories: [...new Set([...strs(prev?.props["advisories"]), m.advisory_id])].sort(),
      fixed: m.fixed ?? (prev?.props["fixed"] as string | null | undefined) ?? null,
      firstSeen: firstSeen ?? null,
    });
  }

  // Regulations (compliance catalog) for vehicles and product lines ----------------------
  const regs = new Map(input.regulations.map((r) => [r.id, r]));
  const regulation = (id: string, from: [NodeLabel, string]) => {
    const r = regs.get(id);
    node("Regulation", id, {
      name: r?.short ?? id,
      title: r?.name ?? id,
      ref: r?.ref ?? null,
      met: r?.met ?? null,
      open: r?.open ?? null,
      notMet: r?.notMet ?? null,
      coverage: r?.coverage ?? null,
    });
    rel("SUBJECT_TO", from, ["Regulation", id]);
  };
  for (const p of input.topology.products) {
    if (!productById.has(p.id)) continue;
    for (const r of p.regulations) regulation(r, ["Product", p.id]);
  }

  // Vehicles, ECUs and network topology (configuration) --------------------------------
  const runs = ecuFirmware(input.topology, input.sboms);
  for (const v of input.topology.vehicles) {
    node("Vehicle", v.id, { model: v.model, modelYear: v.modelYear, variant: v.variant });
    for (const r of v.regulations) regulation(r, ["Vehicle", v.id]);
    for (const n of v.networks) node("Network", n.id, { name: n.name, kind: n.kind });
    for (const e of v.ecus) {
      node("ECU", e.id, {
        name: e.name,
        domain: e.domain,
        processor: e.processor,
        productId: e.productId ?? null,
        vehicleId: v.id,
      });
      rel("CONTAINS", ["Vehicle", v.id], ["ECU", e.id]);
      supplier(e.supplier, ["ECU", e.id]);
      const fw = runs.get(e.id);
      if (fw) rel("RUNS", ["ECU", e.id], ["Firmware", fw]);
      for (const f of e.interfaces) {
        node("Interface", f.id, { name: f.name, kind: f.kind, exposure: f.exposure, ecuId: e.id });
        rel("HAS_INTERFACE", ["ECU", e.id], ["Interface", f.id]);
        rel("CONNECTS", ["Interface", f.id], ["ECU", e.id]);
      }
      for (const n of e.networks) {
        rel("CONNECTS", ["ECU", e.id], ["Network", n]);
        rel("CONNECTS", ["Network", n], ["ECU", e.id]);
      }
    }
    for (const r of v.routing)
      rel("ROUTES_TO", ["Network", r.from], ["Network", r.to], { via: r.via });
    for (const a of v.taraAssets) {
      node("TaraAsset", a.id, {
        name: a.name,
        ecuId: a.ecu,
        damageScenario: a.damageScenario,
        impact: a.impact,
        impactCategory: a.impactCategory,
      });
      rel("CONNECTS", ["ECU", a.ecu], ["TaraAsset", a.id]);
    }
  }

  // ThreatActor -USES-> Technique (MITRE ATT&CK) ----------------------------------------
  for (const i of input.intel) {
    if (i.source_id !== "attack") continue;
    const d = i.data ?? {};
    const matrix = typeof d["matrix"] === "string" ? d["matrix"] : null;
    if (i.kind === "ttp")
      node("Technique", i.item_id, {
        name: attackName(i.title, i.item_id),
        tactics: strs(d["tactics"]),
        matrix,
        url: i.url,
      });
    else if (i.kind === "actor")
      node("ThreatActor", i.item_id, {
        name: attackName(i.title, i.item_id),
        aliases: strs(d["aliases"]),
        matrix,
        url: i.url,
      });
  }
  for (const i of input.intel) {
    if (i.source_id !== "attack" || i.kind !== "actor") continue;
    for (const t of strs(i.data?.["uses"])) {
      if (!nodes.has(key("Technique", t))) node("Technique", t, { name: t });
      rel("USES", ["ThreatActor", i.item_id], ["Technique", t]);
    }
    for (const c of i.cves) {
      if (!nodes.has(key("CVE", c))) cveNode(c);
      rel("EXPLOITS", ["ThreatActor", i.item_id], ["CVE", c]);
    }
  }

  return { nodes: [...nodes.values()], rels: [...rels.values()] };
}

/** Counts per label and relationship type, for status lines and tests. */
export function graphStats(g: GraphPayload) {
  const nodes: Partial<Record<NodeLabel, number>> = {};
  const rels: Partial<Record<RelType, number>> = {};
  for (const n of g.nodes) nodes[n.label] = (nodes[n.label] ?? 0) + 1;
  for (const r of g.rels) rels[r.type] = (rels[r.type] ?? 0) + 1;
  return { nodes, rels, totalNodes: g.nodes.length, totalRels: g.rels.length };
}

// ---------------------------------------------------------------- view

/** One node of a query result, as the graph views draw it. */
export type ViewNode = { key: string; label: NodeLabel; id: string; name: string; props: Props };
export type ViewEdge = {
  from: string;
  to: string;
  type: RelType;
  /** Firmware versions an edge stands for once firmware nodes are collapsed. */
  via?: string[];
};
export type GraphView = { nodes: ViewNode[]; edges: ViewEdge[]; truncated: boolean };

export const viewKey = (label: string, id: string) => `${label}:${id}`;

/** Display name for a node: its name or title, else its id. */
export function displayName(label: NodeLabel, id: string, props: Props): string {
  if (label === "Firmware")
    return `${String(props["productId"] ?? "")} ${String(props["version"] ?? id)}`.trim();
  if (label === "Component")
    return props["version"] ? `${String(props["name"])} ${String(props["version"])}` : id;
  if (label === "Vehicle")
    return `${String(props["model"] ?? id)} ${String(props["modelYear"] ?? "")}`.trim();
  if (label === "CVE") return id;
  if (label === "Regulation") return String(props["name"] ?? id);
  if (label === "ThreatActor") return String(props["name"] ?? id);
  if (label === "Technique") {
    const name = props["name"];
    return typeof name === "string" && name !== id ? `${id} ${name}` : id;
  }
  const t = props["name"] ?? props["title"];
  return typeof t === "string" && t ? t : id;
}

// ---------------------------------------------------------------- relationship graph

/**
 * What the relationship graph (Threat Intel › Graph) shows: products, vehicles and ECUs,
 * their components and suppliers, CVEs, the threat actors exploiting them with their
 * techniques, and the regulations that apply. Firmware is walked through but not drawn
 * (see `collapseFirmware`); topology internals stay on the Attack paths page.
 */
export const RELATIONSHIP_LABELS = [
  "Product",
  "Vehicle",
  "ECU",
  "Component",
  "Supplier",
  "CVE",
  "ThreatActor",
  "Technique",
  "Regulation",
] as const satisfies readonly NodeLabel[];
export type RelationshipLabel = (typeof RELATIONSHIP_LABELS)[number];

const WALK_LABELS: NodeLabel[] = [...RELATIONSHIP_LABELS, "Firmware"];
const WALK_TYPES: RelType[] = [
  "CONTAINS",
  "RUNS",
  "HAS_FIRMWARE",
  "HAS_VULN",
  "USES",
  "EXPLOITS",
  "SUPPLIED_BY",
  "SUBJECT_TO",
];

/** Most relationships `toView` keeps from one query. */
export const MAX_VIEW_EDGES = 400;

/** Limits of one relationship graph. */
export const NEIGHBOUR_CAP = 8;
export const MAX_GRAPH_NODES = 120;
export const MAX_DEPTH = 4;

const RETURN_TRIPLE =
  "RETURN DISTINCT labels(a), a.id, properties(a), type(r), labels(b), b.id, properties(b)";

/**
 * One step outward from a set of nodes: each node's relationships, at most `cap` per
 * relationship type and neighbour label, known-exploited and highest CVSS first.
 * Returns `start, type, end` triples (see `toView`). Ids are parameters, never query text.
 */
export function neighboursQuery(
  seeds: readonly { label: string; id: string }[],
  cap = NEIGHBOUR_CAP,
): { statement: string; parameters: Record<string, unknown> } {
  return {
    statement: `
      UNWIND $seeds AS s
      MATCH (a {id: s.id}) WHERE s.label IN labels(a)
      CALL (a) {
        MATCH (a)-[r]-(b)
        WHERE type(r) IN $types AND any(l IN labels(b) WHERE l IN $labels)
        WITH r, b, type(r) AS t, [l IN labels(b) WHERE l IN $labels][0] AS bl
        ORDER BY coalesce(b.kev, false) DESC, coalesce(b.cvss, 0) DESC, b.id
        WITH t, bl, collect(r)[0..$cap] AS rs
        UNWIND rs AS r
        RETURN r
      }
      WITH DISTINCT r
      WITH startNode(r) AS a, r, endNode(r) AS b
      ${RETURN_TRIPLE}`,
    parameters: {
      seeds: seeds.map((x) => ({ label: x.label, id: x.id })),
      labels: WALK_LABELS,
      types: WALK_TYPES,
      cap,
    },
  };
}

/** Text search over the nodes the relationship graph shows: id, name, title or alias. */
export function searchQuery(text: string, limit = 15) {
  return {
    statement: `
      MATCH (n)
      WHERE any(l IN labels(n) WHERE l IN $labels)
        AND (toLower(n.id) CONTAINS $q OR toLower(coalesce(n.name, '')) CONTAINS $q
             OR toLower(coalesce(n.title, '')) CONTAINS $q
             OR any(a IN coalesce(n.aliases, []) WHERE toLower(a) CONTAINS $q))
      WITH n, CASE WHEN toLower(n.id) = $q OR toLower(coalesce(n.name, '')) = $q THEN 0 ELSE 1 END AS rank
      ORDER BY rank, size(n.id), n.id
      LIMIT $limit
      RETURN [l IN labels(n) WHERE l IN $labels][0], n.id, properties(n)`,
    parameters: { q: text.trim().toLowerCase(), labels: [...RELATIONSHIP_LABELS], limit },
  };
}

/** Node counts per label for the legend, and suggested starting points. */
export const OVERVIEW_QUERIES = {
  counts: {
    statement: `
      UNWIND $labels AS l
      CALL (l) { MATCH (n) WHERE l IN labels(n) RETURN count(n) AS c }
      RETURN l, c`,
    parameters: { labels: [...RELATIONSHIP_LABELS] },
  },
  /** Products with the most CVEs, CVEs exploited by actors or KEV, most active actors. */
  seeds: {
    statement: `
      CALL () {
        MATCH (p:Product)
        WITH p, COUNT { (p)-[:HAS_FIRMWARE]->()-[:CONTAINS]->()-[:HAS_VULN]->() } AS w
        WHERE w > 0
        RETURN p AS n, w ORDER BY w DESC, p.id LIMIT 3
        UNION
        MATCH (v:CVE)
        WITH v, COUNT { (v)<-[:EXPLOITS]-() } AS actors,
             EXISTS { (v)<-[:HAS_VULN]-() } AS inSbom
        WHERE inSbom AND (actors > 0 OR v.kev)
        RETURN v AS n, actors * 10 + coalesce(v.cvss, 0) AS w ORDER BY w DESC, v.id LIMIT 3
        UNION
        MATCH (x:ThreatActor)
        WITH x, COUNT { (x)-[:EXPLOITS]->(:CVE)<-[:HAS_VULN]-() } * 10
             + COUNT { (x)-[:EXPLOITS]->() } AS w
        WHERE w > 0
        RETURN x AS n, w ORDER BY w DESC, x.id LIMIT 3
      }
      RETURN [l IN labels(n) WHERE l IN $labels][0], n.id, properties(n)`,
    parameters: { labels: [...RELATIONSHIP_LABELS] },
  },
};

type Triple = [string[], string, Props, string, string[], string, Props];

/** Query rows of `start, type, end` triples as drawable nodes and edges. */
export function toView(rows: readonly unknown[][], maxEdges = MAX_VIEW_EDGES): GraphView {
  const nodes = new Map<string, ViewNode>();
  const edges = new Map<string, ViewEdge>();
  const known = new Set<string>(NODE_LABELS);
  const types = new Set<string>(REL_TYPES);
  const pick = (labels: string[]) => labels.find((l) => known.has(l)) as NodeLabel | undefined;
  let truncated = false;
  for (const raw of rows) {
    const [al, aid, ap, type, bl, bid, bp] = raw as Triple;
    const la = pick(al);
    const lb = pick(bl);
    if (!la || !lb || !types.has(type)) continue;
    const ka = viewKey(la, aid);
    const kb = viewKey(lb, bid);
    const ek = `${ka}|${type}|${kb}`;
    if (edges.has(ek)) continue;
    if (edges.size >= maxEdges) {
      truncated = true;
      break;
    }
    for (const [k, l, id, p] of [
      [ka, la, aid, ap],
      [kb, lb, bid, bp],
    ] as const) {
      if (nodes.has(k)) continue;
      const { syncId: _sync, ...props } = p;
      nodes.set(k, { key: k, label: l, id, name: displayName(l, id, props), props });
    }
    edges.set(ek, { from: ka, to: kb, type: type as RelType });
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()], truncated };
}

/**
 * Shown but not walked through: one technique is used by dozens of groups, so passing
 * through it would fill the graph with unrelated actors. A technique seed still expands.
 */
const LEAF_LABELS = new Set<NodeLabel>(["Technique"]);

/** A relationship graph being grown outward from one node, a step at a time. */
export type Neighbourhood = {
  nodes: Map<string, ViewNode>;
  edges: Map<string, ViewEdge>;
  depth: Map<string, number>;
  truncated: boolean;
};

export function startNeighbourhood(seed: ViewNode): Neighbourhood {
  return {
    nodes: new Map([[seed.key, seed]]),
    edges: new Map(),
    depth: new Map([[seed.key, 0]]),
    truncated: false,
  };
}

/**
 * Add one `neighboursQuery` result. A new node is one step further than the node it was
 * reached from (firmware counts as no step, since it is not drawn). Returns the nodes to
 * expand next: those still short of `maxDepth`.
 */
export function growNeighbourhood(
  hood: Neighbourhood,
  rows: readonly unknown[][],
  maxDepth: number,
  maxNodes = MAX_GRAPH_NODES,
): ViewNode[] {
  const next: ViewNode[] = [];
  const step = toView(rows, Number.POSITIVE_INFINITY);
  const byKey = new Map(step.nodes.map((n) => [n.key, n]));
  for (const e of step.edges) {
    const da = hood.depth.get(e.from);
    const db = hood.depth.get(e.to);
    let ok = da !== undefined && db !== undefined;
    if (!ok && (da !== undefined || db !== undefined)) {
      const fresh = byKey.get(da === undefined ? e.from : e.to)!;
      const d = (da ?? db)! + (fresh.label === "Firmware" ? 0 : 1);
      if (d > maxDepth) continue;
      if (hood.nodes.size >= maxNodes) {
        hood.truncated = true;
        continue;
      }
      hood.nodes.set(fresh.key, fresh);
      hood.depth.set(fresh.key, d);
      if (d < maxDepth && !LEAF_LABELS.has(fresh.label)) next.push(fresh);
      ok = true;
    }
    if (ok) hood.edges.set(`${e.from}|${e.type}|${e.to}`, e);
  }
  return next;
}

/**
 * Hide firmware: an ECU or product links straight to the components of the firmware it
 * runs or ships (CONTAINS, with the firmware versions in `via`), and an ECU links to the
 * product whose firmware it runs (RUNS).
 */
export function collapseFirmware(view: Omit<GraphView, "truncated">): {
  nodes: ViewNode[];
  edges: ViewEdge[];
} {
  const fw = new Map(view.nodes.filter((n) => n.label === "Firmware").map((n) => [n.key, n]));
  const edges = new Map<string, ViewEdge>();
  const add = (e: ViewEdge, via: string) => {
    const k = `${e.from}|${e.type}|${e.to}`;
    const prev = edges.get(k);
    edges.set(k, { ...e, via: [...new Set([...(prev?.via ?? []), via])].sort() });
  };
  for (const e of view.edges)
    if (!fw.has(e.from) && !fw.has(e.to)) edges.set(`${e.from}|${e.type}|${e.to}`, e);
  for (const [k, f] of fw) {
    const version = String(f.props["version"] ?? f.id);
    const parents = view.edges.filter((e) => e.to === k);
    const children = view.edges.filter((e) => e.from === k && e.type === "CONTAINS");
    for (const p of parents)
      for (const c of children) add({ from: p.from, to: c.to, type: "CONTAINS" }, version);
    const ecus = parents.filter((e) => e.type === "RUNS");
    const prods = parents.filter((e) => e.type === "HAS_FIRMWARE");
    for (const e of ecus)
      for (const p of prods) add({ from: e.from, to: p.from, type: "RUNS" }, version);
  }
  const used = new Set([...edges.values()].flatMap((e) => [e.from, e.to]));
  const nodes = view.nodes.filter((n) => !fw.has(n.key));
  return {
    // Keep a lone seed; drop nodes that only hung off firmware.
    nodes: nodes.filter((n) => used.has(n.key) || nodes.length === 1),
    edges: [...edges.values()],
  };
}

// ---------------------------------------------------------------- doc queries

/**
 * 6.1 affected-product query (NFR-03): which vehicles, ECUs and firmware versions a
 * vulnerability reaches. The doc's query, verbatim apart from the CVE parameter.
 */
export const AFFECTED_VEHICLES_QUERY = `
MATCH (cve:CVE {id: $cveId})<-[:HAS_VULN]-(c:Component)
      <-[:CONTAINS]-(f:Firmware)<-[:RUNS]-(e:ECU)<-[:CONTAINS]-(v:Vehicle)
RETURN v.model, v.variant, collect(DISTINCT e.name) AS ecus, collect(DISTINCT f.version) AS firmware`;

/**
 * 5.6.2 path generation: traverse the topology from each external interface to each TARA
 * asset, limited by the maximum number of steps and by the routing between networks. The
 * doc's query generalised from one remote interface and one asset to all of them; a path
 * visits each node at most once.
 */
export function pathGenerationQuery(maxSteps: number): string {
  const n = Math.max(1, Math.min(12, Math.trunc(maxSteps)));
  return `
MATCH p = (i:Interface)-[:CONNECTS|ROUTES_TO*1..${n}]->(a:TaraAsset)
WHERE all(x IN nodes(p) WHERE single(y IN nodes(p) WHERE y = x))
RETURN i.id AS entry, [x IN nodes(p) WHERE x:ECU | x.id] AS ecus, a.id AS asset,
       [r IN relationships(p) WHERE type(r) = 'ROUTES_TO' | r.via] AS via
ORDER BY length(p)`;
}
