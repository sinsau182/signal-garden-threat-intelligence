/**
 * ATT&CK exposure graph (Threat Intel › ATT&CK): which attack techniques matter to your
 * products, and why. Product -> CVE in its firmware -> threat actor that exploits the CVE
 * -> technique the actor uses -> tactic (attack stage). A technique's heat is the number of
 * those actors that use it. Built from the Neo4j graph; pure and client-safe.
 */

export const EXPOSURE_KINDS = ["Product", "CVE", "ThreatActor", "Technique", "Tactic"] as const;
export type ExposureKind = (typeof EXPOSURE_KINDS)[number];

/** ATT&CK tactics in kill-chain order: Enterprise, then the ICS-only ones. */
export const TACTIC_ORDER = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "stealth",
  "evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "inhibit-response-function",
  "impair-process-control",
  "impact",
] as const;

const tacticRank = (t: string) => {
  const i = (TACTIC_ORDER as readonly string[]).indexOf(t);
  return i < 0 ? TACTIC_ORDER.length : i;
};

/** "initial-access" -> "Initial Access"; "command-and-control" -> "Command and Control". */
export const tacticName = (t: string) =>
  t
    .split("-")
    .map((w, i) =>
      i > 0 && (w === "and" || w === "of") ? w : w.charAt(0).toUpperCase() + w.slice(1),
    )
    .join(" ");

/**
 * One row per product, CVE, actor and technique path. CVEs count when they are in the
 * product's latest firmware or in firmware a vehicle ECU runs.
 */
export const ATTACK_EXPOSURE_QUERY = `
MATCH (p:Product)-[:HAS_FIRMWARE]->(f:Firmware)-[:CONTAINS]->(:Component)-[:HAS_VULN]->(v:CVE)
      <-[:EXPLOITS]-(x:ThreatActor)-[:USES]->(t:Technique)
WHERE f.latest OR EXISTS { (f)<-[:RUNS]-(:ECU) }
RETURN DISTINCT p.id, coalesce(p.name, p.id), v.id, coalesce(v.cvss, 0), coalesce(v.kev, false),
       x.id, coalesce(x.name, x.id), t.id, coalesce(t.name, t.id), coalesce(t.tactics, []),
       t.url`;

export type ExposureRow = [
  productId: string,
  productName: string,
  cveId: string,
  cvss: number,
  kev: boolean,
  actorId: string,
  actorName: string,
  techniqueId: string,
  techniqueName: string,
  tactics: string[],
  techniqueUrl: string | null,
];

export type ExposureNode = {
  key: string;
  kind: ExposureKind;
  id: string;
  name: string;
  /** Technique and tactic: number of distinct actors behind it. */
  heat: number;
  props: Record<string, string | number | boolean | null>;
};
export type ExposureEdge = { from: string; to: string };
export type ExposureGraph = {
  nodes: ExposureNode[];
  edges: ExposureEdge[];
  /** Techniques in the data, and how many are left out by the limit. */
  techniques: number;
  hidden: number;
  /** Highest technique heat, for colour scaling. */
  maxHeat: number;
};

const k = (kind: ExposureKind, id: string) => `${kind}:${id}`;

/**
 * Nodes and edges for the graph. Keeps the `limit` hottest techniques (most actors, then
 * id) and only the actors, CVEs and products that still lead to one of them.
 */
export function attackExposure(rows: readonly unknown[][], limit = 25): ExposureGraph {
  const typed = rows as unknown as ExposureRow[];
  const actorsByTech = new Map<string, Set<string>>();
  for (const r of typed) {
    const set = actorsByTech.get(r[7]) ?? new Set<string>();
    set.add(r[5]);
    actorsByTech.set(r[7], set);
  }
  const ranked = [...actorsByTech.entries()]
    .map(([id, a]) => ({ id, heat: a.size }))
    .sort((a, b) => b.heat - a.heat || a.id.localeCompare(b.id));
  const kept = new Set(ranked.slice(0, Math.max(0, limit)).map((t) => t.id));

  const nodes = new Map<string, ExposureNode>();
  const edges = new Map<string, ExposureEdge>();
  const node = (n: Omit<ExposureNode, "key">) => {
    const key = k(n.kind, n.id);
    if (!nodes.has(key)) nodes.set(key, { key, ...n });
    return key;
  };
  const edge = (from: string, to: string) => edges.set(`${from}|${to}`, { from, to });
  const tacticActors = new Map<string, Set<string>>();

  for (const r of typed) {
    const [pid, pname, cve, cvss, kev, aid, aname, tid, tname, tactics, url] = r;
    if (!kept.has(tid)) continue;
    const heat = actorsByTech.get(tid)!.size;
    const p = node({ kind: "Product", id: pid, name: pname, heat: 0, props: {} });
    const v = node({ kind: "CVE", id: cve, name: cve, heat: 0, props: { cvss, kev } });
    const a = node({ kind: "ThreatActor", id: aid, name: aname, heat: 0, props: {} });
    const t = node({
      kind: "Technique",
      id: tid,
      name: tname,
      heat,
      props: { url, tactics: tactics.map(tacticName).join(", ") },
    });
    edge(p, v);
    edge(v, a);
    edge(a, t);
    for (const tac of tactics) {
      const x = node({ kind: "Tactic", id: tac, name: tacticName(tac), heat: 0, props: {} });
      edge(t, x);
      const set = tacticActors.get(tac) ?? new Set<string>();
      set.add(aid);
      tacticActors.set(tac, set);
    }
  }
  for (const [tac, set] of tacticActors) nodes.get(k("Tactic", tac))!.heat = set.size;

  return {
    nodes: [...nodes.values()],
    edges: [...edges.values()],
    techniques: ranked.length,
    hidden: Math.max(0, ranked.length - kept.size),
    maxHeat: ranked[0]?.heat ?? 0,
  };
}

/** Tactic order for the layout; unknown tactics last. */
export const compareTactics = (a: string, b: string) =>
  tacticRank(a) - tacticRank(b) || a.localeCompare(b);

/**
 * Everything on a path through one node: walk left (towards products) and right (towards
 * tactics) from it. Used to light up why a technique matters, or what an actor does.
 */
export function pathsThrough(g: Pick<ExposureGraph, "edges">, key: string): Set<string> {
  const out = new Set([key]);
  const walk = (start: string, dir: "left" | "right") => {
    const stack = [start];
    while (stack.length) {
      const cur = stack.pop()!;
      for (const e of g.edges) {
        const next =
          dir === "right" ? (e.from === cur ? e.to : null) : e.to === cur ? e.from : null;
        if (next && !out.has(next)) {
          out.add(next);
          stack.push(next);
        }
      }
    }
  };
  walk(key, "left");
  walk(key, "right");
  return out;
}
