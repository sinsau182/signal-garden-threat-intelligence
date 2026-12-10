/**
 * Attack paths (design document 5.6): candidate generation over the topology graph,
 * analyst decisions in PostgreSQL (6.2 attack_path), and their projection into Neo4j:
 *   (:AttackPath)-[:STARTS_AT]->(:Interface)   (:AttackPath)-[:TARGETS]->(:TaraAsset)
 *   (:AttackPath)-[:HAS_STEP {ord}]->(:PathStep)-[:LOCATED_ON]->(:ECU)
 *   (:PathStep)-[:EXPLOITS]->(:CVE)            (:PathStep)-[:USES]->(:Technique)
 * (5.5.3: "attack-path step to vulnerability and component"). Server-only.
 */
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  pathId,
  proposePotential,
  stepFeasibilityOf,
  stepStatus,
  type AttackPath,
  type PathStep,
  type StepCve,
} from "@/lib/attack-path";
import type { Statement } from "@/lib/neo4j.server";
import { pathGenerationQuery } from "@/lib/threat-graph";
import { topology, topologyIndex, type Topology } from "@/lib/topology";

type Admin = SupabaseClient;

export type PathRow = {
  id: string;
  vehicle_id: string;
  entry: AttackPath["entry"];
  steps: PathStep[];
  target: AttackPath["target"];
  status: AttackPath["status"];
  owner: string | null;
  threat_scenario: string | null;
  feasibility: string | null;
  risk: number | null;
  decided_by: string | null;
  decided_at: string | null;
};

export const rowToPath = (r: PathRow): AttackPath => ({
  id: r.id,
  vehicleId: r.vehicle_id,
  entry: r.entry,
  steps: r.steps,
  target: r.target,
  status: r.status,
  owner: r.owner,
  threatScenario: r.threat_scenario,
  decidedBy: r.decided_by,
  decidedAt: r.decided_at,
});

export async function readStoredPaths(admin: Admin): Promise<AttackPath[]> {
  const { data, error } = await admin.from("attack_paths").select("*").limit(5000);
  if (error) throw new Error(error.message);
  return ((data ?? []) as PathRow[]).map(rowToPath);
}

export type GeneratedRow = { entry: string; ecus: string[]; asset: string; via: string[] };
export type EcuCveRow = { ecu: string } & StepCve;

/** Candidate paths from generation rows and the CVEs in each ECU's firmware. Pure. */
export function buildCandidates(
  rows: readonly GeneratedRow[],
  ecuCves: readonly EcuCveRow[],
  t: Topology = topology,
): AttackPath[] {
  const idx = topologyIndex(t);
  const cvesByEcu = new Map<string, StepCve[]>();
  for (const { ecu, ...c } of ecuCves) {
    const list = cvesByEcu.get(ecu) ?? [];
    if (!list.some((x) => x.id === c.id && x.component === c.component)) list.push(c);
    cvesByEcu.set(ecu, list);
  }
  const out = new Map<string, AttackPath>();
  for (const r of rows) {
    const entry = idx.interfaces.get(r.entry);
    const asset = idx.assets.get(r.asset);
    if (!entry || !asset || r.ecus.length === 0) continue;
    const id = pathId(r.entry, r.ecus, r.asset);
    if (out.has(id)) continue;
    const steps: PathStep[] = r.ecus.map((ecuId, i) => {
      const ecu = idx.ecus.get(ecuId);
      const cves = (cvesByEcu.get(ecuId) ?? []).sort(
        (a, b) => Number(b.kev) - Number(a.kev) || (b.cvss ?? 0) - (a.cvss ?? 0),
      );
      return {
        ecuId,
        location: ecu?.name ?? ecuId,
        technique: null,
        cves,
        potential: proposePotential({ entry: i === 0, exposure: entry.exposure, cves }),
        idsRule: null,
        note: null,
      };
    });
    out.set(id, {
      id,
      vehicleId: entry.vehicleId,
      entry: {
        interfaceId: entry.id,
        name: entry.name,
        exposure: entry.exposure,
        ecuId: entry.ecuId,
      },
      steps,
      target: {
        assetId: asset.id,
        name: asset.name,
        damageScenario: asset.damageScenario,
        impact: asset.impact,
      },
      status: "candidate",
      owner: null,
      threatScenario: null,
      decidedBy: null,
      decidedAt: null,
    });
  }
  return [...out.values()];
}

/** CVEs per ECU, through the firmware it runs (6.1 asset hierarchy). */
export const ECU_CVES_QUERY = `
MATCH (e:ECU)-[:RUNS]->(:Firmware)-[:CONTAINS]->(c:Component)-[h:HAS_VULN]->(v:CVE)
RETURN e.id AS ecu, v.id AS id, v.cvss AS cvss, coalesce(v.kev, false) AS kev,
       v.exploitMaturity AS exploitMaturity,
       c.name + coalesce(' ' + c.version, '') AS component, h.firstSeen AS firstSeen`;

/** Generate candidates from the live graph (5.6.2). */
export async function generateCandidates(): Promise<AttackPath[]> {
  const { cypher, records } = await import("@/lib/neo4j.server");
  const [paths, cves] = await cypher(
    [{ statement: pathGenerationQuery(topology.maxSteps) }, { statement: ECU_CVES_QUERY }],
    60_000,
  );
  return buildCandidates(records<GeneratedRow>(paths), records<EcuCveRow>(cves));
}

const stepProps = (p: AttackPath, s: PathStep, ord: number) => ({
  id: `${p.id}#${ord}`,
  pathId: p.id,
  ord,
  ecuId: s.ecuId,
  location: s.location,
  technique: s.technique,
  status: stepStatus(s),
  feasibility: stepFeasibilityOf(s),
  idsRule: s.idsRule,
  cves: s.cves.map((c) => c.id),
});

/** Cypher that replaces the graph copy of the given stored paths. */
export function pathStatements(
  paths: readonly (AttackPath & { feasibility: string | null; risk: number | null })[],
): Statement[] {
  const ids = paths.map((p) => p.id);
  const rows = paths.map((p) => ({
    id: p.id,
    entry: p.entry.interfaceId,
    target: p.target.assetId,
    props: {
      status: p.status,
      risk: p.risk,
      feasibility: p.feasibility,
      owner: p.owner,
      threatScenario: p.threatScenario,
      vehicleId: p.vehicleId,
      name: `${p.entry.name} → ${p.target.name}`,
    },
    steps: p.steps.map((s, i) => stepProps(p, s, i)),
  }));
  return [
    {
      statement: `MATCH (s:PathStep) WHERE s.pathId IN $ids DETACH DELETE s`,
      parameters: { ids },
    },
    {
      statement: `UNWIND $rows AS r
        MERGE (p:AttackPath {id: r.id}) SET p = r.props, p.id = r.id
        WITH p, r
        OPTIONAL MATCH (p)-[old:STARTS_AT|TARGETS]->() DELETE old
        WITH DISTINCT p, r
        OPTIONAL MATCH (i:Interface {id: r.entry}) FOREACH (_ IN CASE WHEN i IS NULL THEN [] ELSE [1] END | MERGE (p)-[:STARTS_AT]->(i))
        WITH p, r
        OPTIONAL MATCH (a:TaraAsset {id: r.target}) FOREACH (_ IN CASE WHEN a IS NULL THEN [] ELSE [1] END | MERGE (p)-[:TARGETS]->(a))
        WITH p, r
        UNWIND r.steps AS s
        CREATE (x:PathStep) SET x = s
        CREATE (p)-[:HAS_STEP {ord: s.ord}]->(x)
        WITH x, s
        OPTIONAL MATCH (e:ECU {id: s.ecuId}) FOREACH (_ IN CASE WHEN e IS NULL THEN [] ELSE [1] END | MERGE (x)-[:LOCATED_ON]->(e))
        WITH x, s
        FOREACH (c IN s.cves | MERGE (v:CVE {id: c}) MERGE (x)-[:EXPLOITS]->(v))
        FOREACH (t IN CASE WHEN s.technique IS NULL THEN [] ELSE [s.technique] END |
          MERGE (te:Technique {id: t}) MERGE (x)-[:USES]->(te))`,
      parameters: { rows },
    },
  ];
}

/** Remove graph copies of paths no longer stored. */
export function prunePathsStatement(keep: readonly string[]): Statement {
  return {
    statement: `MATCH (p:AttackPath) WHERE NOT p.id IN $keep
      OPTIONAL MATCH (s:PathStep {pathId: p.id})
      DETACH DELETE s, p`,
    parameters: { keep: [...keep] },
  };
}
