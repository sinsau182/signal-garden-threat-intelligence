// ATT&CK matrix (Threat intel › ATT&CK): tactics as columns, techniques as cells, heat = how many
// threat actors use the technique. Built from the "attack" feed (techniques and groups in
// intel_items). Pure and client-safe.
import type { RankedActor } from "@/lib/threat-actors";

export const ATTACK_MATRICES = ["enterprise", "ics", "mobile"] as const;
export type AttackMatrixId = (typeof ATTACK_MATRICES)[number];

export type AttackTechnique = {
  /** T1190, T1059.001, T0866 */
  id: string;
  name: string;
  /** Tactic short names (kill chain phases), e.g. initial-access. */
  tactics: string[];
  matrices: string[];
  url: string | null;
};

/** Kill chain order per matrix; tactics not listed here follow in name order. */
const TACTIC_ORDER: Record<AttackMatrixId, string[]> = {
  enterprise: [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "defense-impairment",
    "stealth",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
  ],
  ics: [
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "evasion",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "inhibit-response-function",
    "impair-process-control",
    "impact",
  ],
  mobile: [
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
  ],
};

/** "initial-access" → "Initial access"; "command-and-control" → "Command and control". */
export const tacticLabel = (t: string) => {
  const words = t.split("-");
  return [words[0]!.charAt(0).toUpperCase() + words[0]!.slice(1), ...words.slice(1)].join(" ");
};

/** T1059.001 → T1059: the matrix shows parent techniques; sub-technique use counts for the parent. */
export const parentTechnique = (id: string) => id.split(".")[0]!;

export type MatrixCell = {
  technique: AttackTechnique;
  /** Actors exploiting CVEs in our SBOMs that use the technique or one of its sub-techniques. */
  ours: string[];
  /** Every tracked actor that uses it. */
  all: string[];
};

export type MatrixColumn = { tactic: string; label: string; cells: MatrixCell[] };

/**
 * One column per tactic of `matrix`, in kill chain order, with the parent techniques used by at
 * least one actor (or every technique when `includeUnused`). Cells are sorted by actors
 * exploiting our CVEs, then all actors, then id.
 */
export function buildMatrix(
  techniques: readonly AttackTechnique[],
  actors: readonly Pick<RankedActor, "name" | "techniques" | "ourCves">[],
  matrix: AttackMatrixId,
  includeUnused = false,
): MatrixColumn[] {
  const ours = new Map<string, Set<string>>();
  const all = new Map<string, Set<string>>();
  const add = (m: Map<string, Set<string>>, t: string, a: string) => {
    let s = m.get(t);
    if (!s) m.set(t, (s = new Set()));
    s.add(a);
  };
  for (const a of actors)
    for (const t of a.techniques) {
      const p = parentTechnique(t);
      add(all, p, a.name);
      if (a.ourCves.length > 0) add(ours, p, a.name);
    }

  const byTactic = new Map<string, MatrixCell[]>();
  for (const t of techniques) {
    if (t.id.includes(".") || !t.matrices.includes(matrix)) continue;
    const users = [...(all.get(t.id) ?? [])].sort();
    if (!includeUnused && users.length === 0) continue;
    const cell: MatrixCell = { technique: t, ours: [...(ours.get(t.id) ?? [])].sort(), all: users };
    for (const tactic of t.tactics) byTactic.set(tactic, [...(byTactic.get(tactic) ?? []), cell]);
  }

  const order = TACTIC_ORDER[matrix];
  const rank = (t: string) => (order.includes(t) ? order.indexOf(t) : order.length);
  return [...byTactic.keys()]
    .sort((a, b) => rank(a) - rank(b) || a.localeCompare(b))
    .map((tactic) => ({
      tactic,
      label: tacticLabel(tactic),
      cells: byTactic
        .get(tactic)!
        .sort(
          (x, y) =>
            y.ours.length - x.ours.length ||
            y.all.length - x.all.length ||
            x.technique.id.localeCompare(y.technique.id),
        ),
    }));
}

/** Technique rows as stored by the attack feed. The title is "<id> <name>". */
export function rowToTechnique(r: {
  item_id: string;
  title: string;
  url: string | null;
  data: Record<string, unknown> | null;
}): AttackTechnique {
  const d = r.data ?? {};
  const strs = (v: unknown) =>
    Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  const matrices = strs(d["matrices"]);
  return {
    id: r.item_id,
    name: r.title.startsWith(`${r.item_id} `) ? r.title.slice(r.item_id.length + 1) : r.title,
    tactics: strs(d["tactics"]),
    matrices: matrices.length ? matrices : typeof d["matrix"] === "string" ? [d["matrix"]] : [],
    url: r.url,
  };
}
