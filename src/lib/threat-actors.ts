// Threat actors from MITRE ATT&CK (groups, ingested by the "attack" feed into intel_items as
// kind "actor"). Pure and client-safe; the read lives in intel.functions.ts.

export type ThreatActor = {
  /** ATT&CK group id, e.g. G0034. */
  id: string;
  name: string;
  aliases: string[];
  /** ATT&CK matrices the group appears in: enterprise, ics, mobile. */
  matrices: string[];
  /** Techniques the group uses (ATT&CK ids). */
  techniques: string[];
  /** CVEs ATT&CK cites the group exploiting. */
  cves: string[];
  summary: string | null;
  url: string | null;
};

type ActorRow = {
  item_id: string;
  title: string;
  url: string | null;
  cves: string[] | null;
  summary: string | null;
  data: Record<string, unknown> | null;
};

const strs = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

/** A stored intel item to an actor. The title is "<id> <name>"; the name is what follows the id. */
export function rowToActor(r: ActorRow): ThreatActor {
  const d = r.data ?? {};
  const name = r.title.startsWith(`${r.item_id} `) ? r.title.slice(r.item_id.length + 1) : r.title;
  const matrices = strs(d["matrices"]);
  const one = typeof d["matrix"] === "string" ? [d["matrix"]] : [];
  return {
    id: r.item_id,
    name: name || r.item_id,
    aliases: strs(d["aliases"]).filter((a) => a !== name),
    matrices: [...new Set(matrices.length ? matrices : one)].sort(),
    techniques: strs(d["uses"]),
    cves: [...new Set(r.cves ?? [])].sort(),
    summary: r.summary
      ? r.summary
          .replace(/\(Citation:[^)]*\)/g, "")
          .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
          .replace(/\s+/g, " ")
          .trim()
      : null,
    url: r.url,
  };
}

export type RankedActor = ThreatActor & {
  /** The actor's CVEs found in our SBOMs. */
  ourCves: string[];
  /** Active in the ICS matrix: the closest ATT&CK gets to vehicles and factories. */
  ics: boolean;
};

/**
 * Most relevant first: actors exploiting CVEs in our SBOMs, then ICS actors, then actors with
 * any documented CVE, then by name.
 */
export function rankActors(
  actors: readonly ThreatActor[],
  ours: ReadonlySet<string>,
): RankedActor[] {
  return actors
    .map((a) => ({
      ...a,
      ourCves: a.cves.filter((c) => ours.has(c)),
      ics: a.matrices.includes("ics"),
    }))
    .sort(
      (a, b) =>
        b.ourCves.length - a.ourCves.length ||
        Number(b.ics) - Number(a.ics) ||
        b.cves.length - a.cves.length ||
        a.name.localeCompare(b.name),
    );
}

/** Case-insensitive match on id, name, alias, CVE or technique. */
export function actorMatches(a: ThreatActor, q: string): boolean {
  const n = q.trim().toLowerCase();
  if (!n) return true;
  return [a.id, a.name, ...a.aliases, ...a.cves, ...a.techniques].some((s) =>
    s.toLowerCase().includes(n),
  );
}
