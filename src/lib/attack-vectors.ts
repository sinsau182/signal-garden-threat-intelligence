// Attack vector taxonomy: where an attack enters or travels (xNexus teardown, gap 1; UNECE
// R155 Annex 5 Part A groups threats the same way). Loads and validates
// config/attack-vectors.json. Pure and client-safe. Never hard-code a vector list elsewhere:
// topology interfaces, IDS events, attack paths and intel items all resolve through here.
import * as z from "zod";
import raw from "../../config/attack-vectors.json";
import type { Exposure } from "@/lib/topology";

/**
 * Same values as EXPOSURES in src/lib/topology.ts. Repeated because topology.ts imports this
 * module to validate interface tags; a test keeps the two lists equal.
 */
export const VECTOR_EXPOSURES = [
  "remote",
  "adjacent",
  "local",
  "physical",
] as const satisfies readonly Exposure[];

const id = z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/, "lower-case letters, digits and -");

const groupSchema = z
  .object({ id, name: z.string().min(1), description: z.string().min(1) })
  .strict();

const vectorSchema = z
  .object({
    id,
    name: z.string().min(1),
    groups: z.array(id).min(1),
    exposure: z.enum(VECTOR_EXPOSURES),
    /** Topology interface or network kinds that resolve to this vector by default. */
    kinds: z.array(z.string().min(1)).default([]),
    /** Whole-word, case-insensitive phrases that tag threat intel text. */
    keywords: z.array(z.string().min(2)).default([]),
  })
  .strict();

export const attackVectorsSchema = z
  .object({
    $comment: z.string().optional(),
    version: z.literal(1),
    groups: z.array(groupSchema).min(1),
    vectors: z.array(vectorSchema).min(1),
  })
  .strict()
  .superRefine((t, ctx) => {
    const groups = new Set<string>();
    t.groups.forEach((g, i) => {
      if (groups.has(g.id))
        ctx.addIssue({ code: "custom", path: ["groups", i, "id"], message: `duplicate ${g.id}` });
      groups.add(g.id);
    });
    const vectors = new Set<string>();
    const kinds = new Map<string, string>();
    t.vectors.forEach((v, i) => {
      if (vectors.has(v.id) || groups.has(v.id))
        ctx.addIssue({ code: "custom", path: ["vectors", i, "id"], message: `duplicate ${v.id}` });
      vectors.add(v.id);
      v.groups.forEach((g, gi) => {
        if (!groups.has(g))
          ctx.addIssue({
            code: "custom",
            path: ["vectors", i, "groups", gi],
            message: `unknown group ${g}`,
          });
      });
      v.kinds.forEach((k, ki) => {
        const owner = kinds.get(k);
        if (owner)
          ctx.addIssue({
            code: "custom",
            path: ["vectors", i, "kinds", ki],
            message: `kind ${k} already maps to ${owner}`,
          });
        kinds.set(k, v.id);
      });
    });
  });

export type AttackVectorConfig = z.infer<typeof attackVectorsSchema>;
export type AttackVectorGroup = AttackVectorConfig["groups"][number];
export type AttackVector = AttackVectorConfig["vectors"][number];

/** Throws a ZodError describing every problem. */
export function parseAttackVectors(input: unknown): AttackVectorConfig {
  return attackVectorsSchema.parse(input);
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

/** Lookups built once per taxonomy. */
export function buildTaxonomy(config: AttackVectorConfig) {
  const vectors = new Map(config.vectors.map((v) => [v.id, v]));
  const groups = new Map(config.groups.map((g) => [g.id, g]));
  const byKind = new Map(config.vectors.flatMap((v) => v.kinds.map((k) => [k, v] as const)));
  const matchers = config.vectors
    .filter((v) => v.keywords.length > 0)
    .map((v) => ({
      vector: v,
      // Whole words only: "CAN bus" must not match inside "scan business".
      re: new RegExp(`(?<![\\w-])(?:${v.keywords.map(escape).join("|")})(?![\\w-])`, "i"),
    }));
  return { config, vectors, groups, byKind, matchers };
}
export type Taxonomy = ReturnType<typeof buildTaxonomy>;

/** The taxonomy as shipped in config/attack-vectors.json. Throws at module load if invalid. */
export const taxonomy: Taxonomy = buildTaxonomy(parseAttackVectors(raw));

/** Vector of a topology interface: its explicit tag, else the vector that owns its kind. */
export function interfaceVector(
  iface: { kind: string; attackVector?: string | null | undefined },
  t: Taxonomy = taxonomy,
): AttackVector | null {
  if (iface.attackVector) return t.vectors.get(iface.attackVector) ?? null;
  return t.byKind.get(iface.kind) ?? null;
}

/** Vectors whose keywords appear in the text, in taxonomy order. */
export function classifyText(
  text: string | null | undefined,
  t: Taxonomy = taxonomy,
): AttackVector[] {
  if (!text) return [];
  return t.matchers.filter((m) => m.re.test(text)).map((m) => m.vector);
}

/** Context key a sensor may set on an IDS event to name the vector itself. */
export const EVENT_VECTOR_KEY = "attackVector";

/** Counts per group and per vector. A vector in several groups counts once in each. */
export type VectorTotals = {
  byGroup: Record<string, number>;
  byVector: Record<string, number>;
  /** Weight with no vector: events that name neither an interface nor a network kind. */
  unattributed: number;
};

export function vectorTotals(
  items: readonly { vector: string | null; weight?: number }[],
  t: Taxonomy = taxonomy,
): VectorTotals {
  const totals: VectorTotals = {
    byGroup: Object.fromEntries(t.config.groups.map((g) => [g.id, 0])),
    byVector: {},
    unattributed: 0,
  };
  for (const { vector, weight = 1 } of items) {
    const v = vector ? t.vectors.get(vector) : undefined;
    if (!v) {
      totals.unattributed += weight;
      continue;
    }
    totals.byVector[v.id] = (totals.byVector[v.id] ?? 0) + weight;
    for (const g of v.groups) totals.byGroup[g] = (totals.byGroup[g] ?? 0) + weight;
  }
  return totals;
}
