// Auto-ISAC Automotive Threat Matrix (ATM): tactics as columns, techniques as cells, heat = IDS
// detections mapped to the technique by the detection rule catalogue. The catalogue itself is
// config/auto-isac-atm.json (generated from the official release by
// scripts/sync-auto-isac-atm.ts). Pure and client-safe.
import { z } from "zod";
import raw from "../../config/auto-isac-atm.json";

const tacticId = /^ATM-TA\d{4}$/;
const techniqueId = /^ATM-T\d{4}$/;

export const atmSchema = z
  .object({
    source: z.string().url(),
    release: z.string().nullable(),
    tactics: z
      .array(
        z.object({
          id: z.string().regex(tacticId),
          shortname: z.string().regex(/^[a-z_]+$/),
          name: z.string().min(1),
        }),
      )
      .min(1),
    techniques: z.array(
      z.object({
        id: z.string().regex(techniqueId),
        name: z.string().min(1),
        tactics: z.array(z.string()),
        url: z.string().url(),
        examples: z.number().int().min(0),
      }),
    ),
  })
  .superRefine((c, ctx) => {
    const dup = (ids: string[], path: string) => {
      const seen = new Set<string>();
      for (const id of ids) {
        if (seen.has(id))
          ctx.addIssue({ code: "custom", path: [path], message: `duplicate ${id}` });
        seen.add(id);
      }
    };
    dup(
      c.tactics.map((t) => t.id),
      "tactics",
    );
    dup(
      c.techniques.map((t) => t.id),
      "techniques",
    );
    const known = new Set(c.tactics.map((t) => t.shortname));
    for (const t of c.techniques)
      for (const s of t.tactics)
        if (!known.has(s))
          ctx.addIssue({
            code: "custom",
            path: ["techniques"],
            message: `${t.id}: unknown tactic ${s}`,
          });
  });

export type AtmCatalogue = z.infer<typeof atmSchema>;
export type AtmTechnique = AtmCatalogue["techniques"][number];

/** The catalogue as shipped. Throws at module load if invalid. */
export const atm: AtmCatalogue = atmSchema.parse(raw);
export const atmTechniques = new Map(atm.techniques.map((t) => [t.id, t]));

/** Detections behind one technique. */
export type AtmEvidence = {
  /** IDS events (sum of `count`). */
  events: number;
  /** Distinct vehicles with such events. */
  vehicles: number;
  /** IDS categories that map to the technique. */
  categories: string[];
};

export type AtmCell = { technique: AtmTechnique; evidence: AtmEvidence | null };
export type AtmColumn = { tactic: string; label: string; cells: AtmCell[] };

/**
 * One column per ATM tactic in matrix order (techniques with no tactic are left out). A technique
 * in several tactics shows in each. Cells are sorted by detected events, then public examples,
 * then id; `detectedOnly` keeps the cells with evidence.
 */
export function buildAtmMatrix(
  evidence: ReadonlyMap<string, AtmEvidence>,
  detectedOnly = false,
  catalogue: AtmCatalogue = atm,
): AtmColumn[] {
  return catalogue.tactics.map((tactic) => ({
    tactic: tactic.id,
    label: tactic.name,
    cells: catalogue.techniques
      .filter((t) => t.tactics.includes(tactic.shortname))
      .map((technique) => ({ technique, evidence: evidence.get(technique.id) ?? null }))
      .filter((c) => !detectedOnly || c.evidence)
      .sort(
        (x, y) =>
          (y.evidence?.events ?? 0) - (x.evidence?.events ?? 0) ||
          y.technique.examples - x.technique.examples ||
          x.technique.id.localeCompare(y.technique.id),
      ),
  }));
}
