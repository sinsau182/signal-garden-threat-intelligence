// Detection rule catalogue: what each IDS event category is evidence of (Auto-ISAC ATM techniques,
// attack vector). config/detection-rules.json is the master list. Pure and client-safe.
import { z } from "zod";
import raw from "../../config/detection-rules.json";
import { atm as defaultAtm, type AtmCatalogue, type AtmEvidence } from "@/lib/auto-isac-atm";
import { taxonomy as defaultTaxonomy, type Taxonomy } from "@/lib/attack-vectors";

export const detectionRulesSchema = z.object({
  version: z.literal(1),
  rules: z.array(
    z.object({
      category: z.string().regex(/^[a-z0-9-]{1,64}$/),
      name: z.string().min(1).max(80),
      description: z.string().min(1).max(300),
      atm: z.array(z.string().regex(/^ATM-T\d{4}$/)).min(1),
      attackVector: z.string().optional(),
    }),
  ),
});
export type DetectionRules = z.infer<typeof detectionRulesSchema>;
export type DetectionRule = DetectionRules["rules"][number];

/** Parses and checks every reference. Throws a ZodError describing every problem. */
export function parseDetectionRules(
  input: unknown,
  catalogue: AtmCatalogue = defaultAtm,
  tax: Taxonomy = defaultTaxonomy,
): DetectionRules {
  const techniques = new Set(catalogue.techniques.map((t) => t.id));
  return detectionRulesSchema
    .superRefine((c, ctx) => {
      const seen = new Set<string>();
      c.rules.forEach((r, i) => {
        const at = (message: string) =>
          ctx.addIssue({ code: "custom", path: ["rules", i], message });
        if (seen.has(r.category)) at(`duplicate category ${r.category}`);
        seen.add(r.category);
        for (const id of r.atm)
          if (!techniques.has(id)) at(`${r.category}: unknown ATM technique ${id}`);
        if (r.attackVector && !tax.vectors.has(r.attackVector))
          at(`${r.category}: unknown attack vector ${r.attackVector}`);
      });
    })
    .parse(input);
}

/** The catalogue as shipped. Throws at module load if invalid. */
export const detectionRules: DetectionRules = parseDetectionRules(raw);
const byCategory = new Map(detectionRules.rules.map((r) => [r.category, r]));

export const ruleFor = (category: string, rules: DetectionRules = detectionRules) =>
  rules === detectionRules
    ? byCategory.get(category)
    : rules.rules.find((r) => r.category === category);

type EventLike = { category: string; vehicle_id: string; count: number };

/** ATM technique → events, vehicles and categories behind it. Unmapped categories are skipped. */
export function atmEvidence(
  events: readonly EventLike[],
  rules: DetectionRules = detectionRules,
): Map<string, AtmEvidence> {
  const acc = new Map<string, { events: number; vehicles: Set<string>; categories: Set<string> }>();
  for (const e of events) {
    const rule = ruleFor(e.category, rules);
    if (!rule) continue;
    for (const id of rule.atm) {
      let a = acc.get(id);
      if (!a) acc.set(id, (a = { events: 0, vehicles: new Set(), categories: new Set() }));
      a.events += e.count;
      a.vehicles.add(e.vehicle_id);
      a.categories.add(e.category);
    }
  }
  return new Map(
    [...acc].map(([id, a]) => [
      id,
      { events: a.events, vehicles: a.vehicles.size, categories: [...a.categories].sort() },
    ]),
  );
}

/** IDS event categories seen in `events` that have no rule yet: candidates for the catalogue. */
export function unmappedCategories(
  events: readonly Pick<EventLike, "category">[],
  rules: DetectionRules = detectionRules,
) {
  return [...new Set(events.map((e) => e.category))].filter((c) => !ruleFor(c, rules)).sort();
}
