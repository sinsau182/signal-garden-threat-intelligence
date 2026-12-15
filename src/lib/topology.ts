// Vehicle asset model and network topology (design document 5.2.1, 5.6) — loads and
// validates config/vehicle-topology.json, the reference architecture (risk 12.2) and the
// ISO/SAE 21434 risk matrix (5.5.1: "matrix defined in master configuration").
// Pure and client-safe. Never hard-code ECUs, interfaces or the matrix elsewhere.
import * as z from "zod";
import raw from "../../config/vehicle-topology.json";
import { FEASIBILITY, type Feasibility } from "@/lib/attack-tree";
import { taxonomy } from "@/lib/attack-vectors";

/** Interface exposure (5.6.1 entry point). */
export const EXPOSURES = ["remote", "adjacent", "local", "physical"] as const;
export type Exposure = (typeof EXPOSURES)[number];

/** Impact ratings of a damage scenario (ISO/SAE 21434 15.5). */
export const IMPACTS = ["severe", "major", "moderate", "negligible"] as const;
export type Impact = (typeof IMPACTS)[number];

export const ASIL_LEVELS = ["QM", "A", "B", "C", "D"] as const;
export type Asil = (typeof ASIL_LEVELS)[number];

export const IMPACT_CATEGORIES = ["safety", "financial", "operational", "privacy"] as const;

const id = z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/, "lower-case letters, digits and -");

/**
 * Regulation and standard ids of the compliance catalog (src/lib/compliance STANDARDS),
 * repeated here so this client-side module does not load the whole catalog; a test keeps
 * the two lists equal.
 */
export const REGULATION_IDS = [
  "cra",
  "r155",
  "r156",
  "iso21434",
  "iec62443",
  "tr03183",
  "ntia",
] as const;

/** Regulations and standards a vehicle or product line is subject to. */
const regulations = z.array(z.enum(REGULATION_IDS)).default([]);

const interfaceSchema = z.object({
  id,
  name: z.string().min(1),
  kind: z.string().min(1),
  exposure: z.enum(EXPOSURES),
  /**
   * Attack vector id (config/attack-vectors.json). Optional when the interface kind maps to a
   * vector there; set it for kinds such as "backend" or "radio" that do not, otherwise events
   * and paths through the interface have no vector.
   */
  attackVector: id.optional(),
});

const ecuSchema = z.object({
  id,
  name: z.string().min(1),
  domain: z.string().min(1),
  processor: z.string().min(1),
  /** Highest ISO 26262 integrity level of the functions the ECU hosts (5.3.2 safety rule). */
  asil: z.enum(ASIL_LEVELS),
  /** Tier-1 supplier of the ECU (relationship graph: ECU -SUPPLIED_BY-> Supplier). */
  supplier: z.string().trim().min(1).max(120).optional(),
  /** Product (src/lib/data.ts) whose SBOMs describe this ECU's firmware. */
  productId: z.string().min(1).optional(),
  /** Firmware release the vehicle runs; the product's latest SBOM when absent. */
  firmware: z.string().min(1).optional(),
  networks: z.array(id),
  interfaces: z.array(interfaceSchema),
});

const vehicleSchema = z.object({
  id,
  model: z.string().min(1),
  modelYear: z.number().int().min(1990).max(2100),
  variant: z.string().min(1),
  /** Type-approval regulations (UN R155, R156). */
  regulations,
  networks: z.array(z.object({ id, name: z.string().min(1), kind: z.string().min(1) })),
  routing: z.array(z.object({ from: id, to: id, via: id })),
  ecus: z.array(ecuSchema).min(1),
  taraAssets: z.array(
    z.object({
      id,
      name: z.string().min(1),
      ecu: id,
      damageScenario: z.string().min(1),
      impact: z.enum(IMPACTS),
      impactCategory: z.enum(IMPACT_CATEGORIES),
    }),
  ),
});

const row = z.object(
  Object.fromEntries(FEASIBILITY.map((f) => [f, z.number().int().min(1).max(5)])) as Record<
    Feasibility,
    z.ZodNumber
  >,
);

export const topologySchema = z
  .object({
    version: z.literal(1),
    maxSteps: z.number().int().min(1).max(12),
    riskMatrix: z.object(
      Object.fromEntries(IMPACTS.map((i) => [i, row])) as Record<Impact, typeof row>,
    ),
    /** Per product line (src/lib/data.ts): the regulations it is subject to. */
    products: z.array(z.object({ id: z.string().min(1), regulations })).default([]),
    vehicles: z.array(vehicleSchema).min(1),
  })
  .superRefine((t, ctx) => {
    const seen = new Set<string>();
    const unique = (value: string, path: (string | number)[]) => {
      if (seen.has(value)) ctx.addIssue({ code: "custom", path, message: `duplicate id ${value}` });
      seen.add(value);
    };
    t.vehicles.forEach((v, vi) => {
      unique(v.id, ["vehicles", vi, "id"]);
      const nets = new Set(v.networks.map((n) => n.id));
      const ecus = new Set(v.ecus.map((e) => e.id));
      v.networks.forEach((n, i) => unique(n.id, ["vehicles", vi, "networks", i, "id"]));
      v.ecus.forEach((e, ei) => {
        unique(e.id, ["vehicles", vi, "ecus", ei, "id"]);
        e.interfaces.forEach((f, fi) => {
          unique(f.id, ["vehicles", vi, "ecus", ei, "interfaces", fi, "id"]);
          if (f.attackVector && !taxonomy.vectors.has(f.attackVector))
            ctx.addIssue({
              code: "custom",
              path: ["vehicles", vi, "ecus", ei, "interfaces", fi, "attackVector"],
              message: `unknown attack vector ${f.attackVector}`,
            });
        });
        e.networks.forEach((n, ni) => {
          if (!nets.has(n))
            ctx.addIssue({
              code: "custom",
              path: ["vehicles", vi, "ecus", ei, "networks", ni],
              message: `unknown network ${n}`,
            });
        });
      });
      v.routing.forEach((r, ri) => {
        for (const [k, ref, known] of [
          ["from", r.from, nets],
          ["to", r.to, nets],
          ["via", r.via, ecus],
        ] as const)
          if (!known.has(ref))
            ctx.addIssue({
              code: "custom",
              path: ["vehicles", vi, "routing", ri, k],
              message: `unknown ${k === "via" ? "ECU" : "network"} ${ref}`,
            });
      });
      v.taraAssets.forEach((a, ai) => {
        unique(a.id, ["vehicles", vi, "taraAssets", ai, "id"]);
        if (!ecus.has(a.ecu))
          ctx.addIssue({
            code: "custom",
            path: ["vehicles", vi, "taraAssets", ai, "ecu"],
            message: `unknown ECU ${a.ecu}`,
          });
      });
    });
  });

export type Topology = z.infer<typeof topologySchema>;
export type Vehicle = Topology["vehicles"][number];
export type Ecu = Vehicle["ecus"][number];
export type EcuInterface = Ecu["interfaces"][number];
export type TaraAsset = Vehicle["taraAssets"][number];
export type RiskMatrix = Topology["riskMatrix"];

/** Throws a ZodError describing every problem. */
export function parseTopology(input: unknown): Topology {
  return topologySchema.parse(input);
}

/** The topology as shipped in config/vehicle-topology.json. Throws at module load if invalid. */
export const topology: Topology = parseTopology(raw);

/** Risk value 1-5 from impact and feasibility (5.5.1, 5.6.3). */
export function riskValue(
  impact: Impact,
  feasibility: Feasibility,
  matrix: RiskMatrix = topology.riskMatrix,
): number {
  return matrix[impact][feasibility];
}

/** Every ECU, interface and asset by id, across vehicles. */
export function topologyIndex(t: Topology = topology) {
  const ecus = new Map<string, Ecu & { vehicleId: string }>();
  const interfaces = new Map<string, EcuInterface & { ecuId: string; vehicleId: string }>();
  const assets = new Map<string, TaraAsset & { vehicleId: string }>();
  for (const v of t.vehicles) {
    for (const e of v.ecus) {
      ecus.set(e.id, { ...e, vehicleId: v.id });
      for (const f of e.interfaces) interfaces.set(f.id, { ...f, ecuId: e.id, vehicleId: v.id });
    }
    for (const a of v.taraAssets) assets.set(a.id, { ...a, vehicleId: v.id });
  }
  return { ecus, interfaces, assets };
}

/** ECUs that run one product's firmware. */
export const productEcus = (productId: string, t: Topology = topology) =>
  t.vehicles.flatMap((v) => v.ecus.filter((e) => e.productId === productId));

/** Placement facts the priority rules need (5.3.2), per product. */
export function productPlacement(productId: string, t: Topology = topology) {
  const ecus = productEcus(productId, t);
  return {
    ecuIds: ecus.map((e) => e.id),
    /** Reachable over a network: an ECU running it has a remote interface. */
    reachable: ecus.some((e) => e.interfaces.some((f) => f.exposure === "remote")),
    /** Highest ASIL among those ECUs, or null when it runs on none. */
    asil: ecus.length
      ? ecus
          .map((e) => e.asil)
          .reduce((a, b) => (ASIL_LEVELS.indexOf(a) >= ASIL_LEVELS.indexOf(b) ? a : b))
      : null,
  };
}
