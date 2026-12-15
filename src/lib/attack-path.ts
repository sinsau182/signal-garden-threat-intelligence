/**
 * Attack-path analysis (design document 5.6). Pure and client-safe.
 *
 *  5.6.1 Model   entry point (interface, exposure, ECU) → ordered steps → target (TARA asset)
 *                step status: theoretical | exploitable | observed
 *  5.6.2 Candidates come from the topology graph (threat-graph.server.ts runs the query);
 *                analysts accept, modify or reject them and may add steps.
 *  5.6.3 Rating  step feasibility from attack potential, proposed from current exploit data
 *                (5.5.2); path feasibility = the most demanding value of each factor across all
 *                steps; risk value = target impact × path feasibility through the risk matrix.
 *                A path is identified by entry point, ordered steps and target.
 */
import * as z from "zod";
import {
  feasibilityFromPoints,
  potentialPoints,
  POTENTIAL_FACTORS,
  type AttackPotential,
  type Feasibility,
  type PotentialFactor,
} from "@/lib/attack-tree";
import {
  riskValue,
  topology as defaultTopology,
  type Exposure,
  type Impact,
  type RiskMatrix,
  type Topology,
} from "@/lib/topology";
import { interfaceVector, type AttackVector } from "@/lib/attack-vectors";

export const STEP_STATUSES = ["theoretical", "exploitable", "observed"] as const;
export type StepStatus = (typeof STEP_STATUSES)[number];

export const PATH_STATUSES = ["candidate", "accepted", "rejected"] as const;
export type PathStatus = (typeof PATH_STATUSES)[number];

/** A vulnerability present in the firmware of the ECU at a step. */
export type StepCve = {
  id: string;
  cvss: number | null;
  kev: boolean;
  /** Exploit maturity as the feed appendix sets it: poc (Exploit-DB, GitHub), weaponized. */
  exploitMaturity: "poc" | "weaponized" | null;
  component: string;
  /** When the vulnerability was first matched to this firmware. */
  firstSeen: string | null;
};

export type PathStep = {
  /** ECU id from the topology, or null for a step an analyst added outside the topology. */
  ecuId: string | null;
  location: string;
  /** MITRE ATT&CK or Auto-ISAC technique id. */
  technique: string | null;
  /** Vulnerabilities enabling this step; several are listed within one step (5.6.3). */
  cves: StepCve[];
  potential: AttackPotential;
  /** Detecting IDS rule; none until IDS rules exist (5.4). */
  idsRule: string | null;
  note: string | null;
};

export type AttackPath = {
  id: string;
  vehicleId: string;
  entry: { interfaceId: string; name: string; exposure: Exposure; ecuId: string };
  steps: PathStep[];
  target: { assetId: string; name: string; damageScenario: string; impact: Impact };
  status: PathStatus;
  owner: string | null;
  threatScenario: string | null;
  decidedBy: string | null;
  decidedAt: string | null;
};

/** Attack vector of the path's entry interface; null when the interface left the topology. */
export function pathEntryVector(
  p: Pick<AttackPath, "vehicleId" | "entry">,
  t: Topology = defaultTopology,
): AttackVector | null {
  const vehicle = t.vehicles.find((v) => v.id === p.vehicleId);
  for (const ecu of vehicle?.ecus ?? []) {
    const iface = ecu.interfaces.find((f) => f.id === p.entry.interfaceId);
    if (iface) return interfaceVector(iface);
  }
  return null;
}

// ---------------------------------------------------------------- identity

/** FNV-1a, 32-bit, as hex. Stable across runtimes. */
function fnv(text: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

/** Path identity: entry point, ordered step locations and target (5.6.3 Uniqueness). */
export function pathId(entry: string, stepLocations: readonly string[], target: string): string {
  return `path-${fnv([entry, ...stepLocations, target].join(">"))}`;
}

export const pathKey = (p: Pick<AttackPath, "entry" | "steps" | "target">) =>
  pathId(
    p.entry.interfaceId,
    p.steps.map((s) => s.ecuId ?? `manual:${s.location}`),
    p.target.assetId,
  );

// ---------------------------------------------------------------- rating

type Option = readonly [string, string, number];
const options = (f: PotentialFactor) => POTENTIAL_FACTORS[f].options as readonly Option[];
const points = (f: PotentialFactor, code: string) =>
  options(f).find((o) => o[0] === code)?.[2] ?? null;

/** One level easier on a factor's scale (fewer points), or the same when already easiest. */
function easier(f: PotentialFactor, code: string): string {
  const list = options(f);
  const i = list.findIndex((o) => o[0] === code);
  return i > 0 ? list[i - 1]![0] : code;
}

/** Window of opportunity follows the entry point's exposure. */
const WINDOW: Record<Exposure, string> = {
  remote: "unlimited",
  adjacent: "easy",
  local: "moderate",
  physical: "moderate",
};

/**
 * Proposed attack potential for a step (5.5.2): a baseline by position and exposure, then
 * adjusted from current data. A public proof of concept reduces elapsed time; an available
 * exploit module (weaponized) reduces the expertise needed. The analyst confirms it.
 */
export function proposePotential(opts: {
  entry: boolean;
  exposure: Exposure;
  cves: readonly Pick<StepCve, "exploitMaturity">[];
}): AttackPotential {
  const p: AttackPotential = opts.entry
    ? {
        time: "m1",
        expertise: "proficient",
        knowledge: "restricted",
        window: WINDOW[opts.exposure],
        equipment: opts.exposure === "physical" ? "specialized" : "standard",
      }
    : {
        // Lateral movement through the vehicle network.
        time: "m1",
        expertise: "expert",
        knowledge: "restricted",
        window: "moderate",
        equipment: "specialized",
      };
  if (opts.cves.some((c) => c.exploitMaturity === "poc" || c.exploitMaturity === "weaponized"))
    p.time = easier("time", p.time);
  if (opts.cves.some((c) => c.exploitMaturity === "weaponized"))
    p.expertise = easier("expertise", p.expertise);
  return p;
}

/**
 * Step status (5.6.1): observed when matching IDS events were received; exploitable when an
 * exploitable vulnerability exists at the step (KEV-listed or with a public exploit, 5.5.2);
 * otherwise theoretical.
 */
export function stepStatus(step: Pick<PathStep, "cves">, observed = false): StepStatus {
  if (observed) return "observed";
  return step.cves.some((c) => c.kev || c.exploitMaturity !== null) ? "exploitable" : "theoretical";
}

/** The most demanding value of each factor across all steps (5.6.3 Path feasibility). */
export function pathPotential(
  steps: readonly Pick<PathStep, "potential">[],
): AttackPotential | null {
  if (steps.length === 0) return null;
  const out = {} as AttackPotential;
  for (const f of Object.keys(POTENTIAL_FACTORS) as PotentialFactor[]) {
    let best: string | null = null;
    for (const s of steps) {
      const code = s.potential[f];
      const pts = points(f, code);
      if (pts === null) return null;
      if (best === null || pts > (points(f, best) ?? -1)) best = code;
    }
    out[f] = best!;
  }
  return out;
}

export function pathFeasibility(steps: readonly Pick<PathStep, "potential">[]): Feasibility | null {
  const p = pathPotential(steps);
  const pts = p ? potentialPoints(p) : null;
  return pts === null ? null : feasibilityFromPoints(pts);
}

export function stepFeasibilityOf(step: Pick<PathStep, "potential">): Feasibility | null {
  const pts = potentialPoints(step.potential);
  return pts === null ? null : feasibilityFromPoints(pts);
}

export type RatedPath = AttackPath & {
  feasibility: Feasibility | null;
  risk: number | null;
  stepStatuses: StepStatus[];
  /** 5.5.4: a vulnerability first seen after the path was accepted. */
  reassess: boolean;
  /** 5.5.4 / 5.6.3: KEV or public exploit at an exploitable step. */
  priorityRaised: boolean;
};

/** Feasibility, risk, step statuses and reassessment flags for one path. */
export function ratePath(p: AttackPath, matrix?: RiskMatrix): RatedPath {
  const feasibility = pathFeasibility(p.steps);
  const stepStatuses = p.steps.map((s) => stepStatus(s));
  const decided = p.status === "accepted" && p.decidedAt ? Date.parse(p.decidedAt) : null;
  const reassess =
    decided !== null &&
    p.steps.some((s) =>
      s.cves.some((c) => c.firstSeen !== null && Date.parse(c.firstSeen) > decided),
    );
  return {
    ...p,
    feasibility,
    risk: feasibility ? riskValue(p.target.impact, feasibility, matrix) : null,
    stepStatuses,
    reassess,
    priorityRaised: p.steps.some(
      (s, i) => stepStatuses[i] === "exploitable" && s.cves.some((c) => c.kev),
    ),
  };
}

/** List order (5.6.4): risk value, highest first; then feasibility; then id. */
export function byRisk(a: RatedPath, b: RatedPath): number {
  return (
    (b.risk ?? 0) - (a.risk ?? 0) ||
    (a.feasibility && b.feasibility
      ? ["high", "medium", "low", "very-low"].indexOf(a.feasibility) -
        ["high", "medium", "low", "very-low"].indexOf(b.feasibility)
      : 0) ||
    a.id.localeCompare(b.id)
  );
}

/**
 * Merge stored analyst decisions over freshly generated candidates. A stored path keeps its
 * steps and ratings, but its vulnerabilities are refreshed from the current graph so new
 * vulnerabilities trigger reassessment. Stored paths no longer in the topology are kept.
 */
export function mergePaths(
  candidates: readonly AttackPath[],
  stored: readonly AttackPath[],
): AttackPath[] {
  const fresh = new Map(candidates.map((c) => [c.id, c]));
  const out = new Map<string, AttackPath>();
  for (const c of candidates) out.set(c.id, c);
  for (const s of stored) {
    const c = fresh.get(s.id);
    out.set(s.id, {
      ...s,
      steps: s.steps.map((step) => {
        const now = c?.steps.find((x) => x.ecuId !== null && x.ecuId === step.ecuId);
        return now ? { ...step, cves: now.cves } : step;
      }),
    });
  }
  return [...out.values()];
}

// ---------------------------------------------------------------- validation

const potentialSchema = z.object(
  Object.fromEntries(
    (Object.keys(POTENTIAL_FACTORS) as PotentialFactor[]).map((f) => [
      f,
      z.enum(options(f).map((o) => o[0]) as [string, ...string[]]),
    ]),
  ),
) as unknown as z.ZodType<AttackPotential>;

const stepCveSchema = z.object({
  id: z.string().min(3).max(64),
  cvss: z.number().min(0).max(10).nullable(),
  kev: z.boolean(),
  exploitMaturity: z.enum(["poc", "weaponized"]).nullable(),
  component: z.string().max(300),
  firstSeen: z.string().max(40).nullable(),
});

const stepSchema = z.object({
  ecuId: z.string().max(64).nullable(),
  location: z.string().trim().min(1).max(200),
  technique: z
    .string()
    .regex(/^(T\d{4}(\.\d{3})?|ATM-T\d{4})$/, "ATT&CK (T0866) or Auto-ISAC (ATM-T0001) id")
    .nullable(),
  cves: z.array(stepCveSchema).max(500),
  potential: potentialSchema,
  idsRule: z.string().max(100).nullable(),
  note: z.string().max(2000).nullable(),
});

export const attackPathSchema = z.object({
  id: z.string().regex(/^path-[0-9a-f]{8}$/),
  vehicleId: z.string().min(1).max(64),
  entry: z.object({
    interfaceId: z.string().min(1).max(64),
    name: z.string().max(200),
    exposure: z.enum(["remote", "adjacent", "local", "physical"]),
    ecuId: z.string().min(1).max(64),
  }),
  steps: z.array(stepSchema).min(1).max(12),
  target: z.object({
    assetId: z.string().min(1).max(64),
    name: z.string().max(200),
    damageScenario: z.string().max(500),
    impact: z.enum(["severe", "major", "moderate", "negligible"]),
  }),
  status: z.enum(PATH_STATUSES),
  owner: z.string().trim().max(200).nullable(),
  threatScenario: z.string().trim().max(500).nullable(),
  decidedBy: z.string().nullable(),
  decidedAt: z.string().nullable(),
}) as unknown as z.ZodType<AttackPath>;
