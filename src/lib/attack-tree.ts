/**
 * Attack trees (ISO/SAE 21434 clause 15.6 attack path analysis, 15.7 attack feasibility).
 * Pure model, validation and feasibility aggregation; persistence is in Neo4j
 * (attack-tree.functions.ts). Client-safe.
 */
import * as z from "zod";

// ---------------------------------------------------------------- feasibility

/** Attack feasibility ratings, easiest first. */
export const FEASIBILITY = ["high", "medium", "low", "very-low"] as const;
export type Feasibility = (typeof FEASIBILITY)[number];

export const FEASIBILITY_LABEL: Record<Feasibility, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  "very-low": "Very low",
};

/**
 * Attack-potential factors (ISO/SAE 21434 Annex G, after ISO/IEC 18045). Each option is
 * [code, label, points]; a higher total means a harder attack.
 */
export const POTENTIAL_FACTORS = {
  time: {
    label: "Elapsed time",
    options: [
      ["d1", "≤ 1 day", 0],
      ["w1", "≤ 1 week", 1],
      ["m1", "≤ 1 month", 4],
      ["m6", "≤ 6 months", 17],
      ["m6+", "> 6 months", 19],
    ],
  },
  expertise: {
    label: "Specialist expertise",
    options: [
      ["layman", "Layman", 0],
      ["proficient", "Proficient", 3],
      ["expert", "Expert", 6],
      ["multiple", "Multiple experts", 8],
    ],
  },
  knowledge: {
    label: "Knowledge of the item",
    options: [
      ["public", "Public", 0],
      ["restricted", "Restricted", 3],
      ["confidential", "Confidential", 7],
      ["strict", "Strictly confidential", 11],
    ],
  },
  window: {
    label: "Window of opportunity",
    options: [
      ["unlimited", "Unlimited", 0],
      ["easy", "Easy", 1],
      ["moderate", "Moderate", 4],
      ["difficult", "Difficult", 10],
    ],
  },
  equipment: {
    label: "Equipment",
    options: [
      ["standard", "Standard", 0],
      ["specialized", "Specialized", 4],
      ["bespoke", "Bespoke", 7],
      ["multiple", "Multiple bespoke", 9],
    ],
  },
} as const satisfies Record<
  string,
  { label: string; options: readonly (readonly [string, string, number])[] }
>;

export type PotentialFactor = keyof typeof POTENTIAL_FACTORS;
export type AttackPotential = { [K in PotentialFactor]: string };

/** Sum of attack-potential points, or null when a factor is missing or unknown. */
export function potentialPoints(p: Partial<AttackPotential>): number | null {
  let sum = 0;
  for (const [k, f] of Object.entries(POTENTIAL_FACTORS)) {
    const opt = (f.options as readonly (readonly [string, string, number])[]).find(
      (o) => o[0] === p[k as PotentialFactor],
    );
    if (!opt) return null;
    sum += opt[2];
  }
  return sum;
}

/** Attack potential points to feasibility: 0-13 High, 14-19 Medium, 20-24 Low, 25+ Very low. */
export function feasibilityFromPoints(points: number): Feasibility {
  return points <= 13 ? "high" : points <= 19 ? "medium" : points <= 24 ? "low" : "very-low";
}

const rank = (f: Feasibility) => FEASIBILITY.indexOf(f);

// ---------------------------------------------------------------- model

export const NODE_KINDS = ["or", "and", "step"] as const;
export type NodeKind = (typeof NODE_KINDS)[number];

export const NODE_KIND_LABEL: Record<NodeKind, string> = {
  or: "OR (any child)",
  and: "AND (all children)",
  step: "Attack step",
};

/** Threat categories of UNECE R155 Annex 5 Part A. */
export const R155_THREATS = [
  ["4.3.1", "Back-end servers"],
  ["4.3.2", "Communication channels"],
  ["4.3.3", "Update procedures"],
  ["4.3.4", "Unintended human actions"],
  ["4.3.5", "External connectivity"],
  ["4.3.6", "Vehicle data and code"],
  ["4.3.7", "Potential vulnerabilities"],
] as const;

export type AttackNode = {
  id: string;
  label: string;
  kind: NodeKind;
  /** Steps only: rating set directly or computed from `potential`. */
  feasibility: Feasibility | null;
  potential: Partial<AttackPotential> | null;
  cve: string | null;
  /** MITRE ATT&CK technique id, e.g. T0866. */
  technique: string | null;
  /** R155 Annex 5 category code, e.g. "4.3.5". */
  threat: string | null;
  note: string | null;
  children: AttackNode[];
};

export type AttackTree = {
  id: string;
  productId: string;
  name: string;
  description: string | null;
  version: number;
  updatedAt: string | null;
  updatedBy: string | null;
  root: AttackNode;
};

export const MAX_NODES = 500;
export const MAX_DEPTH = 12;

const nodeSchema: z.ZodType<AttackNode> = z.lazy(() =>
  z
    .object({
      id: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/),
      label: z.string().trim().min(1, "every node needs a label").max(200),
      kind: z.enum(NODE_KINDS),
      feasibility: z.enum(FEASIBILITY).nullable(),
      potential: z.record(z.string(), z.string()).nullable(),
      cve: z
        .string()
        .regex(/^CVE-\d{4}-\d{4,}$/i)
        .transform((s) => s.toUpperCase())
        .nullable(),
      technique: z
        .string()
        .regex(/^T\d{4}(\.\d{3})?$/)
        .nullable(),
      threat: z.string().max(16).nullable(),
      note: z.string().max(2000).nullable(),
      children: z.array(nodeSchema),
    })
    .strict(),
) as z.ZodType<AttackNode>;

export const treeSchema = z
  .object({
    id: z.string().uuid(),
    productId: z.string().trim().min(1).max(64),
    name: z.string().trim().min(1).max(200),
    description: z.string().max(4000).nullable(),
    version: z.number().int().min(0),
    updatedAt: z.string().nullable(),
    updatedBy: z.string().nullable(),
    root: nodeSchema,
  })
  .superRefine((t, ctx) => {
    for (const msg of treeProblems(t.root)) ctx.addIssue({ code: "custom", message: msg });
  });

/** Structural problems: duplicate ids, size and depth limits, gates without children. */
export function treeProblems(root: AttackNode): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  let count = 0;
  const walk = (n: AttackNode, depth: number) => {
    count++;
    if (seen.has(n.id)) out.push(`duplicate node id ${n.id}`);
    seen.add(n.id);
    if (depth > MAX_DEPTH) out.push(`"${n.label}" is deeper than ${MAX_DEPTH} levels`);
    if (n.kind === "step" && n.children.length > 0)
      out.push(`attack step "${n.label}" cannot have children; make it an AND or OR gate`);
    for (const c of n.children) walk(c, depth + 1);
  };
  walk(root, 1);
  if (count > MAX_NODES) out.push(`tree has ${count} nodes; the limit is ${MAX_NODES}`);
  if (root.kind === "step") out.push("the root must be a goal (AND or OR gate)");
  return [...new Set(out)];
}

/** A step's own rating: computed from attack potential when complete, else the set value. */
export function stepFeasibility(
  n: Pick<AttackNode, "feasibility" | "potential">,
): Feasibility | null {
  const pts = n.potential ? potentialPoints(n.potential) : null;
  return pts === null ? n.feasibility : feasibilityFromPoints(pts);
}

/**
 * Feasibility of a node. OR: the easiest rated child (an attacker picks the easiest path).
 * AND: the hardest child; unknown if any child is unrated. A gate with no rated input is null.
 */
export function feasibility(n: AttackNode): Feasibility | null {
  if (n.kind === "step") return stepFeasibility(n);
  const rated = n.children.map(feasibility);
  if (rated.length === 0) return null;
  if (n.kind === "and") {
    if (rated.some((r) => r === null)) return null;
    return (rated as Feasibility[]).reduce((a, b) => (rank(a) >= rank(b) ? a : b));
  }
  const known = rated.filter((r): r is Feasibility => r !== null);
  return known.length === 0 ? null : known.reduce((a, b) => (rank(a) <= rank(b) ? a : b));
}

/** Every step on the easiest path to the root, following OR choices and all AND children. */
export function criticalPath(n: AttackNode): AttackNode[] {
  if (n.kind === "step") return [n];
  if (n.kind === "and") return n.children.flatMap(criticalPath);
  const target = feasibility(n);
  const best = n.children.find((c) => feasibility(c) === target) ?? n.children[0];
  return best ? criticalPath(best) : [];
}

export function countNodes(n: AttackNode): number {
  return 1 + n.children.reduce((s, c) => s + countNodes(c), 0);
}

export function allNodes(n: AttackNode): AttackNode[] {
  return [n, ...n.children.flatMap(allNodes)];
}

// ---------------------------------------------------------------- editing helpers

let counter = 0;
export const newNodeId = () =>
  `n${Date.now().toString(36)}${(counter++).toString(36)}${Math.random().toString(36).slice(2, 6)}`;

export const blankNode = (kind: NodeKind, label: string): AttackNode => ({
  id: newNodeId(),
  label,
  kind,
  feasibility: null,
  potential: null,
  cve: null,
  technique: null,
  threat: null,
  note: null,
  children: [],
});

/** Copy of `root` with the node `id` replaced by `fn(node)`; `null` removes it. */
export function updateNode(
  root: AttackNode,
  id: string,
  fn: (n: AttackNode) => AttackNode | null,
): AttackNode {
  if (root.id === id) return fn(root) ?? root;
  return {
    ...root,
    children: root.children.flatMap((c) => {
      if (c.id === id) {
        const r = fn(c);
        return r ? [r] : [];
      }
      return [updateNode(c, id, fn)];
    }),
  };
}

// ---------------------------------------------------------------- flat form (storage)

export type FlatNode = Omit<AttackNode, "children" | "potential"> & {
  parentId: string | null;
  ord: number;
  /** JSON of the attack potential; Neo4j properties cannot hold maps. */
  potential: string | null;
};

export function flatten(root: AttackNode): FlatNode[] {
  const out: FlatNode[] = [];
  const walk = (n: AttackNode, parentId: string | null, ord: number) => {
    const { children, potential, ...rest } = n;
    out.push({ ...rest, potential: potential ? JSON.stringify(potential) : null, parentId, ord });
    children.forEach((c, i) => walk(c, n.id, i));
  };
  walk(root, null, 0);
  return out;
}

export function unflatten(nodes: readonly FlatNode[]): AttackNode | null {
  const byId = new Map<string, AttackNode>();
  for (const f of nodes) {
    const { parentId: _p, ord: _o, potential, ...rest } = f;
    let pot: AttackNode["potential"] = null;
    try {
      pot = potential ? (JSON.parse(potential) as AttackNode["potential"]) : null;
    } catch {
      pot = null;
    }
    byId.set(f.id, { ...rest, potential: pot, children: [] });
  }
  let root: AttackNode | null = null;
  for (const f of [...nodes].sort((a, b) => a.ord - b.ord)) {
    const n = byId.get(f.id)!;
    if (f.parentId === null) root = n;
    else byId.get(f.parentId)?.children.push(n);
  }
  return root;
}

// ---------------------------------------------------------------- generation

export type TreeSeedFinding = {
  cve: string;
  component: string;
  version: string;
  kev: boolean;
  epss: number;
  exposure: number;
};

/** Rough starting rating for exploiting a known vulnerability; analysts refine it. */
export function findingFeasibility(
  f: Pick<TreeSeedFinding, "kev" | "epss" | "exposure">,
): Feasibility {
  if (f.kev || f.epss >= 0.5) return f.exposure >= 1 ? "high" : "medium";
  if (f.epss >= 0.1) return "medium";
  return "low";
}

/**
 * A draft tree for a product: one OR goal with sub-goals per R155 Annex 5 category, and one
 * attack step per known vulnerability. It is a starting point for the TARA, not a result.
 */
export function generateTree(
  product: { id: string; name: string },
  findings: readonly TreeSeedFinding[],
): AttackNode {
  const step = (label: string, extra: Partial<AttackNode> = {}): AttackNode => ({
    ...blankNode("step", label),
    ...extra,
  });
  const gate = (
    kind: "and" | "or",
    label: string,
    threat: string | null,
    children: AttackNode[],
  ) => ({
    ...blankNode(kind, label),
    threat,
    children,
  });

  const seen = new Set<string>();
  const vulnSteps = findings
    .filter((f) => !seen.has(f.cve) && seen.add(f.cve))
    .map((f) =>
      step(`Exploit ${f.cve} in ${f.component} ${f.version}`, {
        cve: f.cve,
        feasibility: findingFeasibility(f),
        technique: "T0866",
      }),
    );

  return gate("or", `Compromise ${product.name}`, null, [
    gate("and", "Remote code execution via external connectivity", "4.3.5", [
      step("Reach an exposed network service (cellular, Wi-Fi, Bluetooth)", {
        feasibility: "medium",
        technique: "T0883",
      }),
      vulnSteps.length > 0
        ? gate("or", "Exploit a known component vulnerability", "4.3.7", vulnSteps)
        : step("Exploit an unknown (0-day) vulnerability", { feasibility: "very-low" }),
    ]),
    gate("and", "Install malicious firmware through the update procedure", "4.3.3", [
      step("Obtain or forge an update package", { feasibility: "low" }),
      step("Bypass update signature verification", { feasibility: "very-low", technique: "T0857" }),
    ]),
    gate("and", "Manipulate the ECU through the diagnostic port", "4.3.6", [
      step("Gain physical access to the OBD-II port", { feasibility: "high" }),
      step("Bypass UDS security access (0x27)", { feasibility: "low" }),
    ]),
    gate("or", "Compromise the vehicle back-end", "4.3.1", [
      step("Abuse leaked back-end credentials", { feasibility: "medium", technique: "T0859" }),
    ]),
  ]);
}
