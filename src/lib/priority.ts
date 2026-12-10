/**
 * High-priority rules for findings (design document 5.3.2). Pure and client-safe.
 *
 * A finding is raised to high priority when any rule fires. Thresholds are configuration
 * values (5.9); the defaults are the document's. The data behind each rule:
 *  - kev, epss: the `cves` table (CISA KEV, FIRST EPSS)
 *  - exploit-reachable: a public exploit or PoC (Exploit-DB, GitHub) for the CVE, and the
 *    component runs on an ECU with a remote interface (config/vehicle-topology.json)
 *  - safety-ecu: the component runs on an ECU rated ASIL C or D (topology)
 *  - attack-path: the component's ECU is a step of an accepted attack path rated 4 or 5 (5.6)
 * A finding without placement data (its product runs on no ECU in the topology) cannot
 * trigger the last three rules.
 */
import type { Finding } from "@/lib/data";
import { ASIL_LEVELS, type Asil } from "@/lib/topology";

export const PRIORITY_DEFAULTS = {
  /** EPSS probability above which a finding is high priority. */
  epssThreshold: 0.35,
  /** Lowest ASIL that counts as safety-relevant. */
  minAsil: "C" as Asil,
  /** Lowest attack-path risk value that counts. */
  minPathRisk: 4,
};

export type PriorityConfig = typeof PRIORITY_DEFAULTS;

export type PriorityRuleId = "kev" | "epss" | "exploit-reachable" | "safety-ecu" | "attack-path";

export type PriorityRule = { id: PriorityRuleId; label: string };

/** Facts beyond the finding itself; absent when unknown. */
export type PriorityInput = Pick<Finding, "kev" | "epss"> & {
  /** A public or weaponized exploit exists. */
  exploit?: boolean | undefined;
  /** The component runs on an ECU with a remote interface. */
  reachable?: boolean | undefined;
  /** Highest ASIL of the ECUs running the component. */
  asil?: Asil | null | undefined;
  /** Highest risk value of accepted attack paths through the component's ECU. */
  pathRisk?: number | null | undefined;
};

export function priorityRules(cfg: PriorityConfig = PRIORITY_DEFAULTS): PriorityRule[] {
  return [
    { id: "kev", label: "Listed in CISA KEV" },
    { id: "epss", label: `EPSS above ${cfg.epssThreshold}` },
    { id: "exploit-reachable", label: "Public exploit and network-reachable component" },
    { id: "safety-ecu", label: `Component on a safety-relevant ECU (ASIL ${cfg.minAsil}+)` },
    { id: "attack-path", label: `Component on a rated attack path (risk ${cfg.minPathRisk}+)` },
  ];
}

/** The rules that fire for one finding, in the order of the design document. */
export function priorityReasons(
  f: PriorityInput,
  cfg: PriorityConfig = PRIORITY_DEFAULTS,
): PriorityRuleId[] {
  const reasons: PriorityRuleId[] = [];
  if (f.kev) reasons.push("kev");
  if (Number.isFinite(f.epss) && f.epss > cfg.epssThreshold) reasons.push("epss");
  if (f.exploit && f.reachable) reasons.push("exploit-reachable");
  if (f.asil && ASIL_LEVELS.indexOf(f.asil) >= ASIL_LEVELS.indexOf(cfg.minAsil))
    reasons.push("safety-ecu");
  if (typeof f.pathRisk === "number" && f.pathRisk >= cfg.minPathRisk) reasons.push("attack-path");
  return reasons;
}

export const isHighPriority = (f: PriorityInput, cfg: PriorityConfig = PRIORITY_DEFAULTS) =>
  priorityReasons(f, cfg).length > 0;

export const PRIORITY_SHORT: Record<PriorityRuleId, string> = {
  kev: "KEV",
  epss: "EPSS",
  "exploit-reachable": "exploit",
  "safety-ecu": "ASIL",
  "attack-path": "path",
};
