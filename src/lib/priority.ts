/**
 * High-priority rules for findings (design document 5.3.2). Pure and client-safe.
 *
 * A finding is high priority when any rule fires. The document lists five rules; two
 * need data the platform does not hold yet (ASIL rating per ECU, rated attack paths),
 * so they are listed with `available: false` and never fire rather than being guessed.
 * Thresholds become configuration values when configuration layers exist (5.9).
 */
import type { Finding } from "@/lib/data";

export const PRIORITY_DEFAULTS = {
  /** EPSS probability above which a finding is high priority. */
  epssThreshold: 0.35,
} as const;

export type PriorityConfig = { epssThreshold: number };

export type PriorityRuleId = "kev" | "epss" | "exploit-reachable" | "safety-ecu" | "attack-path";

export type PriorityRule = {
  id: PriorityRuleId;
  label: string;
  /** False when the platform has no data for this rule yet. */
  available: boolean;
};

export function priorityRules(cfg: PriorityConfig = PRIORITY_DEFAULTS): PriorityRule[] {
  return [
    { id: "kev", label: "Listed in CISA KEV", available: true },
    {
      id: "epss",
      label: `EPSS above ${cfg.epssThreshold}`,
      available: true,
    },
    {
      id: "exploit-reachable",
      label: "Public exploit and network-reachable component",
      available: false,
    },
    { id: "safety-ecu", label: "Component on a safety-relevant ECU (ASIL C/D)", available: false },
    { id: "attack-path", label: "Component on a rated attack path (risk 4-5)", available: false },
  ];
}

/** The rules that fire for one finding, in the order of the design document. */
export function priorityReasons(
  f: Pick<Finding, "kev" | "epss">,
  cfg: PriorityConfig = PRIORITY_DEFAULTS,
): PriorityRuleId[] {
  const reasons: PriorityRuleId[] = [];
  if (f.kev) reasons.push("kev");
  if (Number.isFinite(f.epss) && f.epss > cfg.epssThreshold) reasons.push("epss");
  return reasons;
}

export const isHighPriority = (
  f: Pick<Finding, "kev" | "epss">,
  cfg: PriorityConfig = PRIORITY_DEFAULTS,
) => priorityReasons(f, cfg).length > 0;

export const PRIORITY_SHORT: Record<PriorityRuleId, string> = {
  kev: "KEV",
  epss: "EPSS",
  "exploit-reachable": "exploit",
  "safety-ecu": "ASIL",
  "attack-path": "path",
};
