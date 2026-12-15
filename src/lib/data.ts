// Seed data so the vSOC is alive before live feeds/database are wired.
export type Sev = "critical" | "high" | "medium" | "low";

/** Product importance (xNexus "asset criticality"). */
export const CRITICALITIES = ["high", "medium", "low"] as const;
export type Criticality = (typeof CRITICALITIES)[number];

/**
 * Score multiplier per product importance. Medium is neutral, so a medium product scores
 * exactly as before; a high one moves up the fix-first list and a low one moves down.
 */
export const CRITICALITY_WEIGHT: Record<Criticality, number> = { high: 1.25, medium: 1, low: 0.75 };

export type Finding = {
  cve: string;
  component: string;
  version: string;
  product: string;
  cvss: number;
  epss: number;
  kev: boolean;
  actor: boolean;
  exposure: number;
  reach: number;
  fix: string;
  status: string;
  sla: number;
  /** Importance of the finding's product (products table); medium when unknown. */
  criticality?: Criticality | undefined;
};

/**
 * Our differentiator: explainable composite risk score (0-100), used to rank what to fix
 * first. Exploit signals (CVSS, EPSS, KEV, actor), placement (exposure, reach) and the
 * importance of the product the finding is in (CRITICALITY_WEIGHT).
 */
export function riskScore(
  f: Pick<Finding, "cvss" | "epss" | "kev" | "actor" | "exposure" | "reach" | "criticality">,
) {
  const raw =
    f.cvss *
    (1 + f.epss) *
    (f.kev ? 1.5 : 1) *
    f.exposure *
    (f.actor ? 1.3 : 1) *
    f.reach *
    CRITICALITY_WEIGHT[f.criticality ?? "medium"];
  // Max theoretical raw for a medium product ≈ 10*2*1.5*1.5*1.3*1 = 58.5; a high-importance
  // product can pass it and is capped at 100.
  return Math.min(100, Math.round((raw / 58.5) * 100));
}
export function band(score: number): Sev {
  if (score >= 70) return "critical";
  if (score >= 45) return "high";
  if (score >= 20) return "medium";
  return "low";
}

export const cases = [
  {
    id: "PS-7",
    title: "xz-utils backdoor in EVSE build image",
    product: "p-evse-310",
    cve: "CVE-2024-3094",
    sev: "critical" as Sev,
    stage: "Investigate",
    owner: "A. Singh",
    art14: 14,
  },
  {
    id: "PS-5",
    title: "Log4Shell exposure via IVI telemetry service",
    product: "p-ivi-700",
    cve: "CVE-2021-44228",
    sev: "critical" as Sev,
    stage: "Coordinate",
    owner: "R. Mehta",
    art14: 40,
  },
  {
    id: "PS-4",
    title: "Researcher report: CAN gateway auth bypass",
    product: "p-tcu-200",
    cve: "—",
    sev: "high" as Sev,
    stage: "Triage",
    owner: "Unassigned",
    art14: 66,
  },
  {
    id: "PS-3",
    title: "libwebp heap overflow in media player",
    product: "p-ivi-700",
    cve: "CVE-2023-4863",
    sev: "high" as Sev,
    stage: "Advisory",
    owner: "K. Iyer",
    art14: 0,
  },
  {
    id: "PS-2",
    title: "Heartbleed in legacy TCU modem stack",
    product: "p-tcu-200",
    cve: "CVE-2014-0160",
    sev: "high" as Sev,
    stage: "Closed",
    owner: "A. Singh",
    art14: 0,
  },
  {
    id: "PS-6",
    title: "Dirty COW on BMS diagnostics shell",
    product: "p-bms-050",
    cve: "CVE-2016-5195",
    sev: "medium" as Sev,
    stage: "Intake",
    owner: "Unassigned",
    art14: 70,
  },
];

export const suppliers = [
  { name: "Apache", products: 2, components: 14, open: 9, kev: 2, reachable: true, score: 72 },
  {
    name: "OpenSSL Project",
    products: 3,
    components: 6,
    open: 5,
    kev: 1,
    reachable: true,
    score: 81,
  },
  {
    name: "Linux Foundation",
    products: 4,
    components: 41,
    open: 12,
    kev: 1,
    reachable: false,
    score: 64,
  },
  { name: "GNU", products: 4, components: 22, open: 6, kev: 1, reachable: false, score: 58 },
  { name: "Wind River", products: 2, components: 31, open: 7, kev: 0, reachable: true, score: 77 },
  {
    name: "Vector Informatik",
    products: 3,
    components: 18,
    open: 3,
    kev: 0,
    reachable: true,
    score: 85,
  },
  {
    name: "Tukaani (xz)",
    products: 1,
    components: 1,
    open: 1,
    kev: 0,
    reachable: false,
    score: 22,
  },
];

export const riskTrend = Array.from({ length: 14 }, (_, i) => ({
  day: `D-${13 - i}`,
  critical: [9, 9, 10, 11, 12, 12, 11, 10, 10, 9, 8, 8, 7, 7][i],
  high: [22, 23, 23, 25, 24, 26, 25, 24, 22, 21, 21, 20, 19, 18][i],
  kev: [5, 5, 6, 6, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8][i],
}));

export const craReadiness = [
  { area: "Secure by design", score: 72 },
  { area: "Vuln handling", score: 81 },
  { area: "SBOM", score: 88 },
  { area: "Updates", score: 64 },
  { area: "Reporting (Art.14)", score: 57 },
  { area: "Documentation", score: 49 },
];

export const sevColor: Record<Sev, string> = {
  critical: "text-critical border-critical/40 bg-critical/10",
  high: "text-high border-high/40 bg-high/10",
  medium: "text-medium border-medium/40 bg-medium/10",
  low: "text-low border-low/40 bg-low/10",
};
