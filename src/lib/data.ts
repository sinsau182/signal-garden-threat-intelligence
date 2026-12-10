// Seed data so the vSOC is alive before live feeds/database are wired.
export type Sev = "critical" | "high" | "medium" | "low";

/**
 * The product register: identity only. Everything measured about a product (components,
 * findings, KEV, risk) comes from its latest uploaded SBOM. `firmware` is the release the
 * upload form suggests; the release actually analysed is the SBOM's.
 */
export const products = [
  {
    id: "p-ivi-700",
    name: "IVI-700 Infotainment",
    type: "Head unit",
    firmware: "4.2.1",
  },
  {
    id: "p-tcu-200",
    name: "TCU-200 Telematics",
    type: "Telematics",
    firmware: "2.9.0",
  },
  {
    id: "p-bms-050",
    name: "BMS-050 Battery Mgmt",
    type: "ECU",
    firmware: "1.14.3",
  },
  {
    id: "p-evse-310",
    name: "EVSE-310 Charger",
    type: "Charging",
    firmware: "3.0.7",
  },
];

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
};

/** Our differentiator: explainable composite risk score (0-100). */
export function riskScore(
  f: Pick<Finding, "cvss" | "epss" | "kev" | "actor" | "exposure" | "reach">,
) {
  const raw =
    f.cvss * (1 + f.epss) * (f.kev ? 1.5 : 1) * f.exposure * (f.actor ? 1.3 : 1) * f.reach;
  // Max theoretical raw ≈ 10*2*1.5*1.5*1.3*1 = 58.5
  return Math.min(100, Math.round((raw / 58.5) * 100));
}
export function band(score: number): Sev {
  if (score >= 70) return "critical";
  if (score >= 45) return "high";
  if (score >= 20) return "medium";
  return "low";
}

export const actors = [
  {
    name: "APT41",
    origin: "CN",
    motivation: "Espionage / financial",
    sector: true,
    cves: ["CVE-2021-44228", "CVE-2014-0160"],
    techniques: ["T1190", "T1059", "T1505", "T1078"],
  },
  {
    name: "Lazarus Group",
    origin: "KP",
    motivation: "Financial",
    sector: true,
    cves: ["CVE-2021-44228", "CVE-2024-3094"],
    techniques: ["T1190", "T1195", "T1566", "T1486"],
  },
  {
    name: "Sandworm",
    origin: "RU",
    motivation: "Sabotage",
    sector: true,
    cves: ["CVE-2016-5195"],
    techniques: ["T1068", "T0866", "T0831", "T1485"],
  },
  {
    name: "FIN7",
    origin: "—",
    motivation: "Financial",
    sector: false,
    cves: [],
    techniques: ["T1566", "T1059", "T1055"],
  },
];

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
