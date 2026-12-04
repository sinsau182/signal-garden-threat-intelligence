// Pure overlay of stored threat intel onto the component inventory. Client-safe.
import type { Finding } from "@/lib/data";

export type CveIntel = {
  id: string;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  updated_at: string;
};

/**
 * `live` is true when the scores come from ingested feeds rather than seed values.
 * `origin` says where the component inventory comes from: an uploaded SBOM or seed data.
 */
export type LiveFinding = Finding & { live: boolean; origin?: "sbom" | "seed"; advisory?: string };

/**
 * The inventory is each product's latest uploaded SBOM, or seed data for products that
 * have none yet. CVSS, EPSS and KEV come from the `cves` table. A score a feed has not
 * supplied yet keeps its inventory value, and a CVE we hold no row for is left untouched.
 */
export function overlayFindings<F extends Finding>(
  inventory: readonly F[],
  intel: readonly CveIntel[],
): (F & { live: boolean })[] {
  const byId = new Map(intel.map((c) => [c.id, c]));
  return inventory.map((f) => {
    const c = byId.get(f.cve);
    if (!c) return { ...f, live: false };
    return {
      ...f,
      cvss: c.cvss ?? f.cvss,
      epss: c.epss ?? f.epss,
      kev: c.kev,
      live: c.cvss !== null && c.epss !== null,
    };
  });
}

/**
 * Inventory for scoring: SBOM findings for products that have an SBOM, seed findings
 * for the rest. A product's seed rows are dropped as soon as it has a real SBOM.
 */
export function mergeInventory<S extends Finding>(
  seed: readonly Finding[],
  sbom: { products: ReadonlySet<string>; findings: readonly S[] },
): (Finding & { origin: "sbom" | "seed" })[] {
  return [
    ...seed
      .filter((f) => !sbom.products.has(f.product))
      .map((f) => ({ ...f, origin: "seed" as const })),
    ...sbom.findings.map((f) => ({ ...f, origin: "sbom" as const })),
  ];
}
