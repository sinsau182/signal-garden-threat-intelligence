// Pure overlay of stored threat intel onto the component inventory. Client-safe.
import type { Finding } from "@/lib/data";
import { productPlacement, type Asil } from "@/lib/topology";

export type CveIntel = {
  id: string;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  updated_at: string;
};

/** `live` is true when the scores come from ingested feeds rather than advisory values. */
export type LiveFinding = Finding & {
  live: boolean;
  advisory?: string;
  /** Priority facts (design document 5.3.2); see `placeFindings`. */
  exploit?: boolean;
  reachable?: boolean;
  asil?: Asil | null;
  pathRisk?: number | null;
};

/**
 * The inventory is each product's latest uploaded SBOM. CVSS, EPSS and KEV come from the
 * `cves` table. A score a feed has not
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

/** What a product's card shows, counted from its findings. Null risk: nothing to score. */
export type ProductStats = { open: number; kev: number; risk: number | null };

/**
 * Open findings, KEV findings and risk of one product. Risk is the highest finding score,
 * so a product is as risky as its worst open vulnerability.
 */
export function productStats(
  list: readonly Finding[],
  productId: string,
  score: (f: Finding) => number,
): ProductStats {
  const mine = list.filter((f) => f.product === productId && f.status !== "Closed");
  return {
    open: mine.length,
    kev: mine.filter((f) => f.kev).length,
    risk: mine.length ? Math.max(...mine.map(score)) : null,
  };
}

/**
 * Add the facts the 5.3.2 priority rules need: public exploit (from feed items), network
 * reachability and ASIL (from the topology), and the highest risk of accepted attack paths
 * through the ECUs running the component.
 */
export function placeFindings<F extends Finding>(
  list: readonly F[],
  facts: { exploitCves: ReadonlySet<string>; pathRiskByEcu: ReadonlyMap<string, number> },
): (F & Pick<LiveFinding, "exploit" | "reachable" | "asil" | "pathRisk">)[] {
  const cache = new Map<string, ReturnType<typeof productPlacement>>();
  return list.map((f) => {
    let place = cache.get(f.product);
    if (!place) cache.set(f.product, (place = productPlacement(f.product)));
    const risks = place.ecuIds
      .map((e) => facts.pathRiskByEcu.get(e))
      .filter((r): r is number => r !== undefined);
    return {
      ...f,
      exploit: facts.exploitCves.has(f.cve),
      reachable: place.reachable,
      asil: place.asil,
      pathRisk: risks.length ? Math.max(...risks) : null,
    };
  });
}
