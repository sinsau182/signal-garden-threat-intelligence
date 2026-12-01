// Pure overlay of stored threat intel onto the component inventory. Client-safe.
import type { Finding } from "@/lib/data";

export type CveIntel = {
  id: string;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  updated_at: string;
};

/** `live` is true when the scores come from ingested feeds rather than seed values. */
export type LiveFinding = Finding & { live: boolean };

/**
 * Which component ships in which product is still seed inventory (no SBOM upload yet);
 * CVSS, EPSS and KEV come from the `cves` table. A score a feed has not supplied yet
 * keeps its seed value, and a CVE we hold no row for is left untouched.
 */
export function overlayFindings(
  inventory: readonly Finding[],
  intel: readonly CveIntel[],
): LiveFinding[] {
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
