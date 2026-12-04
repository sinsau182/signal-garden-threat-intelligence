/**
 * "Which products contain this vulnerability?" (design document 5.3.1, FR-VX-01).
 * Pure and client-safe; the database reads live in `findAffected` (sbom.functions.ts).
 */

/** CVE, GHSA or other OSV-style advisory id. No characters that mean anything to PostgREST. */
export const ADVISORY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/;

/** CVE ids are stored upper-case; GHSA and other OSV ids keep their own case. */
export function normalizeAdvisoryId(raw: string): string | null {
  const id = raw.trim();
  if (!ADVISORY_ID_RE.test(id)) return null;
  return /^cve-/i.test(id) ? id.toUpperCase() : id;
}

export type AffectedRow = {
  product: string;
  release: string;
  /** True when this release's SBOM is the product's newest one. */
  latest: boolean;
  component: string;
  version: string | null;
  purl: string | null;
  fixed: string | null;
  advisory: string;
  origin: "sbom" | "seed";
};

export type AffectedProduct = {
  product: string;
  /** True when the product's current release is affected, not only an older one. */
  current: boolean;
  releases: string[];
  components: string[];
  rows: AffectedRow[];
};

/** One entry per product, products whose current release is affected first. */
export function groupAffected(rows: readonly AffectedRow[]): AffectedProduct[] {
  const by = new Map<string, AffectedProduct>();
  for (const r of rows) {
    let p = by.get(r.product);
    if (!p) {
      p = { product: r.product, current: false, releases: [], components: [], rows: [] };
      by.set(r.product, p);
    }
    p.rows.push(r);
    if (r.latest) p.current = true;
    if (!p.releases.includes(r.release)) p.releases.push(r.release);
    const comp = r.version ? `${r.component} ${r.version}` : r.component;
    if (!p.components.includes(comp)) p.components.push(comp);
  }
  return [...by.values()].sort(
    (a, b) => Number(b.current) - Number(a.current) || a.product.localeCompare(b.product),
  );
}
