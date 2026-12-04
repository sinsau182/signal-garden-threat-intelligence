/**
 * CVSS v3.0/v3.1 base score from a vector string, per the FIRST specification
 * (https://www.first.org/cvss/v3.1/specification-document, section 7).
 * Used for advisories that carry a vector but no score, such as most OSV records.
 * Pure and client-safe.
 */

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

const PR = {
  U: { N: 0.85, L: 0.62, H: 0.27 },
  C: { N: 0.85, L: 0.68, H: 0.5 },
} as const;

/** Round up to one decimal, as the v3.1 specification defines it (Appendix A). */
function roundup(x: number): number {
  const i = Math.round(x * 100_000);
  return i % 10_000 === 0 ? i / 100_000 : (Math.floor(i / 10_000) + 1) / 10;
}

/** Base score 0.0-10.0, or null when the vector is not a complete CVSS v3 vector. */
export function cvss3BaseScore(vector: string): number | null {
  const m = /^CVSS:3\.[01]\/(.+)$/.exec(vector.trim());
  if (!m) return null;
  const v: Record<string, string> = {};
  for (const part of m[1]!.split("/")) {
    const [k, val] = part.split(":");
    if (k && val) v[k] = val;
  }
  const av = W.AV[v["AV"] as keyof typeof W.AV];
  const ac = W.AC[v["AC"] as keyof typeof W.AC];
  const ui = W.UI[v["UI"] as keyof typeof W.UI];
  const scope = v["S"];
  const c = W.CIA[v["C"] as keyof typeof W.CIA];
  const i = W.CIA[v["I"] as keyof typeof W.CIA];
  const a = W.CIA[v["A"] as keyof typeof W.CIA];
  if (scope !== "U" && scope !== "C") return null;
  const pr = PR[scope][v["PR"] as keyof (typeof PR)["U"]];
  if ([av, ac, ui, c, i, a, pr].some((x) => x === undefined)) return null;

  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact =
    scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av! * ac! * pr! * ui!;
  return scope === "U"
    ? roundup(Math.min(impact + exploitability, 10))
    : roundup(Math.min(1.08 * (impact + exploitability), 10));
}
