import { describe, expect, it } from "vitest";
import { REQUIREMENTS } from "@/lib/compliance";
import {
  AUTO_CHECKS,
  assessRequirement,
  scoreResults,
  type ProductEvidence,
} from "@/lib/compliance/auto";

const NOW = Date.parse("2026-12-10T12:00:00Z");
const daysAgo = (d: number) => new Date(NOW - d * 86_400_000).toISOString();
const req = (id: string) => REQUIREMENTS.find((r) => r.id === id)!;

const evidence = (over: Partial<ProductEvidence> = {}): ProductEvidence => ({
  productId: "p-tcu-200",
  regulations: ["cra", "r155", "ntia", "iso21434"],
  sbom: { release: "2.9.0", issues: [], matchStatus: "ok", matchedAt: daysAgo(1) },
  findings: [],
  feeds: { kev: daysAgo(0), nvd: daysAgo(0), epss: daysAgo(1), osv: daysAgo(0) },
  ...over,
});

const rate = (id: string, e: ProductEvidence) => assessRequirement(req(id), e, NOW)!;

describe("automatic per-product compliance", () => {
  it("only maps requirements that exist in the catalog", () => {
    const ids = new Set(REQUIREMENTS.map((r) => r.id));
    for (const id of Object.keys(AUTO_CHECKS)) expect(ids.has(id), id).toBe(true);
  });

  it("is not in scope when the product is not subject to the standard", () => {
    expect(rate("cra-Annex-I-II-1", evidence({ regulations: ["r155"] })).status).toBe("n/a");
  });

  it("is not met without an SBOM", () => {
    for (const id of ["cra-Annex-I-II-1", "ntia-Data-field", "r155-7-2-2-2-g", "r155-7-2-2-3"])
      expect(rate(id, evidence({ sbom: null })).status).toBe("not-met");
  });

  it("rates SBOM fields from the quality check issues", () => {
    const warned = evidence({
      sbom: {
        release: "1.0",
        issues: [
          { level: "warning", code: "supplier", message: "2 component(s) have no supplier" },
        ],
        matchStatus: "ok",
        matchedAt: daysAgo(1),
      },
    });
    expect(rate("ntia-Data-field", warned)).toMatchObject({ status: "partial" });
    expect(rate("ntia-Data-field-3", warned).status).toBe("met");
  });

  it("needs a recent match and running feeds for monitoring", () => {
    expect(rate("r155-7-2-2-2-g", evidence()).status).toBe("met");
    expect(rate("r155-7-2-2-2-g", evidence({ feeds: { kev: daysAgo(0) } })).status).toBe("partial");
    const stale = evidence({
      sbom: { release: "1", issues: [], matchStatus: "ok", matchedAt: daysAgo(30) },
    });
    expect(rate("r155-7-2-2-2-g", stale).status).toBe("not-met");
  });

  it("fails 'no known exploited vulnerabilities' on an open KEV finding", () => {
    const kev = { cve: "CVE-2021-44228", cvss: 10, kev: true, sla: 5, status: "Open" };
    expect(rate("cra-Annex-I-I-2-a", evidence()).status).toBe("met");
    expect(rate("cra-Annex-I-I-2-a", evidence({ findings: [kev] })).status).toBe("not-met");
  });

  it("rates remediation by overdue findings and their severity", () => {
    const f = (o: object) => ({ cve: "CVE-1", cvss: 5, kev: false, sla: 10, status: "Open", ...o });
    expect(rate("r155-7-2-2-3", evidence({ findings: [f({})] })).status).toBe("met");
    expect(rate("r155-7-2-2-3", evidence({ findings: [f({ sla: -3 })] })).status).toBe("partial");
    expect(rate("r155-7-2-2-3", evidence({ findings: [f({ sla: -3, cvss: 9.8 })] })).status).toBe(
      "not-met",
    );
  });

  it("scores met share of in-scope checks, partial counting half", () => {
    const s = scoreResults([
      { status: "met", reason: "" },
      { status: "partial", reason: "" },
      { status: "not-met", reason: "" },
      { status: "n/a", reason: "" },
    ]);
    expect(s).toMatchObject({ met: 1, partial: 1, "not-met": 1, "n/a": 1, score: 50 });
    expect(scoreResults([{ status: "n/a", reason: "" }]).score).toBeNull();
  });
});
