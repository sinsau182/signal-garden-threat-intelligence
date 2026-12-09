import { describe, expect, it } from "vitest";
import {
  applyAssessments,
  countStatuses,
  fromSheetRows,
  parseStatus,
  REQUIREMENTS,
  STANDARDS,
  summarise,
  toSheetRows,
} from "@/lib/compliance";

describe("requirement catalog", () => {
  it("has unique ids and covers every standard", () => {
    const ids = REQUIREMENTS.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const s of STANDARDS)
      expect(
        REQUIREMENTS.some((r) => r.standard === s.id),
        s.id,
      ).toBe(true);
  });

  it("explains every default and links evidence for met requirements", () => {
    for (const r of REQUIREMENTS) {
      expect(r.rationale.length, r.id).toBeGreaterThan(5);
      if (r.status === "met") expect(r.evidence, `${r.id} is met without evidence`).not.toBeNull();
    }
  });

  it("marks the SBOM-centric standards as SBOM-related throughout", () => {
    for (const r of REQUIREMENTS.filter((x) => x.standard === "ntia" || x.standard === "tr03183"))
      expect(r.sbom, r.id).toBe(true);
  });
});

describe("summaries", () => {
  it("counts statuses and computes coverage over relevant requirements", () => {
    const c = countStatuses([
      { status: "met" },
      { status: "met" },
      { status: "open" },
      { status: "not-met" },
      { status: "not-relevant" },
    ]);
    expect(c).toMatchObject({
      met: 2,
      open: 1,
      "not-met": 1,
      "not-relevant": 1,
      total: 5,
      coverage: 50,
    });
    expect(countStatuses([{ status: "not-relevant" }]).coverage).toBe(100);
  });

  it("totals per standard add up to the overall count", () => {
    const s = summarise(REQUIREMENTS);
    expect(s.standards.reduce((n, x) => n + x.total, 0)).toBe(s.overall.total);
    expect(s.sbom.total).toBe(REQUIREMENTS.filter((r) => r.sbom).length);
  });

  it("stored assessments override defaults", () => {
    const first = REQUIREMENTS[0]!;
    const [a, b] = applyAssessments(REQUIREMENTS.slice(0, 2), [
      {
        requirement_id: first.id,
        status: "not-relevant",
        note: "n/a for us",
        updated_by: "x",
        updated_at: "t",
      },
    ]);
    expect(a).toMatchObject({ status: "not-relevant", source: "assessed", note: "n/a for us" });
    expect(b).toMatchObject({ source: "default", note: null });
  });
});

describe("spreadsheet round-trip", () => {
  it("reads statuses by code or label", () => {
    expect(parseStatus("Not met")).toBe("not-met");
    expect(parseStatus("OPEN (in development)")).toBe("open");
    expect(parseStatus("not_relevant")).toBe("not-relevant");
    expect(parseStatus("maybe")).toBeNull();
  });

  it("an exported sheet imports back unchanged, and edits and errors are reported", () => {
    const assessed = applyAssessments(REQUIREMENTS, []);
    const rows = toSheetRows(assessed);
    const { changes, errors } = fromSheetRows(rows);
    expect(errors).toEqual([]);
    expect(changes.map((c) => c.status)).toEqual(REQUIREMENTS.map((r) => r.status));

    const edited = [
      { ...rows[0]!, Status: "Not relevant", Note: "covered by OEM" },
      { ID: "nope", Status: "met" },
      { ...rows[1]!, Status: "??" },
      { ID: "" },
    ];
    const res = fromSheetRows(edited);
    expect(res.changes).toEqual([
      { requirementId: rows[0]!.ID, status: "not-relevant", note: "covered by OEM" },
    ]);
    expect(res.errors).toHaveLength(2);
  });
});
