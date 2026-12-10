import { describe, expect, it } from "vitest";
import { findings } from "./fixtures/findings";
import { applyAssessments, REQUIREMENTS } from "@/lib/compliance";
import { generateTree } from "@/lib/attack-tree";
import {
  attackTreeReport,
  buildReport,
  REPORT_TYPES,
  toCsafVex,
  toCsv,
  toCycloneDxVex,
  toHtml,
  toMarkdown,
  vexState,
  type Report,
} from "@/lib/reports";

const input = {
  findings,
  requirements: applyAssessments(REQUIREMENTS, []),
  feeds: [
    { id: "kev", name: "CISA KEV", category: "Vulnerability", status: "live", cadence: "6h" },
  ],
  generatedBy: "tester",
  now: new Date("2026-12-08T10:00:00Z"),
};

describe("report catalog", () => {
  it("builds every report type with at least one table", () => {
    for (const t of REPORT_TYPES) {
      const r = buildReport(t.id, input);
      expect(r.title).toBe(t.title);
      expect(r.generatedAt).toBe("2026-12-08T10:00:00.000Z");
      expect(
        r.sections.some((s) => s.table),
        t.id,
      ).toBe(true);
    }
  });

  it("the vulnerability analysis lists every finding, highest risk first", () => {
    const table = buildReport("vulnerability-analysis", input).sections.find(
      (s) => s.heading === "Findings",
    )!.table!;
    expect(table.rows).toHaveLength(findings.length);
    const risks = table.rows.map((r) => r[0] as number);
    expect([...risks].sort((a, b) => b - a)).toEqual(risks);
  });

  it("the Art. 14 register holds exactly the KEV findings", () => {
    const rows = buildReport("cra-art14", input).sections[1]!.table!.rows;
    expect(rows.map((r) => r[0])).toEqual(findings.filter((f) => f.kev).map((f) => f.cve));
  });

  it("the compliance matrix covers every requirement", () => {
    const r = buildReport("compliance-matrix", input);
    expect(r.sections.at(-1)!.table!.rows).toHaveLength(REQUIREMENTS.length);
  });
});

describe("renderers", () => {
  const r: Report = {
    id: "t",
    title: "T <x>",
    subtitle: "s",
    references: ["ref"],
    generatedAt: "2026-12-08T10:00:00.000Z",
    generatedBy: null,
    sections: [
      {
        heading: "H",
        facts: [["k", "v|w"]],
        table: {
          name: "n",
          head: ["a", "b"],
          rows: [
            ["=cmd()", 'say "hi", ok'],
            [true, null],
          ],
        },
      },
    ],
  };

  it("escapes HTML", () => {
    expect(toHtml(r)).toContain("<title>T &lt;x&gt;</title>");
    expect(toHtml(r)).not.toContain("<x>");
  });

  it("escapes Markdown table pipes", () => {
    expect(toMarkdown(r)).toContain("| k | v\\|w |");
  });

  it("quotes CSV and neutralises formulas", () => {
    expect(toCsv(r).split("\r\n")).toEqual(["a,b", `'=cmd(),"say ""hi"", ok"`, "yes,"]);
  });

  it("renders an attack tree report", () => {
    const root = generateTree({ id: "p-tcu-200", name: "TCU" }, []);
    const rep = attackTreeReport({
      id: "x",
      productId: "p-tcu-200",
      name: "TCU",
      description: null,
      version: 1,
      updatedAt: null,
      updatedBy: null,
      root,
    });
    expect(rep.sections[0]!.facts).toContainEqual(["Goal", "Compromise TCU"]);
    expect(toMarkdown(rep)).toContain("## Critical path");
  });
});

describe("VEX", () => {
  it("maps workflow status to VEX states", () => {
    expect(
      ["Open", "In remediation", "Triage", "Not affected (VEX)", "Fixed"].map(vexState),
    ).toEqual(["affected", "affected", "under_investigation", "not_affected", "fixed"]);
  });

  it("CSAF 2.0 VEX groups products per CVE and justifies not-affected", () => {
    const doc = toCsafVex(
      findings,
      { name: "OEM PSIRT", namespace: "https://oem.example" },
      new Date("2026-12-08T00:00:00Z"),
    );
    expect(doc.document).toMatchObject({ category: "csaf_vex", csaf_version: "2.0" });
    const ids = new Set(doc.product_tree.full_product_names.map((p) => p.product_id));
    for (const v of doc.vulnerabilities)
      for (const list of Object.values(v.product_status))
        for (const id of list) expect(ids.has(id)).toBe(true);
    const dirty = doc.vulnerabilities.find((v) => v.cve === "CVE-2016-5195")!;
    expect(dirty.product_status).toHaveProperty("known_not_affected");
    expect(dirty.threats?.[0]?.category).toBe("impact");
    expect(new Set(doc.vulnerabilities.map((v) => v.cve)).size).toBe(doc.vulnerabilities.length);
  });

  it("CycloneDX VEX references declared components", () => {
    const doc = toCycloneDxVex(
      findings,
      new Date("2026-12-08T00:00:00Z"),
      "00000000-0000-4000-8000-000000000000",
    );
    const refs = new Set(doc.components.map((c) => c["bom-ref"]));
    for (const v of doc.vulnerabilities) expect(refs.has(v.affects[0]!.ref)).toBe(true);
    expect(doc.vulnerabilities.find((v) => v.id === "CVE-2016-5195")!.analysis.state).toBe(
      "not_affected",
    );
  });
});
