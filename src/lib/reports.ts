/**
 * Report generation (design document 7). A report is a title plus sections of text,
 * key/value facts and tables; renderers turn it into Markdown, HTML, CSV and JSON here and
 * into XLSX and PDF in the browser (export.ts). VEX documents (CSAF 2.0, CycloneDX
 * 1.6) are built from findings. Pure and client-safe.
 */
import { band, riskScore, type Finding } from "@/lib/data";
import { STATUS_LABEL, standardName, summarise, type AssessedRequirement } from "@/lib/compliance";
import {
  allNodes,
  criticalPath,
  feasibility,
  FEASIBILITY_LABEL,
  NODE_KIND_LABEL,
  POTENTIAL_FACTORS,
  R155_THREATS,
  type AttackTree,
  type Feasibility,
  type PotentialFactor,
} from "@/lib/attack-tree";
import { stepFeasibilityOf, type RatedPath } from "@/lib/attack-path";

export type Cell = string | number | boolean | null;
export type ReportTable = { name: string; head: string[]; rows: Cell[][] };
export type ReportSection = {
  heading: string;
  text?: string[];
  facts?: [string, string][];
  table?: ReportTable;
};
export type Report = {
  id: string;
  title: string;
  subtitle: string;
  /** Clauses the report provides evidence for. */
  references: string[];
  generatedAt: string;
  generatedBy: string | null;
  sections: ReportSection[];
};

export type ReportFinding = Finding & { live?: boolean };

/** What the reports need to know about a product (the product register, src/lib/products.ts). */
export type ProductRef = { id: string; name: string; type?: string; firmware?: string };

/** Display name of a product id; the id itself when the product is not registered. */
const namer =
  (products: readonly ProductRef[] = []) =>
  (id: string) =>
    products.find((p) => p.id === id)?.name ?? id;
const pct = (n: number) => `${(n * 100).toFixed(1)}%`;

function findingsTable(
  list: readonly ReportFinding[],
  name = "Findings",
  productName: (id: string) => string = (id) => id,
): ReportTable {
  return {
    name,
    head: [
      "Risk",
      "Band",
      "CVE",
      "Product",
      "Component",
      "Version",
      "CVSS",
      "EPSS",
      "KEV",
      "Fix",
      "Status",
      "SLA (days)",
      "Source",
    ],
    rows: [...list]
      .map((f) => ({ f, s: riskScore(f) }))
      .sort((a, b) => b.s - a.s)
      .map(({ f, s }) => [
        s,
        band(s),
        f.cve,
        productName(f.product),
        f.component,
        f.version,
        f.cvss,
        Number(f.epss.toFixed(4)),
        f.kev,
        f.fix,
        f.status,
        f.sla,
        "SBOM",
      ]),
  };
}

function requirementsTable(list: readonly AssessedRequirement[], name: string): ReportTable {
  return {
    name,
    head: [
      "ID",
      "Standard",
      "Clause",
      "Requirement",
      "SBOM",
      "Status",
      "Evidence",
      "Rationale / note",
    ],
    rows: list.map((r) => [
      r.id,
      standardName(r.standard),
      r.ref,
      r.title,
      r.sbom ? "yes" : "",
      STATUS_LABEL[r.status],
      r.evidence ?? "",
      r.note ?? r.rationale,
    ]),
  };
}

function complianceSummaryTable(reqs: readonly AssessedRequirement[]): ReportTable {
  const s = summarise(reqs);
  return {
    name: "Compliance summary",
    head: ["Standard", "Requirements", "Met", "Not met", "Open", "Not relevant", "Coverage"],
    rows: [
      ...s.standards.map((x) => [
        x.name,
        x.total,
        x.met,
        x["not-met"],
        x.open,
        x["not-relevant"],
        `${x.coverage}%`,
      ]),
      [
        "All standards",
        s.overall.total,
        s.overall.met,
        s.overall["not-met"],
        s.overall.open,
        s.overall["not-relevant"],
        `${s.overall.coverage}%`,
      ],
      [
        "SBOM-related only",
        s.sbom.total,
        s.sbom.met,
        s.sbom["not-met"],
        s.sbom.open,
        s.sbom["not-relevant"],
        `${s.sbom.coverage}%`,
      ],
    ],
  };
}

// ---------------------------------------------------------------- report catalog

export type ReportInput = {
  findings: readonly ReportFinding[];
  requirements: readonly AssessedRequirement[];
  /** Each product's latest SBOM; products without one are reported as such. */
  sboms?: readonly { product_id: string; release: string; component_count: number }[];
  feeds?: readonly {
    id: string;
    name: string;
    category: string;
    status: string;
    cadence: string;
  }[];
  /** The product register; every report names products through it. */
  products?: readonly ProductRef[];
  generatedBy?: string | null;
  now?: Date;
};

export const REPORT_TYPES = [
  {
    id: "executive",
    title: "Executive cybersecurity summary",
    desc: "Risk posture, exploited vulnerabilities, compliance coverage and top actions.",
    references: ["UNECE R155 7.2.2.2(g)", "EU CRA Art. 13"],
  },
  {
    id: "vulnerability-analysis",
    title: "Vulnerability analysis report",
    desc: "Every finding with CVSS, EPSS, KEV, composite risk score, fix and SLA.",
    references: ["ISO/SAE 21434 8.5 (WP-08-05)", "IEC 62443-4-1 DM-3", "EU CRA Annex I.II(1)"],
  },
  {
    id: "compliance-matrix",
    title: "Compliance requirement matrix",
    desc: "All requirements of every standard with status, evidence and rationale.",
    references: [
      "EU CRA",
      "UNECE R155/R156",
      "ISO/SAE 21434",
      "IEC 62443-4-1",
      "BSI TR-03183-2",
      "NTIA",
    ],
  },
  {
    id: "sbom-requirements",
    title: "SBOM requirements status",
    desc: "SBOM-related requirements across standards and the SBOM position per product.",
    references: [
      "EU CRA Annex I.II(1)",
      "BSI TR-03183-2",
      "NTIA minimum elements",
      "UNECE R156 7.1.1.2",
    ],
  },
  {
    id: "r155-monitoring",
    title: "R155 monitoring and response evidence",
    desc: "Threat intelligence sources, exploited vulnerabilities and response SLAs.",
    references: ["UNECE R155 7.2.2.2(g)", "UNECE R155 7.2.2.3", "ISO/SAE 21434 8.3"],
  },
  {
    id: "cra-art14",
    title: "Actively exploited vulnerabilities register",
    desc: "KEV-listed findings with the CRA Art. 14 notification steps they trigger.",
    references: ["EU CRA Art. 14(1)-(2)"],
  },
] as const;

export type ReportTypeId = (typeof REPORT_TYPES)[number]["id"];

export function buildReport(type: ReportTypeId, input: ReportInput): Report {
  const sbomOf = (id: string) => input.sboms?.find((x) => x.product_id === id);
  const products = input.products ?? [];
  const productName = namer(products);
  const meta = REPORT_TYPES.find((r) => r.id === type)!;
  const now = input.now ?? new Date();
  const base = {
    id: type,
    title: meta.title,
    subtitle: meta.desc,
    references: [...meta.references],
    generatedAt: now.toISOString(),
    generatedBy: input.generatedBy ?? null,
  };
  const fs = input.findings;
  const scored = fs.map((f) => ({ f, s: riskScore(f) }));
  const kev = fs.filter((f) => f.kev);
  const overdue = fs.filter((f) => f.sla < 0 && !/not affected|fixed|resolved/i.test(f.status));
  const s = summarise(input.requirements);
  const byBand = (b: string) => scored.filter((x) => band(x.s) === b).length;

  switch (type) {
    case "executive":
      return {
        ...base,
        sections: [
          {
            heading: "Key figures",
            facts: [
              ["Products in scope", String(products.length)],
              ["Open findings", String(fs.length)],
              ["Critical / high risk", `${byBand("critical")} / ${byBand("high")}`],
              ["Known exploited (CISA KEV)", String(kev.length)],
              ["Past remediation SLA", String(overdue.length)],
              ["Compliance coverage (met of relevant)", `${s.overall.coverage}%`],
              ["SBOM requirement coverage", `${s.sbom.coverage}%`],
            ],
          },
          {
            heading: "Top actions",
            text: scored
              .sort((a, b) => b.s - a.s)
              .slice(0, 5)
              .map(
                ({ f, s: score }) =>
                  `Fix ${f.cve} in ${f.component} ${f.version} on ${productName(f.product)} (risk ${score}${f.kev ? ", KEV" : ""}): update to ${f.fix}.`,
              ),
          },
          { heading: "Compliance by standard", table: complianceSummaryTable(input.requirements) },
          {
            heading: "Top 10 findings",
            table: {
              ...findingsTable(fs, "Findings", productName),
              rows: findingsTable(fs, "Findings", productName).rows.slice(0, 10),
            },
          },
        ],
      };
    case "vulnerability-analysis":
      return {
        ...base,
        sections: [
          {
            heading: "Method",
            text: [
              "Components come from each product's latest SBOM and are matched against OSV.dev; scores come from NVD, EPSS and CISA KEV. Products without an SBOM have no findings.",
              "Risk score = CVSS × (1 + EPSS) × KEV factor 1.5 × exposure × actor factor 1.3 × reachability, normalised to 0-100.",
              "Bands: critical ≥ 70, high ≥ 45, medium ≥ 20, low below.",
            ],
          },
          {
            heading: "Summary",
            facts: [
              ["Findings", String(fs.length)],
              ["Critical", String(byBand("critical"))],
              ["High", String(byBand("high"))],
              ["Medium", String(byBand("medium"))],
              ["Low", String(byBand("low"))],
              ["Known exploited (KEV)", String(kev.length)],
              [
                "Mean EPSS",
                fs.length ? pct(fs.reduce((n, f) => n + f.epss, 0) / fs.length) : "n/a",
              ],
            ],
          },
          { heading: "Findings", table: findingsTable(fs, "Findings", productName) },
        ],
      };
    case "compliance-matrix":
      return {
        ...base,
        sections: [
          {
            heading: "Status definitions",
            text: [
              "Met: the tool implements the requirement or produces its evidence today.",
              "Open: relevant to the tool and planned in tool development.",
              "Not met: relevant to the tool, not covered and not yet planned.",
              "Not relevant: outside the tool's scope (a product design property or an organisational process).",
            ],
          },
          { heading: "Summary", table: complianceSummaryTable(input.requirements) },
          { heading: "Requirements", table: requirementsTable(input.requirements, "Requirements") },
        ],
      };
    case "sbom-requirements": {
      const sbomReqs = input.requirements.filter((r) => r.sbom);
      return {
        ...base,
        sections: [
          {
            heading: "Summary",
            facts: [
              ["SBOM-related requirements", String(s.sbom.total)],
              ["Met", String(s.sbom.met)],
              ["Not met", String(s.sbom["not-met"])],
              ["Open (in development)", String(s.sbom.open)],
              ["Not relevant", String(s.sbom["not-relevant"])],
              ["Coverage", `${s.sbom.coverage}%`],
            ],
          },
          {
            heading: "Products",
            table: {
              name: "Products",
              head: ["Product", "Type", "SBOM release", "Components", "Open findings", "KEV"],
              rows: products.map((p) => [
                p.name,
                p.type ?? "",
                sbomOf(p.id)?.release ?? "no SBOM",
                sbomOf(p.id)?.component_count ?? "no SBOM",
                fs.filter((f) => f.product === p.id).length,
                fs.filter((f) => f.product === p.id && f.kev).length,
              ]),
            },
          },
          {
            heading: "SBOM-related requirements",
            table: requirementsTable(sbomReqs, "SBOM requirements"),
          },
        ],
      };
    }
    case "r155-monitoring":
      return {
        ...base,
        sections: [
          {
            heading: "Monitoring sources",
            text: [
              "Sources are configured in the master feed registry and ingested on their own cadence.",
            ],
            table: {
              name: "Sources",
              head: ["Feed", "Category", "Cadence", "Status"],
              rows: (input.feeds ?? []).map((f) => [f.name, f.category, f.cadence, f.status]),
            },
          },
          {
            heading: "Known exploited vulnerabilities in our products",
            table: findingsTable(kev, "KEV findings", productName),
          },
          {
            heading: "Findings past their remediation SLA",
            table: findingsTable(overdue, "Overdue", productName),
          },
        ],
      };
    case "cra-art14":
      return {
        ...base,
        sections: [
          {
            heading: "Obligations",
            text: [
              "Art. 14(2)(a): early warning to the coordinating CSIRT and ENISA within 24 hours of becoming aware.",
              "Art. 14(2)(b): vulnerability notification within 72 hours, with general information and mitigations.",
              "Art. 14(2)(c): final report within 14 days after a corrective measure is available.",
              "Awareness time is set by the PSIRT on triage; this register lists every KEV-listed finding that may trigger the duty.",
            ],
          },
          {
            heading: "Register",
            table: {
              name: "Art 14 register",
              head: [
                "CVE",
                "Product",
                "Component",
                "Version",
                "Status",
                "Fix available",
                "24h early warning",
                "72h notification",
                "Final report",
              ],
              rows: kev.map((f) => [
                f.cve,
                productName(f.product),
                f.component,
                f.version,
                f.status,
                f.fix || "no",
                "required",
                "required",
                "14 days after fix",
              ]),
            },
          },
        ],
      };
  }
}

/** TARA attack path report for one attack tree. */
export function attackTreeReport(
  tree: AttackTree,
  generatedBy: string | null = null,
  products: readonly ProductRef[] = [],
): Report {
  const productName = namer(products);
  const threat = (code: string | null) =>
    code ? `${code} ${R155_THREATS.find(([c]) => c === code)?.[1] ?? ""}`.trim() : "";
  const fz = (f: ReturnType<typeof feasibility>) => (f ? FEASIBILITY_LABEL[f] : "unrated");
  const depth = new Map<string, number>();
  const walk = (n: AttackTree["root"], d: number) => {
    depth.set(n.id, d);
    n.children.forEach((c) => walk(c, d + 1));
  };
  walk(tree.root, 0);
  return {
    id: "attack-tree",
    title: `Attack tree: ${tree.name}`,
    subtitle: `${productName(tree.productId)} · version ${tree.version}`,
    references: [
      "ISO/SAE 21434 15.6 (WP-15-05)",
      "ISO/SAE 21434 15.7 (WP-15-06)",
      "UNECE R155 Annex 5",
    ],
    generatedAt: new Date().toISOString(),
    generatedBy,
    sections: [
      {
        heading: "Result",
        facts: [
          ["Goal", tree.root.label],
          ["Overall attack feasibility", fz(feasibility(tree.root))],
          ["Nodes", String(allNodes(tree.root).length)],
          [
            "Last change",
            tree.updatedAt ? `${tree.updatedAt} by ${tree.updatedBy ?? "unknown"}` : "not saved",
          ],
        ],
        ...(tree.description ? { text: [tree.description] } : {}),
      },
      {
        heading: "Critical path",
        text: criticalPath(tree.root).map(
          (n) => `${n.label} (${fz(feasibility(n))}${n.cve ? `, ${n.cve}` : ""})`,
        ),
      },
      {
        heading: "Attack tree",
        table: {
          name: "Nodes",
          head: ["Level", "Node", "Type", "Feasibility", "R155 threat", "CVE", "ATT&CK", "Note"],
          rows: allNodes(tree.root).map((n) => [
            depth.get(n.id) ?? 0,
            `${"  ".repeat(depth.get(n.id) ?? 0)}${n.label}`,
            NODE_KIND_LABEL[n.kind],
            fz(feasibility(n)),
            threat(n.threat),
            n.cve ?? "",
            n.technique ?? "",
            n.note ?? "",
          ]),
        },
      },
    ],
  };
}

/**
 * One attack path for the TARA report (design document 5.6.4: "export the path to the TARA
 * report"; ISO/SAE 21434 15.6 attack path analysis, 15.7 feasibility, 15.8 risk value).
 */
export function attackPathReport(p: RatedPath, generatedBy: string | null = null): Report {
  const fz = (f: Feasibility | null) => (f ? FEASIBILITY_LABEL[f] : "unrated");
  const factor = (k: PotentialFactor, code: string) => {
    const o = (POTENTIAL_FACTORS[k].options as readonly (readonly [string, string, number])[]).find(
      (x) => x[0] === code,
    );
    return o ? `${o[1]} (${o[2]})` : code;
  };
  return {
    id: "attack-path",
    title: `Attack path: ${p.entry.name} → ${p.target.name}`,
    subtitle: `${p.id} · ${p.status}${p.decidedBy ? ` by ${p.decidedBy}` : ""}`,
    references: [
      "ISO/SAE 21434 15.6 (WP-15-05)",
      "ISO/SAE 21434 15.7 (WP-15-06)",
      "ISO/SAE 21434 15.8 (WP-15-07)",
    ],
    generatedAt: new Date().toISOString(),
    generatedBy,
    sections: [
      {
        heading: "Result",
        facts: [
          ["Entry point", `${p.entry.name} (${p.entry.exposure})`],
          ["Target asset", p.target.name],
          ["Damage scenario", p.target.damageScenario],
          ["Impact", p.target.impact],
          ["Path feasibility", fz(p.feasibility)],
          ["Risk value (1-5)", p.risk === null ? "unrated" : String(p.risk)],
          ["Threat scenario", p.threatScenario ?? ""],
          ["Owner", p.owner ?? ""],
          ["Reassessment needed", p.reassess ? "yes" : "no"],
        ],
      },
      {
        heading: "Steps",
        table: {
          name: "Steps",
          head: [
            "#",
            "Location",
            "Status",
            "Technique",
            "Enabling vulnerabilities",
            ...(Object.keys(POTENTIAL_FACTORS) as PotentialFactor[]).map(
              (k) => POTENTIAL_FACTORS[k].label,
            ),
            "Step feasibility",
            "IDS rule",
            "Note",
          ],
          rows: p.steps.map((s, i) => [
            i + 1,
            s.location,
            p.stepStatuses[i] ?? "",
            s.technique ?? "",
            s.cves.map((c) => `${c.id}${c.kev ? " (KEV)" : ""}`).join(", "),
            ...(Object.keys(POTENTIAL_FACTORS) as PotentialFactor[]).map((k) =>
              factor(k, s.potential[k]),
            ),
            fz(stepFeasibilityOf(s)),
            s.idsRule ?? "none",
            s.note ?? "",
          ]),
        },
      },
    ],
  };
}

// ---------------------------------------------------------------- text renderers

const cellText = (c: Cell) =>
  c === null ? "" : typeof c === "boolean" ? (c ? "yes" : "no") : String(c);

export function toMarkdown(r: Report): string {
  const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
  const out = [
    `# ${r.title}`,
    "",
    `_${r.subtitle}_`,
    "",
    `Generated ${r.generatedAt}${r.generatedBy ? ` by ${r.generatedBy}` : ""}. References: ${r.references.join("; ")}.`,
    "",
  ];
  for (const s of r.sections) {
    out.push(`## ${s.heading}`, "");
    for (const t of s.text ?? []) out.push(t, "");
    if (s.facts) {
      out.push("| | |", "|---|---|", ...s.facts.map(([k, v]) => `| ${esc(k)} | ${esc(v)} |`), "");
    }
    if (s.table) {
      out.push(
        `| ${s.table.head.map(esc).join(" | ")} |`,
        `|${s.table.head.map(() => "---").join("|")}|`,
      );
      for (const row of s.table.rows)
        out.push(`| ${row.map((c) => esc(cellText(c))).join(" | ")} |`);
      if (s.table.rows.length === 0) out.push(`| ${s.table.head.map(() => "").join(" | ")} |`);
      out.push("");
    }
  }
  return out.join("\n");
}

const html = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Standalone, print-friendly HTML document. */
export function toHtml(r: Report): string {
  const body = r.sections
    .map((s) => {
      const parts = [`<h2>${html(s.heading)}</h2>`];
      for (const t of s.text ?? []) parts.push(`<p>${html(t)}</p>`);
      if (s.facts)
        parts.push(
          `<table class="facts">${s.facts.map(([k, v]) => `<tr><th>${html(k)}</th><td>${html(v)}</td></tr>`).join("")}</table>`,
        );
      if (s.table)
        parts.push(
          `<table><thead><tr>${s.table.head.map((h) => `<th>${html(h)}</th>`).join("")}</tr></thead><tbody>${
            s.table.rows.length
              ? s.table.rows
                  .map(
                    (row) => `<tr>${row.map((c) => `<td>${html(cellText(c))}</td>`).join("")}</tr>`,
                  )
                  .join("")
              : `<tr><td colspan="${s.table.head.length}">None</td></tr>`
          }</tbody></table>`,
        );
      return parts.join("\n");
    })
    .join("\n");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${html(r.title)}</title>
<style>
body{font:13px/1.45 system-ui,sans-serif;color:#111;margin:32px;max-width:1100px}
h1{font-size:22px;margin:0}h2{font-size:15px;margin:24px 0 8px;border-bottom:1px solid #ccc;padding-bottom:4px}
.meta{color:#555;font-size:12px;margin:4px 0 16px}table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top;font-size:12px}th{background:#f2f2f2}
table.facts{width:auto}table.facts th{width:280px}
@media print{body{margin:12mm}h2{break-after:avoid}tr{break-inside:avoid}}
</style></head><body>
<h1>${html(r.title)}</h1>
<div class="meta">${html(r.subtitle)}<br>Generated ${html(r.generatedAt)}${r.generatedBy ? ` by ${html(r.generatedBy)}` : ""} · References: ${html(r.references.join("; "))}</div>
${body}
</body></html>`;
}

/** CSV of every table in the report, separated by a blank line and the table name. */
export function toCsv(r: Report): string {
  const q = (c: Cell) => {
    const s = cellText(c);
    // Neutralise spreadsheet formula injection from upstream text.
    const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
    return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  const tables = r.sections.flatMap((s) => (s.table ? [s.table] : []));
  return tables
    .map((t) =>
      [
        tables.length > 1 ? `# ${t.name}` : null,
        t.head.map(q).join(","),
        ...t.rows.map((row) => row.map(q).join(",")),
      ]
        .filter((l) => l !== null)
        .join("\r\n"),
    )
    .join("\r\n\r\n");
}

export const toJson = (r: Report) => JSON.stringify(r, null, 2);

// ---------------------------------------------------------------- VEX

type VexState = "affected" | "not_affected" | "fixed" | "under_investigation";

/** VEX state of a finding from its workflow status. */
export function vexState(status: string): VexState {
  const s = status.toLowerCase();
  if (s.includes("not affected") || s.includes("false positive")) return "not_affected";
  if (s.includes("fixed") || s.includes("resolved") || s.includes("closed")) return "fixed";
  if (s.includes("triage") || s.includes("investigat")) return "under_investigation";
  return "affected";
}

const CDX_STATE: Record<VexState, string> = {
  affected: "exploitable",
  not_affected: "not_affected",
  fixed: "resolved",
  under_investigation: "in_triage",
};

const CSAF_STATUS: Record<VexState, string> = {
  affected: "known_affected",
  not_affected: "known_not_affected",
  fixed: "fixed",
  under_investigation: "under_investigation",
};

const versionIdOf = (products: readonly ProductRef[]) => (f: Pick<Finding, "product">) => {
  const p = products.find((x) => x.id === f.product);
  return `${f.product}@${p?.firmware || "unknown"}`;
};

export type VexPublisher = { name: string; namespace: string };

/** CSAF 2.0 VEX document (profile "csaf_vex"), one vulnerability entry per CVE. */
export function toCsafVex(
  findings: readonly Finding[],
  publisher: VexPublisher,
  now = new Date(),
  products: readonly ProductRef[] = [],
) {
  const productVersionId = versionIdOf(products);
  const productName = namer(products);
  const date = now.toISOString();
  const byCve = new Map<string, Finding[]>();
  for (const f of findings) byCve.set(f.cve, [...(byCve.get(f.cve) ?? []), f]);
  const productIds = [...new Set(findings.map(productVersionId))];
  return {
    document: {
      category: "csaf_vex",
      csaf_version: "2.0",
      title: "vSOC vulnerability exploitability exchange",
      lang: "en",
      publisher: { category: "vendor", name: publisher.name, namespace: publisher.namespace },
      tracking: {
        id: `VSOC-VEX-${date.slice(0, 10)}`,
        status: "draft",
        version: "1",
        initial_release_date: date,
        current_release_date: date,
        revision_history: [{ number: "1", date, summary: "Generated by vSOC" }],
        generator: { engine: { name: "vSOC" }, date },
      },
      distribution: { tlp: { label: "AMBER" } },
    },
    product_tree: {
      full_product_names: productIds.map((id) => {
        const [pid, fw] = id.split("@");
        return { product_id: id, name: `${productName(pid!)} ${fw}` };
      }),
    },
    vulnerabilities: [...byCve.entries()].map(([cve, list]) => {
      const status: Record<string, string[]> = {};
      for (const f of list) {
        const k = CSAF_STATUS[vexState(f.status)];
        status[k] = [...new Set([...(status[k] ?? []), productVersionId(f)])];
      }
      const affected = list.filter((f) => vexState(f.status) === "affected");
      const notAffected = list.filter((f) => vexState(f.status) === "not_affected");
      return {
        cve,
        product_status: status,
        ...(affected.length
          ? {
              remediations: affected.map((f) => ({
                category: "vendor_fix",
                details: `Update ${f.component} from ${f.version} to ${f.fix}.`,
                product_ids: [productVersionId(f)],
              })),
            }
          : {}),
        ...(notAffected.length
          ? {
              threats: notAffected.map((f) => ({
                category: "impact",
                details: `${f.component} ${f.version} is present but assessed as not affected by the product security team.`,
                product_ids: [productVersionId(f)],
              })),
            }
          : {}),
      };
    }),
  };
}

/** CycloneDX 1.6 VEX: affected components plus one vulnerability entry per CVE and product. */
export function toCycloneDxVex(
  findings: readonly Finding[],
  now = new Date(),
  serial = crypto.randomUUID(),
  products: readonly ProductRef[] = [],
) {
  const productVersionId = versionIdOf(products);
  const ref = (f: Finding) => `${productVersionId(f)}/${f.component}@${f.version}`;
  const components = [...new Map(findings.map((f) => [ref(f), f])).entries()].map(([r, f]) => ({
    type: "library",
    "bom-ref": r,
    name: f.component,
    version: f.version,
  }));
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${serial}`,
    version: 1,
    metadata: {
      timestamp: now.toISOString(),
      tools: { components: [{ type: "application", name: "vSOC" }] },
    },
    components,
    vulnerabilities: findings.map((f) => {
      const state = vexState(f.status);
      return {
        "bom-ref": `${f.cve}/${ref(f)}`,
        id: f.cve,
        source: { name: "NVD", url: `https://nvd.nist.gov/vuln/detail/${f.cve}` },
        ratings: [
          {
            source: { name: "NVD" },
            score: f.cvss,
            method: "CVSSv31",
            severity:
              f.cvss >= 9 ? "critical" : f.cvss >= 7 ? "high" : f.cvss >= 4 ? "medium" : "low",
          },
        ],
        analysis: {
          state: CDX_STATE[state],
          ...(state === "affected" ? { response: ["update"], detail: `Fixed in ${f.fix}.` } : {}),
        },
        affects: [{ ref: ref(f) }],
      };
    }),
  };
}
