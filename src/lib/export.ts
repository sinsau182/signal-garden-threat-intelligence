/**
 * Export and import helpers that run in the browser (called from event handlers only, so
 * importing this module during SSR is safe): downloads in every report format, Excel workbooks and
 * spreadsheet reading. Heavy libraries (SheetJS, jsPDF) load on first use only.
 */
import {
  toCsv,
  toHtml,
  toJson,
  toMarkdown,
  type Cell,
  type Report,
  type ReportTable,
} from "@/lib/reports";

export const REPORT_FORMATS = [
  { id: "pdf", label: "PDF" },
  { id: "xlsx", label: "Excel" },
  { id: "csv", label: "CSV" },
  { id: "html", label: "HTML" },
  { id: "md", label: "Markdown" },
  { id: "json", label: "JSON" },
] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number]["id"];

export function download(name: string, data: BlobPart, type: string) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const fileStamp = (d = new Date()) => d.toISOString().slice(0, 16).replace(/[:T]/g, "-");
const base = (r: Report) => `vsoc-${r.id}-${fileStamp(new Date(r.generatedAt))}`;

/** Excel sheet names: at most 31 characters, no []:*?/\ and unique. */
function sheetName(name: string, used: Set<string>) {
  let n = name.replace(/[[\]:*?/\\]/g, " ").slice(0, 31) || "Sheet";
  for (let i = 2; used.has(n); i++) n = `${name.slice(0, 28)} ${i}`;
  used.add(n);
  return n;
}

/** Spreadsheet cells that start like a formula are prefixed, so upstream text never runs. */
const safeCell = (c: Cell) => (typeof c === "string" && /^[=+\-@]/.test(c) ? `'${c}` : c);

/** Workbook with one sheet per table (plus an overview sheet for report facts). */
export async function writeWorkbook(
  filename: string,
  sheets: readonly (ReportTable | { name: string; rows: Record<string, Cell>[] })[],
) {
  const XLSX = await import("xlsx");
  const wb = XLSX.utils.book_new();
  const used = new Set<string>();
  for (const s of sheets) {
    const ws =
      "head" in s
        ? XLSX.utils.aoa_to_sheet([s.head, ...s.rows.map((r) => r.map(safeCell))])
        : XLSX.utils.json_to_sheet(
            s.rows.map((r) =>
              Object.fromEntries(Object.entries(r).map(([k, v]) => [k, safeCell(v)])),
            ),
          );
    const head = "head" in s ? s.head : Object.keys(s.rows[0] ?? {});
    const rows = "head" in s ? s.rows : s.rows.map((r) => Object.values(r));
    ws["!cols"] = head.map((h, i) => ({
      wch: Math.min(
        60,
        Math.max(h.length, ...rows.slice(0, 200).map((r) => String(r[i] ?? "").length)) + 2,
      ),
    }));
    if (head.length)
      ws["!autofilter"] = {
        ref: XLSX.utils.encode_range({
          s: { r: 0, c: 0 },
          e: { r: rows.length, c: head.length - 1 },
        }),
      };
    XLSX.utils.book_append_sheet(wb, ws, sheetName(s.name, used));
  }
  XLSX.writeFile(wb, filename, { compression: true });
}

async function reportPdf(r: Report) {
  const [{ jsPDF }, { autoTable }] = await Promise.all([
    import("jspdf"),
    import("jspdf-autotable"),
  ]);
  const doc = new jsPDF({ orientation: "landscape", unit: "pt", format: "a4" });
  const margin = 36;
  const width = doc.internal.pageSize.getWidth() - margin * 2;
  let y = margin;
  const ensure = (h: number) => {
    if (y + h > doc.internal.pageSize.getHeight() - margin) {
      doc.addPage();
      y = margin;
    }
  };
  doc
    .setFont("helvetica", "bold")
    .setFontSize(16)
    .text(r.title, margin, y + 12);
  y += 28;
  doc.setFont("helvetica", "normal").setFontSize(9).setTextColor(90);
  for (const line of doc.splitTextToSize(
    `${r.subtitle}\nGenerated ${r.generatedAt}${r.generatedBy ? ` by ${r.generatedBy}` : ""}\nReferences: ${r.references.join("; ")}`,
    width,
  ) as string[]) {
    doc.text(line, margin, y);
    y += 12;
  }
  doc.setTextColor(0);
  for (const s of r.sections) {
    ensure(40);
    y += 10;
    doc.setFont("helvetica", "bold").setFontSize(12).text(s.heading, margin, y);
    y += 14;
    doc.setFont("helvetica", "normal").setFontSize(9);
    for (const t of s.text ?? [])
      for (const line of doc.splitTextToSize(t, width) as string[]) {
        ensure(12);
        doc.text(line, margin, y);
        y += 12;
      }
    const tables: { head: string[]; rows: Cell[][] }[] = [];
    if (s.facts) tables.push({ head: ["", ""], rows: s.facts });
    if (s.table) tables.push(s.table);
    for (const t of tables) {
      autoTable(doc, {
        startY: y + 4,
        margin: { left: margin, right: margin },
        head: t.head.some(Boolean) ? [t.head] : [],
        body: t.rows.length
          ? t.rows.map((row) =>
              row.map((c) =>
                c === null ? "" : typeof c === "boolean" ? (c ? "yes" : "no") : String(c),
              ),
            )
          : [["None"]],
        styles: { fontSize: 7.5, cellPadding: 3, overflow: "linebreak" },
        headStyles: { fillColor: [40, 40, 40] },
        theme: "grid",
      });
      y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 8;
    }
  }
  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i++) {
    doc.setPage(i).setFontSize(8).setTextColor(120);
    doc.text(`${r.title} · page ${i} of ${pages}`, margin, doc.internal.pageSize.getHeight() - 16);
  }
  doc.save(`${base(r)}.pdf`);
}

/** Download a report in one format. */
export async function exportReport(r: Report, format: ReportFormat) {
  switch (format) {
    case "pdf":
      return reportPdf(r);
    case "xlsx": {
      const facts = r.sections.flatMap((s) =>
        (s.facts ?? []).map(([k, v]) => [s.heading, k, v] as Cell[]),
      );
      const overview: ReportTable = {
        name: "Overview",
        head: ["Section", "Item", "Value"],
        rows: [
          ["Report", "Title", r.title],
          ["Report", "Generated", r.generatedAt],
          ["Report", "Generated by", r.generatedBy ?? ""],
          ["Report", "References", r.references.join("; ")],
          ...facts,
          ...r.sections.flatMap((s) => (s.text ?? []).map((t) => [s.heading, "", t] as Cell[])),
        ],
      };
      return writeWorkbook(`${base(r)}.xlsx`, [
        overview,
        ...r.sections.flatMap((s) => (s.table ? [s.table] : [])),
      ]);
    }
    case "csv":
      return download(`${base(r)}.csv`, "﻿" + toCsv(r), "text/csv;charset=utf-8");
    case "html":
      return download(`${base(r)}.html`, toHtml(r), "text/html;charset=utf-8");
    case "md":
      return download(`${base(r)}.md`, toMarkdown(r), "text/markdown;charset=utf-8");
    case "json":
      return download(`${base(r)}.json`, toJson(r), "application/json");
  }
}

export const downloadJson = (name: string, data: unknown) =>
  download(name, JSON.stringify(data, null, 2), "application/json");

/** First sheet of an Excel/ODS/CSV file as objects keyed by the header row. */
export async function readSpreadsheet(file: File): Promise<Record<string, unknown>[]> {
  const XLSX = await import("xlsx");
  const wb = XLSX.read(await file.arrayBuffer(), { type: "array", cellDates: true, dense: true });
  const first = wb.SheetNames[0];
  if (!first) throw new Error("The workbook has no sheets");
  return XLSX.utils.sheet_to_json<Record<string, unknown>>(wb.Sheets[first]!, {
    defval: "",
    raw: false,
  });
}

export const isSpreadsheet = (name: string) => /\.(xlsx|xls|ods|csv)$/i.test(name);
