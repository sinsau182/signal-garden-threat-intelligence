/**
 * Compliance helpers: merge stored assessments over the catalog defaults, summarise by
 * standard, and map requirements to and from spreadsheet rows. Pure and client-safe.
 */
import {
  REQUIREMENTS,
  STANDARDS,
  STATUSES,
  STATUS_LABEL,
  type Requirement,
  type ReqStatus,
  type StandardId,
} from "@/lib/compliance/requirements";

export * from "@/lib/compliance/requirements";

/** A stored override of one requirement's default status. */
export type Assessment = {
  requirement_id: string;
  status: ReqStatus;
  note: string | null;
  updated_by: string;
  updated_at: string;
};

export type AssessedRequirement = Requirement & {
  /** Where the status comes from: the catalog default or a stored assessment. */
  source: "default" | "assessed";
  note: string | null;
  updatedAt: string | null;
};

export function applyAssessments(
  reqs: readonly Requirement[],
  assessments: readonly Assessment[],
): AssessedRequirement[] {
  const byId = new Map(assessments.map((a) => [a.requirement_id, a]));
  return reqs.map((r) => {
    const a = byId.get(r.id);
    return a
      ? { ...r, status: a.status, source: "assessed", note: a.note, updatedAt: a.updated_at }
      : { ...r, source: "default", note: null, updatedAt: null };
  });
}

export type StatusCounts = Record<ReqStatus, number> & {
  total: number;
  /** Met share of the relevant requirements (total minus not-relevant), 0-100. */
  coverage: number;
};

export function countStatuses(reqs: readonly Pick<Requirement, "status">[]): StatusCounts {
  const c = { met: 0, "not-met": 0, open: 0, "not-relevant": 0 };
  for (const r of reqs) c[r.status]++;
  const relevant = reqs.length - c["not-relevant"];
  return {
    ...c,
    total: reqs.length,
    coverage: relevant === 0 ? 100 : Math.round((c.met / relevant) * 100),
  };
}

export type StandardSummary = (typeof STANDARDS)[number] & StatusCounts & { sbom: StatusCounts };

/** Counts per standard, overall and for the SBOM-related subset. */
export function summarise(reqs: readonly Requirement[]): {
  standards: StandardSummary[];
  overall: StatusCounts;
  sbom: StatusCounts;
} {
  return {
    standards: STANDARDS.map((s) => {
      const list = reqs.filter((r) => r.standard === s.id);
      return { ...s, ...countStatuses(list), sbom: countStatuses(list.filter((r) => r.sbom)) };
    }),
    overall: countStatuses(reqs),
    sbom: countStatuses(reqs.filter((r) => r.sbom)),
  };
}

export const standardName = (id: StandardId) => STANDARDS.find((s) => s.id === id)?.short ?? id;

// ---------------------------------------------------------------- spreadsheet round-trip

/** Columns of the compliance workbook. `ID` and `Status` are what an import reads back. */
export const SHEET_COLUMNS = [
  "ID",
  "Standard",
  "Clause",
  "Requirement",
  "SBOM related",
  "Status",
  "Assessed",
  "Evidence",
  "Rationale",
  "Note",
] as const;

export function toSheetRows(reqs: readonly AssessedRequirement[]) {
  return reqs.map((r) => ({
    ID: r.id,
    Standard: standardName(r.standard),
    Clause: r.ref,
    Requirement: r.title,
    "SBOM related": r.sbom ? "yes" : "no",
    Status: STATUS_LABEL[r.status],
    Assessed: r.source === "assessed" ? "yes" : "default",
    Evidence: r.evidence ?? "",
    Rationale: r.rationale,
    Note: r.note ?? "",
  }));
}

/** Accepts the status code or its label, in any case: "not-met", "Not met", "OPEN (in development)". */
export function parseStatus(v: unknown): ReqStatus | null {
  if (typeof v !== "string") return null;
  const s = v.trim().toLowerCase();
  for (const st of STATUSES) if (s === st || s === STATUS_LABEL[st].toLowerCase()) return st;
  const loose = s.replace(/[\s_]+/g, "-").replace(/-\(.*$/, "");
  return (STATUSES as readonly string[]).includes(loose) ? (loose as ReqStatus) : null;
}

export type ImportRow = { requirementId: string; status: ReqStatus; note: string | null };

/**
 * Read status changes from spreadsheet rows (exported earlier and edited). Rows are matched
 * by `ID`; unknown ids and unreadable statuses are reported, not silently dropped.
 */
export function fromSheetRows(
  rows: readonly Record<string, unknown>[],
  catalog: readonly Requirement[] = REQUIREMENTS,
): { changes: ImportRow[]; errors: string[] } {
  const ids = new Set(catalog.map((r) => r.id));
  const changes: ImportRow[] = [];
  const errors: string[] = [];
  rows.forEach((row, i) => {
    const line = i + 2; // header is row 1
    const id = String(row["ID"] ?? "").trim();
    if (!id) return;
    if (!ids.has(id)) {
      errors.push(`Row ${line}: unknown requirement id "${id}"`);
      return;
    }
    const status = parseStatus(row["Status"]);
    if (!status) {
      errors.push(`Row ${line} (${id}): unreadable status "${String(row["Status"] ?? "")}"`);
      return;
    }
    const note = String(row["Note"] ?? "").trim();
    changes.push({ requirementId: id, status, note: note ? note.slice(0, 2000) : null });
  });
  return { changes, errors };
}
