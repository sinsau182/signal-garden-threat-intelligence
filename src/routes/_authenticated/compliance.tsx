import { createFileRoute, Link, useRouteContext } from "@tanstack/react-router";
import { useMemo, useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Download, FileBarChart, Upload } from "lucide-react";
import * as z from "zod";
import {
  fromSheetRows,
  SHEET_COLUMNS,
  STANDARDS,
  STATUSES,
  STATUS_LABEL,
  standardName,
  summarise,
  toSheetRows,
  type AssessedRequirement,
  type ImportRow,
  type ReqStatus,
  type StatusCounts,
} from "@/lib/compliance";
import { saveAssessments } from "@/lib/compliance.functions";
import { assessmentsQuery, useRequirements } from "@/hooks/use-requirements";
import { canEditCompliance } from "@/lib/auth/roles";
import { fileStamp, readSpreadsheet, writeWorkbook } from "@/lib/export";
import { DataTable, PageHeader, Panel, Stat, Tag } from "@/components/vsoc/ui";
import { ProductCompliance } from "@/components/vsoc/ProductCompliance";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

const search = z.object({
  sbom: z.boolean().optional().catch(undefined),
  standard: z.string().optional().catch(undefined),
});

export const Route = createFileRoute("/_authenticated/compliance")({
  validateSearch: (s) => search.parse(s),
  head: () => ({
    meta: [
      { title: "Compliance — vSOC" },
      {
        name: "description",
        content:
          "EU CRA, UNECE R155/R156, ISO/SAE 21434, IEC 62443-4-1, BSI TR-03183-2 and NTIA requirements with status and evidence.",
      },
      { property: "og:title", content: "Compliance — vSOC" },
      { property: "og:description", content: "Regulatory requirements backed by live evidence." },
    ],
  }),
  component: Compliance,
});

const TONE: Record<ReqStatus, "ok" | "critical" | "intel" | "muted"> = {
  met: "ok",
  "not-met": "critical",
  open: "intel",
  "not-relevant": "muted",
};
const BAR: Record<ReqStatus, string> = {
  met: "bg-ok",
  open: "bg-intel",
  "not-met": "bg-critical",
  "not-relevant": "bg-muted-foreground/30",
};
const ORDER: ReqStatus[] = ["met", "open", "not-met", "not-relevant"];

const timeline = [
  ["Dec 2024", "CRA enters into force", true],
  ["Jun 2026", "Conformity assessment bodies notified", true],
  ["Sep 2026", "Article 14 reporting obligations apply", true],
  ["Dec 2027", "Full CRA application · CE marking required", false],
] as const;

function Compliance() {
  const { user } = useRouteContext({ from: "/_authenticated" });
  const canEdit = canEditCompliance(user);
  const nav = Route.useNavigate();
  const params = Route.useSearch();
  const { reqs, query } = useRequirements();
  const summary = useMemo(() => summarise(reqs), [reqs]);
  const [status, setStatus] = useState<ReqStatus | "">("");
  const [text, setText] = useState("");
  const sbomOnly = params.sbom === true;
  const standard = params.standard ?? "";

  const shown = reqs.filter(
    (r) =>
      (!sbomOnly || r.sbom) &&
      (!standard || r.standard === standard) &&
      (!status || r.status === status) &&
      (!text ||
        `${r.ref} ${r.title} ${r.rationale} ${r.note ?? ""}`
          .toLowerCase()
          .includes(text.toLowerCase())),
  );

  return (
    <>
      <PageHeader
        eyebrow="Regulation"
        title="Compliance"
        desc="Per product: requirements rated automatically from SBOMs, findings and feed runs. Below: every requirement with its manually assessed status and the page holding the evidence."
        right={
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() =>
                void writeWorkbook(`vsoc-compliance-${fileStamp()}.xlsx`, [
                  { name: "Requirements", rows: toSheetRows(reqs) },
                  {
                    name: "Summary",
                    rows: [
                      ...summary.standards.map((s) => countsRow(s.name, s)),
                      countsRow("All standards", summary.overall),
                      countsRow("SBOM-related", summary.sbom),
                    ],
                  },
                ])
              }
            >
              <Download className="mr-1 h-3.5 w-3.5" /> Export Excel
            </Button>
            {canEdit && <ImportButton reqs={reqs} />}
            <Button size="sm" variant="outline" asChild>
              <Link to="/reports">
                <FileBarChart className="mr-1 h-3.5 w-3.5" /> Reports
              </Link>
            </Button>
          </div>
        }
      />
      {query.data?.error && (
        <p className="mb-4 rounded border border-critical/40 bg-critical/10 p-2 text-xs text-critical">
          Stored assessments could not be loaded ({query.data.error}); showing catalog defaults.
        </p>
      )}

      <ProductCompliance />

      <h2 className="mb-3 mt-8 font-display text-lg">All requirements · assessed manually</h2>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <Stat
          label="Requirements"
          value={summary.overall.total}
          tone="intel"
          hint={`${STANDARDS.length} standards`}
        />
        <Stat
          label="Met"
          value={summary.overall.met}
          tone="ok"
          hint={`${summary.overall.coverage}% of relevant`}
        />
        <Stat label="Open (in development)" value={summary.overall.open} tone="intel" />
        <Stat label="Not met" value={summary.overall["not-met"]} tone="critical" />
        <Stat label="Not relevant" value={summary.overall["not-relevant"]} tone="primary" />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Panel title="By standard" className="lg:col-span-2">
          <div className="space-y-3">
            {summary.standards.map((s) => (
              <button
                key={s.id}
                type="button"
                className={cn(
                  "block w-full rounded p-1 text-left text-sm hover:bg-muted/40",
                  standard === s.id && "bg-primary/10",
                )}
                onClick={() =>
                  void nav({
                    search: (p) => ({ ...p, standard: standard === s.id ? undefined : s.id }),
                  })
                }
              >
                <div className="mb-1 flex justify-between gap-2">
                  <span>
                    {s.name} <span className="text-xs text-muted-foreground">{s.ref}</span>
                  </span>
                  <span className="whitespace-nowrap font-mono text-xs">
                    {s.met}/{s.total - s["not-relevant"]} met · {s.coverage}%
                  </span>
                </div>
                <StackedBar counts={s} />
              </button>
            ))}
          </div>
          <Legend />
        </Panel>
        <Panel
          title="SBOM-related requirements"
          action={
            <Link to="/products" className="text-xs text-primary hover:underline">
              Products & SBOM →
            </Link>
          }
        >
          <div className="font-display text-3xl text-primary">{summary.sbom.coverage}%</div>
          <div className="mb-2 text-xs text-muted-foreground">
            of {summary.sbom.total - summary.sbom["not-relevant"]} relevant SBOM requirements met
          </div>
          <StackedBar counts={summary.sbom} />
          <dl className="mt-3 grid grid-cols-2 gap-1 text-sm">
            {ORDER.map((st) => (
              <div key={st} className="contents">
                <dt className="text-muted-foreground">{STATUS_LABEL[st]}</dt>
                <dd className="text-right font-mono">{summary.sbom[st]}</dd>
              </div>
            ))}
          </dl>
          <div className="mt-3 space-y-1 text-xs">
            {summary.standards
              .filter((s) => s.sbom.total > 0)
              .map((s) => (
                <div key={s.id} className="flex justify-between">
                  <span>{s.short}</span>
                  <span className="font-mono">
                    {s.sbom.met}/{s.sbom.total} met
                  </span>
                </div>
              ))}
          </div>
          <Button
            size="sm"
            variant={sbomOnly ? "default" : "outline"}
            className="mt-3 w-full"
            onClick={() =>
              void nav({ search: (p) => ({ ...p, sbom: sbomOnly ? undefined : true }) })
            }
          >
            {sbomOnly ? "Show all requirements" : "Show only SBOM requirements"}
          </Button>
        </Panel>
      </div>

      <Panel
        title={`Requirements · ${shown.length} of ${reqs.length}`}
        className="mt-4"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-8 w-48"
              placeholder="Search clause or text"
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <select
              className="h-8 rounded border bg-background px-2 text-xs"
              value={standard}
              aria-label="Standard"
              onChange={(e) =>
                void nav({ search: (p) => ({ ...p, standard: e.target.value || undefined }) })
              }
            >
              <option value="">All standards</option>
              {STANDARDS.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.short}
                </option>
              ))}
            </select>
            <select
              className="h-8 rounded border bg-background px-2 text-xs"
              value={status}
              aria-label="Status"
              onChange={(e) => setStatus(e.target.value as ReqStatus | "")}
            >
              <option value="">All statuses</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {STATUS_LABEL[s]}
                </option>
              ))}
            </select>
            <label className="flex items-center gap-1 text-xs">
              <input
                type="checkbox"
                checked={sbomOnly}
                onChange={(e) =>
                  void nav({ search: (p) => ({ ...p, sbom: e.target.checked || undefined }) })
                }
              />
              SBOM only
            </label>
          </div>
        }
      >
        <DataTable head={["Standard", "Clause", "Requirement", "Status", "Evidence"]}>
          {shown.map((r) => (
            <RequirementRow key={r.id} r={r} canEdit={canEdit} />
          ))}
        </DataTable>
        {shown.length === 0 && (
          <p className="py-6 text-center text-sm text-muted-foreground">No requirement matches.</p>
        )}
      </Panel>

      <Panel title="CRA timeline" className="mt-4">
        <ol className="grid gap-4 md:grid-cols-4">
          {timeline.map(([d, t, done]) => (
            <li key={d} className="flex gap-2">
              <span
                className={"mt-1 h-3 w-3 shrink-0 rounded-full " + (done ? "bg-ok" : "bg-primary")}
              />
              <div>
                <div className="font-mono text-xs text-muted-foreground">{d}</div>
                <div className="text-sm">{t}</div>
              </div>
            </li>
          ))}
        </ol>
      </Panel>
    </>
  );
}

const countsRow = (name: string, c: StatusCounts) => ({
  Standard: name,
  Requirements: c.total,
  Met: c.met,
  "Not met": c["not-met"],
  "Open (in development)": c.open,
  "Not relevant": c["not-relevant"],
  "Coverage %": c.coverage,
});

function StackedBar({ counts }: { counts: StatusCounts }) {
  return (
    <div className="flex h-2 w-full overflow-hidden rounded bg-muted">
      {ORDER.map((st) =>
        counts[st] > 0 ? (
          <div
            key={st}
            className={BAR[st]}
            style={{ width: `${(counts[st] / counts.total) * 100}%` }}
            title={`${STATUS_LABEL[st]}: ${counts[st]}`}
          />
        ) : null,
      )}
    </div>
  );
}

function Legend() {
  return (
    <div className="mt-4 flex flex-wrap gap-3 text-xs text-muted-foreground">
      {ORDER.map((st) => (
        <span key={st} className="flex items-center gap-1">
          <span className={cn("h-2 w-2 rounded-sm", BAR[st])} /> {STATUS_LABEL[st]}
        </span>
      ))}
      <span className="basis-full">
        Status is judged against this tool: met = implemented or evidenced here; open = planned in
        tool development; not met = relevant but not planned; not relevant = outside the tool's
        scope.
      </span>
    </div>
  );
}

function useSave() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (changes: ImportRow[]) => saveAssessments({ data: { changes } }),
    onSuccess: async (r) => {
      toast.success(`Saved ${r.saved} assessment${r.saved === 1 ? "" : "s"}`);
      await qc.invalidateQueries({ queryKey: assessmentsQuery.queryKey });
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Save failed"),
  });
}

function RequirementRow({ r, canEdit }: { r: AssessedRequirement; canEdit: boolean }) {
  const save = useSave();
  return (
    <tr>
      <td className="whitespace-nowrap text-xs">{standardName(r.standard)}</td>
      <td className="whitespace-nowrap font-mono text-xs">{r.ref}</td>
      <td className="text-sm">
        {r.title} {r.sbom && <Tag tone="intel">SBOM</Tag>}
        <div className="text-xs text-muted-foreground">{r.note ?? r.rationale}</div>
      </td>
      <td className="whitespace-nowrap">
        {canEdit ? (
          <select
            className="h-7 rounded border bg-background px-1 text-xs"
            value={r.status}
            disabled={save.isPending}
            aria-label={`Status of ${r.ref}`}
            onChange={(e) =>
              save.mutate([
                { requirementId: r.id, status: e.target.value as ReqStatus, note: r.note },
              ])
            }
          >
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {STATUS_LABEL[s]}
              </option>
            ))}
          </select>
        ) : (
          <Tag tone={TONE[r.status]}>{STATUS_LABEL[r.status]}</Tag>
        )}
        {r.source === "assessed" && (
          <div className="mt-0.5 text-[10px] text-muted-foreground">assessed</div>
        )}
      </td>
      <td className="whitespace-nowrap text-xs">
        {r.evidence ? (
          <Link to={r.evidence} className="text-primary hover:underline">
            {r.evidence.slice(1)}
          </Link>
        ) : (
          <span className="text-muted-foreground">none</span>
        )}
      </td>
    </tr>
  );
}

function ImportButton({ reqs }: { reqs: readonly AssessedRequirement[] }) {
  const ref = useRef<HTMLInputElement>(null);
  const save = useSave();
  return (
    <>
      <input
        ref={ref}
        type="file"
        accept=".xlsx,.xls,.ods,.csv"
        className="hidden"
        onChange={async (e) => {
          const file = e.target.files?.[0];
          e.target.value = "";
          if (!file) return;
          try {
            const rows = await readSpreadsheet(file);
            if (rows.length > 0 && !("ID" in rows[0]!))
              throw new Error(
                `Expected the columns of an exported sheet: ${SHEET_COLUMNS.join(", ")}`,
              );
            const { changes, errors } = fromSheetRows(rows);
            const current = new Map(reqs.map((r) => [r.id, r]));
            const diff = changes.filter((c) => {
              const r = current.get(c.requirementId)!;
              return r.status !== c.status || (r.note ?? null) !== c.note;
            });
            for (const err of errors.slice(0, 5)) toast.warning(err);
            if (diff.length === 0) {
              toast.info("No status or note changes in that file");
              return;
            }
            save.mutate(diff);
          } catch (err) {
            toast.error(err instanceof Error ? err.message : "Could not read the file");
          }
        }}
      />
      <Button
        size="sm"
        variant="outline"
        disabled={save.isPending}
        onClick={() => ref.current?.click()}
      >
        <Upload className="mr-1 h-3.5 w-3.5" /> {save.isPending ? "Importing…" : "Import Excel"}
      </Button>
    </>
  );
}
