import { useMemo, useState } from "react";
import { queryOptions, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Download } from "lucide-react";
import { useProducts } from "@/hooks/use-products";
import { topology } from "@/lib/topology";
import { REQUIREMENTS, STANDARDS, standardName, type StandardId } from "@/lib/compliance";
import {
  AUTO_CHECKS,
  AUTO_STATUS_LABEL,
  assessRequirement,
  scoreResults,
  type AutoResult,
  type AutoStatus,
  type ProductEvidence,
} from "@/lib/compliance/auto";
import { getComplianceEvidence } from "@/lib/compliance.functions";
import { useFindings } from "@/hooks/use-findings";
import { fileStamp, writeWorkbook } from "@/lib/export";
import { Bar, DataTable, Panel, Tag } from "@/components/vsoc/ui";
import { Button } from "@/components/ui/button";

const complianceEvidenceQuery = queryOptions({
  queryKey: ["compliance", "evidence"],
  queryFn: () => getComplianceEvidence(),
  staleTime: 60_000,
});

const TONE: Record<AutoStatus, "ok" | "critical" | "high" | "muted"> = {
  met: "ok",
  partial: "high",
  "not-met": "critical",
  "n/a": "muted",
};

const AUTO_REQS = REQUIREMENTS.filter((r) => AUTO_CHECKS[r.id]);

/** Requirements the platform rates itself, per product, from live data (FR-CM-02). */
export function ProductCompliance() {
  const evidence = useQuery(complianceEvidenceQuery);
  const { findings, isLoading } = useFindings();
  const { products } = useProducts();
  const [standard, setStandard] = useState<StandardId | "">("");
  const [inScopeOnly, setInScopeOnly] = useState(true);

  const grid = useMemo(() => {
    if (!evidence.data) return null;
    const now = Date.now();
    return products.map((p) => {
      const sbom = evidence.data.sboms.find((s) => s.product_id === p.id);
      const e: ProductEvidence = {
        productId: p.id,
        regulations: topology.products.find((x) => x.id === p.id)?.regulations ?? [],
        sbom: sbom
          ? {
              release: sbom.release,
              issues: sbom.issues,
              matchStatus: sbom.match_status,
              matchedAt: sbom.matched_at,
            }
          : null,
        findings: findings.filter((f) => f.product === p.id),
        feeds: evidence.data.feeds,
      };
      const results = new Map<string, AutoResult>(
        AUTO_REQS.map((r) => [r.id, assessRequirement(r, e, now)!]),
      );
      return { product: p, evidence: e, results, score: scoreResults([...results.values()]) };
    });
  }, [evidence.data, findings, products]);

  if (evidence.isLoading || isLoading)
    return (
      <Panel title="Per product · checked automatically">
        <p className="text-sm text-muted-foreground">Collecting evidence…</p>
      </Panel>
    );
  if (evidence.isError || !grid)
    return (
      <Panel title="Per product · checked automatically">
        <p className="text-sm text-critical">Could not load the evidence.</p>
      </Panel>
    );

  const rows = AUTO_REQS.filter(
    (r) =>
      (!standard || r.standard === standard) &&
      (!inScopeOnly || grid.some((g) => g.results.get(r.id)!.status !== "n/a")),
  );

  const exportMatrix = () =>
    void writeWorkbook(`vsoc-compliance-per-product-${fileStamp()}.xlsx`, [
      {
        name: "Per product",
        rows: AUTO_REQS.map((r) => ({
          Requirement: r.id,
          Standard: standardName(r.standard),
          Clause: r.ref,
          Title: r.title,
          Evidence: AUTO_CHECKS[r.id]!.evidence,
          ...Object.fromEntries(
            grid.flatMap((g) => {
              const res = g.results.get(r.id)!;
              return [
                [g.product.name, AUTO_STATUS_LABEL[res.status]],
                [`${g.product.name} · reason`, res.reason],
              ];
            }),
          ),
        })),
      },
    ]);

  return (
    <Panel
      title="Per product · checked automatically"
      action={
        <Button size="sm" variant="outline" onClick={exportMatrix}>
          <Download className="mr-1 h-3.5 w-3.5" /> Export
        </Button>
      }
    >
      <p className="mb-3 text-xs text-muted-foreground">
        {AUTO_REQS.length} requirements are rated from live data: each product's latest SBOM, its
        findings and the vulnerability feed runs. A standard is in scope when it is listed for the
        product in config/vehicle-topology.json. The other requirements are assessed manually below.
      </p>

      <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
        {grid.map((g) => (
          <Link
            key={g.product.id}
            to="/products/$id"
            params={{ id: g.product.id }}
            className="rounded border p-3 transition-colors hover:border-primary/60"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="text-sm font-medium">{g.product.name}</div>
              {g.evidence.sbom ? (
                <Tag tone="intel">SBOM {g.evidence.sbom.release}</Tag>
              ) : (
                <Tag tone="critical">no SBOM</Tag>
              )}
            </div>
            <div className="mt-2 font-display text-2xl">
              {g.score.score === null ? "—" : `${g.score.score}%`}
            </div>
            <Bar value={g.score.score ?? 0} tone={(g.score.score ?? 0) >= 80 ? "ok" : "critical"} />
            <div className="mt-2 space-x-1 text-xs">
              <Tag tone="ok">{g.score.met} met</Tag>
              {g.score.partial > 0 && <Tag tone="high">{g.score.partial} partial</Tag>}
              <Tag tone="critical">{g.score["not-met"]} not met</Tag>
            </div>
            <div className="mt-2 text-[11px] text-muted-foreground">
              In scope:{" "}
              {g.evidence.regulations.length
                ? g.evidence.regulations.map((s) => standardName(s)).join(", ")
                : "none configured"}
            </div>
          </Link>
        ))}
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-3 text-xs">
        <select
          value={standard}
          onChange={(e) => setStandard(e.target.value as StandardId | "")}
          className="h-8 rounded border bg-background px-2"
          aria-label="Standard"
        >
          <option value="">All standards</option>
          {STANDARDS.map((s) => (
            <option key={s.id} value={s.id}>
              {s.short}
            </option>
          ))}
        </select>
        <label className="flex items-center gap-1">
          <input
            type="checkbox"
            checked={inScopeOnly}
            onChange={(e) => setInScopeOnly(e.target.checked)}
          />
          Only standards in scope for a product
        </label>
        <span className="text-muted-foreground">Hover a cell for the reason.</span>
      </div>

      <div className="mt-2 max-h-[32rem] overflow-auto">
        {rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No automatically checked requirement is in scope for any product.
          </p>
        ) : (
          <DataTable head={["Requirement", "Evidence", ...grid.map((g) => g.product.name)]}>
            {rows.map((r) => (
              <tr key={r.id}>
                <td className="max-w-sm text-xs">
                  <span className="font-mono text-muted-foreground">
                    {standardName(r.standard)} {r.ref}
                  </span>{" "}
                  {r.title}
                </td>
                <td className="text-xs text-muted-foreground">{AUTO_CHECKS[r.id]!.evidence}</td>
                {grid.map((g) => {
                  const res = g.results.get(r.id)!;
                  return (
                    <td key={g.product.id} title={res.reason}>
                      <Tag tone={TONE[res.status]}>{AUTO_STATUS_LABEL[res.status]}</Tag>
                    </td>
                  );
                })}
              </tr>
            ))}
          </DataTable>
        )}
      </div>
    </Panel>
  );
}
