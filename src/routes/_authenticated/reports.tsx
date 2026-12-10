import { createFileRoute, useRouteContext } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import {
  buildReport,
  REPORT_TYPES,
  toCsafVex,
  toCycloneDxVex,
  type ReportTypeId,
} from "@/lib/reports";
import {
  downloadJson,
  exportReport,
  fileStamp,
  REPORT_FORMATS,
  type ReportFormat,
} from "@/lib/export";
import { getFeedStatus } from "@/lib/intel.functions";
import { useFindings } from "@/hooks/use-findings";
import { useLatestSboms } from "@/hooks/use-product-sboms";
import { useRequirements } from "@/hooks/use-requirements";
import { IntelStatus } from "@/components/vsoc/IntelStatus";
import { PageHeader, Panel, Tag } from "@/components/vsoc/ui";
import { Button } from "@/components/ui/button";

export const Route = createFileRoute("/_authenticated/reports")({
  head: () => ({
    meta: [
      { title: "Reports — vSOC" },
      {
        name: "description",
        content:
          "Executive, vulnerability analysis, compliance, R155 monitoring and CRA Art. 14 reports in PDF, Excel, CSV, HTML, Markdown and JSON; VEX in CSAF and CycloneDX.",
      },
      { property: "og:title", content: "Reports — vSOC" },
      { property: "og:description", content: "Export security and compliance reports." },
    ],
  }),
  component: Reports,
});

function Reports() {
  const { user } = useRouteContext({ from: "/_authenticated" });
  const { findings, isLoading } = useFindings();
  const { reqs } = useRequirements();
  const { byProduct } = useLatestSboms();
  const feeds = useQuery({
    queryKey: ["feed-status"],
    queryFn: () => getFeedStatus(),
    staleTime: 5 * 60_000,
  });
  const [busy, setBusy] = useState<string | null>(null);

  const run = async (key: string, fn: () => Promise<void> | void) => {
    setBusy(key);
    try {
      await fn();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Export failed");
    } finally {
      setBusy(null);
    }
  };

  const generate = (type: ReportTypeId, format: ReportFormat) =>
    run(`${type}:${format}`, () =>
      exportReport(
        buildReport(type, {
          findings,
          requirements: reqs,
          sboms: [...byProduct.values()],
          feeds: (feeds.data?.feeds ?? []).map((f) => ({
            id: f.id,
            name: f.name,
            category: f.category,
            cadence: f.cadence,
            status: f.status,
          })),
          generatedBy: user.email ?? user.name,
        }),
        format,
      ),
    );

  return (
    <>
      <PageHeader
        eyebrow="Output"
        title="Reports"
        desc="Evidence for ISO/SAE 21434, UNECE R155/R156 and the EU CRA, generated from live findings, SBOMs and compliance assessments."
        right={<IntelStatus />}
      />
      <div className="grid gap-4 md:grid-cols-2">
        {REPORT_TYPES.map((r) => (
          <Panel key={r.id}>
            <h3 className="font-semibold">{r.title}</h3>
            <p className="mt-1 text-sm text-muted-foreground">{r.desc}</p>
            <div className="mt-2 flex flex-wrap gap-1">
              {r.references.map((ref) => (
                <Tag key={ref} tone="intel">
                  {ref}
                </Tag>
              ))}
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              {REPORT_FORMATS.map((f) => (
                <Button
                  key={f.id}
                  size="sm"
                  variant={f.id === "pdf" ? "default" : "outline"}
                  disabled={isLoading || busy !== null}
                  onClick={() => void generate(r.id, f.id)}
                >
                  {busy === `${r.id}:${f.id}` ? "…" : f.label}
                </Button>
              ))}
            </div>
          </Panel>
        ))}
        <Panel>
          <h3 className="font-semibold">VEX · vulnerability exploitability exchange</h3>
          <p className="mt-1 text-sm text-muted-foreground">
            Affected, not affected, fixed and under-investigation status of every finding per
            product release, for customers and authorities.
          </p>
          <div className="mt-2 flex flex-wrap gap-1">
            {["EU CRA Annex I.II(4)", "IEC 62443-4-1 DM-5", "ISO/SAE 21434 8.6"].map((ref) => (
              <Tag key={ref} tone="intel">
                {ref}
              </Tag>
            ))}
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            <Button
              size="sm"
              disabled={isLoading || busy !== null}
              onClick={() =>
                void run("csaf", () =>
                  downloadJson(
                    `vsoc-csaf-vex-${fileStamp()}.json`,
                    toCsafVex(findings, {
                      name: "vSOC Product Security",
                      namespace: window.location.origin,
                    }),
                  ),
                )
              }
            >
              CSAF 2.0 VEX
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={isLoading || busy !== null}
              onClick={() =>
                void run("cdx", () =>
                  downloadJson(`vsoc-cyclonedx-vex-${fileStamp()}.json`, toCycloneDxVex(findings)),
                )
              }
            >
              CycloneDX 1.6 VEX
            </Button>
          </div>
          <p className="mt-3 text-xs text-muted-foreground">
            Documents are generated as drafts (CSAF tracking status "draft"); review before
            publishing.
          </p>
        </Panel>
      </div>
    </>
  );
}
