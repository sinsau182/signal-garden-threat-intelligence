import { createFileRoute, Link, notFound, useRouteContext } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { canEditSbom } from "@/lib/auth/roles";
import { SbomPanel, sbomListQuery } from "@/components/vsoc/SbomPanel";
import { band, products, riskScore } from "@/lib/data";
import { useFindings } from "@/hooks/use-findings";
import { IntelStatus } from "@/components/vsoc/IntelStatus";
import { DataTable, PageHeader, Panel, SevBadge, Stat, Tag } from "@/components/vsoc/ui";

export const Route = createFileRoute("/_authenticated/products/$id")({
  loader: ({ params }) => {
    const p = products.find((x) => x.id === params.id);
    if (!p) throw notFound();
    return p;
  },
  head: ({ loaderData }) => ({
    meta: [
      { title: `${loaderData?.name ?? "Product"} — vSOC` },
      {
        name: "description",
        content: `Risk, SBOM and findings for ${loaderData?.name ?? "this product"}.`,
      },
      { property: "og:title", content: `${loaderData?.name ?? "Product"} — vSOC` },
      { property: "og:description", content: "Per-product security posture." },
    ],
  }),
  component: Product,
});

function Product() {
  const p = Route.useLoaderData();
  const { user } = useRouteContext({ from: "/_authenticated" });
  const { findings, isLoading } = useFindings();
  const sboms = useQuery(sbomListQuery(p.id));
  const latest = sboms.data?.[0];
  const loading = isLoading || sboms.isLoading;
  const fs = findings
    .filter((f) => f.product === p.id)
    .map((f) => ({ ...f, score: riskScore(f) }))
    .sort((a, b) => b.score - a.score);
  return (
    <>
      <Link to="/products" className="text-xs text-muted-foreground hover:text-primary">
        ← Products & SBOM management
      </Link>
      <PageHeader
        eyebrow={latest ? `${p.type} · SBOM ${latest.release}` : `${p.type} · no SBOM yet`}
        title={p.name}
        right={<IntelStatus />}
      />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat
          label="Risk"
          value={latest ? (fs[0]?.score ?? 0) : "—"}
          hint={latest ? "highest finding score" : "no SBOM yet"}
          tone={(fs[0]?.score ?? 0) > 75 ? "critical" : "primary"}
        />
        <Stat
          label="Components"
          value={latest ? latest.component_count : "—"}
          hint={latest ? `SBOM ${latest.release}` : "no SBOM yet"}
          tone="intel"
        />
        <Stat
          label="Open findings"
          value={latest ? fs.length : "—"}
          hint={latest ? "matched from the SBOM" : "no SBOM yet"}
          tone="critical"
        />
        <Stat
          label="Known exploited"
          value={latest ? fs.filter((f) => f.kev).length : "—"}
          hint={latest ? "on the CISA KEV list" : "no SBOM yet"}
          tone="critical"
        />
      </div>
      <div className="mt-4">
        <Panel title={latest ? `Findings · from SBOM ${latest.release}` : "Findings"}>
          {loading ? (
            <p className="text-sm text-muted-foreground">Loading findings…</p>
          ) : !latest ? (
            <p className="text-sm text-muted-foreground">
              No SBOM uploaded for this product yet, so there is nothing to match. Upload one below:
              each component is checked against OSV.dev and scored with NVD, EPSS and KEV.
            </p>
          ) : fs.length === 0 ? (
            <p className="text-sm text-ok">
              No known vulnerabilities in the components of SBOM {latest.release}.
            </p>
          ) : (
            <DataTable head={["Score", "CVE", "Component", "Fix", "Status"]}>
              {fs.map((f) => (
                <tr key={`${f.cve}|${f.component}|${f.version}`}>
                  <td>
                    <SevBadge sev={band(f.score)}>{f.score}</SevBadge>
                  </td>
                  <td className="font-mono text-xs text-primary">{f.cve}</td>
                  <td className="font-mono text-xs">
                    {f.component}@{f.version}
                  </td>
                  <td className="font-mono text-xs text-ok">{f.fix}</td>
                  <td className="text-xs text-muted-foreground">{f.status}</td>
                </tr>
              ))}
            </DataTable>
          )}
        </Panel>
      </div>
      <div className="mt-4">
        <SbomPanel productId={p.id} firmware={p.firmware} canEdit={canEditSbom(user)} />
      </div>
    </>
  );
}
