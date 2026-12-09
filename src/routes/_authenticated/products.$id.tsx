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
        content: `Risk, SBOM, attack path and findings for ${loaderData?.name ?? "this product"}.`,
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
  const { findings } = useFindings();
  const sboms = useQuery(sbomListQuery(p.id));
  const latest = sboms.data?.[0];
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
        eyebrow={`${p.type} · firmware ${p.firmware}`}
        title={p.name}
        right={<IntelStatus />}
      />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Risk" value={p.risk} tone={p.risk > 75 ? "critical" : "primary"} />
        <Stat
          label="Components"
          value={latest ? latest.component_count : p.components}
          hint={latest ? `SBOM ${latest.release}` : "sample data, no SBOM yet"}
          tone="intel"
        />
        <Stat
          label="Open findings"
          value={latest ? fs.length : p.open}
          hint={latest ? "matched from the SBOM" : "sample data, no SBOM yet"}
          tone="critical"
        />
        <Stat label="CRA readiness" value={`${p.cra}%`} tone="ok" />
      </div>
      <Panel
        title="Attack path · how an attacker reaches this product"
        className="mt-4"
        action={
          <div className="flex gap-3 text-xs">
            <Link
              to="/attack-trees"
              search={{ product: p.id }}
              className="text-primary hover:underline"
            >
              Attack trees →
            </Link>
            <Link to="/vehicle-logs" className="text-primary hover:underline">
              Vehicle logs & IDS →
            </Link>
          </div>
        }
      >
        <AttackPath />
      </Panel>
      <div className="mt-4">
        <Panel title={latest ? `Findings · from SBOM ${latest.release}` : "Findings · sample data"}>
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
        </Panel>
      </div>
      <div className="mt-4">
        <SbomPanel productId={p.id} firmware={p.firmware} canEdit={canEditSbom(user)} />
      </div>
    </>
  );
}

function AttackPath() {
  const steps = [
    ["Internet / cellular", "entry"],
    ["Telematics API", "exposed svc"],
    ["log4j-core 2.14", "CVE-2021-44228"],
    ["App processor", "code exec"],
    ["CAN gateway", "lateral"],
    ["Vehicle bus", "impact"],
  ];
  return (
    <div className="flex flex-wrap items-center gap-2">
      {steps.map(([a, b], i) => (
        <div key={a} className="flex items-center gap-2">
          <div
            className={
              "rounded border px-3 py-2 " +
              (i === 2 ? "border-critical/60 bg-critical/10" : "border-intel/30 bg-intel/5")
            }
          >
            <div className="text-sm">{a}</div>
            <div className="font-mono text-[10px] text-muted-foreground">{b}</div>
          </div>
          {i < steps.length - 1 && <span className="text-intel">→</span>}
        </div>
      ))}
    </div>
  );
}
