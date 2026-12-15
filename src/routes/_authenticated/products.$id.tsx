import { useState } from "react";
import { createFileRoute, Link, useRouteContext } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { canEditProducts, canEditSbom } from "@/lib/auth/roles";
import { useProducts } from "@/hooks/use-products";
import type { Product as ProductRecord } from "@/lib/products";
import { DeleteProductButton, ProductForm, ReleasesPanel } from "@/components/vsoc/ProductEditor";
import { Button } from "@/components/ui/button";
import { SbomPanel, sbomListQuery } from "@/components/vsoc/SbomPanel";
import { band, riskScore } from "@/lib/data";
import { useFindings } from "@/hooks/use-findings";
import { IntelStatus } from "@/components/vsoc/IntelStatus";
import { DataTable, PageHeader, Panel, SevBadge, Stat, Tag } from "@/components/vsoc/ui";

export const Route = createFileRoute("/_authenticated/products/$id")({
  head: () => ({
    meta: [
      { title: "Product — vSOC" },
      { name: "description", content: "Risk, releases, SBOM and findings for one product." },
      { property: "og:title", content: "Product — vSOC" },
      { property: "og:description", content: "Per-product security posture." },
    ],
  }),
  component: Product,
});

function Product() {
  const { id } = Route.useParams();
  const { products, isLoading, error } = useProducts();
  const p = products.find((x) => x.id === id);
  if (!p)
    return (
      <>
        <Link to="/products" className="text-xs text-muted-foreground hover:text-primary">
          ← Products & SBOM management
        </Link>
        <Panel className="mt-4">
          <p className="py-8 text-center text-sm text-muted-foreground">
            {isLoading
              ? "Loading product…"
              : error
                ? `Could not load products: ${error}`
                : `No product with id ${id}.`}
          </p>
        </Panel>
      </>
    );
  return <ProductPage p={p} />;
}

function ProductPage({ p }: { p: ProductRecord }) {
  const { user } = useRouteContext({ from: "/_authenticated" });
  const [editing, setEditing] = useState(false);
  const canEdit = canEditProducts(user);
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
        desc={[`${p.criticality} importance`, p.description].filter(Boolean).join(" · ")}
        right={
          <div className="flex items-center gap-2">
            {canEdit && (
              <>
                <Button size="sm" variant="outline" onClick={() => setEditing(true)}>
                  Edit
                </Button>
                <DeleteProductButton product={p} />
              </>
            )}
            <IntelStatus />
          </div>
        }
      />
      {editing && <ProductForm product={p} onClose={() => setEditing(false)} />}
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
        <ReleasesPanel
          product={p}
          sbomReleases={new Set((sboms.data ?? []).map((s) => s.release))}
          canEdit={canEdit}
        />
      </div>
      <div className="mt-4">
        <SbomPanel productId={p.id} firmware={p.firmware} canEdit={canEditSbom(user)} />
      </div>
    </>
  );
}
