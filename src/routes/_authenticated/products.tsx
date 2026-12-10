import { createFileRoute, Link, Outlet, useMatchRoute } from "@tanstack/react-router";
import { products, riskScore } from "@/lib/data";
import { productStats } from "@/lib/findings";
import { useFindings } from "@/hooks/use-findings";
import { useLatestSboms } from "@/hooks/use-product-sboms";
import { Bar, PageHeader, Tag } from "@/components/vsoc/ui";

export const Route = createFileRoute("/_authenticated/products")({
  head: () => ({
    meta: [
      { title: "Products & SBOM management — vSOC" },
      {
        name: "description",
        content: "Your products, firmware releases, SBOMs and per-product risk.",
      },
      { property: "og:title", content: "Products & SBOM management — vSOC" },
      { property: "og:description", content: "Product portfolio with SBOM and risk posture." },
    ],
  }),
  component: Products,
});

function Products() {
  const m = useMatchRoute();
  const { findings, isLoading } = useFindings();
  const { byProduct, isLoading: sbomsLoading } = useLatestSboms();
  if (m({ to: "/products/$id", fuzzy: true })) return <Outlet />;
  const loading = isLoading || sbomsLoading;
  return (
    <>
      <PageHeader
        eyebrow="Assets"
        title="Products & SBOM management"
        desc="Everything in the vSOC maps back to a product, release and SBOM. Open a product to file SBOMs (CycloneDX, SPDX or spreadsheets) and see matched vulnerabilities."
      />
      <div className="grid gap-4 md:grid-cols-2">
        {products.map((p) => {
          const sbom = byProduct.get(p.id);
          const st = productStats(findings, p.id, riskScore);
          const num = (n: number) => (loading ? "…" : sbom ? n : "—");
          return (
            <Link
              key={p.id}
              to="/products/$id"
              params={{ id: p.id }}
              className="panel block p-5 transition-colors hover:border-primary/60"
            >
              <div className="flex items-start justify-between">
                <div>
                  <div className="label-caps">{p.type}</div>
                  <h3 className="mt-1 text-lg font-semibold">{p.name}</h3>
                </div>
                {sbom ? (
                  <Tag tone="intel">SBOM {sbom.release}</Tag>
                ) : loading ? null : (
                  <Tag>no SBOM</Tag>
                )}
              </div>
              <div className="mt-4 grid grid-cols-3 gap-2 text-center">
                <div>
                  <div className="font-display text-2xl">{num(sbom?.component_count ?? 0)}</div>
                  <div className="label-caps">components</div>
                </div>
                <div>
                  <div className="font-display text-2xl text-high">{num(st.open)}</div>
                  <div className="label-caps">open</div>
                </div>
                <div>
                  <div className="font-display text-2xl text-critical">{num(st.kev)}</div>
                  <div className="label-caps">KEV</div>
                </div>
              </div>
              <div className="mt-4 text-xs">
                {sbom ? (
                  <>
                    Risk {st.risk ?? "none"}
                    <Bar value={st.risk ?? 0} tone={(st.risk ?? 0) > 75 ? "critical" : "primary"} />
                  </>
                ) : (
                  !loading && (
                    <span className="text-muted-foreground">
                      Upload an SBOM to see components, findings and risk.
                    </span>
                  )
                )}
              </div>
            </Link>
          );
        })}
      </div>
    </>
  );
}
