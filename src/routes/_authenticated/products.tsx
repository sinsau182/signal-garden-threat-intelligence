import { useState } from "react";
import {
  createFileRoute,
  Link,
  Outlet,
  useMatchRoute,
  useRouteContext,
} from "@tanstack/react-router";
import { riskScore } from "@/lib/data";
import { canEditProducts } from "@/lib/auth/roles";
import { useProducts } from "@/hooks/use-products";
import { ProductForm } from "@/components/vsoc/ProductEditor";
import { Button } from "@/components/ui/button";
import { productStats } from "@/lib/findings";
import { useFindings } from "@/hooks/use-findings";
import { useLatestSboms } from "@/hooks/use-product-sboms";
import { Bar, PageHeader, Panel, Tag } from "@/components/vsoc/ui";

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
  const { user } = useRouteContext({ from: "/_authenticated" });
  const { products, isLoading: productsLoading, error } = useProducts();
  const [adding, setAdding] = useState(false);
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
        right={
          canEditProducts(user) && <Button onClick={() => setAdding(true)}>Add product</Button>
        }
      />
      {adding && <ProductForm onClose={() => setAdding(false)} />}
      {(productsLoading || error || products.length === 0) && (
        <Panel>
          <p className="py-8 text-center text-sm text-muted-foreground">
            {productsLoading
              ? "Loading products…"
              : error
                ? `Could not load products: ${error}. Apply migration 0007_products.`
                : "No products yet. Add your first product to start filing SBOMs."}
          </p>
        </Panel>
      )}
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
                  <div className="label-caps">
                    {p.type} · {p.criticality} importance
                  </div>
                  <h3 className="mt-1 text-lg font-semibold">{p.name}</h3>
                  <div className="text-[11px] text-muted-foreground">
                    {p.releases.length} release{p.releases.length === 1 ? "" : "s"}
                    {p.firmware ? ` · current ${p.firmware}` : ""}
                  </div>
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
