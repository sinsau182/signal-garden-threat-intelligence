import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { findAffected } from "@/lib/sbom.functions";
import { groupAffected, normalizeAdvisoryId } from "@/lib/affected";
import { isHighPriority } from "@/lib/priority";
import { useProducts } from "@/hooks/use-products";
import { productName as nameIn } from "@/lib/products";
import { DataTable, Panel, Stat, Tag } from "@/components/vsoc/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/** Search one CVE or advisory and list every product release that contains it. */
export function AffectedLookup({ initial }: { initial?: string | undefined }) {
  const { products } = useProducts();
  const productName = (id: string) => nameIn(products, id);
  const [text, setText] = useState(initial ?? "");
  const [id, setId] = useState<string | null>(initial ? normalizeAdvisoryId(initial) : null);
  const [invalid, setInvalid] = useState(false);

  useEffect(() => {
    if (!initial) return;
    setText(initial);
    setId(normalizeAdvisoryId(initial));
  }, [initial]);

  const q = useQuery({
    queryKey: ["affected", id],
    queryFn: () => findAffected({ data: { id: id! } }),
    enabled: !!id,
    staleTime: 60_000,
  });
  const groups = q.data ? groupAffected(q.data.rows) : [];
  const intel = q.data?.intel;
  const high = !!intel && isHighPriority({ kev: intel.kev, epss: intel.epss ?? 0 });

  return (
    <div className="space-y-4">
      <Panel title="Which products contain this vulnerability?">
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            const n = normalizeAdvisoryId(text);
            setInvalid(!n);
            if (n) setId(n);
          }}
        >
          <Input
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="CVE-2021-44228 or GHSA-…"
            className="max-w-xs font-mono"
            aria-label="CVE or advisory id"
          />
          <Button type="submit" size="sm" disabled={!text.trim() || q.isFetching}>
            {q.isFetching ? "Searching…" : "Search"}
          </Button>
          {invalid && (
            <span className="text-xs text-critical">
              Not a valid id. Use a CVE such as CVE-2021-44228, or an OSV/GHSA id.
            </span>
          )}
        </form>
        <p className="mt-2 text-xs text-muted-foreground">
          Searches every uploaded SBOM, including older releases. Products without an SBOM cannot be
          checked until one is uploaded.
        </p>
      </Panel>

      {q.isError && (
        <Panel title="Search failed">
          <p className="text-sm text-critical">{(q.error as Error).message}</p>
        </Panel>
      )}

      {q.data && (
        <>
          <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
            <Stat
              label="Products, current release"
              value={groups.filter((g) => g.current).length}
              tone={groups.some((g) => g.current) ? "critical" : "ok"}
            />
            <Stat
              label="Products, older releases only"
              value={groups.filter((g) => !g.current).length}
              tone="intel"
            />
            <Stat
              label="CVSS"
              value={intel?.cvss != null ? intel.cvss.toFixed(1) : "–"}
              tone="primary"
            />
            <Stat
              label="Priority"
              value={high ? "High" : "Normal"}
              tone={high ? "critical" : "primary"}
            />
          </div>

          <Panel
            title={`${q.data.id} · ${groups.length} product${groups.length === 1 ? "" : "s"} affected`}
          >
            {intel?.title && <p className="mb-3 text-sm">{intel.title}</p>}
            <div className="mb-3 space-x-1">
              {intel?.kev && <Tag tone="critical">CISA KEV</Tag>}
              {intel?.epss != null && <Tag tone="intel">EPSS {intel.epss.toFixed(3)}</Tag>}
              {!intel && <Tag>not in the CVE database yet</Tag>}
            </div>
            {groups.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No uploaded SBOM contains a component affected by {q.data.id}.
              </p>
            ) : (
              <DataTable head={["Product", "Release", "Component", "Fixed in", "Source"]}>
                {groups.flatMap((g) =>
                  g.rows.map((r, i) => (
                    <tr key={`${g.product}-${r.release}-${r.component}-${r.version}-${r.advisory}`}>
                      <td className="text-xs">
                        {i === 0 && (
                          <Link
                            to="/products/$id"
                            params={{ id: g.product }}
                            className="text-primary hover:underline"
                          >
                            {productName(g.product)}
                          </Link>
                        )}
                      </td>
                      <td className="font-mono text-xs">
                        {r.release}{" "}
                        {r.latest ? <Tag tone="critical">current</Tag> : <Tag>older</Tag>}
                      </td>
                      <td className="font-mono text-xs">
                        {r.component} {r.version}
                      </td>
                      <td className="font-mono text-xs text-ok">{r.fixed ?? "no fix listed"}</td>
                      <td className="text-xs text-muted-foreground">SBOM · {r.advisory}</td>
                    </tr>
                  )),
                )}
              </DataTable>
            )}
            {q.data.truncated && (
              <p className="mt-2 text-xs text-muted-foreground">
                Showing the first 2000 matches only.
              </p>
            )}
          </Panel>

          <Panel title="Vehicles and ECUs reached (graph)">
            {q.data.graphError ? (
              <p className="text-sm text-critical">{q.data.graphError}</p>
            ) : q.data.vehicles === null ? (
              <p className="text-sm text-muted-foreground">
                Neo4j is not configured, so vehicle and ECU reach is not available.
              </p>
            ) : q.data.vehicles.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No ECU in the vehicle topology runs firmware containing {q.data.id}.
              </p>
            ) : (
              <DataTable head={["Vehicle", "Variant", "ECUs", "Firmware"]}>
                {q.data.vehicles.map((v) => (
                  <tr key={`${v.model}-${v.variant}`}>
                    <td className="text-xs">{v.model}</td>
                    <td className="text-xs">{v.variant}</td>
                    <td className="text-xs">{v.ecus.join(", ")}</td>
                    <td className="font-mono text-xs">{v.firmware.join(", ")}</td>
                  </tr>
                ))}
              </DataTable>
            )}
            <p className="mt-2 text-xs text-muted-foreground">
              Design document 6.1 affected-product query: CVE ← Component ← Firmware ← ECU ←
              Vehicle.
            </p>
          </Panel>
        </>
      )}
    </div>
  );
}
