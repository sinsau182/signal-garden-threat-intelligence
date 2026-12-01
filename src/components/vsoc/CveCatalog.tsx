import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { CATALOG_PAGE_SIZE, getCveCatalog } from "@/lib/cves.functions";
import { DataTable, Panel, Tag } from "@/components/vsoc/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";

type Sort = "kev_added" | "epss" | "cvss" | "updated_at";

/** Every CVE ingested into the database, searchable. */
export function CveCatalog() {
  const [draft, setDraft] = useState("");
  const [q, setQ] = useState("");
  const [kevOnly, setKevOnly] = useState(true);
  const [sort, setSort] = useState<Sort>("kev_added");
  const [page, setPage] = useState(0);
  const res = useQuery({
    queryKey: ["cve-catalog", q, kevOnly, sort, page],
    queryFn: () => getCveCatalog({ data: { q, kevOnly, sort, page } }),
    placeholderData: keepPreviousData,
  });
  const pages = Math.max(1, Math.ceil((res.data?.total ?? 0) / CATALOG_PAGE_SIZE));
  return (
    <Panel
      title={`Ingested CVEs${res.data ? ` · ${res.data.total.toLocaleString()}` : ""}`}
      action={
        <label className="flex items-center gap-2 text-xs">
          <Switch
            checked={kevOnly}
            onCheckedChange={(v) => {
              setKevOnly(v);
              setPage(0);
            }}
          />{" "}
          KEV only
        </label>
      }
    >
      <form
        className="mb-3 flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setQ(draft);
          setPage(0);
        }}
      >
        <Input
          className="w-72"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="CVE id, vendor, product or text"
        />
        <select
          aria-label="Sort by"
          value={sort}
          onChange={(e) => {
            setSort(e.target.value as Sort);
            setPage(0);
          }}
          className="rounded border bg-background px-2 text-sm"
        >
          <option value="kev_added">Newest in KEV</option>
          <option value="epss">Highest EPSS</option>
          <option value="cvss">Highest CVSS</option>
          <option value="updated_at">Last updated</option>
        </select>
        <Button type="submit">Search</Button>
      </form>
      {res.isError ? (
        <p className="text-sm text-critical">{res.error.message}</p>
      ) : !res.data ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : res.data.items.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No CVEs match. If no feed has run yet, an admin can start one in Settings.
        </p>
      ) : (
        <>
          <DataTable head={["CVE", "Vendor / product", "Summary", "CVSS", "EPSS", "Signals"]}>
            {res.data.items.map((c) => (
              <tr key={c.id}>
                <td className="font-mono text-xs text-primary">
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${c.id}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {c.id}
                  </a>
                </td>
                <td className="text-xs">
                  {c.vendor ?? "—"}
                  <div className="text-muted-foreground">{c.product}</div>
                </td>
                <td className="max-w-md truncate text-xs text-muted-foreground">
                  {c.title ?? c.description}
                </td>
                <td className="font-mono text-xs">{c.cvss != null ? c.cvss.toFixed(1) : "—"}</td>
                <td className="font-mono text-xs">
                  {c.epss != null ? `${(c.epss * 100).toFixed(1)}%` : "—"}
                </td>
                <td className="space-x-1">
                  {c.kev && <Tag tone="critical">KEV</Tag>}
                  {c.ransomware && <Tag tone="critical">ransomware</Tag>}
                </td>
              </tr>
            ))}
          </DataTable>
          <div className="mt-3 flex items-center gap-2 text-xs text-muted-foreground">
            <Button
              size="sm"
              variant="outline"
              disabled={page === 0}
              onClick={() => setPage(page - 1)}
            >
              Previous
            </Button>
            Page {page + 1} of {pages}
            <Button
              size="sm"
              variant="outline"
              disabled={page + 1 >= pages}
              onClick={() => setPage(page + 1)}
            >
              Next
            </Button>
          </div>
        </>
      )}
    </Panel>
  );
}
