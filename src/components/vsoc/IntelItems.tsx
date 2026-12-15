import { useState } from "react";
import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { toast } from "sonner";
import { listIntelItems, lookupIoc, type IntelItemRow } from "@/lib/intel.functions";
import { INTEL_FEEDS } from "@/lib/intel-feeds";
import { INTEL_KINDS, type IntelKind } from "@/lib/intel-parsers";
import { feeds } from "@/lib/feed-registry";
import { fileStamp, writeWorkbook } from "@/lib/export";
import { DataTable, Panel, Tag } from "@/components/vsoc/ui";
import { VectorTag } from "@/components/vsoc/AttackVectors";
import { classifyText } from "@/lib/attack-vectors";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

const SEV_TONE: Record<string, "critical" | "primary" | "intel" | "muted"> = {
  critical: "critical",
  high: "critical",
  medium: "primary",
  low: "intel",
};

const feedName = (id: string) => feeds.find((f) => f.id === id)?.name ?? id;
const implemented = feeds.filter((f) => f.id in INTEL_FEEDS);

/** Items ingested from every feed, newest first; CVEs that hit our components are highlighted. */
export function IntelItems({ ourCves }: { ourCves: ReadonlySet<string> }) {
  const [source, setSource] = useState("");
  const [kind, setKind] = useState<IntelKind | "">("");
  const [q, setQ] = useState("");
  const [applied, setApplied] = useState("");
  const items = useQuery({
    queryKey: ["intel-items", source, kind, applied],
    queryFn: () =>
      listIntelItems({
        data: {
          ...(source ? { source } : {}),
          ...(kind ? { kind } : {}),
          ...(applied ? { q: applied } : {}),
          limit: 300,
        },
      }),
    placeholderData: keepPreviousData,
    staleTime: 60_000,
  });
  const rows: IntelItemRow[] = items.data?.items ?? [];
  const hits = rows.filter((r) => r.cves.some((c) => ourCves.has(c))).length;

  return (
    <div className="space-y-4">
      <Panel
        title={`Ingested feed items · ${rows.length}${hits ? ` · ${hits} mention your components` : ""}`}
        action={
          <Button
            size="sm"
            variant="outline"
            disabled={rows.length === 0}
            onClick={() =>
              void writeWorkbook(`vsoc-intel-items-${fileStamp()}.xlsx`, [
                {
                  name: "Intel items",
                  rows: rows.map((r) => ({
                    Feed: feedName(r.source_id),
                    Kind: r.kind,
                    Title: r.title,
                    Published: r.published_at,
                    CVEs: r.cves.join(", "),
                    "Affects us": r.cves.some((c) => ourCves.has(c)) ? "yes" : "",
                    Severity: r.severity,
                    "Attack vectors": classifyText(`${r.title} ${r.summary ?? ""}`)
                      .map((v) => v.id)
                      .join(", "),
                    URL: r.url,
                    Summary: r.summary,
                  })),
                },
              ])
            }
          >
            Export Excel
          </Button>
        }
      >
        <form
          className="mb-3 flex flex-wrap gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setApplied(q.trim());
          }}
        >
          <select
            className="h-9 rounded border bg-background px-2 text-sm"
            value={source}
            aria-label="Feed"
            onChange={(e) => setSource(e.target.value)}
          >
            <option value="">All feeds</option>
            {implemented.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name}
              </option>
            ))}
          </select>
          <select
            className="h-9 rounded border bg-background px-2 text-sm"
            value={kind}
            aria-label="Kind"
            onChange={(e) => setKind(e.target.value as IntelKind | "")}
          >
            <option value="">All kinds</option>
            {INTEL_KINDS.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>
          <Input
            className="w-64"
            value={q}
            placeholder="CVE id or words in the title"
            onChange={(e) => setQ(e.target.value)}
          />
          <Button type="submit" size="sm">
            Search
          </Button>
        </form>
        {items.isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : items.data?.error ? (
          <p className="text-sm text-critical">
            Could not read ingested items: {items.data.error}. Apply migration 0003_intel_compliance
            and run the feed scheduler.
          </p>
        ) : rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            Nothing ingested yet for this filter. Items appear after the scheduler runs (
            <code>bun run feeds:schedule</code>) or the cron endpoint is called.
          </p>
        ) : (
          <div className="max-h-[36rem] overflow-y-auto">
            <DataTable head={["Published", "Feed", "Item", "CVEs", "Severity"]}>
              {rows.map((r) => {
                const ours = r.cves.filter((c) => ourCves.has(c));
                return (
                  <tr
                    key={`${r.source_id}|${r.item_id}`}
                    className={ours.length ? "bg-critical/5" : ""}
                  >
                    <td className="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                      {r.published_at ? r.published_at.slice(0, 10) : "—"}
                    </td>
                    <td className="whitespace-nowrap text-xs">
                      {feedName(r.source_id)}
                      <div className="text-[10px] text-muted-foreground">{r.kind}</div>
                    </td>
                    <td className="max-w-xl text-sm">
                      {r.url ? (
                        <a
                          href={r.url}
                          target="_blank"
                          rel="noreferrer noopener"
                          className="hover:text-primary"
                        >
                          {r.title}
                        </a>
                      ) : (
                        r.title
                      )}
                      {r.summary && (
                        <div className="line-clamp-2 text-xs text-muted-foreground">
                          {r.summary}
                        </div>
                      )}
                      <IntelVectors text={`${r.title} ${r.summary ?? ""}`} />
                    </td>
                    <td className="max-w-48 font-mono text-[10px]">
                      {r.cves.slice(0, 4).map((c) => (
                        <div
                          key={c}
                          className={ourCves.has(c) ? "font-semibold text-critical" : ""}
                        >
                          {c}
                        </div>
                      ))}
                      {r.cves.length > 4 && (
                        <div className="text-muted-foreground">+{r.cves.length - 4}</div>
                      )}
                    </td>
                    <td>
                      {r.severity ? (
                        <Tag tone={SEV_TONE[r.severity] ?? "muted"}>{r.severity}</Tag>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </DataTable>
          </div>
        )}
      </Panel>
      <IocLookup />
    </div>
  );
}

function IocLookup() {
  const [value, setValue] = useState("");
  const look = useMutation({
    mutationFn: (v: string) => lookupIoc({ data: { value: v } }),
    onError: (e) => toast.error(e instanceof Error ? e.message : "Lookup failed"),
  });
  return (
    <Panel title="IOC lookup · GreyNoise Community and VirusTotal (on demand)">
      <form
        className="flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (value.trim()) look.mutate(value.trim());
        }}
      >
        <Input
          className="w-80 font-mono"
          value={value}
          placeholder="IPv4, domain, or MD5/SHA-1/SHA-256"
          onChange={(e) => setValue(e.target.value)}
        />
        <Button type="submit" size="sm" disabled={look.isPending}>
          {look.isPending ? "Looking up…" : "Look up"}
        </Button>
      </form>
      {look.data && (
        <ul className="mt-3 space-y-1 text-sm">
          {look.data.results.length === 0 && (
            <li className="text-muted-foreground">
              No lookup service is switched on for a {look.data.type}. Enable greynoise or
              virustotal in config/threat-feeds.json and set the key.
            </li>
          )}
          {look.data.results.map((r) => (
            <li key={r.source} className="flex flex-wrap items-center gap-2">
              <Tag tone="intel">{r.source}</Tag>
              {r.ok ? (
                <>
                  <span className="font-medium">{r.verdict}</span>
                  <span className="text-xs text-muted-foreground">{r.detail}</span>
                  {r.url && (
                    <a
                      href={r.url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="text-xs text-primary"
                    >
                      open →
                    </a>
                  )}
                </>
              ) : (
                <span className="text-xs text-critical">{r.error}</span>
              )}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

/** Attack vectors the item text mentions (keyword match, config/attack-vectors.json). */
function IntelVectors({ text }: { text: string }) {
  const vectors = classifyText(text);
  if (vectors.length === 0) return null;
  return (
    <div className="mt-1 flex flex-wrap gap-1">
      {vectors.slice(0, 4).map((v) => (
        <VectorTag key={v.id} id={v.id} />
      ))}
    </div>
  );
}
