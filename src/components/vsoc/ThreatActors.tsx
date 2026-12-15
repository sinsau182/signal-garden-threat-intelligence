import { useMemo, useState } from "react";
import { queryOptions, useQuery } from "@tanstack/react-query";
import { listThreatActors } from "@/lib/intel.functions";
import { actorMatches, rankActors } from "@/lib/threat-actors";
import { fileStamp, writeWorkbook } from "@/lib/export";
import { DataTable, Panel, Tag } from "@/components/vsoc/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export const threatActorsQuery = queryOptions({
  queryKey: ["threat-actors"],
  queryFn: () => listThreatActors(),
  staleTime: 30 * 60_000,
});

/** MITRE ATT&CK groups, ranked by how much they matter to our SBOMs. */
export function ThreatActors({ ourCves }: { ourCves: ReadonlySet<string> }) {
  const q = useQuery(threatActorsQuery);
  const [search, setSearch] = useState("");
  const [onlyOurs, setOnlyOurs] = useState(false);
  const ranked = useMemo(() => rankActors(q.data?.actors ?? [], ourCves), [q.data, ourCves]);
  const rows = ranked.filter((a) => (!onlyOurs || a.ourCves.length > 0) && actorMatches(a, search));
  const hitting = ranked.filter((a) => a.ourCves.length > 0).length;

  return (
    <Panel
      title={`Threat actors · MITRE ATT&CK · ${ranked.length} groups${hitting ? ` · ${hitting} exploit CVEs in your SBOMs` : ""}`}
      action={
        <Button
          size="sm"
          variant="outline"
          disabled={rows.length === 0}
          onClick={() =>
            void writeWorkbook(`vsoc-threat-actors-${fileStamp()}.xlsx`, [
              {
                name: "Threat actors",
                rows: rows.map((a) => ({
                  "ATT&CK id": a.id,
                  Name: a.name,
                  Aliases: a.aliases.join(", "),
                  Matrices: a.matrices.join(", "),
                  "Your CVEs": a.ourCves.join(", "),
                  "All CVEs": a.cves.join(", "),
                  Techniques: a.techniques.length,
                  URL: a.url ?? "",
                  Summary: a.summary ?? "",
                })),
              },
            ])
          }
        >
          Export Excel
        </Button>
      }
    >
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <Input
          className="w-72"
          value={search}
          placeholder="Name, alias, CVE or technique"
          onChange={(e) => setSearch(e.target.value)}
        />
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={onlyOurs}
            onChange={(e) => setOnlyOurs(e.target.checked)}
          />
          Only actors exploiting your CVEs
        </label>
      </div>
      {q.isLoading ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : q.data?.error ? (
        <p className="text-sm text-critical">Could not read threat actors: {q.data.error}</p>
      ) : ranked.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No ATT&CK groups ingested yet. Enable the attack feed in config/threat-feeds.json and run
          the feed scheduler.
        </p>
      ) : rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">No actors match this filter.</p>
      ) : (
        <div className="max-h-[40rem] overflow-y-auto">
          <DataTable head={["Actor", "Matrices", "Your CVEs", "Documented CVEs", "Techniques"]}>
            {rows.map((a) => (
              <tr key={a.id} className={a.ourCves.length ? "bg-critical/5" : ""}>
                <td className="max-w-md">
                  <div className="font-medium">
                    {a.url ? (
                      <a
                        href={a.url}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="hover:text-primary"
                      >
                        {a.name}
                      </a>
                    ) : (
                      a.name
                    )}{" "}
                    <span className="font-mono text-[10px] text-muted-foreground">{a.id}</span>
                  </div>
                  {a.aliases.length > 0 && (
                    <div className="text-[11px] text-muted-foreground">
                      aka {a.aliases.slice(0, 4).join(", ")}
                      {a.aliases.length > 4 ? ` +${a.aliases.length - 4}` : ""}
                    </div>
                  )}
                  {a.summary && (
                    <div className="line-clamp-2 text-xs text-muted-foreground" title={a.summary}>
                      {a.summary}
                    </div>
                  )}
                </td>
                <td className="space-x-1 whitespace-nowrap">
                  {a.matrices.map((m) => (
                    <Tag key={m} tone={m === "ics" ? "high" : "muted"}>
                      {m}
                    </Tag>
                  ))}
                </td>
                <td className="space-x-1">
                  {a.ourCves.length ? (
                    a.ourCves.map((c) => (
                      <Tag key={c} tone="critical">
                        {c}
                      </Tag>
                    ))
                  ) : (
                    <span className="text-xs text-muted-foreground">none</span>
                  )}
                </td>
                <td className="font-mono text-xs" title={a.cves.join(", ")}>
                  {a.cves.length || <span className="text-muted-foreground">0</span>}
                </td>
                <td className="font-mono text-xs">{a.techniques.length}</td>
              </tr>
            ))}
          </DataTable>
        </div>
      )}
    </Panel>
  );
}
