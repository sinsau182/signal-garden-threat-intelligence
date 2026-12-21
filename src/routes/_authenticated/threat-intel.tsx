import { createFileRoute, useRouteContext } from "@tanstack/react-router";
import { queryOptions, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useServerFn } from "@tanstack/react-start";
import {
  Area,
  AreaChart,
  Bar as RBar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  getLiveIntel,
  getNvdRecent,
  getFeedStatus,
  queryOsv,
  OSV_ECOSYSTEMS,
} from "@/lib/intel.functions";
import { feeds } from "@/lib/feed-registry";
import { useFindings } from "@/hooks/use-findings";
import { IntelItems } from "@/components/vsoc/IntelItems";
import { ClearWebIncidents } from "@/components/vsoc/ClearWebIncidents";
import { ThreatActors, threatActorsQuery } from "@/components/vsoc/ThreatActors";
import { AttackMatrix } from "@/components/vsoc/AttackMatrix";
import { rankActors } from "@/lib/threat-actors";
import { ThreatGraphPanel } from "@/components/vsoc/ThreatGraphPanel";
import { AttackExposureGraph } from "@/components/vsoc/graph/AttackExposureGraph";
import { canEditIncidents, canEditSbom } from "@/lib/auth/roles";
import { DataTable, PageHeader, Panel, Stat, Tag } from "@/components/vsoc/ui";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";

const liveQuery = queryOptions({
  queryKey: ["live-intel"],
  queryFn: () => getLiveIntel(),
  staleTime: 10 * 60_000,
});
const nvdQuery = queryOptions({
  queryKey: ["live-nvd"],
  queryFn: () => getNvdRecent(),
  staleTime: 10 * 60_000,
});
const feedStatusQuery = queryOptions({
  queryKey: ["feed-status"],
  queryFn: () => getFeedStatus(),
  staleTime: 5 * 60_000,
});

export const Route = createFileRoute("/_authenticated/threat-intel")({
  head: () => ({
    meta: [
      { title: "Threat intelligence — vSOC" },
      {
        name: "description",
        content:
          "Live CISA KEV and EPSS intelligence, threat actors, ATT&CK exposure graph, relationship graph and feed catalog.",
      },
      { property: "og:title", content: "Threat intelligence — vSOC" },
      {
        property: "og:description",
        content:
          "The heart of the vSOC: live exploited-vulnerability intel correlated to your products.",
      },
    ],
  }),
  component: ThreatIntel,
});

const tip = {
  contentStyle: { background: "var(--popover)", border: "1px solid var(--border)", fontSize: 12 },
};

function ThreatIntel() {
  const { user } = useRouteContext({ from: "/_authenticated" });
  const { data, isLoading } = useQuery(liveQuery);
  const nvd = useQuery(nvdQuery);
  const feedStatus = useQuery(feedStatusQuery);
  const { findings } = useFindings();
  const ourCves = new Set(findings.map((f) => f.cve));
  const actorList = useQuery(threatActorsQuery);
  const actorsHittingUs = rankActors(actorList.data?.actors ?? [], ourCves).filter(
    (a) => a.ourCves.length > 0,
  ).length;
  return (
    <>
      <PageHeader
        eyebrow="Core engine"
        title="Threat intelligence"
        desc="Ingest → normalize → enrich → correlate → score. Live public feeds matched against your SBOMs."
        right={
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <span className="pulse-dot h-2 w-2 rounded-full bg-ok" />
            {data?.ok
              ? `KEV ${data.catalogVersion} · fetched ${new Date(data.fetchedAt).toLocaleTimeString()}`
              : isLoading
                ? "Fetching live feeds…"
                : "Live feed unavailable"}
          </div>
        }
      />
      <Pipeline />
      <Tabs defaultValue="landscape" className="mt-6">
        <TabsList className="flex-wrap">
          {[
            "landscape",
            "clear-web",
            "items",
            "actors",
            "attack",
            "graph",
            "watchlists",
            "sources",
          ].map((t) => (
            <TabsTrigger key={t} value={t} className="capitalize">
              {t === "attack"
                ? "Threat matrix"
                : t === "items"
                  ? "Feed items"
                  : t === "clear-web"
                    ? "Clear web incidents"
                    : t}
            </TabsTrigger>
          ))}
        </TabsList>

        <TabsContent value="clear-web" className="mt-4">
          <ClearWebIncidents canEdit={canEditIncidents(user)} />
        </TabsContent>

        <TabsContent value="items" className="mt-4">
          <IntelItems ourCves={ourCves} />
        </TabsContent>

        <TabsContent value="landscape" className="mt-4 space-y-4">
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat
              label="KEV catalog"
              value={data?.ok ? data.total.toLocaleString() : "—"}
              hint="Known exploited CVEs (CISA)"
              tone="critical"
            />
            <Stat
              label="Ransomware-linked"
              value={data?.ok ? data.ransomware : "—"}
              hint="Known campaign use"
              tone="critical"
            />
            <Stat
              label="Matched to you"
              value={findings.filter((f) => f.kev).length}
              hint="KEV CVEs in your SBOMs"
              tone="primary"
            />
            <Stat
              label="Actors exploiting you"
              value={actorsHittingUs}
              hint="ATT&CK groups citing CVEs in your SBOMs"
              tone="intel"
            />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="KEV additions · last 12 months (live)">
              <div className="h-56">
                {data?.ok && (
                  <ResponsiveContainer>
                    <AreaChart data={data.monthly}>
                      <CartesianGrid stroke="var(--border)" vertical={false} />
                      <XAxis
                        dataKey="month"
                        tick={{ fontSize: 10, fill: "var(--muted-foreground)" }}
                      />
                      <YAxis tick={{ fontSize: 10, fill: "var(--muted-foreground)" }} />
                      <Tooltip {...tip} />
                      <Area
                        dataKey="count"
                        stroke="var(--critical)"
                        fill="var(--critical)"
                        fillOpacity={0.2}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                )}
              </div>
            </Panel>
            <Panel title="Most-exploited vendors (live)">
              <div className="h-56">
                {data?.ok && (
                  <ResponsiveContainer>
                    <BarChart data={data.topVendors} layout="vertical">
                      <XAxis type="number" hide />
                      <YAxis
                        type="category"
                        dataKey="vendor"
                        width={90}
                        tick={{ fontSize: 10, fill: "var(--muted-foreground)" }}
                      />
                      <Tooltip {...tip} />
                      <RBar dataKey="count" fill="var(--intel)" radius={[0, 3, 3, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
            </Panel>
          </div>
          <Panel title="Newest known-exploited vulnerabilities · KEV + EPSS">
            {!data ? (
              <p className="text-sm text-muted-foreground">Loading live feed…</p>
            ) : !data.ok ? (
              <p className="text-sm text-critical">Feed error: {data.error}</p>
            ) : (
              <DataTable
                head={["CVE", "Vendor / product", "Why it matters", "EPSS", "Added", "Due", "You"]}
              >
                {data.latest.map((v) => (
                  <tr key={v.cveID}>
                    <td className="font-mono text-xs text-primary">
                      <a
                        href={`https://nvd.nist.gov/vuln/detail/${v.cveID}`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {v.cveID}
                      </a>
                    </td>
                    <td className="text-xs">
                      {v.vendorProject}
                      <div className="text-muted-foreground">{v.product}</div>
                    </td>
                    <td className="max-w-md text-xs text-muted-foreground">
                      {v.vulnerabilityName}
                      {v.knownRansomwareCampaignUse === "Known" && (
                        <>
                          {" "}
                          <Tag tone="critical">ransomware</Tag>
                        </>
                      )}
                    </td>
                    <td className="font-mono text-xs">
                      {v.epss != null ? `${(v.epss * 100).toFixed(1)}%` : "—"}
                    </td>
                    <td className="font-mono text-xs">{v.dateAdded}</td>
                    <td className="font-mono text-xs">{v.dueDate}</td>
                    <td>
                      {ourCves.has(v.cveID) ? (
                        <Tag tone="critical">affected</Tag>
                      ) : (
                        <Tag>clear</Tag>
                      )}
                    </td>
                  </tr>
                ))}
              </DataTable>
            )}
          </Panel>
          <Panel
            title="Newest published CVEs · NVD API 2.0 (live)"
            action={
              nvd.data?.ok ? (
                <span className="text-xs text-muted-foreground">
                  {nvd.data.total.toLocaleString()} in the last {nvd.data.windowDays} days ·{" "}
                  {nvd.data.keyed ? "keyed" : "keyless"}
                </span>
              ) : null
            }
          >
            {!nvd.data ? (
              <p className="text-sm text-muted-foreground">Loading live feed…</p>
            ) : !nvd.data.ok ? (
              <p className="text-sm text-critical">Feed error: {nvd.data.error}</p>
            ) : (
              <DataTable head={["CVE", "Published", "CVSS", "Summary", "You"]}>
                {nvd.data.items.map((v) => (
                  <tr key={v.id}>
                    <td className="font-mono text-xs text-primary">
                      <a
                        href={`https://nvd.nist.gov/vuln/detail/${v.id}`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {v.id}
                      </a>
                    </td>
                    <td className="font-mono text-xs">{v.published.slice(0, 10)}</td>
                    <td className="font-mono text-xs">
                      {v.cvss != null ? (
                        <Tag tone={v.cvss >= 9 ? "critical" : v.cvss >= 7 ? "intel" : "primary"}>
                          {v.cvss.toFixed(1)}
                        </Tag>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td className="max-w-md truncate text-xs text-muted-foreground">{v.summary}</td>
                    <td>
                      {ourCves.has(v.id) ? <Tag tone="critical">affected</Tag> : <Tag>clear</Tag>}
                    </td>
                  </tr>
                ))}
              </DataTable>
            )}
          </Panel>
        </TabsContent>

        <TabsContent value="actors" className="mt-4">
          <ThreatActors ourCves={ourCves} />
        </TabsContent>

        <TabsContent value="attack" className="mt-4">
          <Tabs defaultValue="matrix">
            <TabsList>
              <TabsTrigger value="matrix">Matrix</TabsTrigger>
              <TabsTrigger value="exposure">Exposure graph</TabsTrigger>
            </TabsList>
            <TabsContent value="matrix" className="mt-3">
              <Panel title="Threat matrix · Auto-ISAC ATM and MITRE ATT&CK">
                <AttackMatrix ourCves={ourCves} />
              </Panel>
            </TabsContent>
            <TabsContent value="exposure" className="mt-3">
              <Panel title="MITRE ATT&CK · techniques that matter to your products">
                <AttackExposureGraph />
              </Panel>
            </TabsContent>
          </Tabs>
        </TabsContent>

        <TabsContent value="graph" className="mt-4">
          <Panel title="Threat graph · Neo4j">
            <ThreatGraphPanel canRebuild={canEditSbom(user)} />
          </Panel>
        </TabsContent>

        <TabsContent value="watchlists" className="mt-4 space-y-4">
          <Watchlist />
        </TabsContent>

        <TabsContent value="sources" className="mt-4">
          <Panel
            title={`Master feed registry · ${feedStatus.data ? `${feedStatus.data.enabledCount}/${feedStatus.data.total} enabled` : `${feeds.length} sources`}`}
            action={
              feedStatus.data ? (
                <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                  <span className="pulse-dot h-2 w-2 rounded-full bg-ok" />
                  {feedStatus.data.liveCount} live now · probed{" "}
                  {new Date(feedStatus.data.fetchedAt).toLocaleTimeString()}
                </span>
              ) : null
            }
          >
            <DataTable
              head={["Source", "Category", "Data", "Access", "Cadence", "Enabled", "Status"]}
            >
              {(feedStatus.data?.feeds ?? []).map((s) => (
                <tr key={s.id} className={s.active ? undefined : "opacity-60"}>
                  <td>
                    <a
                      href={s.url}
                      target="_blank"
                      rel="noreferrer"
                      className="font-medium hover:text-primary"
                    >
                      {s.name}
                    </a>
                    {s.core && (
                      <span className="ml-1 text-[10px] uppercase tracking-wide text-muted-foreground">
                        core
                      </span>
                    )}
                  </td>
                  <td className="text-xs text-muted-foreground">{s.category}</td>
                  <td className="text-xs">{s.data}</td>
                  <td>
                    <Tag
                      tone={
                        s.access === "Free" ? "ok" : s.access === "Free key" ? "intel" : "primary"
                      }
                    >
                      {s.access}
                    </Tag>
                  </td>
                  <td className="font-mono text-xs">{s.cadence}</td>
                  <td>
                    {s.active ? (
                      <Tag tone="ok">on</Tag>
                    ) : (
                      <Tag>{s.disabledBy === "env" ? "off (env)" : "off"}</Tag>
                    )}
                  </td>
                  <td>
                    {s.status === "disabled" ? (
                      <Tag>disabled</Tag>
                    ) : s.status === "live" ? (
                      <Tag tone="ok">● live{s.ms != null ? ` ${s.ms}ms` : ""}</Tag>
                    ) : s.status === "unreachable" ? (
                      <Tag tone="critical">unreachable</Tag>
                    ) : s.status === "key-required" ? (
                      <Tag tone="intel">key required</Tag>
                    ) : s.status === "on-demand" ? (
                      <Tag tone="intel">on demand</Tag>
                    ) : (
                      <Tag>planned</Tag>
                    )}
                  </td>
                </tr>
              ))}
            </DataTable>
            {!feedStatus.data && (
              <p className="text-sm text-muted-foreground">Probing live feeds…</p>
            )}
            <p className="mt-3 text-xs text-muted-foreground">
              This list is <code>config/threat-feeds.json</code>. Admins switch a feed on or off
              there; a disabled feed is never probed or ingested.
            </p>
          </Panel>
        </TabsContent>
      </Tabs>
    </>
  );
}

function Pipeline() {
  const steps = [
    ["Fetch", `${feeds.length} feeds in registry`],
    ["Normalize", "CVE JSON / STIX 2.1"],
    ["Enrich", "EPSS · KEV · ATT&CK · CWE"],
    ["Correlate", "purl / CPE vs SBOMs"],
    ["Score", "explainable 0–100"],
    ["Act", "alerts · PSIRT · VEX"],
  ];
  return (
    <div className="panel grid grid-cols-2 gap-2 p-3 md:grid-cols-6">
      {steps.map(([a, b], i) => (
        <div key={a} className="relative rounded border border-intel/30 bg-intel/5 p-3">
          <div className="font-mono text-[10px] text-intel">0{i + 1}</div>
          <div className="font-display font-semibold">{a}</div>
          <div className="text-[11px] text-muted-foreground">{b}</div>
          {i < steps.length - 1 && (
            <span className="absolute -right-2 top-1/2 hidden -translate-y-1/2 text-intel md:block">
              ›
            </span>
          )}
        </div>
      ))}
    </div>
  );
}

function Watchlist() {
  const run = useServerFn(queryOsv);
  const [name, setName] = useState("org.apache.logging.log4j:log4j-core");
  const [version, setVersion] = useState("2.14.1");
  const [eco, setEco] = useState<(typeof OSV_ECOSYSTEMS)[number]>("Maven");
  const [res, setRes] = useState<Awaited<ReturnType<typeof run>> | null>(null);
  const [busy, setBusy] = useState(false);
  const { findings } = useFindings();
  const watched = [...new Set(findings.map((f) => `${f.component}@${f.version}`))].sort();
  return (
    <>
      <Panel title="Watched components · affected components from your SBOMs">
        {watched.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            None yet. Components appear here once an uploaded SBOM matches a known vulnerability.
          </p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {watched.map((c) => (
              <Tag key={c} tone="intel">
                {c}
              </Tag>
            ))}
          </div>
        )}
      </Panel>
      <Panel title="Live OSV.dev lookup · check any package version">
        <form
          className="flex flex-wrap gap-2"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            setRes(await run({ data: { name, version, ecosystem: eco } }));
            setBusy(false);
          }}
        >
          <Input
            className="w-80"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="package name"
          />
          <Input
            className="w-28"
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            placeholder="version"
          />
          <select
            value={eco}
            onChange={(e) => setEco(e.target.value as (typeof OSV_ECOSYSTEMS)[number])}
            className="rounded border bg-background px-2 text-sm"
          >
            {OSV_ECOSYSTEMS.map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
          <Button type="submit" disabled={busy}>
            {busy ? "Checking…" : "Check"}
          </Button>
        </form>
        {res && (
          <div className="mt-4">
            {res.error ? (
              <p className="text-sm text-critical">Lookup failed: {res.error}</p>
            ) : (
              <div className="label-caps mb-2">{res.vulns.length} vulnerabilities found</div>
            )}
            <ul className="space-y-1 text-sm">
              {res.vulns.map((v) => (
                <li key={v.id}>
                  <span className="font-mono text-xs text-primary">{v.id}</span>{" "}
                  {v.aliases
                    ?.filter((a) => a.startsWith("CVE"))
                    .map((a) => (
                      <Tag key={a}>{a}</Tag>
                    ))}{" "}
                  <span className="text-muted-foreground">{v.summary}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </Panel>
    </>
  );
}
