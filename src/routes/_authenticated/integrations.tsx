import { createFileRoute, useRouteContext } from "@tanstack/react-router";
import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { getFeedStatus, testFeed, type FeedStatus } from "@/lib/intel.functions";
import type { FeedCheck } from "@/lib/intel-feeds";
import { isAdmin } from "@/lib/auth/roles";
import { Button } from "@/components/ui/button";
import { feeds, resolveFeedStates } from "@/lib/feed-registry";
import { PageHeader, Panel, Tag } from "@/components/vsoc/ui";

const feedStatusQuery = queryOptions({
  queryKey: ["feed-status"],
  queryFn: () => getFeedStatus(),
  staleTime: 5 * 60_000,
});

export const Route = createFileRoute("/_authenticated/integrations")({
  head: () => ({
    meta: [
      { title: "Integrations — vSOC" },
      {
        name: "description",
        content: "Threat feeds, code repos, CI/CD pipelines, ticketing, SIEM and notifications.",
      },
      { property: "og:title", content: "Integrations — vSOC" },
      { property: "og:description", content: "Connect feeds, pipelines and tools." },
    ],
  }),
  component: Integrations,
});

const groups = [
  ["Source control", ["GitHub", "GitLab", "Bitbucket"]],
  ["CI / CD", ["GitHub Actions", "GitLab CI", "Jenkins"]],
  ["Ticketing", ["Jira", "ServiceNow", "Linear"]],
  ["SIEM / SOAR", ["Splunk", "Microsoft Sentinel", "Elastic"]],
  ["Notifications", ["Slack", "Microsoft Teams", "Email", "Webhooks"]],
] as const;

/** SBOM formats and whether the upload pipeline (src/lib/sbom.ts) reads them today. */
const sbomFormats = [
  ["CycloneDX 1.2-1.6 JSON", true],
  ["CycloneDX 1.2-1.6 XML", true],
  ["SPDX 2.2-2.3 JSON and tag-value", true],
  ["SPDX 3.0 JSON-LD", true],
  ["Component lists: XLSX, XLS, ODS, CSV", true],
  ["CSAF 2.0 / CycloneDX VEX (export)", true],
  ["SPDX RDF/XML, Yocto cve-check", false],
] as const;

function Integrations() {
  const feedStatus = useQuery(feedStatusQuery);
  const { user } = useRouteContext({ from: "/_authenticated" });
  const admin = isAdmin(user);
  const [checks, setChecks] = useState<Record<string, FeedCheck | "running">>({});
  const test = useMutation({
    mutationFn: (id: string) => testFeed({ data: { id } }),
    onMutate: (id) => setChecks((c) => ({ ...c, [id]: "running" })),
    onSuccess: (r) => setChecks((c) => ({ ...c, [r.id]: r })),
    onError: (e, id) =>
      setChecks((c) => ({
        ...c,
        [id]: {
          id,
          ok: false,
          items: 0,
          ms: 0,
          sample: [],
          error: e instanceof Error ? e.message : "failed",
        },
      })),
  });
  // Before the probe answers, fall back to the registry so disabled feeds already render as off.
  const list: FeedStatus[] =
    feedStatus.data?.feeds ??
    resolveFeedStates(feeds).map((s) => ({
      ...s,
      status: s.active ? ("planned" as const) : ("disabled" as const),
      ms: null,
    }));
  const byCat = list.reduce<Record<string, FeedStatus[]>>(
    (m, s) => ((m[s.category] ??= []).push(s), m),
    {},
  );
  return (
    <>
      <PageHeader
        eyebrow="Connections"
        title="Integrations"
        desc="Live public feeds run now; keyed feeds and tools switch on as you add credentials."
        right={
          feedStatus.data ? (
            <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
              <span className="pulse-dot h-2 w-2 rounded-full bg-ok" />
              {feedStatus.data.liveCount} live · {feedStatus.data.enabledCount}/
              {feedStatus.data.total} enabled
            </div>
          ) : null
        }
      />
      <Panel title="Threat feeds by category · master registry (config/threat-feeds.json)">
        <div className="grid gap-4 md:grid-cols-3">
          {Object.entries(byCat).map(([c, items]) => (
            <div key={c}>
              <div className="label-caps mb-2">{c}</div>
              <ul className="space-y-1 text-sm">
                {items.map((s) => {
                  const check = checks[s.id];
                  return (
                    <li key={s.id} className={s.active ? "" : "opacity-60"}>
                      <div className="flex items-center justify-between gap-2">
                        <span title={s.note ?? s.data}>{s.name}</span>
                        <span className="flex items-center gap-1">
                          {s.status === "disabled" ? (
                            <Tag>off</Tag>
                          ) : s.status === "live" ? (
                            <Tag tone="ok">● live</Tag>
                          ) : s.status === "unreachable" ? (
                            <Tag tone="critical">unreachable</Tag>
                          ) : s.status === "key-required" ? (
                            <Tag tone="intel">key required</Tag>
                          ) : s.status === "on-demand" ? (
                            <Tag tone="intel">on demand</Tag>
                          ) : (
                            <Tag>{s.access}</Tag>
                          )}
                          {admin && (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-1.5 text-[10px]"
                              disabled={check === "running"}
                              onClick={() => test.mutate(s.id)}
                            >
                              {check === "running" ? "…" : "Test"}
                            </Button>
                          )}
                        </span>
                      </div>
                      {check && check !== "running" && (
                        <div
                          className={`mt-0.5 text-[11px] ${check.ok ? "text-ok" : "text-critical"}`}
                          title={check.sample.map((x) => x.title).join(" | ")}
                        >
                          {check.skipped
                            ? `skipped: ${check.skipped}${check.error ? ` (${check.error})` : ""}`
                            : check.ok
                              ? `OK · ${check.items} items parsed in ${check.ms} ms`
                              : `FAILED · ${check.error ?? "unknown error"}`}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </div>
        <p className="mt-3 text-xs text-muted-foreground">
          Admins switch feeds on or off in <code>config/threat-feeds.json</code>; feeds that need a
          key stay off until the credential is set. <strong>Test</strong> fetches and parses a feed
          live without storing anything; <code>bun run feeds:validate</code> does the same for every
          feed from the command line.
        </p>
      </Panel>
      <div className="mt-4 grid gap-4 md:grid-cols-3">
        {groups.map(([g, items]) => (
          <Panel key={g} title={g}>
            <ul className="space-y-1 text-sm">
              {items.map((i) => (
                <li key={i} className="flex justify-between">
                  {i}
                  <Tag>not connected</Tag>
                </li>
              ))}
            </ul>
          </Panel>
        ))}
        <Panel title="SBOM formats">
          <ul className="space-y-1 text-sm">
            {sbomFormats.map(([f, ok]) => (
              <li key={f} className="flex justify-between">
                {f}
                {ok ? <Tag tone="ok">supported</Tag> : <Tag>planned</Tag>}
              </li>
            ))}
          </ul>
        </Panel>
      </div>
      <Panel title="CI quick start · upload SBOM from your pipeline" className="mt-4">
        <pre className="overflow-x-auto rounded bg-background p-3 font-mono text-xs text-muted-foreground">{`- name: Generate SBOM
  run: syft . -o cyclonedx-json > sbom.json
- name: Upload to vSOC
  run: |
    curl --fail-with-body -X POST \\
      "$VSOC_URL/api/public/sbom?product=p-tcu-200&release=$FIRMWARE_VERSION&source=build" \\
      -H "x-api-key: $VSOC_SBOM_API_KEY" -H "content-type: application/json" \\
      --data-binary @sbom.json`}</pre>
        <p className="mt-3 text-xs text-muted-foreground">
          Returns 201 when filed, 200 when the same file is already filed for that release, and 422
          with the failed checks when the SBOM lacks an author, a timestamp or component names. The
          key is the server's <code>VSOC_SBOM_API_KEY</code>.
        </p>
      </Panel>
    </>
  );
}
