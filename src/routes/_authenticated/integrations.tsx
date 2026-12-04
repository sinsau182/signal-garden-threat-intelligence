import { createFileRoute } from "@tanstack/react-router";
import { queryOptions, useQuery } from "@tanstack/react-query";
import { getFeedStatus, type FeedStatus } from "@/lib/intel.functions";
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
  ["CycloneDX 1.4-1.6 JSON", true],
  ["SPDX 2.2-2.3 JSON", true],
  ["CycloneDX XML, SPDX tag-value", false],
  ["SPDX 3.0, Yocto cve-check", false],
  ["CSAF 2.0 / VEX", false],
] as const;

function Integrations() {
  const feedStatus = useQuery(feedStatusQuery);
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
                {items.map((s) => (
                  <li key={s.id} className={`flex justify-between${s.active ? "" : " opacity-60"}`}>
                    <span>{s.name}</span>
                    {s.status === "disabled" ? (
                      <Tag>off</Tag>
                    ) : s.status === "live" ? (
                      <Tag tone="ok">● live</Tag>
                    ) : s.status === "unreachable" ? (
                      <Tag tone="critical">unreachable</Tag>
                    ) : s.status === "key-required" ? (
                      <Tag tone="intel">key required</Tag>
                    ) : (
                      <Tag>{s.access}</Tag>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
        <p className="mt-3 text-xs text-muted-foreground">
          Admins switch feeds on or off in <code>config/threat-feeds.json</code>; feeds that need a
          key stay off until the credential is set.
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
