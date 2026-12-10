import { useEffect, useRef, useState } from "react";
import { queryOptions, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  getSbom,
  listSboms,
  rematchSbom,
  uploadSbom,
  type SbomSummary,
  type UploadResult,
} from "@/lib/sbom.functions";
import {
  SBOM_ACCEPTED_FORMATS,
  SBOM_ENCODING_LABEL,
  SBOM_FILE_ACCEPT,
  SBOM_MAX_BYTES,
  SBOM_SOURCES,
  SBOM_SOURCE_LABEL,
  tableToCycloneDx,
  type SbomSource,
} from "@/lib/sbom";
import { isSpreadsheet, readSpreadsheet, writeWorkbook, fileStamp } from "@/lib/export";
import { useRouteContext } from "@tanstack/react-router";
import { FileSpreadsheet } from "lucide-react";
import type { Sev } from "@/lib/data";
import { findingsQuery } from "@/hooks/use-findings";
import { Bar, DataTable, Panel, SevBadge, Tag } from "@/components/vsoc/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export const sbomListQuery = (productId: string) =>
  queryOptions({
    queryKey: ["sboms", productId],
    queryFn: () => listSboms({ data: { productId } }),
    staleTime: 60_000,
  });

const sbomQuery = (id: string) =>
  queryOptions({
    queryKey: ["sbom", id],
    queryFn: () => getSbom({ data: { id } }),
    staleTime: 60_000,
  });

/** CVSS v3 qualitative rating. */
const cvssSev = (c: number): Sev =>
  c >= 9 ? "critical" : c >= 7 ? "high" : c >= 4 ? "medium" : "low";

const fmtDate = (s: string | null) => (s ? new Date(s).toLocaleString() : "unknown");

const MATCH_TONE = {
  ok: "ok",
  running: "intel",
  pending: "muted",
  skipped: "muted",
  error: "critical",
} as const;

/** SBOM versions of one product: upload, quality, matched advisories and release diff. */
export function SbomPanel({
  productId,
  firmware,
  canEdit,
}: {
  productId: string;
  firmware: string;
  canEdit: boolean;
}) {
  const list = useQuery(sbomListQuery(productId));
  const [selected, setSelected] = useState<string | null>(null);
  const sboms = list.data ?? [];
  const current = selected ?? sboms[0]?.id ?? null;

  return (
    <div className="space-y-4">
      <Panel
        title="SBOMs · one per firmware release"
        action={sboms.length > 0 ? <Tag tone="intel">{sboms.length} filed</Tag> : undefined}
      >
        {canEdit ? (
          <UploadForm productId={productId} firmware={firmware} onFiled={(id) => setSelected(id)} />
        ) : (
          <p className="mb-3 text-xs text-muted-foreground">
            Filing SBOMs needs the Product Security Engineer or an administrator role.
          </p>
        )}
        {list.isLoading ? (
          <p className="mt-3 text-sm text-muted-foreground">Loading SBOMs…</p>
        ) : list.isError ? (
          <p className="mt-3 text-sm text-critical">Could not load SBOMs.</p>
        ) : sboms.length === 0 ? (
          <p className="mt-3 text-sm text-muted-foreground">
            No SBOM filed yet, so this product has no findings. Upload a CycloneDX or SPDX file, or
            a component spreadsheet, to match its components against OSV.dev.
          </p>
        ) : (
          <div className="mt-4">
            <DataTable
              head={["Release", "Source", "Format", "Components", "Quality", "Matching", "Filed"]}
            >
              {sboms.map((s, i) => (
                <tr
                  key={s.id}
                  onClick={() => setSelected(s.id)}
                  className={"cursor-pointer " + (s.id === current ? "bg-primary/10" : "")}
                >
                  <td className="font-mono text-xs">
                    {s.release} {i === 0 && <Tag tone="primary">current</Tag>}
                  </td>
                  <td className="text-xs">{SBOM_SOURCE_LABEL[s.source]}</td>
                  <td className="font-mono text-xs">
                    {s.format === "cyclonedx" ? "CycloneDX" : "SPDX"}{" "}
                    {s.spec_version.replace("SPDX-", "")}{" "}
                    <span className="text-muted-foreground">
                      {SBOM_ENCODING_LABEL[s.encoding ?? "json"]}
                    </span>
                  </td>
                  <td className="font-mono text-xs">{s.component_count}</td>
                  <td className="w-28 text-xs">
                    {s.quality_score}%
                    <Bar value={s.quality_score} tone={s.quality_score >= 80 ? "ok" : "critical"} />
                  </td>
                  <td>
                    <Tag tone={MATCH_TONE[s.match_status]}>{s.match_status}</Tag>
                  </td>
                  <td className="text-xs text-muted-foreground">{fmtDate(s.uploaded_at)}</td>
                </tr>
              ))}
            </DataTable>
          </div>
        )}
      </Panel>
      {current && <SbomDetail id={current} canEdit={canEdit} productId={productId} />}
    </div>
  );
}

function UploadForm({
  productId,
  firmware,
  onFiled,
}: {
  productId: string;
  firmware: string;
  onFiled: (id: string) => void;
}) {
  const qc = useQueryClient();
  const { user } = useRouteContext({ from: "/_authenticated" });
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [release, setRelease] = useState(firmware);
  const [source, setSource] = useState<SbomSource>("build");
  const [result, setResult] = useState<UploadResult | null>(null);

  const upload = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error("Choose a file first");
      if (file.size > SBOM_MAX_BYTES) throw new Error("SBOM larger than 10 MB");
      if (isSpreadsheet(file.name)) {
        // Component lists become CycloneDX in the browser and then pass the same checks.
        const rows = await readSpreadsheet(file);
        const doc = tableToCycloneDx(rows, {
          product: productId,
          version: release,
          author: user.email ?? user.name ?? user.id,
        });
        return uploadSbom({
          data: {
            productId,
            release,
            source,
            filename: file.name,
            text: JSON.stringify(doc),
            fromSpreadsheet: true,
          },
        });
      }
      const text = await file.text();
      return uploadSbom({ data: { productId, release, source, filename: file.name, text } });
    },
    onSuccess: async (r) => {
      setResult(r);
      if (!r.ok) {
        toast.error(r.error);
        return;
      }
      const m = r.filed.match;
      toast.success(
        r.filed.duplicate
          ? "This file is already filed for that release"
          : `Filed ${r.filed.componentCount} components${m ? `, ${m.advisories} advisories matched` : ""}`,
      );
      if (r.graphError) toast.warning(`Threat graph not refreshed: ${r.graphError}`);
      onFiled(r.filed.id);
      setFile(null);
      if (fileRef.current) fileRef.current.value = "";
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["sboms", productId] }),
        qc.invalidateQueries({ queryKey: ["sboms", "latest"] }),
        qc.invalidateQueries({ queryKey: ["sbom", r.filed.id] }),
        qc.invalidateQueries({ queryKey: findingsQuery.queryKey }),
        qc.invalidateQueries({ queryKey: ["threat-graph"] }),
        qc.invalidateQueries({ queryKey: ["compliance"] }),
      ]);
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Upload failed"),
  });

  return (
    <div>
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setResult(null);
          upload.mutate();
        }}
      >
        <input
          ref={fileRef}
          type="file"
          accept={SBOM_FILE_ACCEPT}
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          className="text-xs file:mr-2 file:rounded file:border file:bg-background file:px-2 file:py-1 file:text-xs"
        />
        <Input
          className="w-32"
          value={release}
          onChange={(e) => setRelease(e.target.value)}
          placeholder="release"
          aria-label="Firmware release"
        />
        <select
          value={source}
          onChange={(e) => setSource(e.target.value as SbomSource)}
          className="h-9 rounded border bg-background px-2 text-sm"
          aria-label="SBOM source"
        >
          {SBOM_SOURCES.map((s) => (
            <option key={s} value={s}>
              {SBOM_SOURCE_LABEL[s]}
            </option>
          ))}
        </select>
        <Button type="submit" size="sm" disabled={!file || !release.trim() || upload.isPending}>
          {upload.isPending ? "Filing and matching…" : "Upload SBOM"}
        </Button>
      </form>
      <p className="mt-2 text-xs text-muted-foreground">
        Accepted, up to 10 MB: {SBOM_ACCEPTED_FORMATS.join(" · ")}. The file is archived unchanged
        and its components are matched against OSV.dev. Spreadsheets need a name column, plus
        version, supplier and PURL or CPE columns to pass the quality checks.{" "}
        <button
          type="button"
          className="inline-flex items-center gap-1 text-primary hover:underline"
          onClick={() =>
            void writeWorkbook("vsoc-sbom-template.xlsx", [
              {
                name: "Components",
                rows: [
                  {
                    Name: "openssl",
                    Version: "3.0.13",
                    Supplier: "OpenSSL Project",
                    PURL: "pkg:generic/openssl@3.0.13",
                    CPE: "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
                    SHA256: "",
                    License: "Apache-2.0",
                  },
                ],
              },
            ])
          }
        >
          <FileSpreadsheet className="h-3 w-3" /> spreadsheet template
        </button>
      </p>
      {result && !result.ok && (
        <div className="mt-3 rounded border border-critical/40 bg-critical/10 p-3 text-sm">
          <div className="font-medium text-critical">{result.error}</div>
          {result.issues.length > 0 && (
            <ul className="mt-1 list-disc pl-5 text-xs">
              {result.issues.map((i) => (
                <li key={i.code}>{i.message}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

function SbomDetail({
  id,
  canEdit,
  productId,
}: {
  id: string;
  canEdit: boolean;
  productId: string;
}) {
  const qc = useQueryClient();
  const q = useQuery(sbomQuery(id));
  const [showAll, setShowAll] = useState(false);
  useEffect(() => setShowAll(false), [id]);

  const rematch = useMutation({
    mutationFn: () => rematchSbom({ data: { id } }),
    onSuccess: async (r) => {
      if (r.status === "ok") toast.success(`${r.advisories} advisories, ${r.newMatches} new`);
      else toast.error(r.note ?? `Matching ${r.status}`);
      if (r.graphError) toast.warning(`Threat graph not refreshed: ${r.graphError}`);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["sbom", id] }),
        qc.invalidateQueries({ queryKey: ["sboms", productId] }),
        qc.invalidateQueries({ queryKey: findingsQuery.queryKey }),
        qc.invalidateQueries({ queryKey: ["threat-graph"] }),
        qc.invalidateQueries({ queryKey: ["compliance"] }),
      ]);
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Re-check failed"),
  });

  if (q.isLoading)
    return (
      <Panel title="SBOM detail">
        <p className="text-sm text-muted-foreground">Loading…</p>
      </Panel>
    );
  if (q.isError || !q.data)
    return (
      <Panel title="SBOM detail">
        <p className="text-sm text-critical">Could not load this SBOM.</p>
      </Panel>
    );
  const { sbom: s, components, componentsShown, matches, diff } = q.data;
  const shown = showAll ? matches : matches.slice(0, 25);

  return (
    <>
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title={`Release ${s.release} · document`}>
          <SbomFacts s={s} />
        </Panel>
        <Panel title="Quality · NTIA minimum elements">
          {s.issues.length === 0 ? (
            <p className="text-sm text-ok">Every component passes all checks.</p>
          ) : (
            <ul className="space-y-1 text-sm">
              {s.issues.map((i) => (
                <li key={i.code} className="flex gap-2">
                  <Tag tone={i.level === "error" ? "critical" : "muted"}>{i.level}</Tag>
                  <span>{i.message}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title={diff ? `Changes since ${diff.release}` : "Changes"}>
          {!diff ? (
            <p className="text-sm text-muted-foreground">First SBOM of this product.</p>
          ) : (
            <DiffView diff={diff} />
          )}
        </Panel>
      </div>
      <Panel
        title={`Matched advisories · ${matches.length}`}
        action={
          canEdit ? (
            <Button
              size="sm"
              variant="outline"
              disabled={rematch.isPending}
              onClick={() => rematch.mutate()}
            >
              {rematch.isPending ? "Checking…" : "Re-check now"}
            </Button>
          ) : undefined
        }
      >
        <p className="mb-3 text-xs text-muted-foreground">
          Matched by package URL against OSV.dev; re-checked automatically on the OSV feed's
          cadence. Last checked {fmtDate(s.matched_at)}.
          {s.match_error && <span className="text-critical"> {s.match_error}</span>}
        </p>
        {matches.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            {s.match_status === "ok"
              ? "No known vulnerabilities in components with a PURL."
              : "No matches yet."}
          </p>
        ) : (
          <>
            <DataTable head={["CVSS", "Vulnerability", "Component", "Fixed in", "Summary"]}>
              {shown.map((m) => (
                <tr key={`${m.advisory_id}|${m.component}|${m.version}`}>
                  <td>
                    {m.cvss !== null ? (
                      <SevBadge sev={cvssSev(Number(m.cvss))}>{Number(m.cvss).toFixed(1)}</SevBadge>
                    ) : (
                      <Tag>{m.severity?.toLowerCase() ?? "n/a"}</Tag>
                    )}
                  </td>
                  <td className="font-mono text-xs">
                    <span className="text-primary">{m.cve ?? m.advisory_id}</span>
                    {m.cve && m.cve !== m.advisory_id && (
                      <div className="text-[10px] text-muted-foreground">{m.advisory_id}</div>
                    )}
                  </td>
                  <td className="font-mono text-xs">
                    {m.component}@{m.version}
                  </td>
                  <td className="font-mono text-xs text-ok">{m.fixed ?? "none listed"}</td>
                  <td
                    className="max-w-md truncate text-xs text-muted-foreground"
                    title={m.summary ?? ""}
                  >
                    {m.summary}
                  </td>
                </tr>
              ))}
            </DataTable>
            {matches.length > shown.length && (
              <Button size="sm" variant="ghost" className="mt-2" onClick={() => setShowAll(true)}>
                Show all {matches.length}
              </Button>
            )}
          </>
        )}
      </Panel>
      <Panel
        title={`Components · ${s.component_count}`}
        action={
          <Button
            size="sm"
            variant="outline"
            onClick={() =>
              void writeWorkbook(`vsoc-sbom-${s.product_id}-${s.release}-${fileStamp()}.xlsx`, [
                {
                  name: "Components",
                  rows: components.map((c) => ({
                    Name: c.name,
                    Version: c.version,
                    Supplier: c.supplier,
                    PURL: c.purl,
                    CPE: c.cpe,
                    Flags: c.flags.join(", "),
                  })),
                },
                {
                  name: "Vulnerabilities",
                  rows: matches.map((m) => ({
                    Advisory: m.advisory_id,
                    CVE: m.cve,
                    Component: m.component,
                    Version: m.version,
                    CVSS: m.cvss === null ? null : Number(m.cvss),
                    Severity: m.severity,
                    "Fixed in": m.fixed,
                    Summary: m.summary,
                  })),
                },
              ])
            }
          >
            <FileSpreadsheet className="mr-1 h-3.5 w-3.5" /> Export Excel
          </Button>
        }
      >
        {componentsShown < s.component_count && (
          <p className="mb-2 text-xs text-muted-foreground">
            Showing {componentsShown} of {s.component_count}, flagged components first.
          </p>
        )}
        <div className="max-h-96 overflow-y-auto">
          <DataTable head={["Component", "Version", "Supplier", "Identifier", "Flags"]}>
            {components.map((c) => (
              <tr key={c.id}>
                <td className="font-mono text-xs">{c.name}</td>
                <td className="font-mono text-xs">{c.version ?? "?"}</td>
                <td className="text-xs">
                  {c.supplier ?? <span className="text-muted-foreground">none</span>}
                </td>
                <td
                  className="max-w-xs truncate font-mono text-[10px] text-muted-foreground"
                  title={c.purl ?? c.cpe ?? ""}
                >
                  {c.purl ?? c.cpe ?? "none"}
                </td>
                <td className="space-x-1">
                  {c.flags.map((f) => (
                    <Tag key={f} tone="critical">
                      {f}
                    </Tag>
                  ))}
                </td>
              </tr>
            ))}
          </DataTable>
        </div>
      </Panel>
    </>
  );
}

function SbomFacts({ s }: { s: SbomSummary }) {
  const rows: [string, string][] = [
    [
      "Format",
      `${s.format === "cyclonedx" ? "CycloneDX" : "SPDX"} ${s.spec_version.replace("SPDX-", "")} (${SBOM_ENCODING_LABEL[s.encoding ?? "json"]})`,
    ],
    ["Source", SBOM_SOURCE_LABEL[s.source]],
    ["Author", s.author ?? "none"],
    ["Created", fmtDate(s.doc_timestamp)],
    ["File", s.filename ?? "uploaded through the API"],
    ["Filed", fmtDate(s.uploaded_at)],
  ];
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="label-caps">{k}</dt>
          <dd className="truncate" title={v}>
            {v}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function DiffView({
  diff,
}: {
  diff: {
    added: { name: string; version: string | null }[];
    removed: { name: string; version: string | null }[];
    changed: { name: string; from: string | null; to: string | null }[];
  };
}) {
  return (
    <div className="space-y-2 text-sm">
      <div className="space-x-1">
        <Tag tone="ok">+{diff.added.length} added</Tag>
        <Tag>−{diff.removed.length} removed</Tag>
        <Tag tone="intel">{diff.changed.length} changed</Tag>
      </div>
      <ul className="max-h-48 space-y-0.5 overflow-y-auto font-mono text-xs">
        {diff.changed.slice(0, 50).map((c) => (
          <li key={`c-${c.name}`}>
            ~ {c.name} {c.from ?? "?"} → {c.to ?? "?"}
          </li>
        ))}
        {diff.added.slice(0, 50).map((c) => (
          <li key={`a-${c.name}`} className="text-ok">
            + {c.name}@{c.version ?? "?"}
          </li>
        ))}
        {diff.removed.slice(0, 50).map((c) => (
          <li key={`r-${c.name}`} className="text-muted-foreground">
            − {c.name}@{c.version ?? "?"}
          </li>
        ))}
      </ul>
    </div>
  );
}
