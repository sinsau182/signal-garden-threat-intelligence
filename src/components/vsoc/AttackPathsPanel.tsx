import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Plus, Trash2 } from "lucide-react";
import { listAttackPaths, saveAttackPath, type PathList } from "@/lib/attack-path.functions";
import {
  pathEntryVector,
  pathKey,
  ratePath,
  stepFeasibilityOf,
  type AttackPath,
  type PathStatus,
  type RatedPath,
} from "@/lib/attack-path";
import { FEASIBILITY_LABEL, POTENTIAL_FACTORS, type PotentialFactor } from "@/lib/attack-tree";
import { attackPathReport } from "@/lib/reports";
import { downloadJson, exportReport, REPORT_FORMATS, type ReportFormat } from "@/lib/export";
import { EXPOSURES } from "@/lib/topology";
import { taxonomy } from "@/lib/attack-vectors";
import { VectorTag } from "@/components/vsoc/AttackVectors";
import { findingsQuery } from "@/hooks/use-findings";
import { AttackPathGraph, STATUS_COLOR } from "@/components/vsoc/graph/AttackPathGraph";
import { DataTable, Panel, SevBadge, Tag } from "@/components/vsoc/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { Sev } from "@/lib/data";

const RISK_SEV: Record<number, Sev> = {
  5: "critical",
  4: "critical",
  3: "high",
  2: "medium",
  1: "low",
};

function RiskBadge({ risk }: { risk: number | null }) {
  return risk === null ? (
    <Tag>unrated</Tag>
  ) : (
    <SevBadge sev={RISK_SEV[risk] ?? "low"}>{risk}</SevBadge>
  );
}

const STATUS_TONE = { accepted: "ok", rejected: "muted", candidate: "intel" } as const;

/** Attack-path analysis (design document 5.6): generated candidates and analyst decisions. */
export function AttackPathsPanel({
  canEdit,
  exportedBy,
}: {
  canEdit: boolean;
  exportedBy: string | null;
}) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["attack-paths"],
    queryFn: () => listAttackPaths(),
    staleTime: 60_000,
  });
  const [status, setStatus] = useState<PathStatus | "open">("open");
  const [exposure, setExposure] = useState<string>("");
  const [vectorGroup, setVectorGroup] = useState<string>("");
  const [minRisk, setMinRisk] = useState(1);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draft, setDraft] = useState<AttackPath | null>(null);
  const [original, setOriginal] = useState<AttackPath | null>(null);

  const all = q.data?.paths ?? [];
  const shown = useMemo(
    () =>
      all.filter(
        (p) =>
          (status === "open" ? p.status !== "rejected" : p.status === status) &&
          (!exposure || p.entry.exposure === exposure) &&
          (!vectorGroup || (pathEntryVector(p)?.groups.includes(vectorGroup) ?? false)) &&
          (p.risk ?? 0) >= minRisk,
      ),
    [all, status, exposure, vectorGroup, minRisk],
  );
  const selected = all.find((p) => p.id === selectedId) ?? null;

  useEffect(() => {
    setDraft(selected ? structuredClone(stripRating(selected)) : null);
    setOriginal(selected ? stripRating(selected) : null);
  }, [selectedId, q.data]); // eslint-disable-line react-hooks/exhaustive-deps

  const save = useMutation({
    mutationFn: (v: { path: AttackPath; replaces: AttackPath | null }) =>
      saveAttackPath({ data: v }),
    onSuccess: async (r, v) => {
      if (r.graphError)
        toast.warning(`Saved. The Neo4j copy updates at the next sync (${r.graphError}).`);
      else toast.success(`Path ${v.path.status}`);
      await qc.invalidateQueries({ queryKey: ["attack-paths"] });
      await qc.invalidateQueries({ queryKey: findingsQuery.queryKey });
      setSelectedId(r.id);
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Save failed"),
  });

  const rated = draft ? ratePath(draft) : null;
  const decide = (next: PathStatus) => {
    if (!draft) return;
    const changed = original && pathKey(draft) !== original.id;
    save.mutate({
      path: { ...draft, status: next },
      replaces: changed && original ? original : null,
    });
  };

  if (q.isLoading) return <p className="text-sm text-muted-foreground">Generating attack paths…</p>;
  if (q.isError) return <p className="text-sm text-critical">{(q.error as Error).message}</p>;

  const counts = countBy(all);
  return (
    <div className="space-y-4">
      {!q.data?.graph && (
        <p className="rounded border border-primary/40 bg-primary/10 p-3 text-xs">
          Neo4j is not connected: candidate paths are generated from the topology graph, so only
          stored paths are listed.
        </p>
      )}
      {q.data?.error && <p className="text-xs text-critical">{q.data.error}</p>}
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-xs text-muted-foreground">
          {all.length} paths · {counts.accepted} accepted · {counts.candidate} candidates ·{" "}
          {counts.rejected} rejected
        </span>
        <select
          className="h-8 rounded border bg-background px-2 text-xs"
          value={status}
          aria-label="Status"
          onChange={(e) => setStatus(e.target.value as PathStatus | "open")}
        >
          <option value="open">Open (candidates + accepted)</option>
          <option value="candidate">Candidates</option>
          <option value="accepted">Accepted</option>
          <option value="rejected">Rejected</option>
        </select>
        <select
          className="h-8 rounded border bg-background px-2 text-xs"
          value={exposure}
          aria-label="Entry exposure"
          onChange={(e) => setExposure(e.target.value)}
        >
          <option value="">Any exposure</option>
          {EXPOSURES.map((x) => (
            <option key={x} value={x}>
              {x}
            </option>
          ))}
        </select>
        <select
          className="h-8 rounded border bg-background px-2 text-xs"
          value={vectorGroup}
          aria-label="Entry attack vector group"
          onChange={(e) => setVectorGroup(e.target.value)}
        >
          <option value="">Any attack vector</option>
          {taxonomy.config.groups.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
        <select
          className="h-8 rounded border bg-background px-2 text-xs"
          value={minRisk}
          aria-label="Minimum risk"
          onChange={(e) => setMinRisk(Number(e.target.value))}
        >
          {[1, 2, 3, 4, 5].map((r) => (
            <option key={r} value={r}>
              Risk ≥ {r}
            </option>
          ))}
        </select>
        <span className="ml-auto flex gap-2 text-[10px]">
          {(Object.keys(STATUS_COLOR) as (keyof typeof STATUS_COLOR)[]).map((s) => (
            <span key={s} className="flex items-center gap-1">
              <span
                className="inline-block h-2 w-2 rounded-full"
                style={{ background: STATUS_COLOR[s] }}
              />
              {s}
            </span>
          ))}
        </span>
      </div>

      <Panel title="Paths from entry points to assets">
        {shown.length === 0 ? (
          <p className="text-sm text-muted-foreground">No paths match the filters.</p>
        ) : (
          <AttackPathGraph
            paths={shown.slice(0, 60)}
            selectedId={selectedId}
            onSelect={setSelectedId}
          />
        )}
        {shown.length > 60 && (
          <p className="mt-1 text-xs text-muted-foreground">
            Graph shows the 60 highest-risk paths; the list below has all {shown.length}.
          </p>
        )}
      </Panel>

      <div className="grid gap-4 xl:grid-cols-[1fr_1fr]">
        <Panel title={`Ordered by risk value · ${shown.length}`}>
          <div className="max-h-[520px] overflow-auto">
            <DataTable head={["Risk", "Feasibility", "Entry point", "Steps", "Target", "Status"]}>
              {shown.map((p) => (
                <tr
                  key={p.id}
                  onClick={() => setSelectedId(p.id)}
                  className={"cursor-pointer " + (p.id === selectedId ? "bg-muted/60" : "")}
                >
                  <td>
                    <RiskBadge risk={p.risk} />
                  </td>
                  <td className="text-xs">
                    {p.feasibility ? FEASIBILITY_LABEL[p.feasibility] : "–"}
                  </td>
                  <td className="text-xs">
                    {p.entry.name}
                    <div className="flex items-center gap-1 text-[10px] text-muted-foreground">
                      {p.entry.exposure} <VectorTag id={pathEntryVector(p)?.id} />
                    </div>
                  </td>
                  <td>
                    <div className="flex gap-0.5">
                      {p.stepStatuses.map((s, i) => (
                        <span
                          key={i}
                          title={`${p.steps[i]?.location}: ${s}`}
                          className="inline-block h-2.5 w-2.5 rounded-full"
                          style={{ background: STATUS_COLOR[s] }}
                        />
                      ))}
                    </div>
                  </td>
                  <td className="text-xs">
                    {p.target.name}
                    <div className="text-[10px] text-muted-foreground">{p.target.impact}</div>
                  </td>
                  <td className="space-x-1 whitespace-nowrap">
                    <Tag tone={STATUS_TONE[p.status]}>{p.status}</Tag>
                    {p.reassess && <Tag tone="critical">reassess</Tag>}
                    {p.priorityRaised && <Tag tone="critical">KEV</Tag>}
                  </td>
                </tr>
              ))}
            </DataTable>
          </div>
        </Panel>

        {draft && rated ? (
          <PathEditor
            draft={draft}
            rated={rated}
            canEdit={canEdit}
            saving={save.isPending}
            identityChanged={!!original && pathKey(draft) !== original.id}
            onChange={setDraft}
            onDecide={decide}
            exportedBy={exportedBy}
          />
        ) : (
          <Panel title="Path">
            <p className="py-10 text-center text-sm text-muted-foreground">
              Select a path in the list or the graph to review it.
            </p>
          </Panel>
        )}
      </div>
    </div>
  );
}

function countBy(paths: PathList["paths"]) {
  return {
    accepted: paths.filter((p) => p.status === "accepted").length,
    candidate: paths.filter((p) => p.status === "candidate").length,
    rejected: paths.filter((p) => p.status === "rejected").length,
  };
}

function stripRating(p: RatedPath): AttackPath {
  const {
    feasibility: _f,
    risk: _r,
    stepStatuses: _s,
    reassess: _a,
    priorityRaised: _p,
    ...rest
  } = p;
  return rest;
}

function PathEditor({
  draft,
  rated,
  canEdit,
  saving,
  identityChanged,
  onChange,
  onDecide,
  exportedBy,
}: {
  draft: AttackPath;
  rated: RatedPath;
  canEdit: boolean;
  saving: boolean;
  identityChanged: boolean;
  onChange: (p: AttackPath) => void;
  onDecide: (s: PathStatus) => void;
  exportedBy: string | null;
}) {
  const setStep = (i: number, patch: Partial<AttackPath["steps"][number]>) =>
    onChange({ ...draft, steps: draft.steps.map((s, j) => (j === i ? { ...s, ...patch } : s)) });

  return (
    <Panel
      title={`${draft.entry.name} → ${draft.target.name}`}
      action={
        <select
          className="h-8 rounded border bg-background px-2 text-xs"
          aria-label="Export"
          value=""
          onChange={(e) => {
            const f = e.target.value;
            if (f === "json") downloadJson(`${rated.id}.json`, rated);
            else if (f) void exportReport(attackPathReport(rated, exportedBy), f as ReportFormat);
          }}
        >
          <option value="">Export to TARA report…</option>
          {REPORT_FORMATS.map((f) => (
            <option key={f.id} value={f.id}>
              {f.label}
            </option>
          ))}
          <option value="json">Path JSON</option>
        </select>
      }
    >
      <div className="grid grid-cols-2 gap-2 text-xs md:grid-cols-4">
        <Fact k="Risk value">
          <RiskBadge risk={rated.risk} />
        </Fact>
        <Fact k="Path feasibility">
          {rated.feasibility ? FEASIBILITY_LABEL[rated.feasibility] : "unrated"}
        </Fact>
        <Fact k="Impact">{draft.target.impact}</Fact>
        <Fact k="Status">
          <Tag tone={STATUS_TONE[draft.status]}>{draft.status}</Tag>
        </Fact>
      </div>
      <p className="mt-2 text-xs text-muted-foreground">{draft.target.damageScenario}</p>
      {rated.reassess && (
        <p className="mt-2 text-xs text-critical">
          Reassess: a vulnerability on this path was first seen after it was accepted (5.5.4).
        </p>
      )}
      {rated.priorityRaised && (
        <p className="mt-1 text-xs text-critical">
          An exploitable step has a KEV-listed vulnerability: finding priority is raised (5.6.3).
        </p>
      )}

      <div className="mt-3 grid gap-2 md:grid-cols-2">
        <Input
          className="h-8 text-xs"
          placeholder="Owner"
          value={draft.owner ?? ""}
          disabled={!canEdit}
          onChange={(e) => onChange({ ...draft, owner: e.target.value || null })}
        />
        <Input
          className="h-8 text-xs"
          placeholder="Threat scenario (TARA)"
          value={draft.threatScenario ?? ""}
          disabled={!canEdit}
          onChange={(e) => onChange({ ...draft, threatScenario: e.target.value || null })}
        />
      </div>

      <ol className="mt-3 space-y-2">
        <li className="text-xs">
          <span className="label-caps">Entry · {draft.entry.exposure}</span> {draft.entry.name}
        </li>
        {draft.steps.map((s, i) => {
          const st = rated.stepStatuses[i] ?? "theoretical";
          const f = stepFeasibilityOf(s);
          return (
            <li key={`${s.ecuId ?? s.location}-${i}`} className="rounded border p-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-muted-foreground">{i + 1}</span>
                <span className="font-medium">{s.location}</span>
                <span
                  className="rounded px-1 text-[10px]"
                  style={{ color: STATUS_COLOR[st], border: `1px solid ${STATUS_COLOR[st]}` }}
                >
                  {st}
                </span>
                <span className="text-muted-foreground">
                  {f ? FEASIBILITY_LABEL[f] : "unrated"}
                </span>
                {s.ecuId === null && <Tag>manual step</Tag>}
                {canEdit && s.ecuId === null && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto h-6 px-1"
                    aria-label="Remove step"
                    onClick={() =>
                      onChange({ ...draft, steps: draft.steps.filter((_, j) => j !== i) })
                    }
                  >
                    <Trash2 className="h-3 w-3" />
                  </Button>
                )}
              </div>
              {s.cves.length > 0 && (
                <div className="mt-1 flex flex-wrap gap-1">
                  {s.cves.slice(0, 6).map((c) => (
                    <Tag
                      key={`${c.id}-${c.component}`}
                      tone={c.kev ? "critical" : c.exploitMaturity ? "primary" : "muted"}
                    >
                      {c.id}
                      {c.kev ? " KEV" : c.exploitMaturity ? ` ${c.exploitMaturity}` : ""}
                    </Tag>
                  ))}
                  {s.cves.length > 6 && <Tag>+{s.cves.length - 6} more</Tag>}
                </div>
              )}
              <div className="mt-2 grid gap-1 sm:grid-cols-5">
                {(Object.keys(POTENTIAL_FACTORS) as PotentialFactor[]).map((k) => (
                  <label key={k} className="flex flex-col gap-0.5">
                    <span className="text-[10px] text-muted-foreground">
                      {POTENTIAL_FACTORS[k].label}
                    </span>
                    <select
                      className="h-7 rounded border bg-background px-1"
                      value={s.potential[k]}
                      disabled={!canEdit}
                      onChange={(e) =>
                        setStep(i, { potential: { ...s.potential, [k]: e.target.value } })
                      }
                    >
                      {POTENTIAL_FACTORS[k].options.map(([code, label, pts]) => (
                        <option key={code} value={code}>
                          {label} ({pts})
                        </option>
                      ))}
                    </select>
                  </label>
                ))}
              </div>
              <div className="mt-1 grid gap-1 sm:grid-cols-2">
                <Input
                  className="h-7 font-mono text-xs"
                  placeholder="Technique (T0866, ATM-T0001)"
                  value={s.technique ?? ""}
                  disabled={!canEdit}
                  onChange={(e) => setStep(i, { technique: e.target.value.trim() || null })}
                />
                <Input
                  className="h-7 text-xs"
                  placeholder="Note"
                  value={s.note ?? ""}
                  disabled={!canEdit}
                  onChange={(e) => setStep(i, { note: e.target.value || null })}
                />
              </div>
              <div className="mt-1 text-[10px] text-muted-foreground">
                IDS rule: {s.idsRule ?? "none (no IDS rules yet; step cannot be observed)"}
              </div>
            </li>
          );
        })}
        <li className="text-xs">
          <span className="label-caps">Target · {draft.target.impact}</span> {draft.target.name}
        </li>
      </ol>

      {canEdit && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="ghost"
            className="h-7 text-xs"
            onClick={() =>
              onChange({
                ...draft,
                steps: [
                  ...draft.steps,
                  {
                    ecuId: null,
                    location: "Manual step",
                    technique: null,
                    cves: [],
                    potential: {
                      time: "m1",
                      expertise: "expert",
                      knowledge: "restricted",
                      window: "moderate",
                      equipment: "specialized",
                    },
                    idsRule: null,
                    note: null,
                  },
                ],
              })
            }
          >
            <Plus className="mr-1 h-3 w-3" /> Add step not in the topology
          </Button>
          <span className="ml-auto" />
          <Button
            size="sm"
            variant="outline"
            disabled={saving}
            onClick={() => onDecide("rejected")}
          >
            Reject
          </Button>
          <Button size="sm" disabled={saving} onClick={() => onDecide("accepted")}>
            {saving ? "Saving…" : draft.status === "accepted" ? "Save" : "Accept"}
          </Button>
        </div>
      )}
      {identityChanged && (
        <p className="mt-2 text-[10px] text-muted-foreground">
          The steps changed, so this is saved as a new path and the original candidate is marked
          rejected (a path is identified by entry point, ordered steps and target).
        </p>
      )}
    </Panel>
  );
}

function Fact({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="rounded border p-2">
      <div className="label-caps !text-[9px]">{k}</div>
      <div className="mt-0.5">{children}</div>
    </div>
  );
}
