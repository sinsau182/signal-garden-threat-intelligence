import { Fragment, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  deleteIncident,
  listIncidentCandidates,
  listIncidents,
  saveIncident,
  type IncidentWithImpact,
} from "@/lib/clear-web.functions";
import {
  INCIDENT_KINDS,
  INCIDENT_SEVERITIES,
  RELEVANCE_LEVELS,
  incidentSeverity,
  type IncidentInput,
  type Relevance,
} from "@/lib/clear-web";
import { taxonomy } from "@/lib/attack-vectors";
import { fileStamp, writeWorkbook } from "@/lib/export";
import { DataTable, Panel, SevBadge, Stat, Tag } from "@/components/vsoc/ui";
import { VectorSelect, VectorTag } from "@/components/vsoc/AttackVectors";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

const REL_TONE: Record<Relevance, "critical" | "high" | "primary" | "intel" | "muted"> = {
  extremely_high: "critical",
  high: "high",
  medium: "primary",
  low: "intel",
  none: "muted",
};
const relLabel = (r: Relevance) => r.replace("_", " ");
const select = "h-9 rounded border bg-background px-2 text-sm";

const incidentsKey = ["clear-web-incidents"] as const;
const candidatesKey = ["clear-web-candidates"] as const;

/**
 * Threat intel › Clear web: curated automotive incidents and news, each joined to our fleet
 * (IDS detections on the same attack vector, topology exposure, CVEs in our SBOMs).
 */
export function ClearWebIncidents({ canEdit }: { canEdit: boolean }) {
  const qc = useQueryClient();
  const list = useQuery({
    queryKey: incidentsKey,
    queryFn: () => listIncidents(),
    staleTime: 60_000,
  });
  const [kind, setKind] = useState("");
  const [sev, setSev] = useState("");
  const [rel, setRel] = useState("");
  const [vector, setVector] = useState("");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [editing, setEditing] = useState<IncidentInput | null>(null);

  const all = useMemo(() => list.data?.incidents ?? [], [list.data]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return all.filter(
      (i) =>
        (!kind || i.kind === kind) &&
        (!sev || incidentSeverity(i) === sev) &&
        (!rel || i.impact.relevance === rel) &&
        (!vector ||
          i.attackVectors.includes(vector) ||
          i.attackVectors.some((v) => taxonomy.vectors.get(v)?.groups.includes(vector))) &&
        (!needle ||
          [
            i.title,
            i.description,
            i.sourceName,
            ...i.relatedCves,
            ...i.affectedOems,
            ...i.affectedModels,
          ]
            .join(" ")
            .toLowerCase()
            .includes(needle)),
    );
  }, [all, kind, sev, rel, vector, q]);

  const remove = useMutation({
    mutationFn: (id: string) => deleteIncident({ data: { id } }),
    onSuccess: () => {
      toast.success("Incident deleted");
      void qc.invalidateQueries({ queryKey: incidentsKey });
      void qc.invalidateQueries({ queryKey: candidatesKey });
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Delete failed"),
  });

  const detected = all.filter((i) => i.impact.detections > 0).length;
  const relevant = all.filter((i) =>
    ["extremely_high", "high"].includes(i.impact.relevance),
  ).length;
  const windowDays = list.data?.windowDays ?? 30;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Incidents" value={all.filter((i) => i.kind === "incident").length} />
        <Stat label="News" value={all.filter((i) => i.kind === "news").length} tone="intel" />
        <Stat
          label="Seen in our fleet"
          value={detected}
          hint={`IDS events on the same vector, last ${windowDays} days`}
          tone="critical"
        />
        <Stat
          label="High relevance"
          value={relevant}
          hint="extremely high or high"
          tone="critical"
        />
      </div>

      <Panel
        title={`Clear web incidents · ${rows.length}${rows.length !== all.length ? ` of ${all.length}` : ""}`}
        action={
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={rows.length === 0}
              onClick={() => void exportIncidents(rows)}
            >
              Export Excel
            </Button>
            {canEdit && (
              <Button size="sm" onClick={() => setEditing(blankIncident())}>
                Add incident
              </Button>
            )}
          </div>
        }
      >
        <div className="mb-3 flex flex-wrap gap-2">
          <select
            className={select}
            aria-label="Type"
            value={kind}
            onChange={(e) => setKind(e.target.value)}
          >
            <option value="">Incidents and news</option>
            {INCIDENT_KINDS.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>
          <select
            className={select}
            aria-label="Severity"
            value={sev}
            onChange={(e) => setSev(e.target.value)}
          >
            <option value="">All severities</option>
            {INCIDENT_SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            className={select}
            aria-label="Relevance"
            value={rel}
            onChange={(e) => setRel(e.target.value)}
          >
            <option value="">Any relevance</option>
            {RELEVANCE_LEVELS.map((r) => (
              <option key={r} value={r}>
                {relLabel(r)}
              </option>
            ))}
          </select>
          <VectorSelect value={vector} onChange={setVector} />
          <Input
            className="w-64"
            value={q}
            placeholder="Words, CVE, OEM or model"
            onChange={(e) => setQ(e.target.value)}
          />
        </div>

        {list.isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : list.data?.error ? (
          <p className="text-sm text-critical">
            Could not read incidents: {list.data.error}. Apply migration 0006_clear_web_incidents.
          </p>
        ) : rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">No incidents match this filter.</p>
        ) : (
          <DataTable head={["Date", "Incident", "Severity", "Relevance", "Our fleet"]}>
            {rows.map((i) => {
              const isOpen = open === i.id;
              return (
                <Fragment key={i.id}>
                  <tr
                    className={`cursor-pointer ${i.impact.detections > 0 ? "bg-critical/5" : ""}`}
                    onClick={() => setOpen(isOpen ? null : i.id)}
                  >
                    <td className="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                      {i.occurredAt}
                      <div>{i.kind === "news" ? <Tag>news</Tag> : null}</div>
                    </td>
                    <td className="max-w-xl">
                      <div className="text-sm font-medium">{i.title}</div>
                      <div className="text-[11px] text-muted-foreground">
                        {[i.sourceName, i.affectedOems.join(", "), i.affectedModels.join(", ")]
                          .filter(Boolean)
                          .join(" · ")}
                      </div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {i.attackVectors.map((v) => (
                          <VectorTag key={v} id={v} />
                        ))}
                      </div>
                    </td>
                    <td>
                      <SevBadge sev={incidentSeverity(i)}>
                        {incidentSeverity(i)}
                        {i.baseScore !== null ? ` ${i.baseScore.toFixed(1)}` : ""}
                      </SevBadge>
                    </td>
                    <td title={i.impact.reasons.join("\n")}>
                      <Tag tone={REL_TONE[i.impact.relevance]}>{relLabel(i.impact.relevance)}</Tag>
                    </td>
                    <td className="text-xs">
                      <FleetCell i={i} />
                    </td>
                  </tr>
                  {isOpen && (
                    <tr>
                      <td colSpan={5} className="bg-muted/30">
                        <IncidentDetail
                          i={i}
                          canEdit={canEdit}
                          onEdit={() => setEditing(toInput(i))}
                          onDelete={() => {
                            if (window.confirm(`Delete "${i.title}"?`)) remove.mutate(i.id);
                          }}
                        />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </DataTable>
        )}
      </Panel>

      <Candidates canEdit={canEdit} onPromote={setEditing} />

      {editing && <IncidentForm initial={editing} onClose={() => setEditing(null)} />}
    </div>
  );
}

function FleetCell({ i }: { i: IncidentWithImpact }) {
  const f = i.impact;
  if (f.detections === 0 && f.exposedPlatforms.length === 0 && f.cveHits.length === 0)
    return <span className="text-muted-foreground">no match</span>;
  return (
    <div className="space-y-0.5">
      {f.detections > 0 && (
        <div className="font-semibold text-critical">
          {f.detections} events · {f.detectedVehicles} vehicle{f.detectedVehicles === 1 ? "" : "s"}
        </div>
      )}
      {f.cveHits.length > 0 && (
        <div className="text-critical">{f.cveHits.length} CVE in our SBOMs</div>
      )}
      {f.exposedPlatforms.length > 0 && (
        <div className="text-muted-foreground">exposed: {f.exposedPlatforms.join(", ")}</div>
      )}
    </div>
  );
}

function IncidentDetail({
  i,
  canEdit,
  onEdit,
  onDelete,
}: {
  i: IncidentWithImpact;
  canEdit: boolean;
  onEdit: () => void;
  onDelete: () => void;
}) {
  return (
    <div className="grid gap-4 py-2 text-sm lg:grid-cols-2">
      <div className="space-y-2">
        {i.description && <p>{i.description}</p>}
        {i.suggestion && (
          <div>
            <div className="label-caps">Suggested action</div>
            <p className="text-sm">{i.suggestion}</p>
          </div>
        )}
        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
          {i.targetComponents.length > 0 && (
            <>
              <dt className="text-muted-foreground">target components</dt>
              <dd>{i.targetComponents.join(", ")}</dd>
            </>
          )}
          {i.relatedCves.length > 0 && (
            <>
              <dt className="text-muted-foreground">CVEs</dt>
              <dd className="font-mono">
                {i.relatedCves.map((c) => (
                  <span
                    key={c}
                    className={`mr-2 ${i.impact.cveHits.includes(c) ? "font-semibold text-critical" : ""}`}
                  >
                    {c}
                  </span>
                ))}
              </dd>
            </>
          )}
          {i.techniques.length > 0 && (
            <>
              <dt className="text-muted-foreground">techniques</dt>
              <dd className="font-mono">{i.techniques.join(", ")}</dd>
            </>
          )}
          <dt className="text-muted-foreground">source</dt>
          <dd>
            {i.url ? (
              <a href={i.url} target="_blank" rel="noreferrer noopener" className="text-primary">
                {i.sourceName || i.url}
              </a>
            ) : (
              i.sourceName || "—"
            )}
          </dd>
          <dt className="text-muted-foreground">updated</dt>
          <dd>
            {i.updatedAt.slice(0, 10)}
            {i.updatedBy ? ` by ${i.updatedBy}` : ""}
          </dd>
        </dl>
      </div>
      <div className="space-y-2">
        <div className="label-caps">Why this relevance</div>
        <ul className="list-disc space-y-1 pl-5 text-xs">
          {i.impact.reasons.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
        {i.impact.lastDetectedAt && (
          <p className="text-xs text-muted-foreground">
            Last matching detection {i.impact.lastDetectedAt.replace("T", " ").slice(0, 16)} UTC
          </p>
        )}
        {canEdit && (
          <div className="flex gap-2 pt-2">
            <Button size="sm" variant="outline" onClick={onEdit}>
              Edit
            </Button>
            <Button size="sm" variant="outline" onClick={onDelete}>
              Delete
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}

/** Feed items whose text names an attack vector and that are not yet incidents. */
function Candidates({
  canEdit,
  onPromote,
}: {
  canEdit: boolean;
  onPromote: (d: IncidentInput) => void;
}) {
  const [show, setShow] = useState(false);
  const c = useQuery({
    queryKey: candidatesKey,
    queryFn: () => listIncidentCandidates(),
    staleTime: 5 * 60_000,
    enabled: show,
  });
  const items = c.data?.candidates ?? [];
  return (
    <Panel
      title="From the feeds · automotive items to review"
      action={
        <Button size="sm" variant="outline" onClick={() => setShow((s) => !s)}>
          {show ? "Hide" : "Show"}
        </Button>
      }
    >
      {!show ? (
        <p className="text-sm text-muted-foreground">
          Ingested feed items from the last 90 days that name an attack vector. Promote the ones
          that matter to a curated incident.
        </p>
      ) : c.isLoading ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : c.data?.error ? (
        <p className="text-sm text-critical">Could not read feed items: {c.data.error}</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">No new automotive items in the feeds.</p>
      ) : (
        <div className="max-h-[28rem] overflow-y-auto">
          <DataTable head={["Published", "Feed", "Item", "Vectors", ""]}>
            {items.map(({ draft, feed }) => (
              <tr key={draft.sourceRef}>
                <td className="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                  {draft.occurredAt}
                </td>
                <td className="text-xs">{feed}</td>
                <td className="max-w-xl text-sm">
                  {draft.url ? (
                    <a
                      href={draft.url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="hover:text-primary"
                    >
                      {draft.title}
                    </a>
                  ) : (
                    draft.title
                  )}
                </td>
                <td>
                  <div className="flex flex-wrap gap-1">
                    {draft.attackVectors.slice(0, 4).map((v) => (
                      <VectorTag key={v} id={v} />
                    ))}
                  </div>
                </td>
                <td>
                  {canEdit && (
                    <Button size="sm" variant="outline" onClick={() => onPromote(draft)}>
                      Promote
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </DataTable>
        </div>
      )}
    </Panel>
  );
}

// ---------- Form ----------

const blankIncident = (): IncidentInput => ({
  kind: "incident",
  title: "",
  description: "",
  occurredAt: new Date().toISOString().slice(0, 10),
  sourceName: "",
  url: null,
  severity: "medium",
  baseScore: null,
  attackVectors: [],
  relatedCves: [],
  affectedOems: [],
  affectedModels: [],
  targetComponents: [],
  techniques: [],
  suggestion: "",
  sourceRef: null,
});

const toInput = (i: IncidentWithImpact): IncidentInput => ({
  id: i.id,
  kind: i.kind,
  title: i.title,
  description: i.description,
  occurredAt: i.occurredAt,
  sourceName: i.sourceName,
  url: i.url,
  severity: i.severity,
  baseScore: i.baseScore,
  attackVectors: i.attackVectors,
  relatedCves: i.relatedCves,
  affectedOems: i.affectedOems,
  affectedModels: i.affectedModels,
  targetComponents: i.targetComponents,
  techniques: i.techniques,
  suggestion: i.suggestion,
  sourceRef: i.sourceRef,
});

const splitList = (s: string) =>
  s
    .split(/[,\n]/)
    .map((x) => x.trim())
    .filter(Boolean);

function IncidentForm({ initial, onClose }: { initial: IncidentInput; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState(initial);
  const [lists, setLists] = useState({
    relatedCves: initial.relatedCves.join(", "),
    affectedOems: initial.affectedOems.join(", "),
    affectedModels: initial.affectedModels.join(", "),
    targetComponents: initial.targetComponents.join(", "),
    techniques: initial.techniques.join(", "),
  });
  const set = <K extends keyof IncidentInput>(k: K, v: IncidentInput[K]) =>
    setF((p) => ({ ...p, [k]: v }));
  const save = useMutation({
    mutationFn: () =>
      saveIncident({
        data: {
          ...f,
          url: f.url?.trim() ? f.url.trim() : null,
          relatedCves: splitList(lists.relatedCves),
          affectedOems: splitList(lists.affectedOems),
          affectedModels: splitList(lists.affectedModels),
          targetComponents: splitList(lists.targetComponents),
          techniques: splitList(lists.techniques),
        },
      }),
    onSuccess: () => {
      toast.success(f.id ? "Incident updated" : "Incident added");
      void qc.invalidateQueries({ queryKey: incidentsKey });
      void qc.invalidateQueries({ queryKey: candidatesKey });
      onClose();
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Save failed"),
  });
  const toggleVector = (id: string) =>
    set(
      "attackVectors",
      f.attackVectors.includes(id)
        ? f.attackVectors.filter((v) => v !== id)
        : [...f.attackVectors, id],
    );
  const field = "space-y-1 text-xs";

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90vh] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{f.id ? "Edit incident" : "New clear web incident"}</DialogTitle>
          <DialogDescription>
            Tag the attack vectors and CVEs: they drive the match against our IDS events, topology
            and SBOMs.
          </DialogDescription>
        </DialogHeader>
        <form
          className="grid gap-3 sm:grid-cols-2"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <label className={`${field} sm:col-span-2`}>
            <span>Title</span>
            <Input
              required
              minLength={3}
              maxLength={200}
              value={f.title}
              onChange={(e) => set("title", e.target.value)}
            />
          </label>
          <label className={field}>
            <span>Type</span>
            <select
              className={`${select} w-full`}
              value={f.kind}
              onChange={(e) => set("kind", e.target.value as IncidentInput["kind"])}
            >
              {INCIDENT_KINDS.map((k) => (
                <option key={k}>{k}</option>
              ))}
            </select>
          </label>
          <label className={field}>
            <span>Date</span>
            <Input
              type="date"
              required
              value={f.occurredAt}
              onChange={(e) => set("occurredAt", e.target.value)}
            />
          </label>
          <label className={field}>
            <span>Severity</span>
            <select
              className={`${select} w-full`}
              value={f.severity}
              onChange={(e) => set("severity", e.target.value as IncidentInput["severity"])}
            >
              {INCIDENT_SEVERITIES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
          <label className={field}>
            <span>Base score 0–10 (optional, overrides severity)</span>
            <Input
              type="number"
              min={0}
              max={10}
              step={0.1}
              value={f.baseScore ?? ""}
              onChange={(e) =>
                set("baseScore", e.target.value === "" ? null : Number(e.target.value))
              }
            />
          </label>
          <label className={field}>
            <span>Source name</span>
            <Input
              maxLength={120}
              value={f.sourceName}
              onChange={(e) => set("sourceName", e.target.value)}
            />
          </label>
          <label className={field}>
            <span>Source link</span>
            <Input type="url" value={f.url ?? ""} onChange={(e) => set("url", e.target.value)} />
          </label>
          <label className={`${field} sm:col-span-2`}>
            <span>Description</span>
            <Textarea
              rows={3}
              maxLength={4000}
              value={f.description}
              onChange={(e) => set("description", e.target.value)}
            />
          </label>
          <div className={`${field} sm:col-span-2`}>
            <span>Attack vectors</span>
            <div className="grid max-h-48 gap-x-4 overflow-y-auto rounded border p-2 sm:grid-cols-2">
              {taxonomy.config.vectors.map((v) => (
                <label key={v.id} className="flex items-center gap-2" title={v.groups.join(", ")}>
                  <input
                    type="checkbox"
                    checked={f.attackVectors.includes(v.id)}
                    onChange={() => toggleVector(v.id)}
                  />
                  {v.name}
                </label>
              ))}
            </div>
          </div>
          {(
            [
              ["relatedCves", "CVEs (comma separated)"],
              ["techniques", "ATT&CK or Auto-ISAC ids (T0866, ATM-T0001)"],
              ["affectedOems", "Affected OEMs / vendors"],
              ["affectedModels", "Affected models"],
              ["targetComponents", "Target components"],
            ] as const
          ).map(([k, label]) => (
            <label key={k} className={field}>
              <span>{label}</span>
              <Input
                value={lists[k]}
                onChange={(e) => setLists((p) => ({ ...p, [k]: e.target.value }))}
              />
            </label>
          ))}
          <label className={`${field} sm:col-span-2`}>
            <span>Suggested action</span>
            <Textarea
              rows={2}
              maxLength={2000}
              value={f.suggestion}
              onChange={(e) => set("suggestion", e.target.value)}
            />
          </label>
          <DialogFooter className="sm:col-span-2">
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending ? "Saving…" : "Save"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

async function exportIncidents(rows: IncidentWithImpact[]) {
  await writeWorkbook(`vsoc-clear-web-incidents-${fileStamp()}.xlsx`, [
    {
      name: "Incidents",
      rows: rows.map((i) => ({
        Date: i.occurredAt,
        Type: i.kind,
        Title: i.title,
        Severity: incidentSeverity(i),
        "Base score": i.baseScore ?? "",
        Relevance: relLabel(i.impact.relevance),
        "Attack vectors": i.attackVectors.join(", "),
        CVEs: i.relatedCves.join(", "),
        "CVEs in our SBOMs": i.impact.cveHits.join(", "),
        "IDS events": i.impact.detections,
        "Vehicles detected": i.impact.detectedVehicles,
        "Exposed platforms": i.impact.exposedPlatforms.join(", "),
        OEMs: i.affectedOems.join(", "),
        Models: i.affectedModels.join(", "),
        Source: i.sourceName,
        URL: i.url ?? "",
        Why: i.impact.reasons.join("; "),
        Suggestion: i.suggestion,
      })),
    },
  ]);
}
