import { createFileRoute, Link, useRouteContext } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import { queryOptions, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ChevronDown, ChevronRight, Plus, Trash2, Wand2 } from "lucide-react";
import * as z from "zod";
import {
  blankNode,
  countNodes,
  criticalPath,
  feasibility,
  FEASIBILITY,
  FEASIBILITY_LABEL,
  generateTree,
  NODE_KINDS,
  NODE_KIND_LABEL,
  POTENTIAL_FACTORS,
  potentialPoints,
  R155_THREATS,
  treeProblems,
  updateNode,
  type AttackNode,
  type AttackTree,
  type Feasibility,
  type NodeKind,
  type PotentialFactor,
} from "@/lib/attack-tree";
import {
  deleteAttackTree,
  getAttackTree,
  listAttackTrees,
  saveAttackTree,
} from "@/lib/attack-tree.functions";
import { canEditAttackTrees } from "@/lib/auth/roles";
import { products, type Sev } from "@/lib/data";
import { attackTreeReport } from "@/lib/reports";
import { downloadJson, exportReport, REPORT_FORMATS, type ReportFormat } from "@/lib/export";
import { useFindings } from "@/hooks/use-findings";
import { PageHeader, Panel, SevBadge, Tag } from "@/components/vsoc/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

const search = z.object({ product: z.string().optional().catch(undefined) });

export const Route = createFileRoute("/_authenticated/attack-trees")({
  validateSearch: (s) => search.parse(s),
  head: () => ({
    meta: [
      { title: "Attack trees — vSOC" },
      {
        name: "description",
        content:
          "Attack path analysis and attack feasibility per product (ISO/SAE 21434 clause 15).",
      },
      { property: "og:title", content: "Attack trees — vSOC" },
      { property: "og:description", content: "Attack trees stored in Neo4j." },
    ],
  }),
  component: AttackTrees,
});

const treesQuery = (productId: string) =>
  queryOptions({
    queryKey: ["attack-trees", productId],
    queryFn: () => listAttackTrees({ data: { productId } }),
    staleTime: 30_000,
  });

/** Feasibility shown with the severity colours: an easy attack is the most severe. */
const FEAS_SEV: Record<Feasibility, Sev> = {
  high: "critical",
  medium: "high",
  low: "medium",
  "very-low": "low",
};

function FeasBadge({ f }: { f: Feasibility | null }) {
  return f ? <SevBadge sev={FEAS_SEV[f]}>{FEASIBILITY_LABEL[f]}</SevBadge> : <Tag>unrated</Tag>;
}

function AttackTrees() {
  const { user } = useRouteContext({ from: "/_authenticated" });
  const canEdit = canEditAttackTrees(user);
  const nav = Route.useNavigate();
  const productId = Route.useSearch().product ?? products[0]!.id;
  const product = products.find((p) => p.id === productId) ?? products[0]!;
  const list = useQuery(treesQuery(product.id));
  const [draft, setDraft] = useState<AttackTree | null>(null);
  const [dirty, setDirty] = useState(false);
  const { findings } = useFindings();
  const qc = useQueryClient();

  useEffect(() => {
    setDraft(null);
    setDirty(false);
  }, [product.id]);

  const configured = list.data?.configured ?? true;
  const trees = list.data?.configured ? list.data.data : [];

  const open = useMutation({
    mutationFn: (id: string) => getAttackTree({ data: { id } }),
    onSuccess: (t) => {
      setDraft(t);
      setDirty(false);
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Could not open the tree"),
  });

  const save = useMutation({
    mutationFn: (t: AttackTree) => saveAttackTree({ data: t }),
    onSuccess: async (r) => {
      setDraft((d) => (d ? { ...d, version: r.version, updatedAt: new Date().toISOString() } : d));
      setDirty(false);
      toast.success(`Saved version ${r.version}`);
      await qc.invalidateQueries({ queryKey: ["attack-trees", product.id] });
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Save failed"),
  });

  const remove = useMutation({
    mutationFn: (id: string) => deleteAttackTree({ data: { id } }),
    onSuccess: async () => {
      setDraft(null);
      toast.success("Attack tree deleted");
      await qc.invalidateQueries({ queryKey: ["attack-trees", product.id] });
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : "Delete failed"),
  });

  const startNew = (generated: boolean) => {
    if (dirty && !window.confirm("Discard unsaved changes?")) return;
    const root = generated
      ? generateTree(
          product,
          findings.filter((f) => f.product === product.id),
        )
      : { ...blankNode("or", `Compromise ${product.name}`), children: [] };
    setDraft({
      id: crypto.randomUUID(),
      productId: product.id,
      name: generated ? `${product.name} threat model` : "New attack tree",
      description: generated
        ? "Draft generated from R155 Annex 5 threat categories and this product's known vulnerabilities. Review every rating."
        : null,
      version: 0,
      updatedAt: null,
      updatedBy: null,
      root,
    });
    setDirty(true);
  };

  const edit = (fn: (t: AttackTree) => AttackTree) => {
    setDraft((d) => (d ? fn(d) : d));
    setDirty(true);
  };

  return (
    <>
      <PageHeader
        eyebrow="TARA · ISO/SAE 21434 clause 15"
        title="Attack trees"
        desc="Decompose attack goals into AND/OR paths, rate each step by attack potential and see the feasibility of the goal. Trees are stored as a graph in Neo4j and linked to CVEs and ATT&CK techniques."
        right={
          <select
            className="h-9 rounded border bg-background px-2 text-sm"
            value={product.id}
            aria-label="Product"
            onChange={(e) => {
              if (dirty && !window.confirm("Discard unsaved changes?")) return;
              void nav({ search: { product: e.target.value } });
            }}
          >
            {products.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        }
      />
      {!configured && (
        <div className="mb-4 rounded border border-primary/40 bg-primary/10 p-3 text-sm">
          <div className="font-medium">Neo4j is not connected</div>
          <p className="mt-1 text-xs text-muted-foreground">
            {list.data && !list.data.configured ? list.data.error : ""} Start it with{" "}
            <code className="font-mono">
              docker compose -f infra/neo4j/docker-compose.yml --env-file infra/neo4j/.env up -d
            </code>{" "}
            (see infra/neo4j/README.md). You can still draft a tree here and export it.
          </p>
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-[260px_1fr]">
        <Panel title={`Trees · ${product.name}`}>
          {canEdit && (
            <div className="mb-3 flex flex-col gap-2">
              <Button size="sm" onClick={() => startNew(true)}>
                <Wand2 className="mr-1 h-3.5 w-3.5" /> Generate from findings
              </Button>
              <Button size="sm" variant="outline" onClick={() => startNew(false)}>
                <Plus className="mr-1 h-3.5 w-3.5" /> Blank tree
              </Button>
            </div>
          )}
          {list.isLoading ? (
            <p className="text-sm text-muted-foreground">Loading…</p>
          ) : list.data?.configured && list.data.error ? (
            <p className="text-xs text-critical">{list.data.error}</p>
          ) : trees.length === 0 ? (
            <p className="text-sm text-muted-foreground">No saved trees for this product.</p>
          ) : (
            <ul className="space-y-1">
              {trees.map((t) => (
                <li key={t.id}>
                  <button
                    type="button"
                    className={
                      "w-full rounded border p-2 text-left text-sm hover:border-primary/60 " +
                      (draft?.id === t.id ? "border-primary bg-primary/10" : "")
                    }
                    onClick={() => {
                      if (dirty && !window.confirm("Discard unsaved changes?")) return;
                      open.mutate(t.id);
                    }}
                  >
                    <div className="font-medium">{t.name}</div>
                    <div className="mt-1 flex items-center gap-2 text-[11px] text-muted-foreground">
                      <FeasBadge f={t.feasibility} /> {t.nodes} nodes · v{t.version}
                    </div>
                  </button>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-4 text-[11px] text-muted-foreground">
            Known vulnerabilities come from the product's SBOM on{" "}
            <Link to="/products/$id" params={{ id: product.id }} className="text-primary">
              Products & SBOM
            </Link>
            .
          </p>
        </Panel>
        {draft ? (
          <TreeEditor
            tree={draft}
            dirty={dirty}
            canEdit={canEdit}
            canSave={configured}
            saving={save.isPending}
            onChange={edit}
            onSave={() => {
              const problems = treeProblems(draft.root);
              if (problems.length) {
                toast.error(problems[0]!);
                return;
              }
              save.mutate(draft);
            }}
            onDelete={() => {
              if (draft.version === 0) {
                setDraft(null);
                setDirty(false);
              } else if (window.confirm(`Delete "${draft.name}"? This cannot be undone.`))
                remove.mutate(draft.id);
            }}
            exportedBy={user.email ?? user.name}
          />
        ) : (
          <Panel>
            <p className="py-12 text-center text-sm text-muted-foreground">
              Open a tree, or{" "}
              {canEdit
                ? "generate one from this product's findings."
                : "ask a product security engineer to create one."}
            </p>
          </Panel>
        )}
      </div>
    </>
  );
}

function TreeEditor({
  tree,
  dirty,
  canEdit,
  canSave,
  saving,
  onChange,
  onSave,
  onDelete,
  exportedBy,
}: {
  tree: AttackTree;
  dirty: boolean;
  canEdit: boolean;
  canSave: boolean;
  saving: boolean;
  onChange: (fn: (t: AttackTree) => AttackTree) => void;
  onSave: () => void;
  onDelete: () => void;
  exportedBy: string | null;
}) {
  const overall = feasibility(tree.root);
  const path = useMemo(() => criticalPath(tree.root), [tree.root]);
  const problems = useMemo(() => treeProblems(tree.root), [tree.root]);
  const setNode = (id: string, fn: (n: AttackNode) => AttackNode | null) =>
    onChange((t) => ({ ...t, root: updateNode(t.root, id, fn) }));

  return (
    <div className="space-y-4">
      <Panel
        title={
          tree.version === 0
            ? "Unsaved draft"
            : `Version ${tree.version}${dirty ? " · edited" : ""}`
        }
        action={
          <div className="flex flex-wrap items-center gap-2">
            <select
              className="h-8 rounded border bg-background px-2 text-xs"
              aria-label="Export"
              value=""
              onChange={(e) => {
                const f = e.target.value;
                if (f === "graph-json") downloadJson(`attack-tree-${tree.id}.json`, tree);
                else if (f)
                  void exportReport(attackTreeReport(tree, exportedBy), f as ReportFormat);
              }}
            >
              <option value="">Export…</option>
              {REPORT_FORMATS.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.label} report
                </option>
              ))}
              <option value="graph-json">Tree JSON</option>
            </select>
            {canEdit && (
              <>
                <Button size="sm" variant="outline" onClick={onDelete}>
                  <Trash2 className="mr-1 h-3.5 w-3.5" />{" "}
                  {tree.version === 0 ? "Discard" : "Delete"}
                </Button>
                <Button size="sm" disabled={!canSave || !dirty || saving} onClick={onSave}>
                  {saving ? "Saving…" : "Save to Neo4j"}
                </Button>
              </>
            )}
          </div>
        }
      >
        <div className="grid gap-3 md:grid-cols-[1fr_auto]">
          <div className="space-y-2">
            <Input
              value={tree.name}
              disabled={!canEdit}
              aria-label="Tree name"
              onChange={(e) => onChange((t) => ({ ...t, name: e.target.value }))}
            />
            <Textarea
              value={tree.description ?? ""}
              disabled={!canEdit}
              rows={2}
              placeholder="Scope, assumptions, item boundary…"
              aria-label="Description"
              onChange={(e) => onChange((t) => ({ ...t, description: e.target.value || null }))}
            />
          </div>
          <div className="min-w-48 rounded border p-3 text-sm">
            <div className="label-caps">Goal feasibility</div>
            <div className="mt-1">
              <FeasBadge f={overall} />
            </div>
            <div className="mt-2 text-xs text-muted-foreground">{countNodes(tree.root)} nodes</div>
          </div>
        </div>
        {problems.length > 0 && (
          <ul className="mt-2 list-disc pl-5 text-xs text-critical">
            {problems.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        )}
        {path.length > 0 && (
          <div className="mt-3 text-xs">
            <span className="label-caps">Critical path </span>
            {path.map((n, i) => (
              <span key={n.id}>
                {i > 0 && <span className="text-intel"> + </span>}
                {n.label}
              </span>
            ))}
          </div>
        )}
      </Panel>
      <Panel title="Tree">
        <NodeView node={tree.root} depth={0} canEdit={canEdit} setNode={setNode} isRoot />
      </Panel>
    </div>
  );
}

function NodeView({
  node,
  depth,
  canEdit,
  setNode,
  isRoot = false,
}: {
  node: AttackNode;
  depth: number;
  canEdit: boolean;
  setNode: (id: string, fn: (n: AttackNode) => AttackNode | null) => void;
  isRoot?: boolean;
}) {
  const [open, setOpen] = useState(true);
  const [details, setDetails] = useState(false);
  const f = feasibility(node);
  const patch = (p: Partial<AttackNode>) => setNode(node.id, (n) => ({ ...n, ...p }));
  const gate = node.kind !== "step";

  return (
    <div className={depth > 0 ? "ml-4 border-l border-border pl-3" : ""}>
      <div className="flex flex-wrap items-center gap-2 py-1">
        {gate ? (
          <button
            type="button"
            aria-label={open ? "Collapse" : "Expand"}
            onClick={() => setOpen(!open)}
          >
            {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
          </button>
        ) : (
          <span className="w-4" />
        )}
        <select
          className="h-7 rounded border bg-background px-1 font-mono text-[11px]"
          value={node.kind}
          disabled={!canEdit}
          aria-label="Node type"
          onChange={(e) => {
            const kind = e.target.value as NodeKind;
            if (kind === "step" && (isRoot || node.children.length > 0)) {
              toast.error(isRoot ? "The root must be a gate" : "Remove the children first");
              return;
            }
            patch({ kind });
          }}
        >
          {NODE_KINDS.map((k) => (
            <option key={k} value={k} disabled={isRoot && k === "step"}>
              {k === "step" ? "STEP" : k.toUpperCase()}
            </option>
          ))}
        </select>
        <Input
          className="h-7 min-w-56 flex-1 text-sm"
          value={node.label}
          disabled={!canEdit}
          aria-label="Label"
          onChange={(e) => patch({ label: e.target.value })}
        />
        <FeasBadge f={f} />
        {node.cve && <Tag tone="critical">{node.cve}</Tag>}
        {node.technique && <Tag tone="intel">{node.technique}</Tag>}
        {node.threat && <Tag>R155 {node.threat}</Tag>}
        <Button
          size="sm"
          variant="ghost"
          className="h-7 px-2 text-xs"
          onClick={() => setDetails(!details)}
        >
          {details ? "Less" : "Details"}
        </Button>
        {canEdit && gate && (
          <>
            <Button
              size="sm"
              variant="ghost"
              className="h-7 px-2 text-xs"
              onClick={() => {
                setOpen(true);
                setNode(node.id, (n) => ({
                  ...n,
                  children: [...n.children, blankNode("step", "New attack step")],
                }));
              }}
            >
              <Plus className="mr-0.5 h-3 w-3" /> step
            </Button>
            <Button
              size="sm"
              variant="ghost"
              className="h-7 px-2 text-xs"
              onClick={() => {
                setOpen(true);
                setNode(node.id, (n) => ({
                  ...n,
                  children: [...n.children, blankNode("and", "New sub-goal")],
                }));
              }}
            >
              <Plus className="mr-0.5 h-3 w-3" /> gate
            </Button>
          </>
        )}
        {canEdit && !isRoot && (
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-2 text-muted-foreground"
            aria-label="Remove node"
            onClick={() => {
              if (
                node.children.length === 0 ||
                window.confirm(
                  `Remove "${node.label}" and its ${countNodes(node) - 1} descendants?`,
                )
              )
                setNode(node.id, () => null);
            }}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        )}
      </div>
      {details && <NodeDetails node={node} canEdit={canEdit} patch={patch} />}
      {gate && open && (
        <div>
          {node.children.map((c) => (
            <NodeView key={c.id} node={c} depth={depth + 1} canEdit={canEdit} setNode={setNode} />
          ))}
          {node.children.length === 0 && (
            <p className="ml-8 py-1 text-xs text-muted-foreground">
              {NODE_KIND_LABEL[node.kind]} with no children yet.
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function NodeDetails({
  node,
  canEdit,
  patch,
}: {
  node: AttackNode;
  canEdit: boolean;
  patch: (p: Partial<AttackNode>) => void;
}) {
  const points = node.potential ? potentialPoints(node.potential) : null;
  return (
    <div className="mb-2 ml-6 grid gap-2 rounded border bg-muted/30 p-3 text-xs md:grid-cols-2">
      {node.kind === "step" ? (
        <>
          <label className="flex items-center gap-2">
            <span className="w-28 text-muted-foreground">Feasibility</span>
            <select
              className="h-7 rounded border bg-background px-1"
              value={node.feasibility ?? ""}
              disabled={!canEdit || points !== null}
              onChange={(e) =>
                patch({ feasibility: (e.target.value || null) as Feasibility | null })
              }
            >
              <option value="">unrated</option>
              {FEASIBILITY.map((f) => (
                <option key={f} value={f}>
                  {FEASIBILITY_LABEL[f]}
                </option>
              ))}
            </select>
            {points !== null && (
              <span className="text-muted-foreground">from attack potential ({points} pts)</span>
            )}
          </label>
          <div className="md:col-span-2">
            <div className="mb-1 text-muted-foreground">
              Attack potential (ISO/SAE 21434 Annex G)
            </div>
            <div className="grid gap-1 sm:grid-cols-5">
              {(Object.keys(POTENTIAL_FACTORS) as PotentialFactor[]).map((k) => (
                <label key={k} className="flex flex-col gap-0.5">
                  <span className="text-[10px] text-muted-foreground">
                    {POTENTIAL_FACTORS[k].label}
                  </span>
                  <select
                    className="h-7 rounded border bg-background px-1"
                    value={node.potential?.[k] ?? ""}
                    disabled={!canEdit}
                    onChange={(e) => {
                      const next = { ...(node.potential ?? {}), [k]: e.target.value };
                      if (!e.target.value) delete next[k];
                      patch({ potential: Object.keys(next).length ? next : null });
                    }}
                  >
                    <option value="">–</option>
                    {POTENTIAL_FACTORS[k].options.map(([code, label, pts]) => (
                      <option key={code} value={code}>
                        {label} ({pts})
                      </option>
                    ))}
                  </select>
                </label>
              ))}
            </div>
          </div>
          <label className="flex items-center gap-2">
            <span className="w-28 text-muted-foreground">CVE</span>
            <Input
              className="h-7 font-mono text-xs"
              value={node.cve ?? ""}
              disabled={!canEdit}
              placeholder="CVE-2021-44228"
              onChange={(e) => patch({ cve: e.target.value.trim() || null })}
            />
          </label>
          <label className="flex items-center gap-2">
            <span className="w-28 text-muted-foreground">ATT&CK technique</span>
            <Input
              className="h-7 font-mono text-xs"
              value={node.technique ?? ""}
              disabled={!canEdit}
              placeholder="T0866"
              onChange={(e) => patch({ technique: e.target.value.trim() || null })}
            />
          </label>
        </>
      ) : (
        <label className="flex items-center gap-2">
          <span className="w-28 text-muted-foreground">R155 threat</span>
          <select
            className="h-7 rounded border bg-background px-1"
            value={node.threat ?? ""}
            disabled={!canEdit}
            onChange={(e) => patch({ threat: e.target.value || null })}
          >
            <option value="">none</option>
            {R155_THREATS.map(([code, label]) => (
              <option key={code} value={code}>
                {code} {label}
              </option>
            ))}
          </select>
        </label>
      )}
      <label className="flex items-start gap-2 md:col-span-2">
        <span className="w-28 pt-1 text-muted-foreground">Note</span>
        <Textarea
          className="text-xs"
          rows={2}
          value={node.note ?? ""}
          disabled={!canEdit}
          onChange={(e) => patch({ note: e.target.value || null })}
        />
      </label>
    </div>
  );
}
