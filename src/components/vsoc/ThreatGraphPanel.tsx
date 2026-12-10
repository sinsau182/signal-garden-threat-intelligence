import { useEffect, useMemo, useState, type ComponentType } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Box,
  Bug,
  Car,
  Cpu,
  Crosshair,
  Factory,
  Network,
  Package,
  Search,
  ShieldCheck,
  Skull,
  type LucideProps,
} from "lucide-react";
import {
  getGraphOverview,
  getRelationshipGraph,
  rebuildThreatGraph,
  searchGraph,
  type RelationshipGraph,
} from "@/lib/threat-graph.functions";
import {
  MAX_DEPTH,
  RELATIONSHIP_LABELS,
  type RelationshipLabel,
  type ViewNode,
} from "@/lib/threat-graph";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

// Relationship graph (design document 6.1) drawn with React Flow: pick a product, CVE,
// supplier or threat actor and see everything connected to it, ring by ring.

const LABEL: Record<RelationshipLabel, string> = {
  Product: "Product",
  Vehicle: "Vehicle",
  ECU: "ECU",
  Component: "Component",
  Supplier: "Supplier",
  CVE: "CVE",
  ThreatActor: "Actor",
  Technique: "Attack technique",
  Regulation: "Regulation",
};

const ICON: Record<RelationshipLabel, ComponentType<LucideProps>> = {
  Product: Package,
  Vehicle: Car,
  ECU: Cpu,
  Component: Box,
  Supplier: Factory,
  CVE: Bug,
  ThreatActor: Skull,
  Technique: Crosshair,
  Regulation: ShieldCheck,
};

const BASE: Record<RelationshipLabel, string> = {
  Product: "var(--primary)",
  Vehicle: "var(--primary)",
  ECU: "var(--intel)",
  Component: "var(--low)",
  Supplier: "var(--medium)",
  CVE: "var(--high)",
  ThreatActor: "var(--critical)",
  Technique: "color-mix(in oklab, var(--critical) 55%, var(--muted-foreground))",
  Regulation: "var(--ok)",
};

const isRel = (l: string): l is RelationshipLabel =>
  (RELATIONSHIP_LABELS as readonly string[]).includes(l);

/** Node colour from theme tokens; known-exploited or critical CVEs stand out. */
function color(n: Pick<ViewNode, "label" | "props">): string {
  if (n.label === "CVE") {
    const cvss = typeof n.props["cvss"] === "number" ? n.props["cvss"] : 0;
    if (n.props["kev"] === true || cvss >= 9) return "var(--critical)";
  }
  return isRel(n.label) ? BASE[n.label] : "var(--muted-foreground)";
}

// ---------------------------------------------------------------- layout

const RING = 190;
const SLOT = 96;

/**
 * Seed in the centre, one ring per step outward. Within a ring, nodes sit near the
 * nodes that reached them, so links mostly run outward instead of across.
 */
function radial(g: RelationshipGraph) {
  const pos = new Map<string, { x: number; y: number; a: number }>();
  const nb = new Map<string, string[]>();
  for (const e of g.edges) {
    nb.set(e.from, [...(nb.get(e.from) ?? []), e.to]);
    nb.set(e.to, [...(nb.get(e.to) ?? []), e.from]);
  }
  const rings = new Map<number, ViewNode[]>();
  for (const n of g.nodes) {
    const d = g.depth[n.key] ?? 0;
    rings.set(d, [...(rings.get(d) ?? []), n]);
  }
  let radius = 0;
  for (const d of [...rings.keys()].sort((a, b) => a - b)) {
    const ring = rings.get(d)!;
    if (d === 0) {
      ring.forEach((n) => pos.set(n.key, { x: 0, y: 0, a: 0 }));
      continue;
    }
    radius = Math.max(radius + RING, (ring.length * SLOT) / (2 * Math.PI));
    const angleOf = (n: ViewNode) => {
      const as = (nb.get(n.key) ?? []).map((k) => pos.get(k)?.a).filter((a) => a !== undefined);
      if (!as.length) return Number.POSITIVE_INFINITY;
      // Mean direction of the already placed neighbours.
      const x = as.reduce((s, a) => s + Math.cos(a), 0);
      const y = as.reduce((s, a) => s + Math.sin(a), 0);
      return (Math.atan2(y, x) + 2 * Math.PI) % (2 * Math.PI);
    };
    const sorted = ring
      .map((n) => ({ n, a: angleOf(n) }))
      .sort((p, q) => p.a - q.a || p.n.label.localeCompare(q.n.label));
    const first = sorted[0]?.a ?? 0;
    const offset = d === 1 || !Number.isFinite(first) ? -Math.PI / 2 : first;
    sorted.forEach(({ n }, i) => {
      const a = offset + (i / sorted.length) * 2 * Math.PI;
      pos.set(n.key, { x: Math.cos(a) * radius, y: Math.sin(a) * radius, a });
    });
  }
  return pos;
}

type GData = { n: ViewNode; seed: boolean; dim: boolean; hot: boolean };

const handle = "!left-1/2 !top-1/2 !h-px !w-px !min-h-0 !min-w-0 !border-0 !bg-transparent";

function GNode({ data }: NodeProps<Node<GData>>) {
  const { n, seed, dim, hot } = data;
  const Icon = isRel(n.label) ? ICON[n.label] : Network;
  const c = color(n);
  const size = seed ? 52 : 36;
  return (
    <div
      className="flex w-[150px] flex-col items-center"
      style={{ opacity: dim ? 0.25 : 1 }}
      title={`${isRel(n.label) ? LABEL[n.label] : n.label}: ${n.name}`}
    >
      <div
        className="relative flex items-center justify-center rounded-full border-2 text-background"
        style={{
          width: size,
          height: size,
          background: c,
          borderColor: hot
            ? "var(--foreground)"
            : `color-mix(in oklab, ${c} 70%, var(--foreground))`,
          boxShadow: seed ? `0 0 0 8px color-mix(in oklab, ${c} 25%, transparent)` : undefined,
        }}
      >
        <Handle type="target" position={Position.Top} className={handle} />
        <Icon size={seed ? 22 : 16} strokeWidth={2} />
        <Handle type="source" position={Position.Bottom} className={handle} />
      </div>
      <div className="mt-1 max-w-[150px] truncate text-center text-[11px] leading-tight">
        {n.name}
      </div>
    </div>
  );
}

const nodeTypes = { g: GNode };

function toFlow(g: RelationshipGraph, selected: string | null) {
  const pos = radial(g);
  const lit = new Set<string>();
  if (selected) {
    lit.add(selected);
    for (const e of g.edges) {
      if (e.from === selected) lit.add(e.to);
      if (e.to === selected) lit.add(e.from);
    }
  }
  const nodes: Node<GData>[] = g.nodes.map((n) => {
    const p = pos.get(n.key) ?? { x: 0, y: 0 };
    const seed = n.key === g.seed?.key;
    return {
      id: n.key,
      type: "g",
      // The 150-wide card is centred on its circle.
      position: { x: p.x - 75, y: p.y - (seed ? 26 : 18) },
      data: { n, seed, dim: !!selected && !lit.has(n.key), hot: n.key === selected },
    };
  });
  const edges: Edge[] = g.edges.map((e) => {
    const on = !!selected && (e.from === selected || e.to === selected);
    return {
      id: `${e.from}|${e.type}|${e.to}`,
      source: e.from,
      target: e.to,
      type: "straight",
      label: on ? e.type.toLowerCase().replace("_", " ") : undefined,
      labelStyle: { fontSize: 9, fill: "var(--muted-foreground)" },
      labelBgStyle: { fill: "var(--card)" },
      style: {
        stroke: on ? "var(--primary)" : "var(--muted-foreground)",
        strokeOpacity: on ? 0.9 : selected ? 0.08 : 0.3,
        strokeWidth: on ? 1.5 : 1,
      },
    };
  });
  return { nodes, edges };
}

// ---------------------------------------------------------------- details

const fmt = (v: unknown): string => {
  if (v === null || v === undefined || v === "") return "–";
  if (Array.isArray(v)) return v.length ? v.join(", ") : "–";
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : v.toFixed(3);
  return String(v);
};

/** Links come from feed data: only http(s) is followed. */
const safeUrl = (u: unknown) => (typeof u === "string" && /^https?:\/\//i.test(u) ? u : null);

const HIDDEN = new Set(["name", "url", "productId", "vehicleId", "matrix"]);

function Details({
  n,
  links,
  onCentre,
  onClose,
}: {
  n: ViewNode;
  links: number;
  onCentre: () => void;
  onClose: () => void;
}) {
  const url = safeUrl(n.props["url"]);
  return (
    <div className="absolute right-3 top-3 z-10 w-72 space-y-2 rounded-md border bg-card p-3 text-sm shadow-md">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="label-caps !text-[10px]" style={{ color: color(n) }}>
            {isRel(n.label) ? LABEL[n.label] : n.label}
          </div>
          <div className="font-medium">{n.name}</div>
          {n.name !== n.id && (
            <div className="break-all font-mono text-[11px] text-muted-foreground">{n.id}</div>
          )}
        </div>
        <button
          type="button"
          className="text-muted-foreground hover:text-foreground"
          onClick={onClose}
          aria-label="Close details"
        >
          ×
        </button>
      </div>
      <dl className="max-h-56 space-y-1 overflow-auto text-xs">
        {Object.entries(n.props)
          .filter(([k, v]) => !HIDDEN.has(k) && v !== null && v !== "")
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([k, v]) => (
            <div key={k} className="flex justify-between gap-2 border-b pb-1">
              <dt className="text-muted-foreground">{k}</dt>
              <dd className="break-all text-right font-mono">{fmt(v)}</dd>
            </div>
          ))}
      </dl>
      <div className="flex items-center gap-3 pt-1">
        <Button size="sm" variant="outline" onClick={onCentre}>
          Centre here
        </Button>
        <span className="text-xs text-muted-foreground">{links} links</span>
        {url && (
          <a
            href={url}
            target="_blank"
            rel="noreferrer noopener"
            className="ml-auto text-xs text-primary hover:underline"
          >
            Source ↗
          </a>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- panel

type Seed = { label: RelationshipLabel; id: string };

/** Search and quick seeds on the left; the graph around the chosen node on the right. */
export function ThreatGraphPanel({ canRebuild }: { canRebuild: boolean }) {
  const [seed, setSeed] = useState<Seed | null>(null);
  /** Steps out; by default 3 from a product or vehicle (to reach actors), else 2. */
  const [depthChoice, setDepth] = useState<number | null>(null);
  const [text, setText] = useState("");
  const [term, setTerm] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const qc = useQueryClient();

  useEffect(() => {
    const t = setTimeout(() => setTerm(text.trim()), 250);
    return () => clearTimeout(t);
  }, [text]);

  const overview = useQuery({
    queryKey: ["threat-graph", "overview"],
    queryFn: () => getGraphOverview(),
    staleTime: 60_000,
  });
  const ov = overview.data;
  // Start on the first quick seed.
  const first = ov?.seeds[0];
  const current: Seed | null =
    seed ?? (first && isRel(first.label) ? { label: first.label, id: first.id } : null);
  const depth =
    depthChoice ?? (current?.label === "Product" || current?.label === "Vehicle" ? 3 : 2);

  const graph = useQuery({
    queryKey: ["threat-graph", "hood", current?.label, current?.id, depth],
    queryFn: () => getRelationshipGraph({ data: { ...current!, depth } }),
    enabled: !!current,
    staleTime: 60_000,
  });
  const search = useQuery({
    queryKey: ["threat-graph", "search", term],
    queryFn: () => searchGraph({ data: { q: term } }),
    enabled: term.length >= 2,
    staleTime: 60_000,
  });
  const rebuild = useMutation({
    mutationFn: () => rebuildThreatGraph(),
    onSuccess: (r) => {
      if (r.ok && !r.skipped)
        toast.success(
          `Graph rebuilt from PostgreSQL: ${r.stats.totalNodes} nodes, ${r.stats.totalRels} relationships`,
        );
      else if (r.ok) toast.error("Neo4j is not configured");
      else toast.error(`Rebuild failed: ${r.error}`);
      void qc.invalidateQueries({ queryKey: ["threat-graph"] });
      void qc.invalidateQueries({ queryKey: ["attack-paths"] });
    },
    onError: (e) => toast.error((e as Error).message),
  });

  const g = graph.data ?? null;
  const flow = useMemo(() => (g && g.nodes.length ? toFlow(g, selected) : null), [g, selected]);
  const sel = g?.nodes.find((n) => n.key === selected) ?? null;

  const centre = (n: Pick<ViewNode, "label" | "id">) => {
    if (!isRel(n.label)) return;
    setSeed({ label: n.label, id: n.id });
    setDepth(null);
    setSelected(null);
    setText("");
  };

  if (ov && !ov.configured)
    return (
      <p className="text-sm text-muted-foreground">
        Neo4j is not configured. Set NEO4J_URL, NEO4J_USER and NEO4J_PASSWORD (see infra/neo4j) to
        see the relationship graph.
      </p>
    );

  const error = ov?.error ?? g?.error ?? null;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="label-caps">Relationship graph</h3>
        <span className="ml-auto text-xs text-muted-foreground">
          {g && g.nodes.length > 0 && `${g.nodes.length} nodes · ${g.edges.length} links`}
          {g?.truncated && " (limit reached)"}
        </span>
      </div>

      <div className="grid gap-3 lg:grid-cols-[280px_1fr]">
        <div className="space-y-3">
          <div className="relative">
            <Search
              size={14}
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground"
            />
            <Input
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="Search product, CVE, supplier, actor…"
              className="h-9 pl-8 text-sm"
              aria-label="Search the graph"
            />
            {term.length >= 2 && text.trim() && (
              <div className="absolute z-20 mt-1 max-h-72 w-full overflow-auto rounded-md border bg-popover shadow-md">
                {search.isLoading && (
                  <p className="p-2 text-xs text-muted-foreground">Searching…</p>
                )}
                {search.data?.error && (
                  <p className="p-2 text-xs text-critical">{search.data.error}</p>
                )}
                {search.data && !search.data.error && search.data.results.length === 0 && (
                  <p className="p-2 text-xs text-muted-foreground">No match.</p>
                )}
                {search.data?.results.map((n) => (
                  <button
                    key={n.key}
                    type="button"
                    className="flex w-full items-center gap-2 px-2 py-1.5 text-left text-xs hover:bg-accent"
                    onClick={() => centre(n)}
                  >
                    <span
                      className="h-2 w-2 shrink-0 rounded-full"
                      style={{ background: color(n) }}
                    />
                    <span className="truncate">{n.name}</span>
                    <span className="ml-auto shrink-0 text-muted-foreground">
                      {isRel(n.label) ? LABEL[n.label] : n.label}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-md border p-3">
            <div className="label-caps mb-2 !text-[11px]">Node legend</div>
            <div className="grid grid-cols-2 gap-x-3 gap-y-1.5">
              {RELATIONSHIP_LABELS.map((l) => {
                const Icon = ICON[l];
                return (
                  <div key={l} className="flex items-center gap-1.5 text-xs">
                    <span
                      className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-background"
                      style={{ background: BASE[l] }}
                    >
                      <Icon size={10} />
                    </span>
                    <span className="truncate">{LABEL[l]}</span>
                    <span className="ml-auto text-muted-foreground">{ov?.counts[l] ?? "–"}</span>
                  </div>
                );
              })}
            </div>
            <p className="mt-2 text-[11px] text-muted-foreground">
              Counts are for the whole graph. A red CVE is known-exploited or CVSS ≥ 9.
            </p>
          </div>

          <div className="rounded-md border p-3">
            <div className="label-caps mb-2 !text-[11px]">Quick seeds</div>
            {ov && ov.seeds.length === 0 && !ov.error && (
              <p className="text-xs text-muted-foreground">
                Nothing to start from yet: upload an SBOM and run the feeds.
              </p>
            )}
            <div className="space-y-0.5">
              {ov?.seeds.map((n) => {
                const on = current?.label === n.label && current.id === n.id;
                return (
                  <button
                    key={n.key}
                    type="button"
                    className={`flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-sm ${
                      on ? "border border-primary/40 bg-primary/10 text-primary" : "hover:bg-accent"
                    }`}
                    onClick={() => centre(n)}
                  >
                    <span
                      className="h-2 w-2 shrink-0 rounded-full"
                      style={{ background: color(n) }}
                    />
                    <span className="truncate">{n.name}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <label className="flex items-center gap-1">
              Steps out
              <select
                value={depth}
                onChange={(e) => setDepth(Number(e.target.value))}
                className="rounded border bg-background px-1 py-0.5"
                aria-label="Steps out from the centre"
              >
                {Array.from({ length: MAX_DEPTH }, (_, i) => i + 1).map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </select>
            </label>
            {canRebuild && (
              <Button
                size="sm"
                variant="ghost"
                disabled={rebuild.isPending}
                onClick={() => rebuild.mutate()}
              >
                {rebuild.isPending ? "Rebuilding…" : "Rebuild from PostgreSQL"}
              </Button>
            )}
          </div>
          <p className="text-[11px] text-muted-foreground">
            {ov?.syncedAt
              ? `Neo4j · synced ${new Date(ov.syncedAt).toLocaleString()}`
              : ov
                ? "Neo4j · not synced yet: runs after the next feed update"
                : ""}
          </p>
        </div>

        <div className="relative h-[640px] rounded-md border">
          {(overview.isLoading || graph.isLoading) && (
            <p className="p-4 text-sm text-muted-foreground">Loading graph…</p>
          )}
          {error && <p className="p-4 text-sm text-critical">{error}</p>}
          {ov && !ov.error && !current && (
            <p className="p-4 text-sm text-muted-foreground">
              Search for a product, CVE, supplier or actor to start.
            </p>
          )}
          {flow && (
            <ReactFlow
              nodes={flow.nodes}
              edges={flow.edges}
              nodeTypes={nodeTypes}
              fitView
              fitViewOptions={{ padding: 0.12 }}
              minZoom={0.1}
              nodesConnectable={false}
              onNodeClick={(_, n) => setSelected(n.id === selected ? null : n.id)}
              onNodeDoubleClick={(_, n) => {
                const v = g?.nodes.find((x) => x.key === n.id);
                if (v) centre(v);
              }}
              onPaneClick={() => setSelected(null)}
            >
              <Background variant={BackgroundVariant.Dots} color="var(--border)" gap={18} />
              <Controls showInteractive={false} />
            </ReactFlow>
          )}
          {sel && g && (
            <Details
              n={sel}
              links={g.edges.filter((e) => e.from === sel.key || e.to === sel.key).length}
              onCentre={() => centre(sel)}
              onClose={() => setSelected(null)}
            />
          )}
          {flow && (
            <div className="pointer-events-none absolute bottom-3 right-3 rounded-full border bg-card px-3 py-1 text-[11px] text-muted-foreground">
              Click a node for details · double-click or search to re-centre
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
