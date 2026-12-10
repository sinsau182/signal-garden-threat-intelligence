import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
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
import { getAttackExposure } from "@/lib/threat-graph.functions";
import {
  compareTactics,
  EXPOSURE_KINDS,
  pathsThrough,
  type ExposureGraph,
  type ExposureKind,
  type ExposureNode,
} from "@/lib/attack-exposure";

// ATT&CK exposure as a network graph (React Flow): your products, the CVEs in them, the
// threat actors exploiting those CVEs, the techniques the actors use and the attack stage
// (tactic) each technique belongs to. Live from the Neo4j graph; nothing hard-coded.

const TITLE: Record<ExposureKind, string> = {
  Product: "Your products",
  CVE: "CVEs exploited by actors",
  ThreatActor: "Threat actors",
  Technique: "Techniques they use",
  Tactic: "Attack stage (tactic)",
};

const BAR: Record<ExposureKind, string> = {
  Product: "var(--primary)",
  CVE: "var(--high)",
  ThreatActor: "var(--critical)",
  Technique: "var(--critical)",
  Tactic: "var(--intel)",
};

const COL_W = 270;
const ROW_H = 48;
const CARD_W = 220;

type GData = {
  n?: ExposureNode;
  heading?: string;
  maxHeat: number;
  dim: boolean;
  hot: boolean;
};

function Card({ data }: NodeProps<Node<GData>>) {
  if (data.heading) return <div className="label-caps !text-[10px]">{data.heading}</div>;
  const n = data.n!;
  const heat = n.kind === "Technique" && data.maxHeat > 0 ? n.heat / data.maxHeat : 0;
  const kev = n.kind === "CVE" && n.props["kev"] === true;
  return (
    <div
      className="rounded border bg-card px-2 py-1 shadow-sm"
      style={{
        width: CARD_W,
        borderLeft: `4px solid ${kev ? "var(--critical)" : BAR[n.kind]}`,
        background: heat
          ? `color-mix(in oklab, var(--critical) ${Math.round(8 + heat * 32)}%, var(--card))`
          : undefined,
        outline: data.hot ? "2px solid var(--primary)" : undefined,
        opacity: data.dim ? 0.2 : 1,
      }}
      title={`${n.id} ${n.name}`}
    >
      <Handle type="target" position={Position.Left} className="!h-1 !w-1 !border-0 !bg-border" />
      <div className="flex items-center gap-1">
        {(n.kind === "Technique" || n.kind === "CVE") && (
          <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{n.id}</span>
        )}
        <span className="truncate text-[11px]">{n.kind === "CVE" ? "" : n.name}</span>
        {(n.kind === "Technique" || n.kind === "Tactic") && (
          <span className="ml-auto shrink-0 rounded bg-background/70 px-1 text-[10px]">
            {n.heat} {n.heat === 1 ? "actor" : "actors"}
          </span>
        )}
        {kev && <span className="ml-auto shrink-0 text-[10px] text-critical">KEV</span>}
      </div>
      <Handle type="source" position={Position.Right} className="!h-1 !w-1 !border-0 !bg-border" />
    </div>
  );
}

const nodeTypes = { c: Card };

/**
 * Columns left to right. Tactics in kill-chain order, techniques grouped by their first
 * tactic and hottest first, then each column to the left ordered by the mean row of the
 * nodes it links to, so lines mostly run straight.
 */
function layout(g: ExposureGraph, selected: string | null) {
  const right = new Map<string, string[]>();
  for (const e of g.edges) right.set(e.from, [...(right.get(e.from) ?? []), e.to]);
  const row = new Map<string, number>();
  const byKind = (k: ExposureKind) => g.nodes.filter((n) => n.kind === k);

  const tactics = byKind("Tactic").sort((a, b) => compareTactics(a.id, b.id));
  tactics.forEach((n, i) => row.set(n.key, i));
  const firstTactic = (n: ExposureNode) =>
    Math.min(...(right.get(n.key) ?? []).map((k) => row.get(k) ?? 99), 99);
  const techs = byKind("Technique").sort(
    (a, b) => firstTactic(a) - firstTactic(b) || b.heat - a.heat || a.id.localeCompare(b.id),
  );
  techs.forEach((n, i) => row.set(n.key, i));
  // Tactics sit next to the middle of their techniques.
  const mean = (n: ExposureNode, dir: Map<string, string[]>) => {
    const ys = (dir.get(n.key) ?? []).map((k) => row.get(k)).filter((y) => y !== undefined);
    return ys.length ? ys.reduce((s, y) => s + y, 0) / ys.length : 0;
  };
  for (const kind of ["ThreatActor", "CVE", "Product"] as const) {
    byKind(kind)
      .map((n) => ({ n, y: mean(n, right) }))
      .sort((a, b) => a.y - b.y || a.n.id.localeCompare(b.n.id))
      .forEach(({ n }, i) => row.set(n.key, i));
  }

  const lit = selected ? pathsThrough(g, selected) : null;
  const tall = Math.max(...EXPOSURE_KINDS.map((k) => byKind(k).length), 1);
  const nodes: Node<GData>[] = [];
  EXPOSURE_KINDS.forEach((kind, ci) => {
    const list = byKind(kind);
    // Short columns are centred against the tallest one.
    const top = ((tall - list.length) * ROW_H) / 2;
    nodes.push({
      id: `heading:${kind}`,
      type: "c",
      position: { x: ci * COL_W, y: -36 },
      data: { heading: TITLE[kind].toUpperCase(), maxHeat: g.maxHeat, dim: false, hot: false },
      selectable: false,
      draggable: false,
    });
    for (const n of list)
      nodes.push({
        id: n.key,
        type: "c",
        position: { x: ci * COL_W, y: top + (row.get(n.key) ?? 0) * ROW_H },
        data: {
          n,
          maxHeat: g.maxHeat,
          dim: !!lit && !lit.has(n.key),
          hot: n.key === selected,
        },
      });
  });
  const edges: Edge[] = g.edges.map((e) => {
    const on = !!lit && lit.has(e.from) && lit.has(e.to);
    return {
      id: `${e.from}|${e.to}`,
      source: e.from,
      target: e.to,
      style: {
        stroke: on ? "var(--primary)" : "var(--muted-foreground)",
        strokeOpacity: on ? 0.9 : lit ? 0.05 : 0.25,
        strokeWidth: on ? 1.6 : 1,
      },
    };
  });
  return { nodes, edges };
}

/** Links come from feed data: only http(s) is followed. */
const safeUrl = (u: unknown) => (typeof u === "string" && /^https?:\/\//i.test(u) ? u : null);

const LIMITS: [number, string][] = [
  [15, "Top 15"],
  [25, "Top 25"],
  [50, "Top 50"],
  [1000, "All"],
];

export function AttackExposureGraph() {
  const [limit, setLimit] = useState(25);
  const [selected, setSelected] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ["threat-graph", "attack-exposure", limit],
    queryFn: () => getAttackExposure({ data: { limit } }),
    staleTime: 60_000,
  });
  const g = q.data?.graph ?? null;
  const flow = useMemo(() => (g && g.nodes.length ? layout(g, selected) : null), [g, selected]);
  const sel = g?.nodes.find((n) => n.key === selected) ?? null;
  const lit = g && sel ? pathsThrough(g, sel.key) : null;
  const names = (kind: ExposureKind) =>
    (g?.nodes ?? [])
      .filter((n) => n.kind === kind && lit?.has(n.key) && n.key !== sel?.key)
      .map((n) => (kind === "Technique" ? n.id : n.name));

  if (q.data && !q.data.configured)
    return (
      <p className="text-sm text-muted-foreground">
        Neo4j is not configured. Set NEO4J_URL, NEO4J_USER and NEO4J_PASSWORD (see infra/neo4j) to
        see which techniques matter to your products.
      </p>
    );

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <span>
          Your products → CVEs in them → threat actors known to exploit those CVEs → the techniques
          they use → attack stage. Redder technique = used by more of those actors.
        </span>
        <label className="ml-auto flex items-center gap-1">
          Techniques
          <select
            value={limit}
            onChange={(e) => {
              setLimit(Number(e.target.value));
              setSelected(null);
            }}
            className="rounded border bg-background px-1 py-0.5"
            aria-label="How many techniques to show"
          >
            {LIMITS.map(([v, label]) => (
              <option key={v} value={v}>
                {label}
              </option>
            ))}
          </select>
        </label>
        {g && g.techniques > 0 && (
          <span>
            {g.techniques - g.hidden} of {g.techniques} techniques shown
          </span>
        )}
      </div>

      {q.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
      {q.data?.error && <p className="text-sm text-critical">{q.data.error}</p>}
      {g && g.nodes.length === 0 && !q.data?.error && (
        <p className="text-sm text-muted-foreground">
          No threat actor is known to exploit a CVE in your products yet. This fills in as SBOMs are
          uploaded and the MITRE ATT&CK feed runs.
        </p>
      )}

      {flow && (
        <div className="relative h-[680px] rounded-md border">
          <ReactFlow
            nodes={flow.nodes}
            edges={flow.edges}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.06 }}
            minZoom={0.1}
            nodesConnectable={false}
            onNodeClick={(_, n) => {
              if (!n.id.startsWith("heading:")) setSelected(n.id === selected ? null : n.id);
            }}
            onPaneClick={() => setSelected(null)}
          >
            <Background variant={BackgroundVariant.Dots} color="var(--border)" gap={18} />
            <Controls showInteractive={false} />
          </ReactFlow>

          {sel && (
            <div className="absolute right-3 top-3 z-10 w-80 space-y-2 rounded-md border bg-card p-3 text-xs shadow-md">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="label-caps !text-[10px]">{TITLE[sel.kind]}</div>
                  <div className="text-sm font-medium">
                    {sel.kind === "Technique" ? `${sel.id} ${sel.name}` : sel.name}
                  </div>
                </div>
                <button
                  type="button"
                  className="text-muted-foreground hover:text-foreground"
                  onClick={() => setSelected(null)}
                  aria-label="Close details"
                >
                  ×
                </button>
              </div>
              {(["Product", "CVE", "ThreatActor", "Technique", "Tactic"] as const)
                .filter((k) => k !== sel.kind && names(k).length > 0)
                .map((k) => (
                  <div key={k}>
                    <span className="text-muted-foreground">{TITLE[k]}: </span>
                    {names(k).slice(0, 12).join(", ")}
                    {names(k).length > 12 && ` +${names(k).length - 12} more`}
                  </div>
                ))}
              {safeUrl(sel.props["url"]) && (
                <a
                  href={safeUrl(sel.props["url"])!}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="text-primary hover:underline"
                >
                  MITRE ATT&CK page ↗
                </a>
              )}
            </div>
          )}
          <div className="pointer-events-none absolute bottom-3 right-3 rounded-full border bg-card px-3 py-1 text-[11px] text-muted-foreground">
            Click any box to light up the paths through it
          </div>
        </div>
      )}
    </div>
  );
}
