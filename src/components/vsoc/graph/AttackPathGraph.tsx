import { useMemo } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { RatedPath, StepStatus } from "@/lib/attack-path";
import { EXPOSURE_COLOR } from "@/components/vsoc/graph/TopologyDiagram";

// Attack paths as a graph from entry points to assets, with step status (design
// document 5.6.4). Entry points on the left, assets on the right, steps by position.

export const STATUS_COLOR: Record<StepStatus, string> = {
  observed: "var(--critical)",
  exploitable: "var(--high)",
  theoretical: "var(--intel)",
};

const RISK_COLOR = [
  "var(--low)",
  "var(--low)",
  "var(--medium)",
  "var(--high)",
  "var(--critical)",
  "var(--critical)",
];
const STATUS_RANK: Record<StepStatus, number> = { theoretical: 0, exploitable: 1, observed: 2 };

type PNode = { title: string; sub: string; accent: string; hot: boolean; dim: boolean };

function PathNode({ data }: NodeProps<Node<PNode>>) {
  return (
    <div
      className="rounded-md border bg-card px-2 py-1 shadow-sm"
      style={{
        width: 190,
        borderLeft: `4px solid ${data.accent}`,
        borderColor: data.hot ? "var(--primary)" : undefined,
        borderWidth: data.hot ? 2 : 1,
        opacity: data.dim ? 0.3 : 1,
      }}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-1.5 !w-1.5 !border-0 !bg-border"
      />
      <div className="truncate text-xs font-medium" title={data.title}>
        {data.title}
      </div>
      <div className="truncate text-[10px] text-muted-foreground">{data.sub}</div>
      <Handle
        type="source"
        position={Position.Right}
        className="!h-1.5 !w-1.5 !border-0 !bg-border"
      />
    </div>
  );
}

const nodeTypes = { p: PathNode };

export function AttackPathGraph({
  paths,
  selectedId,
  onSelect,
}: {
  paths: readonly RatedPath[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const { nodes, edges } = useMemo(() => {
    const selected = paths.find((p) => p.id === selectedId) ?? null;
    const onSel = new Set<string>();
    if (selected) {
      onSel.add(`i:${selected.entry.interfaceId}`);
      selected.steps.forEach((s) => onSel.add(`s:${s.ecuId ?? s.location}`));
      onSel.add(`a:${selected.target.assetId}`);
    }
    const maxSteps = Math.max(1, ...paths.map((p) => p.steps.length));
    const cols = new Map<string, number>();
    const meta = new Map<
      string,
      { title: string; sub: string; accent: string; status?: StepStatus }
    >();
    const rows = new Map<number, string[]>();
    const place = (id: string, col: number) => {
      const prev = cols.get(id);
      if (prev === undefined || col < prev) cols.set(id, col);
    };
    for (const p of paths) {
      const iid = `i:${p.entry.interfaceId}`;
      place(iid, 0);
      meta.set(iid, {
        title: p.entry.name,
        sub: `entry · ${p.entry.exposure}`,
        accent: EXPOSURE_COLOR[p.entry.exposure],
      });
      p.steps.forEach((s, i) => {
        const sid = `s:${s.ecuId ?? s.location}`;
        place(sid, i + 1);
        const status = p.stepStatuses[i] ?? "theoretical";
        const prev = meta.get(sid)?.status;
        const worst = prev && STATUS_RANK[prev] > STATUS_RANK[status] ? prev : status;
        meta.set(sid, {
          title: s.location,
          sub: `step · ${worst}${s.cves.length ? ` · ${s.cves.length} CVE` : ""}`,
          accent: STATUS_COLOR[worst],
          status: worst,
        });
      });
      const aid = `a:${p.target.assetId}`;
      cols.set(aid, maxSteps + 1);
      meta.set(aid, {
        title: p.target.name,
        sub: `asset · ${p.target.impact}`,
        accent: "var(--medium)",
      });
    }
    for (const [id, c] of cols) rows.set(c, [...(rows.get(c) ?? []), id]);
    const nodes: Node<PNode>[] = [];
    for (const [c, ids] of rows)
      ids.sort().forEach((id, r) => {
        const m = meta.get(id)!;
        nodes.push({
          id,
          type: "p",
          position: { x: c * 250, y: r * 70 },
          data: {
            title: m.title,
            sub: m.sub,
            accent: m.accent,
            hot: onSel.has(id),
            dim: selected !== null && !onSel.has(id),
          },
          draggable: true,
        });
      });
    const edges: Edge[] = [];
    const seen = new Set<string>();
    for (const p of paths) {
      const chain = [
        `i:${p.entry.interfaceId}`,
        ...p.steps.map((s) => `s:${s.ecuId ?? s.location}`),
        `a:${p.target.assetId}`,
      ];
      const hot = p.id === selectedId;
      for (let i = 0; i < chain.length - 1; i++) {
        const id = `${p.id}:${i}`;
        const k = `${chain[i]}>${chain[i + 1]}`;
        if (!hot && seen.has(k)) continue;
        seen.add(k);
        edges.push({
          id,
          source: chain[i]!,
          target: chain[i + 1]!,
          data: { path: p.id },
          markerEnd: { type: MarkerType.ArrowClosed, width: 12, height: 12 },
          style: {
            stroke: hot ? "var(--primary)" : RISK_COLOR[p.risk ?? 0],
            strokeWidth: hot ? 2.4 : 1,
            strokeOpacity: selectedId && !hot ? 0.15 : 0.7,
          },
          zIndex: hot ? 10 : 0,
          animated: hot,
        });
      }
    }
    return { nodes, edges };
  }, [paths, selectedId]);

  return (
    <div className="h-[460px] w-full rounded border">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.12 }}
        minZoom={0.2}
        nodesConnectable={false}
        onEdgeClick={(_, e) => {
          const id = (e.data as { path?: string } | undefined)?.path;
          if (id) onSelect(id);
        }}
      >
        <Background color="var(--border)" gap={20} />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
