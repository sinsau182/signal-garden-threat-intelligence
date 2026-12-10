import { useMemo } from "react";
import {
  Background,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { topology, type Exposure, type Vehicle } from "@/lib/topology";

// Vehicle network topology (design document 5.2.1): entry interfaces, ECUs, networks with
// the routing permitted between them, and the TARA assets each ECU holds. Drawn with
// React Flow, the library the document chooses for topology and attack graphs.

export const EXPOSURE_COLOR: Record<Exposure, string> = {
  remote: "var(--critical)",
  adjacent: "var(--high)",
  local: "var(--medium)",
  physical: "var(--low)",
};

const IMPACT_COLOR: Record<string, string> = {
  severe: "var(--critical)",
  major: "var(--high)",
  moderate: "var(--medium)",
  negligible: "var(--low)",
};

type CardData = {
  title: string;
  sub: string;
  accent: string;
  kind: string;
  highlighted: boolean;
  dimmed: boolean;
};

function Card({ data }: NodeProps<Node<CardData>>) {
  return (
    <div
      className="rounded-md border bg-card px-2 py-1.5 shadow-sm"
      style={{
        width: 200,
        borderColor: data.highlighted ? "var(--primary)" : "var(--border)",
        borderWidth: data.highlighted ? 2 : 1,
        opacity: data.dimmed ? 0.35 : 1,
        borderLeft: `4px solid ${data.accent}`,
      }}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-1.5 !w-1.5 !border-0 !bg-border"
      />
      <div className="label-caps !text-[9px]">{data.kind}</div>
      <div className="truncate text-xs font-medium" title={data.title}>
        {data.title}
      </div>
      <div className="truncate text-[10px] text-muted-foreground" title={data.sub}>
        {data.sub}
      </div>
      <Handle
        type="source"
        position={Position.Right}
        className="!h-1.5 !w-1.5 !border-0 !bg-border"
      />
    </div>
  );
}

const nodeTypes = { card: Card };
const COL = { iface: 0, ecu: 290, net: 580, asset: 870 };
const ROW = 74;

/** Ids of nodes and edges to emphasise, for showing one attack path on the topology. */
export type TopologyHighlight = { nodes: ReadonlySet<string>; edges: ReadonlySet<string> };

export function topologyElements(v: Vehicle, highlight?: TopologyHighlight) {
  const on = (id: string) => highlight?.nodes.has(id) ?? false;
  const dim = (id: string) => (highlight ? !highlight.nodes.has(id) : false);
  const nodes: Node<CardData>[] = [];
  const edges: Edge[] = [];
  const ifaces = v.ecus.flatMap((e) => e.interfaces.map((f) => ({ ...f, ecu: e.id })));
  ifaces.forEach((f, i) =>
    nodes.push({
      id: f.id,
      type: "card",
      position: { x: COL.iface, y: i * ROW },
      data: {
        kind: `entry · ${f.exposure}`,
        title: f.name,
        sub: f.kind,
        accent: EXPOSURE_COLOR[f.exposure],
        highlighted: on(f.id),
        dimmed: dim(f.id),
      },
    }),
  );
  const ecuY = new Map<string, number>();
  v.ecus.forEach((e, i) => {
    ecuY.set(e.id, i);
    nodes.push({
      id: e.id,
      type: "card",
      position: { x: COL.ecu, y: i * ROW * 1.4 },
      data: {
        kind: `ECU · ${e.domain} · ASIL ${e.asil}`,
        title: e.name,
        sub: e.processor,
        accent: "var(--intel)",
        highlighted: on(e.id),
        dimmed: dim(e.id),
      },
    });
  });
  v.networks.forEach((n, i) =>
    nodes.push({
      id: n.id,
      type: "card",
      position: { x: COL.net, y: i * ROW * 1.6 },
      data: {
        kind: `network · ${n.kind}`,
        title: n.name,
        sub: n.id,
        accent: "var(--primary)",
        highlighted: on(n.id),
        dimmed: dim(n.id),
      },
    }),
  );
  v.taraAssets.forEach((a, i) =>
    nodes.push({
      id: a.id,
      type: "card",
      position: { x: COL.asset, y: i * ROW * 1.5 },
      data: {
        kind: `TARA asset · ${a.impact} ${a.impactCategory}`,
        title: a.name,
        sub: a.damageScenario,
        accent: IMPACT_COLOR[a.impact] ?? "var(--border)",
        highlighted: on(a.id),
        dimmed: dim(a.id),
      },
    }),
  );
  const edge = (id: string, source: string, target: string, extra: Partial<Edge> = {}) => {
    const hot = highlight?.edges.has(id) ?? false;
    edges.push({
      id,
      source,
      target,
      style: {
        stroke: hot ? "var(--primary)" : "var(--intel)",
        strokeWidth: hot ? 2.2 : 1,
        strokeOpacity: highlight && !hot ? 0.15 : 0.6,
      },
      animated: hot,
      ...extra,
    });
  };
  for (const f of ifaces) edge(`${f.id}>${f.ecu}`, f.id, f.ecu);
  for (const e of v.ecus) for (const n of e.networks) edge(`${e.id}>${n}`, e.id, n);
  for (const a of v.taraAssets)
    edge(`${a.ecu}>${a.id}`, a.ecu, a.id, {
      style: { stroke: "var(--medium)", strokeDasharray: "4 3" },
    });
  for (const r of v.routing)
    edge(`${r.from}>${r.to}`, r.from, r.to, {
      type: "smoothstep",
      label: `routes via ${v.ecus.find((e) => e.id === r.via)?.name ?? r.via}`,
      labelStyle: { fontSize: 8, fill: "var(--muted-foreground)" },
      labelBgStyle: { fill: "var(--card)" },
    });
  return { nodes, edges };
}

export function TopologyDiagram({
  vehicleId,
  highlight,
  height = 620,
}: {
  vehicleId?: string;
  highlight?: TopologyHighlight;
  height?: number;
}) {
  const v = topology.vehicles.find((x) => x.id === vehicleId) ?? topology.vehicles[0]!;
  const { nodes, edges } = useMemo(() => topologyElements(v, highlight), [v, highlight]);
  return (
    <div className="w-full rounded border" style={{ height }}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.1 }}
        minZoom={0.2}
        nodesConnectable={false}
        nodesDraggable
      >
        <Background color="var(--border)" gap={20} />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
