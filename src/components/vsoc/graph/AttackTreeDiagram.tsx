import { useMemo } from "react";
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  feasibility,
  FEASIBILITY_LABEL,
  type AttackNode,
  type Feasibility,
} from "@/lib/attack-tree";
import { layoutTree } from "@/lib/tree-layout";

// Attack tree as a top-down tree diagram (design document: React Flow for attack trees).
// Gates are AND/OR goals; steps are leaves. The critical path is drawn in the primary colour.

const W = 230;
const H = 78;

/** Easy attacks are the most severe, so feasibility uses the severity tokens. */
const FEAS_COLOR: Record<Feasibility, string> = {
  high: "var(--critical)",
  medium: "var(--high)",
  low: "var(--medium)",
  "very-low": "var(--low)",
};

type TreeNodeData = {
  node: AttackNode;
  feas: Feasibility | null;
  critical: boolean;
  selected: boolean;
};

function TreeNodeCard({ data }: NodeProps<Node<TreeNodeData>>) {
  const { node, feas, critical, selected } = data;
  const gate = node.kind !== "step";
  return (
    <div
      className="rounded-md border bg-card px-2.5 py-1.5 text-left shadow-sm"
      style={{
        width: W,
        minHeight: H - 8,
        borderColor: selected ? "var(--primary)" : critical ? "var(--primary)" : "var(--border)",
        borderWidth: selected ? 2 : 1,
        borderStyle: gate ? "solid" : "dashed",
      }}
    >
      <Handle
        type="target"
        position={Position.Top}
        className="!h-1.5 !w-1.5 !border-0 !bg-border"
      />
      <div className="flex items-center justify-between gap-1">
        <span
          className="rounded px-1 font-mono text-[10px] font-semibold"
          style={{
            background: gate ? "var(--intel)" : "transparent",
            color: gate ? "var(--background)" : "var(--muted-foreground)",
            border: gate ? "none" : "1px solid var(--border)",
          }}
        >
          {gate ? node.kind.toUpperCase() : "STEP"}
        </span>
        <span
          className="rounded px-1 text-[10px] font-medium"
          style={{
            color: feas ? FEAS_COLOR[feas] : "var(--muted-foreground)",
            border: `1px solid ${feas ? FEAS_COLOR[feas] : "var(--border)"}`,
          }}
        >
          {feas ? FEASIBILITY_LABEL[feas] : "unrated"}
        </span>
      </div>
      <div className="mt-1 line-clamp-2 text-xs leading-snug" title={node.label}>
        {node.label}
      </div>
      {(node.cve || node.technique || node.threat) && (
        <div className="mt-1 flex flex-wrap gap-1 font-mono text-[9px] text-muted-foreground">
          {node.cve && <span style={{ color: "var(--critical)" }}>{node.cve}</span>}
          {node.technique && <span>{node.technique}</span>}
          {node.threat && <span>R155 {node.threat}</span>}
        </div>
      )}
      {gate && (
        <Handle
          type="source"
          position={Position.Bottom}
          className="!h-1.5 !w-1.5 !border-0 !bg-border"
        />
      )}
    </div>
  );
}

const nodeTypes = { tree: TreeNodeCard };

export function AttackTreeDiagram({
  root,
  critical,
  selectedId,
  onSelect,
}: {
  root: AttackNode;
  critical: ReadonlySet<string>;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
}) {
  const { nodes, edges } = useMemo(() => {
    const pos = layoutTree(root, { width: W, height: H, gapX: 24, gapY: 56 });
    const nodes: Node<TreeNodeData>[] = [];
    const edges: Edge[] = [];
    // A gate is on the critical path when any step below it is.
    const onPath = new Map<string, boolean>();
    const mark = (n: AttackNode): boolean => {
      const v = n.kind === "step" ? critical.has(n.id) : n.children.map(mark).some(Boolean);
      onPath.set(n.id, v);
      return v;
    };
    mark(root);
    const walk = (n: AttackNode) => {
      const p = pos.get(n.id)!;
      nodes.push({
        id: n.id,
        type: "tree",
        position: { x: p.x, y: p.y },
        data: {
          node: n,
          feas: feasibility(n),
          critical: onPath.get(n.id) ?? false,
          selected: n.id === selectedId,
        },
        draggable: false,
      });
      for (const c of n.children) {
        const hot = (onPath.get(n.id) ?? false) && (onPath.get(c.id) ?? false);
        edges.push({
          id: `${n.id}-${c.id}`,
          source: n.id,
          target: c.id,
          type: "smoothstep",
          style: {
            stroke: hot ? "var(--primary)" : "var(--intel)",
            strokeWidth: hot ? 2 : 1,
            strokeOpacity: hot ? 1 : 0.6,
          },
          label: n.kind === "and" ? "AND" : undefined,
          labelStyle: { fontSize: 9, fill: "var(--muted-foreground)" },
          labelBgStyle: { fill: "var(--card)" },
        });
        walk(c);
      }
    };
    walk(root);
    return { nodes, edges };
  }, [root, critical, selectedId]);

  return (
    <div className="h-[560px] w-full rounded border" data-testid="attack-tree-diagram">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.15 }}
        minZoom={0.15}
        nodesConnectable={false}
        elementsSelectable
        onNodeClick={(_, n) => onSelect(n.id === selectedId ? null : n.id)}
        onPaneClick={() => onSelect(null)}
      >
        <Background color="var(--border)" gap={20} />
        <Controls showInteractive={false} />
        <MiniMap
          pannable
          zoomable
          nodeColor={(n) => {
            const f = (n.data as TreeNodeData).feas;
            return f ? FEAS_COLOR[f] : "var(--muted-foreground)";
          }}
        />
      </ReactFlow>
    </div>
  );
}
