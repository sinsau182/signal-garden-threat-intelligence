/**
 * Top-down tidy layout for attack trees: leaves left to right in order, each parent
 * centred over its children, one row per depth. Pure and client-safe.
 */
export type LayoutNode = { id: string; children: readonly LayoutNode[] };
export type Placed = { x: number; y: number; depth: number };

export function layoutTree(
  root: LayoutNode,
  opts: { width: number; height: number; gapX: number; gapY: number },
): Map<string, Placed> {
  const out = new Map<string, Placed>();
  let nextX = 0;
  const walk = (n: LayoutNode, depth: number): number => {
    const y = depth * (opts.height + opts.gapY);
    if (n.children.length === 0) {
      const x = nextX;
      nextX += opts.width + opts.gapX;
      out.set(n.id, { x, y, depth });
      return x;
    }
    const xs = n.children.map((c) => walk(c, depth + 1));
    const x = (xs[0]! + xs[xs.length - 1]!) / 2;
    out.set(n.id, { x, y, depth });
    return x;
  };
  walk(root, 0);
  return out;
}
