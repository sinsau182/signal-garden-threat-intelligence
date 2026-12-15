import { Tag } from "@/components/vsoc/ui";
import { taxonomy, type VectorTotals } from "@/lib/attack-vectors";

/** One attack vector as a tag; the title shows its groups and exposure. */
export function VectorTag({ id }: { id: string | null | undefined }) {
  const v = id ? taxonomy.vectors.get(id) : undefined;
  if (!v) return <span className="text-xs text-muted-foreground">—</span>;
  const groups = v.groups.map((g) => taxonomy.groups.get(g)?.name ?? g).join(", ");
  return (
    <span title={`${v.name} · ${groups} · ${v.exposure}`}>
      <Tag tone="intel">{v.id}</Tag>
    </span>
  );
}

/** Counts per group as bars, with each group's busiest vectors underneath. */
export function VectorBreakdown({ totals, top = 3 }: { totals: VectorTotals; top?: number }) {
  const max = Math.max(1, ...Object.values(totals.byGroup));
  return (
    <div className="space-y-3">
      {taxonomy.config.groups.map((g) => {
        const n = totals.byGroup[g.id] ?? 0;
        const vectors = Object.entries(totals.byVector)
          .filter(([id]) => taxonomy.vectors.get(id)?.groups.includes(g.id))
          .sort((a, b) => b[1] - a[1])
          .slice(0, top);
        return (
          <div key={g.id} title={g.description}>
            <div className="flex items-baseline justify-between text-xs">
              <span>{g.name}</span>
              <span className="font-mono">{n}</span>
            </div>
            <div className="mt-1 h-1.5 rounded bg-muted">
              <div className="h-1.5 rounded bg-intel" style={{ width: `${(n / max) * 100}%` }} />
            </div>
            {vectors.length > 0 && (
              <div className="mt-1 flex flex-wrap gap-1 font-mono text-[10px] text-muted-foreground">
                {vectors.map(([id, c]) => (
                  <span key={id}>
                    {id} {c}
                  </span>
                ))}
              </div>
            )}
          </div>
        );
      })}
      {totals.unattributed > 0 && (
        <div className="text-[11px] text-muted-foreground">
          {totals.unattributed} without an interface or network: no vector
        </div>
      )}
    </div>
  );
}

/** One color token per group, in taxonomy order (colors only via src/styles.css tokens). */
export const GROUP_COLORS = [
  "var(--chart-1)",
  "var(--chart-2)",
  "var(--chart-3)",
  "var(--chart-4)",
  "var(--chart-5)",
] as const;
export const groupColor = (groupId: string) => {
  const i = taxonomy.config.groups.findIndex((g) => g.id === groupId);
  return GROUP_COLORS[(i < 0 ? 0 : i) % GROUP_COLORS.length];
};

/** Vector filter: a group matches every vector in it. */
export function VectorSelect({
  value,
  onChange,
  label = "All attack vectors",
}: {
  value: string;
  onChange: (v: string) => void;
  label?: string;
}) {
  return (
    <select
      className="h-9 rounded border bg-background px-2 text-sm"
      aria-label="Attack vector"
      value={value}
      onChange={(e) => onChange(e.target.value)}
    >
      <option value="">{label}</option>
      {taxonomy.config.groups.map((g) => (
        <optgroup key={g.id} label={g.name}>
          <option value={g.id}>All {g.name.toLowerCase()}</option>
          {taxonomy.config.vectors
            .filter((v) => v.groups.includes(g.id))
            .map((v) => (
              <option key={`${g.id}-${v.id}`} value={v.id}>
                {v.name}
              </option>
            ))}
        </optgroup>
      ))}
    </select>
  );
}
