import { Tag } from "@/components/vsoc/ui";
import { useFindings } from "@/hooks/use-findings";

/** Says plainly whether the scores on this page are ingested intel or seed values. */
export function IntelStatus() {
  const { findings, isLoading, updatedAt, error } = useFindings();
  if (isLoading) return <Tag>Loading intel…</Tag>;
  if (error) return <Tag tone="critical">{error}</Tag>;
  if (!updatedAt) return <Tag tone="critical">Seed scores · no feed has run yet</Tag>;
  const live = findings.filter((f) => f.live).length;
  return (
    <Tag tone={live === findings.length ? "ok" : "intel"}>
      {live}/{findings.length} live scores · {new Date(updatedAt).toLocaleString()}
    </Tag>
  );
}
