import { queryOptions, useQuery } from "@tanstack/react-query";
import { getFindings } from "@/lib/cves.functions";

export const findingsQuery = queryOptions({
  queryKey: ["findings"],
  queryFn: () => getFindings(),
  staleTime: 5 * 60_000,
});

/** Findings scored from ingested feeds. Empty while loading, so seed scores never flash up. */
export function useFindings() {
  const q = useQuery(findingsQuery);
  return {
    findings: q.data?.findings ?? [],
    isLoading: q.isLoading,
    updatedAt: q.data?.updatedAt ?? null,
    error: q.data?.error ?? (q.isError ? "Could not load findings" : null),
  };
}
