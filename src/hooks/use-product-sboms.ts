import { queryOptions, useQuery } from "@tanstack/react-query";
import { listLatestSboms, type LatestSbom } from "@/lib/sbom.functions";

export const latestSbomsQuery = queryOptions({
  queryKey: ["sboms", "latest"],
  queryFn: () => listLatestSboms(),
  staleTime: 60_000,
});

/** Each product's latest SBOM by product id. Empty while loading. */
export function useLatestSboms() {
  const q = useQuery(latestSbomsQuery);
  const byProduct = new Map<string, LatestSbom>((q.data ?? []).map((s) => [s.product_id, s]));
  return { byProduct, isLoading: q.isLoading };
}
