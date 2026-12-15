import { queryOptions, useQuery } from "@tanstack/react-query";
import { listProducts } from "@/lib/products.functions";
import type { Product } from "@/lib/products";

export const productsQuery = queryOptions({
  queryKey: ["products"],
  queryFn: () => listProducts(),
  staleTime: 5 * 60_000,
});

const EMPTY: Product[] = [];

/** The product register. Empty while loading. */
export function useProducts() {
  const q = useQuery(productsQuery);
  return {
    products: q.data ?? EMPTY,
    isLoading: q.isLoading,
    error: q.error instanceof Error ? q.error.message : null,
  };
}
