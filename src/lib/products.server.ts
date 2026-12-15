// Server-only reads of the product register (migration 0007).
import { rowToProduct, type Product, type ProductRow } from "@/lib/products";

type Admin = (typeof import("@/integrations/supabase/client.server"))["supabaseAdmin"];

const SELECT =
  "id, name, type, criticality, description, product_releases(version, released_at, notes, created_at)";

/** Every product with its releases, by name. */
export async function readProducts(admin: Admin): Promise<Product[]> {
  const { data, error } = await admin
    .from("products" as never)
    .select(SELECT)
    .order("name")
    .limit(1000);
  if (error) throw new Error(`Could not load products: ${error.message}`);
  return (data as unknown as ProductRow[]).map(rowToProduct);
}

export async function productExists(admin: Admin, id: string): Promise<boolean> {
  const { data, error } = await admin
    .from("products" as never)
    .select("id")
    .eq("id", id)
    .maybeSingle();
  if (error) throw new Error(error.message);
  return !!data;
}

/** Record a release when an SBOM is filed for a version the register does not know yet. */
export async function ensureRelease(admin: Admin, productId: string, version: string, by: string) {
  const { error } = await admin
    .from("product_releases" as never)
    .upsert({ product_id: productId, version, created_by: by } as never, {
      onConflict: "product_id,version",
      ignoreDuplicates: true,
    });
  if (error)
    console.error(`[products] could not record release ${productId} ${version}:`, error.message);
}
