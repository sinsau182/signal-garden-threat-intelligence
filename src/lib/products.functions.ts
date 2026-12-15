import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { PRODUCT_EDITOR_ROLES } from "@/lib/auth/roles";
import {
  PRODUCT_ID_RE,
  productIdFor,
  productInputSchema,
  releaseInputSchema,
  type Product,
} from "@/lib/products";
import { productEcus, topology } from "@/lib/topology";

// Product register (roadmap task 1). Everyone signed in reads it; product security engineers
// and admins change it. Every change is written to the audit log.

const db = async () => (await import("@/integrations/supabase/client.server")).supabaseAdmin;
type Admin = Awaited<ReturnType<typeof db>>;

export const listProducts = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<Product[]> => {
    const { readProducts } = await import("@/lib/products.server");
    return readProducts(await db());
  });

/** Create (no id) or update a product. The id is fixed at creation. */
export const saveProduct = createServerFn({ method: "POST" })
  .middleware([requireRole(PRODUCT_EDITOR_ROLES)])
  .validator((input: z.input<typeof productInputSchema>) => productInputSchema.parse(input))
  .handler(async ({ data, context }): Promise<{ id: string }> => {
    const admin = await db();
    const who = context.user.email ?? context.user.id;
    const fields = {
      name: data.name,
      type: data.type,
      criticality: data.criticality,
      description: data.description,
      updated_by: who,
      updated_at: new Date().toISOString(),
    };
    if (data.id) {
      const { data: row, error } = await admin
        .from("products" as never)
        .update(fields as never)
        .eq("id", data.id)
        .select("id")
        .maybeSingle();
      if (error) throw new Error(error.message);
      if (!row) throw new Error(`Unknown product ${data.id}`);
      await audit(admin, context.user.id, "product.update", data.id, fields);
      return { id: data.id };
    }
    const { data: ids, error: idError } = await admin.from("products" as never).select("id");
    if (idError) throw new Error(idError.message);
    const id = productIdFor(
      data.name,
      new Set((ids as unknown as { id: string }[]).map((r) => r.id)),
    );
    const { error } = await admin
      .from("products" as never)
      .insert({ id, ...fields, created_by: who } as never);
    if (error)
      throw new Error(
        error.code === "23505" ? "A product with that id already exists." : error.message,
      );
    await audit(admin, context.user.id, "product.create", id, fields);
    return { id };
  });

const idInput = z.object({ id: z.string().regex(PRODUCT_ID_RE) });

/**
 * Delete a product. Refused while the vehicle topology places it on an ECU, or while it has
 * SBOMs or attack trees (the database enforces the last two).
 */
export const deleteProduct = createServerFn({ method: "POST" })
  .middleware([requireRole(PRODUCT_EDITOR_ROLES)])
  .validator((input: z.input<typeof idInput>) => idInput.parse(input))
  .handler(async ({ data, context }) => {
    const ecus = productEcus(data.id);
    if (ecus.length > 0 || topology.products.some((p) => p.id === data.id))
      throw new Error(
        `The vehicle topology still uses this product${ecus.length ? ` (ECU ${ecus.map((e) => e.id).join(", ")})` : ""}. Remove it from config/vehicle-topology.json first.`,
      );
    const admin = await db();
    const { error } = await admin
      .from("products" as never)
      .delete()
      .eq("id", data.id);
    if (error)
      throw new Error(
        error.code === "23503"
          ? "This product still has SBOMs or attack trees. Delete those first."
          : error.message,
      );
    await audit(admin, context.user.id, "product.delete", data.id, {});
    return { ok: true };
  });

/** Add a release, or update the date and notes of one that exists. */
export const saveRelease = createServerFn({ method: "POST" })
  .middleware([requireRole(PRODUCT_EDITOR_ROLES)])
  .validator((input: z.input<typeof releaseInputSchema>) => releaseInputSchema.parse(input))
  .handler(async ({ data, context }) => {
    const admin = await db();
    const { error } = await admin.from("product_releases" as never).upsert(
      {
        product_id: data.productId,
        version: data.version,
        released_at: data.releasedAt,
        notes: data.notes,
        created_by: context.user.email ?? context.user.id,
      } as never,
      { onConflict: "product_id,version" },
    );
    if (error)
      throw new Error(error.code === "23503" ? `Unknown product ${data.productId}` : error.message);
    await audit(admin, context.user.id, "product.release.save", data.productId, {
      version: data.version,
      releasedAt: data.releasedAt,
    });
    return { ok: true };
  });

const releaseKey = z.object({
  productId: z.string().regex(PRODUCT_ID_RE),
  version: z.string().min(1).max(64),
});

/** Delete a release. Refused while an SBOM is filed for it. */
export const deleteRelease = createServerFn({ method: "POST" })
  .middleware([requireRole(PRODUCT_EDITOR_ROLES)])
  .validator((input: z.input<typeof releaseKey>) => releaseKey.parse(input))
  .handler(async ({ data, context }) => {
    const admin = await db();
    const { count, error: countError } = await admin
      .from("sboms" as never)
      .select("id", { count: "exact", head: true })
      .eq("product_id", data.productId)
      .eq("release", data.version);
    if (countError) throw new Error(countError.message);
    if (count) throw new Error(`Release ${data.version} has ${count} SBOM(s). Delete them first.`);
    const { error } = await admin
      .from("product_releases" as never)
      .delete()
      .eq("product_id", data.productId)
      .eq("version", data.version);
    if (error) throw new Error(error.message);
    await audit(admin, context.user.id, "product.release.delete", data.productId, {
      version: data.version,
    });
    return { ok: true };
  });

async function audit(
  admin: Admin,
  actor: string,
  action: string,
  entityId: string,
  diff: Record<string, unknown>,
) {
  const { error } = await admin.from("audit_log").insert({
    actor,
    action,
    entity: "products",
    entity_id: entityId,
    diff: JSON.parse(JSON.stringify(diff)),
  });
  if (error) console.error("[products] audit log write failed:", error.message);
}
