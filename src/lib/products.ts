// Product register (roadmap task 1): products and their firmware releases, stored in
// public.products and public.product_releases (migration 0007). Pure and client-safe; reads
// and writes live in products.server.ts and products.functions.ts.
import * as z from "zod";
import { CRITICALITIES, type Criticality } from "@/lib/data";

export const PRODUCT_ID_RE = /^[a-z0-9][a-z0-9-]{1,62}$/;

export type Release = {
  version: string;
  releasedAt: string | null;
  notes: string;
  createdAt: string;
};

export type Product = {
  id: string;
  name: string;
  type: string;
  criticality: Criticality;
  description: string;
  /** Newest first (see sortReleases). */
  releases: Release[];
  /** The current release: what the SBOM upload form suggests. Empty when there is none. */
  firmware: string;
};

export const productInputSchema = z
  .object({
    /** Absent when creating: derived from the name. Never changes once created. */
    id: z.string().regex(PRODUCT_ID_RE, "lower-case letters, digits and -").optional(),
    name: z.string().trim().min(2).max(120),
    type: z.string().trim().max(60).default(""),
    criticality: z.enum(CRITICALITIES).default("medium"),
    description: z.string().trim().max(2000).default(""),
  })
  .strict();
export type ProductInput = z.infer<typeof productInputSchema>;

export const releaseInputSchema = z
  .object({
    productId: z.string().regex(PRODUCT_ID_RE),
    version: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .regex(/^[A-Za-z0-9][A-Za-z0-9._+-]*$/, "letters, digits and . _ + -"),
    releasedAt: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/, "date as YYYY-MM-DD")
      .nullable()
      .default(null),
    notes: z.string().trim().max(2000).default(""),
  })
  .strict();
export type ReleaseInput = z.infer<typeof releaseInputSchema>;

/** A new product's id: "p-" and its name in lower-case kebab form, unique among `taken`. */
export function productIdFor(name: string, taken: ReadonlySet<string>): string {
  const slug =
    name
      .toLowerCase()
      .normalize("NFKD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 50) || "product";
  const base = `p-${slug}`;
  if (!taken.has(base)) return base;
  for (let n = 2; ; n++) if (!taken.has(`${base}-${n}`)) return `${base}-${n}`;
}

const numeric = (v: string) => v.split(/[.+-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : NaN));

/** Compare two versions part by part (2.10.0 after 2.9.0); text parts fall back to text order. */
export function compareVersions(a: string, b: string): number {
  const pa = numeric(a);
  const pb = numeric(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? -1;
    const y = pb[i] ?? -1;
    if (Number.isNaN(x) || Number.isNaN(y)) return a.localeCompare(b);
    if (x !== y) return x - y;
  }
  return 0;
}

/**
 * Newest first: by release date when both have one, else by version number, else by when
 * the release was recorded.
 */
export function sortReleases(rs: readonly Release[]): Release[] {
  return [...rs].sort((a, b) => {
    if (a.releasedAt && b.releasedAt && a.releasedAt !== b.releasedAt)
      return b.releasedAt.localeCompare(a.releasedAt);
    const v = compareVersions(b.version, a.version);
    return v !== 0 ? v : b.createdAt.localeCompare(a.createdAt);
  });
}

export type ProductRow = {
  id: string;
  name: string;
  type: string;
  criticality: Criticality;
  description: string;
  product_releases?: {
    version: string;
    released_at: string | null;
    notes: string;
    created_at: string;
  }[];
};

export function rowToProduct(r: ProductRow): Product {
  const releases = sortReleases(
    (r.product_releases ?? []).map((x) => ({
      version: x.version,
      releasedAt: x.released_at,
      notes: x.notes,
      createdAt: x.created_at,
    })),
  );
  return {
    id: r.id,
    name: r.name,
    type: r.type,
    criticality: r.criticality,
    description: r.description,
    releases,
    firmware: releases[0]?.version ?? "",
  };
}

/** Name of a product id, or the id itself when it is not (or no longer) registered. */
export const productName = (products: readonly Pick<Product, "id" | "name">[], id: string) =>
  products.find((p) => p.id === id)?.name ?? id;
