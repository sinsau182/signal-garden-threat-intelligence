import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { toast } from "sonner";
import { deleteProduct, deleteRelease, saveProduct, saveRelease } from "@/lib/products.functions";
import { CRITICALITIES, type Criticality } from "@/lib/data";
import type { Product } from "@/lib/products";
import { productsQuery } from "@/hooks/use-products";
import { DataTable, Panel, Tag } from "@/components/vsoc/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

const field = "space-y-1 text-xs";
const select = "h-9 w-full rounded border bg-background px-2 text-sm";
const errorText = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback);

/** Every query that shows product names or importance. */
function useRefreshProducts() {
  const qc = useQueryClient();
  return () => {
    void qc.invalidateQueries({ queryKey: productsQuery.queryKey });
    void qc.invalidateQueries({ queryKey: ["findings"] });
  };
}

/** Add a product (no `product`) or edit one. The id is set from the name and never changes. */
export function ProductForm({ product, onClose }: { product?: Product; onClose: () => void }) {
  const refresh = useRefreshProducts();
  const navigate = useNavigate();
  const [name, setName] = useState(product?.name ?? "");
  const [type, setType] = useState(product?.type ?? "");
  const [criticality, setCriticality] = useState<Criticality>(product?.criticality ?? "medium");
  const [description, setDescription] = useState(product?.description ?? "");
  const save = useMutation({
    mutationFn: () =>
      saveProduct({
        data: { ...(product ? { id: product.id } : {}), name, type, criticality, description },
      }),
    onSuccess: ({ id }) => {
      toast.success(product ? "Product updated" : "Product added");
      refresh();
      onClose();
      if (!product) void navigate({ to: "/products/$id", params: { id } });
    },
    onError: (e) => toast.error(errorText(e, "Save failed")),
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{product ? `Edit ${product.name}` : "Add product"}</DialogTitle>
          <DialogDescription>
            Importance weights the fix-first score: high moves a product's findings up, low moves
            them down.
          </DialogDescription>
        </DialogHeader>
        <form
          className="grid gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <label className={field}>
            <span>Name</span>
            <Input
              required
              minLength={2}
              maxLength={120}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className={field}>
              <span>Type</span>
              <Input
                maxLength={60}
                placeholder="ECU, Telematics, Charging…"
                value={type}
                onChange={(e) => setType(e.target.value)}
              />
            </label>
            <label className={field}>
              <span>Importance</span>
              <select
                className={select}
                value={criticality}
                onChange={(e) => setCriticality(e.target.value as Criticality)}
              >
                {CRITICALITIES.map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            </label>
          </div>
          <label className={field}>
            <span>Description</span>
            <Textarea
              rows={3}
              maxLength={2000}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </label>
          {product && <p className="text-[11px] text-muted-foreground">Id: {product.id}</p>}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending ? "Saving…" : "Save"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** Delete a product; the server refuses while it has SBOMs, attack trees or topology ECUs. */
export function DeleteProductButton({ product }: { product: Product }) {
  const refresh = useRefreshProducts();
  const navigate = useNavigate();
  const del = useMutation({
    mutationFn: () => deleteProduct({ data: { id: product.id } }),
    onSuccess: () => {
      toast.success(`${product.name} deleted`);
      refresh();
      void navigate({ to: "/products" });
    },
    onError: (e) => toast.error(errorText(e, "Delete failed")),
  });
  return (
    <Button
      size="sm"
      variant="outline"
      disabled={del.isPending}
      onClick={() => {
        if (window.confirm(`Delete ${product.name} and its releases?`)) del.mutate();
      }}
    >
      Delete
    </Button>
  );
}

/** A product's firmware releases, newest first, with add and delete for editors. */
export function ReleasesPanel({
  product,
  sbomReleases,
  canEdit,
}: {
  product: Product;
  /** Releases that have at least one SBOM filed. */
  sbomReleases: ReadonlySet<string>;
  canEdit: boolean;
}) {
  const refresh = useRefreshProducts();
  const [version, setVersion] = useState("");
  const [releasedAt, setReleasedAt] = useState("");
  const [notes, setNotes] = useState("");
  const add = useMutation({
    mutationFn: () =>
      saveRelease({
        data: {
          productId: product.id,
          version: version.trim(),
          releasedAt: releasedAt || null,
          notes,
        },
      }),
    onSuccess: () => {
      toast.success(`Release ${version.trim()} saved`);
      setVersion("");
      setReleasedAt("");
      setNotes("");
      refresh();
    },
    onError: (e) => toast.error(errorText(e, "Save failed")),
  });
  const del = useMutation({
    mutationFn: (v: string) => deleteRelease({ data: { productId: product.id, version: v } }),
    onSuccess: () => {
      toast.success("Release deleted");
      refresh();
    },
    onError: (e) => toast.error(errorText(e, "Delete failed")),
  });

  return (
    <Panel title={`Releases · ${product.releases.length}`}>
      {canEdit && (
        <form
          className="mb-3 flex flex-wrap gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (version.trim()) add.mutate();
          }}
        >
          <Input
            className="w-32 font-mono"
            required
            maxLength={64}
            placeholder="version"
            aria-label="Version"
            value={version}
            onChange={(e) => setVersion(e.target.value)}
          />
          <Input
            className="w-40"
            type="date"
            aria-label="Release date"
            value={releasedAt}
            onChange={(e) => setReleasedAt(e.target.value)}
          />
          <Input
            className="w-64"
            maxLength={2000}
            placeholder="notes (optional)"
            aria-label="Notes"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
          <Button type="submit" size="sm" disabled={add.isPending || !version.trim()}>
            Add release
          </Button>
        </form>
      )}
      {product.releases.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No releases yet. Add one, or upload an SBOM: its release is recorded automatically.
        </p>
      ) : (
        <DataTable head={["Version", "Released", "SBOM", "Notes", ""]}>
          {product.releases.map((r, i) => (
            <tr key={r.version}>
              <td className="font-mono text-xs">
                {r.version} {i === 0 && <Tag tone="primary">current</Tag>}
              </td>
              <td className="font-mono text-xs text-muted-foreground">{r.releasedAt ?? "—"}</td>
              <td>
                {sbomReleases.has(r.version) ? <Tag tone="intel">filed</Tag> : <Tag>none</Tag>}
              </td>
              <td className="max-w-md text-xs text-muted-foreground">{r.notes}</td>
              <td className="text-right">
                {canEdit && !sbomReleases.has(r.version) && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={del.isPending}
                    onClick={() => {
                      if (window.confirm(`Delete release ${r.version}?`)) del.mutate(r.version);
                    }}
                  >
                    Delete
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </DataTable>
      )}
    </Panel>
  );
}
