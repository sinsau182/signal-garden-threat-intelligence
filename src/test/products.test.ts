import { describe, expect, it } from "vitest";
import {
  compareVersions,
  productIdFor,
  productInputSchema,
  productName,
  releaseInputSchema,
  rowToProduct,
  sortReleases,
} from "@/lib/products";

const rel = (version: string, releasedAt: string | null = null, createdAt = "2026-01-01") => ({
  version,
  releasedAt,
  notes: "",
  createdAt,
});

describe("product register", () => {
  it("derives a unique kebab-case id from the name", () => {
    expect(productIdFor("TCU-300 Telematics", new Set())).toBe("p-tcu-300-telematics");
    expect(productIdFor("Gateway", new Set(["p-gateway", "p-gateway-2"]))).toBe("p-gateway-3");
    expect(productIdFor("Ünïcode Böx", new Set())).toBe("p-unicode-box");
    expect(productIdFor("***", new Set())).toBe("p-product");
  });

  it("compares versions by number, not by text", () => {
    expect(compareVersions("2.10.0", "2.9.0")).toBeGreaterThan(0);
    expect(compareVersions("1.0", "1.0.1")).toBeLessThan(0);
    expect(compareVersions("3.0.7", "3.0.7")).toBe(0);
  });

  it("puts the newest release first: release date, then version, then when recorded", () => {
    expect(sortReleases([rel("2.9.0"), rel("2.10.0"), rel("1.0")]).map((r) => r.version)).toEqual([
      "2.10.0",
      "2.9.0",
      "1.0",
    ]);
    expect(
      sortReleases([rel("9.0", "2025-01-01"), rel("1.0", "2026-06-01")]).map((r) => r.version),
    ).toEqual(["1.0", "9.0"]);
    expect(
      sortReleases([rel("beta", null, "2026-01-01"), rel("beta", null, "2026-02-01")]).map(
        (r) => r.createdAt,
      ),
    ).toEqual(["2026-02-01", "2026-01-01"]);
  });

  it("maps a row, with the newest release as the current firmware", () => {
    const p = rowToProduct({
      id: "p-tcu-200",
      name: "TCU-200 Telematics",
      type: "Telematics",
      criticality: "high",
      description: "",
      product_releases: [
        { version: "2.9.0", released_at: null, notes: "", created_at: "2026-01-01" },
        { version: "2.10.1", released_at: null, notes: "fix", created_at: "2026-02-01" },
      ],
    });
    expect(p.firmware).toBe("2.10.1");
    expect(p.releases.map((r) => r.version)).toEqual(["2.10.1", "2.9.0"]);
    expect(rowToProduct({ ...p, product_releases: [] }).firmware).toBe("");
    expect(productName([p], "p-tcu-200")).toBe("TCU-200 Telematics");
    expect(productName([p], "p-gone")).toBe("p-gone");
  });

  it("validates product and release input", () => {
    expect(productInputSchema.parse({ name: "Gateway" })).toMatchObject({
      criticality: "medium",
      type: "",
    });
    expect(() => productInputSchema.parse({ name: "G" })).toThrow();
    expect(() => productInputSchema.parse({ name: "Gateway", criticality: "urgent" })).toThrow();
    expect(() => productInputSchema.parse({ id: "Bad Id", name: "Gateway" })).toThrow();
    expect(releaseInputSchema.parse({ productId: "p-gw", version: "1.2.3-rc1" }).releasedAt).toBe(
      null,
    );
    expect(() => releaseInputSchema.parse({ productId: "p-gw", version: "1 2" })).toThrow();
    expect(() =>
      releaseInputSchema.parse({ productId: "p-gw", version: "1.0", releasedAt: "May 1" }),
    ).toThrow();
  });
});
