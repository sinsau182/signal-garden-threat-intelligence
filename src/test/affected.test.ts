import { describe, expect, it } from "vitest";
import { groupAffected, normalizeAdvisoryId, type AffectedRow } from "@/lib/affected";

const row = (o: Partial<AffectedRow>): AffectedRow => ({
  product: "p-tcu-200",
  release: "2.9.1",
  latest: true,
  component: "openssl",
  version: "1.1.1k",
  purl: null,
  fixed: null,
  advisory: "CVE-2023-0286",
  origin: "sbom",
  ...o,
});

describe("normalizeAdvisoryId", () => {
  it("upper-cases CVE ids", () => {
    expect(normalizeAdvisoryId(" cve-2021-44228 ")).toBe("CVE-2021-44228");
  });
  it("keeps GHSA case", () => {
    expect(normalizeAdvisoryId("GHSA-jfh8-c2jp-5v3q")).toBe("GHSA-jfh8-c2jp-5v3q");
  });
  it("rejects filter syntax and empty input", () => {
    expect(normalizeAdvisoryId("CVE-1,advisory_id.neq.x")).toBeNull();
    expect(normalizeAdvisoryId("a)b")).toBeNull();
    expect(normalizeAdvisoryId("")).toBeNull();
  });
});

describe("groupAffected", () => {
  it("groups by product and lists releases and components once", () => {
    const g = groupAffected([
      row({ release: "2.9.0", latest: false }),
      row({}),
      row({ component: "libcurl", version: "7.79.0" }),
    ]);
    expect(g).toHaveLength(1);
    expect(g[0]!.releases).toEqual(["2.9.0", "2.9.1"]);
    expect(g[0]!.components).toEqual(["openssl 1.1.1k", "libcurl 7.79.0"]);
    expect(g[0]!.current).toBe(true);
  });
  it("puts products whose current release is affected first", () => {
    const g = groupAffected([
      row({ product: "p-a", latest: false }),
      row({ product: "p-b", latest: true }),
    ]);
    expect(g.map((p) => [p.product, p.current])).toEqual([
      ["p-b", true],
      ["p-a", false],
    ]);
  });
});
