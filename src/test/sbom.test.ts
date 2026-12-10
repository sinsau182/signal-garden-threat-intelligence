import { describe, expect, it } from "vitest";
import { riskScore } from "@/lib/data";
import { cvss3BaseScore } from "@/lib/cvss";
import { productStats } from "@/lib/findings";
import {
  componentKey,
  diffSboms,
  parsePurl,
  parseSbom,
  parseSbomText,
  purlBase,
  SbomFormatError,
} from "@/lib/sbom";
import {
  compareVersions,
  dedupeFindings,
  osvCve,
  osvFixed,
  osvSeverity,
  slaDays,
  versionedPurl,
  type SbomFinding,
} from "@/lib/sbom.server";

const cyclonedx = (over: Record<string, unknown> = {}) => ({
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  metadata: {
    timestamp: "2026-11-30T10:00:00Z",
    authors: [{ name: "Build Bot" }],
  },
  components: [
    {
      "bom-ref": "log4j",
      group: "org.apache.logging.log4j",
      name: "log4j-core",
      version: "2.14.1",
      supplier: { name: "Apache" },
      purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      hashes: [{ alg: "SHA-256", content: "abc" }],
      components: [
        {
          "bom-ref": "nested",
          name: "nested-lib",
          version: "1.0",
          cpe: "cpe:2.3:a:x:nested-lib:1.0:*:*:*:*:*:*:*",
        },
      ],
    },
    { "bom-ref": "busybox", name: "busybox", version: "unknown" },
  ],
  dependencies: [{ ref: "log4j", dependsOn: ["nested"] }],
  ...over,
});

const spdx = {
  spdxVersion: "SPDX-2.3",
  SPDXID: "SPDXRef-DOCUMENT",
  creationInfo: {
    created: "2026-11-30T10:00:00Z",
    creators: ["Tool: syft", "Organization: Tier1 GmbH"],
  },
  documentDescribes: ["SPDXRef-root"],
  packages: [
    { SPDXID: "SPDXRef-root", name: "tcu-firmware", versionInfo: "2.9.0" },
    {
      SPDXID: "SPDXRef-openssl",
      name: "openssl",
      versionInfo: "1.1.1k",
      supplier: "Organization: OpenSSL Project",
      externalRefs: [
        {
          referenceCategory: "SECURITY",
          referenceType: "cpe23Type",
          referenceLocator: "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*",
        },
        {
          referenceCategory: "PACKAGE-MANAGER",
          referenceType: "purl",
          referenceLocator: "pkg:deb/debian/openssl@1.1.1k",
        },
      ],
      checksums: [{ algorithm: "SHA256", checksumValue: "def" }],
    },
    { SPDXID: "SPDXRef-zlib", name: "zlib", versionInfo: "NOASSERTION", supplier: "NOASSERTION" },
  ],
  relationships: [
    {
      spdxElementId: "SPDXRef-DOCUMENT",
      relationshipType: "DESCRIBES",
      relatedSpdxElement: "SPDXRef-root",
    },
    {
      spdxElementId: "SPDXRef-root",
      relationshipType: "DEPENDS_ON",
      relatedSpdxElement: "SPDXRef-openssl",
    },
  ],
};

describe("CycloneDX adapter", () => {
  it("reads metadata and nested components into the internal model", () => {
    const s = parseSbom(cyclonedx());
    expect(s.format).toBe("cyclonedx");
    expect(s.author).toBe("Build Bot");
    expect(s.components.map((c) => c.ref)).toEqual(["log4j", "nested", "busybox"]);
    const log4j = s.components[0]!;
    expect(log4j.name).toBe("org.apache.logging.log4j/log4j-core");
    expect(log4j.ecosystem).toBe("Maven");
    expect(log4j.hashes).toEqual([{ alg: "SHA-256", value: "abc" }]);
    expect(log4j.flags).toEqual([]);
    expect(s.dependencyCount).toBe(1);
  });

  it("flags placeholder versions, missing suppliers and missing identifiers", () => {
    const s = parseSbom(cyclonedx());
    expect(s.components[2]!.flags).toEqual(["version", "supplier", "identifier"]);
    expect(s.components[1]!.flags).toEqual(["supplier"]);
    expect(s.qualityScore).toBe(33);
    expect(s.accepted).toBe(true);
    expect(s.issues.map((i) => i.code)).toEqual(["version", "supplier", "identifier"]);
  });

  it("rejects an SBOM without author or timestamp", () => {
    const s = parseSbom(cyclonedx({ metadata: {} }));
    expect(s.accepted).toBe(false);
    expect(s.issues.filter((i) => i.level === "error").map((i) => i.code)).toEqual([
      "author",
      "timestamp",
    ]);
  });

  it("falls back to tool names for the author (1.5 tools object)", () => {
    const s = parseSbom(
      cyclonedx({
        metadata: {
          timestamp: "2026-11-30T10:00:00Z",
          tools: { components: [{ vendor: "anchore", name: "syft" }] },
        },
      }),
    );
    expect(s.author).toBe("anchore syft");
  });

  it("rejects unsupported spec versions and unnamed components", () => {
    expect(() => parseSbom(cyclonedx({ specVersion: "1.1" }))).toThrow(SbomFormatError);
    const s = parseSbom(cyclonedx({ components: [{ version: "1" }] }));
    expect(s.accepted).toBe(false);
    expect(s.issues.some((i) => i.code === "component-name")).toBe(true);
  });

  it("makes repeated bom-refs unique", () => {
    const s = parseSbom(
      cyclonedx({
        components: [
          { "bom-ref": "a", name: "x" },
          { "bom-ref": "a", name: "y" },
        ],
      }),
    );
    expect(s.components.map((c) => c.ref)).toEqual(["a", "a#2"]);
  });
});

describe("SPDX adapter", () => {
  it("skips the described package and reads refs, suppliers and checksums", () => {
    const s = parseSbom(spdx);
    expect(s.format).toBe("spdx");
    expect(s.author).toBe("Tier1 GmbH");
    expect(s.components.map((c) => c.name)).toEqual(["openssl", "zlib"]);
    const openssl = s.components[0]!;
    expect(openssl.supplier).toBe("OpenSSL Project");
    expect(openssl.purl).toBe("pkg:deb/debian/openssl@1.1.1k");
    expect(openssl.cpe).toContain("openssl:openssl:1.1.1k");
    expect(openssl.ecosystem).toBe("Debian");
    expect(s.components[1]!.flags).toEqual(["version", "supplier", "identifier"]);
    expect(s.dependencyCount).toBe(1);
  });

  it("rejects empty SPDX 3.0 graphs and other documents", () => {
    expect(() =>
      parseSbom({ "@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld" }),
    ).toThrow(/3\.0/);
    expect(() => parseSbom({ hello: "world" })).toThrow(SbomFormatError);
    expect(() => parseSbomText("<bom/>")).toThrow(/not supported/);
    expect(() => parseSbomText("name,version")).toThrow(/Unrecognised SBOM/);
  });
});

describe("PURL", () => {
  it("parses namespace, name and percent-encoded version", () => {
    expect(parsePurl("pkg:npm/%40babel/core@7.0.0%2Bx?arch=x#sub")).toEqual({
      type: "npm",
      namespace: "@babel",
      name: "core",
      version: "7.0.0+x",
    });
    expect(parsePurl("not-a-purl")).toBeNull();
    expect(purlBase("pkg:maven/g/a@1.0?type=jar")).toBe("pkg:maven/g/a");
  });

  it("adds the component version when the PURL has none", () => {
    expect(versionedPurl({ purl: "pkg:pypi/django", version: "3.2" })).toBe("pkg:pypi/django@3.2");
    expect(versionedPurl({ purl: "pkg:pypi/django@4.0", version: "3.2" })).toBe(
      "pkg:pypi/django@4.0",
    );
    expect(versionedPurl({ purl: "pkg:pypi/django", version: null })).toBeNull();
    expect(versionedPurl({ purl: null, version: "1" })).toBeNull();
  });
});

describe("release diff", () => {
  it("reports added, removed and changed components by identity", () => {
    const prev = [
      { name: "a", version: "1", purl: "pkg:npm/a@1", cpe: null },
      { name: "b", version: "1", purl: null, cpe: null },
    ];
    const next = [
      { name: "a", version: "2", purl: "pkg:npm/a@2", cpe: null },
      { name: "c", version: "1", purl: null, cpe: "cpe:2.3:a:v:c:1:*:*:*:*:*:*:*" },
    ];
    const d = diffSboms(prev, next);
    expect(d.changed).toEqual([{ name: "a", from: "1", to: "2" }]);
    expect(d.added).toEqual([{ name: "c", version: "1" }]);
    expect(d.removed).toEqual([{ name: "b", version: "1" }]);
    expect(componentKey(next[1]!)).toBe("cpe:v:c");
  });
});

describe("CVSS v3 base score", () => {
  it.each([
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10],
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8],
    ["CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0],
  ])("%s = %s", (vector, score) => {
    expect(cvss3BaseScore(vector)).toBe(score);
  });

  it("rejects incomplete or non-v3 vectors", () => {
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L")).toBeNull();
    expect(
      cvss3BaseScore("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    ).toBeNull();
  });
});

describe("OSV mapping", () => {
  const rec = {
    id: "GHSA-jfh8-c2jp-5v3q",
    aliases: ["CVE-2021-44228"],
    summary: "Log4Shell",
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }],
    database_specific: { severity: "CRITICAL" },
    affected: [
      {
        package: {
          ecosystem: "Maven",
          name: "org.apache.logging.log4j:log4j-core",
          purl: "pkg:maven/org.apache.logging.log4j/log4j-core",
        },
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.0" }, { fixed: "2.15.0" }] }],
      },
      {
        package: { ecosystem: "Maven", name: "other:thing" },
        ranges: [{ type: "ECOSYSTEM", events: [{ fixed: "9.9" }] }],
      },
    ],
  };

  it("finds the CVE, the fix for this package and the score", () => {
    expect(osvCve(rec)).toBe("CVE-2021-44228");
    expect(osvCve({ id: "CVE-2020-1", aliases: [] })).toBe("CVE-2020-1");
    expect(osvCve({ id: "PYSEC-1" })).toBeNull();
    expect(osvFixed(rec, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")).toBe("2.15.0");
    expect(osvSeverity(rec)).toEqual({ cvss: 10, severity: "CRITICAL" });
  });

  it("picks the lowest fix above the installed version and ignores git ranges", () => {
    const multi = {
      id: "GHSA-x",
      affected: [
        {
          package: { ecosystem: "PyPI", name: "django", purl: "pkg:pypi/django" },
          ranges: [
            { type: "GIT", events: [{ fixed: "5b6b257fa7ec" }] },
            { type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.2.28" }] },
            { type: "ECOSYSTEM", events: [{ introduced: "3.0" }, { fixed: "3.2.13" }] },
            { type: "ECOSYSTEM", events: [{ introduced: "4.0" }, { fixed: "4.0.4" }] },
          ],
        },
      ],
    };
    expect(osvFixed(multi, "pkg:pypi/django@3.2.0")).toBe("3.2.13");
    expect(osvFixed(multi, "pkg:pypi/django", "3.2.0")).toBe("3.2.13");
    expect(osvFixed(multi, "pkg:pypi/django@9.0")).toBe("2.2.28, 3.2.13, 4.0.4");
    expect(compareVersions("3.2.10", "3.2.9")).toBeGreaterThan(0);
    expect(compareVersions("1.0", "1.0.0")).toBe(0);
  });
});

describe("SBOM findings", () => {
  const f = (over: Partial<SbomFinding>): SbomFinding => ({
    cve: "CVE-1",
    advisory: "GHSA-1",
    component: "x",
    version: "1",
    product: "p-tcu-200",
    cvss: 5,
    epss: 0,
    kev: false,
    actor: false,
    exposure: 1,
    reach: 1,
    fix: "none listed",
    status: "Open",
    sla: 80,
    ...over,
  });

  it("merges advisories for the same vulnerability on the same component", () => {
    const out = dedupeFindings([f({}), f({ advisory: "PYSEC-1", cvss: 7.5, sla: 20, fix: "1.2" })]);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ cvss: 7.5, sla: 20, fix: "1.2" });
  });

  it("counts a product's open and KEV findings, with risk from its worst one", () => {
    const list = [
      f({ cve: "CVE-1", cvss: 9.8, kev: true }),
      f({ cve: "CVE-2", cvss: 4 }),
      f({ cve: "CVE-3", cvss: 10, status: "Closed" }),
      f({ cve: "CVE-4", cvss: 10, product: "p-ivi-700" }),
    ];
    const st = productStats(list, "p-tcu-200", riskScore);
    expect(st).toEqual({ open: 2, kev: 1, risk: riskScore(list[0]!) });
  });

  it("has no risk for a product without findings", () => {
    expect(productStats([f({})], "p-bms-050", riskScore)).toEqual({ open: 0, kev: 0, risk: null });
  });

  it("sets remediation deadlines by CVSS band", () => {
    expect([9.8, 7, 4, 1].map(slaDays)).toEqual([7, 30, 90, 180]);
  });
});
