import { describe, expect, it } from "vitest";
import {
  detectEncoding,
  mapColumns,
  parseSbom,
  readSbomText,
  SbomFormatError,
  tableToCycloneDx,
} from "@/lib/sbom";

// The same two-component SBOM (openssl + log4j-core, one dependency) in every encoding.
const expected = [
  {
    name: "openssl",
    version: "1.1.1w",
    supplier: "OpenSSL Project",
    purl: "pkg:generic/openssl@1.1.1w",
  },
  {
    name: "org.apache.logging.log4j/log4j-core",
    version: "2.14.1",
    supplier: "Apache",
    purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
  },
];

const cdxXml = (ns = "1.5") => `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/${ns}" version="1">
  <metadata>
    <timestamp>2026-12-01T10:00:00Z</timestamp>
    <authors><author><name>Build Bot</name></author></authors>
  </metadata>
  <components>
    <component type="library" bom-ref="openssl">
      <supplier><name>OpenSSL Project</name></supplier>
      <name>openssl</name>
      <version>1.1.1w</version>
      <hashes><hash alg="SHA-256">${"a".repeat(64)}</hash></hashes>
      <purl>pkg:generic/openssl@1.1.1w</purl>
    </component>
    <component type="library" bom-ref="log4j">
      <supplier><name>Apache</name></supplier>
      <group>org.apache.logging.log4j</group>
      <name>log4j-core</name>
      <version>2.14.1</version>
      <purl>pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1</purl>
    </component>
  </components>
  <dependencies>
    <dependency ref="log4j"><dependency ref="openssl"/></dependency>
  </dependencies>
</bom>`;

const tagValue = `SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: tcu-200
Creator: Organization: Example OEM
Creator: Tool: syft-1.0
Created: 2026-12-01T10:00:00Z

PackageName: tcu-200
SPDXID: SPDXRef-product
PackageVersion: 2.9.0

PackageName: openssl
SPDXID: SPDXRef-openssl
PackageVersion: 1.1.1w
PackageSupplier: Organization: OpenSSL Project
PackageChecksum: SHA256: ${"a".repeat(64)}
ExternalRef: PACKAGE-MANAGER purl pkg:generic/openssl@1.1.1w
PackageComment: <text>multi
line comment</text>

PackageName: org.apache.logging.log4j/log4j-core
SPDXID: SPDXRef-log4j
PackageVersion: 2.14.1
PackageSupplier: Organization: Apache
ExternalRef: PACKAGE-MANAGER purl pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1

FileName: ./not-a-package
SPDXID: SPDXRef-file

Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-product
Relationship: SPDXRef-product DEPENDS_ON SPDXRef-log4j
Relationship: SPDXRef-log4j DEPENDS_ON SPDXRef-openssl
`;

const spdx3 = {
  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
  "@graph": [
    {
      type: "CreationInfo",
      "@id": "_:ci",
      created: "2026-12-01T10:00:00Z",
      createdBy: ["urn:oem"],
      specVersion: "3.0.1",
    },
    { type: "Organization", spdxId: "urn:oem", name: "Example OEM", creationInfo: "_:ci" },
    { type: "Organization", spdxId: "urn:openssl-org", name: "OpenSSL Project" },
    { type: "Organization", spdxId: "urn:apache", name: "Apache" },
    { type: "software_Sbom", spdxId: "urn:sbom", rootElement: ["urn:product"] },
    { type: "software_Package", spdxId: "urn:product", name: "tcu-200" },
    {
      type: "software_Package",
      spdxId: "urn:openssl",
      name: "openssl",
      software_packageVersion: "1.1.1w",
      suppliedBy: "urn:openssl-org",
      software_packageUrl: "pkg:generic/openssl@1.1.1w",
      verifiedUsing: [{ type: "Hash", algorithm: "sha256", hashValue: "a".repeat(64) }],
    },
    {
      type: "software_Package",
      spdxId: "urn:log4j",
      name: "org.apache.logging.log4j/log4j-core",
      software_packageVersion: "2.14.1",
      suppliedBy: "urn:apache",
      externalIdentifier: [
        {
          type: "ExternalIdentifier",
          externalIdentifierType: "packageUrl",
          identifier: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        },
      ],
    },
    {
      type: "Relationship",
      spdxId: "urn:rel1",
      from: "urn:log4j",
      relationshipType: "dependsOn",
      to: ["urn:openssl"],
    },
  ],
};

const pick = (
  cs: { name: string; version: string | null; supplier: string | null; purl: string | null }[],
) => cs.map(({ name, version, supplier, purl }) => ({ name, version, supplier, purl }));

describe("SBOM encodings", () => {
  it("detects the serialisation", () => {
    expect(detectEncoding('﻿  {"a":1}')).toBe("json");
    expect(detectEncoding("<?xml?><bom/>")).toBe("xml");
    expect(detectEncoding("## comment\nSPDXVersion: SPDX-2.3\n")).toBe("tag-value");
    expect(detectEncoding("name,version")).toBeNull();
  });

  it("reads CycloneDX XML 1.2-1.6", () => {
    for (const ns of ["1.2", "1.4", "1.6"]) {
      const { parsed, raw } = readSbomText(cdxXml(ns));
      expect(parsed).toMatchObject({ format: "cyclonedx", encoding: "xml", specVersion: ns });
      expect(parsed.accepted).toBe(true);
      expect(pick(parsed.components)).toEqual(expected);
      expect(parsed.dependencyCount).toBe(1);
      expect(parsed.components[0]!.hashes).toEqual([{ alg: "SHA-256", value: "a".repeat(64) }]);
      expect(raw).toEqual({ encoding: "xml", text: cdxXml(ns) });
    }
  });

  it("rejects XML that is not a CycloneDX BOM", () => {
    expect(() => readSbomText("<html><body/></html>")).toThrow(SbomFormatError);
    expect(() => readSbomText('<bom xmlns="http://cyclonedx.org/schema/bom/1.1"/>')).toThrow(
      /not supported/,
    );
  });

  it("reads SPDX tag-value, excluding the described product and files", () => {
    const { parsed } = readSbomText(tagValue);
    expect(parsed).toMatchObject({
      format: "spdx",
      encoding: "tag-value",
      specVersion: "SPDX-2.3",
      author: "Example OEM",
      accepted: true,
    });
    expect(pick(parsed.components)).toEqual(expected);
    expect(parsed.dependencyCount).toBe(2);
  });

  it("reads SPDX 3.0 JSON-LD", () => {
    const parsed = parseSbom(spdx3);
    expect(parsed).toMatchObject({
      format: "spdx",
      encoding: "json-ld",
      specVersion: "SPDX-3.0",
      author: "Example OEM",
      timestamp: "2026-12-01T10:00:00Z",
      accepted: true,
    });
    expect(pick(parsed.components)).toEqual(expected);
    expect(parsed.dependencyCount).toBe(1);
  });

  it("accepts CycloneDX JSON 1.2 and 1.3", () => {
    for (const specVersion of ["1.2", "1.3"])
      expect(
        parseSbom({
          bomFormat: "CycloneDX",
          specVersion,
          metadata: { timestamp: "2026-12-01T10:00:00Z", authors: [{ name: "x" }] },
          components: [{ name: "a", version: "1", purl: "pkg:npm/a@1", supplier: { name: "s" } }],
        }).specVersion,
      ).toBe(specVersion);
  });
});

describe("spreadsheet component lists", () => {
  it("maps common header spellings", () => {
    expect(mapColumns(["Component Name", "Version", "Vendor", "Package URL", "SHA256"])).toEqual({
      name: "Component Name",
      version: "Version",
      supplier: "Vendor",
      purl: "Package URL",
      hash: "SHA256",
    });
  });

  it("converts rows to a CycloneDX SBOM that passes the checks", () => {
    const doc = tableToCycloneDx(
      [
        {
          Component: "openssl",
          Version: "1.1.1w",
          Supplier: "OpenSSL Project",
          PURL: "pkg:generic/openssl@1.1.1w",
        },
        { Component: "", Version: "ignored" },
        {
          Component: "busybox",
          Version: 1.36,
          Supplier: "BusyBox",
          CPE: "cpe:2.3:a:busybox:busybox:1.36:*:*:*:*:*:*:*",
        },
      ],
      {
        product: "tcu-200",
        version: "2.9.0",
        author: "analyst@example.com",
        timestamp: "2026-12-01T10:00:00Z",
      },
    );
    const parsed = parseSbom(doc);
    expect(parsed.accepted).toBe(true);
    expect(parsed.components.map((c) => [c.name, c.version])).toEqual([
      ["openssl", "1.1.1w"],
      ["busybox", "1.36"],
    ]);
    expect(parsed.dependencyCount).toBe(2);
    expect(parsed.issues).toEqual([]);
  });

  it("requires a name column", () => {
    expect(() =>
      tableToCycloneDx([{ Version: "1" }], { product: "p", version: "1", author: "a" }),
    ).toThrow(/No component name column/);
  });
});
