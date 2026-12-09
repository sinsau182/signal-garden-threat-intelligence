import { XMLParser } from "fast-xml-parser";

/**
 * SBOM format adapters, NTIA quality checks and release diffs (design document 5.2).
 * Every supported format is converted to one internal representation, so everything
 * after parsing is format-independent. Pure and client-safe: no I/O, no server imports.
 */

export const SBOM_SOURCES = ["build", "supplier", "binary", "vendor", "manual"] as const;
export type SbomSource = (typeof SBOM_SOURCES)[number];

export const SBOM_SOURCE_LABEL: Record<SbomSource, string> = {
  build: "OEM build",
  supplier: "Supplier",
  binary: "Binary analysis",
  vendor: "Vendor list",
  manual: "Manual entry",
};

/** Largest SBOM accepted, in bytes of JSON text. */
export const SBOM_MAX_BYTES = 10 * 1024 * 1024;
/** Largest number of components accepted in one SBOM. */
export const SBOM_MAX_COMPONENTS = 20_000;

export type SbomFormat = "cyclonedx" | "spdx";

/** How the SBOM was serialised when received. */
export const SBOM_ENCODINGS = ["json", "xml", "tag-value", "json-ld", "spreadsheet"] as const;
export type SbomEncoding = (typeof SBOM_ENCODINGS)[number];

export const SBOM_ENCODING_LABEL: Record<SbomEncoding, string> = {
  json: "JSON",
  xml: "XML",
  "tag-value": "tag-value",
  "json-ld": "JSON-LD",
  spreadsheet: "spreadsheet",
};

/** Formats accepted for upload, for help text and the file picker. */
export const SBOM_ACCEPTED_FORMATS = [
  "CycloneDX 1.2-1.6 JSON",
  "CycloneDX 1.2-1.6 XML",
  "SPDX 2.2/2.3 JSON",
  "SPDX 2.2/2.3 tag-value",
  "SPDX 3.0 JSON-LD",
  "Component list (XLSX, XLS, ODS, CSV)",
] as const;
export const SBOM_FILE_ACCEPT =
  ".json,.cdx,.cdx.json,.bom,.xml,.cdx.xml,.spdx,.spdx.json,.spdx.txt,.txt,.jsonld,.xlsx,.xls,.ods,.csv";

/** Per-component quality flags (NTIA minimum elements, design document 5.2.5). */
export type ComponentFlag = "version" | "supplier" | "identifier";

export type SbomComponent = {
  /** Unique within the SBOM: bom-ref, SPDXID, or a generated value. */
  ref: string;
  name: string;
  version: string | null;
  supplier: string | null;
  purl: string | null;
  cpe: string | null;
  /** OSV ecosystem derived from the PURL type, when known. */
  ecosystem: string | null;
  hashes: { alg: string; value: string }[];
  flags: ComponentFlag[];
};

export type SbomIssue = {
  level: "error" | "warning";
  code: string;
  message: string;
};

export type ParsedSbom = {
  format: SbomFormat;
  encoding: SbomEncoding;
  specVersion: string;
  author: string | null;
  timestamp: string | null;
  components: SbomComponent[];
  dependencyCount: number;
  /** Rejections (`error`) and quality findings (`warning`). */
  issues: SbomIssue[];
  /** Share of components passing every check, 0-100. */
  qualityScore: number;
  /** False when an `error` issue means the SBOM must be rejected. */
  accepted: boolean;
};

/** Thrown when the input is not a supported SBOM at all. */
export class SbomFormatError extends Error {
  override name = "SbomFormatError";
}

const CYCLONEDX_VERSIONS = ["1.2", "1.3", "1.4", "1.5", "1.6"];
const SPDX_VERSIONS = ["SPDX-2.2", "SPDX-2.3"];

// ---------------------------------------------------------------- entry point

type BaseSbom = Omit<ParsedSbom, "issues" | "qualityScore" | "accepted" | "encoding">;

/**
 * Parse a JSON SBOM document: CycloneDX JSON (1.2-1.6), SPDX JSON (2.2-2.3) or
 * SPDX 3.0 JSON-LD, and run the quality checks.
 */
export function parseSbom(doc: unknown): ParsedSbom {
  if (!isObject(doc)) throw new SbomFormatError("Not a JSON object");
  if (doc["bomFormat"] === "CycloneDX") return finish(parseCycloneDx(doc), "json");
  if (typeof doc["spdxVersion"] === "string") return finish(parseSpdx(doc), "json");
  if (doc["@context"] !== undefined && JSON.stringify(doc["@context"]).includes("spdx"))
    return finish(parseSpdx(spdx3ToSpdx2(doc), true), "json-ld");
  throw new SbomFormatError("Unrecognised SBOM: expected CycloneDX or SPDX");
}

function finish(base: BaseSbom, encoding: SbomEncoding): ParsedSbom {
  if (base.components.length > SBOM_MAX_COMPONENTS)
    throw new SbomFormatError(
      `Too many components (${base.components.length} > ${SBOM_MAX_COMPONENTS})`,
    );
  return { ...base, encoding, ...checkQuality(base) };
}

/** Detected serialisation of SBOM text. */
export function detectEncoding(text: string): "json" | "xml" | "tag-value" | null {
  const head = text.replace(/^\uFEFF/, "").trimStart();
  if (head.startsWith("{")) return "json";
  if (head.startsWith("<")) return "xml";
  if (/^\s*SPDXVersion:\s*SPDX-/m.test(head.slice(0, 4096))) return "tag-value";
  return null;
}

/**
 * Parse SBOM text in any supported serialisation. Returns the parsed SBOM and the
 * document to archive: the JSON as received, or `{ encoding, text }` for other encodings.
 */
export function readSbomText(text: string): { parsed: ParsedSbom; raw: unknown } {
  if (text.length > SBOM_MAX_BYTES)
    throw new SbomFormatError(`SBOM larger than ${SBOM_MAX_BYTES / 1024 / 1024} MB`);
  const encoding = detectEncoding(text);
  if (encoding === "json") {
    let doc: unknown;
    try {
      doc = JSON.parse(text.replace(/^\uFEFF/, ""));
    } catch {
      throw new SbomFormatError("Not valid JSON");
    }
    return { parsed: parseSbom(doc), raw: doc };
  }
  if (encoding === "xml") {
    const parsed = finish(parseCycloneDx(cycloneDxXmlToJson(text)), "xml");
    return { parsed, raw: { encoding: "xml", text } };
  }
  if (encoding === "tag-value") {
    const parsed = finish(parseSpdx(spdxTagValueToJson(text)), "tag-value");
    return { parsed, raw: { encoding: "tag-value", text } };
  }
  throw new SbomFormatError("Unrecognised SBOM. Accepted: " + SBOM_ACCEPTED_FORMATS.join(", "));
}

/** Parse SBOM text in any supported serialisation. */
export function parseSbomText(text: string): ParsedSbom {
  return readSbomText(text).parsed;
}

// ---------------------------------------------------------------- CycloneDX

function parseCycloneDx(doc: Record<string, unknown>) {
  const specVersion = str(doc["specVersion"]) ?? "";
  if (!CYCLONEDX_VERSIONS.includes(specVersion))
    throw new SbomFormatError(
      `CycloneDX ${specVersion || "(no specVersion)"} is not supported; use 1.4, 1.5 or 1.6`,
    );
  const meta = isObject(doc["metadata"]) ? doc["metadata"] : {};
  const author =
    names(meta["authors"]) ??
    orgName(meta["manufacturer"]) ??
    orgName(meta["manufacture"]) ??
    orgName(meta["supplier"]) ??
    toolNames(meta["tools"]);

  const components: SbomComponent[] = [];
  const walk = (list: unknown) => {
    if (!Array.isArray(list)) return;
    for (const c of list) {
      if (!isObject(c)) continue;
      components.push(
        component({
          ref: str(c["bom-ref"]),
          name: str(c["name"]),
          group: str(c["group"]),
          version: str(c["version"]),
          supplier: orgName(c["supplier"]) ?? str(c["publisher"]) ?? str(c["author"]),
          purl: str(c["purl"]),
          cpe: str(c["cpe"]),
          hashes: (Array.isArray(c["hashes"]) ? c["hashes"] : [])
            .filter(isObject)
            .map((h) => ({ alg: str(h["alg"]) ?? "", value: str(h["content"]) ?? "" }))
            .filter((h) => h.alg && h.value),
        }),
      );
      walk(c["components"]);
    }
  };
  walk(doc["components"]);

  const deps = Array.isArray(doc["dependencies"]) ? doc["dependencies"] : [];
  const dependencyCount = deps
    .filter(isObject)
    .reduce(
      (n, d) => n + (Array.isArray(d["dependsOn"]) ? (d["dependsOn"] as unknown[]).length : 0),
      0,
    );

  return {
    format: "cyclonedx" as const,
    specVersion,
    author,
    timestamp: str(meta["timestamp"]),
    components: uniqueRefs(components),
    dependencyCount,
  };
}

// ---------------------------------------------------------------- SPDX

const SPDX_DEPENDENCY_TYPES = new Set([
  "DEPENDS_ON",
  "DEPENDENCY_OF",
  "CONTAINS",
  "CONTAINED_BY",
  "BUILD_DEPENDENCY_OF",
  "DEV_DEPENDENCY_OF",
  "OPTIONAL_DEPENDENCY_OF",
  "PROVIDED_DEPENDENCY_OF",
  "RUNTIME_DEPENDENCY_OF",
  "STATIC_LINK",
  "DYNAMIC_LINK",
]);

function parseSpdx(doc: Record<string, unknown>, converted = false) {
  const specVersion = str(doc["spdxVersion"]) ?? "";
  if (!converted && !SPDX_VERSIONS.includes(specVersion))
    throw new SbomFormatError(`${specVersion} is not supported; use SPDX 2.2 or 2.3 JSON`);
  const info = isObject(doc["creationInfo"]) ? doc["creationInfo"] : {};
  const creators = (Array.isArray(info["creators"]) ? info["creators"] : [])
    .map(str)
    .filter((c): c is string => !!c);
  // NTIA asks for the author of the SBOM data: prefer people and organisations over tools.
  const people = creators.filter((c) => /^(Person|Organization):/i.test(c));
  const author = (people.length ? people : creators).map(stripSpdxPrefix).join(", ") || null;

  const relationships = (Array.isArray(doc["relationships"]) ? doc["relationships"] : []).filter(
    isObject,
  );
  // The package(s) the document describes are the product itself, not its components.
  const described = new Set<string>([
    ...(Array.isArray(doc["documentDescribes"]) ? doc["documentDescribes"] : []).map(String),
    ...relationships
      .filter((r) => r["relationshipType"] === "DESCRIBES")
      .map((r) => String(r["relatedSpdxElement"])),
  ]);

  const packages = (Array.isArray(doc["packages"]) ? doc["packages"] : []).filter(isObject);
  const parts = packages.filter((p) => !described.has(String(p["SPDXID"])));
  const components = (parts.length ? parts : packages).map((p) => {
    const refs = (Array.isArray(p["externalRefs"]) ? p["externalRefs"] : []).filter(isObject);
    const ref = (type: string) =>
      str(
        refs.find((r) => String(r["referenceType"]).toLowerCase() === type)?.["referenceLocator"],
      );
    return component({
      ref: str(p["SPDXID"]),
      name: str(p["name"]),
      group: null,
      version: str(p["versionInfo"]),
      supplier: spdxAgent(p["supplier"]) ?? spdxAgent(p["originator"]),
      purl: ref("purl"),
      cpe: ref("cpe23type") ?? ref("cpe22type"),
      hashes: (Array.isArray(p["checksums"]) ? p["checksums"] : [])
        .filter(isObject)
        .map((h) => ({ alg: str(h["algorithm"]) ?? "", value: str(h["checksumValue"]) ?? "" }))
        .filter((h) => h.alg && h.value),
    });
  });

  return {
    format: "spdx" as const,
    specVersion,
    author,
    timestamp: str(info["created"]),
    components: uniqueRefs(components),
    dependencyCount: relationships.filter((r) =>
      SPDX_DEPENDENCY_TYPES.has(String(r["relationshipType"])),
    ).length,
  };
}

const stripSpdxPrefix = (s: string) => s.replace(/^(Person|Organization|Tool):\s*/i, "").trim();

/** SPDX agent field: `Organization: X`, `Person: Y`, or `NOASSERTION`. */
function spdxAgent(v: unknown): string | null {
  const s = str(v);
  if (!s || s.toUpperCase() === "NOASSERTION") return null;
  return stripSpdxPrefix(s) || null;
}

// ---------------------------------------------------------------- components

type RawComponent = {
  ref: string | null;
  name: string | null;
  group: string | null;
  version: string | null;
  supplier: string | null;
  purl: string | null;
  cpe: string | null;
  hashes: { alg: string; value: string }[];
};

const PLACEHOLDER_VERSIONS = new Set([
  "",
  "unknown",
  "noassertion",
  "none",
  "n/a",
  "na",
  "-",
  "*",
  "latest",
  "undefined",
  "null",
  "0",
]);

export const isPlaceholderVersion = (v: string | null) =>
  v === null || PLACEHOLDER_VERSIONS.has(v.trim().toLowerCase());

function component(raw: RawComponent): SbomComponent {
  const purl = raw.purl && raw.purl.startsWith("pkg:") ? raw.purl : null;
  const parsed = purl ? parsePurl(purl) : null;
  const version = raw.version ?? parsed?.version ?? null;
  const name = raw.name ? (raw.group ? `${raw.group}/${raw.name}` : raw.name) : "";
  const supplier =
    raw.supplier && raw.supplier.toUpperCase() !== "NOASSERTION" ? raw.supplier : null;
  const flags: ComponentFlag[] = [];
  if (isPlaceholderVersion(version)) flags.push("version");
  if (!supplier) flags.push("supplier");
  if (!purl && !raw.cpe) flags.push("identifier");
  return {
    ref: raw.ref ?? "",
    name,
    version,
    supplier,
    purl,
    cpe: raw.cpe,
    ecosystem: parsed ? (OSV_ECOSYSTEM[parsed.type] ?? null) : null,
    hashes: raw.hashes,
    flags,
  };
}

/** Give every component a unique ref; tools sometimes repeat or omit bom-ref / SPDXID. */
function uniqueRefs(components: SbomComponent[]): SbomComponent[] {
  const seen = new Map<string, number>();
  return components.map((c, i) => {
    const base = c.ref || `component-${i + 1}`;
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    return { ...c, ref: n === 0 ? base : `${base}#${n + 1}` };
  });
}

// ---------------------------------------------------------------- quality (NTIA)

function checkQuality(s: BaseSbom) {
  const issues: SbomIssue[] = [];
  const total = s.components.length;
  const count = (f: ComponentFlag) => s.components.filter((c) => c.flags.includes(f)).length;

  if (total === 0)
    issues.push({ level: "error", code: "no-components", message: "The SBOM lists no components" });
  const unnamed = s.components.filter((c) => !c.name).length;
  if (unnamed > 0)
    issues.push({
      level: "error",
      code: "component-name",
      message: `${unnamed} component(s) have no name`,
    });
  if (!s.author)
    issues.push({ level: "error", code: "author", message: "The SBOM does not name its author" });
  if (!s.timestamp || Number.isNaN(Date.parse(s.timestamp)))
    issues.push({
      level: "error",
      code: "timestamp",
      message: "The SBOM has no valid creation timestamp",
    });

  const versions = count("version");
  if (versions > 0)
    issues.push({
      level: "warning",
      code: "version",
      message: `${versions} component(s) have no real version; matching them is unreliable`,
    });
  const suppliers = count("supplier");
  if (suppliers > 0)
    issues.push({
      level: "warning",
      code: "supplier",
      message: `${suppliers} component(s) have no supplier name`,
    });
  const ids = count("identifier");
  if (ids > 0)
    issues.push({
      level: "warning",
      code: "identifier",
      message: `${ids} component(s) have neither a PURL nor a CPE`,
    });
  if (total > 0 && s.dependencyCount === 0)
    issues.push({
      level: "warning",
      code: "dependencies",
      message: "No dependency relationships; the SBOM is incomplete",
    });

  const passing = s.components.filter((c) => c.flags.length === 0).length;
  return {
    issues,
    qualityScore: total === 0 ? 0 : Math.round((passing / total) * 100),
    accepted: !issues.some((i) => i.level === "error"),
  };
}

// ---------------------------------------------------------------- PURL

export type Purl = {
  type: string;
  namespace: string | null;
  name: string;
  version: string | null;
};

/** Minimal package-URL parser: `pkg:type/namespace/name@version?qualifiers#subpath`. */
export function parsePurl(purl: string): Purl | null {
  const m = /^pkg:([a-zA-Z][a-zA-Z0-9.+-]*)\/([^?#]+)/.exec(purl.trim());
  if (!m) return null;
  const type = m[1]!.toLowerCase();
  let path = m[2]!.replace(/^\/+|\/+$/g, "");
  let version: string | null = null;
  const at = path.lastIndexOf("@");
  if (at > 0) {
    version = safeDecode(path.slice(at + 1));
    path = path.slice(0, at);
  }
  const segs = path.split("/").map(safeDecode);
  const name = segs.pop();
  if (!name) return null;
  return { type, namespace: segs.length ? segs.join("/") : null, name, version };
}

/** PURL without its version, qualifiers or subpath: identifies a package across releases. */
export function purlBase(purl: string): string {
  return purl.replace(/[?#].*$/, "").replace(/@[^/@]*$/, "");
}

/** PURL types that OSV.dev indexes, mapped to OSV ecosystem names. */
const OSV_ECOSYSTEM: Record<string, string> = {
  maven: "Maven",
  npm: "npm",
  pypi: "PyPI",
  golang: "Go",
  cargo: "crates.io",
  nuget: "NuGet",
  gem: "RubyGems",
  composer: "Packagist",
  hex: "Hex",
  pub: "Pub",
  deb: "Debian",
  apk: "Alpine",
  rpm: "Red Hat",
  conan: "ConanCenter",
  swift: "SwiftURL",
  github: "GitHub Actions",
};

// ---------------------------------------------------------------- diff (5.2.8)

export type SbomDiff = {
  added: Pick<SbomComponent, "name" | "version">[];
  removed: Pick<SbomComponent, "name" | "version">[];
  changed: { name: string; from: string | null; to: string | null }[];
};

/** Identity of a component across releases: PURL base, else CPE vendor:product, else name. */
export function componentKey(c: Pick<SbomComponent, "name" | "purl" | "cpe">): string {
  if (c.purl) return purlBase(c.purl).toLowerCase();
  if (c.cpe) {
    const p = c.cpe.split(":");
    if (p[0] === "cpe" && p[1] === "2.3" && p.length > 5)
      return `cpe:${p[3]}:${p[4]}`.toLowerCase();
  }
  return `name:${c.name.toLowerCase()}`;
}

/** Components added, removed and changed (by version) from `prev` to `next`. */
export function diffSboms(
  prev: readonly Pick<SbomComponent, "name" | "version" | "purl" | "cpe">[],
  next: readonly Pick<SbomComponent, "name" | "version" | "purl" | "cpe">[],
): SbomDiff {
  const group = (list: typeof prev) => {
    const m = new Map<string, Set<string>>();
    for (const c of list) {
      const k = componentKey(c);
      if (!m.has(k)) m.set(k, new Set());
      m.get(k)!.add(c.version ?? "");
    }
    return m;
  };
  const a = group(prev);
  const b = group(next);
  const byKey = (list: typeof prev) => new Map(list.map((c) => [componentKey(c), c]));
  const pa = byKey(prev);
  const pb = byKey(next);
  const diff: SbomDiff = { added: [], removed: [], changed: [] };
  for (const [k, vs] of b) {
    const c = pb.get(k)!;
    const old = a.get(k);
    if (!old) diff.added.push({ name: c.name, version: c.version });
    else if ([...vs].sort().join() !== [...old].sort().join())
      diff.changed.push({
        name: c.name,
        from: [...old].filter(Boolean).sort().join(", ") || null,
        to: [...vs].filter(Boolean).sort().join(", ") || null,
      });
  }
  for (const [k] of a) {
    if (!b.has(k)) {
      const c = pa.get(k)!;
      diff.removed.push({ name: c.name, version: c.version });
    }
  }
  return diff;
}

// ---------------------------------------------------------------- CycloneDX XML

const CDX_XML_ARRAYS = new Set([
  "component",
  "hash",
  "author",
  "tool",
  "dependency",
  "service",
  "contact",
  "license",
  "reference",
  "property",
]);

const cdxXml = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  // Keep prefixes: removing them would also drop the `xmlns` that carries the spec version.
  removeNSPrefix: false,
  // Versions such as "1.10" must stay strings.
  parseTagValue: false,
  parseAttributeValue: false,
  isArray: (name) => CDX_XML_ARRAYS.has(name),
});

/** Text of an XML node that may carry attributes. */
const xmlText = (v: unknown): string | null =>
  typeof v === "string" ? v : isObject(v) ? str(v["#text"]) : null;

/** List under a wrapper element, e.g. `<components><component/>…</components>`. */
const xmlList = (wrapper: unknown, item: string): Record<string, unknown>[] =>
  isObject(wrapper) && Array.isArray(wrapper[item])
    ? (wrapper[item] as unknown[]).filter(isObject)
    : [];

const xmlOrg = (v: unknown) => (isObject(v) ? { name: xmlText(v["name"]) } : undefined);

function cdxXmlComponent(c: Record<string, unknown>): Record<string, unknown> {
  return {
    "bom-ref": c["@_bom-ref"],
    type: c["@_type"],
    name: xmlText(c["name"]),
    group: xmlText(c["group"]),
    version: xmlText(c["version"]),
    supplier: xmlOrg(c["supplier"]),
    publisher: xmlText(c["publisher"]),
    author: xmlText(c["author"]),
    purl: xmlText(c["purl"]),
    cpe: xmlText(c["cpe"]),
    hashes: xmlList(c["hashes"], "hash").map((h) => ({ alg: h["@_alg"], content: xmlText(h) })),
    components: xmlList(c["components"], "component").map(cdxXmlComponent),
  };
}

/** CycloneDX XML (1.2-1.6) as the equivalent CycloneDX JSON object. */
export function cycloneDxXmlToJson(text: string): Record<string, unknown> {
  let doc: unknown;
  try {
    doc = cdxXml.parse(text);
  } catch (e) {
    throw new SbomFormatError(`Not valid XML: ${e instanceof Error ? e.message : String(e)}`);
  }
  // An empty `<bom/>` parses to "".
  const bom = isObject(doc) ? (doc["bom"] === "" ? {} : doc["bom"]) : null;
  if (!isObject(bom)) {
    if (isObject(doc) && "rdf:RDF" in doc)
      throw new SbomFormatError("SPDX RDF/XML is not supported; export SPDX JSON or tag-value");
    throw new SbomFormatError("XML is not a CycloneDX BOM (no <bom> root)");
  }
  const ns = str(bom["@_xmlns"]) ?? "";
  const specVersion = /cyclonedx\.org\/schema\/bom\/(\d\.\d)/.exec(ns)?.[1] ?? "";
  const meta = isObject(bom["metadata"]) ? bom["metadata"] : {};
  const tools = meta["tools"];
  return {
    bomFormat: "CycloneDX",
    specVersion,
    metadata: {
      timestamp: xmlText(meta["timestamp"]),
      authors: xmlList(meta["authors"], "author").map((a) => ({
        name: xmlText(a["name"]),
        email: xmlText(a["email"]),
      })),
      manufacture: xmlOrg(meta["manufacture"]),
      manufacturer: xmlOrg(meta["manufacturer"]),
      supplier: xmlOrg(meta["supplier"]),
      tools: isObject(tools)
        ? Array.isArray(tools["tool"])
          ? xmlList(tools, "tool").map((t) => ({
              vendor: xmlText(t["vendor"]),
              name: xmlText(t["name"]),
            }))
          : {
              components: xmlList(tools["components"], "component").map(cdxXmlComponent),
            }
        : undefined,
    },
    components: xmlList(bom["components"], "component").map(cdxXmlComponent),
    dependencies: xmlList(bom["dependencies"], "dependency").map((d) => ({
      ref: d["@_ref"],
      dependsOn: (Array.isArray(d["dependency"]) ? d["dependency"] : [])
        .filter(isObject)
        .map((x) => x["@_ref"]),
    })),
  };
}

// ---------------------------------------------------------------- SPDX tag-value

/** SPDX 2.x tag-value as the equivalent SPDX JSON object. */
export function spdxTagValueToJson(text: string): Record<string, unknown> {
  const doc: Record<string, unknown> & {
    creationInfo: { creators: string[]; created?: string };
    packages: Record<string, unknown>[];
    relationships: Record<string, unknown>[];
  } = { creationInfo: { creators: [] }, packages: [], relationships: [] };
  let pkg: (Record<string, unknown> & { externalRefs: unknown[]; checksums: unknown[] }) | null =
    null;
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = /^([A-Za-z][A-Za-z0-9]*):\s?(.*)$/.exec(lines[i]!);
    if (!m) continue;
    const tag = m[1]!;
    let value = m[2]!.trim();
    // Multi-line values are wrapped in <text>…</text>.
    if (value.startsWith("<text>")) {
      value = value.slice(6);
      while (!value.includes("</text>") && i + 1 < lines.length) value += "\n" + lines[++i];
      value = value.replace(/<\/text>.*$/s, "").trim();
    }
    switch (tag) {
      case "SPDXVersion":
        doc["spdxVersion"] = value;
        break;
      case "Creator":
        doc.creationInfo.creators.push(value);
        break;
      case "Created":
        doc.creationInfo.created = value;
        break;
      case "DocumentName":
        doc["name"] = value;
        break;
      case "PackageName":
        pkg = { name: value, externalRefs: [], checksums: [] };
        doc.packages.push(pkg);
        break;
      case "FileName":
      case "SnippetSPDXID":
        pkg = null;
        break;
      case "SPDXID":
        if (pkg) pkg["SPDXID"] = value;
        else if (!doc["SPDXID"]) doc["SPDXID"] = value;
        break;
      case "PackageVersion":
        if (pkg) pkg["versionInfo"] = value;
        break;
      case "PackageSupplier":
        if (pkg) pkg["supplier"] = value;
        break;
      case "PackageOriginator":
        if (pkg) pkg["originator"] = value;
        break;
      case "PackageChecksum": {
        const c = /^([A-Za-z0-9-]+):\s*(\S+)$/.exec(value);
        if (pkg && c) pkg.checksums.push({ algorithm: c[1], checksumValue: c[2] });
        break;
      }
      case "ExternalRef": {
        const [category, type, locator] = value.split(/\s+/);
        if (pkg && type && locator)
          pkg.externalRefs.push({
            referenceCategory: category,
            referenceType: type,
            referenceLocator: locator,
          });
        break;
      }
      case "Relationship": {
        const [from, type, to] = value.split(/\s+/);
        if (from && type && to)
          doc.relationships.push({
            spdxElementId: from,
            relationshipType: type,
            relatedSpdxElement: to,
          });
        break;
      }
    }
  }
  if (!doc["spdxVersion"]) throw new SbomFormatError("SPDX tag-value without SPDXVersion");
  return doc;
}

// ---------------------------------------------------------------- SPDX 3.0 JSON-LD

const SPDX3_DEPENDENCY: Record<string, string> = {
  dependsOn: "DEPENDS_ON",
  contains: "CONTAINS",
  hasStaticLink: "STATIC_LINK",
  hasDynamicLink: "DYNAMIC_LINK",
};

/** SPDX 3.0 JSON-LD as an SPDX 2.3-shaped object (spdxVersion "SPDX-3.0"). */
export function spdx3ToSpdx2(doc: Record<string, unknown>): Record<string, unknown> {
  const graph = (Array.isArray(doc["@graph"]) ? doc["@graph"] : []).filter(isObject);
  if (graph.length === 0) throw new SbomFormatError("SPDX 3.0 document has an empty @graph");
  const idOf = (e: Record<string, unknown>) => str(e["spdxId"]) ?? str(e["@id"]);
  const byId = new Map(graph.map((e) => [idOf(e) ?? "", e]));
  const type = (e: Record<string, unknown>) => String(e["type"] ?? e["@type"] ?? "");
  const agent = (ref: unknown): string | null => {
    const e = typeof ref === "string" ? byId.get(ref) : isObject(ref) ? ref : undefined;
    if (!e) return null;
    const n = str(e["name"]);
    if (!n) return null;
    const t = type(e);
    return t === "Person" ? `Person: ${n}` : t === "Tool" ? `Tool: ${n}` : `Organization: ${n}`;
  };

  const info =
    graph.find((e) => type(e) === "CreationInfo") ??
    (() => {
      const ci = graph.map((e) => e["creationInfo"]).find(isObject);
      return ci ?? {};
    })();
  const creators = [
    ...(Array.isArray(info["createdBy"]) ? info["createdBy"] : []),
    ...(Array.isArray(info["createdUsing"]) ? info["createdUsing"] : []),
  ]
    .map(agent)
    .filter((c): c is string => !!c);

  const described = new Set<string>();
  for (const e of graph) {
    const t = type(e);
    if (t === "software_Sbom" || t === "SpdxDocument")
      for (const r of Array.isArray(e["rootElement"]) ? e["rootElement"] : [])
        if (typeof r === "string" && byId.get(r) && type(byId.get(r)!) === "software_Package")
          described.add(r);
    if (t === "Relationship" && e["relationshipType"] === "describes")
      for (const r of Array.isArray(e["to"]) ? e["to"] : [])
        if (typeof r === "string") described.add(r);
  }

  const packages = graph
    .filter((e) => type(e) === "software_Package")
    .map((p) => {
      const ids = (Array.isArray(p["externalIdentifier"]) ? p["externalIdentifier"] : []).filter(
        isObject,
      );
      const ident = (t: string) =>
        str(ids.find((x) => x["externalIdentifierType"] === t)?.["identifier"]);
      const purl = str(p["software_packageUrl"]) ?? ident("packageUrl");
      const cpe = ident("cpe23") ?? ident("cpe22");
      return {
        SPDXID: idOf(p),
        name: str(p["name"]),
        versionInfo: str(p["software_packageVersion"]),
        supplier: agent(p["suppliedBy"]),
        originator: Array.isArray(p["originatedBy"]) ? agent(p["originatedBy"][0]) : null,
        externalRefs: [
          ...(purl ? [{ referenceType: "purl", referenceLocator: purl }] : []),
          ...(cpe ? [{ referenceType: "cpe23Type", referenceLocator: cpe }] : []),
        ],
        checksums: (Array.isArray(p["verifiedUsing"]) ? p["verifiedUsing"] : [])
          .filter(isObject)
          .map((h) => ({ algorithm: h["algorithm"], checksumValue: h["hashValue"] })),
      };
    });

  const relationships = graph
    .filter((e) => type(e) === "Relationship" && SPDX3_DEPENDENCY[String(e["relationshipType"])])
    .flatMap((r) =>
      (Array.isArray(r["to"]) ? r["to"] : [r["to"]]).map((to) => ({
        spdxElementId: r["from"],
        relationshipType: SPDX3_DEPENDENCY[String(r["relationshipType"])],
        relatedSpdxElement: to,
      })),
    );

  return {
    spdxVersion: "SPDX-3.0",
    creationInfo: { creators, created: str(info["created"]) },
    documentDescribes: [...described],
    packages,
    relationships,
  };
}

// ---------------------------------------------------------------- spreadsheets

const COLUMN_ALIASES: Record<string, string[]> = {
  name: ["name", "component", "component name", "package", "package name", "library", "software"],
  version: ["version", "component version", "package version", "release"],
  supplier: ["supplier", "vendor", "manufacturer", "publisher", "author", "originator"],
  purl: ["purl", "package url", "package-url"],
  cpe: ["cpe", "cpe23", "cpe 2.3"],
  group: ["group", "namespace", "organisation", "organization"],
  hash: ["sha256", "sha-256", "hash", "checksum"],
  license: ["license", "licence", "licenses"],
};

const normaliseHeader = (h: string) =>
  h
    .trim()
    .toLowerCase()
    .replace(/[_\s]+/g, " ");

/** Which input column feeds each component field, by header name. */
export function mapColumns(headers: readonly string[]): Partial<Record<string, string>> {
  const out: Partial<Record<string, string>> = {};
  for (const [field, aliases] of Object.entries(COLUMN_ALIASES)) {
    const h = headers.find((x) => aliases.includes(normaliseHeader(x)));
    if (h !== undefined) out[field] = h;
  }
  return out;
}

/**
 * A component list (spreadsheet rows keyed by header) as a CycloneDX 1.6 JSON SBOM, so it
 * goes through the same checks as any other SBOM. The product depends on every listed
 * component; nested dependencies cannot be expressed in a flat list.
 */
export function tableToCycloneDx(
  rows: readonly Record<string, unknown>[],
  meta: { product: string; version: string; author: string; timestamp?: string },
): Record<string, unknown> {
  const headers = [...new Set(rows.flatMap((r) => Object.keys(r)))];
  const col = mapColumns(headers);
  if (!col["name"])
    throw new SbomFormatError(
      `No component name column. Expected one of: ${COLUMN_ALIASES["name"]!.join(", ")}`,
    );
  const cell = (r: Record<string, unknown>, field: string) => {
    const h = col[field];
    if (!h) return undefined;
    const v = r[h];
    if (v === null || v === undefined) return undefined;
    const s = String(v).trim();
    return s || undefined;
  };
  const productRef = `product:${meta.product}@${meta.version}`;
  const components = rows
    .filter((r) => cell(r, "name"))
    .map((r, i) => {
      const hash = cell(r, "hash");
      const license = cell(r, "license");
      return {
        type: "library",
        "bom-ref": `row-${i + 2}`,
        name: cell(r, "name"),
        group: cell(r, "group"),
        version: cell(r, "version"),
        supplier: cell(r, "supplier") ? { name: cell(r, "supplier") } : undefined,
        purl: cell(r, "purl"),
        cpe: cell(r, "cpe"),
        hashes: hash && /^[a-f0-9]{64}$/i.test(hash) ? [{ alg: "SHA-256", content: hash }] : [],
        licenses: license ? [{ license: { name: license } }] : undefined,
      };
    });
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    metadata: {
      timestamp: meta.timestamp ?? new Date().toISOString(),
      authors: [{ name: meta.author }],
      tools: { components: [{ type: "application", name: "vSOC spreadsheet import" }] },
      component: {
        type: "firmware",
        "bom-ref": productRef,
        name: meta.product,
        version: meta.version,
      },
    },
    components,
    dependencies: [{ ref: productRef, dependsOn: components.map((c) => c["bom-ref"]) }],
  };
}

// ---------------------------------------------------------------- helpers

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const s = v.trim();
  return s ? s : null;
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** `{ name }` of a CycloneDX organizational entity. */
function orgName(v: unknown): string | null {
  return isObject(v) ? str(v["name"]) : null;
}

/** Names from a CycloneDX `authors` array. */
function names(v: unknown): string | null {
  if (!Array.isArray(v)) return null;
  const n = v
    .filter(isObject)
    .map((a) => str(a["name"]) ?? str(a["email"]))
    .filter(Boolean);
  return n.length ? n.join(", ") : null;
}

/** CycloneDX `tools`: an array (1.4) or `{ components, services }` (1.5+). */
function toolNames(v: unknown): string | null {
  const list = Array.isArray(v)
    ? v
    : isObject(v)
      ? [
          ...(Array.isArray(v["components"]) ? v["components"] : []),
          ...(Array.isArray(v["services"]) ? v["services"] : []),
        ]
      : [];
  const n = list
    .filter(isObject)
    .map((t) =>
      [str(t["vendor"]) ?? orgName(t["manufacturer"]), str(t["name"])].filter(Boolean).join(" "),
    )
    .filter(Boolean);
  return n.length ? n.join(", ") : null;
}
