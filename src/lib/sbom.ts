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

const CYCLONEDX_VERSIONS = ["1.4", "1.5", "1.6"];
const SPDX_VERSIONS = ["SPDX-2.2", "SPDX-2.3"];

// ---------------------------------------------------------------- entry point

/** Parse CycloneDX JSON (1.4-1.6) or SPDX JSON (2.2-2.3) and run the quality checks. */
export function parseSbom(doc: unknown): ParsedSbom {
  if (!isObject(doc)) throw new SbomFormatError("Not a JSON object");
  let base: Omit<ParsedSbom, "issues" | "qualityScore" | "accepted">;
  if (doc["bomFormat"] === "CycloneDX") base = parseCycloneDx(doc);
  else if (typeof doc["spdxVersion"] === "string") base = parseSpdx(doc);
  else if (doc["@context"] !== undefined && JSON.stringify(doc["@context"]).includes("spdx"))
    throw new SbomFormatError("SPDX 3.0 JSON-LD is not supported yet; export SPDX 2.3 JSON");
  else throw new SbomFormatError("Unrecognised SBOM: expected CycloneDX JSON or SPDX JSON");
  if (base.components.length > SBOM_MAX_COMPONENTS)
    throw new SbomFormatError(
      `Too many components (${base.components.length} > ${SBOM_MAX_COMPONENTS})`,
    );
  return { ...base, ...checkQuality(base) };
}

/** Parse SBOM text. JSON syntax errors become a `SbomFormatError`. */
export function parseSbomText(text: string): ParsedSbom {
  if (text.length > SBOM_MAX_BYTES)
    throw new SbomFormatError(`SBOM larger than ${SBOM_MAX_BYTES / 1024 / 1024} MB`);
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new SbomFormatError(
      "Not valid JSON. XML, tag-value and spreadsheet SBOMs are not supported yet",
    );
  }
  return parseSbom(doc);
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

function parseSpdx(doc: Record<string, unknown>) {
  const specVersion = str(doc["spdxVersion"]) ?? "";
  if (!SPDX_VERSIONS.includes(specVersion))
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

function checkQuality(s: Omit<ParsedSbom, "issues" | "qualityScore" | "accepted">) {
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
