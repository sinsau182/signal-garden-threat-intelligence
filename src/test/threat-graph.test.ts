import { describe, expect, it } from "vitest";
import {
  AFFECTED_VEHICLES_QUERY,
  buildThreatGraph,
  componentId,
  ecuFirmware,
  graphStats,
  NODE_LABELS,
  pathGenerationQuery,
  REL_TYPES,
  collapseFirmware,
  growNeighbourhood,
  neighboursQuery,
  searchQuery,
  startNeighbourhood,
  supplierId,
  toView,
  viewKey,
  type ViewNode,
  type GraphInput,
  type IntelRow,
  type MatchRow,
} from "@/lib/threat-graph";
import { syncStatements } from "@/lib/threat-graph.server";
import { parseTopology, REGULATION_IDS, type Topology } from "@/lib/topology";
import { STANDARDS } from "@/lib/compliance";

const log4j = {
  name: "log4j-core",
  version: "2.14.1",
  purl: "pkg:maven/org.apache/log4j-core@2.14.1",
  supplier: "Apache Software Foundation",
};

const match = (o: Partial<MatchRow> = {}): MatchRow => ({
  sbom_id: "s2",
  advisory_id: "GHSA-jfmj-5v4g-7637",
  cve: "CVE-2021-44228",
  fixed: "2.15.0",
  cvss: 9.8,
  severity: "CRITICAL",
  summary: "Log4Shell",
  matched_at: "2026-12-01T00:00:00Z",
  component: log4j,
  ...o,
});

const intel = (o: Partial<IntelRow>): IntelRow => ({
  source_id: "exploitdb",
  item_id: "EDB-1",
  kind: "exploit",
  title: "Log4j RCE",
  url: null,
  published_at: null,
  cves: [],
  severity: null,
  data: null,
  ...o,
});

const iface = (id: string, exposure: "remote" | "adjacent" | "local" | "physical") => ({
  id,
  name: id,
  kind: "x",
  exposure,
});

const topo: Topology = parseTopology({
  version: 1,
  maxSteps: 6,
  riskMatrix: {
    severe: { high: 5, medium: 4, low: 3, "very-low": 2 },
    major: { high: 4, medium: 3, low: 2, "very-low": 1 },
    moderate: { high: 3, medium: 2, low: 2, "very-low": 1 },
    negligible: { high: 1, medium: 1, low: 1, "very-low": 1 },
  },
  products: [{ id: "p-tcu-200", regulations: ["r155", "cra"] }],
  vehicles: [
    {
      id: "veh",
      model: "Test EV",
      modelYear: 2027,
      variant: "Base",
      regulations: ["r155"],
      networks: [
        { id: "net-a", name: "A", kind: "ethernet" },
        { id: "net-b", name: "B", kind: "can" },
      ],
      routing: [{ from: "net-a", to: "net-b", via: "ecu-gw" }],
      ecus: [
        {
          id: "ecu-tcu",
          name: "TCU",
          domain: "connectivity",
          processor: "SoC",
          asil: "QM",
          supplier: "Aurora Connect",
          productId: "p-tcu-200",
          networks: ["net-a"],
          interfaces: [iface("if-lte", "remote")],
        },
        {
          id: "ecu-gw",
          name: "Gateway",
          domain: "gateway",
          processor: "MCU",
          asil: "B",
          networks: ["net-a", "net-b"],
          interfaces: [],
        },
        {
          id: "ecu-bms",
          name: "BMS",
          domain: "powertrain",
          processor: "MCU",
          asil: "D",
          networks: ["net-b"],
          interfaces: [],
        },
      ],
      taraAssets: [
        {
          id: "asset-bms",
          name: "Cells",
          ecu: "ecu-bms",
          damageScenario: "Fire",
          impact: "severe",
          impactCategory: "safety",
        },
      ],
    },
  ],
});

const input = (o: Partial<GraphInput> = {}): GraphInput => ({
  products: [{ id: "p-tcu-200", name: "TCU-200 Telematics", type: "Telematics" }],
  sboms: [
    { id: "s2", product_id: "p-tcu-200", release: "2.9.1", latest: true },
    { id: "s1", product_id: "p-tcu-200", release: "2.9.0", latest: false },
  ],
  matches: [match(), match({ sbom_id: "s1", matched_at: "2026-11-01T00:00:00Z" })],
  cves: [
    { id: "CVE-2021-44228", title: "Log4Shell", cvss: 10, epss: 0.97, kev: true, ransomware: true },
  ],
  intel: [],
  topology: topo,
  regulations: [
    {
      id: "r155",
      name: "UNECE R155 (CSMS)",
      short: "R155",
      ref: "UN Regulation No. 155",
      met: 10,
      open: 2,
      notMet: 1,
      coverage: 77,
    },
  ],
  ...o,
});

const find = (g: ReturnType<typeof buildThreatGraph>, label: string, id: string) =>
  g.nodes.find((n) => n.label === label && n.id === id);
const rels = (g: ReturnType<typeof buildThreatGraph>, type: string) =>
  g.rels.filter((r) => r.type === type);

describe("componentId", () => {
  it("uses the PURL without qualifiers or subpath", () => {
    expect(componentId({ name: "x", version: "1", purl: "pkg:npm/x@1?arch=x86#lib" })).toBe(
      "pkg:npm/x@1",
    );
  });
  it("falls back to name@version", () => {
    expect(componentId({ name: "busybox", version: "1.36.1", purl: null })).toBe("busybox@1.36.1");
  });
});

describe("graph model (design document 6.1)", () => {
  it("uses the document's labels", () => {
    expect(NODE_LABELS).toEqual(
      expect.arrayContaining(["Vehicle", "ECU", "Firmware", "Component", "CVE", "ThreatActor"]),
    );
    expect(NODE_LABELS).not.toContain("Vulnerability");
  });

  it("builds Vehicle -CONTAINS-> ECU -RUNS-> Firmware -CONTAINS-> Component -HAS_VULN-> CVE", () => {
    const g = buildThreatGraph(input());
    expect(find(g, "Vehicle", "veh")?.props).toMatchObject({ model: "Test EV", variant: "Base" });
    expect(rels(g, "CONTAINS").some((r) => r.from.id === "veh" && r.to.id === "ecu-tcu")).toBe(
      true,
    );
    // The ECU runs its product's latest SBOM.
    expect(rels(g, "RUNS").map((r) => [r.from.id, r.to.id])).toEqual([
      ["ecu-tcu", "p-tcu-200@2.9.1"],
    ]);
    expect(rels(g, "HAS_VULN")).toHaveLength(1);
    expect(find(g, "CVE", "CVE-2021-44228")?.props).toMatchObject({ cvss: 10, kev: true });
  });

  it("keeps every firmware version under its product", () => {
    const g = buildThreatGraph(input());
    expect(rels(g, "HAS_FIRMWARE")).toHaveLength(2);
    expect(find(g, "Firmware", "p-tcu-200@2.9.0")?.props["latest"]).toBe(false);
  });

  it("runs the configured firmware release when the topology names one", () => {
    const t = structuredClone(topo);
    t.vehicles[0]!.ecus[0]!.firmware = "2.9.0";
    expect(ecuFirmware(t, input().sboms).get("ecu-tcu")).toBe("p-tcu-200@2.9.0");
  });

  it("records when a vulnerability was first seen on a component", () => {
    const r = rels(buildThreatGraph(input()), "HAS_VULN")[0]!;
    expect(r.props["firstSeen"]).toBe("2026-11-01T00:00:00Z");
  });

  it("uses the advisory id when there is no CVE", () => {
    const g = buildThreatGraph(input({ matches: [match({ cve: null })], cves: [] }));
    expect(find(g, "CVE", "GHSA-jfmj-5v4g-7637")?.props["cvss"]).toBe(9.8);
  });

  it("sets exploit maturity on the CVE instead of adding exploit nodes (feed appendix)", () => {
    const g = buildThreatGraph(input({ intel: [intel({ cves: ["CVE-2021-44228"] })] }));
    expect(find(g, "CVE", "CVE-2021-44228")?.props["exploitMaturity"]).toBe("poc");
    expect(g.nodes.some((n) => n.id.startsWith("exploitdb:"))).toBe(false);
  });

  it("models the topology for path generation", () => {
    const g = buildThreatGraph(input());
    expect(find(g, "Interface", "if-lte")?.props["exposure"]).toBe("remote");
    expect(rels(g, "CONNECTS").some((r) => r.from.id === "if-lte" && r.to.id === "ecu-tcu")).toBe(
      true,
    );
    expect(rels(g, "ROUTES_TO")[0]!.props).toEqual({ via: "ecu-gw" });
    expect(
      rels(g, "CONNECTS").some((r) => r.from.id === "ecu-bms" && r.to.id === "asset-bms"),
    ).toBe(true);
  });

  it("stores ThreatActor -USES-> Technique from ATT&CK", () => {
    const g = buildThreatGraph(
      input({
        intel: [
          intel({
            source_id: "attack",
            item_id: "G1000",
            kind: "actor",
            title: "G1000 ALLANITE",
            data: { aliases: ["ALLANITE"], uses: ["T0817"] },
          }),
          intel({
            source_id: "attack",
            item_id: "T0817",
            kind: "ttp",
            title: "T0817 Drive-by Compromise",
            data: { tactics: ["initial-access"] },
          }),
        ],
      }),
    );
    expect(find(g, "ThreatActor", "G1000")?.props["name"]).toBe("ALLANITE");
    expect(rels(g, "USES").map((r) => [r.from.label, r.to.id])).toEqual([["ThreatActor", "T0817"]]);
  });

  it("is deterministic and uses only the model's relationship types", () => {
    const g = buildThreatGraph(input());
    expect(g).toEqual(buildThreatGraph(input()));
    for (const r of g.rels) expect(REL_TYPES).toContain(r.type);
    expect(graphStats(g).totalNodes).toBe(g.nodes.length);
  });
});

describe("design document queries", () => {
  it("affected-product query is the document's", () => {
    expect(AFFECTED_VEHICLES_QUERY).toContain("(cve:CVE {id: $cveId})<-[:HAS_VULN]-(c:Component)");
    expect(AFFECTED_VEHICLES_QUERY).toContain(
      "<-[:CONTAINS]-(f:Firmware)<-[:RUNS]-(e:ECU)<-[:CONTAINS]-(v:Vehicle)",
    );
  });
  it("path generation traverses CONNECTS|ROUTES_TO from interfaces to TARA assets", () => {
    const q = pathGenerationQuery(6);
    expect(q).toContain("(i:Interface)-[:CONNECTS|ROUTES_TO*1..6]->(a:TaraAsset)");
    expect(pathGenerationQuery(99)).toContain("*1..12]");
  });
});

describe("syncStatements", () => {
  it("only interpolates fixed labels and relationship types", () => {
    const g = buildThreatGraph(input());
    g.nodes.push({ label: "ECU", id: "x}) DETACH DELETE n //", props: {} });
    const text = syncStatements(g, "sync-1", "2026-12-09T00:00:00Z")
      .map((s) => s.statement)
      .join("\n");
    expect(text).not.toContain("DETACH DELETE");
    for (const m of text.matchAll(/MERGE \(n:(\w+)/g)) expect(NODE_LABELS).toContain(m[1]);
    for (const m of text.matchAll(/\[x:(\w+)\]/g)) expect(REL_TYPES).toContain(m[1]);
  });
  it("removes earlier-sync relationships and only orphaned earlier-sync nodes", () => {
    const text = syncStatements(buildThreatGraph(input()), "s", "t").map((s) => s.statement);
    expect(text.some((s) => s.includes("x.syncId <> $sync DELETE x"))).toBe(true);
    expect(text.some((s) => s.includes("NOT (n)--() DELETE n"))).toBe(true);
  });
});

describe("toView", () => {
  const row = (a: string, type: string, b: string) => [
    ["Component"],
    a,
    { name: a, version: "1", syncId: "s" },
    type,
    ["CVE"],
    b,
    { cvss: 9 },
  ];
  it("dedupes nodes and edges and drops the sync id", () => {
    const v = toView([row("c", "HAS_VULN", "CVE-1"), row("c", "HAS_VULN", "CVE-1")]);
    expect(v.nodes).toHaveLength(2);
    expect(v.edges).toHaveLength(1);
    expect(v.nodes[0]!.props).not.toHaveProperty("syncId");
  });
  it("ignores attack-tree labels and unknown relationship types", () => {
    const v = toView([
      [["AttackNode"], "n1", {}, "EXPLOITS", ["CVE"], "CVE-1", {}],
      row("c", "CHILD", "CVE-1"),
    ]);
    expect(v.edges).toHaveLength(0);
  });
  it("flags truncation", () => {
    const v = toView([row("a", "HAS_VULN", "1"), row("b", "HAS_VULN", "2")], 1);
    expect(v.truncated).toBe(true);
  });
});

describe("supply chain, compliance and actor links (relationship graph)", () => {
  it("links components and ECUs to their suppliers", () => {
    const g = buildThreatGraph(input());
    expect(supplierId(" OpenSSL Project ")).toBe("openssl-project");
    expect(find(g, "Supplier", "apache-software-foundation")?.props["name"]).toBe(
      "Apache Software Foundation",
    );
    expect(
      rels(g, "SUPPLIED_BY")
        .map((r) => [r.from.label, r.to.id])
        .sort(),
    ).toEqual([
      ["Component", "apache-software-foundation"],
      ["ECU", "aurora-connect"],
    ]);
  });

  it("links vehicles and product lines to their regulations, with compliance counts", () => {
    const g = buildThreatGraph(input());
    expect(
      rels(g, "SUBJECT_TO")
        .map((r) => [r.from.id, r.to.id])
        .sort(),
    ).toEqual([
      ["p-tcu-200", "cra"],
      ["p-tcu-200", "r155"],
      ["veh", "r155"],
    ]);
    expect(find(g, "Regulation", "r155")?.props).toMatchObject({ name: "R155", coverage: 77 });
    expect(find(g, "Regulation", "cra")?.props["name"]).toBe("cra");
  });

  it("topology regulation ids match the compliance catalog", () => {
    expect([...REGULATION_IDS].sort()).toEqual(STANDARDS.map((x) => x.id).sort());
  });

  it("links threat actors to the CVEs they exploit, adding CVEs not in any SBOM", () => {
    const g = buildThreatGraph(
      input({
        cves: [
          {
            id: "CVE-2021-44228",
            title: "Log4Shell",
            cvss: 10,
            epss: 0.97,
            kev: true,
            ransomware: true,
          },
          {
            id: "CVE-2019-19781",
            title: "Citrix ADC",
            cvss: 9.8,
            epss: 0.9,
            kev: true,
            ransomware: false,
          },
        ],
        intel: [
          intel({
            source_id: "attack",
            item_id: "G0096",
            kind: "actor",
            title: "G0096 APT41",
            cves: ["CVE-2019-19781", "CVE-2021-44228"],
            data: { uses: [] },
          }),
        ],
      }),
    );
    expect(rels(g, "EXPLOITS").map((r) => r.to.id)).toEqual(["CVE-2019-19781", "CVE-2021-44228"]);
    expect(find(g, "CVE", "CVE-2019-19781")?.props).toMatchObject({ kev: true, cvss: 9.8 });
    // A CVE already in an SBOM keeps its SBOM data.
    expect(find(g, "CVE", "CVE-2021-44228")?.props["severity"]).toBe("CRITICAL");
  });

  it("adds product lines that have no SBOM yet", () => {
    const g = buildThreatGraph(
      input({ products: [{ id: "p-evse-310", name: "EVSE-310 Charger", type: "Charging" }] }),
    );
    expect(find(g, "Product", "p-evse-310")?.props["name"]).toBe("EVSE-310 Charger");
  });
});

describe("relationship graph queries", () => {
  it("passes ids and search text as parameters, never in the query text", () => {
    const evil = "CVE-2021-44228'}) DETACH DELETE n //";
    const q = neighboursQuery([{ label: "CVE", id: evil }]);
    expect(q.statement).not.toContain("CVE-2021");
    expect(q.parameters["seeds"]).toEqual([{ label: "CVE", id: evil }]);
    const s = searchQuery(evil);
    expect(s.statement).not.toContain("DETACH");
    expect(s.parameters["q"]).toBe(evil.toLowerCase());
  });
  it("never walks into topology internals", () => {
    const labels = neighboursQuery([]).parameters["labels"] as string[];
    expect(labels).toContain("Firmware");
    expect(labels).not.toContain("Interface");
    expect(labels).not.toContain("TaraAsset");
  });
});

describe("growNeighbourhood and collapseFirmware", () => {
  const vn = (label: string, id: string, props: Record<string, unknown> = {}): ViewNode =>
    ({ key: viewKey(label, id), label, id, name: id, props }) as ViewNode;
  const t = (
    a: [string, string, Record<string, unknown>],
    type: string,
    b: [string, string, Record<string, unknown>],
  ) => [[a[0]], a[1], a[2], type, [b[0]], b[1], b[2]];
  const P = ["Product", "p1", { name: "P1" }] as [string, string, Record<string, unknown>];
  const F = ["Firmware", "p1@1", { version: "1" }] as [string, string, Record<string, unknown>];
  const E = ["ECU", "e1", { name: "E1" }] as [string, string, Record<string, unknown>];
  const C = ["Component", "c1", { name: "c1", version: "1" }] as [
    string,
    string,
    Record<string, unknown>,
  ];
  const V = ["CVE", "CVE-1", {}] as [string, string, Record<string, unknown>];

  it("counts firmware as no step and stops at the depth limit", () => {
    const hood = startNeighbourhood(vn("Product", "p1"));
    let next = growNeighbourhood(hood, [t(P, "HAS_FIRMWARE", F)], 1);
    expect(hood.depth.get("Firmware:p1@1")).toBe(0);
    expect(next.map((n) => n.key)).toEqual(["Firmware:p1@1"]);
    next = growNeighbourhood(hood, [t(F, "CONTAINS", C), t(E, "RUNS", F)], 1);
    expect(hood.depth.get("Component:c1")).toBe(1);
    expect(next).toEqual([]);
    growNeighbourhood(hood, [t(C, "HAS_VULN", V)], 1);
    expect(hood.nodes.has("CVE:CVE-1")).toBe(false);
  });

  it("shows techniques but does not walk through them", () => {
    const hood = startNeighbourhood(vn("ThreatActor", "G1"));
    const next = growNeighbourhood(
      hood,
      [
        t(["ThreatActor", "G1", {}], "USES", ["Technique", "T1190", {}]),
        t(["ThreatActor", "G1", {}], "EXPLOITS", V),
      ],
      3,
    );
    expect(hood.nodes.has("Technique:T1190")).toBe(true);
    expect(next.map((n) => n.key)).toEqual(["CVE:CVE-1"]);
  });

  it("stops adding nodes at the node limit and says so", () => {
    const hood = startNeighbourhood(vn("CVE", "CVE-1"));
    growNeighbourhood(hood, [t(C, "HAS_VULN", V), t(["Component", "c2", {}], "HAS_VULN", V)], 3, 2);
    expect(hood.nodes.size).toBe(2);
    expect(hood.truncated).toBe(true);
  });

  it("links products and ECUs straight to components, and ECUs to products", () => {
    const nodes = [vn(...P), vn("Firmware", "p1@1", { version: "1" }), vn(...E), vn(...C)];
    const edges = [
      { from: "Product:p1", to: "Firmware:p1@1", type: "HAS_FIRMWARE" as const },
      { from: "ECU:e1", to: "Firmware:p1@1", type: "RUNS" as const },
      { from: "Firmware:p1@1", to: "Component:c1", type: "CONTAINS" as const },
    ];
    const v = collapseFirmware({ nodes, edges });
    expect(v.nodes.map((n) => n.label)).not.toContain("Firmware");
    expect(v.edges).toEqual(
      expect.arrayContaining([
        { from: "Product:p1", to: "Component:c1", type: "CONTAINS", via: ["1"] },
        { from: "ECU:e1", to: "Component:c1", type: "CONTAINS", via: ["1"] },
        { from: "ECU:e1", to: "Product:p1", type: "RUNS", via: ["1"] },
      ]),
    );
  });
});
