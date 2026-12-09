import { afterEach, describe, expect, it, vi } from "vitest";
import {
  blankNode,
  countNodes,
  criticalPath,
  feasibility,
  feasibilityFromPoints,
  findingFeasibility,
  flatten,
  generateTree,
  potentialPoints,
  treeProblems,
  treeSchema,
  unflatten,
  updateNode,
  type AttackNode,
  type Feasibility,
} from "@/lib/attack-tree";
import { cypher, neo4jConfig, records } from "@/lib/neo4j.server";

const step = (label: string, f: Feasibility | null): AttackNode => ({
  ...blankNode("step", label),
  feasibility: f,
});
const gate = (kind: "and" | "or", children: AttackNode[]): AttackNode => ({
  ...blankNode(kind, kind),
  children,
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("attack potential (ISO/SAE 21434 Annex G)", () => {
  it("sums factor points and maps them to feasibility", () => {
    expect(
      potentialPoints({
        time: "d1",
        expertise: "layman",
        knowledge: "public",
        window: "unlimited",
        equipment: "standard",
      }),
    ).toBe(0);
    expect(
      potentialPoints({
        time: "m6+",
        expertise: "multiple",
        knowledge: "strict",
        window: "difficult",
        equipment: "multiple",
      }),
    ).toBe(57);
    expect(potentialPoints({ time: "d1" })).toBeNull();
    expect([13, 14, 19, 20, 24, 25].map(feasibilityFromPoints)).toEqual([
      "high",
      "medium",
      "medium",
      "low",
      "low",
      "very-low",
    ]);
  });
});

describe("feasibility aggregation", () => {
  it("OR takes the easiest rated child, AND the hardest", () => {
    expect(feasibility(gate("or", [step("a", "low"), step("b", "high"), step("c", null)]))).toBe(
      "high",
    );
    expect(feasibility(gate("and", [step("a", "high"), step("b", "low")]))).toBe("low");
    expect(feasibility(gate("and", [step("a", "high"), step("b", null)]))).toBeNull();
    expect(feasibility(gate("or", []))).toBeNull();
  });

  it("a complete attack potential overrides the set rating", () => {
    const s = {
      ...step("x", "very-low"),
      potential: {
        time: "d1",
        expertise: "layman",
        knowledge: "public",
        window: "unlimited",
        equipment: "standard",
      },
    };
    expect(feasibility(s)).toBe("high");
  });

  it("the critical path follows the easiest OR branch through every AND child", () => {
    const a = step("a", "high");
    const b = step("b", "medium");
    const c = step("c", "very-low");
    expect(criticalPath(gate("or", [c, gate("and", [a, b])])).map((n) => n.label)).toEqual([
      "a",
      "b",
    ]);
  });
});

describe("structure", () => {
  it("flags duplicate ids, step children and a step root", () => {
    const s = step("s", "high");
    const bad: AttackNode = { ...s, children: [s] };
    expect(treeProblems(bad)).toEqual(
      expect.arrayContaining([
        expect.stringMatching(/duplicate/),
        expect.stringMatching(/cannot have children/),
        expect.stringMatching(/root must be a goal/),
      ]),
    );
  });

  it("flattens to storage form and back", () => {
    const root = generateTree({ id: "p", name: "TCU" }, [
      {
        cve: "CVE-2021-44228",
        component: "log4j-core",
        version: "2.14.1",
        kev: true,
        epss: 0.97,
        exposure: 1.3,
      },
    ]);
    root.children[0]!.children[0]!.potential = { time: "w1" };
    const flat = flatten(root);
    expect(flat).toHaveLength(countNodes(root));
    expect(flat.every((n) => !("children" in n))).toBe(true);
    // Order of storage rows must not matter.
    expect(unflatten([...flat].reverse())).toEqual(root);
  });

  it("updateNode edits and removes nodes immutably", () => {
    const leaf = step("leaf", "low");
    const root = gate("or", [leaf, step("other", "high")]);
    const renamed = updateNode(root, leaf.id, (n) => ({ ...n, label: "renamed" }));
    expect(renamed.children[0]!.label).toBe("renamed");
    expect(root.children[0]!.label).toBe("leaf");
    expect(updateNode(root, leaf.id, () => null).children).toHaveLength(1);
  });

  it("validates a generated tree and rejects bad input", () => {
    const root = generateTree({ id: "p", name: "TCU" }, []);
    const tree = {
      id: crypto.randomUUID(),
      productId: "p-tcu-200",
      name: "t",
      description: null,
      version: 0,
      updatedAt: null,
      updatedBy: null,
      root,
    };
    expect(treeSchema.safeParse(tree).success).toBe(true);
    const bad = {
      ...tree,
      root: { ...root, children: [{ ...step("x", "high"), cve: "not-a-cve" }] },
    };
    expect(treeSchema.safeParse(bad).success).toBe(false);
  });
});

describe("generateTree", () => {
  it("adds one exploit step per distinct CVE with a starting rating", () => {
    const f = { component: "c", version: "1", kev: false, epss: 0.01, exposure: 1 };
    const root = generateTree({ id: "p", name: "BMS" }, [
      { ...f, cve: "CVE-2024-0001" },
      { ...f, cve: "CVE-2024-0001" },
      { ...f, cve: "CVE-2024-0002", kev: true },
    ]);
    const cves = flatten(root)
      .filter((n) => n.cve)
      .map((n) => [n.cve, n.feasibility]);
    expect(cves).toEqual([
      ["CVE-2024-0001", "low"],
      ["CVE-2024-0002", "high"],
    ]);
    expect(root.label).toBe("Compromise BMS");
    expect(findingFeasibility({ kev: true, epss: 0, exposure: 0.5 })).toBe("medium");
  });
});

describe("Neo4j HTTP client", () => {
  it("is unconfigured without URL, user and password", () => {
    expect(neo4jConfig({})).toBeNull();
    expect(
      neo4jConfig({ NEO4J_URL: "http://x:7474/", NEO4J_USER: "neo4j", NEO4J_PASSWORD: "pw" }),
    ).toMatchObject({
      url: "http://x:7474",
      database: "neo4j",
    });
  });

  it("sends all statements in one transaction and maps rows to records", async () => {
    vi.stubEnv("NEO4J_URL", "http://neo:7474");
    vi.stubEnv("NEO4J_USER", "neo4j");
    vi.stubEnv("NEO4J_PASSWORD", "pw");
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            results: [
              { columns: ["id", "n"], data: [{ row: ["a", 1] }] },
              { columns: [], data: [] },
            ],
            errors: [],
          }),
        ),
    );
    vi.stubGlobal("fetch", fetchMock);
    const res = await cypher([
      { statement: "RETURN 1" },
      { statement: "RETURN 2", parameters: { x: 1 } },
    ]);
    expect(records(res[0])).toEqual([{ id: "a", n: 1 }]);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://neo:7474/db/neo4j/tx/commit");
    expect(new Headers(init.headers).get("authorization")).toBe(`Basic ${btoa("neo4j:pw")}`);
    expect(JSON.parse(String(init.body)).statements).toHaveLength(2);
  });

  it("raises Neo4j errors instead of returning partial results", async () => {
    vi.stubEnv("NEO4J_URL", "http://neo:7474");
    vi.stubEnv("NEO4J_USER", "neo4j");
    vi.stubEnv("NEO4J_PASSWORD", "pw");
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              results: [],
              errors: [{ code: "Neo.ClientError.Statement.SyntaxError", message: "bad" }],
            }),
          ),
      ),
    );
    await expect(cypher([{ statement: "BAD" }])).rejects.toThrow(/SyntaxError/);
  });
});
