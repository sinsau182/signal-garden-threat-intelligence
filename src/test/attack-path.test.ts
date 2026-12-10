import { describe, expect, it } from "vitest";
import {
  attackPathSchema,
  byRisk,
  mergePaths,
  pathFeasibility,
  pathKey,
  pathPotential,
  proposePotential,
  ratePath,
  stepStatus,
  type AttackPath,
  type StepCve,
} from "@/lib/attack-path";
import { buildCandidates } from "@/lib/attack-path.server";
import { layoutTree } from "@/lib/tree-layout";

const cve = (o: Partial<StepCve> = {}): StepCve => ({
  id: "CVE-2024-0001",
  cvss: 7.5,
  kev: false,
  exploitMaturity: null,
  component: "pkg:x@1",
  firstSeen: "2026-11-01T00:00:00Z",
  ...o,
});

const rows = [
  {
    entry: "if-tcu-lte",
    ecus: ["ecu-tcu", "ecu-cgw", "ecu-bms"],
    asset: "asset-bms-control",
    via: [],
  },
];

const candidate = (cves: StepCve[] = []) =>
  buildCandidates(rows, [...cves.map((c) => ({ ecu: "ecu-tcu", ...c }))])[0]!;

describe("proposePotential (5.5.2)", () => {
  it("a remote entry has an unlimited window", () => {
    expect(proposePotential({ entry: true, exposure: "remote", cves: [] }).window).toBe(
      "unlimited",
    );
  });
  it("a public PoC shortens elapsed time; a weaponized exploit lowers expertise", () => {
    const base = proposePotential({ entry: false, exposure: "remote", cves: [] });
    const poc = proposePotential({
      entry: false,
      exposure: "remote",
      cves: [{ exploitMaturity: "poc" }],
    });
    const weap = proposePotential({
      entry: false,
      exposure: "remote",
      cves: [{ exploitMaturity: "weaponized" }],
    });
    expect(poc.time).not.toBe(base.time);
    expect(poc.expertise).toBe(base.expertise);
    expect(weap.expertise).not.toBe(base.expertise);
  });
});

describe("step status and feasibility (5.6.1, 5.6.3)", () => {
  it("is exploitable with KEV or a public exploit", () => {
    expect(stepStatus({ cves: [] })).toBe("theoretical");
    expect(stepStatus({ cves: [cve({ kev: true })] })).toBe("exploitable");
    expect(stepStatus({ cves: [cve({ exploitMaturity: "poc" })] })).toBe("exploitable");
    expect(stepStatus({ cves: [] }, true)).toBe("observed");
  });
  it("takes the most demanding value of each factor", () => {
    const p = candidate();
    const pot = pathPotential(p.steps)!;
    expect(pot.expertise).toBe("expert");
    expect(pot.equipment).toBe("specialized");
    expect(pathFeasibility(p.steps)).not.toBeNull();
    expect(pathPotential([])).toBeNull();
  });
});

describe("buildCandidates", () => {
  it("builds one candidate per entry, ECU chain and target", () => {
    const list = buildCandidates([...rows, ...rows], []);
    expect(list).toHaveLength(1);
    const p = list[0]!;
    expect(p.entry).toMatchObject({
      interfaceId: "if-tcu-lte",
      exposure: "remote",
      ecuId: "ecu-tcu",
    });
    expect(p.steps.map((s) => s.ecuId)).toEqual(["ecu-tcu", "ecu-cgw", "ecu-bms"]);
    expect(p.target.impact).toBe("severe");
    expect(p.status).toBe("candidate");
    expect(p.id).toBe(pathKey(p));
    expect(attackPathSchema.safeParse(p).success).toBe(true);
  });
  it("skips unknown entries or assets and lists KEV CVEs first", () => {
    expect(buildCandidates([{ ...rows[0]!, entry: "if-x" }], [])).toEqual([]);
    const p = candidate([
      cve({ id: "CVE-A", cvss: 9.8 }),
      cve({ id: "CVE-B", kev: true, cvss: 5 }),
    ]);
    expect(p.steps[0]!.cves.map((c) => c.id)).toEqual(["CVE-B", "CVE-A"]);
  });
});

describe("ratePath", () => {
  it("rates risk from impact and feasibility and raises priority on KEV", () => {
    const r = ratePath(candidate([cve({ kev: true })]));
    expect(r.risk).toBeGreaterThanOrEqual(1);
    expect(r.stepStatuses[0]).toBe("exploitable");
    expect(r.priorityRaised).toBe(true);
    expect(ratePath(candidate()).priorityRaised).toBe(false);
  });
  it("flags reassessment when a vulnerability appears after acceptance (5.5.4)", () => {
    const accepted: AttackPath = {
      ...candidate([cve({ firstSeen: "2026-12-05T00:00:00Z" })]),
      status: "accepted",
      decidedAt: "2026-12-01T00:00:00Z",
    };
    expect(ratePath(accepted).reassess).toBe(true);
    expect(ratePath({ ...accepted, decidedAt: "2026-12-06T00:00:00Z" }).reassess).toBe(false);
    expect(ratePath({ ...accepted, status: "candidate" }).reassess).toBe(false);
  });
  it("orders by risk, highest first", () => {
    const a = ratePath(candidate());
    const b = { ...a, id: "path-00000000", risk: (a.risk ?? 0) + 1 };
    expect([a, b].sort(byRisk)[0]).toBe(b);
  });
});

describe("mergePaths", () => {
  it("keeps the analyst decision and refreshes CVEs from the graph", () => {
    const stored: AttackPath = { ...candidate(), status: "accepted", owner: "alice" };
    const fresh = candidate([cve({ id: "CVE-NEW" })]);
    const [m] = mergePaths([fresh], [stored]);
    expect(m!.status).toBe("accepted");
    expect(m!.owner).toBe("alice");
    expect(m!.steps[0]!.cves.map((c) => c.id)).toEqual(["CVE-NEW"]);
  });
  it("keeps stored paths that are no longer generated", () => {
    const stored: AttackPath = { ...candidate(), id: "path-deadbeef", status: "rejected" };
    expect(mergePaths([], [stored])).toHaveLength(1);
  });
});

describe("layoutTree", () => {
  it("centres parents over their children, one row per depth", () => {
    const pos = layoutTree(
      {
        id: "r",
        children: [
          { id: "a", children: [] },
          { id: "b", children: [] },
        ],
      },
      { width: 100, height: 50, gapX: 20, gapY: 30 },
    );
    expect(pos.get("a")).toEqual({ x: 0, y: 80, depth: 1 });
    expect(pos.get("b")).toEqual({ x: 120, y: 80, depth: 1 });
    expect(pos.get("r")).toEqual({ x: 60, y: 0, depth: 0 });
  });
});
