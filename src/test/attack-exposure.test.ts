import { describe, expect, it } from "vitest";
import { attackExposure, pathsThrough, tacticName, type ExposureRow } from "@/lib/attack-exposure";

const row = (
  actor: string,
  tech: string,
  tactics: string[],
  cve = "CVE-2021-44228",
): ExposureRow => [
  "p-tcu-200",
  "TCU-200",
  cve,
  10,
  true,
  actor,
  actor.toUpperCase(),
  tech,
  `name of ${tech}`,
  tactics,
  `https://attack.mitre.org/techniques/${tech}`,
];

const rows = [
  row("g1", "T1190", ["initial-access"]),
  row("g2", "T1190", ["initial-access"]),
  row("g3", "T1190", ["initial-access"]),
  row("g1", "T1059", ["execution"]),
  row("g2", "T1059", ["execution"]),
  row("g3", "T1003", ["credential-access"]),
];

describe("attackExposure", () => {
  it("heat is the number of distinct actors using a technique", () => {
    const g = attackExposure(rows);
    const heat = Object.fromEntries(
      g.nodes.filter((n) => n.kind === "Technique").map((n) => [n.id, n.heat]),
    );
    expect(heat).toEqual({ T1190: 3, T1059: 2, T1003: 1 });
    expect(g.maxHeat).toBe(3);
    expect(g.nodes.find((n) => n.key === "Tactic:initial-access")?.heat).toBe(3);
  });

  it("keeps the hottest techniques and drops actors that no longer lead anywhere", () => {
    const g = attackExposure(rows, 1);
    expect(g.nodes.filter((n) => n.kind === "Technique").map((n) => n.id)).toEqual(["T1190"]);
    expect(g.hidden).toBe(2);
    expect(g.techniques).toBe(3);
    const two = attackExposure([...rows, row("g4", "T1003", ["credential-access"])], 2);
    // T1003 (2 actors) ties T1059 (2 actors): ties break by id, so T1003 is kept.
    expect(
      two.nodes
        .filter((n) => n.kind === "Technique")
        .map((n) => n.id)
        .sort(),
    ).toEqual(["T1003", "T1190"]);
  });

  it("links product -> CVE -> actor -> technique -> tactic", () => {
    const g = attackExposure([row("g1", "T1190", ["initial-access"])]);
    expect(g.edges).toEqual([
      { from: "Product:p-tcu-200", to: "CVE:CVE-2021-44228" },
      { from: "CVE:CVE-2021-44228", to: "ThreatActor:g1" },
      { from: "ThreatActor:g1", to: "Technique:T1190" },
      { from: "Technique:T1190", to: "Tactic:initial-access" },
    ]);
  });

  it("lights up everything on a path through one node", () => {
    const g = attackExposure(rows);
    const lit = pathsThrough(g, "Technique:T1003");
    expect(lit.has("ThreatActor:g3")).toBe(true);
    expect(lit.has("ThreatActor:g1")).toBe(false);
    expect(lit.has("Product:p-tcu-200")).toBe(true);
    expect(lit.has("Tactic:credential-access")).toBe(true);
    expect(lit.has("Tactic:execution")).toBe(false);
  });

  it("names tactics", () => {
    expect(tacticName("command-and-control")).toBe("Command and Control");
    expect(tacticName("initial-access")).toBe("Initial Access");
  });
});
