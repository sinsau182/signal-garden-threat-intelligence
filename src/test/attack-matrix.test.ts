import { describe, expect, it } from "vitest";
import { buildMatrix, parentTechnique, rowToTechnique, tacticLabel } from "@/lib/attack-matrix";

const tech = (id: string, tactics: string[], matrices = ["enterprise"]) => ({
  id,
  name: `name ${id}`,
  tactics,
  matrices,
  url: null,
});
const actor = (name: string, techniques: string[], ourCves: string[] = []) => ({
  name,
  techniques,
  ourCves,
});

describe("ATT&CK matrix", () => {
  const techniques = [
    tech("T1190", ["initial-access"]),
    tech("T1059", ["execution"]),
    tech("T1059.001", ["execution"]),
    tech("T1078", ["initial-access", "persistence"]),
    tech("T1595", ["reconnaissance"]),
    tech("T0866", ["initial-access"], ["ics"]),
  ];
  const actors = [
    actor("APT41", ["T1190", "T1059.001"], ["CVE-2021-44228"]),
    actor("FIN7", ["T1059", "T1078"]),
    actor("Lazarus", ["T1078"]),
  ];

  it("orders tactics in kill chain order and drops unused techniques", () => {
    const cols = buildMatrix(techniques, actors, "enterprise");
    expect(cols.map((c) => c.tactic)).toEqual(["initial-access", "execution", "persistence"]);
    expect(cols[0]!.label).toBe("Initial access");
    expect(buildMatrix(techniques, actors, "enterprise", true).map((c) => c.tactic)[0]).toBe(
      "reconnaissance",
    );
  });

  it("rolls sub-technique use up to the parent and shows parents only", () => {
    const exec = buildMatrix(techniques, actors, "enterprise").find(
      (c) => c.tactic === "execution",
    )!;
    expect(exec.cells.map((c) => c.technique.id)).toEqual(["T1059"]);
    expect(exec.cells[0]!.all).toEqual(["APT41", "FIN7"]);
    expect(exec.cells[0]!.ours).toEqual(["APT41"]);
  });

  it("sorts cells by actors exploiting our CVEs, then all actors", () => {
    const init = buildMatrix(techniques, actors, "enterprise").find(
      (c) => c.tactic === "initial-access",
    )!;
    // T1190: 1 ours, 1 all. T1078: 0 ours, 2 all.
    expect(init.cells.map((c) => c.technique.id)).toEqual(["T1190", "T1078"]);
  });

  it("keeps matrices apart", () => {
    expect(
      buildMatrix(techniques, [actor("Sandworm", ["T0866"])], "ics")[0]!.cells[0]!.technique.id,
    ).toBe("T0866");
    expect(buildMatrix(techniques, [actor("Sandworm", ["T0866"])], "enterprise")).toEqual([]);
  });

  it("maps stored rows and labels", () => {
    expect(parentTechnique("T1059.001")).toBe("T1059");
    expect(tacticLabel("command-and-control")).toBe("Command and control");
    expect(
      rowToTechnique({
        item_id: "T0866",
        title: "T0866 Exploitation of Remote Services",
        url: null,
        data: { tactics: ["initial-access"], matrix: "ics" },
      }),
    ).toMatchObject({ name: "Exploitation of Remote Services", matrices: ["ics"] });
  });
});
