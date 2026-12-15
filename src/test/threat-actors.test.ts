import { describe, expect, it } from "vitest";
import { actorMatches, rankActors, rowToActor } from "@/lib/threat-actors";

const row = {
  item_id: "G1015",
  title: "G1015 Scattered Spider",
  url: "https://attack.mitre.org/groups/G1015",
  cves: ["CVE-2021-35464", "CVE-2015-2291"],
  summary:
    "[Scattered Spider](https://attack.mitre.org/groups/G1015) is a cybercriminal group. (Citation: CrowdStrike Profile)",
  data: {
    uses: ["T1078", "T1486"],
    matrix: "mobile",
    matrices: ["mobile", "enterprise"],
    aliases: ["Octo Tempest", "Scattered Spider", "UNC3944"],
  },
};

describe("threat actors from ATT&CK", () => {
  it("maps a stored group: name from the title, own name dropped from aliases, clean summary", () => {
    const a = rowToActor(row);
    expect(a.name).toBe("Scattered Spider");
    expect(a.aliases).toEqual(["Octo Tempest", "UNC3944"]);
    expect(a.matrices).toEqual(["enterprise", "mobile"]);
    expect(a.cves).toEqual(["CVE-2015-2291", "CVE-2021-35464"]);
    expect(a.techniques).toEqual(["T1078", "T1486"]);
    expect(a.summary).toBe("Scattered Spider is a cybercriminal group.");
  });

  it("falls back to the single matrix and survives missing data", () => {
    expect(rowToActor({ ...row, data: { matrix: "ics" } }).matrices).toEqual(["ics"]);
    const bare = rowToActor({ ...row, cves: null, summary: null, data: null });
    expect(bare).toMatchObject({
      aliases: [],
      matrices: [],
      techniques: [],
      cves: [],
      summary: null,
    });
  });

  it("ranks actors exploiting our CVEs first, then ICS, then documented CVEs, then name", () => {
    const mk = (id: string, name: string, cves: string[], matrices: string[]) =>
      rowToActor({ ...row, item_id: id, title: `${id} ${name}`, cves, data: { matrices } });
    const ranked = rankActors(
      [
        mk("G1", "Zeta", [], ["enterprise"]),
        mk("G2", "Alpha", ["CVE-2020-0001"], ["enterprise"]),
        mk("G3", "Sandworm", [], ["ics", "enterprise"]),
        mk("G4", "Hits us", ["CVE-2021-44228", "CVE-2020-0001"], ["enterprise"]),
      ],
      new Set(["CVE-2021-44228"]),
    );
    expect(ranked.map((a) => a.id)).toEqual(["G4", "G3", "G2", "G1"]);
    expect(ranked[0]!.ourCves).toEqual(["CVE-2021-44228"]);
    expect(ranked[1]!.ics).toBe(true);
  });

  it("searches id, name, alias, CVE and technique", () => {
    const a = rowToActor(row);
    for (const q of ["g1015", "spider", "octo", "cve-2015", "T1486", ""])
      expect(actorMatches(a, q)).toBe(true);
    expect(actorMatches(a, "lazarus")).toBe(false);
  });
});
