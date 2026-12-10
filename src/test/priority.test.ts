import { describe, expect, it } from "vitest";
import { isHighPriority, PRIORITY_DEFAULTS, priorityReasons, priorityRules } from "@/lib/priority";

describe("priority rules (design document 5.3.2)", () => {
  it("KEV is always high priority", () => {
    expect(priorityReasons({ kev: true, epss: 0 })).toEqual(["kev"]);
  });
  it("EPSS fires only above the threshold", () => {
    expect(priorityReasons({ kev: false, epss: 0.35 })).toEqual([]);
    expect(priorityReasons({ kev: false, epss: 0.36 })).toEqual(["epss"]);
  });
  it("lists every rule that fires, in document order", () => {
    expect(
      priorityReasons({
        kev: true,
        epss: 0.9,
        exploit: true,
        reachable: true,
        asil: "D",
        pathRisk: 5,
      }),
    ).toEqual(["kev", "epss", "exploit-reachable", "safety-ecu", "attack-path"]);
  });
  it("needs both a public exploit and network reachability", () => {
    expect(priorityReasons({ kev: false, epss: 0, exploit: true, reachable: false })).toEqual([]);
    expect(priorityReasons({ kev: false, epss: 0, exploit: false, reachable: true })).toEqual([]);
    expect(priorityReasons({ kev: false, epss: 0, exploit: true, reachable: true })).toEqual([
      "exploit-reachable",
    ]);
  });
  it("counts ASIL C and D as safety-relevant", () => {
    expect(priorityReasons({ kev: false, epss: 0, asil: "B" })).toEqual([]);
    expect(priorityReasons({ kev: false, epss: 0, asil: "C" })).toEqual(["safety-ecu"]);
    expect(priorityReasons({ kev: false, epss: 0, asil: null })).toEqual([]);
  });
  it("counts attack paths rated 4 or 5", () => {
    expect(priorityReasons({ kev: false, epss: 0, pathRisk: 3 })).toEqual([]);
    expect(priorityReasons({ kev: false, epss: 0, pathRisk: 4 })).toEqual(["attack-path"]);
  });
  it("thresholds are configurable", () => {
    const cfg = { ...PRIORITY_DEFAULTS, epssThreshold: 0.1, minAsil: "B" as const, minPathRisk: 3 };
    expect(isHighPriority({ kev: false, epss: 0.2 }, cfg)).toBe(true);
    expect(isHighPriority({ kev: false, epss: 0, asil: "B" }, cfg)).toBe(true);
    expect(isHighPriority({ kev: false, epss: 0, pathRisk: 3 }, cfg)).toBe(true);
    expect(isHighPriority({ kev: false, epss: 0.2 })).toBe(false);
  });
  it("ignores a missing EPSS score", () => {
    expect(priorityReasons({ kev: false, epss: Number.NaN })).toEqual([]);
  });
  it("lists the five rules of the document", () => {
    expect(priorityRules().map((r) => r.id)).toEqual([
      "kev",
      "epss",
      "exploit-reachable",
      "safety-ecu",
      "attack-path",
    ]);
  });
});
