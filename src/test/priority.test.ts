import { describe, expect, it } from "vitest";
import { isHighPriority, priorityReasons, priorityRules } from "@/lib/priority";

describe("priority rules (design document 5.3.2)", () => {
  it("KEV is always high priority", () => {
    expect(priorityReasons({ kev: true, epss: 0 })).toEqual(["kev"]);
  });
  it("EPSS fires only above the threshold", () => {
    expect(priorityReasons({ kev: false, epss: 0.35 })).toEqual([]);
    expect(priorityReasons({ kev: false, epss: 0.36 })).toEqual(["epss"]);
  });
  it("lists every rule that fires", () => {
    expect(priorityReasons({ kev: true, epss: 0.9 })).toEqual(["kev", "epss"]);
  });
  it("threshold is configurable", () => {
    expect(isHighPriority({ kev: false, epss: 0.2 }, { epssThreshold: 0.1 })).toBe(true);
    expect(isHighPriority({ kev: false, epss: 0.2 })).toBe(false);
  });
  it("ignores a missing EPSS score", () => {
    expect(priorityReasons({ kev: false, epss: Number.NaN })).toEqual([]);
  });
  it("rules without data are listed but never fire", () => {
    const off = priorityRules().filter((r) => !r.available);
    expect(off.map((r) => r.id)).toEqual(["exploit-reachable", "safety-ecu", "attack-path"]);
  });
});
