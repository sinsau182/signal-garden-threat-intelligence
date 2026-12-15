import { describe, expect, it } from "vitest";
import { band, CRITICALITY_WEIGHT, riskScore } from "@/lib/data";

describe("risk score", () => {
  it("max signals reach 100", () => {
    expect(riskScore({ cvss: 10, epss: 1, kev: true, actor: true, exposure: 1.5, reach: 1 })).toBe(
      100,
    );
  });
  it("KEV boosts score by 1.5x", () => {
    const base = { cvss: 5, epss: 0, actor: false, exposure: 1, reach: 1 };
    expect(riskScore({ ...base, kev: true })).toBe(13);
    expect(riskScore({ ...base, kev: false })).toBe(9);
  });
  it("bands at 70/45/20", () => {
    expect(band(70)).toBe("critical");
    expect(band(45)).toBe("high");
    expect(band(20)).toBe("medium");
    expect(band(19)).toBe("low");
  });
  it("weights by product importance: high up, low down, medium and unknown unchanged", () => {
    const base = { cvss: 8, epss: 0.2, kev: false, actor: false, exposure: 1, reach: 1 };
    expect(riskScore({ ...base, criticality: "medium" })).toBe(riskScore(base));
    expect(riskScore({ ...base, criticality: "high" })).toBe(
      Math.round(((8 * 1.2 * CRITICALITY_WEIGHT.high) / 58.5) * 100),
    );
    expect(riskScore({ ...base, criticality: "high" })).toBeGreaterThan(riskScore(base));
    expect(riskScore({ ...base, criticality: "low" })).toBeLessThan(riskScore(base));
  });
  it("still caps at 100 for a high-importance product", () => {
    const max = { cvss: 10, epss: 1, kev: true, actor: true, exposure: 1.5, reach: 1 };
    expect(riskScore({ ...max, criticality: "high" })).toBe(100);
  });
});
