import { describe, expect, it } from "vitest";
import rulesRaw from "../../config/detection-rules.json";
import { atm, atmSchema, buildAtmMatrix } from "@/lib/auto-isac-atm";
import {
  atmEvidence,
  detectionRules,
  parseDetectionRules,
  ruleFor,
  unmappedCategories,
} from "@/lib/detection-rules";
import { eventAttackVector, vehicleSecurityStatus } from "@/lib/fleet";
import { topology } from "@/lib/topology";

describe("Auto-ISAC ATM catalogue", () => {
  it("ships the official tactics in matrix order and techniques with links", () => {
    expect(atm.tactics.length).toBeGreaterThanOrEqual(14);
    expect(atm.tactics[0]!.shortname).toBe("reconnaissance");
    expect(atm.tactics.map((t) => t.id)).toEqual([...atm.tactics.map((t) => t.id)].sort());
    expect(atm.techniques.length).toBeGreaterThanOrEqual(70);
    for (const t of atm.techniques)
      expect(t.url).toMatch(/^https:\/\/atm\.automotiveisac\.com\/technique\/ATM-T\d{4}$/);
  });

  it("rejects duplicates and unknown tactics", () => {
    const bad = structuredClone(atm);
    bad.techniques.push({ ...bad.techniques[0]! });
    bad.techniques[1]!.tactics = ["no_such_tactic"];
    const issues = atmSchema.safeParse(bad).error?.issues.map((i) => i.message) ?? [];
    expect(issues.some((m) => m.startsWith("duplicate"))).toBe(true);
    expect(issues.some((m) => m.includes("unknown tactic"))).toBe(true);
  });

  it("builds one column per tactic, detected cells first", () => {
    const ev = new Map([
      ["ATM-T0068", { events: 9, vehicles: 2, categories: ["can-flood"] }],
      ["ATM-T0071", { events: 4, vehicles: 1, categories: ["unknown-can-id"] }],
    ]);
    const cols = buildAtmMatrix(ev);
    expect(cols).toHaveLength(atm.tactics.length);
    const affect = cols.find((c) => c.label === "Affect Vehicle Function")!;
    expect(affect.cells.slice(0, 2).map((c) => c.technique.id)).toEqual(["ATM-T0068", "ATM-T0071"]);
    const only = buildAtmMatrix(ev, true);
    expect(only.flatMap((c) => c.cells.map((x) => x.technique.id)).sort()).toEqual([
      "ATM-T0068",
      "ATM-T0071",
    ]);
  });
});

describe("detection rule catalogue", () => {
  it("maps every rule to known ATM techniques and vectors", () => {
    expect(detectionRules.rules.length).toBeGreaterThan(0);
    expect(ruleFor("can-flood")?.atm).toContain("ATM-T0068");
    expect(ruleFor("nope")).toBeUndefined();
  });

  it("rejects unknown techniques, vectors and duplicate categories", () => {
    const bad = structuredClone(rulesRaw) as { rules: Record<string, unknown>[] };
    bad.rules.push({ ...bad.rules[0]! });
    bad.rules[1]!["atm"] = ["ATM-T9999"];
    bad.rules[2]!["attackVector"] = "warp-drive";
    let messages: string[] = [];
    try {
      parseDetectionRules(bad);
    } catch (e) {
      messages = (e as { issues: { message: string }[] }).issues.map((i) => i.message);
    }
    expect(messages.some((m) => m.startsWith("duplicate category"))).toBe(true);
    expect(messages.some((m) => m.includes("unknown ATM technique ATM-T9999"))).toBe(true);
    expect(messages.some((m) => m.includes("unknown attack vector warp-drive"))).toBe(true);
  });

  it("sums evidence per technique, counting vehicles once", () => {
    const ev = atmEvidence([
      { category: "can-flood", vehicle_id: "V1", count: 3 },
      { category: "can-flood", vehicle_id: "V1", count: 2 },
      { category: "unknown-can-id", vehicle_id: "V2", count: 1 },
      { category: "mystery", vehicle_id: "V3", count: 7 },
    ]);
    expect(ev.get("ATM-T0068")).toEqual({ events: 5, vehicles: 1, categories: ["can-flood"] });
    expect(ev.get("ATM-T0071")).toEqual({
      events: 1,
      vehicles: 1,
      categories: ["unknown-can-id"],
    });
    expect(unmappedCategories([{ category: "mystery" }, { category: "can-flood" }])).toEqual([
      "mystery",
    ]);
  });

  it("gives an event the rule's vector only when nothing better is known", () => {
    const base = {
      platform: topology.vehicles[0]!.id,
      interface_id: null,
      network_id: null,
      context: {},
    };
    expect(eventAttackVector({ ...base, category: "gnss-spoofing" })).toBe("gnss");
    expect(eventAttackVector({ ...base, platform: "gone", category: "gnss-spoofing" })).toBe(
      "gnss",
    );
    expect(
      eventAttackVector({ ...base, category: "gnss-spoofing", interface_id: "if-ivi-bt" }),
    ).toBe("bluetooth");
    expect(eventAttackVector({ ...base, category: "secure-boot-failure" })).toBeNull();
  });
});

describe("vehicle security status", () => {
  it("counts each vehicle once under its worst severity", () => {
    const s = vehicleSecurityStatus(
      ["V1", "V2", "V3", "V4"],
      [
        { vehicle_id: "V1", severity: "low" },
        { vehicle_id: "V1", severity: "critical" },
        { vehicle_id: "V2", severity: "medium" },
        { vehicle_id: "V9", severity: "high" },
      ],
    );
    expect(s).toEqual({
      critical: 1,
      high: 1,
      medium: 1,
      low: 0,
      total: 5,
      affected: 3,
      secure: 2,
    });
  });
});
