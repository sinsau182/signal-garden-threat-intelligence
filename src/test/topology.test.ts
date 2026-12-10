import { describe, expect, it } from "vitest";
import raw from "../../config/vehicle-topology.json";
import {
  parseTopology,
  productPlacement,
  riskValue,
  topology,
  topologyIndex,
} from "@/lib/topology";

const clone = () => structuredClone(raw) as typeof raw;

describe("vehicle topology config (design document 5.2.1)", () => {
  it("the shipped config is valid", () => {
    expect(topology.vehicles.length).toBeGreaterThan(0);
    const idx = topologyIndex();
    expect(idx.ecus.get("ecu-bms")?.asil).toBe("D");
    expect(idx.interfaces.get("if-tcu-lte")?.exposure).toBe("remote");
    expect(idx.assets.get("asset-bms-control")?.impact).toBe("severe");
  });
  it("rejects an ECU on an unknown network", () => {
    const t = clone();
    t.vehicles[0]!.ecus[0]!.networks.push("net-missing");
    expect(() => parseTopology(t)).toThrow(/unknown network/);
  });
  it("rejects routing through an unknown ECU", () => {
    const t = clone();
    t.vehicles[0]!.routing[0]!.via = "ecu-missing";
    expect(() => parseTopology(t)).toThrow(/unknown ECU/);
  });
  it("rejects a TARA asset on an unknown ECU and duplicate ids", () => {
    const t = clone();
    t.vehicles[0]!.taraAssets[0]!.ecu = "ecu-missing";
    expect(() => parseTopology(t)).toThrow(/unknown ECU/);
    const d = clone();
    d.vehicles[0]!.ecus[1]!.id = d.vehicles[0]!.ecus[0]!.id;
    expect(() => parseTopology(d)).toThrow(/duplicate id/);
  });
  it("looks up risk from the matrix", () => {
    expect(riskValue("severe", "high")).toBe(5);
    expect(riskValue("negligible", "high")).toBe(1);
  });
  it("places a product on its ECUs", () => {
    const p = productPlacement("p-tcu-200");
    expect(p.ecuIds).toEqual(["ecu-tcu"]);
    expect(p.reachable).toBe(true);
    expect(productPlacement("p-unknown").ecuIds).toEqual([]);
  });
});
