import { describe, expect, it } from "vitest";
import raw from "../../config/attack-vectors.json";
import {
  classifyText,
  interfaceVector,
  parseAttackVectors,
  taxonomy,
  vectorTotals,
  VECTOR_EXPOSURES,
} from "@/lib/attack-vectors";
import { EXPOSURES, parseTopology, topology } from "@/lib/topology";
import { eventAttackVector, eventVectorTotals, fleetBatchSchema, prepareBatch } from "@/lib/fleet";
import { pathEntryVector } from "@/lib/attack-path";

const copy = () =>
  structuredClone(raw) as unknown as Record<string, unknown> & {
    groups: { id: string }[];
    vectors: { id: string; groups: string[]; kinds?: string[] }[];
  };
const platform = topology.vehicles[0]!.id;

describe("attack vector registry", () => {
  it("ships five groups and every vector in a known group", () => {
    expect(taxonomy.config.groups.map((g) => g.id)).toEqual([
      "backend-cloud",
      "fleet-cloud",
      "long-range-wireless",
      "short-range-wireless",
      "in-vehicle",
    ]);
    for (const v of taxonomy.config.vectors)
      for (const g of v.groups) expect(taxonomy.groups.has(g)).toBe(true);
  });

  it("uses the topology exposure scale", () => {
    expect([...VECTOR_EXPOSURES]).toEqual([...EXPOSURES]);
  });

  it("rejects typos, duplicates, unknown groups and a kind owned twice", () => {
    const typo = copy();
    (typo.vectors[0] as Record<string, unknown>)["keyword"] = [];
    expect(() => parseAttackVectors(typo)).toThrow();

    const dup = copy();
    dup.vectors[1]!.id = dup.vectors[0]!.id;
    expect(() => parseAttackVectors(dup)).toThrow(/duplicate/);

    const group = copy();
    group.vectors[0]!.groups = ["nowhere"];
    expect(() => parseAttackVectors(group)).toThrow(/unknown group nowhere/);

    const kind = copy();
    kind.vectors[0]!.kinds = ["can"];
    expect(() => parseAttackVectors(kind)).toThrow(/kind can already maps/);
  });
});

describe("topology interfaces", () => {
  it("every shipped interface resolves to a vector", () => {
    for (const v of topology.vehicles)
      for (const e of v.ecus)
        for (const f of e.interfaces) expect(interfaceVector(f), f.id).not.toBeNull();
  });

  it("prefers the explicit tag over the kind", () => {
    expect(interfaceVector({ kind: "usb" })?.id).toBe("usb");
    expect(interfaceVector({ kind: "usb", attackVector: "third-party-add-on" })?.id).toBe(
      "third-party-add-on",
    );
  });

  it("fails at load for an unknown tag, and leaves an unmapped kind without a vector", () => {
    const bad = structuredClone(topology);
    bad.vehicles[0]!.ecus[0]!.interfaces[0]!.attackVector = "warp-drive";
    expect(() => parseTopology(bad)).toThrow(/unknown attack vector warp-drive/);

    const untagged = structuredClone(topology);
    const radio = untagged.vehicles[0]!.ecus.flatMap((e) => e.interfaces).find(
      (f) => f.kind === "radio",
    )!;
    delete radio.attackVector;
    expect(
      interfaceVector(
        parseTopology(untagged)
          .vehicles[0]!.ecus.flatMap((e) => e.interfaces)
          .find((f) => f.id === radio.id)!,
      ),
    ).toBeNull();
  });
});

describe("intel text", () => {
  it("tags whole-word mentions", () => {
    const ids = (s: string) => classifyText(s).map((v) => v.id);
    expect(ids("CAN bus injection through the OBD-II port")).toEqual(["can-bus", "obd-port"]);
    expect(ids("PerfektBlue: Bluetooth stack RCE in infotainment units")).toEqual([
      "bluetooth",
      "ivi",
    ]);
    expect(ids("Relay attack on keyless entry")).toEqual(["key-fob"]);
  });

  it("ignores substrings and empty text", () => {
    expect(classifyText("scan business usbguard otaku")).toEqual([]);
    expect(classifyText(null)).toEqual([]);
  });
});

describe("IDS events", () => {
  const row = (over: Record<string, unknown> = {}) => ({
    platform,
    interface_id: null as string | null,
    network_id: null as string | null,
    context: {} as Record<string, string>,
    count: 1,
    ...over,
  });

  it("resolves from the sensor's tag, then the interface, then the network kind", () => {
    expect(
      eventAttackVector(row({ context: { attackVector: "v2x" }, interface_id: "if-ivi-bt" })),
    ).toBe("v2x");
    expect(eventAttackVector(row({ interface_id: "if-ivi-bt" }))).toBe("bluetooth");
    expect(eventAttackVector(row({ interface_id: "if-tcu-gnss" }))).toBe("gnss");
    expect(eventAttackVector(row({ network_id: "net-can-body" }))).toBe("can-bus");
    expect(eventAttackVector(row({ network_id: "net-eth-backbone" }))).toBe("automotive-ethernet");
    expect(eventAttackVector(row())).toBeNull();
    expect(eventAttackVector(row({ platform: "gone", interface_id: "if-ivi-bt" }))).toBeNull();
  });

  it("ignores an unknown stored tag and falls back", () => {
    expect(
      eventAttackVector(row({ context: { attackVector: "old-id" }, interface_id: "if-ivi-usb" })),
    ).toBe("usb");
  });

  it("totals by group with repeats, counting a shared vector in each group", () => {
    const totals = eventVectorTotals([
      row({ interface_id: "if-ivi-bt", count: 3 }),
      row({ interface_id: "if-tcu-backend" }),
      row({ count: 2 }),
    ]);
    expect(totals.byVector).toEqual({ bluetooth: 3, "telematics-backend": 1 });
    expect(totals.byGroup["short-range-wireless"]).toBe(3);
    expect(totals.byGroup["backend-cloud"]).toBe(1);
    expect(totals.byGroup["fleet-cloud"]).toBe(1);
    expect(totals.byGroup["in-vehicle"]).toBe(0);
    expect(totals.unattributed).toBe(2);
  });

  it("rejects an unknown vector named at ingest and keeps a known one", () => {
    const ev = (eventId: string, attackVector: string) => ({
      eventId,
      vehicleId: "TRK-1",
      timestamp: 1_797_336_000_000,
      category: "can-injection",
      severity: "high",
      ecuId: "ecu-cgw",
      networkId: "net-can-diag",
      title: "Injected frame",
      context: { attackVector },
    });
    const out = prepareBatch(
      fleetBatchSchema.parse({ securityEvents: [ev("a", "can-bus"), ev("b", "teleport")] }),
    );
    expect(out.events.map((e) => e.event_id)).toEqual(["a"]);
    expect(out.rejected).toEqual([
      {
        kind: "securityEvent",
        index: 1,
        reason: "context.attackVector: unknown attack vector teleport",
      },
    ]);
  });
});

describe("attack paths and totals", () => {
  it("takes the entry interface's vector", () => {
    const entry = {
      interfaceId: "if-cgw-obd",
      name: "OBD",
      exposure: "physical" as const,
      ecuId: "ecu-cgw",
    };
    expect(pathEntryVector({ vehicleId: platform, entry })?.id).toBe("obd-port");
    expect(
      pathEntryVector({ vehicleId: platform, entry: { ...entry, interfaceId: "if-gone" } }),
    ).toBeNull();
  });

  it("counts unknown ids as unattributed", () => {
    expect(vectorTotals([{ vector: "nope" }, { vector: null, weight: 4 }]).unattributed).toBe(5);
  });
});
