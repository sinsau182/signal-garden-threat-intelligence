import { describe, expect, it } from "vitest";
import {
  fleetBatchSchema,
  isOnline,
  prepareBatch,
  resolveEventPlacement,
  severityTotals,
  FLEET_MAX_EVENTS,
} from "@/lib/fleet";
import { topology } from "@/lib/topology";

const platform = topology.vehicles[0]!.id;
const t0 = 1_797_336_000_000;

const vehicle = (over: Record<string, unknown> = {}) => ({
  vehicleId: "TRK-101",
  model: "Volvo FH16",
  timestamp: t0,
  speedKmh: 62,
  batteryV: 12.7,
  location: { lat: 28.6, lng: 77.2 },
  status: "OK",
  ...over,
});

const event = (over: Record<string, unknown> = {}) => ({
  eventId: "TRK-101-1-uds",
  vehicleId: "TRK-101",
  timestamp: t0,
  category: "uds-unauthorized-session",
  severity: "high",
  ecuId: "ecu-cgw",
  networkId: "net-can-diag",
  interfaceId: "if-cgw-obd",
  title: "Unauthorised UDS programming session request",
  context: { service: "0x10 0x02" },
  ...over,
});

const batch = (vehicles: unknown[], securityEvents: unknown[]) =>
  prepareBatch(fleetBatchSchema.parse({ vehicles, securityEvents }));

describe("fleet batch shape", () => {
  it("defaults both arrays and refuses unknown keys", () => {
    expect(fleetBatchSchema.parse({})).toEqual({ vehicles: [], securityEvents: [] });
    expect(fleetBatchSchema.safeParse({ telemetry: [] }).success).toBe(false);
  });

  it("caps the batch size", () => {
    const tooMany = Array.from({ length: FLEET_MAX_EVENTS + 1 }, () => ({}));
    expect(fleetBatchSchema.safeParse({ securityEvents: tooMany }).success).toBe(false);
  });
});

describe("prepareBatch", () => {
  it("files a valid event and resolves the product the ECU runs", () => {
    const tcu = event({
      eventId: "e-tcu",
      ecuId: "ecu-tcu",
      networkId: undefined,
      interfaceId: "if-tcu-gnss",
    });
    const r = batch([vehicle()], [event(), tcu]);
    expect(r.rejected).toEqual([]);
    expect(r.vehicles).toHaveLength(1);
    expect(r.vehicles[0]).toMatchObject({ vehicle_id: "TRK-101", platform, lat: 28.6 });
    expect(r.events.map((e) => [e.event_id, e.product_id, e.source])).toEqual([
      ["TRK-101-1-uds", null, "onboard"],
      ["e-tcu", "p-tcu-200", "onboard"],
    ]);
  });

  it("rejects bad items by index and keeps the rest", () => {
    const r = batch(
      [vehicle({ vehicleId: "bad id!" }), vehicle()],
      [event({ severity: "urgent" }), event({ eventId: "ok-1" })],
    );
    expect(r.rejected.map((x) => [x.kind, x.index])).toEqual([
      ["vehicle", 0],
      ["securityEvent", 0],
    ]);
    expect(r.vehicles).toHaveLength(1);
    expect(r.events).toHaveLength(1);
  });

  it("rejects events whose ids do not fit the topology", () => {
    const r = batch(
      [],
      [
        event({ eventId: "a", ecuId: "ecu-nope" }),
        event({ eventId: "b", networkId: "net-nope" }),
        event({ eventId: "c", ecuId: "ecu-bms", networkId: undefined, interfaceId: "if-cgw-obd" }),
        event({ eventId: "d", platform: "other-car" }),
      ],
    );
    expect(r.events).toEqual([]);
    expect(r.rejected.map((x) => x.reason)).toEqual([
      `ECU ecu-nope is not in platform ${platform}`,
      "ECU ecu-cgw is not on network net-nope",
      "ECU ecu-bms has no interface if-cgw-obd",
      "unknown platform other-car",
    ]);
  });

  it("keeps the newest state per vehicle and drops repeated event ids", () => {
    const r = batch(
      [vehicle({ timestamp: t0 + 1000, speedKmh: 80 }), vehicle({ timestamp: t0, speedKmh: 10 })],
      [event(), event()],
    );
    expect(r.vehicles).toHaveLength(1);
    expect(r.vehicles[0]!.speed_kmh).toBe(80);
    expect(r.events).toHaveLength(1);
    expect(r.inBatchDuplicates).toBe(1);
  });

  it("clears the alert text when the status is OK", () => {
    const r = batch([vehicle({ status: "OK", alert: "stale" })], []);
    expect(r.vehicles[0]!.alert).toBe("");
  });
});

describe("helpers", () => {
  it("places an interface-less event on the default platform", () => {
    expect(resolveEventPlacement({ ecuId: "ecu-bms" })).toEqual({
      platform,
      productId: "p-bms-050",
    });
  });

  it("counts repeats in severity totals", () => {
    expect(
      severityTotals([
        { severity: "high", count: 3 },
        { severity: "critical", count: 1 },
      ]),
    ).toEqual({ critical: 1, high: 3, medium: 0, low: 0 });
  });

  it("marks vehicles offline after 10 seconds", () => {
    const now = Date.parse("2026-12-10T12:00:10.000Z");
    expect(isOnline("2026-12-10T12:00:05.000Z", now)).toBe(true);
    expect(isOnline("2026-12-10T12:00:00.000Z", now)).toBe(false);
  });
});
