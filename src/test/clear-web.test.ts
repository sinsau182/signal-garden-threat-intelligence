import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import {
  draftFromFeedItem,
  fleetImpact,
  fleetIndex,
  incidentInputSchema,
  incidentSeverity,
  lastMonths,
  monthlyGroupTrend,
  platformVectors,
  relevanceOf,
  type DetectionEvent,
} from "@/lib/clear-web";
import { taxonomy } from "@/lib/attack-vectors";
import { topology } from "@/lib/topology";

const platform = topology.vehicles[0]!.id;
const now = "2026-12-10T10:00:00.000Z";
const event = (over: Partial<DetectionEvent> = {}): DetectionEvent => ({
  vehicle_id: "VIN1",
  platform,
  interface_id: null,
  network_id: null,
  context: {},
  count: 1,
  occurred_at: now,
  ...over,
});

describe("incident input", () => {
  const base = { title: "BLE relay", occurredAt: "2022-05-15", severity: "high" as const };

  it("fills defaults and normalises CVE case", () => {
    const i = incidentInputSchema.parse({ ...base, relatedCves: ["cve-2021-26675"] });
    expect(i.kind).toBe("incident");
    expect(i.relatedCves).toEqual(["CVE-2021-26675"]);
    expect(i.url).toBeNull();
  });

  it("rejects unknown vectors, bad techniques and non-http links", () => {
    expect(() => incidentInputSchema.parse({ ...base, attackVectors: ["nope"] })).toThrow(
      /attack vector/,
    );
    expect(() => incidentInputSchema.parse({ ...base, techniques: ["X1"] })).toThrow();
    expect(() => incidentInputSchema.parse({ ...base, url: "javascript:alert(1)" })).toThrow();
    expect(
      incidentInputSchema.parse({ ...base, techniques: ["T0866", "ATM-T0001"] }).techniques,
    ).toHaveLength(2);
  });
});

describe("incident severity", () => {
  it("uses CVSS bands when a base score is set, else the curated value", () => {
    expect(incidentSeverity({ baseScore: 9.1, severity: "low" })).toBe("critical");
    expect(incidentSeverity({ baseScore: 7, severity: "low" })).toBe("high");
    expect(incidentSeverity({ baseScore: 4, severity: "low" })).toBe("medium");
    expect(incidentSeverity({ baseScore: 1.2, severity: "critical" })).toBe("low");
    expect(incidentSeverity({ baseScore: null, severity: "high" })).toBe("high");
  });
});

describe("relevance", () => {
  it("ranks detections plus CVE hits highest and untagged lowest", () => {
    const r = (detections: number, cveHits: number, exposedPlatforms: number, tagged = true) =>
      relevanceOf({ detections, cveHits, exposedPlatforms, tagged });
    expect(r(3, 1, 1)).toBe("extremely_high");
    expect(r(3, 0, 1)).toBe("high");
    expect(r(0, 1, 0)).toBe("high");
    expect(r(0, 0, 1)).toBe("medium");
    expect(r(0, 0, 0)).toBe("low");
    expect(r(0, 0, 0, false)).toBe("none");
  });
});

describe("fleet join", () => {
  it("knows which vectors the reference platform exposes", () => {
    const exposed = platformVectors().get(platform)!;
    expect(exposed.has("bluetooth")).toBe(true);
    expect(exposed.has("key-fob")).toBe(true);
    expect(exposed.has("v2x")).toBe(false);
  });

  it("counts IDS events on the incident's vectors, per vehicle", () => {
    const idx = fleetIndex(
      [
        event({ interface_id: "if-ivi-bt", count: 4 }),
        event({
          vehicle_id: "VIN2",
          interface_id: "if-ivi-bt",
          occurred_at: "2026-12-11T00:00:00Z",
        }),
        event({ interface_id: "if-ivi-wifi", count: 9 }),
        event({ context: { attackVector: "bluetooth" } }),
      ],
      new Set(["CVE-2021-26675"]),
    );
    const ble = fleetImpact({ attackVectors: ["bluetooth"], relatedCves: [] }, idx);
    expect(ble.detections).toBe(6);
    expect(ble.detectedVehicles).toBe(2);
    expect(ble.detectedVectors).toEqual({ bluetooth: 6 });
    expect(ble.lastDetectedAt).toBe("2026-12-11T00:00:00Z");
    expect(ble.exposedPlatforms).toEqual([platform]);
    expect(ble.relevance).toBe("high");

    const tbone = fleetImpact(
      { attackVectors: ["wifi"], relatedCves: ["CVE-2021-26675", "CVE-2021-26676"] },
      idx,
    );
    expect(tbone.cveHits).toEqual(["CVE-2021-26675"]);
    expect(tbone.relevance).toBe("extremely_high");
    expect(tbone.reasons[0]).toMatch(/IDS saw 9 events on 1 vehicle through wifi/);
  });

  it("falls back to topology exposure, then low or none", () => {
    const idx = fleetIndex([], new Set());
    expect(fleetImpact({ attackVectors: ["key-fob"], relatedCves: [] }, idx).relevance).toBe(
      "medium",
    );
    const v2x = fleetImpact({ attackVectors: ["v2x"], relatedCves: [] }, idx);
    expect(v2x.relevance).toBe("low");
    expect(v2x.reasons).toEqual(["Nothing in our fleet, topology or SBOMs matches"]);
    expect(fleetImpact({ attackVectors: [], relatedCves: [] }, idx).relevance).toBe("none");
  });
});

describe("feed item drafts", () => {
  const item = {
    source_id: "cisa-ics",
    item_id: "ICSA-24-001",
    title: "Charger firmware lets attackers abuse OCPP over the air",
    url: "https://example.org/a",
    published_at: "2026-11-02T08:00:00Z",
    cves: ["CVE-2026-1234", "GHSA-xxxx"],
    severity: "critical",
    summary: null,
  };

  it("drafts news with vectors, CVEs and a stable source ref", () => {
    const d = draftFromFeedItem(item, "CISA ICS")!;
    expect(d.kind).toBe("news");
    expect(d.occurredAt).toBe("2026-11-02");
    expect(d.attackVectors).toContain("charging-backend");
    expect(d.relatedCves).toEqual(["CVE-2026-1234"]);
    expect(d.severity).toBe("critical");
    expect(d.sourceRef).toBe("cisa-ics|ICSA-24-001");
    expect(() => incidentInputSchema.parse(d)).not.toThrow();
  });

  it("skips items that name no attack vector and drops unsafe links", () => {
    expect(draftFromFeedItem({ ...item, title: "Quarterly earnings call" }, "x")).toBeNull();
    expect(draftFromFeedItem({ ...item, url: "ftp://x", severity: "weird" }, "x")).toMatchObject({
      url: null,
      severity: "medium",
    });
  });
});

describe("monthly trend", () => {
  it("lists the last months oldest first across a year boundary", () => {
    expect(lastMonths(3, new Date("2026-01-15T00:00:00Z"))).toEqual([
      "2025-11",
      "2025-12",
      "2026-01",
    ]);
  });

  it("counts an item once per group it touches and ignores months outside the window", () => {
    const months = ["2026-11", "2026-12"];
    const rows = monthlyGroupTrend(
      [
        // telematics-backend is in both cloud groups; ota-service too: still one per group.
        { date: "2026-12-03", vectors: ["telematics-backend", "ota-service"] },
        { date: "2026-12-04", vectors: ["can-bus"], weight: 5 },
        { date: "2026-11-30", vectors: [null] },
        { date: "2025-01-01", vectors: ["can-bus"] },
      ],
      months,
    );
    expect(rows).toHaveLength(2);
    const dec = rows[1]!;
    expect(dec["backend-cloud"]).toBe(1);
    expect(dec["fleet-cloud"]).toBe(1);
    expect(dec["in-vehicle"]).toBe(5);
    expect(rows[0]!["in-vehicle"]).toBe(0);
    expect(Object.keys(dec)).toHaveLength(taxonomy.config.groups.length + 1);
  });
});

describe("seed migration", () => {
  it("only uses attack vectors the taxonomy knows", () => {
    const sql = readFileSync("drizzle/migrations/0006_clear_web_incidents.sql", "utf8");
    const arrays = [...sql.matchAll(/'\{([a-z0-9,-]+)\}', '\{(?:CVE|\})/g)].map((m) => m[1]!);
    expect(arrays.length).toBeGreaterThanOrEqual(8);
    for (const list of arrays)
      for (const v of list.split(",")) expect(taxonomy.vectors.has(v), v).toBe(true);
  });
});
