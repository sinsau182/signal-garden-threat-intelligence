// Fleet telemetry and vehicle IDS ingest (UNECE R155 7.2.2.4; ISO/SAE 21434 clause 8).
// Contract: contracts/fleet-ingest.openapi.yaml. Pure and client-safe: validation, topology
// resolution and row shaping. Database writes live in fleet.server.ts.
import * as z from "zod";
import { topology as defaultTopology, type Topology } from "@/lib/topology";
import type { Sev } from "@/lib/data";
import {
  EVENT_VECTOR_KEY,
  interfaceVector,
  taxonomy as defaultTaxonomy,
  vectorTotals,
  type Taxonomy,
  type VectorTotals,
} from "@/lib/attack-vectors";
import { ruleFor } from "@/lib/detection-rules";

export const FLEET_MAX_BYTES = 1024 * 1024;
export const FLEET_MAX_VEHICLES = 500;
export const FLEET_MAX_EVENTS = 1000;
/** A vehicle that has not reported for this long is shown offline. */
export const FLEET_OFFLINE_MS = 10_000;

export const IDS_SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
] as const satisfies readonly Sev[];
export const IDS_SOURCES = ["onboard", "backend"] as const;
export const VEHICLE_STATUSES = ["OK", "WARNING", "CRITICAL"] as const;

const vehicleId = z.string().regex(/^[A-Za-z0-9._-]{1,64}$/, "letters, digits, . _ - (max 64)");
const epochMs = z.number().int().positive();

/** Outer shape only: per-item problems are reported per item, not as a 400 for the batch. */
export const fleetBatchSchema = z
  .object({
    vehicles: z.array(z.unknown()).max(FLEET_MAX_VEHICLES).default([]),
    securityEvents: z.array(z.unknown()).max(FLEET_MAX_EVENTS).default([]),
  })
  .strict();

export const vehicleStateSchema = z.object({
  vehicleId,
  platform: z.string().min(1).max(64).optional(),
  model: z.string().max(120).optional(),
  timestamp: epochMs,
  speedKmh: z.number().finite().optional(),
  fuelPct: z.number().finite().optional(),
  engineTempC: z.number().finite().optional(),
  batteryV: z.number().finite().optional(),
  location: z
    .object({ lat: z.number().min(-90).max(90), lng: z.number().min(-180).max(180) })
    .optional(),
  status: z.enum(VEHICLE_STATUSES).default("OK"),
  alert: z.string().max(200).default(""),
});
export type VehicleState = z.infer<typeof vehicleStateSchema>;

export const securityEventSchema = z.object({
  eventId: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/, "letters, digits, . _ : - (max 128)"),
  vehicleId,
  platform: z.string().min(1).max(64).optional(),
  timestamp: epochMs,
  source: z.enum(IDS_SOURCES).default("onboard"),
  category: z.string().regex(/^[a-z0-9-]{1,64}$/, "lowercase kebab-case (max 64)"),
  severity: z.enum(IDS_SEVERITIES),
  ecuId: z.string().min(1).max(64),
  networkId: z.string().min(1).max(64).optional(),
  interfaceId: z.string().min(1).max(64).optional(),
  title: z.string().min(1).max(200),
  context: z
    .record(z.string().max(64), z.string().max(200))
    .refine((c) => Object.keys(c).length <= 20, "at most 20 context entries")
    .default({}),
  count: z.number().int().min(1).default(1),
});
export type SecurityEvent = z.infer<typeof securityEventSchema>;

export type Rejection = { kind: "vehicle" | "securityEvent"; index: number; reason: string };

export type FleetVehicleRow = {
  vehicle_id: string;
  platform: string;
  model: string | null;
  status: (typeof VEHICLE_STATUSES)[number];
  alert: string;
  speed_kmh: number | null;
  fuel_pct: number | null;
  engine_temp_c: number | null;
  battery_v: number | null;
  lat: number | null;
  lng: number | null;
  reported_at: string;
};

export type IdsEventRow = {
  event_id: string;
  vehicle_id: string;
  platform: string;
  occurred_at: string;
  source: (typeof IDS_SOURCES)[number];
  category: string;
  severity: Sev;
  ecu_id: string;
  network_id: string | null;
  interface_id: string | null;
  product_id: string | null;
  title: string;
  context: Record<string, string>;
  count: number;
};

export type PreparedBatch = {
  vehicles: FleetVehicleRow[];
  events: IdsEventRow[];
  /** Repeats of an event id inside this batch, dropped before storage. */
  inBatchDuplicates: number;
  rejected: Rejection[];
};

const issueText = (e: z.ZodError) =>
  e.issues.map((i) => (i.path.length ? `${i.path.join(".")}: ${i.message}` : i.message)).join("; ");

/**
 * Checks the ECU, network and interface ids against the topology of the event's platform.
 * Returns the product the ECU runs (null when none) or the reason the ids do not fit.
 */
export function resolveEventPlacement(
  e: Pick<SecurityEvent, "platform" | "ecuId" | "networkId" | "interfaceId">,
  t: Topology = defaultTopology,
): { platform: string; productId: string | null } | { error: string } {
  const platformId = e.platform ?? t.vehicles[0]!.id;
  const vehicle = t.vehicles.find((v) => v.id === platformId);
  if (!vehicle) return { error: `unknown platform ${platformId}` };
  const ecu = vehicle.ecus.find((x) => x.id === e.ecuId);
  if (!ecu) return { error: `ECU ${e.ecuId} is not in platform ${platformId}` };
  if (e.networkId && !ecu.networks.includes(e.networkId))
    return { error: `ECU ${e.ecuId} is not on network ${e.networkId}` };
  if (e.interfaceId && !ecu.interfaces.some((f) => f.id === e.interfaceId))
    return { error: `ECU ${e.ecuId} has no interface ${e.interfaceId}` };
  return { platform: platformId, productId: ecu.productId ?? null };
}

/** Validates every item, resolves topology and shapes rows. Never throws for bad items. */
export function prepareBatch(
  batch: z.infer<typeof fleetBatchSchema>,
  t: Topology = defaultTopology,
): PreparedBatch {
  const rejected: Rejection[] = [];
  const defaultPlatform = t.vehicles[0]!.id;

  // Newest state wins when a vehicle appears twice: one upsert cannot touch a row twice.
  const latest = new Map<string, FleetVehicleRow>();
  for (const [index, raw] of batch.vehicles.entries()) {
    const parsed = vehicleStateSchema.safeParse(raw);
    if (!parsed.success) {
      rejected.push({ kind: "vehicle", index, reason: issueText(parsed.error) });
      continue;
    }
    const v = parsed.data;
    const platform = v.platform ?? defaultPlatform;
    if (!t.vehicles.some((x) => x.id === platform)) {
      rejected.push({ kind: "vehicle", index, reason: `unknown platform ${platform}` });
      continue;
    }
    const row: FleetVehicleRow = {
      vehicle_id: v.vehicleId,
      platform,
      model: v.model ?? null,
      status: v.status,
      alert: v.status === "OK" ? "" : v.alert,
      speed_kmh: v.speedKmh ?? null,
      fuel_pct: v.fuelPct ?? null,
      engine_temp_c: v.engineTempC ?? null,
      battery_v: v.batteryV ?? null,
      lat: v.location?.lat ?? null,
      lng: v.location?.lng ?? null,
      reported_at: new Date(v.timestamp).toISOString(),
    };
    const prev = latest.get(row.vehicle_id);
    if (!prev || prev.reported_at <= row.reported_at) latest.set(row.vehicle_id, row);
  }

  const events = new Map<string, IdsEventRow>();
  let inBatchDuplicates = 0;
  for (const [index, raw] of batch.securityEvents.entries()) {
    const parsed = securityEventSchema.safeParse(raw);
    if (!parsed.success) {
      rejected.push({ kind: "securityEvent", index, reason: issueText(parsed.error) });
      continue;
    }
    const e = parsed.data;
    const placement = resolveEventPlacement(e, t);
    if ("error" in placement) {
      rejected.push({ kind: "securityEvent", index, reason: placement.error });
      continue;
    }
    const named = e.context[EVENT_VECTOR_KEY];
    if (named !== undefined && !defaultTaxonomy.vectors.has(named)) {
      rejected.push({
        kind: "securityEvent",
        index,
        reason: `context.${EVENT_VECTOR_KEY}: unknown attack vector ${named}`,
      });
      continue;
    }
    if (events.has(e.eventId)) {
      inBatchDuplicates++;
      continue;
    }
    events.set(e.eventId, {
      event_id: e.eventId,
      vehicle_id: e.vehicleId,
      platform: placement.platform,
      occurred_at: new Date(e.timestamp).toISOString(),
      source: e.source,
      category: e.category,
      severity: e.severity,
      ecu_id: e.ecuId,
      network_id: e.networkId ?? null,
      interface_id: e.interfaceId ?? null,
      product_id: placement.productId,
      title: e.title,
      context: e.context,
      count: e.count,
    });
  }

  return {
    vehicles: [...latest.values()],
    events: [...events.values()],
    inBatchDuplicates,
    rejected,
  };
}

// ---------- Read model for the Vehicle logs & IDS page ----------

export type FleetVehicle = FleetVehicleRow & { last_seen: string; online: boolean };
export type IdsEvent = IdsEventRow & {
  id: number;
  received_at: string;
  /** Attack vector id (config/attack-vectors.json), resolved on read; null when unknown. */
  attack_vector: string | null;
};
export type FleetOverview = {
  vehicles: FleetVehicle[];
  events: IdsEvent[];
  /** Security events per severity in the last 24 hours (sum of `count`). */
  last24h: Record<Sev, number>;
  /** The same events per attack vector group and vector (sum of `count`). */
  last24hVectors: VectorTotals;
  generatedAt: string;
};

/**
 * Attack vector of a stored event, in order of trust: the vector the sensor named in
 * context.attackVector, the vector of the interface it came through, the vector of the kind of
 * network it was seen on (CAN, Ethernet), the vector of the detection rule for its category
 * (config/detection-rules.json). Null when none of these applies.
 * Resolved on read so older events and topology edits are covered without a migration.
 */
export function eventAttackVector(
  e: EventPlacement,
  t: Topology = defaultTopology,
  tax: Taxonomy = defaultTaxonomy,
): string | null {
  const named = e.context?.[EVENT_VECTOR_KEY];
  if (named && tax.vectors.has(named)) return named;
  const placed = placementVector(e, t, tax);
  if (placed) return placed;
  const ruled = e.category ? ruleFor(e.category)?.attackVector : undefined;
  return ruled && tax.vectors.has(ruled) ? ruled : null;
}

type EventPlacement = Pick<IdsEventRow, "platform" | "interface_id" | "network_id" | "context"> & {
  category?: string;
};

function placementVector(e: EventPlacement, t: Topology, tax: Taxonomy): string | null {
  const vehicle = t.vehicles.find((v) => v.id === e.platform);
  if (!vehicle) return null;
  if (e.interface_id) {
    for (const ecu of vehicle.ecus) {
      const iface = ecu.interfaces.find((f) => f.id === e.interface_id);
      if (iface) return interfaceVector(iface, tax)?.id ?? null;
    }
  }
  if (e.network_id) {
    const net = vehicle.networks.find((n) => n.id === e.network_id);
    if (net) return tax.byKind.get(net.kind)?.id ?? null;
  }
  return null;
}

/** Sum of `count` per attack vector group and vector. */
export function eventVectorTotals(
  events: (EventPlacement & Pick<IdsEventRow, "count">)[],
  t: Topology = defaultTopology,
  tax: Taxonomy = defaultTaxonomy,
): VectorTotals {
  return vectorTotals(
    events.map((e) => ({ vector: eventAttackVector(e, t, tax), weight: e.count })),
    tax,
  );
}

export const isOnline = (lastSeen: string, now = Date.now()) =>
  now - Date.parse(lastSeen) < FLEET_OFFLINE_MS;

export function severityTotals(events: Pick<IdsEventRow, "severity" | "count">[]) {
  const totals: Record<Sev, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const e of events) totals[e.severity] += e.count;
  return totals;
}

// ---------- Fleet security posture (dashboard, ATM matrix) ----------

/** Vehicles by the worst IDS severity they raised in the window; `secure` raised none. */
export type VehicleSecurityStatus = Record<Sev, number> & {
  total: number;
  affected: number;
  secure: number;
};

/**
 * Fleet vehicles plus any vehicle that reported events, each counted once, by its worst severity.
 * A vehicle known to the fleet with no event in the window is secure.
 */
export function vehicleSecurityStatus(
  fleet: readonly string[],
  events: readonly Pick<IdsEventRow, "vehicle_id" | "severity">[],
): VehicleSecurityStatus {
  const rank = (s: Sev) => IDS_SEVERITIES.indexOf(s);
  const worst = new Map<string, Sev>();
  for (const e of events) {
    const w = worst.get(e.vehicle_id);
    if (!w || rank(e.severity) < rank(w)) worst.set(e.vehicle_id, e.severity);
  }
  const out: VehicleSecurityStatus = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    total: new Set([...fleet, ...worst.keys()]).size,
    affected: worst.size,
    secure: 0,
  };
  for (const s of worst.values()) out[s] += 1;
  out.secure = out.total - out.affected;
  return out;
}
