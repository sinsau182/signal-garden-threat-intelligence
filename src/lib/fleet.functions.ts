import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";
import {
  eventAttackVector,
  eventVectorTotals,
  isOnline,
  severityTotals,
  type FleetOverview,
  type FleetVehicle,
  type IdsEvent,
  vehicleSecurityStatus,
  type VehicleSecurityStatus,
} from "@/lib/fleet";
import { atmEvidence, unmappedCategories } from "@/lib/detection-rules";
import type { AtmEvidence } from "@/lib/auto-isac-atm";

// Vehicle logs & IDS (R155 7.2.2.4). Read-only for every vSOC role; data arrives through
// /api/public/fleet from the fleet backend.

const db = async () => (await import("@/integrations/supabase/client.server")).supabaseAdmin;

const overviewInput = z.object({
  vehicleId: z.string().max(64).optional(),
  limit: z.number().int().min(1).max(500).default(200),
});

export const getFleetOverview = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof overviewInput>) => overviewInput.parse(input))
  .handler(async ({ data }): Promise<FleetOverview> => {
    const admin = await db();
    const since = new Date(Date.now() - 24 * 3600_000).toISOString();

    let events = admin
      .from("ids_events" as never)
      .select("*")
      .order("occurred_at", { ascending: false })
      .limit(data.limit);
    let recent = admin
      .from("ids_events" as never)
      .select("severity, count, category, platform, interface_id, network_id, context")
      .gte("occurred_at", since)
      .limit(10_000);
    if (data.vehicleId) {
      events = events.eq("vehicle_id", data.vehicleId);
      recent = recent.eq("vehicle_id", data.vehicleId);
    }

    const [vehicles, evts, totals] = await Promise.all([
      admin
        .from("fleet_vehicles" as never)
        .select("*")
        .order("vehicle_id"),
      events,
      recent,
    ]);
    for (const r of [vehicles, evts, totals])
      if (r.error) throw new Error(`Could not load fleet data: ${r.error.message}`);

    const recentRows = totals.data as unknown as Pick<
      IdsEvent,
      "severity" | "count" | "category" | "platform" | "interface_id" | "network_id" | "context"
    >[];
    const now = Date.now();
    return {
      vehicles: (vehicles.data as unknown as Omit<FleetVehicle, "online">[]).map((v) => ({
        ...v,
        online: isOnline(v.last_seen, now),
      })),
      events: (evts.data as unknown as Omit<IdsEvent, "attack_vector">[]).map((e) => ({
        ...e,
        attack_vector: eventAttackVector(e),
      })),
      last24h: severityTotals(recentRows),
      last24hVectors: eventVectorTotals(recentRows),
      generatedAt: new Date(now).toISOString(),
    };
  });

export type FleetPosture = {
  windowDays: number;
  vehicles: VehicleSecurityStatus;
  /** Auto-ISAC ATM technique id → detections behind it (detection rule catalogue). */
  atm: [string, AtmEvidence][];
  /** IDS categories seen in the window with no detection rule. */
  unmapped: string[];
  error: string | null;
};

const postureInput = z.object({ days: z.number().int().min(1).max(365).default(30) });

/** Vehicle security status and ATM heat from IDS events of the last `days` days. */
export const getFleetPosture = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .validator((input: z.input<typeof postureInput>) => postureInput.parse(input ?? {}))
  .handler(async ({ data }): Promise<FleetPosture> => {
    const empty = vehicleSecurityStatus([], []);
    try {
      const admin = await db();
      const { readEvents } = await import("@/lib/ids-events.server");
      const since = new Date(Date.now() - data.days * 86_400_000).toISOString();
      const [fleet, events] = await Promise.all([
        admin.from("fleet_vehicles" as never).select("vehicle_id"),
        readEvents(admin, since, "vehicle_id, category, severity, count"),
      ]);
      if (fleet.error) throw new Error(fleet.error.message);
      const rows = events as Pick<IdsEvent, "vehicle_id" | "category" | "severity" | "count">[];
      return {
        windowDays: data.days,
        vehicles: vehicleSecurityStatus(
          (fleet.data as unknown as { vehicle_id: string }[]).map((v) => v.vehicle_id),
          rows,
        ),
        atm: [...atmEvidence(rows)],
        unmapped: unmappedCategories(rows),
        error: null,
      };
    } catch (e) {
      return {
        windowDays: data.days,
        vehicles: empty,
        atm: [],
        unmapped: [],
        error: e instanceof Error ? e.message : String(e),
      };
    }
  });
