import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";
import {
  isOnline,
  severityTotals,
  type FleetOverview,
  type FleetVehicle,
  type IdsEvent,
} from "@/lib/fleet";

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
      .select("severity, count")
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

    const now = Date.now();
    return {
      vehicles: (vehicles.data as unknown as Omit<FleetVehicle, "online">[]).map((v) => ({
        ...v,
        online: isOnline(v.last_seen, now),
      })),
      events: evts.data as unknown as IdsEvent[],
      last24h: severityTotals(totals.data as unknown as Pick<IdsEvent, "severity" | "count">[]),
      generatedAt: new Date(now).toISOString(),
    };
  });
