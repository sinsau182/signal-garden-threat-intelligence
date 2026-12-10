// Database writes for fleet ingest. Server-only: called by /api/public/fleet.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { PreparedBatch } from "@/lib/fleet";

export type StoredBatch = { vehicles: number; stored: number; duplicates: number };

/**
 * Upserts each vehicle's latest state and files new IDS events. Events already filed
 * (same event id, e.g. a sender retry) are skipped and counted as duplicates.
 * Throws on database errors so the caller answers 500 and the sender retries.
 */
export async function storeFleetBatch(
  db: SupabaseClient,
  batch: PreparedBatch,
): Promise<StoredBatch> {
  const now = new Date().toISOString();
  if (batch.vehicles.length) {
    const { error } = await db
      .from("fleet_vehicles" as never)
      .upsert(batch.vehicles.map((v) => ({ ...v, last_seen: now })) as never, {
        onConflict: "vehicle_id",
      });
    if (error) throw new Error(`fleet_vehicles: ${error.message}`);
  }

  let stored = 0;
  if (batch.events.length) {
    const { data, error } = await db
      .from("ids_events" as never)
      .upsert(batch.events as never, { onConflict: "event_id", ignoreDuplicates: true })
      .select("event_id");
    if (error) throw new Error(`ids_events: ${error.message}`);
    stored = (data ?? []).length;
  }
  return {
    vehicles: batch.vehicles.length,
    stored,
    duplicates: batch.events.length - stored + batch.inBatchDuplicates,
  };
}
