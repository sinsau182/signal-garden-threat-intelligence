import { createFileRoute } from "@tanstack/react-router";
import { FLEET_MAX_BYTES, fleetBatchSchema, prepareBatch } from "@/lib/fleet";

/**
 * Fleet telemetry and IDS security events from fleet backends (R155 7.2.2.4).
 * Contract: contracts/fleet-ingest.openapi.yaml.
 *
 *   POST /api/public/fleet
 *   x-api-key: <VSOC_FLEET_API_KEY>        (or Authorization: Bearer <key>)
 *   body: { "vehicles": [VehicleState], "securityEvents": [SecurityEvent] }
 *
 * 200 filed (bad items listed in `rejected`) · 400 bad body · 401 bad key · 413 too large ·
 * 500 storage failed, retry · 503 not configured.
 */
export const Route = createFileRoute("/api/public/fleet")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const { checkApiKey } = await import("@/lib/api-key.server");
        const authFailure = checkApiKey(request, "VSOC_FLEET_API_KEY", "Fleet ingest API");
        if (authFailure) return authFailure;

        const declared = Number(request.headers.get("content-length") ?? 0);
        if (declared > FLEET_MAX_BYTES) return problem(413, "Body larger than 1 MB");
        const text = await request.text();
        if (Buffer.byteLength(text) > FLEET_MAX_BYTES) return problem(413, "Body larger than 1 MB");

        let json: unknown;
        try {
          json = JSON.parse(text);
        } catch {
          return problem(400, "Body is not valid JSON");
        }
        const shape = fleetBatchSchema.safeParse(json);
        if (!shape.success)
          return Response.json(
            { error: "Body does not match FleetBatch", issues: shape.error.issues },
            { status: 400 },
          );

        const prepared = prepareBatch(shape.data);
        const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
        const { storeFleetBatch } = await import("@/lib/fleet.server");
        try {
          const r = await storeFleetBatch(supabaseAdmin, prepared);
          return Response.json({
            vehicles: r.vehicles,
            securityEvents: { stored: r.stored, duplicates: r.duplicates },
            rejected: prepared.rejected,
          });
        } catch (e) {
          console.error("[fleet] ingest failed:", e);
          return problem(500, "Could not store the batch");
        }
      },
    },
  },
});

const problem = (status: number, error: string) => Response.json({ error }, { status });
