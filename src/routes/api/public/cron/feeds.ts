import { createFileRoute } from "@tanstack/react-router";
import { authenticateCronRequest } from "@/integrations/supabase/cron-auth";

/**
 * Scheduled ingestion. Body `{ "sources": ["kev", "epss"] }` narrows to specific registry ids;
 * with no body every feed that is enabled in config/threat-feeds.json and has an adapter runs.
 * `{ "due": true }` runs only feeds whose registry cadence has passed, so a scheduler can call
 * this often (every 5-15 minutes) and each feed still runs at its own pace.
 * Feeds switched off by an admin are skipped and reported as such.
 */
export const Route = createFileRoute("/api/public/cron/feeds")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const authFailure = await authenticateCronRequest(request);
        if (authFailure) return authFailure;
        const body = (await request.json().catch(() => ({}))) as {
          sources?: unknown;
          due?: unknown;
        };
        const wanted = Array.isArray(body.sources) ? body.sources.map(String) : undefined;
        const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
        const { runFeeds } = await import("@/lib/feeds.server");
        const results = await runFeeds(supabaseAdmin, wanted, { dueOnly: body.due === true });
        // Rebuild the Neo4j threat graph when any feed brought in data (no-op without Neo4j).
        let graph = null;
        if (results.some((r) => r.ok && !r.skipped)) {
          const { syncThreatGraph } = await import("@/lib/threat-graph.server");
          graph = await syncThreatGraph(supabaseAdmin);
        }
        return Response.json({ results, graph });
      },
    },
  },
});
