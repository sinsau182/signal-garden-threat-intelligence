import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { INCIDENT_EDITOR_ROLES } from "@/lib/auth/roles";
import {
  DETECTION_WINDOW_DAYS,
  draftFromFeedItem,
  feedItemRef,
  fleetImpact,
  fleetIndex,
  incidentInputSchema,
  incidentToRow,
  lastMonths,
  monthlyGroupTrend,
  rowToIncident,
  type DetectionEvent,
  type FeedItemLike,
  type FleetImpact,
  type Incident,
  type IncidentInput,
  type IncidentRow,
  type TrendRow,
} from "@/lib/clear-web";
import { eventAttackVector, type IdsEventRow } from "@/lib/fleet";
import { vectorTotals, type VectorTotals } from "@/lib/attack-vectors";
import { feeds } from "@/lib/feed-registry";

// Clear web incidents (xNexus 4.2) and the attack vector dashboard (xNexus 4.1 widget 5).
// Incidents live in public.clear_web_incidents (migration 0006); the fleet join reads IDS
// events and the latest SBOM findings on every request.

const db = async () => (await import("@/integrations/supabase/client.server")).supabaseAdmin;
type Admin = Awaited<ReturnType<typeof db>>;

const daysAgo = (d: number) => new Date(Date.now() - d * 86_400_000).toISOString();

async function readIncidents(admin: Admin, limit = 1000): Promise<Incident[]> {
  const { data, error } = await admin
    .from("clear_web_incidents" as never)
    .select("*")
    .order("occurred_at", { ascending: false })
    .limit(limit);
  if (error) throw new Error(error.message);
  return (data as unknown as IncidentRow[]).map(rowToIncident);
}

async function readEvents(admin: Admin, since: string, columns: string): Promise<unknown[]> {
  const out: unknown[] = [];
  // Page through, so a busy fleet does not silently cap the counts at the API row limit.
  for (let from = 0; from < 100_000; from += 1000) {
    const { data, error } = await admin
      .from("ids_events" as never)
      .select(columns)
      .gte("occurred_at", since)
      .order("id")
      .range(from, from + 999);
    if (error) throw new Error(error.message);
    out.push(...(data as unknown[]));
    if (data.length < 1000) break;
  }
  return out;
}

async function ourCves(admin: Admin): Promise<Set<string>> {
  try {
    const { sbomFindings } = await import("@/lib/sbom.server");
    return new Set((await sbomFindings(admin)).findings.map((f) => f.cve));
  } catch (e) {
    console.error("[clear-web] could not read SBOM findings:", e);
    return new Set();
  }
}

export type IncidentWithImpact = Incident & { impact: FleetImpact };
export type IncidentList = {
  incidents: IncidentWithImpact[];
  windowDays: number;
  error: string | null;
};

/** Every incident with its fleet impact. Filtering is done in the browser (≤ 1000 rows). */
export const listIncidents = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<IncidentList> => {
    try {
      const admin = await db();
      const [incidents, events, cves] = await Promise.all([
        readIncidents(admin),
        readEvents(
          admin,
          daysAgo(DETECTION_WINDOW_DAYS),
          "vehicle_id, platform, interface_id, network_id, context, count, occurred_at",
        ),
        ourCves(admin),
      ]);
      const idx = fleetIndex(events as DetectionEvent[], cves);
      return {
        incidents: incidents.map((i) => ({ ...i, impact: fleetImpact(i, idx) })),
        windowDays: DETECTION_WINDOW_DAYS,
        error: null,
      };
    } catch (e) {
      console.error("[clear-web] list failed:", e);
      return {
        incidents: [],
        windowDays: DETECTION_WINDOW_DAYS,
        error: e instanceof Error ? e.message : "Could not load incidents",
      };
    }
  });

/** Create (no id) or update an incident. */
export const saveIncident = createServerFn({ method: "POST" })
  .middleware([requireRole(INCIDENT_EDITOR_ROLES)])
  .validator((input: z.input<typeof incidentInputSchema>) => incidentInputSchema.parse(input))
  .handler(async ({ data, context }): Promise<{ id: string }> => {
    const admin = await db();
    const who = context.user.email ?? context.user.id;
    const row = { ...incidentToRow(data), updated_by: who, updated_at: new Date().toISOString() };
    const write = data.id
      ? admin
          .from("clear_web_incidents" as never)
          .update(row as never)
          .eq("id", data.id)
          .select("id")
          .maybeSingle()
      : admin
          .from("clear_web_incidents" as never)
          .insert({ ...row, created_by: who } as never)
          .select("id")
          .single();
    const { data: saved, error } = await write;
    if (error)
      throw new Error(
        error.code === "23505" ? "That feed item is already an incident." : error.message,
      );
    if (!saved) throw new Error("Incident not found");
    const id = (saved as { id: string }).id;
    await audit(admin, context.user.id, data.id ? "incident.update" : "incident.create", id, {
      title: data.title,
      vectors: row.attack_vectors,
    });
    return { id };
  });

const idInput = z.object({ id: z.string().uuid() });

export const deleteIncident = createServerFn({ method: "POST" })
  .middleware([requireRole(INCIDENT_EDITOR_ROLES)])
  .validator((input: z.input<typeof idInput>) => idInput.parse(input))
  .handler(async ({ data, context }) => {
    const admin = await db();
    const { error } = await admin
      .from("clear_web_incidents" as never)
      .delete()
      .eq("id", data.id);
    if (error) throw new Error(error.message);
    await audit(admin, context.user.id, "incident.delete", data.id, {});
    return { ok: true };
  });

export type IncidentCandidate = { draft: IncidentInput; feed: string };

/**
 * Feed items of the last 90 days whose text names an attack vector and that are not yet an
 * incident: the review queue for promoting news into curated incidents.
 */
export const listIncidentCandidates = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<{ candidates: IncidentCandidate[]; error: string | null }> => {
    try {
      const admin = await db();
      const [items, taken] = await Promise.all([
        admin
          .from("intel_items" as never)
          .select("source_id, item_id, title, url, published_at, cves, severity, summary")
          .gte("published_at", daysAgo(90))
          .order("published_at", { ascending: false })
          .limit(2000),
        admin
          .from("clear_web_incidents" as never)
          .select("source_ref")
          .not("source_ref", "is", null)
          .limit(5000),
      ]);
      if (items.error) throw new Error(items.error.message);
      if (taken.error) throw new Error(taken.error.message);
      const done = new Set(
        (taken.data as unknown as { source_ref: string }[]).map((r) => r.source_ref),
      );
      const name = (id: string) => feeds.find((f) => f.id === id)?.name ?? id;
      const candidates: IncidentCandidate[] = [];
      for (const it of items.data as unknown as FeedItemLike[]) {
        if (done.has(feedItemRef(it))) continue;
        const draft = draftFromFeedItem(it, name(it.source_id));
        if (draft) candidates.push({ draft, feed: name(it.source_id) });
        if (candidates.length >= 100) break;
      }
      return { candidates, error: null };
    } catch (e) {
      console.error("[clear-web] candidates failed:", e);
      return { candidates: [], error: e instanceof Error ? e.message : "Could not load items" };
    }
  });

export type VectorTrends = {
  incidents: { totals: VectorTotals; trend: TrendRow[]; count: number };
  detections: { totals: VectorTotals; trend: TrendRow[]; count: number; windowDays: number };
  error: string | null;
};

const TREND_MONTHS = 12;

/** Dashboard: distribution per vector group and monthly trend, for incidents and IDS detections. */
export const getVectorTrends = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async (): Promise<VectorTrends> => {
    const months = lastMonths(TREND_MONTHS);
    const empty = vectorTotals([]);
    try {
      const admin = await db();
      const since = `${months[0]}-01T00:00:00.000Z`;
      const [incidents, events] = await Promise.all([
        readIncidents(admin),
        readEvents(admin, since, "platform, interface_id, network_id, context, count, occurred_at"),
      ]);
      const inWindow = incidents.filter((i) => i.occurredAt >= since.slice(0, 10));
      const resolved = (
        events as Pick<
          IdsEventRow,
          "platform" | "interface_id" | "network_id" | "context" | "count" | "occurred_at"
        >[]
      ).map((e) => ({ date: e.occurred_at, vector: eventAttackVector(e), weight: e.count }));
      const recentFrom = daysAgo(DETECTION_WINDOW_DAYS);
      const recent = resolved.filter((e) => e.date >= recentFrom);
      return {
        incidents: {
          // One vote per vector an incident names, so multi-vector incidents show in each.
          totals: vectorTotals(
            inWindow.flatMap((i): { vector: string | null }[] =>
              i.attackVectors.length
                ? i.attackVectors.map((v) => ({ vector: v }))
                : [{ vector: null }],
            ),
          ),
          trend: monthlyGroupTrend(
            inWindow.map((i) => ({ date: i.occurredAt, vectors: i.attackVectors })),
            months,
          ),
          count: inWindow.length,
        },
        detections: {
          totals: vectorTotals(recent),
          trend: monthlyGroupTrend(
            resolved.map((e) => ({ date: e.date, vectors: [e.vector], weight: e.weight })),
            months,
          ),
          count: recent.reduce((n, e) => n + e.weight, 0),
          windowDays: DETECTION_WINDOW_DAYS,
        },
        error: null,
      };
    } catch (e) {
      console.error("[clear-web] trends failed:", e);
      return {
        incidents: { totals: empty, trend: monthlyGroupTrend([], months), count: 0 },
        detections: {
          totals: empty,
          trend: monthlyGroupTrend([], months),
          count: 0,
          windowDays: DETECTION_WINDOW_DAYS,
        },
        error: e instanceof Error ? e.message : "Could not load trends",
      };
    }
  });

async function audit(
  admin: Admin,
  actor: string,
  action: string,
  entityId: string,
  diff: Record<string, unknown>,
) {
  const { error } = await admin.from("audit_log").insert({
    actor,
    action,
    entity: "clear_web_incidents",
    entity_id: entityId,
    diff: JSON.parse(JSON.stringify(diff)),
  });
  if (error) console.error("[clear-web] audit log write failed:", error.message);
}
