import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { feeds, resolveFeedStates } from "@/lib/feed-registry";

/**
 * Feed health for Settings: the master registry (config/threat-feeds.json) joined with the
 * latest run per source. The on/off state comes from the config file, not the DB, so it is
 * correct even before the first ingestion run mirrors it into `intel_sources`.
 */
export const getFeedHealth = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const { supabase } = context;
    const [{ data: runs }, { count: cveCount }, { ADAPTERS }] = await Promise.all([
      supabase.from("feed_runs").select("*").order("started_at", { ascending: false }).limit(100),
      supabase.from("cves").select("id", { count: "exact", head: true }),
      import("@/lib/feeds.server"),
    ]);
    const latest = new Map<string, NonNullable<typeof runs>[number]>();
    for (const r of runs ?? []) if (!latest.has(r.source_id)) latest.set(r.source_id, r);
    const states = resolveFeedStates(feeds, process.env["VSOC_FEEDS_DISABLE"]);
    return {
      cveCount: cveCount ?? 0,
      enabledCount: states.filter((s) => s.active).length,
      sources: states.map((s) => ({
        id: s.id,
        name: s.name,
        category: s.category,
        access: s.access,
        cadence: s.cadence,
        core: s.core ?? false,
        enabled: s.active,
        disabledBy: s.disabledBy,
        hasAdapter: s.id in ADAPTERS,
        lastRun: latest.get(s.id) ?? null,
      })),
      runs: (runs ?? []).slice(0, 30),
    };
  });

/** Admin-only: run every feed that is switched on in the master registry, now. */
export const runFeedsNow = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const { data: isAdmin } = await context.supabase.rpc("has_role", { _user_id: context.userId, _role: "admin" });
    if (!isAdmin) throw new Error("Only admins can run feeds");
    const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
    const { runFeeds } = await import("@/lib/feeds.server");
    const results = await runFeeds(supabaseAdmin);
    await context.supabase.from("audit_log").insert({ actor: context.userId, action: "feed.run", entity: "intel_sources", diff: { results } });
    return { results };
  });

/** Members, roles and recent audit entries. */
export const getWorkspace = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const { supabase, userId } = context;
    const [{ data: profiles }, { data: roles }, { data: audit }] = await Promise.all([
      supabase.from("profiles").select("id, display_name, created_at"),
      supabase.from("user_roles").select("user_id, role"),
      supabase.from("audit_log").select("*").order("at", { ascending: false }).limit(20),
    ]);
    const myRoles = (roles ?? []).filter((r) => r.user_id === userId).map((r) => r.role);
    return {
      me: userId,
      isAdmin: myRoles.includes("admin"),
      members: (profiles ?? []).map((p) => ({ ...p, roles: (roles ?? []).filter((r) => r.user_id === p.id).map((r) => r.role) })),
      audit: audit ?? [],
    };
  });
