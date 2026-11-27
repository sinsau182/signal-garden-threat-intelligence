import { createServerFn } from "@tanstack/react-start";
import { requireAuth, requireRole } from "@/lib/auth/middleware";
import { ADMIN_ROLES, isAdmin } from "@/lib/auth/roles";
import { feeds, resolveFeedStates } from "@/lib/feed-registry";
import type { Database } from "@/integrations/supabase/types";

// Identity comes from Keycloak (see src/lib/auth). Supabase no longer sees end-user
// tokens, so every query here uses the server-only service-role client and access
// control is enforced in code by the middleware above each function.

type FeedRun = Database["public"]["Tables"]["feed_runs"]["Row"];

const admin = async () => (await import("@/integrations/supabase/client.server")).supabaseAdmin;

/**
 * Feed health for Settings: the master registry (config/threat-feeds.json) joined with the
 * latest run per source. The on/off state comes from the config file, not the DB, so it is
 * correct even before the first ingestion run mirrors it into `intel_sources`.
 */
function feedSources(adapterIds: ReadonlySet<string>, latest: ReadonlyMap<string, FeedRun>) {
  const states = resolveFeedStates(feeds, process.env["VSOC_FEEDS_DISABLE"]);
  return {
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
      hasAdapter: adapterIds.has(s.id),
      lastRun: latest.get(s.id) ?? null,
    })),
  };
}

export const getFeedHealth = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async () => {
    const db = await admin();
    const [{ data: runs, error: runsError }, { count: cveCount }, { ADAPTERS }] = await Promise.all(
      [
        db.from("feed_runs").select("*").order("started_at", { ascending: false }).limit(100),
        db.from("cves").select("id", { count: "exact", head: true }),
        import("@/lib/feeds.server"),
      ],
    );
    if (runsError) throw new Error(`Could not load feed runs: ${runsError.message}`);
    const latest = new Map<string, FeedRun>();
    for (const r of runs ?? []) if (!latest.has(r.source_id)) latest.set(r.source_id, r);
    return {
      devPreview: false,
      cveCount: (cveCount ?? 0) as number | null,
      ...feedSources(new Set(Object.keys(ADAPTERS)), latest),
      runs: (runs ?? []).slice(0, 30),
    };
  });

/** Organization or platform admins only: run every feed that is switched on in the master registry, now. */
export const runFeedsNow = createServerFn({ method: "POST" })
  .middleware([requireRole(ADMIN_ROLES)])
  .handler(async ({ context }) => {
    const db = await admin();
    const { runFeeds } = await import("@/lib/feeds.server");
    const results = await runFeeds(db);
    const { error: auditError } = await db.from("audit_log").insert({
      actor: context.user.id,
      action: "feed.run",
      entity: "intel_sources",
      diff: { results },
    });
    if (auditError) console.error(`[audit] could not record feed.run: ${auditError.message}`);
    return { results };
  });

/** People who have signed in, their Keycloak roles, and recent audit entries. */
export const getWorkspace = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const db = await admin();
    const { listAppUsers } = await import("@/lib/app-users.server");
    const [members, { data: audit, error: auditError }] = await Promise.all([
      listAppUsers(db),
      db.from("audit_log").select("*").order("at", { ascending: false }).limit(20),
    ]);
    if (auditError) throw new Error(`Could not load audit log: ${auditError.message}`);
    return {
      me: context.user.id,
      isAdmin: isAdmin(context.user),
      members: members.map((m) => ({
        id: m.id,
        display_name: m.display_name ?? m.email,
        created_at: m.last_login_at,
        roles: m.roles,
      })),
      audit: audit ?? [],
    };
  });
