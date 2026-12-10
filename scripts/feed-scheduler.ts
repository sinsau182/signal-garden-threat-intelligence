/**
 * Feed scheduler for environments without a hosted cron (local or self-hosted).
 *   bun run feeds:schedule          keep running, ticking every FEED_TICK_MINUTES (default 5)
 *   bun run feeds:schedule --once   one tick, then exit non-zero if a feed failed
 * Each tick asks the cron endpoint to run whatever is due; cadence lives in
 * config/threat-feeds.json. Needs APP_BASE_URL and LOVABLE_CRON_SECRET (.env.local).
 */
const base = process.env["APP_BASE_URL"];
const secret = process.env["LOVABLE_CRON_SECRET"];
if (!base || !secret) {
  console.error("APP_BASE_URL and LOVABLE_CRON_SECRET must be set (see .env.example)");
  process.exit(2);
}
const minutes = Number(process.env["FEED_TICK_MINUTES"] ?? 5);
if (!(minutes > 0)) {
  console.error("FEED_TICK_MINUTES must be a positive number");
  process.exit(2);
}

type Result = { source: string; ok: boolean; skipped?: string; error?: string; itemsIn?: number };
type GraphResult = {
  ok: boolean;
  skipped?: string;
  error?: string;
  stats?: { totalNodes: number; totalRels: number };
};

async function tick(): Promise<boolean> {
  const at = new Date().toISOString();
  try {
    const res = await fetch(new URL("/api/public/cron/feeds", base), {
      method: "POST",
      headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
      body: JSON.stringify({ due: true }),
      signal: AbortSignal.timeout(15 * 60_000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const { results, graph } = (await res.json()) as { results: Result[]; graph?: GraphResult };
    for (const r of results)
      console.log(
        `${at} ${r.source}: ${r.skipped ?? (r.ok ? `ok (${r.itemsIn ?? 0} in)` : `FAILED ${r.error}`)}`,
      );
    if (graph)
      console.log(
        `${at} threat-graph: ${
          graph.skipped ??
          (graph.ok
            ? `ok (${graph.stats?.totalNodes ?? 0} nodes, ${graph.stats?.totalRels ?? 0} relationships)`
            : `FAILED ${graph.error}`)
        }`,
      );
    return results.every((r) => r.ok) && (graph?.ok ?? true);
  } catch (e) {
    console.error(`${at} tick failed: ${e instanceof Error ? e.message : String(e)}`);
    return false;
  }
}

if (process.argv.includes("--once")) process.exit((await tick()) ? 0 : 1);
for (;;) {
  await tick();
  await new Promise((r) => setTimeout(r, minutes * 60_000));
}

export {};
