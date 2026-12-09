/**
 * Live validation of the threat feeds in config/threat-feeds.json.
 *   bun run feeds:validate            every feed switched on in the registry
 *   bun run feeds:validate --all      every implemented feed, including switched-off ones
 *   bun run feeds:validate kev euvd   only these ids
 * Fetches and parses each feed (nothing is stored) and exits non-zero if any failed.
 * Keys are read from the environment (.env.local), as in production.
 */
import { feeds, resolveFeedStates } from "@/lib/feed-registry";
import { validateFeed } from "@/lib/intel-feeds";

const args = process.argv.slice(2);
const all = args.includes("--all");
const ids = args.filter((a) => !a.startsWith("--"));
const states = resolveFeedStates(feeds, process.env["VSOC_FEEDS_DISABLE"]);
const selected = states.filter((s) => (ids.length ? ids.includes(s.id) : all || s.active));

const env = (name: string) => process.env[name] || undefined;
const results = await Promise.all(selected.map((s) => validateFeed(s.id, env)));

let failed = 0;
for (const [i, r] of results.entries()) {
  const s = selected[i]!;
  const state = r.skipped
    ? `SKIP (${r.skipped}${r.error ? `: ${r.error}` : ""})`
    : r.ok
      ? "OK"
      : "FAIL";
  if (!r.ok && !r.skipped) failed++;
  console.log(
    `${state.padEnd(6)} ${s.id.padEnd(16)} ${String(r.items).padStart(5)} items ${String(r.ms).padStart(6)} ms  ${s.active ? "" : "[off in registry] "}${r.error && !r.skipped ? r.error : (r.sample[0]?.title.slice(0, 70) ?? "")}`,
  );
}
console.log(`\n${results.length - failed}/${results.length} feeds passed`);
process.exit(failed ? 1 : 0);
