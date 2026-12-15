<!-- LOVABLE:BEGIN -->
> [!IMPORTANT]
> This project is connected to [Lovable](https://lovable.dev). Avoid rewriting
> published git history — force pushing, or rebasing/amending/squashing commits
> that are already pushed — as it rewrites history on Lovable's side and the
> user will likely lose their project history.
>
> Commits you push to the connected branch sync back to Lovable and show up in
> the editor, so keep the branch in a working state.
<!-- LOVABLE:END -->

## Project rules
- All feed/fetch logic lives in `src/lib/*.functions.ts` server functions; pages never call external feeds directly (CORS + keys stay server-side).
- Seed data lives in `src/lib/data.ts` until Lovable Cloud tables replace it; keep the risk score formula there with tests in `src/test/risk-score.test.ts`.
- The threat feed catalog is **config, not code**: `config/threat-feeds.json` is the master list and admins switch feeds on/off there (`enabled`). Load it only through `src/lib/feed-registry.ts`; never hard-code a feed list elsewhere (the Rust API embeds the same file). Anything that probes or ingests a feed must honour `resolveFeedStates(...)[i].active`. Tests: `src/test/feed-registry.test.ts`.
- Attack vectors are **config, not code**: `config/attack-vectors.json` is the taxonomy (groups, vectors, interface kinds, intel keywords). Load it only through `src/lib/attack-vectors.ts`; topology interfaces, IDS events, attack paths and intel items resolve their vector there. Tests: `src/test/attack-vectors.test.ts`.
- Colors only via tokens in `src/styles.css` (severity tokens critical/high/medium/low, intel, ok).
- Sign-in is Keycloak via `src/lib/auth` (server-side session cookie). Never use `supabase.auth` or the generated Supabase auth middleware; protect server functions with `requireAuth` or `requireRole`.
