# Signal Garden vSOC

A Product Security Operations Center (vSOC) for tracking threat intelligence,
vulnerabilities, PSIRT cases, supply-chain risk and compliance across your products.

**Live app:** https://signal-garden-threat-intelligence.lovable.app
**Editor:** [Lovable project](https://lovable.dev/projects/453a21d3-a500-40a8-9b36-fa620302ce7c).
Commits to `main` sync back to Lovable, so keep `main` buildable.

## Architecture

| Part             | Where                                 | What it does                                                                           |
| ---------------- | ------------------------------------- | -------------------------------------------------------------------------------------- |
| Web app          | `src/`                                | TanStack Start (React, SSR) UI. Auth-gated routes under `src/routes/_authenticated`.   |
| Server functions | `src/lib/*.functions.ts`              | All feed calls happen here. Every function requires a signed-in user.                  |
| Upstream clients | `src/lib/upstream.ts`                 | One place for KEV, EPSS, NVD and OSV URLs, timeouts, types and caching.                |
| Ingestion        | `src/lib/feeds.server.ts`             | Feed adapters that upsert into the `cves` table, recorded in `feed_runs`.              |
| Scheduled run    | `src/routes/api/public/cron/feeds.ts` | Cron endpoint protected by `LOVABLE_CRON_SECRET`.                                      |
| Feed catalog     | `config/threat-feeds.json`            | Master list of feeds with on/off switches. Loaded only via `src/lib/feed-registry.ts`. |
| Database         | `drizzle/migrations/`                 | Supabase Postgres, reached only by server code.                                        |
| Sign-in          | `src/lib/auth/`, `infra/keycloak/`    | Keycloak (OIDC) with a server-side session cookie.                                     |
| Rust API         | `api/`                                | Experimental port of the intel endpoints. See `api/README.md`.                         |

Finding scores (CVSS, EPSS, KEV) on the dashboard, vulnerabilities, product and report pages
come from the ingested `cves` table, overlaid on a seed inventory by `src/lib/findings.ts`. The
inventory itself (products, components, suppliers, PSIRT cases, actors) is still seed data in
`src/lib/data.ts` until SBOM upload exists.

### Feed ingestion

KEV, NVD and EPSS are ingested into `cves`. OSV is an on-demand lookup. Other registry feeds are
catalog entries without an adapter. A scheduler should call the cron endpoint every 5-15 minutes:

```sh
curl -X POST "$APP_BASE_URL/api/public/cron/feeds" \
  -H "authorization: Bearer $LOVABLE_CRON_SECRET" \
  -H 'content-type: application/json' -d '{"due":true}'
```

| Body                  | Effect                                           |
| --------------------- | ------------------------------------------------ |
| none                  | Run every enabled feed that has an adapter, now  |
| `{"sources":["kev"]}` | Run only these feeds                             |
| `{"due":true}`        | Run only feeds whose registry cadence has passed |

Where there is no hosted cron, `bun run feeds:schedule` does this in a loop (`--once` for one tick).

## Security model

- **Sign-in through Keycloak.** OpenID Connect with PKCE and mandatory multi-factor login,
  as the design document specifies. Accounts are invite-only and created in Keycloak.
  See `infra/keycloak/README.md`.
- **Tokens never reach the browser.** The server completes the login and keeps the session
  in an encrypted, HttpOnly cookie. It re-checks the user with Keycloak every 15 minutes.
- **Roles come from Keycloak.** The seven roles from the design document are realm roles.
  Users without one are turned away. `org-admin` and `platform-admin` control feeds.
- **Server-only database access.** The browser never talks to the database. Server functions
  check the session and role, then use the service-role key. The migration removes all
  direct access for the public `anon` and `authenticated` roles.
- **Append-only audit log.** Nothing, including server code, can edit or delete entries.
- **Secrets stay server-side.** `.env` is committed and must hold only public values.
  A test fails the build if a secret lands there. Put secrets in `.env.local`.

### Sign-in endpoints

| Endpoint                   | Purpose                                                       |
| -------------------------- | ------------------------------------------------------------- |
| `GET /api/auth/login`      | Starts the Keycloak login. Optional `returnTo` relative path. |
| `GET /api/auth/callback`   | Keycloak returns here. Sets the session cookie and redirects. |
| `signOut` server fn        | Ends the Keycloak session and clears the cookie.              |
| `getSessionUser` server fn | Returns the signed-in user and roles, or null.                |

## Local development

Requires [Bun](https://bun.sh) (the only supported package manager) and Node.js 22+.

```sh
bun install
(cd infra/keycloak && cp .env.example .env && docker compose up -d)   # sign-in server
cp .env.example .env.local   # fill in server secrets; keep .env public-only
bun run dev
```

| Command             | Purpose                             |
| ------------------- | ----------------------------------- |
| `bun run dev`       | Start the dev server                |
| `bun run build`     | Production build                    |
| `bun run typecheck` | TypeScript, no emit                 |
| `bun run lint`      | ESLint + Prettier                   |
| `bun run test`      | Vitest unit tests                   |
| `bun run check`     | Typecheck, lint and tests in one go |

Rust API: `cd api && cargo test && cargo clippy --all-targets`.

## Project rules

See `AGENTS.md`. In short: feed logic lives only in server functions, the feed list is
config not code, and colours come only from tokens in `src/styles.css`.

## Roadmap

See `roadmap.md`.
