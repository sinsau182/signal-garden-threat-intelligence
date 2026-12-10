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
| SBOMs            | `src/lib/sbom*.ts`                    | CycloneDX/SPDX parsing, NTIA checks, OSV matching. CI upload at `/api/public/sbom`.    |
| Fleet & IDS      | `src/lib/fleet*.ts`                   | Vehicle state and IDS events from fleet backends at `/api/public/fleet`.               |
| Feed catalog     | `config/threat-feeds.json`            | Master list of feeds with on/off switches. Loaded only via `src/lib/feed-registry.ts`. |
| Database         | `drizzle/migrations/`                 | Supabase Postgres, reached only by server code.                                        |
| Sign-in          | `src/lib/auth/`, `infra/keycloak/`    | Keycloak (OIDC) with a server-side session cookie.                                     |
| Rust API         | `api/`                                | Experimental port of the intel endpoints. See `api/README.md`.                         |

Findings come from each product's latest SBOM, scored with CVSS, EPSS and KEV from the ingested
`cves` table (`src/lib/findings.ts`). A product without an SBOM still shows seed findings from
`src/lib/data.ts`, as do products, suppliers, PSIRT cases and actors.

### SBOM upload

On a product page, users with the `product-security-engineer` or an admin role upload CycloneDX
1.4-1.6 or SPDX 2.2-2.3 JSON for a firmware release. Build pipelines post the same files:

```sh
curl --fail-with-body -X POST \
  "$APP_BASE_URL/api/public/sbom?product=p-tcu-200&release=2.9.1&source=build" \
  -H "x-api-key: $VSOC_SBOM_API_KEY" -H 'content-type: application/json' --data-binary @sbom.json
```

| Status | Meaning                                                                     |
| ------ | --------------------------------------------------------------------------- |
| 201    | Filed and matched                                                           |
| 200    | The same file is already filed for this product release                     |
| 401    | Missing or wrong key                                                        |
| 422    | Rejected: unknown product, unsupported format, or no author/timestamp/names |

The received file is archived unchanged in `sboms.raw`; the database lets server code add SBOMs
but not rewrite or delete them. Components are checked against the NTIA minimum elements (design
document 5.2.5) and matched against OSV.dev by package URL on upload, then again on the `osv`
feed's cadence. Components with only a CPE are not matched yet. Not built yet: XML, tag-value,
SPDX 3.0, Yocto and spreadsheet formats, manual corrections with approval, merging sources.

### Fleet telemetry and IDS events

Fleet backends post each vehicle's latest state and its intrusion detection (IDS) security
events to `/api/public/fleet` (UNECE R155 7.2.2.4). The contract is
`contracts/fleet-ingest.openapi.yaml`. The **Vehicle logs & IDS** page re-reads it every 2 seconds.

```sh
curl --fail-with-body -X POST "$APP_BASE_URL/api/public/fleet" \
  -H "x-api-key: $VSOC_FLEET_API_KEY" -H 'content-type: application/json' \
  -d '{"vehicles":[...],"securityEvents":[...]}'
```

Each event names an ECU, and optionally a network and interface, from `config/vehicle-topology.json`.
Events that do not fit the topology are returned in `rejected`; the rest of the batch is stored.
The product the ECU runs is resolved on ingest, so an event links to that product's SBOM.
Events are append-only and deduplicated by `eventId`, so senders can retry safely.
Vehicle state is overwritten by each batch; a vehicle is shown offline after 10 seconds.

| Status | Meaning                                                      |
| ------ | ------------------------------------------------------------ |
| 200    | Filed. Items that failed validation are listed in `rejected` |
| 400    | Not JSON, or not the `FleetBatch` shape. Nothing stored      |
| 401    | Missing or wrong key                                         |
| 500    | Storage failed. Retry the same batch                         |

A simulated fleet with an on-board IDS lives in the `grpc-demo` project (`vsoc-bridge.js`).

### Feed ingestion

KEV, NVD and EPSS are ingested into `cves`. The `osv` adapter re-matches every product's latest
SBOM, and EPSS also scores the CVEs it finds. Other registry feeds are catalog entries without an
adapter. A scheduler should call the cron endpoint every 5-15 minutes:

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
