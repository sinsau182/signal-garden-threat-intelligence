# vsoc-api — Rust backend

Backend-only Rust port of the TanStack Start server functions. Runs as a
standalone service alongside the existing React frontend, against the same
Supabase Postgres database.

## Status

| Endpoint                      | Source (TS)                          | Auth   | Done                              |
| ----------------------------- | ------------------------------------ | ------ | --------------------------------- |
| `GET  /health`                | —                                    | none   | ✅                                |
| `GET  /api/intel/live`        | `intel.functions.ts → getLiveIntel`  | Bearer | ✅                                |
| `POST /api/intel/osv`         | `intel.functions.ts → queryOsv`      | Bearer | ✅                                |
| `GET  /api/intel/nvd`         | `intel.functions.ts → getNvdRecent`  | Bearer | ✅                                |
| `GET  /api/intel/feed-status` | `intel.functions.ts → getFeedStatus` | Bearer | ✅                                |
| Keycloak token verification   | `src/lib/auth`                       | —      | ✅ applied to all `/api/*` routes |
| `GET  /api/feed-health`       | `vsoc.functions.ts → getFeedHealth`  | Bearer | ⬜ needs DB                       |
| `GET  /api/workspace`         | `vsoc.functions.ts → getWorkspace`   | Bearer | ⬜ needs DB                       |
| `POST /api/feeds/run`         | `vsoc.functions.ts → runFeedsNow`    | admin  | ⬜ needs DB                       |
| `POST /api/cron/feeds`        | `routes/api/public/cron/feeds.ts`    | secret | ⬜ needs DB                       |

## Run

```sh
cd api
OIDC_ISSUER=http://localhost:8180/realms/vsoc cargo run   # listens on 127.0.0.1:8787
TOKEN=<a Keycloak access token with audience vsoc-api and a vSOC role>
curl localhost:8787/health
curl -H "authorization: Bearer $TOKEN" localhost:8787/api/intel/live
curl -X POST localhost:8787/api/intel/osv \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name":"lodash","version":"4.17.20","ecosystem":"npm"}'
```

Checks: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`.

## Feed registry

`/api/intel/feed-status` reads the **master threat feed registry** at
`../config/threat-feeds.json` — the same file the TypeScript server functions
load — via `include_str!`, so it is embedded at build time. Admins switch feeds
on/off there (`"enabled": true|false`); rebuild (`cargo build`) to pick up a
change. Disabled feeds are reported as `disabled` and are never probed. See
`config/README.md`.

## Environment

| Var                        | Needed by                | Notes                                                                                            |
| -------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------ |
| `PORT`                     | server                   | default `8787`                                                                                   |
| `VSOC_API_BIND`            | server                   | interface to listen on; default `127.0.0.1`. Set `0.0.0.0` only behind a proxy                   |
| `VSOC_API_ALLOWED_ORIGINS` | CORS                     | comma-separated allowlist, e.g. `http://localhost:3000`; unset blocks all cross-origin calls     |
| `VSOC_FEEDS_DISABLE`       | `/api/intel/feed-status` | optional; comma-separated registry ids forced off (emergency override, config file stays master) |
| `NVD_API_KEY`              | `/api/intel/nvd`         | optional; sent as `apiKey` header to raise NVD rate limits                                       |
| `OIDC_ISSUER`              | auth                     | Keycloak realm URL; keys come from its discovery document                                        |
| `OIDC_AUDIENCE`            | auth                     | required token audience; default `vsoc-api`                                                      |
| `DATABASE_URL`             | (future) DB endpoints    | Postgres connection string                                                                       |
