# Config

## `threat-feeds.json` — master threat feed registry

The single list of every threat-intel feed the vSOC knows about. It drives:

- **Threat intel › Sources** and **Integrations** (what is listed, and whether it is probed)
- **Settings › Feed health** (which feeds are on, which have an ingestion adapter)
- **Ingestion** (`POST /api/public/cron/feeds` and the admin "Run feeds now" button only run feeds that are enabled here)
- The Rust API (`api/`), which embeds this file at build time

### Turning a feed on or off (admin)

1. Find the feed by `id` and set `"enabled": true` or `"enabled": false`.
2. Commit and push. Lovable/your deploy picks it up; the Rust API needs a rebuild (`cargo build`) because the file is embedded.
3. Settings › Feed health shows **off** for the feed, and the next ingestion run writes that state into `intel_sources.enabled`.

A disabled feed is **not** probed, **not** synced, **not** read live, and shows as `disabled` (never `unreachable`). Data it ingested earlier is kept.

### Emergency override (ops)

```
VSOC_FEEDS_DISABLE=otx,news-rss
```

Comma-separated ids forced off regardless of the file — for when an upstream feed misbehaves and you can't ship a config change immediately. The file stays the master; the UI shows `off (env)` for these.

### Fields

| Field                                        | Required | Meaning                                                                                                                                                                                    |
| -------------------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `id`                                         | yes      | Stable kebab-case key. Used in the DB (`intel_sources.id`, `feed_runs.source_id`), the cron body (`{"sources":["kev"]}`) and `VSOC_FEEDS_DISABLE`. Never rename — add a new entry instead. |
| `name`, `category`, `data`, `cadence`, `url` | yes      | Display fields for the catalog.                                                                                                                                                            |
| `access`                                     | yes      | `Free` · `Free key` · `Paid key` · `Membership`                                                                                                                                            |
| `enabled`                                    | yes      | **The admin switch.**                                                                                                                                                                      |
| `core`                                       | no       | Feeds the correlation engine relies on (KEV, EPSS, NVD, OSV).                                                                                                                              |
| `authEnv`                                    | no       | Name of the environment variable holding this feed's secret. Secrets never go in this file. If the variable is missing, the feed shows `key required`.                                     |
| `note`                                       | no       | Free text for admins.                                                                                                                                                                      |

### Rules enforced at load (`src/lib/feed-registry.ts`)

- Unknown keys are rejected — a typo like `"enabeld": false` fails the build/test instead of silently leaving a feed on.
- Duplicate `id`s are rejected.
- `src/test/feed-registry.test.ts` runs these checks in CI and also asserts every ingestion adapter in `src/lib/feeds.server.ts` has a registry entry.

### Shipped defaults

Free, keyless feeds are on. Feeds that need an API key, a paid plan or a membership ship **off** until the credential exists.

## `vehicle-topology.json` — vehicle topology for attack paths

Vehicles, their networks, gateway routing, ECUs (with ASIL and the product they run), entry
interfaces (with exposure: remote, adjacent, local, physical) and TARA assets (with damage
scenario and impact), as in design document 5.2.1, plus the risk matrix (impact x feasibility
-> 1-5). Loaded and checked only through `src/lib/topology.ts`; a bad reference (unknown
network, ECU or duplicate id) fails at start-up. It also holds each ECU's Tier-1 `supplier`
and the `regulations` (compliance catalog ids: `cra`, `r155`, `r156`, `iso21434`, ...) that
apply to each vehicle and product line; the relationship graph draws both. Tests: `src/test/topology.test.ts`.
After editing, rebuild the graph (Threat Intel › Graph › "Rebuild from PostgreSQL").

## `attack-vectors.json` — attack vector taxonomy

Where an attack enters or travels, in five groups: backend cloud, fleet cloud, long-range
wireless, short-range wireless and in-vehicle. Loaded and checked only through
`src/lib/attack-vectors.ts`; never hard-code a vector list elsewhere. Tests:
`src/test/attack-vectors.test.ts`.

| Field      | Required | Meaning                                                                                                              |
| ---------- | -------- | -------------------------------------------------------------------------------------------------------------------- |
| `id`       | yes      | Stable kebab-case key, stored in IDS event context and shown in the UI. Never rename: add a new entry instead.       |
| `name`     | yes      | Display name.                                                                                                        |
| `groups`   | yes      | One or more group ids. A vector in two groups (for example OTA) counts in both.                                      |
| `exposure` | yes      | `remote` · `adjacent` · `local` · `physical`, the same scale as topology interfaces.                                 |
| `kinds`    | no       | Topology interface or network kinds that resolve to this vector by default. Each kind belongs to one vector at most. |
| `keywords` | no       | Whole-word, case-insensitive phrases that tag threat intel items. Avoid short words that mean other things in IT.    |

How each record gets its vector:

- **Topology interface**: its `attackVector` in `vehicle-topology.json`, else the vector owning its `kind`. Kinds with no
  single meaning (`backend`, `radio`) need the explicit tag. An unknown tag fails at start-up.
- **IDS event**: `context.attackVector` sent by the sensor (an unknown id rejects the event at ingest), else its
  interface's vector, else the vector of its network's kind (CAN, Ethernet). Resolved when read, so no database column.
- **Attack path**: the vector of its entry interface.
- **Intel item**: every vector whose keywords appear in its title or summary.
- **Clear web incident**: tagged by the analyst (Threat intel › Clear web incidents), or pre-filled from the
  keywords when promoted from a feed item. Its relevance comes from IDS events on the same vectors in the last
  30 days, platforms whose interfaces expose them, and its CVEs in our SBOMs (`src/lib/clear-web.ts`).

## `auto-isac-atm.json` — Auto-ISAC Automotive Threat Matrix

Generated from the official public ATM release; never edit by hand. Refresh with
`bun scripts/sync-auto-isac-atm.ts` (or pass a release file saved from atm.automotiveisac.com).
Loaded only through `src/lib/auto-isac-atm.ts`. Only ids, names, tactics, links and example counts
are stored; descriptions stay on the ATM site.

## `detection-rules.json` — detection rule catalogue

One rule per IDS event category: a name, the ATM techniques it is evidence of, and an optional
attack vector used when the event itself names none. Drives the ATM heat (Threat intel › Threat
matrix) and the dashboard. Categories seen in IDS events without a rule are listed on the matrix
so they can be added. Loaded only through `src/lib/detection-rules.ts`; tests in
`src/test/auto-isac-atm.test.ts`.
