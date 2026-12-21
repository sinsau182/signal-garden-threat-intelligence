# VicOne xNexus portal: recovered architecture

Target: `https://portal-stg.xnexus.vicone.com` (staging, build labelled v1.33, `APP_ENV=dc3stg`)
Analysed: 2026-12-11 with REA 7.1.0, from a logged-in browser session.
Evidence: `rea-evidence.json` in this folder (all REA records referenced below).
Updated: 2026-12-21, see section 9.

## How to read this

Every statement is tagged:

- **[O] Observed**: seen directly in live traffic or literally present in the shipped JavaScript.
- **[I] Inferred**: a reasonable reading of names or code shape, not confirmed by the server.
- **[?] Unknown**: not visible from the browser.

Only the frontend and the HTTP surface it calls were analysed. Nothing about server internals, databases or infrastructure was observed; any backend picture below is inferred from URL structure.

## 1. System overview

```mermaid
flowchart LR
  subgraph Browser["Browser: React SPA (Vite build, hash routing)"]
    UI[Pages and widgets<br/>Miraidon design system]
    RQ[React Query cache<br/>query factories + zod schemas]
    AX[Axios client<br/>30 s timeout, auth interceptors]
    CHAT[AI assistant<br/>XState machine + SSE stream]
    I18N[i18next<br/>/locales/en-US/*.json]
    LS[(localStorage<br/>uic-token, x-user-id)]
    UI --> RQ --> AX
    UI --> CHAT
    UI --> I18N
    AX <--> LS
    CHAT <--> LS
  end

  subgraph Edge["Same origin: portal-stg.xnexus.vicone.com"]
    STATIC[Static assets<br/>/assets, /locales]
    LOGIN[Auth endpoints<br/>/login, /authn/sso]
    GW["/internal/uic/{service}/api/vN"]
  end

  subgraph Services["Backend services (inferred from path segments)"]
    BFF[bff<br/>backend-for-frontend]
    FATS[fats<br/>threat intelligence]
    XDS[xds<br/>detection / violations]
    WB[wb<br/>workbench alerts, RCA]
    VIS[vis<br/>vehicle telemetry, VSS]
    CAE[cae<br/>VSS context]
    IDP[idp<br/>token issuing]
    VBB[vbb<br/>AI chat]
  end

  Browser -->|HTTPS| Edge
  GW --> BFF & FATS & XDS & WB & VIS & CAE & IDP
  CHAT -->|POST + text/event-stream| VBB
```

- [O] One single-page app serves everything from one origin. All 97 requests recorded during a dashboard reload went to `portal-stg.xnexus.vicone.com` and all returned 2xx.
- [O] Every data call goes through one URL scheme: `/internal/uic/<service>/api/v<N>/<resource>`.
- [I] `uic` is a shared gateway or platform prefix, and each `<service>` segment is routed to a separate backend service. The names suggest a microservice backend behind a path-based gateway. This is not verified.

## 2. Frontend stack

| Concern | Technology | Basis |
|---|---|---|
| UI framework | React 18 (`createRoot`) | [O] bundle code |
| Build / bundling | Vite-style output: hashed `assets/<name>-<hash>.js` chunks, route-level code splitting, no public source maps | [O] 48 module scripts, no `sourceMappingURL` |
| Routing | React Router with hash URLs (`/#/dashboard`, `/#/public/signin`) | [O] route table and live URLs |
| Server state | React Query (`useQuery`, `QueryClient`) wrapped in an in-house query/mutation factory (`tag`, `requester`, `responseSchema`, `postProcess`) | [O] bundle code |
| Response validation | zod schemas attached to each query factory | [O] bundle code |
| HTTP | axios, single shared instance, 30 s timeout, JSON content type on writes | [O] bundle code |
| Styling / components | styled-components plus an internal VicOne design system named **Miraidon** (`miraidon-data-table`, `miraidon-filter-select`, ...) | [O] chunk names, ~2,950 references |
| Charts | Apache ECharts (canvas renderer chunk) | [O] chunk names |
| i18n | i18next; one JSON namespace per product module under `/locales/en-US/` | [O] 36 locale files fetched |
| AI assistant | XState state machine, `fetchEventSource` (SSE) streaming, react-markdown rendering, file upload (json/csv/txt/yml, 5 MB) | [O] bundle code |
| Other libs | lodash, date-fns, socket.io client (bundled; no live socket seen) | [O] bundle code |

## 3. Multi-brand, multi-environment build

- [O] The same bundle serves two products. It picks a brand from the hostname: if any label contains `xaurient`, it is **xAurient**, otherwise **xNexus**.
- [O] The baked-in configuration is:
  - `NX_XNEXUS_API_ENDPOINT = https://portal-stg.xnexus.vicone.com`
  - `NX_XAURIENT_API_ENDPOINT = https://portal-stg.xaurient.vicone.com`
  - `APP_ENV = dc3stg`, plus `NX_PROXY`, `NX_ENV`, `NX_TIMEZONE`, `NX_DOCS_LINK`.
- [O] With `NX_PROXY=true` the API base becomes relative and the header shows "proxy dc3stg". This is a local-development proxy mode.
- [O] Session storage holds `xnexus_brand_customer` and `timezone`. Local storage holds `i18nextLng` and the "remember me" flag.
- [I] `dc3` names a data centre or region. The build is produced per environment.

## 4. Authentication and session

```mermaid
sequenceDiagram
  participant U as User
  participant SPA as SPA
  participant API as portal origin
  U->>SPA: open /#/public/signin
  alt Account + password
    SPA->>API: POST /login/
  else SSO
    SPA->>API: GET /authn/sso/redirect_url
    API-->>SPA: IdP redirect URL
    SPA->>U: redirect to IdP, back to portal
  end
  SPA->>API: GET /internal/uic/bff/api/v2/session/
  API-->>SPA: user_info + permissions, token in response header "uic-token"
  SPA->>SPA: localStorage uic-token = header, x-user-id = account_mail
  loop every API call
    SPA->>API: request + headers uic-token, x-user-id
  end
  API-->>SPA: auth failure
  SPA->>U: interceptor sets location.hash to sign-in
  U->>SPA: sign out
  SPA->>API: DELETE /login/
```

- [O] The session call returns the token in a **response header** named `uic-token`. The app copies it into `localStorage`, together with `x-user-id` set to the user's e-mail address.
- [O] An axios request interceptor attaches both values as custom headers on every call. The AI chat stream attaches `uic-token` the same way. The `Authorization` header is not used.
- [O] A response interceptor sends the user back to the sign-in route on authentication failure. It also normalises errors to `{errorCode, errorMsg, statusCode}`.
- [O] Onboarding endpoints exist: `login/verify_activation_code`, `login/setup_password`, `account/send_mail`, `account/change_password`.
- [O] `idp/api/v1/token/api/issue/3rd/svp` issues a token for a third-party integration.
- [I] Holding the bearer token in `localStorage` makes it readable by any script on the origin. An XSS bug would therefore expose sessions. Whether the server also needs a cookie is [?].
- [O] The UI uses a permission object from the session (`permission.can(...)`) to gate features. [?] Server-side enforcement was not tested.

## 5. Backend service map

71 distinct API paths are hard-coded in the bundle, plus the login and SSO paths. Grouped by service segment:

| Service | What it serves (from paths) | Example endpoints |
|---|---|---|
| **bff** v1/v2 (41) | Backend-for-frontend: session, accounts, company settings, risk score, assets, detections, vulnerabilities, reports, jobs, alerts, audit log, comments, investigation reports, downloads | `v2/session/`, `v1/risk/score/query`, `v2/assets/criticality`, `v2/assets/model/stat`, `v1/report/schedules`, `v1/job/trigger`, `v1/auditlog` |
| **fats** v1–v3 (13) | Threat intelligence: incidents, CVEs, dark-web topics, attack-vector trends, WP.29 and Auto-ISAC aggregations, analyst feedback | `v3/incident`, `v3/incident/aggregate/wp29`, `v2/cve_vulnerability`, `v2/dark_web_topic`, `v2/attack_vector/trend` |
| **xds** v1/v3 (5) | Detection data: violations, rule aggregation, event lists, raw-data download URLs | `v3/violation/list/query`, `v3/violation/search`, `v1/rawdata/url` |
| **wb** v1 (4) | Workbench: alerts, root-cause analysis, detection models | `v1/workbench/alerts/query`, `v1/workbench/rca` |
| **vis** v1/v2 (3) | Vehicle telemetry: violations, sweeps, VSS JSON schema | `v2/telemetry/sweep`, `v1/vss/jsonschema` |
| **cae** v1 (2) | VSS signal context, single and batch | `v1/vss/context/batch` |
| **idp** v1 (1) | Third-party token issuing | `v1/token/api/issue/3rd/svp` |
| **vbb** v1 (2) | AI assistant chat (SSE) and feedback | `v1/chat`, `v1/chat/feedback` |

- [I] VSS is the COVESA Vehicle Signal Specification. WP.29 is the UN vehicle cybersecurity regulation. Auto-ISAC ATM is the automotive threat matrix. The service purposes are read from path names only.
- [O] API versions are mixed: `bff` serves v1 and v2, and `fats` serves v1, v2 and v3. Versioning happens per resource, not per service.
- [O] Query-style reads are POST requests with a JSON body (`.../query`, `.../search`, `.../aggregation`). Plain lookups are GET requests.
- [O] Long-running work follows a job pattern: `job/trigger`, then `job/status`, then `job/result`.

### Dashboard load, observed live

Reloading `/#/dashboard` produced these data calls [O]:

```
GET  bff/api/v2/session/
GET  bff/api/v2/company/environment_profiles
POST bff/api/v1/risk/score/query
GET  bff/api/v2/assets/model/stat
POST bff/api/v2/assets/criticality
POST bff/api/v1/content/query          (x2)
POST fats/api/v2/attack_vector/trend
POST fats/api/v3/incident
```

It also fetched 36 i18n namespaces and 48 script chunks. Widget state (selected profile and tabs) is held in the URL as an encoded `page=` parameter, for example `profile_id~100`.

## 6. Frontend module map (routes)

```mermaid
flowchart TB
  ROOT["/#/"] --> PUB["/public/*<br/>signin, reset-password, release-notes, account-onboarding"]
  ROOT --> APP[Authenticated shell<br/>sidebar: Dashboard, Network Detection,<br/>Fleet Anomaly Detection, Threat Intelligence]
  APP --> DASH[dashboard/*<br/>risk summary, asset status,<br/>WP.29 / Auto-ISAC / attack vectors]
  APP --> TI[threat-intelligence/*<br/>clear-web, dark-web, cve-vulnerability,<br/>foresight-ats, priority-incident]
  APP --> DET[Detection<br/>network-detection, incident-detection,<br/>oat-detection, fleet-anomaly-detection,<br/>anomaly-event, compromised-event]
  APP --> ASSET[Assets<br/>asset/*, vehicle/:id, charger/:id,<br/>canbus-profile, software-risk,<br/>vehicle-software-vulnerabilities]
  APP --> INV[Investigation<br/>log-analysis, search-log, cyber-defense-graph,<br/>investigation-report, de-cloak]
  APP --> RULES[Rules and models<br/>rule-management, detection-model-mgmt,<br/>model-profile, execution-profile, environment-profile]
  APP --> ADMIN[Administration<br/>account-management, account-settings, audit-log,<br/>third-party-integration, report-management,<br/>download-center, api-security]
  APP --> AI[AI assistant panel<br/>vbb chat]
```

- [O] Route paths come from the router table in the bundle. Reaching most of them depends on the user's permissions. [?] Which routes this account can open was not tested.
- [O] Each route group has a matching i18n namespace, for example `fleet-anomaly-detection.json` and `rule-management.json`. This points to a feature-module code layout.
- [O] Demo support is built in: `demo-data`, `demo-storage`, `use-demo-action` chunks and a `xnexus_demo_model_profile_upload` storage key.

## 7. Frontend code layering

```mermaid
flowchart TB
  P[Route pages, lazy-loaded chunks] --> W[Feature widgets<br/>kpi cards, tables, charts]
  W --> H[Hooks: useXxxQuery / useXxxMutation]
  H --> F["Query factory<br/>{tag, queryKey, requester, responseSchema(zod), postProcess}"]
  F --> C[axios instance O0 + interceptors]
  W --> DS[Miraidon design system + styled-components]
  W --> EC[ECharts]
```

- [O] Each API call is declared once as a factory object holding a tag, a requester, a zod response schema and an optional post-processor. React Query hooks are generated from those objects, for example `useGetSession` with query key `["portal","session"]`.
- [I] This keeps endpoint knowledge in one data-access layer. Pages never call axios directly.

## 8. Limits of this analysis

- [?] REA's semantic pass could not finish the 2.8 MB main bundle because it hit an analysis limit. The endpoint and route lists above come from direct reading of that file. Endpoints built at runtime from variables may be missing.
- [?] Response bodies, server behaviour, infrastructure, databases, the identity provider behind SSO, and rate limits were not observed.
- [?] Only the dashboard was exercised live. Other modules' traffic is known only from code.
- [?] The socket.io client is bundled, but no WebSocket opened during capture. It may be used only for chat testing.

## 9. Update 2026-12-21

A second capture recorded request and response bodies on 17 screens and detail pages, and downloaded every route chunk. The frontend build is byte-identical to the December 11 capture, so sections 1 to 7 stand. Full findings are in `TEARDOWN.md` section 9.

Corrections and additions to this file:

- [O] **`cae` is the rule service.** `vss/context/query` reads rules and `vss/context/batch/update` edits several. A "context" is a detection rule, not signal metadata as section 5 says.
- [O] **`vis` serves the signal catalogue.** `vss/jsonschema?format=flatten` returns 2,267 vehicle and charger signals.
- [O] **`wb` returns graphs.** `workbench/alert/{id}` includes an attack chain in GraphSON form. [I] This suggests a Gremlin-compatible graph layer.
- [O] **`bff` also serves** `investigation_report/anomaly_events/query`, `risk/detection/stat` and `assets/stat`.
- [O] **Uploads bypass the gateway.** The app asks `bff` for a signed URL and then sends the file directly to storage. [I] The storage is S3-compatible.
- [O] **All reads share one envelope:** `{code, message, data}`. `wb` adds `context`.
- [O] **Four areas run on built-in sample data:** fleet anomaly, API security, model profile, and the SharePoint and CSMS connectors.
- [O] **Permissions fail to the sign-in route.** Opening a screen the account lacks sends the user to `/public/signin`, though the session stays valid. Server-side enforcement was still not tested.
