# VicOne xNexus: full functional teardown and vSOC build map

Target: `portal-stg.xnexus.vicone.com`, build v1.33 (`dc3stg`).
Source: the shipped JavaScript retained in `rea-evidence.json` (main bundle plus 47 chunks, captured 2026-12-11 from a logged-in session), re-read offline on 2026-12-14.
**Updated 2026-12-21:** second live capture, focused on the data feed. Start at section 9; it also corrects sections 4.6, 4.7 and 8.
Companion to `ARCHITECTURE.md`, which covers the frontend stack, auth flow and gateway layout.

Tags as before: **[O]** literally present in shipped code; **[I]** inferred from names or code shape; **[?]** not visible.

This is a functional specification: what the product does, the data it moves and the rules it applies. It is written so we can build our own implementation. It does not copy VicOne code, assets or the Miraidon design system, and it deliberately omits the tenant names that appear in VicOne's per-customer feature flags.

---

## 1. What xNexus actually is

xNexus is a vehicle SOC console that sells eight separately licensed engines behind one UI. Every screen is gated by a subscription plan and then by a role.

### 1.1 Subscription plans (entitlements) [O]

| Plan id | Plan | What it unlocks |
|---|---|---|
| 1 | **CAE** | In-vehicle anomaly detection on VSS signals: anomaly events, rule management, search log, raw logs, vehicle view |
| 2 | **SAE** | Network / OAT detection: OAT events, WP.29 matrix, Auto-ISAC ATM heatmap, vehicle view |
| 3 | **CLEAR_WEB** | Curated automotive incidents and news (formerly "Foresight ATS") |
| 4 | **XZETA** | Software/firmware vulnerability data synced from VicOne xZETA, vehicle software vulnerabilities |
| 5 | **VIC_BOT** | AI assistant chat |
| 6 | TICKET_SYSTEM | No UI found in this build [?] |
| 7 | TARA | No UI found in this build; the Cyber Defense Graph (section 4.9) is the likely consumer [I] |
| 9 | **DARK_WEB** | Dark-web topic monitoring |
| 10 | **API_SECURITY** | API security page under Software Risk |
| 11 | **RISK_ASSESSMENT** | Risk score and risk detail views on the dashboard |
| 12 | **CVE_VULNERABILITY** | CVE feed with per-tenant relevance scoring |
| 13 | **MODEL_MATCHING** | Fleet anomaly / "compromised event" detection |

- [O] A session carries `user_info.subscribed_plans`. A helper checks "any of these plans". Most permissions combine two plans, for example the dashboard risk detail needs RISK_ASSESSMENT **and** (CAE or SAE).
- [O] On top of plans, a handful of flags key off the tenant itself (charger view, raw-log viewing, a download center, log analysis). This is per-customer feature flagging baked into the frontend.

### 1.2 Roles [O]

| Role | Meaning |
|---|---|
| MASTER_ADMIN | Tenant owner |
| ADMIN | Tenant admin: edits criticality, investigation reports, environment profiles, accounts |
| ANALYST | Read-focused (added v1.21/v1.22); cannot create, edit or delete rules |
| VICONE | Vendor staff role inside a tenant; the only role that can toggle VicOne-authored rules |

Account status: DISABLED, ENABLED, INVITATION_SENT, INVITATION_EXPIRED. Onboarding is invite e-mail, then activation code, then set password.

### 1.3 Permission catalogue [O]

71 named capabilities are computed once from the session. They fall into these families:

- **View module**: `canViewDashboard`, `canViewThreatIntelligence`, `canViewClearWeb`, `canViewDarkWeb`, `canViewCVEVulnerability`, `canViewNetworkDetection`, `canViewOATDetection`, `canViewAnomalyEvent`, `canViewCompromisedEvent`, `canViewFleetAnomalyDetection`, `canViewRuleManagement`, `canViewDetectionModelManagement`, `canViewSoftwareVulnerability`, `canViewApiSecurity`, `canViewVehicleView`, `canViewChargerView`, `canViewLogAnalysis`, `canViewDeCloakContent`, `canViewReportManagement`, `canViewAlert`, `canViewAuditLog`, `canViewFilteredAuditLog`, `canViewThirdPartyIntegration`, `canViewEnvironmentProfile`, `canViewAccountManagement`, `canViewChatbot`, `canViewModelProfileDemo`.
- **Dashboard widgets**: one flag per widget and per drill-down table (risk assessment, asset security status, Auto-ISAC ATM, WP.29 matrix, clear web, dark web, CVE, environment detection, vulnerability table, compromised-event table, OAT table, anomaly table).
- **Clear-web detail tabs**: risk assessment, vulnerability, OAT, anomaly event, compromised event, impact.
- **Mutations**: create/edit/toggle/delete for rules and accounts, edit for criticality, investigation reports, environment profile, report schedules, xZETA integration; `canGenerateOpenApiKey`; raw-log view/download.
- **Rule mutations take the rule's origin as an argument**: analysts can never edit; admins can edit, delete and toggle only CUSTOM rules; the VICONE role can toggle any rule.
- **Chat**: type, upload file, restart conversation, export conversation, full screen.

**Build note.** This "plans x roles x per-rule ownership" model is the part worth copying in shape. Our vSOC currently has a flat `admin / analyst / viewer` role enum and no entitlements.

---

## 2. Navigation and routes [O]

```
/public/signin | reset-password | account-onboarding | release-notes
/dashboard                      tabs: overview | cyber-defense-coverage
/dashboard/asset-security-status-details
/dashboard/risk-assessment-details
/threat-intelligence            tabs: clear-web | dark-web | cve-vulnerability | priority-incidents
/threat-intelligence/clear-web/:id   /dark-web/:id   /cve-vulnerability/:id   /priority-incident/:id
/incident-detection             (network / OAT)
/incident-detection/oat-detection
/incident-detection/compromised-event[/:id]
/incident-detection/detection-model-mgmt
/fleet-anomaly-detection/:id
/anomaly-event[/:id]
/anomaly-event/log-analysis
/anomaly-event/rule-management
/anomaly-event/rule-management/setting[/:id]
/anomaly-event/rule-management/search-log
/asset/vehicle[/:id]   /asset/charger[/:id]
/software-risk/vehicle-software-vulnerabilities
/software-risk/api-security
/cyber-defense-graph[/:scenarioId]   (?incident=, focus=, tab=traceability|assumptions|system-model|detections|runtime-evidence)
/report-management              tabs: generated_reports | event_investigation
/report-management/schedule
/report-management/setting[/:id]
/report-management/investigation-report[/:id]
/environment-profile   /model-profile   /third-party-integration
/download-center   /account-settings   (account management, audit log, alert config are settings tabs)
```

- [O] Page state (tabs, filters, paging, selected profile) lives in one encoded `page=` URL parameter, so every filtered view is shareable as a link.
- [O] i18n namespaces mirror modules: 38 files under `/locales/en-US/`.

---

## 3. Shared API conventions [O]

Copy these; they keep 71 endpoints consistent.

| Convention | Shape |
|---|---|
| Paging | `paging: { num >= 1, limit 1..1000 }` |
| Sorting | `sorts: [{ by: <enum per resource>, order: "asc" \| "desc" }]` |
| Absolute time window | `time_from`, `time_to` (sent as `yyyy-MM-dd` for intel queries) |
| Relative window | `time_idx` (integer preset index, default 0) |
| Free text | `keyword` (max 256) with `keyword_type` selecting the field searched |
| Tenant context | `profile_id` (environment profile) on all threat-intel queries |
| Filter dropdowns | sibling `.../filter_candidate` endpoint returns the values that actually occur, so filters never offer empty options |
| Analyst feedback | sibling `.../feedback` endpoint on incidents, CVEs and dark-web topics |
| Reads | `POST .../query` or `.../search` with a JSON body; plain lookups are `GET` |
| Long work | `job/trigger` then poll `job/status` (PENDING, RUNNING, COMPLETED, FAILED) then `job/result` returns a signed URL |
| Downloads | short-lived URLs from `report/url/:id`, `rawdata/url`, `investigation_report/upload_url` |

---

## 4. Module-by-module

### 4.1 Dashboard

**Overview tab widgets** [O]:

1. **Risk score timeline.** Request `{time_range: LAST_7_DAYS|LAST_30_DAYS|LAST_90_DAYS|LAST_12_MONTHS, time_from, time_to, group_by: DAY|MONTH}`. Response `timelines: [{date, score, factors: {name: number}}]`. Bands: `0` = no risk, `1-49` low, `50-79` medium, `80+` high. Release history: rolling window (v1.18), threat intel added as a factor in "Risk Score 3.0" (v1.21), reworked again in v1.22. The formula itself is server-side [?].
2. **Asset security status.** Per asset model: `asset_count`, `risk_asset_count`, `asset_type` (vehicle | charger). Rendered as affected vs secure vehicles and chargers.
3. **Asset criticality.** `{asset_id, risk_level, criticality: high|medium|low}`; editable by admins (v1.27).
4. **AI content blocks.** `content/query` with `content_types` from SUMMARY, MITIGATION, ENVIRONMENT_DETECTION, CLEAR_WEB_INCIDENT, per language, model and asset type. This is the pre-generated "AI risk summary" (v1.22) and the per-asset-type security recommendations (v1.31).
5. **Attack vector distribution and trends.** Two inner tabs: threat incidents (clear web) and detections (OAT). Counts by `attack_vector_group / attack_vector`, plus monthly trend per group. Taxonomy in section 5.1.
6. **WP.29 matrix.** UN R155 Annex 5 heatmap: threats as columns, attack methods as cells, mitigations per cell, cell value = number of detections or incidents mapped to that example id. The threat/example/mitigation dictionary is fetched from `threat/intelligence/wp29`.
7. **Auto-ISAC ATM heatmap.** 14 tactics (ATM-TA0000 Reconnaissance to ATM-TA0013 Affect Vehicle Function) with techniques underneath, cell = count. The full technique catalogue ships in the frontend (a 320 KB chunk).
8. **Clear web, dark web and CVE summary cards.**

**Cyber Defense Coverage tab**: see 4.9.

### 4.2 Threat intelligence: Clear Web incidents [O]

Curated automotive incidents and news. Incidents are retained forever; news keeps a 180-day window (v1.31).

Incident record:

| Group | Fields |
|---|---|
| Identity | `incident_id`, `name`, `description`, `time`, `last_modified_date`, `is_news`, `source`, `source_name`, `media_url`, `credit` |
| Targeting | `affected_region`, `affected_oem[]`, `affected_models[]`, `related_product[]`, `target_component[]` |
| Linkage | `related_cve[]`, `related_zdi[]`, `technique[]`, `wp29[]`, `attack_vector_fields[]`, `possible_attack_scenario[{attack_steps[{id, description, technique}]}]` |
| Classification | `attack_type`, `exploit_approach`, `exploit_sub_approach`, `impact_domain`, `automotive_impact_scope` |
| CVSS-like base | `base_score`, `base_scoring_level`, `attack_complexity`, `privileges_required`, `user_interaction`, `scope`, `component_impact`, `availability_impact` |
| Temporal / assessment | `assessment_score`, `assessment_scoring_level`, `exploit_code_maturity`, `visibility_level`, `report_confidence` |
| Fleet impact | `impact_level`, `impact_score`, `relation.relevance_level`, `relation.relevance_description` |
| Cross-engine evidence | `relation.xNexus: {xNexus_score, cae_rules[], sae_filters[], sae_models[], each with vehicle_scope, detection_num, detected_vehicle_num, affected_models}` and `relation.xZeta: {vvir_score, vvir_impact_level, vms_cves}` |
| Guidance | `overall_suggestion`, `suggested_plan: {runtime_level, firmware_level, incident_level, anomaly_level}` |

- [O] Severity is derived client-side from base score and assessment score.
- [O] The key idea: **each external incident is joined to "did our own detections fire on it, on how many vehicles"**. That join is what turns a news feed into a SOC signal.
- Filters: type (incident | news), severity, impact level, relevance, affected OEM/vendor, attack vectors, WP.29 id, Auto-ISAC id, keyword over description / wp29 / autoIsac. Sorts: last modified, time, name, impact score, severity, affected OEM, relevance.

### 4.3 Threat intelligence: Dark Web topics [O]

Topic: `topic_id, title, description, content, severity (critical..low), category, mitigation, affected_vendor[], tag[], related_keyword[], relevance_level, reference_url, detected_at`. The list also returns `last_update_time`. Filters: tag, topic ids, vendor, relevance, severity. Subscriptions per environment profile (v1.26). Open API access (v1.19).

### 4.4 Threat intelligence: CVE vulnerability [O]

CVE: `vulnerability_id, source, description, publish_date, last_modified_date, references[], source_url, mitigation[], vulnerability_type (known | undisclosed | zero-day), status, cvss_data[{version, base_score, vector_string}], affects[{vendor, product, version_constraint, target_software}], solution[], exploitdb[{id, url, verified}], problem_type[], related_vulnerability[]`, plus `relevance_level`, `relevance_description`, `relevance_keywords[]`.

- Sources: nvd, jvn, exploitdb, cve, cnvd, github, ics-cert, zdi, aaos, vue, mediatek.
- [O] Relevance is computed by an LLM against the tenant's vehicles and environment profile (v1.23). Levels: extremely_high, high, medium, low, none.

### 4.5 Detection: network / OAT events (SAE) [O]

Detection event: `id, vehicle_id, device_id, device_type, event_uuid, model_name, tags[], log_type, network_extra_info {category, action, threat}, detected_time, received_time, attack_vector_fields[]` and `filters[]`, each a matched detection filter `{id, display_id, title, description, level, mitre_ids[], wp29_example_ids[], isac_ids[], type, highlighted_objects[]}`.

- Log types: `wrs, dpi, telemetry, ota, qsev, can, securelog, ocpp`. Coverage added over time: AUTOSAR QSEv/VOID audit events, xCarbon DPI, GPS / Bluetooth / Wi-Fi / QNX security policy events.
- Every filter is pre-mapped to MITRE, WP.29 and Auto-ISAC ids. That mapping is what feeds the dashboard heatmaps.
- Query filters: models, vehicle id (partial match), detection type (anomaly | network), log types, levels, threat, filter ids, attack vectors, received-vs-detected time. Sort by detected time, received time, level. Response includes `detection_count, device_count, model_count`.
- [O] Correlation models (v1.33): an AGL remote-code-execution attempt followed by CAN injection becomes one event.

### 4.6 Detection: CAE anomaly events and rule management [O, partly I]

- CAE evaluates rules over COVESA VSS signals. The UI fetches the tenant's VSS JSON schema (`vss/jsonschema`) and VSS context per signal (`vss/context`, batch variant) to build the rule editor.
- Violations come from `xds/.../violation/list/query`, `violation/search` and `violation/rule/aggregation`; telemetry from `vis/.../telemetry/violations` and `telemetry/sweep`.
- Rules are VICONE-authored or CUSTOM. Features by release: wildcard matching (v1.23), affected-component and potential-attack-vector context fields (v1.24.2), bulk edit (v1.22), full operator set incl. exists / not exists / increment / decrement (v1.30), threshold tuning from 12-month false-positive analysis (v1.27).
- Search log page; raw log view and download behind tenant flags; DTC codes shown (v1.7).
- [O] Rule schema and operators: recovered on 2026-12-21, see section 9.5.

### 4.7 Detection: fleet anomaly / compromised events (MODEL_MATCHING) and workbench

- [O] Workbench: `workbench/models`, `workbench/alerts/query`, `workbench/alert`, `workbench/rca` (root-cause analysis).
- [O] Fleet anomaly detail at `/fleet-anomaly-detection/:id`; detection models managed at `detection-model-mgmt`; model profiles at `/model-profile`.
- [O] Workbench shapes: recovered on 2026-12-21, see section 9.4. The fleet anomaly page serves sample data only (section 9.9).

### 4.8 Assets [O]

- Asset types: vehicle, charger. Asset models: `{id, brand_id, model_id, asset_type, name}`.
- Per asset: criticality (high | medium | low), risk level, recent attack vectors, attack-vector stats, anomaly map on OpenStreetMap (v1.33).
- Vehicle software vulnerabilities come from the xZETA integration; a test-only switch injects fake vulnerability data.

### 4.9 Cyber Defense Graph (newest, demo-gated) [O]

This is VicOne's answer to "prove the TARA is defended at run time". It ships with demo data only (`canViewModelProfileDemo`), so it is the module to beat.

**Graph model.** Nodes and edges per threat scenario:

```
asset --affects--> threatScenario --mayLeadTo--> damageScenario
threatScenario --technique--> technique (MITRE ids)
threatScenario --mitigatedBy--> control
control --monitoredBy--> detectionRule   |   control --coverageGap--> (none linked)
detectionRule --generated--> alert
```

- Node statuses: control `verified | not verified`; detection rule `validated | gap`; scenario coverage `covered | partial | uncovered`.
- Per-scenario checks: control, detection, evidence, each `ok | warning | missing`, plus a telemetry availability note.
- Tabs: traceability, assumptions, system model, detections, runtime evidence.

**Coverage KPIs** for one vehicle model and period: TARA scenarios total, validated, partial, uncovered, coverage %; high-risk coverage and gaps; coverage by impact (High / Medium / Low); detection gap count; assumptions to review; a composite score from coverage %, effectiveness %, high-risk protection % and assumption validity %; readiness: Auto-ISAC mapping %, MITRE mapping %, detection-rule health %.

**Coverage gaps table**: damage scenario, incident, asset, impact, gap reason (for example "no telemetry: runs in supplier environment" or "rule mapped, validation pending"), owner, next action (assign | validate | ...), deep link into the graph.

**Analyst narrative** per alert: which threat scenario it matches, the damage scenario rating, the primary control and whether it is verified, the TARA assumption that the alert contradicts, and the recommended action.

### 4.10 Investigation, reports and downloads [O]

- Report management: generated reports (paged), schedules (create, edit), report settings, extra content, signed download URL. Scheduled reports include attack-vector charts (unique vehicles per vector over 7 days and a 3-month trend).
- Event investigation tab and investigation reports: query, filter candidates, upload URL for attachments, editable by admins.
- Comments on records (`bff/v1/comment`).
- Log export: config `{config_id, file_type: csv|xlsx, is_log_record_date, time_from, time_to, data_source: automatic|manual, proj_code}`, rerun settings, manual log upload. Runs as a job; the download center lists files `{file_name, file_status, last_updated, file_type}`.
- Log analysis and "de-cloak" pages exist; shapes not captured [?].

### 4.11 Administration [O]

- **Environment profiles**: `{id, name, status, profile_data: {relevant_brands_and_manufacturers[], environment_focus[], critical_systems[], critical_components[], breach_scope[]}}` plus dark-web topic and CVE subscriptions. Count limit per account; the last profile cannot be deleted. Relevance scoring for incidents, CVEs and topics is computed against the active profile (v1.12).
- **Alert configuration**: e-mail alerts on detection events and OAT events.
- **Audit log**: account, auth and SSO sign-in events; admins see a filtered view.
- **Third-party integrations**: xZETA, plus a token issuer for a third-party "svp" integration.
- **Open API keys**: generated in the UI; keyword settings and CAE rule APIs enforce role and plan (v1.21).
- **SSO**: redirect-URL flow via the portal backend (v1.14).

### 4.12 AI assistant (VIC_BOT) [O]

Streaming chat over SSE, markdown answers, file upload (json, csv, txt, yml, max 5 MB), multi-type requests in one message (v1.25), thumbs/comment feedback (v1.26), restart and export conversation. The initial messages are personalised from the user's permissions.

---

## 5. Reference taxonomies to reproduce

### 5.1 Attack vectors [O]

Five groups and 56 vectors. Every incident, detection filter, rule and report is tagged with `{attack_vector_group, attack_vector}`.

| Group | Vectors |
|---|---|
| AUTOMOTIVE_SERVICE_CLOUD | SERVICE, TELEMATICS, OTA, REMOTE_KEYLESS_ENTRY_SERVICE, OWNER_SERVICE_APP, CHARGING_STATION, WEB_APP_MARKET_PLACE |
| FLEET_MANAGEMENT_SERVICE_CLOUD | FLEET_SERVICE, OTA, TELEMATICS, CUSTOM_MOBILE_APP |
| LONG_RANGE_WIRELESS | V2X, PRIVATE_NETWORK, PUBLIC_NETWORK, OTHER_LONG_RANGE_WIRELESS_NETWORK |
| SHORT_RANGE_WIRELESS | WIFI, BLUETOOTH, WIRELESS_OBD_DONGLE, WIFI_AP, UWB, REMOTE_KEYLESS_ENTRY_SERVICE, KEY_FOB, ADAS_SENSOR_JAMMING, TPMS, OTHER_SHORT_RANGE_WIRELESS_TECH |
| IN_VEHICLE | TCU, VISION_ADAS_SENSOR, OTHER_ADAS_SENSOR, ADAS, CENTRAL_GATEWAY, BODY_CONTROL, BMS, CAN_BUS, OBD_PORT, IVI, EV_CHARGING_PORT, USB, OTHER_IN_VEHICLE_NETWORK, THIRD_PARTY_ADD_ON, INSTRUMENT_CLUSTER, and truck ECUs (body builder module, SRS, after-treatment, engine management, transmission, EBS, ABS, alarm, alco-lock, air production modulator, EAS, ECBS, front/rear axle steering, tachograph, NOx, urea quality sensor, electronic ignition switch) |

The truck ECU list shows heavy-commercial-vehicle customers. It is worth including if we target fleets.

### 5.2 Scales [O]

| Scale | Values |
|---|---|
| Severity | critical, high, medium, low, info, none |
| Relevance | extremely_high, high, medium, low, none |
| Impact level | critical, high, medium, low, none, analysis, data_required |
| CVSS rating | critical, high, medium, low, unavailable |
| Asset criticality | high, medium, low |
| Risk score band | 0 none, 1-49 low, 50-79 medium, 80-100 high |

### 5.3 Frameworks

- UN R155 Annex 5 (WP.29): threats, example attack methods, mitigations. Public; we can build the same dictionary.
- Auto-ISAC Automotive Threat Matrix: 14 tactics, techniques mapped per tactic. Public.
- MITRE ATT&CK ids on every detection filter.
- COVESA VSS as the in-vehicle signal model for CAE rules.

---

## 6. Gap map: xNexus vs our vSOC (signal-garden, 2026-12-14)

| Capability | xNexus | Our vSOC | Gap |
|---|---|---|---|
| Threat intel: KEV, EPSS, NVD, OSV, ATT&CK actors | CVE feed from xZETA with 11 sources | Live KEV/EPSS/NVD/OSV, actors, ATT&CK heatmap | **Ahead** on open feeds |
| Curated automotive incidents (clear web) with fleet-impact join | Yes, rich schema | Intel items, no fleet join | **Partial**: add incident schema and the "did our detections fire" join |
| Dark-web topics | Yes | None | **Missing**; needs a data source |
| Relevance scoring per tenant profile (LLM) | Yes | Priority rules (KEV, EPSS, ASIL, path risk) | **Partial**: add environment profiles and relevance |
| SBOM, affected-products lookup, release diff | Not in this console (xZETA) | Yes | **Ahead** |
| TARA: attack trees and paths | Cyber Defense Graph, demo only | Attack trees and attack paths, stored and graphed | **Ahead on TARA authoring**, behind on run-time linkage |
| TARA-to-detection coverage (controls, rules, alerts, assumptions) | Demo | None | **Missing; highest-value differentiator** |
| Vehicle IDS / fleet ingest | SAE network events, CAE anomalies, 8 log types | Fleet ingest API, IDS events, vehicle logs | **Partial**: no detection-filter catalogue or mapping |
| Detection rule engine over VSS signals | CAE rules, VSS schema, operators, wildcards, bulk edit | None (no VSS model) | **Missing** |
| MITRE / WP.29 / Auto-ISAC mapping of detections, heatmaps | Yes | R155 requirements in compliance; ATT&CK on intel | **Partial**: map detections, add Annex 5 and ATM heatmaps |
| Attack-vector taxonomy on everything | 5 groups, 56 vectors | 5 groups, 34 vectors in `config/attack-vectors.json`; on interfaces, IDS events, attack paths and intel items (2026-12-14) | **Partial**: dashboards and trends still to build |
| Fleet risk score with timeline and factors | Yes | Finding scores only | **Missing** |
| Assets: vehicles, chargers, models, criticality | Yes | Products, topology, fleet vehicles | **Partial**: add criticality and chargers |
| Alerting (e-mail) and alert config | Yes | None | **Missing** |
| Scheduled reports, investigation reports, download center | Yes | On-demand reports and exports | **Partial** |
| Workbench alerts and RCA | Yes | PSIRT page | **Partial** |
| AI assistant and AI summaries | Yes | None | **Missing** |
| Plans x roles x rule ownership; analyst role | Yes | admin / analyst / viewer | **Partial** |
| Multi-tenant | Yes | Single tenant | **Missing** if we sell SaaS |
| Audit log, SSO, MFA | Audit, SSO | Audit log, Keycloak OIDC with MFA | **At parity or ahead** |
| Feedback loop on intel | Yes | None | **Missing**, small |
| Open API with keys | Yes | API keys, fleet ingest OpenAPI | **At parity** |

---

## 7. Recommended build order

Ordered by value per effort, reusing what vSOC already has.

1. **Taxonomy foundation (small).** Add the attack-vector group/vector taxonomy, Annex 5 dictionary and Auto-ISAC ATM catalogue as config, and tag IDS events, intel items and attack-path steps with them. This unlocks the dashboard heatmaps and trends.
2. **Detection catalogue and mapping (medium).** A `detection_filters` table `{id, title, level, log_type, mitre_ids, wp29_ids, isac_ids, attack_vectors}`; IDS events reference filters. Then WP.29 and ATM heatmaps on detections.
3. **Coverage graph (medium-large, differentiator).** We already store attack trees, attack paths and IDS events. Add controls, control verification state, detection-rule links and assumptions to the Neo4j model, then compute covered / partial / uncovered per threat scenario and the gaps table. xNexus only has this as a demo; we can ship it on real data first.
4. **Fleet risk score (medium).** Daily score 0-100 with named factors (detections weighted by asset criticality, KEV/EPSS exposure, incident relevance), stored as a timeline.
5. **Environment profiles and relevance (medium).** Profile fields as in 4.11; relevance of CVEs and incidents per profile, deterministic rules first, LLM optional.
6. **Alerting and scheduled reports (medium).** Alert rules on severity/vector/asset criticality, e-mail delivery, report schedules with the job and download-center pattern.
7. **VSS rule engine (large).** VSS schema import, a rule DSL with the operator set in 4.6, evaluation on the fleet ingest stream, VicOne-style "vendor vs custom" rule ownership.
8. **Entitlements and analyst role refinements (small-medium)**, then multi-tenancy only if we sell SaaS.
9. **AI assistant (medium)** over our own data, after the data model above exists.

---

## 8. What is still unknown, and how to close it

> Written 2026-12-14. The first two points were mostly closed on 2026-12-21; section 9.11 is the current list.

- [?] Rule schema, workbench/RCA, fleet anomaly, investigation report, API security, log analysis and de-cloak payloads. Their code lives in route chunks that were not loaded. Closing this needs a new capture that visits each module with the logged-in session, using REA's `capture_browser_scenario` with network capture.
- [?] The 38 locale JSON files hold every UI label and help text. They were fetched but not retained. A new capture with response bodies kept would recover them.
- [?] Server logic: risk-score formula, relevance model, correlation models, rule evaluation. These cannot be recovered from the browser; we design our own.
- [?] Whether the account used can open each route; permission enforcement on the server was not tested.

---

## 9. Update 2026-12-21: the data feed

Second capture of the same staging portal, from a logged-in session. We tried 24 screens and detail pages by navigation only; 17 opened and 7 were refused (section 9.11). No button was clicked and nothing was submitted.

Two sources this time:

- **Live traffic with response bodies**, so field lists below are what the server really returned.
- **The page chunks missed in December.** All of them and all 38 English label files were downloaded. We read closely the parts about data input, detection, rules and permissions.

Vehicle ids, account details and customer names are left out on purpose.

### 9.1 What changed since 2026-12-11

| Item | 2026-12-11 | 2026-12-21 |
|---|---|---|
| Frontend build | v1.33 | **Unchanged.** The main bundle is byte-identical (SHA-256 `a5e73127…baa9a7`); server file date 2026-12-10 |
| Risk score | 0, "No cybersecurity risk data is currently available" | **26** (low band), first non-zero point stamped 2026-12-19 16:00 UTC |
| Asset models on the dashboard | "No data to display" | 1 model with a risky vehicle |
| Assets seen in 30 days | not captured | 2 vehicles |
| OAT detections, last 7 days | not captured | 21, from 3 devices on 2 models |
| Compromised-event alerts, last 7 days | not captured | 5 |
| Anomaly rules fired, last 30 days | not captured | 4 |
| Clear-web incidents, 90 days | 79 | 74 (incidents only), 441 with news |

**Reading.** [O] The product code did not change. The tenant's data did: telemetry is now arriving and every downstream engine is producing output. [?] We cannot tell from the browser whether a server-side release also happened.

### 9.2 The feed, end to end [O unless tagged]

```
device or backend log
  -> SAE detection event   (log_type, eventType, productCode, detected_time, received_time)
  -> detection filter      (level + MITRE / WP.29 / Auto-ISAC / vendor tags)
  -> detection model       (several filters on one device -> one workbench alert)
  -> attack-chain graph    (vertices and edges, returned with the alert)
  -> daily risk score + AI summary

VSS telemetry
  -> CAE rule (when / assert) -> violation, grouped per rule, with DTC codes
```

Measured delays:

| Step | Delay |
|---|---|
| Event detected to event received, 21 events | 15 to 83 seconds |
| Last event received to alert created, 2 alerts opened | 19 and 22 seconds |
| Event to risk score | Next daily run or later. A 17 December event first moved the point stamped 19 December |

Sample size is small and this is staging, so treat the delays as an indication only.

### 9.3 Feed envelope

Values that actually arrived:

| Field | Values seen | Meaning |
|---|---|---|
| `log_type` | telemetry (12), dpi (6), wrs, can, ota (1 each) | Same enum as section 4.5. `qsev`, `securelog` and `ocpp` did not appear |
| `eventType` | `PRODUCT_EVENT_LOG`, `TELEMETRY_PROCESS`, `TELEMETRY_FILE` | Kind of source record behind a filter match |
| `productCode` | `sis` | Producing sensor. [I] VicOne's in-vehicle agent |
| `device_type` | `ecu`, an Ubuntu x86-64 host, or empty | [I] The Ubuntu host suggests a test bench or simulator, not a production vehicle |
| `tags` | `MITREV8.T…`, `WP29.ANNEX5.E…`, `ATM-T…`, `XSAE.VSOC…` | Framework ids travel as flat tags. The last one is the filter's own id |

What each kind of record carries, from `highlighted_objects`:

- **Process and file telemetry:** command line, file path and SHA-1 for the object, the process and its parent.
- **Network (DPI):** source and destination address and port, rule name, rule type, direction, extra info.
- **CAN:** detector name, reasons and CAN ids.

### 9.4 Correlation and the attack-chain graph

- [O] 74 detection models exist: 10 critical, 33 high, 16 medium, 15 low. Six have an "MDF" prefix and target location and cargo crime: jamming, GPS spoofing, rogue base station, covert tracker, confirmed targeting and a cargo-theft kill chain.
- [O] An alert (`wb/v1/workbench/alert/{id}`) returns `matched_rules[].matchedFilters[].matchedEvents[]`, an `impact_scope` of model, vehicle and device, and `matchedViolations[]`. The last field shows that CAE violations can join the same alert, though it was empty here.
- [O] `content` is a property graph in GraphSON form. Vertex labels seen: Vehicle, ECU, CommandLine, Path, Text. Edge labels seen: has, execute, move, unknown.
- [I] That format points to a Gremlin-compatible graph store or graph library behind the workbench.
- [O] Root-cause analysis comes in three types: `default`, `host` and `can`. The CAN view plots unseen ids and wrong message periods over time.

### 9.5 CAE rules: schema recovered

This closes the "rule JSON schema" gap in section 4.6.

```
rule = { name, description, asset_type: vehicle|charger, risk_level, enabled, experimental,
         created_by, wp29[], attack_vector_fields[], affected_component[], potential_attack,
         mitigation, original_log[],
         context: { scope?, when?, assert? } }

node = { op, field?, value?, value_from_field?, filters?: node[] }      (recursive)
```

- `scope` limits the models. `when` is the trigger. `assert` is the condition checked after the trigger.
- [I] A violation is raised when `when` is true and `assert` is false. Example: a rule named "high volume of failed UDS requests" asserts that the error count is **below** 10.
- `value_from_field` compares one signal with another. `*` works inside a field path.

| Operator family | Operators |
|---|---|
| Logic | and, or |
| Compare | eq, ne, lt, lte, gt, gte, in, nin |
| Change over time | ch, cht (to), chf (from), nch, ncht, nchf, and four "changed and not to/from" variants |
| Size of change | incr, decr, nincr, ndecr |
| Hex strings | hexlt, hexlte, hexgt, hexgte |
| Presence | exist, nexist |

- The rule builder limits operators by signal type (integer, number, string, boolean, array).
- 93 rules exist in this tenant. In the 25 we could read, range checks dominate. Several contain hundreds of numeric bands over many signals, which [I] look machine-generated from normal driving or charging data.
- **Test against history.** The builder runs a draft rule on stored telemetry (`telemetry/sweep`). It gives up after 40 seconds and shows at most 10,000 rows.

### 9.6 Signal model

- [O] `vss/jsonschema?format=flatten` lists **2,267 signals**: about 1,300 for vehicles and 956 for chargers.
- [O] Charger signals are OCPP messages flattened to dotted paths: 539 for OCPP 2.0.1 and 415 for OCPP 1.6. One rule engine therefore covers cars and chargers.
- [O] Some rules use vendor-private signals that are not in the published list, for example UDS failures, keyless state, and Wi-Fi or Bluetooth names.

### 9.7 Ways data gets in

| Path | Real or mock | Detail |
|---|---|---|
| Device and backend logs | **Real** | Sections 9.2 and 9.3. The ingest endpoint itself is not visible from the browser |
| Manual log upload | **Real**, one tenant only | `.gz` or `.tar.gz`, 1 MB. Ask for a signed URL, then upload straight to storage. The `x-amz-meta-` header points to S3-compatible storage. Records are then labelled `manual` or `automatic` |
| Rerun rules on old logs | **Real**, one tenant only | Choose a time range and re-check stored logs against current rules, as a background job |
| Turn logs into rules | **Real**, one tenant only | Select log rows and create one rule per row |
| xZETA vulnerability sync | **Real** | Endpoint and token, then a sync job |
| Investigation report upload | **Real** | PDF, 10 MB, up to 10 scopes and 50 vehicles per scope, same signed-URL pattern |
| SharePoint connector (TARA, design, BOM) | **Mock** | Fixed example address; "sync" is a 1.5 second timer |
| CSMS connector over Subversion (TARA, controls, assumptions) | **Mock** | Same |
| Model Profile document upload | **Mock** | Five progress steps on timers. Files are never sent; only their names are used |

"One tenant only" means the frontend shows the screen to a single named customer. We read its code but could not open it.

The three mocks are the roadmap signal: VicOne wants to feed the Cyber Defense Graph from TARA files, design documents and BOMs held in customer systems. None of it works yet in this build.

### 9.8 Risk score inputs

- [O] The score has 18 numbered factors. With no telemetry only factor 18 was non-zero. Once data arrived, factors 3 to 11 and 16 also became non-zero.
- [O] The daily AI summary cites detections, share of fleet and models affected, targeted component, and threat-intel alignment.
- [O] The detail page asks for statistics per engine: 1 returned OAT filters and 2 returned compromised events. [I] Engine 3 is CAE.
- [?] The factor names and weights are not in the frontend.

### 9.9 Corrections to earlier sections

- **Fleet anomaly detection (4.7)** is hard-coded sample data in this build, and only some tenants see it. It is separate from compromised events, which are real.
- **API Security (plan 10)** also returns hard-coded sample data.
- **Compromised events**, not fleet anomaly, are what the MODEL_MATCHING plan delivers.

### 9.10 What this means for vSOC

Our ingest contract already has idempotent event ids, append-only storage and a server-side received time. These are the gaps the feed exposes, in suggested order:

1. **Add source fields to security events.** We have only `source: onboard | backend`. Add log type, producing sensor and record type.
2. **Allow structured evidence.** Our `context` holds up to 20 short strings. Process, file, network and CAN evidence need typed fields.
3. **Report feed health.** Show events per source, the delay from detected to received, and last-seen per vehicle. xNexus holds both timestamps, but we saw no feed-health screen.
4. **Correlate events into alerts.** Several matches on one vehicle in a short window become one alert with a chain. Our Neo4j graph can hold it.
5. **Build the rule engine on `when` / `assert`.** Copy the shape in 9.5, plus the test-on-history and rerun-on-history functions.
6. **Import TARA and BOM documents for real.** xNexus only mocks this. We already store attack trees and SBOMs, so we can ship it first.

This updates the gap map in section 6, which is otherwise unchanged. Since then vSOC has also gained a small detection-rule catalogue (`config/detection-rules.json`) mapped to Auto-ISAC.

### 9.11 Still unknown

- The device-side ingest endpoint, protocol and authentication.
- Raw log content of an OAT event. It loads on a click, and we did not click.
- Seven screens this account may not open: detection-model management, chargers, vehicle software vulnerabilities, API security, third-party integration, model profile and log analysis. For these we have code and labels only.
- Dark-web, CVE and AI assistant traffic. This account has no plan for them.
- De-cloak. No page code for it was found.
