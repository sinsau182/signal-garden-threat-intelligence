# VicOne xNexus in one diagram

**Purpose.** Everything we concluded about xNexus, arranged so it can be drawn as a single architecture diagram. Section 2 is the diagram. Sections 3 to 5 are the source tables a designer draws from: every box, every arrow, every numbered flow. Section 6 says how to draw it.

**Basis.** xNexus portal build v1.33, read from its shipped web application on 2026-12-11 and 2026-12-14. **Section 9 adds the data feed seen live on 2026-12-21 and corrects some boxes and arrows below.** Details and evidence are in `TEARDOWN.md` and `ARCHITECTURE.md` next to this file.

**Confidence rule.** **Solid** lines and plain boxes were seen directly in the product's code or traffic. **Dashed** lines and boxes marked *(inferred)* are our reading of service names and release notes. Nothing behind the API gateway was observed directly.

---

## 1. The architecture in one paragraph

Vehicles, chargers and backend systems send security logs and signals into xNexus. Three detection engines turn them into events. The **in-vehicle rule engine (CAE)** checks vehicle signals against rules. The **network and OAT detector (SAE)** matches logs against a catalogue of filters, each pre-mapped to MITRE ATT&CK, UN R155 Annex 5 and the Auto-ISAC threat matrix. **Model matching** finds compromised vehicles across the fleet. A separate **threat-intelligence engine (FATS)** curates incidents, dark-web topics and CVEs. It scores their relevance to each customer and joins them to the customer's own detections. An **analytics layer** turns all of this into a fleet risk score, attack-vector statistics, framework heatmaps and AI-written summaries. A **backend-for-frontend (BFF)** serves a single web console through one gateway. It enforces plans and roles and runs alerts, reports, exports and audit logging. An AI assistant answers questions over the same data.

---

## 2. The diagram

```mermaid
flowchart LR
  %% ---------- 1. Sources ----------
  subgraph SRC["1 · Sources"]
    direction TB
    VEH["Vehicles & ECUs<br/>CAN, Ethernet DPI, QSEv audit,<br/>secure logs, GPS / BT / Wi-Fi / QNX"]
    CHG["Chargers<br/>OCPP logs"]
    CLD["Backend & OTA systems<br/>WRS, OTA, telemetry"]
    UPL["Manual log upload"]
    EXT["External intelligence<br/>clear web, dark web,<br/>NVD, JVN, Exploit-DB, ZDI, GitHub…"]
    XZ["VicOne xZETA<br/>SBOM & firmware CVEs"]
  end

  %% ---------- 2. Ingest ----------
  subgraph ING["2 · Ingest & signal model"]
    direction TB
    VIS["Telemetry service · vis<br/>VSS JSON schema, sweeps,<br/>violations"]
    CTX["Signal context · cae<br/>VSS context per signal"]
  end

  %% ---------- 3. Detection ----------
  subgraph DET["3 · Detection engines"]
    direction TB
    CAE["CAE in-vehicle rule engine<br/>VicOne + custom rules,<br/>wildcards, operators"]
    SAE["SAE network / OAT detector<br/>filter catalogue →<br/>MITRE · WP.29 · Auto-ISAC"]
    MM["Model matching<br/>fleet anomaly,<br/>compromised events"]
    COR["Correlation models<br/>multi-step events"]
    XDS[("Detection store · xds<br/>violations, events, raw data")]
    WB["Workbench · wb<br/>alerts, root-cause analysis"]
  end

  %% ---------- 4. Intelligence ----------
  subgraph TI["4 · Threat intelligence · fats"]
    direction TB
    INC["Clear-web incidents & news"]
    DW["Dark-web topics"]
    CVE["CVE feed"]
    REL["Relevance scoring<br/>(LLM vs environment profile)"]
    JOIN["Fleet-impact join<br/>incident ↔ own detections,<br/>xNexus score"]
  end

  %% ---------- 5. Analytics ----------
  subgraph AN["5 · Analytics"]
    direction TB
    RISK["Fleet risk score<br/>0–100, factors, timeline"]
    AV["Attack-vector stats<br/>5 groups · 56 vectors"]
    HM["Framework heatmaps<br/>WP.29 Annex 5 · Auto-ISAC ATM"]
    AIC["AI content<br/>risk summary, recommendations"]
    CDG["Cyber Defense Graph (demo)<br/>TARA → control → rule → alert"]
  end

  %% ---------- 6. Platform ----------
  subgraph PL["6 · Platform services"]
    direction TB
    GW{{"Gateway<br/>/internal/uic/{service}/api/vN<br/>uic-token header"}}
    BFF["BFF · bff<br/>session, plans × roles,<br/>assets, criticality, profiles"]
    OPS["Operations<br/>alerts (e-mail), reports & schedules,<br/>jobs, download center, audit log"]
    IDP["Identity · idp<br/>login, SSO, API tokens"]
    BOT["AI assistant · vbb<br/>SSE chat, file upload"]
  end

  %% ---------- 7. Users ----------
  subgraph UI["7 · Console & outputs"]
    direction TB
    SPA["Web console<br/>Dashboard · Threat Intel · Detection ·<br/>Assets · Rules · Investigation ·<br/>Reports · Admin"]
    OUT["Outputs<br/>e-mail alerts, PDF / XLSX reports,<br/>exports, Open API"]
  end

  %% ---------- Edges: observed ----------
  VEH --> VIS
  CHG --> VIS
  CLD --> VIS
  UPL --> XDS
  VIS --> CTX
  CTX --> CAE
  CAE --> XDS
  SAE --> XDS
  XDS --> WB
  EXT --> INC & DW & CVE
  XZ --> CVE
  INC & DW & CVE --> REL
  XDS --> JOIN
  INC --> JOIN
  XDS --> AV & HM
  JOIN --> AV & HM
  RISK --> SPA
  AV --> SPA
  HM --> SPA
  AIC --> SPA
  CDG --> SPA
  SPA <--> GW
  GW --> BFF & IDP & BOT
  GW --> VIS & CTX & XDS & WB
  GW --> INC & DW & CVE
  BFF --> OPS
  OPS --> OUT

  %% ---------- Edges: inferred ----------
  VEH -.-> SAE
  CLD -.-> SAE
  CHG -.-> SAE
  XDS -.-> MM
  XDS -.-> COR
  COR -.-> XDS
  MM -.-> XDS
  XDS -.-> RISK
  JOIN -.-> RISK
  BFF -.-> RISK
  XDS -.-> AIC
  REL -.-> AIC
  XDS -.-> CDG
  BOT -.-> BFF
```

Mermaid draws this left to right as seven columns. For a slide, redraw it by hand from the tables below. Mermaid's automatic layout is a draft, not the final picture.

---

## 3. Boxes

31 boxes in seven layers. "Evidence" says how we know the box exists.

| Id   | Box                            | Layer       | What it does                                                                                                                 | Evidence                                                                                          |
| ---- | ------------------------------ | ----------- | ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| VEH  | Vehicles & ECUs                | 1 Sources   | Send IDS logs: CAN, Ethernet DPI (xCarbon), AUTOSAR QSEv audit events, secure logs, GPS, Bluetooth, Wi-Fi, QNX policy events | Observed: log-type list and release notes                                                         |
| CHG  | Chargers                       | 1 Sources   | Send OCPP logs; appear as a second asset type                                                                                | Observed                                                                                          |
| CLD  | Backend & OTA systems          | 1 Sources   | Send WRS, OTA and telemetry logs                                                                                             | Observed: log-type list                                                                           |
| UPL  | Manual log upload              | 1 Sources   | Analysts upload logs by hand                                                                                                 | Observed: endpoint                                                                                |
| EXT  | External intelligence          | 1 Sources   | Curated news and incidents, dark-web research, 11 CVE sources                                                                | Observed: source list                                                                             |
| XZ   | xZETA                          | 1 Sources   | VicOne's SBOM and firmware vulnerability product, synced in                                                                  | Observed: release notes, integration page                                                         |
| VIS  | Telemetry service (`vis`)    | 2 Ingest    | Holds the VSS signal schema, runs fleet sweeps, lists signal violations                                                      | Observed: endpoints                                                                               |
| CTX  | Signal context (`cae`)       | 2 Ingest    | Returns context for a VSS signal, one or in batch                                                                            | Observed: endpoints                                                                               |
| CAE  | In-vehicle rule engine         | 3 Detection | Evaluates VicOne and customer rules over VSS signals; wildcards, full operator set, bulk edit                                | Plan and rule UI observed; that it runs inside the `cae` service is inferred from release notes |
| SAE  | Network / OAT detector         | 3 Detection | Matches logs against filters; each filter carries MITRE, WP.29 and Auto-ISAC ids                                             | Observed: event schema                                                                            |
| MM   | Model matching                 | 3 Detection | Finds compromised vehicles and fleet anomalies with detection models                                                         | Plan and pages observed; mechanism inferred                                                       |
| COR  | Correlation models             | 3 Detection | Joins related events, for example remote code execution followed by CAN injection                                            | Observed: v1.33 release notes                                                                     |
| XDS  | Detection store (`xds`)      | 3 Detection | Stores violations and events; search, rule aggregation, raw-data download                                                    | Observed: endpoints                                                                               |
| WB   | Workbench (`wb`)             | 3 Detection | Alert queue, detection models, root-cause analysis                                                                           | Observed: endpoints                                                                               |
| INC  | Clear-web incidents            | 4 Intel     | Curated incidents (kept forever) and news (180 days), with attack steps, CVSS-like scoring and suggested plans               | Observed: schema                                                                                  |
| DW   | Dark-web topics                | 4 Intel     | Topics with severity, vendor, keywords, mitigation                                                                           | Observed: schema                                                                                  |
| CVE  | CVE feed                       | 4 Intel     | CVEs with CVSS, affected products, exploits, solutions                                                                       | Observed: schema                                                                                  |
| REL  | Relevance scoring              | 4 Intel     | Rates each item against the customer's environment profile, using an LLM for CVEs                                            | Observed: fields and release notes                                                                |
| JOIN | Fleet-impact join              | 4 Intel     | Attaches to each incident the customer's matching rules, filters and models, and how many vehicles they fired on             | Observed: `relation.xNexus` fields                                                              |
| RISK | Fleet risk score               | 5 Analytics | Daily 0–100 score with named factors; bands at 50 and 80                                                                    | Observed: schema and bands; formula unknown                                                       |
| AV   | Attack-vector stats            | 5 Analytics | Counts and monthly trends per attack-vector group and vector                                                                 | Observed                                                                                          |
| HM   | Framework heatmaps             | 5 Analytics | WP.29 Annex 5 and Auto-ISAC ATM grids filled with detection or incident counts                                               | Observed                                                                                          |
| AIC  | AI content                     | 5 Analytics | Pre-generated risk summary, mitigations and recommendations per asset type                                                   | Observed: content types                                                                           |
| CDG  | Cyber Defense Graph            | 5 Analytics | Links TARA scenarios to controls, rules and alerts; coverage KPIs and gaps; demo data only                                   | Observed: demo chunk                                                                              |
| GW   | Gateway                        | 6 Platform  | One origin; path `/internal/uic/{service}/api/vN`; token in `uic-token` header                                           | Observed                                                                                          |
| BFF  | Backend-for-frontend (`bff`) | 6 Platform  | Session and permissions, accounts, assets, criticality, environment profiles, comments, integrations                         | Observed                                                                                          |
| OPS  | Operations                     | 6 Platform  | E-mail alerts, reports and schedules, background jobs, download center, audit log                                            | Observed: endpoints under `bff`                                                                 |
| IDP  | Identity (`idp`)             | 6 Platform  | Password login, SSO redirect, API tokens for integrations                                                                    | Observed                                                                                          |
| BOT  | AI assistant (`vbb`)         | 6 Platform  | Streaming chat with file upload and feedback                                                                                 | Observed                                                                                          |
| SPA  | Web console                    | 7 Users     | One React app; modules gated by plan and role                                                                                | Observed                                                                                          |
| OUT  | Outputs                        | 7 Users     | E-mail alerts, scheduled reports, exports, Open API                                                                          | Observed                                                                                          |

---

## 4. Arrows

| From                   | To           | Label                              | Line             |
| ---------------------- | ------------ | ---------------------------------- | ---------------- |
| VEH, CHG, CLD          | VIS          | logs and signals                   | solid            |
| VEH, CHG, CLD          | SAE          | logs                               | dashed           |
| UPL                    | XDS          | uploaded logs                      | solid            |
| VIS                    | CTX          | signal schema                      | solid            |
| CTX                    | CAE          | signal context                     | solid            |
| CAE, SAE               | XDS          | violations, events                 | solid            |
| XDS                    | MM, COR      | events                             | dashed           |
| MM, COR                | XDS          | compromised and correlated events  | dashed           |
| XDS                    | WB           | alerts                             | solid            |
| EXT                    | INC, DW, CVE | feeds                              | solid            |
| XZ                     | CVE          | firmware CVEs                      | solid            |
| INC, DW, CVE           | REL          | items to score                     | solid            |
| XDS, INC               | JOIN         | detections per incident            | solid            |
| XDS, JOIN              | AV, HM       | counts per vector and framework id | solid            |
| XDS, JOIN, BFF         | RISK         | factors and criticality            | dashed           |
| XDS, REL               | AIC          | inputs to summaries                | dashed           |
| XDS                    | CDG          | alerts as run-time evidence        | dashed           |
| RISK, AV, HM, AIC, CDG | SPA          | dashboard widgets                  | solid            |
| SPA                    | GW           | all requests, `uic-token`        | solid, both ways |
| GW                     | each service | path routing                       | solid            |
| BFF                    | OPS          | jobs, alerts, reports              | solid            |
| OPS                    | OUT          | delivery                           | solid            |
| BOT                    | BFF          | data for answers                   | dashed           |

---

## 5. Numbered flows

Put these numbers on the diagram as small circles on the arrows.

1. **Vehicle event to analyst.** VEH → VIS → CTX → CAE → XDS → WB → SPA. A rule fires on a vehicle signal, is stored, and appears in the workbench and on the dashboard.
2. **Network event to framework heatmap.** VEH → SAE → XDS → HM → SPA. A filter match already carries MITRE, WP.29 and Auto-ISAC ids, so the heatmap is a count, not a mapping step.
3. **Outside incident to "does this hit us?".** EXT → INC → JOIN (with XDS) → SPA. Each incident shows how many of the customer's vehicles triggered related rules.
4. **CVE to relevance.** XZ or EXT → CVE → REL → SPA. An LLM rates each CVE against the customer's vehicles and environment profile.
5. **Fleet risk score.** XDS + JOIN + criticality → RISK → SPA. A daily score with named factors.
6. **Every request.** SPA → GW (with `uic-token`) → service. Plans and roles from the session decide what the console shows.
7. **Delivery.** BFF → OPS → OUT. Alert e-mails, scheduled reports and exports run as background jobs.

---

## 6. How to draw it

- **Layout.** Seven columns left to right: Sources, Ingest, Detection, Intelligence, Analytics, Platform, Console. Put Intelligence under Detection if the slide is too wide; both feed Analytics.
- **Colour per layer.** One colour per column. Use a neutral colour for the gateway. Use a muted outline for the inferred boxes CAE engine, model matching and correlation.
- **Lines.** Solid for observed, dashed for inferred. Label only the flows from section 5; leave the rest unlabelled.
- **Cross-cutting band.** Under the whole diagram, draw one thin band labelled "Shared vocabularies: attack vectors (5 groups, 56 vectors) · severity, relevance, impact scales · MITRE ATT&CK · UN R155 Annex 5 · Auto-ISAC ATM · COVESA VSS".
- **Second band.** Above the Console column, draw a band labelled "Entitlements: 12 subscription plans × 4 roles × rule owner (VicOne or customer)".
- **Size.** 31 boxes is the full version. For an executive version, merge layer 1 into two boxes ("Vehicles, chargers, backends" and "Threat intel sources"), fold layer 2 into Detection, and merge the three intel feeds into one box. That leaves 23 boxes.
- **Do not draw.** Databases, queues, cloud provider or deployment details. None of these were observed.

---

## 7. What the diagram must not claim

- Server internals: storage, queues, scaling, cloud provider. Not visible from the browser.
- The risk-score formula, the relevance model and how rules are evaluated. Only their inputs and outputs are known.
- That each box is a separate microservice. The path segments suggest it; the gateway could also route several of them to one process.
- Payloads for rule management, workbench, fleet anomaly, investigation reports, API security, log analysis and de-cloak. Those screens were not opened during capture.

---

## 8. Our vSOC against the same seven layers

| Layer          | xNexus                                                           | vSOC today (2026-12-14)                                                                     |
| -------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| 1 Sources      | Vehicles, chargers, backends, intel, xZETA                       | Fleet ingest API (vehicle state, IDS events); open intel feeds; SBOM upload                 |
| 2 Ingest       | VSS signal schema and context                                    | Topology-based placement of events (ECU, network, interface); no VSS model                  |
| 3 Detection    | CAE rules, SAE filters, model matching, correlation              | Events arrive already detected; no rule engine yet                                          |
| 4 Intelligence | Curated incidents, dark web, CVEs, relevance, fleet join         | KEV, EPSS, NVD, OSV, ATT&CK, CSAF and others; priority rules; affected-products lookup      |
| 5 Analytics    | Risk score, attack vectors, heatmaps, AI content, coverage graph | Attack-vector taxonomy (added 2026-12-14), attack trees and paths, Neo4j relationship graph |
| 6 Platform     | BFF, alerts, reports, jobs, audit, SSO, AI chat                  | Keycloak SSO with MFA, audit log, reports and exports, API keys                             |
| 7 Console      | One console, plan-gated                                          | One console, role-gated                                                                     |

---

## 9. Update 2026-12-21: the data feed in detail

Live telemetry is now flowing in the staging tenant, so this path is observed instead of inferred. Evidence and field lists are in `TEARDOWN.md` section 9. The console build itself is unchanged.

```mermaid
flowchart LR
  subgraph IN["Inputs"]
    direction TB
    AG["In-vehicle sensor · sis<br/>process, file, network, CAN"]
    BE["Backend logs<br/>OTA, WRS"]
    SIG["VSS and OCPP signals"]
    MAN["Manual upload<br/>.gz, 1 MB, signed URL"]
    DOC["TARA, design, BOM<br/>SharePoint / CSMS / upload<br/>(mock only)"]
  end

  subgraph DE["Detection"]
    direction TB
    FIL["SAE filters<br/>tags: MITRE, WP.29, ATM"]
    RUL["CAE rules<br/>when / assert<br/>2,267 signals"]
    MOD["74 detection models<br/>many matches → one alert"]
  end

  subgraph RES["Results"]
    direction TB
    OAT["OAT events<br/>detected + received time"]
    VIO["Violations<br/>grouped per rule, DTC codes"]
    ALR["Workbench alert<br/>+ attack-chain graph"]
    RSK["Daily risk score<br/>18 factors + AI summary"]
    CDG["Cyber Defense Graph<br/>(demo data)"]
  end

  AG -->|15–83 s| FIL
  BE --> FIL
  SIG --> RUL
  MAN --> RUL
  FIL --> OAT
  FIL --> MOD
  RUL --> VIO
  RUL -.-> MOD
  MOD -->|about 20 s| ALR
  OAT --> RSK
  ALR --> RSK
  VIO -.-> RSK
  DOC -.-> CDG
```

### Changes to the tables above

| Where | Change |
|---|---|
| Box MM, Model matching | Now **observed**: 74 models, and alerts with matched filters and events. Draw it with a plain outline |
| Box COR, Correlation models | Same mechanism as MM. The v1.33 correlation is one of the 74 models. **Merge COR into MM** |
| Box WB, Workbench | Returns an attack-chain graph with each alert |
| Box CTX, Signal context | This is the CAE rule store (`context` = a rule), not signal metadata. **Merge CTX into CAE** |
| Box CDG | Its planned inputs (SharePoint, CSMS, document upload) are mock screens |
| Arrows VEH and CLD → SAE | Solid. Events of these log types were received |
| Arrow CHG → SAE | Stays dashed. No charger log was seen |
| Arrow UPL → XDS | Upload goes to object storage by signed URL first, then rules are run |
| Arrow XDS → RISK | Solid. The score moved from 0 to 26 after detections arrived |
| Section 6, "Do not draw" | Object storage may now be drawn, marked *(inferred)*. A graph store may be drawn beside WB, also *(inferred)* |

With both merges the full diagram has 29 boxes.
