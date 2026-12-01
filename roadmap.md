# vSOC roadmap

- [x] Phase 0 design system + app shell (auth pending)
- [x] Phase 1 Threat Intel: live CISA KEV + EPSS, OSV lookup, actors, ATT&CK heatmap, graph, sources catalog
- [x] Phase 2–9 first working screens (products, vulns + risk score, home, PSIRT, supply chain, compliance, reports, integrations, settings) on seed data
- [ ] Accounts, roles, saved data in Lovable Cloud — waiting on user go-ahead + profile question
- [x] Sign-in moved to Keycloak (OIDC, PKCE, MFA, design doc 9.1); database locked to server-only access
- [x] Security hardening: invite-only signup, server-only audit log, auth on all intel functions, Rust API auth + CORS allowlist, CI
- [x] Master threat feed registry (`config/threat-feeds.json`) with admin on/off switches, honoured by feed status, ingestion, Settings › Feed health and the Rust API
- [x] Scheduled ingestion of KEV, NVD and EPSS into the database; finding scores and CVE catalog read from it
- [ ] More ingestion adapters (ATT&CK STIX, abuse.ch, CISA ICS); OSV matching needs SBOMs
- [ ] Keyed feeds (NVD key, OTX, GreyNoise, GitHub, VirusTotal, Shodan) — waiting on API keys
- [ ] SBOM upload + parsing (CycloneDX/SPDX) and live matching
- [x] Very detailed proposal document
- [x] Plan: add Stack, Actors, User flows, Data flow, Sequence sections
