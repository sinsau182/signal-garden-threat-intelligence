/**
 * Requirement catalog for every standard the vSOC reports against. Titles are short
 * paraphrases with the clause reference, not the normative text: ISO/SAE 21434 and
 * IEC 62443 are copyrighted, so check wording against the licensed copies.
 *
 * `status` is the default assessment of how far THIS TOOL covers the requirement:
 *   met           the tool implements it or produces the evidence today
 *   open          relevant to the tool and planned in tool development
 *   not-met       relevant to the tool, not covered and not yet planned
 *   not-relevant  outside the tool's scope (a product design property or a pure org process)
 * Compliance officers override any default in the app (stored in `compliance_assessments`)
 * or by Excel import; the catalog itself only changes with the code.
 */

export const STANDARDS = [
  { id: "cra", name: "EU Cyber Resilience Act", short: "EU CRA", ref: "Regulation (EU) 2024/2847" },
  { id: "r155", name: "UNECE R155 (CSMS)", short: "R155", ref: "UN Regulation No. 155" },
  { id: "r156", name: "UNECE R156 (SUMS)", short: "R156", ref: "UN Regulation No. 156" },
  { id: "iso21434", name: "ISO/SAE 21434", short: "ISO 21434", ref: "ISO/SAE 21434:2021" },
  { id: "iec62443", name: "IEC 62443-4-1", short: "62443-4-1", ref: "IEC 62443-4-1:2018" },
  { id: "tr03183", name: "BSI TR-03183-2 (SBOM)", short: "TR-03183-2", ref: "BSI TR-03183-2 v2.0" },
  { id: "ntia", name: "NTIA SBOM minimum elements", short: "NTIA", ref: "NTIA, July 2021" },
] as const;

export type StandardId = (typeof STANDARDS)[number]["id"];

export const STATUSES = ["met", "not-met", "open", "not-relevant"] as const;
export type ReqStatus = (typeof STATUSES)[number];

export const STATUS_LABEL: Record<ReqStatus, string> = {
  met: "Met",
  "not-met": "Not met",
  open: "Open (in development)",
  "not-relevant": "Not relevant",
};

/** Pages that hold the evidence for a requirement. */
export type EvidencePage =
  | "/threat-intel"
  | "/vulnerabilities"
  | "/products"
  | "/vehicle-logs"
  | "/attack-trees"
  | "/psirt"
  | "/supply-chain"
  | "/reports"
  | "/compliance"
  | "/settings";

export type Requirement = {
  /** Stable id, e.g. `cra-I-2-1`. Used as the key for assessments and Excel round-trips. */
  id: string;
  standard: StandardId;
  /** Clause, annex item or practice id as the standard numbers it. */
  ref: string;
  title: string;
  status: ReqStatus;
  /** Concerns the SBOM: creating, checking, keeping or sharing it. */
  sbom: boolean;
  evidence: EvidencePage | null;
  /** Why the default status was chosen. */
  rationale: string;
};

type Row = [
  ref: string,
  title: string,
  status: ReqStatus,
  evidence: EvidencePage | null,
  rationale: string,
  sbom?: "sbom",
];

const slug = (s: string) =>
  s
    .replace(/[()]/g, "-")
    .replace(/[^A-Za-z0-9.-]+/g, "-")
    .replace(/\.+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");

const build = (standard: StandardId, rows: Row[]): Requirement[] =>
  rows.map(([ref, title, status, evidence, rationale, sbom]) => ({
    id: `${standard}-${slug(ref)}`,
    standard,
    ref,
    title,
    status,
    sbom: sbom === "sbom",
    evidence,
    rationale,
  }));

const PRODUCT = "Product design property; the vSOC does not implement it in the product.";
const ORG = "Organisational process outside the tool.";
const OTA = "Update delivery is handled by the OTA backend, not the vSOC.";

// ---------------------------------------------------------------- EU CRA

const cra = build("cra", [
  // Annex I Part I: cybersecurity properties of products
  [
    "Annex I.I(1)",
    "Design, develop and produce with a cybersecurity level appropriate to the risks",
    "open",
    "/attack-trees",
    "Attack trees capture risks; full TARA workflow is in development.",
  ],
  [
    "Annex I.I(2)(a)",
    "Placed on the market without known exploitable vulnerabilities",
    "met",
    "/vulnerabilities",
    "SBOM matching against OSV/NVD with KEV and EPSS flags shows known exploitable vulnerabilities per release.",
    "sbom",
  ],
  [
    "Annex I.I(2)(b)",
    "Secure-by-default configuration, including the possibility to reset",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "Annex I.I(2)(c)",
    "Vulnerabilities can be addressed through security updates, automatic by default",
    "not-relevant",
    null,
    OTA,
  ],
  [
    "Annex I.I(2)(d)",
    "Protection from unauthorised access (authentication, identity and access management)",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "Annex I.I(2)(e)",
    "Confidentiality of stored, transmitted or processed data (encryption)",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "Annex I.I(2)(f)",
    "Integrity of data, commands, programs and configuration",
    "not-relevant",
    null,
    PRODUCT,
  ],
  ["Annex I.I(2)(g)", "Data minimisation", "not-relevant", null, PRODUCT],
  [
    "Annex I.I(2)(h)",
    "Availability of essential functions, resilience against denial of service",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "Annex I.I(2)(i)",
    "Minimise negative impact on the availability of other devices or networks",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "Annex I.I(2)(j)",
    "Limit attack surfaces, including external interfaces",
    "open",
    "/attack-trees",
    "Attack trees model entry points; interface inventory is planned.",
  ],
  [
    "Annex I.I(2)(k)",
    "Reduce the impact of an incident through exploitation mitigation",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "Annex I.I(2)(l)",
    "Record and monitor relevant internal activity (security logging), with opt-out",
    "open",
    "/vehicle-logs",
    "Vehicle logs & IDS page is a placeholder; ingestion is in development.",
  ],
  [
    "Annex I.I(2)(m)",
    "Users can securely and easily remove all data and settings",
    "not-relevant",
    null,
    PRODUCT,
  ],
  // Annex I Part II: vulnerability handling
  [
    "Annex I.II(1)",
    "Identify and document vulnerabilities and components, including a machine-readable SBOM",
    "met",
    "/products",
    "SBOMs are filed per firmware release (CycloneDX, SPDX, spreadsheets), quality-checked and matched.",
    "sbom",
  ],
  [
    "Annex I.II(2)",
    "Address and remediate vulnerabilities without delay, including security updates",
    "open",
    "/vulnerabilities",
    "Findings carry status and SLA; full treatment workflow (assign, mitigate, accept) is in development.",
    "sbom",
  ],
  [
    "Annex I.II(3)",
    "Apply effective and regular tests and reviews of product security",
    "not-met",
    null,
    "Test results are not yet tracked in the tool.",
  ],
  [
    "Annex I.II(4)",
    "Share and publicly disclose information about fixed vulnerabilities",
    "open",
    "/reports",
    "CSAF 2.0 and CycloneDX VEX exports exist; publication to a trust portal is planned.",
    "sbom",
  ],
  [
    "Annex I.II(5)",
    "Put in place and enforce a coordinated vulnerability disclosure policy",
    "open",
    "/psirt",
    "PSIRT case handling is in development.",
  ],
  [
    "Annex I.II(6)",
    "Facilitate sharing of information about potential vulnerabilities (contact address)",
    "not-met",
    "/psirt",
    "No intake channel for external reporters yet.",
  ],
  ["Annex I.II(7)", "Mechanisms to securely distribute updates", "not-relevant", null, OTA],
  [
    "Annex I.II(8)",
    "Disseminate security updates without delay and free of charge, with advisories",
    "not-relevant",
    null,
    OTA,
  ],
  // Obligations of manufacturers
  [
    "Art. 13(2)",
    "Carry out and document a cybersecurity risk assessment",
    "open",
    "/attack-trees",
    "Attack trees with ISO/SAE 21434 feasibility ratings; impact rating and risk values are planned.",
  ],
  [
    "Art. 13(3)",
    "Keep the risk assessment up to date during the support period",
    "open",
    "/attack-trees",
    "Trees are versioned in Neo4j; re-assessment triggers from new intel are planned.",
  ],
  [
    "Art. 13(5)",
    "Exercise due diligence when integrating third-party components",
    "met",
    "/products",
    "Supplier SBOMs are checked against NTIA minimum elements and matched for vulnerabilities.",
    "sbom",
  ],
  [
    "Art. 13(6)",
    "Report vulnerabilities found in integrated components to their maintainers",
    "open",
    "/psirt",
    "Outbound reporting is planned with the PSIRT workflow.",
    "sbom",
  ],
  [
    "Art. 13(8)",
    "Determine the support period and handle vulnerabilities throughout it",
    "not-met",
    "/products",
    "Support period per product is not recorded yet.",
  ],
  [
    "Annex VII(8)",
    "Make the SBOM available to market surveillance authorities on reasoned request",
    "met",
    "/products",
    "Received SBOMs are archived unchanged and exportable per release.",
    "sbom",
  ],
  // Reporting obligations
  [
    "Art. 14(1)",
    "Notify actively exploited vulnerabilities to the CSIRT and ENISA",
    "open",
    "/threat-intel",
    "KEV, EUVD exploited and VulnCheck KEV flag exploitation; the notification workflow is planned.",
  ],
  [
    "Art. 14(2)(a)",
    "Early warning on an actively exploited vulnerability within 24 hours",
    "open",
    "/psirt",
    "24h clock from KEV/EUVD detection is planned in PSIRT.",
  ],
  [
    "Art. 14(2)(b)",
    "Vulnerability notification within 72 hours",
    "open",
    "/psirt",
    "Planned in PSIRT.",
  ],
  [
    "Art. 14(2)(c)",
    "Final report within 14 days after a corrective measure is available",
    "open",
    "/reports",
    "Report generation exists; the Art. 14 template is planned.",
  ],
  [
    "Art. 14(3)",
    "Notify severe incidents having an impact on product security",
    "open",
    "/vehicle-logs",
    "Depends on vehicle log and IDS ingestion.",
  ],
  [
    "Art. 14(8)",
    "Inform impacted users about the vulnerability or incident and mitigations",
    "not-met",
    null,
    "No customer communication channel in the tool.",
  ],
  // Documentation
  [
    "Annex II",
    "Information and instructions to the user (contact point, support period, SBOM location)",
    "not-met",
    null,
    "User documentation is produced outside the tool.",
    "sbom",
  ],
  [
    "Annex VII(1)",
    "Technical documentation: general description of the product",
    "not-relevant",
    null,
    ORG,
  ],
  [
    "Annex VII(2)(b)",
    "Technical documentation: vulnerability handling processes, including the SBOM",
    "met",
    "/reports",
    "Findings register, SBOM inventory and VEX exports form this evidence.",
    "sbom",
  ],
  [
    "Annex VII(3)",
    "Technical documentation: cybersecurity risk assessment",
    "open",
    "/attack-trees",
    "Attack tree export feeds the risk assessment; full TARA report is planned.",
  ],
  [
    "Annex VII(6)",
    "Technical documentation: reports of tests carried out",
    "not-met",
    null,
    "Test reports are not tracked yet.",
  ],
]);

// ---------------------------------------------------------------- UNECE R155

const r155 = build("r155", [
  [
    "7.2.2.2(a)",
    "CSMS: processes used within the organisation to manage cybersecurity",
    "not-relevant",
    null,
    ORG,
  ],
  [
    "7.2.2.2(b)",
    "CSMS: identify risks to vehicle types, including the threats in Annex 5",
    "open",
    "/attack-trees",
    "Attack trees use Annex 5 threat categories; asset inventory is planned.",
  ],
  [
    "7.2.2.2(c)",
    "CSMS: assess, categorise and treat identified risks",
    "open",
    "/attack-trees",
    "Feasibility is rated per path; impact and treatment decisions are planned.",
  ],
  [
    "7.2.2.2(d)",
    "CSMS: verify that identified risks are appropriately managed",
    "open",
    "/attack-trees",
    "Planned with risk treatment tracking.",
  ],
  [
    "7.2.2.2(e)",
    "CSMS: test the cybersecurity of a vehicle type",
    "not-relevant",
    null,
    "Vehicle testing is outside the tool.",
  ],
  [
    "7.2.2.2(f)",
    "CSMS: keep the risk assessment current",
    "open",
    "/attack-trees",
    "Re-assessment on new intel is planned.",
  ],
  [
    "7.2.2.2(g)",
    "CSMS: monitor for, detect and respond to cyber-attacks, threats and vulnerabilities",
    "met",
    "/threat-intel",
    "Threat feeds (KEV, NVD, EUVD, CSAF, CERTs, ATT&CK ICS, IOCs) are ingested and matched to SBOMs.",
    "sbom",
  ],
  [
    "7.2.2.2(h)",
    "CSMS: provide data to support analysis of attempted or successful attacks",
    "open",
    "/vehicle-logs",
    "Vehicle logs & IDS ingestion is in development.",
  ],
  [
    "7.2.2.3",
    "Respond to threats and vulnerabilities within a reasonable timeframe",
    "open",
    "/vulnerabilities",
    "Findings carry an SLA; escalation workflow is planned.",
  ],
  [
    "7.2.2.4(a)",
    "Monitoring includes vehicles after first registration",
    "open",
    "/vehicle-logs",
    "Fleet telemetry ingestion is planned.",
  ],
  [
    "7.2.2.4(b)",
    "Analyse and detect threats, vulnerabilities and attacks from vehicle data and logs",
    "open",
    "/vehicle-logs",
    "IDS event analysis is planned.",
  ],
  [
    "7.2.2.5",
    "Manage dependencies with suppliers and service providers",
    "met",
    "/products",
    "Supplier SBOMs are received, checked and matched per release.",
    "sbom",
  ],
  [
    "7.3.1",
    "Vehicle type: valid CSMS certificate of compliance",
    "not-relevant",
    null,
    "Type approval matter.",
  ],
  [
    "7.3.2",
    "Vehicle type: identify and manage supplier-related risks",
    "met",
    "/supply-chain",
    "Supply chain and SBOM views show supplier component risk.",
    "sbom",
  ],
  [
    "7.3.3",
    "Vehicle type: identify critical elements and perform an exhaustive risk assessment",
    "open",
    "/attack-trees",
    "Attack trees per product; critical element tagging is planned.",
  ],
  [
    "7.3.4",
    "Vehicle type: protect against identified risks with proportionate mitigations",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "7.3.5",
    "Vehicle type: secure dedicated environments for aftermarket software and services",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "7.3.6",
    "Vehicle type: test to verify the effectiveness of security measures",
    "not-relevant",
    null,
    "Vehicle testing is outside the tool.",
  ],
  [
    "7.3.7",
    "Vehicle type: detect and prevent attacks, support monitoring and data forensics",
    "open",
    "/vehicle-logs",
    "Placeholder page; IDS ingestion is in development.",
  ],
  [
    "7.3.8",
    "Vehicle type: cryptographic modules consistent with consensus standards",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "Annex 5 A.4.3.1",
    "Threats regarding back-end servers are considered",
    "open",
    "/attack-trees",
    "Available as a threat category in attack trees.",
  ],
  [
    "Annex 5 A.4.3.2",
    "Threats to vehicles regarding communication channels are considered",
    "open",
    "/attack-trees",
    "Available as a threat category in attack trees.",
  ],
  [
    "Annex 5 A.4.3.3",
    "Threats to vehicles regarding update procedures are considered",
    "open",
    "/attack-trees",
    "Available as a threat category in attack trees.",
  ],
  [
    "Annex 5 A.4.3.4",
    "Threats regarding unintended human actions are considered",
    "open",
    "/attack-trees",
    "Available as a threat category in attack trees.",
  ],
  [
    "Annex 5 A.4.3.5",
    "Threats regarding external connectivity and connections are considered",
    "open",
    "/attack-trees",
    "Available as a threat category in attack trees.",
  ],
  [
    "Annex 5 A.4.3.6",
    "Threats to vehicle data and code are considered",
    "open",
    "/attack-trees",
    "Available as a threat category in attack trees.",
  ],
  [
    "Annex 5 A.4.3.7",
    "Potential vulnerabilities that could be exploited are considered",
    "met",
    "/vulnerabilities",
    "Known component vulnerabilities come from SBOM matching and attach to attack tree leaves.",
    "sbom",
  ],
]);

// ---------------------------------------------------------------- UNECE R156

const r156 = build("r156", [
  [
    "7.1.1.1",
    "SUMS: uniquely identify RXSWIN and software versions",
    "not-relevant",
    null,
    "RXSWIN management lives in the type approval and OTA systems.",
  ],
  [
    "7.1.1.2",
    "SUMS: document hardware and software versions relevant to the vehicle type",
    "met",
    "/products",
    "Each firmware release has its own SBOM with component versions.",
    "sbom",
  ],
  [
    "7.1.1.3",
    "SUMS: identify interdependencies of the updated system with other systems",
    "met",
    "/products",
    "SBOM dependency relationships are recorded and diffed between releases.",
    "sbom",
  ],
  [
    "7.1.1.4",
    "SUMS: identify target vehicles for a software update",
    "open",
    "/vulnerabilities",
    "Affected-product lookup finds releases with a vulnerable component; VIN mapping is planned.",
    "sbom",
  ],
  [
    "7.1.1.5",
    "SUMS: confirm compatibility of an update with the target configuration",
    "not-relevant",
    null,
    OTA,
  ],
  [
    "7.1.1.6",
    "SUMS: assess whether an update affects type approval",
    "not-relevant",
    null,
    "Type approval matter.",
  ],
  [
    "7.1.1.7",
    "SUMS: assess whether an update affects safety or safe driving",
    "not-relevant",
    null,
    "Functional safety process.",
  ],
  ["7.1.1.8", "SUMS: inform vehicle owners about updates", "not-relevant", null, OTA],
  [
    "7.1.1.9",
    "SUMS: make information available to the approval authority",
    "open",
    "/reports",
    "Report exports cover SBOM and vulnerability status; a SUMS template is planned.",
    "sbom",
  ],
  ["7.1.2.1", "Security: protect the update delivery mechanism", "not-relevant", null, OTA],
  [
    "7.1.2.2",
    "Security: verify the integrity and authenticity of software",
    "open",
    "/products",
    "Component hashes from SBOMs are stored; verification against delivered images is planned.",
    "sbom",
  ],
  [
    "7.1.3",
    "OTA: process to ensure safe execution of over-the-air updates",
    "not-relevant",
    null,
    OTA,
  ],
  [
    "7.2.1.1",
    "Vehicle type: protect authenticity and integrity of software updates",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "7.2.1.2",
    "Vehicle type: protect the RXSWIN against unauthorised modification",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "7.2.1.3",
    "Vehicle type: software identification readable from the vehicle",
    "not-relevant",
    null,
    PRODUCT,
  ],
  [
    "7.2.2",
    "Vehicle type: OTA update requirements (restore on failure, power, user information)",
    "not-relevant",
    null,
    OTA,
  ],
]);

// ---------------------------------------------------------------- ISO/SAE 21434

const iso21434 = build("iso21434", [
  [
    "5.4.1",
    "Cybersecurity governance: policy, rules and processes (WP-05-01)",
    "not-relevant",
    null,
    ORG,
  ],
  [
    "5.4.2",
    "Cybersecurity culture, competence and awareness (WP-05-02)",
    "not-relevant",
    null,
    ORG,
  ],
  [
    "5.4.3",
    "Information sharing within and outside the organisation",
    "open",
    "/threat-intel",
    "Inbound sharing is live (MISP, OTX); outbound sharing is planned.",
  ],
  [
    "5.4.4",
    "Management systems: quality and configuration management (WP-05-03)",
    "not-relevant",
    null,
    ORG,
  ],
  ["5.4.5", "Tool management (WP-05-04)", "not-relevant", null, ORG],
  ["5.4.6", "Information security management", "not-relevant", null, ORG],
  ["5.4.7", "Organisational cybersecurity audit (WP-05-05)", "not-relevant", null, ORG],
  ["6.4.1", "Cybersecurity responsibilities and their assignment", "not-relevant", null, ORG],
  [
    "6.4.2",
    "Cybersecurity planning (WP-06-01)",
    "not-met",
    null,
    "Plans are not tracked in the tool.",
  ],
  ["6.4.3", "Tailoring of cybersecurity activities", "not-relevant", null, ORG],
  [
    "6.4.4",
    "Reuse of components and their cybersecurity analysis",
    "met",
    "/products",
    "SBOM diffs between releases show reused and changed components.",
    "sbom",
  ],
  ["6.4.5", "Component out-of-context", "not-relevant", null, ORG],
  [
    "6.4.6",
    "Off-the-shelf components: suitability and known vulnerabilities",
    "met",
    "/products",
    "Off-the-shelf components are identified in SBOMs and matched for vulnerabilities.",
    "sbom",
  ],
  [
    "6.4.7",
    "Cybersecurity case (WP-06-02)",
    "open",
    "/reports",
    "Report exports assemble evidence; a cybersecurity case template is planned.",
  ],
  [
    "6.4.8",
    "Cybersecurity assessment (WP-06-03)",
    "not-relevant",
    null,
    "Independent assessment activity.",
  ],
  [
    "6.4.9",
    "Release for post-development (WP-06-04)",
    "open",
    "/reports",
    "Release gate on open KEV findings is planned.",
  ],
  ["7.4.1", "Distributed activities: supplier capability", "not-relevant", null, ORG],
  ["7.4.2", "Distributed activities: request for quotation", "not-relevant", null, ORG],
  [
    "7.4.3",
    "Cybersecurity interface agreement, incl. SBOM and vulnerability information (WP-07-01)",
    "open",
    "/supply-chain",
    "Supplier SBOM delivery is supported; interface agreement tracking is planned.",
    "sbom",
  ],
  [
    "8.3",
    "Cybersecurity monitoring: sources, triggers and collected information (WP-08-01..03)",
    "met",
    "/threat-intel",
    "Configurable feed registry with scheduled ingestion and status monitoring.",
  ],
  [
    "8.4",
    "Cybersecurity event evaluation: identify weaknesses (WP-08-04)",
    "open",
    "/threat-intel",
    "Intel items are matched to CVEs in SBOMs; formal event triage is planned.",
    "sbom",
  ],
  [
    "8.5",
    "Vulnerability analysis (WP-08-05)",
    "met",
    "/vulnerabilities",
    "Each finding has CVSS, EPSS, KEV and exposure-based risk scores; reports export the analysis.",
    "sbom",
  ],
  [
    "8.6",
    "Vulnerability management: rationale and treatment (WP-08-06)",
    "open",
    "/vulnerabilities",
    "Status and VEX are tracked; structured treatment decisions are in development.",
    "sbom",
  ],
  [
    "9.3",
    "Item definition (WP-09-01)",
    "not-met",
    "/products",
    "Products are listed but item boundaries and functions are not modelled.",
  ],
  [
    "9.4",
    "Cybersecurity goals and claims (WP-09-02, WP-09-03)",
    "open",
    "/attack-trees",
    "Attack tree root goals map to cybersecurity goals; claims are planned.",
  ],
  [
    "9.5",
    "Cybersecurity concept (WP-09-05)",
    "not-relevant",
    null,
    "Engineering work product outside the tool.",
  ],
  [
    "10.4.1",
    "Design: cybersecurity specifications (WP-10-01)",
    "not-relevant",
    null,
    "Engineering work product outside the tool.",
  ],
  [
    "10.4.2",
    "Integration and verification (WP-10-04..07)",
    "not-relevant",
    null,
    "Engineering work product outside the tool.",
  ],
  [
    "11",
    "Cybersecurity validation of the item (WP-11-01)",
    "not-relevant",
    null,
    "Validation testing is outside the tool.",
  ],
  ["12", "Production control plan (WP-12-01)", "not-relevant", null, "Production process."],
  [
    "13.3",
    "Cybersecurity incident response (WP-13-01)",
    "open",
    "/psirt",
    "PSIRT case handling is in development.",
  ],
  ["13.4", "Updates: provide updates in the field", "not-relevant", null, OTA],
  [
    "14.3",
    "End of cybersecurity support: communicate to customers (WP-14-01)",
    "not-met",
    "/products",
    "Support end dates are not recorded yet.",
  ],
  ["14.4", "Decommissioning", "not-relevant", null, PRODUCT],
  [
    "15.3",
    "TARA: asset identification and cybersecurity properties (WP-15-01, WP-15-02)",
    "open",
    "/attack-trees",
    "Planned: assets as attack tree targets.",
  ],
  [
    "15.4",
    "TARA: threat scenario identification (WP-15-04)",
    "open",
    "/attack-trees",
    "Attack tree goals and R155 Annex 5 categories; scenario library is planned.",
  ],
  [
    "15.5",
    "TARA: impact rating (safety, financial, operational, privacy) (WP-15-03)",
    "open",
    "/attack-trees",
    "Impact rating is planned.",
  ],
  [
    "15.6",
    "TARA: attack path analysis (WP-15-05)",
    "met",
    "/attack-trees",
    "Attack trees in Neo4j with AND/OR decomposition and linked CVEs and ATT&CK techniques.",
  ],
  [
    "15.7",
    "TARA: attack feasibility rating (WP-15-06)",
    "met",
    "/attack-trees",
    "Attack-potential feasibility (High to Very low) per step, aggregated through AND/OR gates.",
  ],
  [
    "15.8",
    "TARA: risk value determination (WP-15-07)",
    "open",
    "/attack-trees",
    "Needs impact rating; planned.",
  ],
  ["15.9", "TARA: risk treatment decision (WP-15-08)", "open", "/attack-trees", "Planned."],
]);

// ---------------------------------------------------------------- IEC 62443-4-1

const iec62443 = build("iec62443", [
  ["SM-1", "Development process", "not-relevant", null, ORG],
  ["SM-2", "Identification of responsibilities", "not-relevant", null, ORG],
  ["SM-3", "Identification of applicability", "not-relevant", null, ORG],
  ["SM-4", "Security expertise", "not-relevant", null, ORG],
  ["SM-5", "Process scoping", "not-relevant", null, ORG],
  ["SM-6", "File integrity", "not-relevant", null, ORG],
  ["SM-7", "Development environment security", "not-relevant", null, ORG],
  ["SM-8", "Controls for private keys", "not-relevant", null, ORG],
  [
    "SM-9",
    "Security requirements for externally provided components",
    "met",
    "/products",
    "Supplier SBOMs must meet NTIA minimum elements and are matched for vulnerabilities.",
    "sbom",
  ],
  [
    "SM-10",
    "Custom developed components from third-party suppliers",
    "met",
    "/supply-chain",
    "Third-party components are tracked per supplier SBOM.",
    "sbom",
  ],
  [
    "SM-11",
    "Assessing and addressing security-related issues",
    "open",
    "/vulnerabilities",
    "Treatment workflow is in development.",
  ],
  ["SM-12", "Process verification", "not-relevant", null, ORG],
  ["SM-13", "Continuous improvement", "not-relevant", null, ORG],
  [
    "SR-1",
    "Product security context",
    "not-met",
    "/products",
    "Operating environment is not modelled yet.",
  ],
  [
    "SR-2",
    "Threat model",
    "open",
    "/attack-trees",
    "Attack trees provide the threat model; data flow modelling is planned.",
  ],
  [
    "SR-3",
    "Product security requirements",
    "not-relevant",
    null,
    "Engineering work product outside the tool.",
  ],
  [
    "SR-4",
    "Product security requirements content",
    "not-relevant",
    null,
    "Engineering work product outside the tool.",
  ],
  ["SR-5", "Security requirements review", "not-relevant", null, ORG],
  ["SD-1", "Secure design principles", "not-relevant", null, PRODUCT],
  ["SD-2", "Defense in depth design", "not-relevant", null, PRODUCT],
  ["SD-3", "Security design review", "not-relevant", null, ORG],
  ["SD-4", "Secure design best practices", "not-relevant", null, PRODUCT],
  ["SI-1", "Security implementation review", "not-relevant", null, ORG],
  ["SI-2", "Secure coding standards", "not-relevant", null, ORG],
  ["SVV-1", "Security requirements testing", "not-relevant", null, "Testing is outside the tool."],
  ["SVV-2", "Threat mitigation testing", "not-relevant", null, "Testing is outside the tool."],
  [
    "SVV-3",
    "Vulnerability testing (incl. known vulnerability scanning of components)",
    "met",
    "/vulnerabilities",
    "Known-vulnerability scanning of every SBOM component via OSV, NVD and KEV.",
    "sbom",
  ],
  ["SVV-4", "Penetration testing", "not-relevant", null, "Testing is outside the tool."],
  ["SVV-5", "Independence of testers", "not-relevant", null, ORG],
  [
    "DM-1",
    "Receiving notifications of security-related issues",
    "open",
    "/psirt",
    "Feed-based notification is live; external reporter intake is planned.",
  ],
  [
    "DM-2",
    "Reviewing security-related issues",
    "open",
    "/vulnerabilities",
    "Triage status exists; review workflow is in development.",
  ],
  [
    "DM-3",
    "Assessing security-related issues (severity, e.g. CVSS)",
    "met",
    "/vulnerabilities",
    "CVSS, EPSS, KEV and exposure-weighted risk score per finding.",
  ],
  [
    "DM-4",
    "Addressing security-related issues",
    "open",
    "/vulnerabilities",
    "Remediation tracking is in development.",
  ],
  [
    "DM-5",
    "Disclosing security-related issues",
    "open",
    "/reports",
    "CSAF 2.0 export exists; publication is planned.",
  ],
  ["DM-6", "Periodic review of security defect management practice", "not-relevant", null, ORG],
  ["SUM-1", "Security update qualification", "not-relevant", null, OTA],
  [
    "SUM-2",
    "Security update documentation",
    "open",
    "/reports",
    "Release SBOM diffs document changed components.",
    "sbom",
  ],
  [
    "SUM-3",
    "Dependent component or OS security update documentation",
    "met",
    "/products",
    "SBOM diffs and matched advisories show third-party component updates.",
    "sbom",
  ],
  ["SUM-4", "Security update delivery", "not-relevant", null, OTA],
  [
    "SUM-5",
    "Timely delivery of security patches",
    "open",
    "/vulnerabilities",
    "SLA per finding is tracked; patch delivery status is planned.",
  ],
  ["SG-1", "Product defense in depth (guidelines)", "not-relevant", null, "User documentation."],
  [
    "SG-2",
    "Defense in depth measures expected in the environment",
    "not-relevant",
    null,
    "User documentation.",
  ],
  ["SG-3", "Security hardening guidelines", "not-relevant", null, "User documentation."],
  ["SG-4", "Secure disposal guidelines", "not-relevant", null, "User documentation."],
  ["SG-5", "Secure operation guidelines", "not-relevant", null, "User documentation."],
  ["SG-6", "Account management guidelines", "not-relevant", null, "User documentation."],
  ["SG-7", "Documentation review", "not-relevant", null, ORG],
]);

// ---------------------------------------------------------------- BSI TR-03183-2

const tr03183 = build("tr03183", [
  [
    "4",
    "SBOM format: CycloneDX 1.5+ or SPDX 2.2.1+, JSON or XML",
    "met",
    "/products",
    "CycloneDX 1.2-1.6 JSON/XML and SPDX 2.2/2.3/3.0 are accepted.",
    "sbom",
  ],
  [
    "5.1",
    "One SBOM per product version; a new SBOM for every change",
    "met",
    "/products",
    "SBOMs are filed per firmware release with release diffs.",
    "sbom",
  ],
  [
    "5.2.1",
    "SBOM data: creator of the SBOM (email or URL)",
    "met",
    "/products",
    "An SBOM without an author is rejected.",
    "sbom",
  ],
  [
    "5.2.1",
    "SBOM data: timestamp of SBOM creation",
    "met",
    "/products",
    "An SBOM without a valid timestamp is rejected.",
    "sbom",
  ],
  [
    "5.2.2",
    "Component: creator (supplier)",
    "met",
    "/products",
    "Components without a supplier are flagged in the quality score.",
    "sbom",
  ],
  ["5.2.2", "Component: name", "met", "/products", "Unnamed components cause rejection.", "sbom"],
  [
    "5.2.2",
    "Component: version",
    "met",
    "/products",
    "Placeholder or missing versions are flagged.",
    "sbom",
  ],
  [
    "5.2.2",
    "Component: filename of the component",
    "not-met",
    "/products",
    "Filenames are not extracted yet.",
    "sbom",
  ],
  [
    "5.2.2",
    "Component: dependencies on other components",
    "met",
    "/products",
    "Dependency relationships are counted; none at all is flagged.",
    "sbom",
  ],
  [
    "5.2.2",
    "Component: distribution licence",
    "open",
    "/products",
    "Licences are imported from spreadsheets; extraction from SBOMs is planned.",
    "sbom",
  ],
  [
    "5.2.2",
    "Component: SHA-512 hash of the deployable component",
    "open",
    "/products",
    "Hashes are stored; a SHA-512 check is planned.",
    "sbom",
  ],
  [
    "5.2.2",
    "Component: executable, archive and structured properties",
    "not-met",
    "/products",
    "Not captured yet.",
    "sbom",
  ],
  [
    "5.2.4",
    "Optional: other unique identifiers (CPE, PURL)",
    "met",
    "/products",
    "PURL and CPE are captured and used for matching.",
    "sbom",
  ],
  [
    "5.3",
    "Depth: all components of the delivery, recursively",
    "open",
    "/products",
    "Nested components are read; a depth check is planned.",
    "sbom",
  ],
]);

// ---------------------------------------------------------------- NTIA

const ntia = build("ntia", [
  ["Data field", "Supplier name", "met", "/products", "Checked per component.", "sbom"],
  ["Data field", "Component name", "met", "/products", "Checked per component.", "sbom"],
  ["Data field", "Version of the component", "met", "/products", "Checked per component.", "sbom"],
  [
    "Data field",
    "Other unique identifiers (PURL, CPE)",
    "met",
    "/products",
    "Checked per component.",
    "sbom",
  ],
  ["Data field", "Dependency relationship", "met", "/products", "Checked per SBOM.", "sbom"],
  [
    "Data field",
    "Author of SBOM data",
    "met",
    "/products",
    "Missing author rejects the SBOM.",
    "sbom",
  ],
  ["Data field", "Timestamp", "met", "/products", "Missing timestamp rejects the SBOM.", "sbom"],
  [
    "Automation",
    "Machine-readable formats (SPDX, CycloneDX)",
    "met",
    "/products",
    "All current SPDX and CycloneDX encodings are accepted.",
    "sbom",
  ],
  [
    "Practice",
    "Frequency: new SBOM with every new build or release",
    "met",
    "/products",
    "One SBOM per release, plus a CI endpoint for build pipelines.",
    "sbom",
  ],
  [
    "Practice",
    "Depth: at least top-level components with their dependencies",
    "met",
    "/products",
    "Dependency count is checked.",
    "sbom",
  ],
  [
    "Practice",
    "Known unknowns are stated explicitly",
    "open",
    "/products",
    "Placeholder versions are flagged; explicit unknown markers are planned.",
    "sbom",
  ],
  [
    "Practice",
    "Distribution and delivery of SBOMs",
    "met",
    "/reports",
    "SBOM inventory exports per release.",
    "sbom",
  ],
  [
    "Practice",
    "Access control for SBOMs",
    "met",
    "/settings",
    "Keycloak roles limit who can file and read SBOMs.",
    "sbom",
  ],
  [
    "Practice",
    "Accommodation of mistakes: corrected SBOMs can be filed",
    "met",
    "/products",
    "A corrected SBOM is filed as a new version; the original stays as evidence.",
    "sbom",
  ],
]);

// The NTIA field rows share a `ref`; give them unique ids.
const uniq = (list: Requirement[]): Requirement[] => {
  const seen = new Map<string, number>();
  return list.map((r) => {
    const n = (seen.get(r.id) ?? 0) + 1;
    seen.set(r.id, n);
    return n === 1 ? r : { ...r, id: `${r.id}-${n}` };
  });
};

export const REQUIREMENTS: readonly Requirement[] = uniq([
  ...cra,
  ...r155,
  ...r156,
  ...iso21434,
  ...iec62443,
  ...tr03183,
  ...ntia,
]);
