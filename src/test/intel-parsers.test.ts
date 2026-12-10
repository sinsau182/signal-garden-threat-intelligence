import { afterEach, describe, expect, it, vi } from "vitest";
import {
  extractCves,
  feedItems,
  mergeAttackItems,
  parseAttackBundle,
  parseCsafChanges,
  parseCsafDocument,
  parseCsv,
  parseCveDelta,
  parseEuvd,
  parseExploitDb,
  parseFeed,
  parseFeodo,
  parseGhsa,
  parseGithubPoc,
  parseMispManifest,
  parseOtx,
  parseRolieFeed,
  parseThreatFox,
  parseVulnCheckKev,
  stripHtml,
} from "@/lib/intel-parsers";
import { INTEL_FEEDS, validateFeed } from "@/lib/intel-feeds";
import { feeds } from "@/lib/feed-registry";

afterEach(() => vi.unstubAllGlobals());

describe("helpers", () => {
  it("extracts unique upper-cased CVE ids", () => {
    expect(extractCves("cve-2021-44228 and CVE-2021-44228, CVE-2024-123456", null)).toEqual([
      "CVE-2021-44228",
      "CVE-2024-123456",
    ]);
  });

  it("strips HTML and decodes entities", () => {
    expect(stripHtml("<p>Fix &amp; <b>update</b>&#33;</p>")).toBe("Fix & update !");
    expect(stripHtml("")).toBeNull();
    expect(stripHtml("a".repeat(20), 10)).toHaveLength(10);
  });

  it("parses RFC 4180 CSV with quotes, commas and newlines", () => {
    expect(parseCsv('a,b\n"x, y","say ""hi""\nthere"\r\n1,2\n')).toEqual([
      ["a", "b"],
      ["x, y", 'say "hi"\nthere'],
      ["1", "2"],
    ]);
  });
});

describe("RSS / RDF / Atom", () => {
  const rss = `<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
    <item><title>Old</title><link>https://e.x/1</link><guid>g1</guid><pubDate>Mon, 01 Dec 2026 10:00:00 GMT</pubDate><description><![CDATA[<p>Fixes CVE-2026-0001</p>]]></description></item>
    <item><title>New &amp; shiny</title><link>https://e.x/2</link><pubDate>Tue, 02 Dec 2026 10:00:00 GMT</pubDate></item>
  </channel></rss>`;
  const rdf = `<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
    <item rdf:about="https://www.debian.org/security/2026/dsa-6000"><title>DSA-6000 openssl</title><link>https://www.debian.org/security/2026/dsa-6000</link><dc:date>2026-12-01</dc:date><description>CVE-2026-1111</description></item>
  </rdf:RDF>`;
  const atom = `<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>CERT</title>
    <entry><title>VU#123 router</title><link href="https://kb.cert.org/vuls/id/123"/><id>tag:123</id><updated>2026-12-03T00:00:00Z</updated><summary>CVE-2026-2222 in a router</summary></entry>
  </feed>`;

  it("reads RSS 2.0 newest first, with CVEs from the body", () => {
    const e = parseFeed(rss);
    expect(e.map((x) => x.title)).toEqual(["New & shiny", "Old"]);
    const items = feedItems("news-rss", "news", rss);
    expect(items[1]).toMatchObject({ id: "g1", cves: ["CVE-2026-0001"], url: "https://e.x/1" });
  });

  it("reads RSS 1.0 (RDF) and Atom", () => {
    expect(parseFeed(rdf)[0]).toMatchObject({
      id: "https://www.debian.org/security/2026/dsa-6000",
      published: "2026-12-01T00:00:00.000Z",
    });
    expect(feedItems("cert-bund", "advisory", atom)[0]).toMatchObject({
      id: "tag:123",
      url: "https://kb.cert.org/vuls/id/123",
      cves: ["CVE-2026-2222"],
    });
  });

  it("rejects documents that are not feeds", () => {
    expect(() => parseFeed("<html><body/></html>")).toThrow(/not an RSS/);
  });
});

describe("feed payloads", () => {
  it("cvelistV5 delta", () => {
    const items = parseCveDelta({
      fetchTime: "2026-12-08T13:57:19.865Z",
      new: [
        { cveId: "CVE-2026-0001", cveOrgLink: "https://www.cve.org/CVERecord?id=CVE-2026-0001" },
      ],
      updated: [
        { cveId: "CVE-2025-0002", dateUpdated: "2026-12-08T10:00:00Z" },
        { cveId: "bogus" },
      ],
    });
    expect(items.map((i) => [i.id, i.data?.["change"]])).toEqual([
      ["CVE-2026-0001", "new"],
      ["CVE-2025-0002", "updated"],
    ]);
  });

  it("Exploit-DB keeps recent exploits only", () => {
    const csv =
      "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes\n" +
      '1,x,"Old one",2020-01-01,a,remote,linux,,2020-01-01,,1,CVE-2020-0001\n' +
      '2,y,"New, RCE",2026-12-01,b,webapps,php,,2026-12-01,,0,CVE-2026-0005;OSVDB-1\n';
    const items = parseExploitDb(csv, new Date("2026-11-01"));
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ id: "EDB-2", title: "New, RCE", cves: ["CVE-2026-0005"] });
  });

  it("EUVD", () => {
    const [i] = parseEuvd(
      [
        {
          id: "EUVD-2026-1",
          aliases: "CVE-2026-0009\n",
          baseScore: 9.8,
          datePublished: "Dec 8, 2026, 1:00:00 PM",
        },
      ],
      true,
    );
    expect(i).toMatchObject({ id: "EUVD-2026-1", cves: ["CVE-2026-0009"], severity: "critical" });
    expect(i!.data?.["exploited"]).toBe(true);
    expect(() => parseEuvd({})).toThrow();
  });

  it("CSAF changes.csv, ROLIE and documents", () => {
    expect(
      parseCsafChanges(
        '"2026/a.json","2026-12-01T00:00:00Z"\n"2026/b.json","2026-12-02T00:00:00Z"\n',
        "https://v.example/csaf/changes.csv",
        1,
      ),
    ).toEqual([{ url: "https://v.example/csaf/2026/b.json", updated: "2026-12-02T00:00:00.000Z" }]);
    expect(
      parseRolieFeed(
        {
          feed: {
            entry: [{ updated: "2026-12-01T00:00:00Z", content: { src: "https://s/x.json" } }],
          },
        },
        5,
      ),
    ).toEqual([{ url: "https://s/x.json", updated: "2026-12-01T00:00:00.000Z" }]);
    const doc = parseCsafDocument(
      {
        document: {
          title: "SSA-1: Bug in thing",
          tracking: { id: "SSA-1", current_release_date: "2026-12-01T00:00:00Z" },
          notes: [{ category: "summary", text: "Short summary" }],
        },
        vulnerabilities: [
          { cve: "CVE-2026-0007", scores: [{ cvss_v3: { baseScore: 7.5 } }] },
          { cve: "CVE-2026-0008", scores: [{ cvss_v3: { baseScore: 9.1 } }] },
        ],
      },
      "https://s/ssa-1.json",
      "Siemens",
    );
    expect(doc).toMatchObject({
      id: "Siemens:SSA-1",
      title: "SSA-1: Bug in thing",
      cves: ["CVE-2026-0007", "CVE-2026-0008"],
      severity: "critical",
      summary: "Short summary",
    });
  });

  it("ATT&CK STIX skips revoked, deprecated and non-ATT&CK objects", () => {
    const ref = (id: string) => [
      { source_name: "mitre-attack", external_id: id, url: `https://attack.mitre.org/${id}` },
    ];
    const items = parseAttackBundle(
      {
        objects: [
          {
            type: "attack-pattern",
            id: "a",
            name: "Exploit Remote Services",
            external_references: ref("T0866"),
            kill_chain_phases: [{ phase_name: "lateral-movement" }],
          },
          {
            type: "attack-pattern",
            id: "b",
            name: "Old",
            external_references: ref("T0000"),
            revoked: true,
          },
          {
            type: "intrusion-set",
            id: "c",
            name: "APT38",
            external_references: ref("G0082"),
            aliases: ["APT38"],
          },
          { type: "malware", id: "d", name: "x", external_references: ref("S0001") },
        ],
      },
      "ics",
    );
    expect(items.map((i) => [i.id, i.kind])).toEqual([
      ["T0866", "ttp"],
      ["G0082", "actor"],
    ]);
    expect(items[0]!.data?.["tactics"]).toEqual(["lateral-movement"]);
  });

  it("ATT&CK STIX: CVEs a group exploits, from its text, relationships and campaigns", () => {
    const ref = (id: string) => [{ source_name: "mitre-attack", external_id: id }];
    const items = parseAttackBundle(
      {
        objects: [
          {
            type: "intrusion-set",
            id: "intrusion-set--g",
            name: "APT41",
            description: "APT41 exploited CVE-2019-19781 in 2020.",
            external_references: ref("G0096"),
          },
          {
            type: "relationship",
            id: "r1",
            relationship_type: "uses",
            source_ref: "intrusion-set--g",
            target_ref: "malware--m",
            description: "used against cve-2021-44228",
          },
          { type: "campaign", id: "campaign--c", description: "Exploited CVE-2023-0001." },
          {
            type: "relationship",
            id: "r2",
            relationship_type: "attributed-to",
            source_ref: "campaign--c",
            target_ref: "intrusion-set--g",
          },
          {
            type: "relationship",
            id: "r3",
            relationship_type: "uses",
            source_ref: "campaign--c",
            target_ref: "attack-pattern--x",
            description: "via CVE-2023-0002",
          },
          {
            type: "relationship",
            id: "r4",
            relationship_type: "uses",
            source_ref: "intrusion-set--g",
            target_ref: "attack-pattern--x",
            description: "CVE-2000-0001",
            revoked: true,
          },
        ],
      },
      "enterprise",
    );
    expect(items[0]!.cves).toEqual([
      "CVE-2019-19781",
      "CVE-2021-44228",
      "CVE-2023-0001",
      "CVE-2023-0002",
    ]);
  });

  it("merges one ATT&CK group across matrices", () => {
    const item = (matrix: string, uses: string[], cves: string[]) => ({
      source: "attack",
      id: "G0034",
      kind: "actor" as const,
      title: "G0034 Sandworm Team",
      url: null,
      published: null,
      cves,
      severity: null,
      summary: null,
      data: { matrix, uses, tactics: [], aliases: ["Sandworm"], platforms: [] },
    });
    const [m, ...rest] = mergeAttackItems([
      item("ics", ["T0866"], []),
      item("enterprise", ["T1190"], ["CVE-2014-4114"]),
    ]);
    expect(rest).toEqual([]);
    expect(m!.cves).toEqual(["CVE-2014-4114"]);
    expect(m!.data?.["uses"]).toEqual(["T0866", "T1190"]);
    expect(m!.data?.["matrices"]).toEqual(["ics", "enterprise"]);
  });

  it("ATT&CK STIX keeps which techniques a group uses", () => {
    const ref = (id: string) => [{ source_name: "mitre-attack", external_id: id }];
    const rel = (src: string, dst: string, extra: Record<string, unknown> = {}) => ({
      type: "relationship",
      id: `relationship--${src}-${dst}`,
      relationship_type: "uses",
      source_ref: src,
      target_ref: dst,
      ...extra,
    });
    const items = parseAttackBundle(
      {
        objects: [
          rel("intrusion-set--g", "attack-pattern--t1"),
          rel("intrusion-set--g", "attack-pattern--t1"),
          rel("intrusion-set--g", "attack-pattern--old"),
          rel("intrusion-set--g", "attack-pattern--t2", { revoked: true }),
          rel("intrusion-set--g", "malware--m"),
          {
            type: "intrusion-set",
            id: "intrusion-set--g",
            name: "APT38",
            external_references: ref("G0082"),
          },
          { type: "attack-pattern", id: "attack-pattern--t1", external_references: ref("T0866") },
          { type: "attack-pattern", id: "attack-pattern--t2", external_references: ref("T0867") },
          {
            type: "attack-pattern",
            id: "attack-pattern--old",
            external_references: ref("T0000"),
            revoked: true,
          },
        ],
      },
      "ics",
    );
    const actor = items.find((i) => i.id === "G0082")!;
    expect(actor.data?.["uses"]).toEqual(["T0866"]);
    expect(actor.data).not.toHaveProperty("stixId");
    expect(items.find((i) => i.id === "T0866")!.data).not.toHaveProperty("uses");
  });

  it("MISP manifest sorts by timestamp", () => {
    const items = parseMispManifest(
      {
        u1: { info: "old", timestamp: "100", threat_level_id: "3" },
        u2: {
          info: "new CVE-2026-0003",
          timestamp: "200",
          threat_level_id: "1",
          Orgc: { name: "CIRCL" },
        },
      },
      1,
    );
    expect(items).toEqual([
      expect.objectContaining({
        id: "u2",
        severity: "high",
        cves: ["CVE-2026-0003"],
        summary: "Shared by CIRCL",
      }),
    ]);
  });

  it("GitHub advisories and PoC repositories", () => {
    expect(
      parseGhsa([
        {
          ghsa_id: "GHSA-1",
          cve_id: "CVE-2026-0004",
          summary: "s",
          severity: "high",
          cvss: { score: 8 },
        },
      ])[0],
    ).toMatchObject({ id: "GHSA-1", cves: ["CVE-2026-0004"], severity: "high" });
    expect(
      parseGithubPoc({
        items: [
          { id: 1, full_name: "x/CVE-2026-45695-poc", html_url: "https://github.com/x/y" },
          { id: 2, full_name: "x/unrelated", html_url: "https://github.com/x/z" },
        ],
      }).map((i) => i.cves),
    ).toEqual([["CVE-2026-45695"]]);
  });

  it("abuse.ch, OTX and VulnCheck", () => {
    expect(
      parseFeodo([
        {
          ip_address: "1.2.3.4",
          port: 443,
          status: "online",
          malware: "Emotet",
          first_seen: "2026-12-01 10:00:00",
        },
      ])[0],
    ).toMatchObject({
      id: "feodo:1.2.3.4:443",
      severity: "high",
      published: "2026-12-01T10:00:00.000Z",
    });
    expect(() => parseThreatFox({ query_status: "no_result" })).toThrow(/no_result/);
    expect(
      parseThreatFox({
        query_status: "ok",
        data: [{ id: 9, ioc: "evil.example", ioc_type: "domain", confidence_level: 100 }],
      })[0],
    ).toMatchObject({ id: "threatfox:9", severity: "high" });
    expect(
      parseOtx({
        results: [
          { id: "p1", name: "Pulse", indicators: [{ type: "CVE", indicator: "CVE-2026-0006" }] },
        ],
      })[0]!.cves,
    ).toEqual(["CVE-2026-0006"]);
    expect(
      parseVulnCheckKev({
        data: [{ cve: ["CVE-2026-0007"], vendorProject: "V", product: "P" }, { cve: [] }],
      }),
    ).toHaveLength(1);
  });
});

describe("validateFeed", () => {
  it("every implemented feed is in the registry", () => {
    const ids = new Set(feeds.map((f) => f.id));
    for (const id of Object.keys(INTEL_FEEDS)) expect(ids.has(id), id).toBe(true);
  });

  it("skips key-gated feeds without a key and never fetches them", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const r = await validateFeed("otx", () => undefined);
    expect(r).toMatchObject({ ok: true, skipped: "key-required" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("reports on-demand and unimplemented feeds", async () => {
    expect((await validateFeed("virustotal", () => undefined)).skipped).toBe("on-demand");
    expect(await validateFeed("auto-isac", () => undefined)).toMatchObject({
      ok: false,
      skipped: "no-implementation",
    });
  });

  it("fails a feed that parses to nothing, passes one with items", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ new: [], updated: [] }))),
    );
    expect(await validateFeed("cvelist", () => undefined)).toMatchObject({
      ok: false,
      error: /no items/,
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ new: [{ cveId: "CVE-2026-0001" }] }))),
    );
    expect(await validateFeed("cvelist", () => undefined)).toMatchObject({ ok: true, items: 1 });
  });
});
