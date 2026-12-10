import { afterEach, describe, expect, it, vi } from "vitest";
import { sanitizeSearch } from "@/lib/cves.functions";
import { findings } from "./fixtures/findings";
import { cadenceMs, feeds, isFeedActive } from "@/lib/feed-registry";
import { ADAPTERS, chunkByUrlLength, isDue, nvdRows, nvdSince, runFeeds } from "@/lib/feeds.server";
import { overlayFindings } from "@/lib/findings";
import { fetchNvdRecent, nvdCvss, nvdCwe, type NvdCve } from "@/lib/upstream";

const cve = (over: Partial<NvdCve> = {}): NvdCve => ({
  id: "CVE-2026-1",
  published: "2026-11-30T00:00:00.000",
  descriptions: [{ lang: "en", value: "text" }],
  ...over,
});
const score = (n: number) => [{ cvssData: { baseScore: n, baseSeverity: "HIGH" } }];

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("fetchNvdRecent", () => {
  it("reads the last page of a recent window, because NVD returns oldest first", async () => {
    const urls: URL[] = [];
    vi.stubGlobal("fetch", async (u: string) => {
      urls.push(new URL(u));
      return Response.json({ totalResults: 3254, vulnerabilities: [{ cve: cve() }] });
    });
    await fetchNvdRecent(undefined, 20, new Date("2026-11-30T00:00:00Z"));
    expect(urls).toHaveLength(2);
    expect(urls[1]!.searchParams.get("startIndex")).toBe("3234");
    expect(urls[1]!.searchParams.get("pubStartDate")).toBe("2026-11-23T00:00:00.000Z");
  });

  it("never asks for a negative index when the window is small", async () => {
    const urls: URL[] = [];
    vi.stubGlobal("fetch", async (u: string) => {
      urls.push(new URL(u));
      return Response.json({ totalResults: 3, vulnerabilities: [] });
    });
    await fetchNvdRecent(undefined, 20);
    expect(urls[1]!.searchParams.get("startIndex")).toBe("0");
  });
});

describe("NVD mapping", () => {
  it("prefers CVSS 3.1, falls back to 4.0, and is null when unscored", () => {
    expect(
      nvdCvss(cve({ metrics: { cvssMetricV40: score(9), cvssMetricV31: score(7) } }))?.score,
    ).toBe(7);
    expect(nvdCvss(cve({ metrics: { cvssMetricV40: score(9) } }))?.score).toBe(9);
    expect(nvdCvss(cve())).toBeNull();
  });

  it("ignores placeholder CWEs", () => {
    const d = (value: string) => ({ description: [{ lang: "en", value }] });
    expect(nvdCwe(cve({ weaknesses: [d("NVD-CWE-noinfo"), d("CWE-79")] }))).toBe("CWE-79");
  });

  it("drops rejected CVEs and never overwrites KEV text", () => {
    const { full, scoreOnly } = nvdRows(
      [cve(), cve({ id: "CVE-2026-2" }), cve({ id: "CVE-2026-3", vulnStatus: "Rejected" })],
      new Set(["CVE-2026-2"]),
      "now",
    );
    expect(full.map((r) => r.id)).toEqual(["CVE-2026-1"]);
    expect(scoreOnly).toEqual([{ id: "CVE-2026-2", cvss: null, updated_at: "now" }]);
  });

  it("continues from the last success and clamps to NVD's 120-day limit", () => {
    const now = new Date("2026-11-30T00:00:00Z");
    expect(nvdSince("2026-11-29T12:00:00Z", now).toISOString()).toBe("2026-11-29T11:00:00.000Z");
    expect(nvdSince(null, now).toISOString()).toBe("2026-11-23T00:00:00.000Z");
    expect(nvdSince("2020-01-01T00:00:00Z", now).toISOString()).toBe("2026-08-02T00:00:00.000Z");
  });
});

describe("scheduling", () => {
  const now = Date.parse("2026-11-30T12:00:00Z");
  const ago = (min: number, status: string) => ({
    status,
    started_at: new Date(now - min * 60_000).toISOString(),
  });

  it("understands every cadence of a feed that has an adapter", () => {
    for (const id of Object.keys(ADAPTERS))
      expect(cadenceMs(feeds.find((f) => f.id === id)!.cadence), id).toBeGreaterThan(0);
    expect(cadenceMs("weekly")).toBe(604_800_000);
    expect(cadenceMs("on demand")).toBeNull();
  });

  it("runs when never run or when the cadence has passed", () => {
    expect(isDue("6h", [], now)).toBe(true);
    expect(isDue("6h", [ago(359, "ok")], now)).toBe(false);
    expect(isDue("6h", [ago(361, "ok")], now)).toBe(true);
  });

  it("does not overlap a run in progress, but ignores a crashed one", () => {
    expect(isDue("6h", [ago(2, "running")], now)).toBe(false);
    expect(isDue("6h", [ago(60, "running")], now)).toBe(true);
  });
});

describe("feed switches", () => {
  it("isFeedActive honours the config file and the env override", () => {
    expect(isFeedActive("kev")).toBe(true);
    expect(isFeedActive("kev", "kev")).toBe(false);
    expect(isFeedActive("auto-isac")).toBe(false);
    expect(isFeedActive("no-such-feed")).toBe(false);
  });

  it("runFeeds contacts nothing when every adapter feed is off", async () => {
    vi.stubEnv("VSOC_FEEDS_DISABLE", Object.keys(ADAPTERS).join(","));
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const admin = { from: () => ({ upsert: async () => ({ error: null }) }) };
    const results = await runFeeds(admin as never);
    expect(results.map((r) => r.skipped)).toEqual(Object.keys(ADAPTERS).map(() => "disabled"));
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("overlayFindings", () => {
  const f = findings[0]!;
  const intel = { id: f.cve, cvss: 5, epss: 0.1, kev: false, updated_at: "t" };

  it("replaces seed scores with ingested ones", () => {
    expect(overlayFindings([f], [intel])[0]).toMatchObject({
      cvss: 5,
      epss: 0.1,
      kev: false,
      live: true,
      component: f.component,
    });
  });

  it("keeps seed values, marked not live, where a score is missing", () => {
    expect(overlayFindings([f], [])[0]).toMatchObject({ cvss: f.cvss, live: false });
    expect(overlayFindings([f], [{ ...intel, epss: null }])[0]).toMatchObject({
      cvss: 5,
      epss: f.epss,
      live: false,
    });
  });
});

describe("sanitizeSearch", () => {
  it("strips filter and wildcard syntax", () => {
    expect(sanitizeSearch('a",kev.eq.true)%*_')).toBe("a kev.eq.true");
    expect(sanitizeSearch("CVE-2021-44228")).toBe("CVE-2021-44228");
  });
});

describe("chunkByUrlLength", () => {
  const uuid = (n: number) => `5b773e07-e694-458b-b99c-${String(n).padStart(12, "0")}`;
  it("keeps 100 UUID ids (misp-circl) well under a 4 KB header", () => {
    const ids = Array.from({ length: 100 }, (_, i) => uuid(i));
    const chunks = chunkByUrlLength(ids);
    expect(chunks.flat()).toEqual(ids);
    for (const c of chunks) expect(encodeURIComponent(c.join(",")).length).toBeLessThan(1500);
    expect(chunks.length).toBeGreaterThan(1);
  });
  it("keeps short ids in one request", () => {
    const ids = Array.from({ length: 50 }, (_, i) => `CVE-2026-${i}`);
    expect(chunkByUrlLength(ids)).toEqual([ids]);
  });
  it("never drops an id longer than the limit", () => {
    expect(chunkByUrlLength(["x".repeat(2000), "a"])).toEqual([["x".repeat(2000)], ["a"]]);
  });
  it("returns nothing for no ids", () => {
    expect(chunkByUrlLength([])).toEqual([]);
  });
});
