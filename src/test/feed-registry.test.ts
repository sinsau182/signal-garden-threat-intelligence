import { describe, expect, it } from "vitest";
import raw from "../../config/threat-feeds.json";
import { feeds, parseDisableList, parseFeedRegistry, resolveFeedStates } from "@/lib/feed-registry";
import { ADAPTERS } from "@/lib/feeds.server";

describe("master threat feed registry (config/threat-feeds.json)", () => {
  it("validates against the schema", () => {
    expect(() => parseFeedRegistry(raw)).not.toThrow();
    expect(feeds.length).toBeGreaterThan(0);
  });

  it("has unique ids", () => {
    const ids = feeds.map((f) => f.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("rejects a typo'd key so a feed cannot silently stay on", () => {
    const first = feeds[0]!;
    const { enabled: _enabled, ...rest } = first;
    expect(() => parseFeedRegistry({ version: 1, feeds: [{ ...rest, enabeld: false }] })).toThrow();
  });

  it("rejects duplicate ids", () => {
    const first = feeds[0]!;
    expect(() =>
      parseFeedRegistry({ version: 1, feeds: [first, { ...first, name: "copy" }] }),
    ).toThrow(/duplicate/);
  });

  it("every keyed feed names the env var that holds its secret", () => {
    for (const f of feeds)
      if (f.access !== "Free") expect(f.authEnv, `${f.id} needs authEnv`).toBeTruthy();
  });

  it("core feeds ship enabled", () => {
    for (const id of ["kev", "epss", "nvd", "osv"]) {
      const f = feeds.find((x) => x.id === id);
      expect(f, `${id} missing from registry`).toBeDefined();
      expect(f!.core, `${id} should be core`).toBe(true);
      expect(f!.enabled, `${id} should ship enabled`).toBe(true);
    }
  });

  it("every ingestion adapter has a registry entry", () => {
    const ids = new Set(feeds.map((f) => f.id));
    for (const id of Object.keys(ADAPTERS))
      expect(ids.has(id), `adapter "${id}" is not in config/threat-feeds.json`).toBe(true);
  });
});

describe("resolveFeedStates — admin on/off semantics", () => {
  const base = {
    name: "X",
    category: "c",
    data: "d",
    access: "Free" as const,
    cadence: "1h",
    url: "https://example.com",
  };
  const on = { ...base, id: "on-feed", enabled: true };
  const off = { ...base, id: "off-feed", enabled: false };

  it("config enabled:false switches a feed off", () => {
    const [a, b] = resolveFeedStates([on, off]);
    expect(a).toMatchObject({ id: "on-feed", active: true, disabledBy: null });
    expect(b).toMatchObject({ id: "off-feed", active: false, disabledBy: "config" });
  });

  it("VSOC_FEEDS_DISABLE forces an enabled feed off and says why", () => {
    const [a] = resolveFeedStates([on], "on-feed");
    expect(a).toMatchObject({ active: false, disabledBy: "env" });
  });

  it("the env override cannot switch a config-disabled feed on", () => {
    const [b] = resolveFeedStates([off], "");
    expect(b).toMatchObject({ active: false, disabledBy: "config" });
  });

  it("parseDisableList trims and ignores empties", () => {
    expect([...parseDisableList(" kev, ,epss ,")]).toEqual(["kev", "epss"]);
    expect(parseDisableList(undefined).size).toBe(0);
  });
});
