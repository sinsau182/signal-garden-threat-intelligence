import { describe, expect, it, vi } from "vitest";
import { cached, fetchEpss, EPSS_BATCH_SIZE } from "@/lib/upstream";
import { syncKev } from "@/lib/feeds.server";

describe("cached", () => {
  it("reuses a fresh value and de-duplicates concurrent loads", async () => {
    const load = vi.fn(async () => 42);
    const get = cached(60_000, load);
    expect(await Promise.all([get(), get()])).toEqual([42, 42]);
    expect(await get()).toBe(42);
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("does not cache failures", async () => {
    const load = vi.fn().mockRejectedValueOnce(new Error("down")).mockResolvedValueOnce("up");
    const get = cached(60_000, load as () => Promise<string>);
    await expect(get()).rejects.toThrow("down");
    expect(await get()).toBe("up");
  });
});

describe("fetchEpss", () => {
  it("rejects batches larger than the FIRST limit without calling the network", async () => {
    const ids = Array.from({ length: EPSS_BATCH_SIZE + 1 }, (_, i) => `CVE-2024-${i}`);
    await expect(fetchEpss(ids)).rejects.toThrow(/batch too large/);
  });

  it("returns nothing for an empty batch", async () => {
    expect(await fetchEpss([])).toEqual([]);
  });
});

describe("feed run recording", () => {
  it("reports a failed feed_runs insert as an error instead of crashing", async () => {
    const admin = {
      from: () => ({
        insert: () => ({
          select: () => ({
            single: async () => ({ data: null, error: { message: "permission denied" } }),
          }),
        }),
      }),
    };
    const result = await syncKev(admin as never);
    expect(result).toEqual({
      source: "kev",
      ok: false,
      error: "could not record run: permission denied",
    });
  });
});
