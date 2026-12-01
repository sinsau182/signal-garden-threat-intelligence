// Master threat feed registry — loads and validates config/threat-feeds.json.
//
// The JSON file is the single source of truth for which feeds exist and which are
// switched on. Admins toggle feeds there (see config/README.md). This module is pure
// (no env access) so it is safe in both server functions and the client bundle; the
// VSOC_FEEDS_DISABLE override is applied by callers that run server-side.
// Namespace import on purpose: zod's `export { z }` re-export resolves to undefined under
// vitest's transform on the bun runtime, while the top-level `export *` members work everywhere.
import * as z from "zod";
import raw from "../../config/threat-feeds.json";

export const feedAccess = ["Free", "Free key", "Paid key", "Membership"] as const;

const feedSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9]+(-[a-z0-9]+)*$/, "id must be lowercase kebab-case"),
    name: z.string().min(1),
    category: z.string().min(1),
    data: z.string().min(1),
    access: z.enum(feedAccess),
    cadence: z.string().min(1),
    url: z.string().url(),
    /** The admin switch. */
    enabled: z.boolean(),
    /** Feeds the correlation engine relies on; disabling one is allowed but surfaced in the UI. */
    core: z.boolean().optional(),
    /** Name of the env var holding this feed's secret. Never the secret itself. */
    authEnv: z
      .string()
      .regex(/^[A-Z][A-Z0-9_]*$/, "authEnv must be an UPPER_SNAKE env var name")
      .optional(),
    note: z.string().optional(),
  })
  .strict();

export const feedRegistrySchema = z
  .object({
    $comment: z.string().optional(),
    version: z.literal(1),
    feeds: z.array(feedSchema).min(1),
  })
  .strict()
  .superRefine((reg, ctx) => {
    const seen = new Set<string>();
    reg.feeds.forEach((f, i) => {
      if (seen.has(f.id))
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["feeds", i, "id"],
          message: `duplicate feed id "${f.id}"`,
        });
      seen.add(f.id);
    });
  });

export type FeedSource = z.infer<typeof feedSchema>;
export type FeedRegistry = z.infer<typeof feedRegistrySchema>;

/** Validate an arbitrary object as a registry. Throws a ZodError describing every problem. */
export function parseFeedRegistry(input: unknown): FeedRegistry {
  return feedRegistrySchema.parse(input);
}

/** The registry as shipped in config/threat-feeds.json. Throws at module load if the file is invalid. */
export const feedRegistry: FeedRegistry = parseFeedRegistry(raw);

/** All feeds, in file order. */
export const feeds: readonly FeedSource[] = feedRegistry.feeds;

/** Whether one feed is on right now. Anything that contacts a feed must check this first. */
export function isFeedActive(id: string, disableEnv?: string | null): boolean {
  return resolveFeedStates(feeds, disableEnv).some((s) => s.id === id && s.active);
}

/**
 * Registry cadence ("15m", "6h", "weekly") in milliseconds.
 * Null for feeds that are not scheduled, such as "on demand".
 */
export function cadenceMs(cadence: string): number | null {
  if (cadence === "weekly") return 7 * 86_400_000;
  const m = /^(\d+)([mhd])$/.exec(cadence);
  if (!m) return null;
  return Number(m[1]) * { m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2] as "m" | "h" | "d"];
}

export function getFeed(id: string): FeedSource | undefined {
  return feeds.find((f) => f.id === id);
}

/** Parse a `VSOC_FEEDS_DISABLE`-style comma list into a set of ids. */
export function parseDisableList(value: string | undefined | null): Set<string> {
  return new Set(
    (value ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );
}

/** A feed plus its effective runtime state. `active` is what schedulers and probes must obey. */
export type FeedState = FeedSource & {
  active: boolean;
  /** Why the feed is off: the config file, the env override, or `null` when active. */
  disabledBy: "config" | "env" | null;
};

/**
 * Resolve the effective on/off state of each feed.
 * The config file wins over defaults; the env override (`VSOC_FEEDS_DISABLE`) can only
 * force feeds *off*, never on, so the file remains the master list.
 */
export function resolveFeedStates(
  list: readonly FeedSource[] = feeds,
  disableEnv?: string | null,
): FeedState[] {
  const forcedOff = parseDisableList(disableEnv);
  return list.map((s) => {
    const disabledBy: FeedState["disabledBy"] = !s.enabled
      ? "config"
      : forcedOff.has(s.id)
        ? "env"
        : null;
    return { ...s, active: disabledBy === null, disabledBy };
  });
}
