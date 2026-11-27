import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

/**
 * `.env` is committed (the Lovable build reads it), so it may hold ONLY public values.
 * Server secrets belong in `.env.local` or the hosting secret store.
 */
const PUBLIC_KEYS = new Set(["SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY", "SUPABASE_PROJECT_ID"]);

function parseEnv(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    out.set(
      line.slice(0, eq).trim(),
      line
        .slice(eq + 1)
        .trim()
        .replace(/^["']|["']$/g, ""),
    );
  }
  return out;
}

function jwtRole(value: string): string | null {
  const parts = value.split(".");
  if (parts.length !== 3) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as {
      role?: string;
    };
    return payload.role ?? null;
  } catch {
    return null;
  }
}

describe("committed .env", () => {
  const file = path.resolve(__dirname, "../../.env");
  const env = existsSync(file) ? parseEnv(readFileSync(file, "utf8")) : new Map<string, string>();

  it("contains only public variable names", () => {
    const offenders = [...env.keys()].filter((k) => !k.startsWith("VITE_") && !PUBLIC_KEYS.has(k));
    expect(offenders, `move these to .env.local: ${offenders.join(", ")}`).toEqual([]);
  });

  it("contains no secret-looking values", () => {
    const offenders = [...env.entries()]
      .filter(([, v]) => v.startsWith("sb_secret_") || jwtRole(v) === "service_role")
      .map(([k]) => k);
    expect(offenders, `secret value found in: ${offenders.join(", ")}`).toEqual([]);
  });
});
