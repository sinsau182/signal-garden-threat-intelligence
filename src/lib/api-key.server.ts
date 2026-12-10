// Shared-secret check for machine-to-machine endpoints under /api/public.
import { createHash, timingSafeEqual } from "node:crypto";

const problem = (status: number, error: string) => Response.json({ error }, { status });

/**
 * Constant-time check of `x-api-key` or `Authorization: Bearer <key>` against the env var
 * `envName`. Returns the error response to send, or null when the key matches.
 */
export function checkApiKey(request: Request, envName: string, what: string): Response | null {
  const key = process.env[envName];
  if (!key) return problem(503, `${what} is not configured (${envName})`);
  const bearer = /^Bearer ([^\s,]+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
  const given = request.headers.get("x-api-key") ?? bearer;
  if (!given) return problem(401, "Unauthorized");
  const digest = (v: string) => createHash("sha256").update(v, "utf8").digest();
  if (!timingSafeEqual(digest(given), digest(key))) return problem(401, "Unauthorized");
  return null;
}
