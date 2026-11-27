import { createMiddleware } from "@tanstack/react-start";
import { canUseApp, hasAnyRole, type Role, type SessionUser } from "@/lib/auth/roles";

type HttpError = Error & { statusCode: number };
const httpError = (statusCode: number, message: string): HttpError =>
  Object.assign(new Error(message), { statusCode });

/**
 * Loads the Keycloak session from the HttpOnly cookie, refreshing it when needed.
 * Server-only logic is imported dynamically so it never reaches the client bundle.
 */
async function currentUser(): Promise<SessionUser | null> {
  const { getCookie, setCookie, deleteCookie } = await import("@tanstack/react-start/server");
  const { SESSION_COOKIE, resolveSession } = await import("@/lib/auth/session.server");
  const result = await resolveSession(getCookie(SESSION_COOKIE));
  if (result.user) {
    if (result.setCookie)
      setCookie(SESSION_COOKIE, result.setCookie.value, result.setCookie.options);
    return result.user;
  }
  if (result.clearCookie) deleteCookie(SESSION_COOKIE, { path: "/" });
  return null;
}

/** Optional session: `context.user` is the signed-in user or null. Never throws for anonymous users. */
export const withSession = createMiddleware({ type: "function" }).server(async ({ next }) => {
  return next({ context: { user: await currentUser() } });
});

/** Requires a signed-in user with at least one internal vSOC role. */
export const requireAuth = createMiddleware({ type: "function" }).server(async ({ next }) => {
  const user = await currentUser();
  if (!user) throw httpError(401, "Unauthorized: sign in required");
  if (!canUseApp(user)) throw httpError(403, "Forbidden: your account has no vSOC role");
  return next({ context: { user } });
});

/** Requires one of `roles`, on top of `requireAuth`. */
export const requireRole = (roles: readonly Role[]) =>
  createMiddleware({ type: "function" })
    .middleware([requireAuth])
    .server(async ({ next, context }) => {
      if (!hasAnyRole(context.user, roles))
        throw httpError(403, `Forbidden: requires ${roles.join(" or ")}`);
      return next();
    });
