import { createServerFn } from "@tanstack/react-start";
import { withSession } from "@/lib/auth/middleware";
import { canUseApp, isAdmin } from "@/lib/auth/roles";

/** The signed-in user, or null. Used by route guards and the app shell. */
export const getSessionUser = createServerFn({ method: "GET" })
  .middleware([withSession])
  .handler(({ context }) => {
    const { user } = context;
    if (!user) return null;
    return { ...user, canUseApp: canUseApp(user), isAdmin: isAdmin(user) };
  });

/** Sign out here and end the Keycloak SSO session. POST, so it is CSRF-protected. */
export const signOut = createServerFn({ method: "POST" }).handler(async () => {
  const { getCookie, deleteCookie } = await import("@tanstack/react-start/server");
  const { SESSION_COOKIE, endSession } = await import("@/lib/auth/session.server");
  try {
    await endSession(getCookie(SESSION_COOKIE));
  } catch (err) {
    console.error("[auth] could not end Keycloak session", err);
  } finally {
    deleteCookie(SESSION_COOKIE, { path: "/" });
  }
  return { ok: true as const };
});
