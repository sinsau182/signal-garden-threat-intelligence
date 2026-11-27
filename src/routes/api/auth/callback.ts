import { createFileRoute } from "@tanstack/react-router";

/** Keycloak redirects here with `code` and `state`. Exchanges them server-side and sets the session cookie. */
export const Route = createFileRoute("/api/auth/callback")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { getCookie, setCookie, deleteCookie } = await import("@tanstack/react-start/server");
        const { LOGIN_COOKIE, SESSION_COOKIE, authConfig, completeLogin } =
          await import("@/lib/auth/session.server");
        const url = new URL(request.url);
        const base = authConfig().baseUrl;
        const loginCookie = getCookie(LOGIN_COOKIE);
        deleteCookie(LOGIN_COOKIE, { path: "/api/auth" });

        // The user cancelled or Keycloak refused the login.
        if (url.searchParams.has("error")) {
          return redirect(new URL("/auth?error=denied", base));
        }
        try {
          const { user, cookie, cookieOptions, returnTo } = await completeLogin(url, loginCookie);
          setCookie(SESSION_COOKIE, cookie, cookieOptions);
          await recordLoginSafely(user);
          // safeReturnTo has already restricted this to a same-site relative path.
          return redirect(new URL(returnTo, base));
        } catch (err) {
          console.error("[auth] login callback failed", err);
          return redirect(new URL("/auth?error=failed", base));
        }
      },
    },
  },
});

function redirect(to: URL) {
  return new Response(null, {
    status: 302,
    headers: { location: to.toString(), "cache-control": "no-store" },
  });
}

/** Keep the member directory current. A database hiccup must not block sign-in. */
async function recordLoginSafely(user: import("@/lib/auth/roles").SessionUser) {
  try {
    const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
    const { recordLogin } = await import("@/lib/app-users.server");
    await recordLogin(supabaseAdmin, user);
  } catch (err) {
    console.error("[auth] could not record login", err);
  }
}
