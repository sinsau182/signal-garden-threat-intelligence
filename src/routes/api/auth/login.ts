import { createFileRoute } from "@tanstack/react-router";

/** Starts the Keycloak login: authorization code flow with PKCE, state and nonce. */
export const Route = createFileRoute("/api/auth/login")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { setCookie } = await import("@tanstack/react-start/server");
        const { LOGIN_COOKIE, beginLogin } = await import("@/lib/auth/session.server");
        try {
          const returnTo = new URL(request.url).searchParams.get("returnTo") ?? "/";
          const { url, cookie, cookieOptions } = await beginLogin(returnTo);
          setCookie(LOGIN_COOKIE, cookie, cookieOptions);
          return new Response(null, {
            status: 302,
            headers: { location: url.toString(), "cache-control": "no-store" },
          });
        } catch (err) {
          console.error("[auth] login start failed", err);
          return Response.redirect(new URL("/auth?error=unavailable", request.url), 302);
        }
      },
    },
  },
});
