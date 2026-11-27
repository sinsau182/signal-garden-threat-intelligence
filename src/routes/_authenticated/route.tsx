import { createFileRoute, Outlet, redirect } from "@tanstack/react-router";
import { AppShell } from "@/components/vsoc/AppShell";
import { getSessionUser } from "@/lib/auth/auth.functions";

export const Route = createFileRoute("/_authenticated")({
  ssr: false,
  beforeLoad: async ({ location }) => {
    // UI guard only. Every server function checks the session again on the server,
    // so bypassing this check in the browser reaches no data.
    const user = await getSessionUser();
    if (!user) throw redirect({ to: "/auth", search: { returnTo: location.href } });
    if (!user.canUseApp) throw redirect({ to: "/auth", search: { error: "no-role" } });
    return { user };
  },
  component: () => (
    <AppShell>
      <Outlet />
    </AppShell>
  ),
});
