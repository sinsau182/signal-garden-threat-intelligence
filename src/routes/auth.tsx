import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect } from "react";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import { getSessionUser } from "@/lib/auth/auth.functions";

const searchSchema = z.object({
  returnTo: z.string().max(2000).optional(),
  error: z.enum(["denied", "failed", "unavailable", "no-role"]).optional(),
});

const ERRORS: Record<NonNullable<z.infer<typeof searchSchema>["error"]>, string> = {
  denied: "Sign-in was cancelled.",
  failed: "Sign-in could not be completed. Please try again.",
  unavailable: "The sign-in service is unavailable. Please try again shortly.",
  "no-role": "Your account has no vSOC role yet. Ask an organization administrator for access.",
};

export const Route = createFileRoute("/auth")({
  validateSearch: (search) => searchSchema.catch({}).parse(search),
  head: () => ({
    meta: [
      { title: "Sign in — vSOC" },
      { name: "description", content: "Sign in to your Product Security Operations Center." },
    ],
  }),
  component: AuthPage,
});

function AuthPage() {
  const navigate = useNavigate();
  const { returnTo, error } = Route.useSearch();

  // Already signed in with access: skip the sign-in page.
  useEffect(() => {
    if (error) return;
    void getSessionUser().then((user) => {
      if (user?.canUseApp) void navigate({ to: "/", replace: true });
    });
  }, [error, navigate]);

  const loginHref = `/api/auth/login?returnTo=${encodeURIComponent(returnTo ?? "/")}`;

  return (
    <div className="grid min-h-screen place-items-center px-4">
      <div className="panel w-full max-w-sm p-6">
        <div className="mb-6 flex items-center gap-2">
          <div className="grid h-9 w-9 place-items-center rounded bg-primary font-display font-bold text-primary-foreground">
            V
          </div>
          <div>
            <div className="font-display font-semibold">vSOC</div>
            <div className="label-caps !text-[9px]">Product Security Ops</div>
          </div>
        </div>
        <h1 className="text-xl font-semibold">Sign in</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Single sign-on with multi-factor authentication. Accounts are created by your
          administrator.
        </p>
        {error && (
          <p
            role="alert"
            className="mt-4 rounded border border-critical/40 bg-critical/10 p-2 text-sm"
          >
            {ERRORS[error]}
          </p>
        )}
        <Button asChild className="mt-5 w-full">
          <a href={loginHref}>Continue with single sign-on</a>
        </Button>
      </div>
    </div>
  );
}
