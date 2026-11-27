// Directory of people who have signed in, keyed by Keycloak user id.
// Keycloak stays the source of truth for identity and roles; this table is a
// read model for the Settings page and audit log names. Service role only.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { SessionUser } from "@/lib/auth/roles";

export type AppUser = {
  id: string;
  email: string | null;
  display_name: string | null;
  roles: string[];
  last_login_at: string;
};

// `app_users` is newer than the generated Supabase types, so it is typed here.
const table = (admin: SupabaseClient) => admin.from("app_users");

export async function recordLogin(admin: SupabaseClient, user: SessionUser): Promise<void> {
  const { error } = await table(admin).upsert(
    {
      id: user.id,
      email: user.email,
      display_name: user.name,
      roles: user.roles,
      last_login_at: new Date().toISOString(),
    },
    { onConflict: "id" },
  );
  if (error) throw new Error(error.message);
}

export async function listAppUsers(admin: SupabaseClient): Promise<AppUser[]> {
  const { data, error } = await table(admin)
    .select("id, email, display_name, roles, last_login_at")
    .order("last_login_at", { ascending: false })
    .limit(500);
  if (error) throw new Error(error.message);
  return (data ?? []) as AppUser[];
}
