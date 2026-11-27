-- Identity moves to Keycloak (design document 9.1). Supabase Auth is no longer used,
-- and the database is reached only by server code holding the service-role key.

-- 1. Member directory, keyed by Keycloak user id (`sub`). Written on each sign-in. ----
create table if not exists public.app_users (
  id uuid primary key,
  email text,
  display_name text,
  roles text[] not null default '{}',
  first_login_at timestamptz not null default now(),
  last_login_at timestamptz not null default now()
);
--> statement-breakpoint
alter table public.app_users enable row level security;
--> statement-breakpoint
grant all on public.app_users to service_role;
--> statement-breakpoint

-- 2. Supabase signups no longer create app rows or roles. ---------------------------
drop trigger if exists on_auth_user_created on auth.users;
--> statement-breakpoint

-- 3. No direct client access: revoke everything from the public API roles. ----------
-- With Supabase Auth unused, anyone who could still obtain an `authenticated` token
-- (for example by signing up against the public auth endpoint) must reach nothing.
revoke all on all tables in schema public from anon, authenticated;
--> statement-breakpoint
revoke all on all sequences in schema public from anon, authenticated;
--> statement-breakpoint
revoke execute on all functions in schema public from anon, authenticated, public;
--> statement-breakpoint
grant execute on all functions in schema public to service_role;
--> statement-breakpoint
alter default privileges in schema public revoke all on tables from anon, authenticated;
--> statement-breakpoint
alter default privileges in schema public revoke all on sequences from anon, authenticated;
--> statement-breakpoint
alter default privileges in schema public revoke execute on functions from anon, authenticated, public;
--> statement-breakpoint

-- 4. Audit log is append-only, even for server code. --------------------------------
revoke update, delete, truncate on public.audit_log from service_role;
--> statement-breakpoint

-- Legacy tables `profiles` and `user_roles` (Supabase Auth era) are kept for reference
-- and can be dropped once Keycloak is live.
