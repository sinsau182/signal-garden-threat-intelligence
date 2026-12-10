-- TARA work products in PostgreSQL (design document 6.2: tara_asset ... attack_path). The
-- graph store is a derived copy that can be rebuilt completely from PostgreSQL (6.4), so
-- attack trees and attack-path decisions live here and are projected into Neo4j.
-- Service role only, like every app table since 0001: the browser never reaches the database.

-- 1. Attack trees (ISO/SAE 21434 15.6-15.7). `tree` holds the root node with its children. --
create table if not exists public.attack_trees (
  id uuid primary key,
  product_id text not null,
  name text not null,
  description text,
  version int not null default 1,
  tree jsonb not null,
  nodes int not null default 0,
  feasibility text check (feasibility in ('high', 'medium', 'low', 'very-low')),
  updated_by text not null,
  updated_at timestamptz not null default now()
);
--> statement-breakpoint
create index if not exists attack_trees_product_idx on public.attack_trees (product_id, updated_at desc);
--> statement-breakpoint

-- 2. Attack paths (5.6). One row per path an analyst decided on; candidates that nobody has
--    reviewed are generated from the topology and not stored. `id` is the path identity:
--    entry point, ordered steps and target (5.6.3 Uniqueness). ---------------------------
create table if not exists public.attack_paths (
  id text primary key,
  vehicle_id text not null,
  entry jsonb not null,
  steps jsonb not null,
  target jsonb not null,
  status text not null check (status in ('candidate', 'accepted', 'rejected')),
  owner text,
  threat_scenario text,
  feasibility text check (feasibility in ('high', 'medium', 'low', 'very-low')),
  risk int check (risk between 1 and 5),
  decided_by text,
  decided_at timestamptz,
  updated_at timestamptz not null default now()
);
--> statement-breakpoint
create index if not exists attack_paths_status_idx on public.attack_paths (status, risk desc);
--> statement-breakpoint

alter table public.attack_trees enable row level security;
--> statement-breakpoint
alter table public.attack_paths enable row level security;
--> statement-breakpoint
grant all on public.attack_trees, public.attack_paths to service_role;
