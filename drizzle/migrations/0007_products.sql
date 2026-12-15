-- Product register (roadmap task 1): products and their firmware releases, replacing the
-- hard-coded list in src/lib/data.ts. Every SBOM and attack tree belongs to a product here,
-- so a product that still has either cannot be deleted. Service role only, like every app
-- table since 0001.

create table if not exists public.products (
  id text primary key check (id ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name text not null check (length(name) between 2 and 120),
  type text not null default '',
  -- Importance to the business and to vehicle safety; weights the fix-first score.
  criticality text not null default 'medium' check (criticality in ('high', 'medium', 'low')),
  description text not null default '',
  created_at timestamptz not null default now(),
  created_by text,
  updated_at timestamptz not null default now(),
  updated_by text
);
--> statement-breakpoint
create table if not exists public.product_releases (
  product_id text not null references public.products (id) on delete cascade,
  version text not null check (length(version) between 1 and 64),
  released_at date,
  notes text not null default '',
  created_at timestamptz not null default now(),
  created_by text,
  primary key (product_id, version)
);
--> statement-breakpoint
alter table public.products enable row level security;
--> statement-breakpoint
alter table public.product_releases enable row level security;
--> statement-breakpoint
revoke all on public.products, public.product_releases from anon, authenticated;
--> statement-breakpoint
grant select, insert, update, delete on public.products, public.product_releases to service_role;
--> statement-breakpoint

-- The four products that were hard-coded until now, with their current firmware.
insert into public.products (id, name, type, criticality, created_by) values
  ('p-ivi-700', 'IVI-700 Infotainment', 'Head unit', 'medium', 'seed'),
  ('p-tcu-200', 'TCU-200 Telematics', 'Telematics', 'high', 'seed'),
  ('p-bms-050', 'BMS-050 Battery Mgmt', 'ECU', 'high', 'seed'),
  ('p-evse-310', 'EVSE-310 Charger', 'Charging', 'medium', 'seed')
on conflict (id) do nothing;
--> statement-breakpoint
insert into public.product_releases (product_id, version, created_by) values
  ('p-ivi-700', '4.2.1', 'seed'),
  ('p-tcu-200', '2.9.0', 'seed'),
  ('p-bms-050', '1.14.3', 'seed'),
  ('p-evse-310', '3.0.7', 'seed')
on conflict do nothing;
--> statement-breakpoint
-- Every release an SBOM was already filed for becomes a release of its product.
insert into public.product_releases (product_id, version, created_at, created_by)
select s.product_id, s.release, min(s.uploaded_at), 'sbom'
from public.sboms s
join public.products p on p.id = s.product_id
group by s.product_id, s.release
on conflict do nothing;
--> statement-breakpoint
alter table public.sboms
  add constraint sboms_product_fk foreign key (product_id)
  references public.products (id) on delete restrict;
--> statement-breakpoint
alter table public.attack_trees
  add constraint attack_trees_product_fk foreign key (product_id)
  references public.products (id) on delete restrict;
