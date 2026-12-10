-- Fleet telemetry and vehicle IDS events (UNECE R155 7.2.2.4: monitor and detect attacks on
-- vehicles in the field). Contract: contracts/fleet-ingest.openapi.yaml.
-- Service role only, like every app table since 0001: the browser never reaches the database.

-- 1. Latest known state per vehicle. Overwritten by each batch; history is not kept here. ----
create table if not exists public.fleet_vehicles (
  vehicle_id text primary key,
  platform text not null,
  model text,
  status text not null default 'OK' check (status in ('OK', 'WARNING', 'CRITICAL')),
  alert text not null default '',
  speed_kmh real,
  fuel_pct real,
  engine_temp_c real,
  battery_v real,
  lat double precision,
  lng double precision,
  reported_at timestamptz not null,
  last_seen timestamptz not null default now()
);
--> statement-breakpoint

-- 2. IDS security events. Evidence: stored once, never rewritten. ---------------------------
create table if not exists public.ids_events (
  id bigserial primary key,
  event_id text not null unique,
  vehicle_id text not null,
  platform text not null,
  occurred_at timestamptz not null,
  received_at timestamptz not null default now(),
  source text not null check (source in ('onboard', 'backend')),
  category text not null,
  severity text not null check (severity in ('critical', 'high', 'medium', 'low')),
  ecu_id text not null,
  network_id text,
  interface_id text,
  -- Resolved from the topology at ingest: which product (and so which SBOM) the ECU runs.
  product_id text,
  title text not null,
  context jsonb not null default '{}',
  count int not null default 1 check (count >= 1)
);
--> statement-breakpoint
create index if not exists ids_events_time_idx on public.ids_events (occurred_at desc);
--> statement-breakpoint
create index if not exists ids_events_vehicle_idx on public.ids_events (vehicle_id, occurred_at desc);
--> statement-breakpoint

alter table public.fleet_vehicles enable row level security;
--> statement-breakpoint
alter table public.ids_events enable row level security;
--> statement-breakpoint
revoke all on public.fleet_vehicles, public.ids_events from anon, authenticated;
--> statement-breakpoint
grant select, insert, update on public.fleet_vehicles to service_role;
--> statement-breakpoint
-- Default privileges grant everything on new tables, so take it all back first.
revoke all on public.ids_events from service_role;
--> statement-breakpoint
grant select, insert on public.ids_events to service_role;
--> statement-breakpoint
grant usage, select on sequence public.ids_events_id_seq to service_role;
