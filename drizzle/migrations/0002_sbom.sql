-- SBOM management (design document 5.2) and SBOM-based vulnerability matching (5.3.1).
-- Service role only, like every app table since 0001: the browser never reaches the database.

-- 1. One row per received SBOM. The received document is archived unchanged in `raw`. ----
create table if not exists public.sboms (
  id uuid primary key default gen_random_uuid(),
  product_id text not null,
  release text not null,
  source text not null check (source in ('build', 'supplier', 'binary', 'vendor', 'manual')),
  format text not null check (format in ('cyclonedx', 'spdx')),
  spec_version text not null,
  filename text,
  sha256 text not null,
  raw jsonb not null,
  author text,
  doc_timestamp timestamptz,
  component_count int not null default 0,
  quality_score int not null default 0,
  issues jsonb not null default '[]',
  uploaded_by text not null,
  uploaded_at timestamptz not null default now(),
  match_status text not null default 'pending'
    check (match_status in ('pending', 'running', 'ok', 'error', 'skipped')),
  match_error text,
  matched_at timestamptz
);
--> statement-breakpoint
create index if not exists sboms_product_idx on public.sboms (product_id, uploaded_at desc);
--> statement-breakpoint
-- The same file cannot be filed twice for one product release.
create unique index if not exists sboms_dedupe_idx on public.sboms (product_id, release, sha256);
--> statement-breakpoint

-- 2. Components in the internal representation, whatever the source format. ----------------
create table if not exists public.sbom_components (
  id bigserial primary key,
  sbom_id uuid not null references public.sboms(id) on delete cascade,
  ref text not null,
  name text not null,
  version text,
  supplier text,
  purl text,
  cpe text,
  ecosystem text,
  hashes jsonb not null default '[]',
  flags text[] not null default '{}',
  unique (sbom_id, ref)
);
--> statement-breakpoint
create index if not exists sbom_components_purl_idx on public.sbom_components (purl);
--> statement-breakpoint

-- 3. Advisories that affect a component. One row per (component, advisory). ---------------
create table if not exists public.sbom_matches (
  id bigserial primary key,
  sbom_id uuid not null references public.sboms(id) on delete cascade,
  component_id bigint not null references public.sbom_components(id) on delete cascade,
  advisory_id text not null,
  cve text,
  summary text,
  fixed text,
  -- CVSS v3 base score and severity label as the advisory states them; NVD data in `cves` wins.
  cvss numeric,
  severity text,
  source text not null default 'osv',
  matched_at timestamptz not null default now(),
  unique (component_id, advisory_id)
);
--> statement-breakpoint
create index if not exists sbom_matches_sbom_idx on public.sbom_matches (sbom_id);
--> statement-breakpoint
create index if not exists sbom_matches_cve_idx on public.sbom_matches (cve);
--> statement-breakpoint

alter table public.sboms enable row level security;
--> statement-breakpoint
alter table public.sbom_components enable row level security;
--> statement-breakpoint
alter table public.sbom_matches enable row level security;
--> statement-breakpoint
grant all on public.sbom_components, public.sbom_matches to service_role;
--> statement-breakpoint
-- Received SBOMs are evidence (NFR-08): server code may file them and record matching
-- progress, but cannot rewrite or delete the received document.
-- Default privileges grant everything on new tables, so take it all back first.
revoke all on public.sboms from service_role;
--> statement-breakpoint
grant select, insert on public.sboms to service_role;
--> statement-breakpoint
grant update (match_status, match_error, matched_at) on public.sboms to service_role;
--> statement-breakpoint
grant usage, select on all sequences in schema public to service_role;
