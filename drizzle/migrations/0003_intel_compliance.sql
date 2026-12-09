-- Threat feed ingestion beyond CVE scoring, compliance assessments, and SBOM input encodings.
-- Service role only, like every app table since 0001: the browser never reaches the database.

-- 1. Items from every implemented feed (advisories, exploits, IOCs, TTPs, news). -----------
create table if not exists public.intel_items (
  source_id text not null,
  item_id text not null,
  kind text not null
    check (kind in ('advisory', 'cve', 'exploit', 'poc', 'ioc', 'ttp', 'actor', 'news')),
  title text not null,
  url text,
  published_at timestamptz,
  cves text[] not null default '{}',
  severity text,
  summary text,
  data jsonb not null default '{}',
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  primary key (source_id, item_id)
);
--> statement-breakpoint
create index if not exists intel_items_recent_idx on public.intel_items (published_at desc nulls last);
--> statement-breakpoint
create index if not exists intel_items_cves_idx on public.intel_items using gin (cves);
--> statement-breakpoint

-- 2. Compliance assessments. The requirement catalog ships with the app
--    (src/lib/compliance/requirements.ts); a row here overrides its default status. ---------
create table if not exists public.compliance_assessments (
  requirement_id text primary key,
  status text not null check (status in ('met', 'not-met', 'open', 'not-relevant')),
  note text,
  updated_by text not null,
  updated_at timestamptz not null default now()
);
--> statement-breakpoint

-- 3. SBOM input encoding. `raw` keeps JSON documents as-is; other encodings are archived
--    as { "encoding": ..., "text": ... } so the received bytes are never lost. -------------
alter table public.sboms add column if not exists encoding text not null default 'json'
  check (encoding in ('json', 'xml', 'tag-value', 'json-ld', 'spreadsheet'));
--> statement-breakpoint

alter table public.intel_items enable row level security;
--> statement-breakpoint
alter table public.compliance_assessments enable row level security;
--> statement-breakpoint
grant all on public.intel_items, public.compliance_assessments to service_role;
