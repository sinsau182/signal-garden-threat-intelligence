-- Clear web incidents (xNexus teardown 4.2): curated automotive security incidents and news.
-- Written by analysts in Threat intel > Clear web, or promoted from an ingested feed item
-- (source_ref = '<feed>|<item>'). The fleet-impact join is computed on read
-- (src/lib/clear-web.ts), so nothing here goes stale when IDS events or SBOMs change.
-- Service role only, like every app table since 0001.

create table if not exists public.clear_web_incidents (
  id uuid primary key default gen_random_uuid(),
  kind text not null default 'incident' check (kind in ('incident', 'news')),
  title text not null,
  description text not null default '',
  occurred_at date not null,
  source_name text not null default '',
  url text,
  severity text not null check (severity in ('critical', 'high', 'medium', 'low')),
  base_score numeric(3, 1) check (base_score between 0 and 10),
  -- Ids from config/attack-vectors.json; validated by the app on write.
  attack_vectors text[] not null default '{}',
  related_cves text[] not null default '{}',
  affected_oems text[] not null default '{}',
  affected_models text[] not null default '{}',
  target_components text[] not null default '{}',
  -- MITRE ATT&CK (T0866) or Auto-ISAC ATM (ATM-T0001) ids.
  techniques text[] not null default '{}',
  suggestion text not null default '',
  source_ref text unique,
  created_at timestamptz not null default now(),
  created_by text,
  updated_at timestamptz not null default now(),
  updated_by text
);
--> statement-breakpoint
create index if not exists clear_web_incidents_time_idx
  on public.clear_web_incidents (occurred_at desc);
--> statement-breakpoint
create index if not exists clear_web_incidents_vectors_idx
  on public.clear_web_incidents using gin (attack_vectors);
--> statement-breakpoint
create index if not exists clear_web_incidents_cves_idx
  on public.clear_web_incidents using gin (related_cves);
--> statement-breakpoint
alter table public.clear_web_incidents enable row level security;
--> statement-breakpoint
revoke all on public.clear_web_incidents from anon, authenticated;
--> statement-breakpoint
grant select, insert, update, delete on public.clear_web_incidents to service_role;
--> statement-breakpoint

-- Starter set: widely reported public research and incidents. Review and add source links;
-- 'seed:' refs keep a re-run from duplicating them.
insert into public.clear_web_incidents
  (kind, title, description, occurred_at, source_name, severity, attack_vectors, related_cves,
   affected_oems, affected_models, target_components, suggestion, source_ref, created_by)
values
  ('incident', 'Remote takeover of a Jeep Cherokee through the Uconnect head unit',
   'Researchers Charlie Miller and Chris Valasek reached the Uconnect infotainment unit over the cellular network, reflashed a chip on it and sent CAN messages that controlled steering, brakes and transmission. Fiat Chrysler recalled about 1.4 million vehicles.',
   '2015-07-21', 'Public research (Miller & Valasek)', 'critical',
   '{cellular,ivi,can-bus}', '{}', '{Fiat Chrysler}', '{Jeep Cherokee 2014}',
   '{Infotainment head unit,CAN bus}',
   'Block unsolicited inbound connections on the TCU and head unit; filter CAN traffic at the gateway so infotainment cannot reach safety domains.',
   'seed:jeep-uconnect-2015', 'seed'),
  ('incident', 'Companion app API controlled Nissan Leaf features with only the VIN',
   'The NissanConnect EV API accepted requests identified only by the vehicle VIN, so anyone could read trip data and switch climate control on other owners'' cars. Nissan took the service offline.',
   '2016-02-24', 'Public research (Troy Hunt, Scott Helme)', 'high',
   '{owner-app,telematics-backend}', '{}', '{Nissan}', '{Nissan Leaf}',
   '{Companion app API}',
   'Require per-user authentication and authorization on every vehicle API call; never treat a VIN as a secret.',
   'seed:nissan-leaf-api-2016', 'seed'),
  ('incident', 'TBONE: Tesla infotainment compromised over Wi-Fi (ConnMan)',
   'Researchers exploited the ConnMan network manager in the Tesla Model 3 infotainment system over Wi-Fi, delivered from a drone, without user interaction.',
   '2021-04-29', 'Public research (Weinmann, Schmotzle)', 'high',
   '{wifi,ivi}', '{CVE-2021-26675,CVE-2021-26676}', '{Tesla}', '{Model 3}',
   '{Infotainment,ConnMan}',
   'Check SBOMs for ConnMan below 1.39; restrict automatic Wi-Fi association on the head unit.',
   'seed:tesla-tbone-2021', 'seed'),
  ('incident', 'Bluetooth LE relay attack unlocks and starts cars using phone-as-a-key',
   'NCC Group showed a link-layer BLE relay that extended the range of the owner''s phone, unlocking and driving Tesla Model 3 and Model Y vehicles. Proximity checks based on BLE alone were defeated.',
   '2022-05-15', 'Public research (NCC Group)', 'high',
   '{bluetooth}', '{}', '{Tesla}', '{Model 3,Model Y}',
   '{Phone-as-a-key,BLE}',
   'Do not rely on BLE presence alone for passive entry; add distance bounding (UWB) or a PIN-to-drive.',
   'seed:ble-relay-2022', 'seed'),
  ('incident', 'CAN injection through the headlight wiring used to steal cars',
   'Thieves reached the CAN bus by pulling a headlight connector and injected messages that mimicked the smart key ECU, unlocking and starting a Toyota RAV4. The tool was sold disguised as a speaker.',
   '2023-04-03', 'Public research (Ken Tindell, Canis Automotive Labs)', 'high',
   '{can-bus,key-fob}', '{}', '{Toyota}', '{RAV4}',
   '{CAN bus,Smart key ECU}',
   'Authenticate safety- and access-relevant CAN messages (SecOC); watch the IDS for key ECU frames on buses where that ECU does not sit.',
   'seed:can-headlight-2023', 'seed'),
  ('news', 'First Pwn2Own Automotive: dozens of zero-days in EV chargers, infotainment and Tesla',
   'At the first Pwn2Own Automotive in Tokyo, researchers demonstrated many previously unknown vulnerabilities across EV chargers, in-vehicle infotainment systems and a Tesla.',
   '2024-01-26', 'Zero Day Initiative', 'medium',
   '{ev-charging-port,charging-backend,ivi,tcu}', '{}', '{Tesla}', '{}',
   '{EV charger,Infotainment,Modem}',
   'Track ZDI advisories for chargers and head units in our SBOMs.',
   'seed:pwn2own-automotive-2024', 'seed'),
  ('incident', 'Kia dealer portal flaw allowed remote control of vehicles from a licence plate',
   'Researchers registered as a dealer on a Kia web portal and used its APIs to locate, unlock, start and honk vehicles built since 2013, starting only from the licence plate, without the owner noticing.',
   '2024-09-26', 'Public research (Sam Curry and others)', 'critical',
   '{remote-vehicle-service,telematics-backend}', '{}', '{Kia}', '{}',
   '{Dealer portal,Remote command API}',
   'Separate dealer and owner authorization; alert on ownership changes and on remote commands issued by dealer accounts.',
   'seed:kia-dealer-portal-2024', 'seed'),
  ('incident', 'Subaru STARLINK admin panel flaw exposed remote unlock and location history',
   'An account takeover in an employee admin portal let researchers start, unlock and locate STARLINK-connected Subaru vehicles in the US, Canada and Japan, and read about a year of location history.',
   '2025-01-23', 'Public research (Sam Curry, Shubham Shah)', 'critical',
   '{remote-vehicle-service,telematics-backend}', '{}', '{Subaru}', '{}',
   '{Telematics admin portal}',
   'Put MFA and IP restrictions on staff portals that can issue vehicle commands; log and alert on bulk lookups.',
   'seed:subaru-starlink-2025', 'seed')
on conflict (source_ref) do nothing;
