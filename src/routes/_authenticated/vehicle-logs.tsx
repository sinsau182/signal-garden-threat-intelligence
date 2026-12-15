import { createFileRoute, Link } from "@tanstack/react-router";
import { keepPreviousData, queryOptions, useQuery } from "@tanstack/react-query";
import { Fragment, useMemo, useState, type ReactNode } from "react";
import { Car } from "lucide-react";
import { DataTable, PageHeader, Panel, SevBadge, Stat, Tag } from "@/components/vsoc/ui";
import { VectorBreakdown, VectorSelect, VectorTag } from "@/components/vsoc/AttackVectors";
import { taxonomy } from "@/lib/attack-vectors";
import { getFleetOverview } from "@/lib/fleet.functions";
import { IDS_SEVERITIES, type FleetVehicle, type IdsEvent } from "@/lib/fleet";
import { topologyIndex } from "@/lib/topology";
import type { Sev } from "@/lib/data";
import { useProducts } from "@/hooks/use-products";
import { productName } from "@/lib/products";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/_authenticated/vehicle-logs")({
  head: () => ({
    meta: [
      { title: "Vehicle logs & IDS — vSOC" },
      {
        name: "description",
        content: "Vehicle security logs and intrusion detection events.",
      },
      { property: "og:title", content: "Vehicle logs & IDS — vSOC" },
      { property: "og:description", content: "Vehicle security logs and IDS events." },
    ],
  }),
  component: VehicleLogs,
});

/** Fleet data is pushed to /api/public/fleet; the page re-reads it every 2 seconds. */
const POLL_MS = 2_000;

const fleetQuery = (vehicleId: string | null) =>
  queryOptions({
    queryKey: ["fleet", "overview", vehicleId],
    queryFn: () => getFleetOverview({ data: vehicleId ? { vehicleId } : {} }),
    refetchInterval: POLL_MS,
    placeholderData: keepPreviousData,
  });

const topo = topologyIndex();

// UNECE R155 7.2.2.4 (monitor and detect attacks), CRA Annex I.I(2)(l) (security logging).
function VehicleLogs() {
  const [vehicle, setVehicle] = useState<string | null>(null);
  const [sev, setSev] = useState<Sev | null>(null);
  const [vector, setVector] = useState("");
  const q = useQuery(fleetQuery(vehicle));
  const data = q.data;

  const events = useMemo(
    () =>
      (data?.events ?? []).filter(
        (e) =>
          (!sev || e.severity === sev) &&
          (!vector ||
            e.attack_vector === vector ||
            (!!e.attack_vector &&
              !!taxonomy.vectors.get(e.attack_vector)?.groups.includes(vector))),
      ),
    [data, sev, vector],
  );
  const online = data?.vehicles.filter((v) => v.online).length ?? 0;

  return (
    <>
      <Link to="/products" className="text-xs text-muted-foreground hover:text-primary">
        ← Products & SBOM management
      </Link>
      <PageHeader
        eyebrow="Detection"
        title="Vehicle logs & IDS"
        desc="Security events from vehicles in the field: IDS alerts, ECU security logs and fleet telemetry. Each event is placed on the reference architecture, so it links to the ECU, interface and product it concerns."
        right={<LiveIndicator error={q.error} updatedAt={q.dataUpdatedAt} />}
      />

      {q.isLoading ? (
        <Panel>
          <div className="py-16 text-center text-sm text-muted-foreground">Loading fleet…</div>
        </Panel>
      ) : !data || (data.vehicles.length === 0 && data.events.length === 0) ? (
        <EmptyState error={q.error} />
      ) : (
        <div className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Stat
              label="Vehicles online"
              value={`${online} / ${data.vehicles.length}`}
              hint="Reported in the last 10 s"
              tone="ok"
            />
            <Stat
              label="Critical IDS · 24h"
              value={data.last24h.critical}
              hint="Security events, repeats included"
              tone="critical"
            />
            <Stat label="High IDS · 24h" value={data.last24h.high} tone="primary" />
            <Stat
              label="Medium + low · 24h"
              value={data.last24h.medium + data.last24h.low}
              tone="intel"
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
            <Panel title="Fleet">
              <FleetTable
                vehicles={data.vehicles}
                selected={vehicle}
                onSelect={(id) => setVehicle((cur) => (cur === id ? null : id))}
              />
            </Panel>
            <div className="space-y-4">
              <Panel title="Positions">
                <FleetMap vehicles={data.vehicles} selected={vehicle} />
              </Panel>
              <Panel title="Attack vectors · 24h">
                <VectorBreakdown totals={data.last24hVectors} />
              </Panel>
            </div>
          </div>

          <Panel
            title={vehicle ? `IDS events · ${vehicle}` : "IDS events"}
            action={
              <div className="flex flex-wrap items-center gap-1">
                {vehicle && (
                  <FilterChip active onClick={() => setVehicle(null)}>
                    {vehicle} ✕
                  </FilterChip>
                )}
                <VectorSelect value={vector} onChange={setVector} />
                {IDS_SEVERITIES.map((s) => (
                  <FilterChip
                    key={s}
                    active={sev === s}
                    onClick={() => setSev((cur) => (cur === s ? null : s))}
                  >
                    {s}
                  </FilterChip>
                ))}
              </div>
            }
          >
            {events.length === 0 ? (
              <div className="py-8 text-center text-xs text-muted-foreground">
                No security events match.
              </div>
            ) : (
              <EventsTable events={events} />
            )}
          </Panel>
        </div>
      )}
    </>
  );
}

function LiveIndicator({ error, updatedAt }: { error: unknown; updatedAt: number }) {
  if (error)
    return (
      <Tag tone="critical">
        {error instanceof Error ? error.message.slice(0, 80) : "Could not load fleet data"}
      </Tag>
    );
  return (
    <Tag tone="ok">
      <span className="mr-1.5 inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-ok" />
      live · {updatedAt ? new Date(updatedAt).toLocaleTimeString() : "…"}
    </Tag>
  );
}

function EmptyState({ error }: { error: unknown }) {
  return (
    <Panel>
      <div className="flex flex-col items-center justify-center gap-3 py-16 text-center">
        <Car className="h-8 w-8 text-muted-foreground" />
        <div className="text-sm font-medium">
          {error ? "Could not load vehicle logs" : "No vehicle logs yet"}
        </div>
        <p className="max-w-md text-xs text-muted-foreground">
          {error instanceof Error
            ? error.message
            : "Fleet backends post vehicle state and IDS events to /api/public/fleet with the VSOC_FLEET_API_KEY. They appear here within seconds."}
        </p>
      </div>
    </Panel>
  );
}

function FilterChip({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase transition-colors",
        active
          ? "border-primary/60 bg-primary/10 text-primary"
          : "border-border text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

const statusTone = { OK: "ok", WARNING: "high", CRITICAL: "critical" } as const;
const fmt = (n: number | null, digits = 0, unit = "") =>
  n == null ? "—" : `${n.toFixed(digits)}${unit}`;
const ago = (iso: string) => {
  const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (s < 60) return `${s}s ago`;
  return s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
};

function FleetTable({
  vehicles,
  selected,
  onSelect,
}: {
  vehicles: FleetVehicle[];
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <DataTable head={["Vehicle", "State", "Speed", "Battery", "Engine", "Last seen"]}>
      {vehicles.map((v) => (
        <tr
          key={v.vehicle_id}
          onClick={() => onSelect(v.vehicle_id)}
          className={cn("cursor-pointer", selected === v.vehicle_id && "bg-primary/5")}
        >
          <td>
            <div className="font-mono text-xs">{v.vehicle_id}</div>
            <div className="text-[11px] text-muted-foreground">
              {v.model ?? "—"} · {v.platform}
            </div>
          </td>
          <td>
            {v.online ? <Tag tone={statusTone[v.status]}>{v.status}</Tag> : <Tag>OFFLINE</Tag>}
            {v.online && v.alert && (
              <div className="mt-0.5 text-[11px] text-muted-foreground">{v.alert}</div>
            )}
          </td>
          <td className="font-mono text-xs">{fmt(v.speed_kmh, 0, " km/h")}</td>
          <td className="font-mono text-xs">{fmt(v.battery_v, 1, " V")}</td>
          <td className="font-mono text-xs">{fmt(v.engine_temp_c, 0, " °C")}</td>
          <td className="text-xs text-muted-foreground">{ago(v.last_seen)}</td>
        </tr>
      ))}
    </DataTable>
  );
}

/** Positions scaled to the fleet's own bounding box: a schematic, not a street map. */
function FleetMap({ vehicles, selected }: { vehicles: FleetVehicle[]; selected: string | null }) {
  const pts = vehicles.filter((v) => v.lat != null && v.lng != null);
  if (pts.length === 0)
    return <div className="py-8 text-center text-xs text-muted-foreground">No positions yet</div>;
  const lats = pts.map((v) => v.lat!);
  const lngs = pts.map((v) => v.lng!);
  const pad = 0.005;
  const [la0, la1] = [Math.min(...lats) - pad, Math.max(...lats) + pad];
  const [ln0, ln1] = [Math.min(...lngs) - pad, Math.max(...lngs) + pad];
  const x = (lng: number) => 10 + ((lng - ln0) / (ln1 - ln0)) * 280;
  const y = (lat: number) => 190 - ((lat - la0) / (la1 - la0)) * 180;
  const dot = { OK: "fill-ok", WARNING: "fill-high", CRITICAL: "fill-critical" } as const;
  return (
    <svg
      viewBox="0 0 300 200"
      className="w-full rounded border bg-muted/20"
      role="img"
      aria-label="Vehicle positions"
    >
      {pts.map((v) => (
        <g key={v.vehicle_id} className={v.online ? "" : "opacity-40"}>
          <circle
            cx={x(v.lng!)}
            cy={y(v.lat!)}
            r={selected === v.vehicle_id ? 6 : 4}
            className={v.online ? dot[v.status] : "fill-muted-foreground"}
          />
          <text
            x={x(v.lng!) + 7}
            y={y(v.lat!) + 3}
            className="fill-muted-foreground font-mono text-[8px]"
          >
            {v.vehicle_id}
          </text>
        </g>
      ))}
    </svg>
  );
}

function EventsTable({ events }: { events: IdsEvent[] }) {
  const [open, setOpen] = useState<string | null>(null);
  const { products } = useProducts();
  return (
    <DataTable
      head={[
        "Time",
        "Severity",
        "Event",
        "Vehicle",
        "ECU · interface",
        "Attack vector",
        "Product",
        "Source",
      ]}
    >
      {events.map((e) => {
        const ecu = topo.ecus.get(e.ecu_id);
        const iface = e.interface_id ? topo.interfaces.get(e.interface_id) : undefined;
        const isOpen = open === e.event_id;
        return (
          <Fragment key={e.event_id}>
            <tr className="cursor-pointer" onClick={() => setOpen(isOpen ? null : e.event_id)}>
              <td className="whitespace-nowrap font-mono text-xs text-muted-foreground">
                {new Date(e.occurred_at).toLocaleTimeString()}
              </td>
              <td>
                <SevBadge sev={e.severity} />
              </td>
              <td>
                <div className="text-xs font-medium">
                  {e.title}
                  {e.count > 1 && <span className="ml-1 text-muted-foreground">×{e.count}</span>}
                </div>
                <div className="font-mono text-[10px] text-muted-foreground">{e.category}</div>
              </td>
              <td className="font-mono text-xs">{e.vehicle_id}</td>
              <td className="text-xs">
                {ecu?.name ?? e.ecu_id}
                {(iface || e.network_id) && (
                  <div className="text-[11px] text-muted-foreground">
                    {iface ? `${iface.name} (${iface.exposure})` : e.network_id}
                  </div>
                )}
              </td>
              <td>
                <VectorTag id={e.attack_vector} />
              </td>
              <td className="text-xs">
                {e.product_id ? (
                  <Link
                    to="/products/$id"
                    params={{ id: e.product_id }}
                    onClick={(ev) => ev.stopPropagation()}
                    className="text-primary hover:underline"
                  >
                    {productName(products, e.product_id)}
                  </Link>
                ) : (
                  <span className="text-muted-foreground">—</span>
                )}
              </td>
              <td>
                <Tag tone={e.source === "backend" ? "intel" : "muted"}>{e.source}</Tag>
              </td>
            </tr>
            {isOpen && (
              <tr>
                <td colSpan={8} className="bg-muted/30">
                  <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 font-mono text-[11px]">
                    <dt className="text-muted-foreground">event id</dt>
                    <dd>{e.event_id}</dd>
                    <dt className="text-muted-foreground">network</dt>
                    <dd>{e.network_id ?? "—"}</dd>
                    <dt className="text-muted-foreground">received</dt>
                    <dd>{new Date(e.received_at).toLocaleString()}</dd>
                    {Object.entries(e.context).map(([k, v]) => (
                      <Fragment key={k}>
                        <dt className="text-muted-foreground">{k}</dt>
                        <dd>{v}</dd>
                      </Fragment>
                    ))}
                  </dl>
                </td>
              </tr>
            )}
          </Fragment>
        );
      })}
    </DataTable>
  );
}
