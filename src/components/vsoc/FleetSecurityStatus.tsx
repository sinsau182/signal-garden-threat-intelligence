import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { fleetPostureQuery } from "@/components/vsoc/AtmMatrix";
import { atmTechniques } from "@/lib/auto-isac-atm";
import { ruleFor } from "@/lib/detection-rules";
import { IDS_SEVERITIES } from "@/lib/fleet";
import { Panel } from "@/components/vsoc/ui";

const SEV_VAR = { critical: "--critical", high: "--high", medium: "--medium", low: "--low" };

/** Dashboard: vehicles affected vs secure, and the Auto-ISAC ATM techniques we detect most. */
export function FleetSecurityStatus({ className }: { className?: string }) {
  const q = useQuery(fleetPostureQuery);
  const d = q.data;
  const v = d?.vehicles;
  const top = [...(d?.atm ?? [])].sort((a, b) => b[1].events - a[1].events).slice(0, 6);
  const topMax = Math.max(1, ...top.map(([, e]) => e.events));
  const segments = v
    ? [
        ...IDS_SEVERITIES.map((s) => ({ key: s, n: v[s], color: `var(${SEV_VAR[s]})` })),
        {
          key: "secure",
          n: v.secure,
          color: "color-mix(in oklab, var(--muted-foreground) 35%, transparent)",
        },
      ]
    : [];

  return (
    <div className={`grid gap-4 lg:grid-cols-2 ${className ?? ""}`}>
      <Panel
        title={`Vehicle security status · ${d?.windowDays ?? 30} days`}
        action={
          <Link to="/vehicle-logs" className="text-xs text-primary hover:underline">
            Vehicle logs →
          </Link>
        }
      >
        {q.isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : d?.error || !v ? (
          <p className="text-sm text-critical">Could not load fleet status: {d?.error}</p>
        ) : v.total === 0 ? (
          <p className="text-sm text-muted-foreground">No vehicles have reported yet.</p>
        ) : (
          <>
            <div className="flex items-end gap-6">
              <div>
                <div className="font-display text-3xl font-semibold text-critical">
                  {v.affected}
                </div>
                <div className="text-xs text-muted-foreground">affected</div>
              </div>
              <div>
                <div className="font-display text-3xl font-semibold text-ok">{v.secure}</div>
                <div className="text-xs text-muted-foreground">secure</div>
              </div>
              <div className="ml-auto text-right text-xs text-muted-foreground">
                {v.total} vehicles
                <br />
                {Math.round((v.affected / v.total) * 100)}% raised an IDS event
              </div>
            </div>
            <div
              className="mt-4 flex h-3 overflow-hidden rounded"
              role="img"
              aria-label="Vehicles by worst severity"
            >
              {segments
                .filter((s) => s.n > 0)
                .map((s) => (
                  <div
                    key={s.key}
                    style={{ width: `${(s.n / v.total) * 100}%`, background: s.color }}
                    title={`${s.key}: ${s.n}`}
                  />
                ))}
            </div>
            <div className="mt-2 flex flex-wrap gap-3 text-xs text-muted-foreground">
              {segments.map((s) => (
                <span key={s.key} className="flex items-center gap-1 capitalize">
                  <span
                    className="inline-block size-2 rounded-sm"
                    style={{ background: s.color }}
                  />
                  {s.key} {s.n}
                </span>
              ))}
            </div>
            <p className="mt-2 text-[11px] text-muted-foreground">
              A vehicle counts once, under the worst severity it raised.
            </p>
          </>
        )}
      </Panel>

      <Panel
        title="Auto-ISAC ATM · techniques detected"
        action={
          <Link to="/threat-intel" className="text-xs text-primary hover:underline">
            Threat matrix →
          </Link>
        }
      >
        {q.isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : top.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No IDS event in the window maps to an ATM technique.
          </p>
        ) : (
          <ul className="space-y-2">
            {top.map(([id, e]) => (
              <li key={id} title={e.categories.map((c) => ruleFor(c)?.name ?? c).join(", ")}>
                <div className="flex items-baseline justify-between gap-2 text-sm">
                  <span className="truncate">
                    <span className="mr-2 font-mono text-[10px] text-muted-foreground">{id}</span>
                    {atmTechniques.get(id)?.name ?? id}
                  </span>
                  <span className="shrink-0 font-mono text-xs text-muted-foreground">
                    {e.events} · {e.vehicles} veh.
                  </span>
                </div>
                <div className="mt-1 h-1.5 rounded bg-muted">
                  <div
                    className="h-1.5 rounded"
                    style={{
                      width: `${(e.events / topMax) * 100}%`,
                      background: "var(--critical)",
                    }}
                  />
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
