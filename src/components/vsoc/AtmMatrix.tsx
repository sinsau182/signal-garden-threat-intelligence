import { useMemo, useState, type ReactNode } from "react";
import { queryOptions, useQuery } from "@tanstack/react-query";
import { getFleetPosture } from "@/lib/fleet.functions";
import { atm, buildAtmMatrix, type AtmEvidence } from "@/lib/auto-isac-atm";
import { ruleFor } from "@/lib/detection-rules";
import { Tag } from "@/components/vsoc/ui";

/** IDS posture over the detection window, shared by the ATM matrix and the dashboard. */
export const fleetPostureQuery = queryOptions({
  queryKey: ["fleet-posture", 30],
  queryFn: () => getFleetPosture({ data: { days: 30 } }),
  staleTime: 5 * 60_000,
});

/**
 * Auto-ISAC Automotive Threat Matrix: tactics as columns, techniques as cells. Heat is the number
 * of IDS events in the window that the detection rule catalogue maps to the technique.
 */
export function AtmMatrix({ picker }: { picker: ReactNode }) {
  const q = useQuery(fleetPostureQuery);
  const [detectedOnly, setDetectedOnly] = useState(false);
  const evidence = useMemo(() => new Map<string, AtmEvidence>(q.data?.atm ?? []), [q.data]);
  const columns = useMemo(() => buildAtmMatrix(evidence, detectedOnly), [evidence, detectedOnly]);
  const max = Math.max(1, ...[...evidence.values()].map((e) => e.events));
  const detected = evidence.size;

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        {picker}
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={detectedOnly}
            onChange={(e) => setDetectedOnly(e.target.checked)}
          />
          Only techniques we detected
        </label>
        <span className="text-xs text-muted-foreground">
          {detected} of {atm.techniques.length} techniques detected · last{" "}
          {q.data?.windowDays ?? 30} days
        </span>
      </div>

      {q.isLoading && <p className="text-sm text-muted-foreground">Loading detections…</p>}
      {q.data?.error && (
        <p className="mb-2 text-sm text-critical">Could not read IDS events: {q.data.error}</p>
      )}
      {q.data && q.data.unmapped.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
          IDS categories with no detection rule (add them to config/detection-rules.json):
          {q.data.unmapped.map((c) => (
            <Tag key={c} tone="muted">
              {c}
            </Tag>
          ))}
        </div>
      )}

      <div className="overflow-x-auto pb-2">
        <div className="grid auto-cols-[minmax(9.5rem,1fr)] grid-flow-col gap-2">
          {columns.map((col) => (
            <div key={col.tactic}>
              <div className="label-caps mb-1">{col.label}</div>
              <div className="mb-2 font-mono text-[10px] text-muted-foreground">
                {col.tactic} · {col.cells.length}
              </div>
              <div className="space-y-1.5">
                {col.cells.map(({ technique: t, evidence: ev }) => (
                  <a
                    key={t.id}
                    href={t.url}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="block rounded border p-2 text-xs hover:border-primary/60"
                    style={
                      ev
                        ? {
                            background: `color-mix(in oklab, var(--critical) ${Math.round(10 + (ev.events / max) * 50)}%, transparent)`,
                          }
                        : undefined
                    }
                    title={[
                      `${t.id} ${t.name}`,
                      ev
                        ? `${ev.events} IDS event(s) on ${ev.vehicles} vehicle(s): ${ev.categories
                            .map((c) => ruleFor(c)?.name ?? c)
                            .join(", ")}`
                        : "Not detected in the window",
                      `${t.examples} public example(s) in the ATM`,
                    ].join("\n")}
                  >
                    <div className="flex items-center justify-between font-mono text-[10px] text-muted-foreground">
                      <span>{t.id}</span>
                      <span>{ev ? ev.events : ""}</span>
                    </div>
                    <div className="leading-tight">{t.name}</div>
                  </a>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
      <p className="mt-3 text-xs text-muted-foreground">
        Heat = IDS events mapped to the technique by config/detection-rules.json. Catalogue:
        Auto-ISAC Automotive Threat Matrix (release {atm.release?.slice(0, 10) ?? "unknown"}),
        refreshed with scripts/sync-auto-isac-atm.ts. Click a cell to open it on
        atm.automotiveisac.com.
      </p>
    </div>
  );
}
