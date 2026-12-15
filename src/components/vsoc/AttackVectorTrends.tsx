import { useQuery } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { getVectorTrends } from "@/lib/clear-web.functions";
import { taxonomy, type VectorTotals } from "@/lib/attack-vectors";
import type { TrendRow } from "@/lib/clear-web";
import { Panel } from "@/components/vsoc/ui";
import { VectorBreakdown, groupColor } from "@/components/vsoc/AttackVectors";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

const tip = {
  contentStyle: { background: "var(--popover)", border: "1px solid var(--border)", fontSize: 12 },
};

/** Dashboard: attack vector distribution and 12-month trend, for clear web incidents and IDS detections. */
export function AttackVectorTrends({ className }: { className?: string }) {
  const q = useQuery({
    queryKey: ["vector-trends"],
    queryFn: () => getVectorTrends(),
    staleTime: 5 * 60_000,
  });
  const d = q.data;
  return (
    <Panel title="Attack vectors · distribution and trend" className={className ?? ""}>
      {q.isLoading ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : !d ? (
        <p className="text-sm text-critical">Could not load attack vector trends.</p>
      ) : (
        <>
          {d.error && <p className="mb-2 text-xs text-critical">Partial data: {d.error}</p>}
          <Tabs defaultValue="detections">
            <TabsList>
              <TabsTrigger value="detections">Detections · {d.detections.count}</TabsTrigger>
              <TabsTrigger value="incidents">Threat incidents · {d.incidents.count}</TabsTrigger>
            </TabsList>
            <TabsContent value="detections" className="mt-3">
              <Body
                totals={d.detections.totals}
                trend={d.detections.trend}
                caption={`IDS events, last ${d.detections.windowDays} days`}
                trendCaption="IDS events per month"
              />
            </TabsContent>
            <TabsContent value="incidents" className="mt-3">
              <Body
                totals={d.incidents.totals}
                trend={d.incidents.trend}
                caption="Clear web incidents and news, last 12 months"
                trendCaption="Incidents per month (an incident counts once in each group it touches)"
              />
            </TabsContent>
          </Tabs>
        </>
      )}
    </Panel>
  );
}

function Body({
  totals,
  trend,
  caption,
  trendCaption,
}: {
  totals: VectorTotals;
  trend: TrendRow[];
  caption: string;
  trendCaption: string;
}) {
  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
      <div>
        <div className="mb-2 text-[11px] text-muted-foreground">{caption}</div>
        <VectorBreakdown totals={totals} />
      </div>
      <div>
        <div className="mb-2 text-[11px] text-muted-foreground">{trendCaption}</div>
        <div className="h-64">
          <ResponsiveContainer>
            <BarChart data={trend}>
              <CartesianGrid stroke="var(--border)" vertical={false} />
              <XAxis
                dataKey="month"
                tickFormatter={(m: string) => m.slice(2).replace("-", "/")}
                tick={{ fontSize: 10, fill: "var(--muted-foreground)" }}
              />
              <YAxis
                allowDecimals={false}
                tick={{ fontSize: 10, fill: "var(--muted-foreground)" }}
              />
              <Tooltip {...tip} />
              <Legend wrapperStyle={{ fontSize: 10 }} />
              {taxonomy.config.groups.map((g) => (
                <Bar key={g.id} dataKey={g.id} name={g.name} stackId="v" fill={groupColor(g.id)} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
