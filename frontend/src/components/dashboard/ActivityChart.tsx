import { useState } from "react";
import { IconCapture } from "../layout/SidebarIcons";
import {
  Bar, CartesianGrid, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { cn } from "@/lib/utils";

const metrics = [
  { name: "Observations", color: "hsl(var(--primary))" },
  { name: "New hosts", color: "hsl(var(--info))" },
  { name: "Findings", color: "hsl(var(--destructive))" },
] as const;

interface ActivityChartProps {
  series: Array<{ counts?: number[]; error: boolean }>;
}

export function ActivityChart({ series }: ActivityChartProps) {
  const [selected, setSelected] = useState(0);
  const { name, color } = metrics[selected]!;
  const { counts, error } = series[selected]!;
  // The API indexes by hour of day on the server, including across midnight.
  const data = counts?.map((value, i) => ({ hour: `${String(i).padStart(2, "0")}:00`, value }));
  const peak = data?.reduce((best, d) => d.value > best.value ? d : best, { hour: "", value: 0 });
  return (
    <section className="@container flex min-w-0 flex-col border bg-card p-4 sm:p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-base font-semibold">
          <IconCapture size={20} /> Network activity
        </h2>
        <div className="flex flex-wrap border bg-background" role="group" aria-label="Activity metric">
          {metrics.map((metric, i) => (
            <button key={metric.name} aria-pressed={selected === i} onClick={() => setSelected(i)}
              className={cn("px-2 py-1.5 text-xs font-medium transition-colors @[370px]:px-3",
                selected === i ? "bg-primary/15 text-primary" : "text-muted-foreground hover:text-foreground")}>
              {metric.name}
            </button>
          ))}
        </div>
      </div>
      <div className="mb-4 mt-3 flex flex-wrap items-center justify-between gap-1 text-xs text-muted-foreground">
        <span>Last 24 hours · Server time</span>
        {peak && peak.value > 0 && <span>Peak <strong className="font-semibold text-foreground">{peak.value.toLocaleString()}</strong> at {peak.hour}</span>}
      </div>
      <div className="min-h-56 min-w-0 flex-1 sm:min-h-60">
        {error || !peak?.value ? (
          <div className="grid min-h-56 place-items-center text-sm text-muted-foreground" role="status">
            {error ? "Activity unavailable" : !data ? "Loading activity…" : `No ${name.toLowerCase()} in the last 24 hours`}
          </div>
        ) : (
          <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={200}>
            <BarChart data={data} margin={{ left: 0, right: 16, top: 8, bottom: 0 }}
              title={`${name} per hour, last 24 hours`}>
              <CartesianGrid vertical={false} stroke="hsl(var(--border))" strokeDasharray="4 4" />
              <XAxis dataKey="hour" tickLine={false} axisLine={false} tickMargin={10} minTickGap={22}
                tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 11 }} interval="preserveStartEnd" />
              <YAxis width={42} tickLine={false} axisLine={false} allowDecimals={false}
                tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 11 }}
                tickFormatter={(v: number) => v.toLocaleString(undefined, { notation: "compact" })} />
              <Tooltip cursor={{ fill: "hsl(var(--muted) / .5)" }}
                contentStyle={{ background: "hsl(var(--popover))", borderColor: "hsl(var(--border))", fontSize: 13 }}
                formatter={value => Number(value).toLocaleString()} />
              <Bar dataKey="value" name={name} fill={color} fillOpacity={0.82} maxBarSize={36}
                activeBar={{ fillOpacity: 1 }} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        )}
      </div>
    </section>
  );
}
