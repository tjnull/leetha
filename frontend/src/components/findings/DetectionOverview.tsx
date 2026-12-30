import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { fetchIncidentTimeline, type Incident, type TimelinePoint } from "@/lib/api";
import { Summary, Rankings, type Rank } from "./Summary";

const levels = [
  { key: "threat", label: "Threat", color: "hsl(var(--destructive))" },
  { key: "suspicious", label: "Suspicious", color: "hsl(var(--warning))" },
  { key: "informational", label: "Informational", color: "hsl(var(--info))" },
] as const;

function Timeline() {
  const { data, isError } = useQuery({
    queryKey: ["incident-timeline"], queryFn: fetchIncidentTimeline, refetchInterval: 60000,
  });
  const [selected, select] = useState<string>();
  const days = data?.timeline ?? [];
  const current = days.find(d => d.date === selected) ?? days[days.length - 1];
  const total = (d: TimelinePoint) => d.threat + d.suspicious + d.informational;
  const max = Math.max(1, ...days.map(total));
  return (
    <section className="min-w-0 border bg-card p-4 @[900px]:p-5">
      <h2 className="text-[15px] font-semibold">Daily findings</h2>
      <p className="mt-1 text-xs text-muted-foreground">7 days · UTC · Includes resolved findings</p>
      {!current || isError ? (
        <p role="status" className="py-16 text-center text-sm text-muted-foreground">
          {isError ? "Timeline unavailable" : data ? "No daily records" : "Loading timeline…"}
        </p>
      ) : (
        <>
          <div className="relative mt-4 grid h-44 grid-cols-7 items-end gap-1 @[620px]:gap-2">
            <div className="absolute inset-x-0 top-1/2 border-t border-dashed" />
            {days.map(day => (
              <button key={day.date} type="button" onClick={() => select(day.date)}
                aria-label={`${day.date}, ${total(day)} findings`} aria-pressed={day === current}
                className="relative flex h-full min-w-0 flex-col items-center justify-end border-b-2 border-transparent px-1 pb-1 text-[11px] tabular-nums hover:bg-muted aria-pressed:border-primary aria-pressed:bg-primary/5">
                <span className="mb-1 font-medium">{total(day).toLocaleString()}</span>
                <span className="flex w-4/5 max-w-12 flex-col-reverse gap-px" style={{ height: `${72 * total(day) / max}%` }}>
                  {levels.map(l => day[l.key] > 0 && <span key={l.key} style={{ flex: day[l.key], background: l.color }} />)}
                </span>
                <span className="mt-2 text-muted-foreground">{day.date.slice(5).replace("-", "/")}</span>
              </button>
            ))}
          </div>
          <div className="mt-4 flex flex-wrap gap-x-4 gap-y-2 text-xs" aria-live="polite">
            <span className="font-medium">{current.date}</span>
            {levels.map(l => (
              <span key={l.key} className="flex items-center gap-1.5 text-muted-foreground">
                <span className="size-2" style={{ background: l.color }} />{l.label}
                <b className="font-medium text-foreground">{current[l.key].toLocaleString()}</b>
              </span>
            ))}
          </div>
        </>
      )}
    </section>
  );
}

export type DetectionFilters = { severity?: string; rule?: string; host?: string; id?: string };

export function DetectionOverview({ incidents, labels, open, age }: {
  incidents: Incident[]; labels: Record<string, string>; open: (filters: DetectionFilters) => void;
  age: (date: string | null) => string;
}) {
  const types = new Map<string, Rank>();
  const devices = new Map<string, Rank>();
  for (const i of incidents) {
    const type = types.get(i.subtype) ?? { key: i.subtype, label: labels[i.subtype] ?? i.subtype.replace(/_/g, " "), count: 0 };
    type.count++;
    types.set(i.subtype, type);
    if (!i.device_mac) continue;
    const device = devices.get(i.device_mac) ?? { key: i.device_mac, label: i.device_ip || i.device_mac,
      meta: i.manufacturer ?? undefined, count: 0 };
    device.count++;
    devices.set(i.device_mac, device);
  }
  const recent = [...incidents].sort((a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? "")).slice(0, 5);
  return (
    <div className="space-y-4">
      <Summary metrics={[
        { label: "Active incidents", count: incidents.length, color: "hsl(var(--primary))", open: () => open({}) },
        ...levels.map(l => ({ label: l.label, color: l.color, count: incidents.filter(i => i.severity === l.key).length,
          open: () => open({ severity: l.key }) })),
      ]} />
      <div className="grid gap-4 @[820px]:grid-cols-[1.35fr_1fr]">
        <Timeline />
        <Rankings title="Detection types" unit="Active incidents" rows={[...types.values()]} open={rule => open({ rule })} />
      </div>
      <div className="grid gap-4 @[820px]:grid-cols-[1.35fr_1fr]">
        <section className="min-w-0 border bg-card">
          <div className="flex items-center justify-between border-b p-4">
            <h2 className="text-[15px] font-semibold">Recent incidents</h2>
            <button className="text-xs text-primary" onClick={() => open({})}>View all →</button>
          </div>
          <div className="divide-y">
            {recent.map(i => (
              <button key={i.id} onClick={() => open({ id: i.id })} className="flex w-full items-center gap-3 px-4 py-3 text-left text-[13px] hover:bg-secondary">
                <span className="size-2 shrink-0" style={{ background: levels.find(l => l.key === i.severity)?.color }} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{labels[i.subtype] ?? i.subtype} · {i.device_ip || i.device_mac}</span>
                  <span className="block truncate text-xs text-muted-foreground">{i.summary}</span>
                </span>
                <span className="text-xs text-muted-foreground">{age(i.last_seen)}</span>
              </button>
            ))}
            {!recent.length && <p className="p-4 text-sm text-muted-foreground">No active incidents</p>}
          </div>
        </section>
        <Rankings title="Affected devices" unit="Active incidents" color="hsl(var(--info))" rows={[...devices.values()]} open={host => open({ host })} />
      </div>
      <p className="text-xs text-muted-foreground">Each incident groups findings for one device and detection type. The daily chart counts individual findings.</p>
    </div>
  );
}
