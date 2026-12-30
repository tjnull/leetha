import { useQuery } from "@tanstack/react-query";
import { fetchProtocolStats, fetchStats, fetchTopConnections } from "@/lib/api";
import { ProtocolChart } from "../dashboard/ProtocolChart";
import { rank, type Snapshot } from "./packets";

function Ranking({ title, subtitle, entries, color, names, empty }: {
  title: string; subtitle?: string; entries: [string, number][]; color: string;
  names?: Map<string, string>; empty?: string;
}) {
  const max = entries[0]?.[1] || 1;
  return (
    <section className="min-w-0 border bg-card p-4 @[900px]:p-5">
      <h2 className="font-semibold">{title}</h2>
      {subtitle && <p className="mt-3 text-xs text-muted-foreground">{subtitle}</p>}
      <ol className="mt-3 divide-y">
        {entries.slice(0, 10).map(([label, count]) => (
          <li key={label} className="py-2 text-xs">
            <div className="mb-1.5 flex justify-between gap-2">
              <span className="min-w-0 font-mono [overflow-wrap:anywhere]">{label}
                {names?.has(label) && <span className="ml-2 font-sans text-muted-foreground">{names.get(label)}</span>}
              </span>
              <span className="tabular-nums">{count.toLocaleString()}</span>
            </div>
            <div className="h-1 bg-muted"><div className="h-full" style={{ width: `${100 * count / max}%`, background: color }} /></div>
          </li>
        ))}
      </ol>
      {!entries.length && <p className="text-sm text-muted-foreground">{empty ?? "No addresses in the buffer"}</p>}
    </section>
  );
}

export function StreamOverview({ view, paused }: { view: Snapshot; paused: boolean }) {
  const stats = useQuery({ queryKey: ["stats"], queryFn: fetchStats, refetchInterval: 15000 });
  const protocols = useQuery({ queryKey: ["console-protocols"], queryFn: fetchProtocolStats, refetchInterval: 15000 });
  const connections = useQuery({ queryKey: ["console-connections"], queryFn: fetchTopConnections, refetchInterval: 30000 });
  const names = new Map<string, string>();
  for (const p of view.packets) if (p.src_mac && p.device?.hostname) names.set(p.src_mac, p.device.hostname);
  const metrics = [
    ["Session packets", view.total], ["Inventory hosts", stats.data?.device_count],
    ["Top protocol sightings · 24h", protocols.data?.protocols.reduce((sum, p) => sum + p.count, 0)],
    ["Protocols shown · 24h", protocols.data?.protocols.length],
  ] as const;
  return (
    <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4 @[900px]:p-5">
      <div className="grid grid-cols-2 gap-3 @[780px]:grid-cols-4">
        {metrics.map(([label, value]) => (
          <div className="border bg-card p-4" key={label}>
            <p className="text-xs text-muted-foreground">{label}</p>
            <p className="mt-1 text-2xl font-semibold tabular-nums">{value?.toLocaleString() ?? "—"}</p>
          </div>
        ))}
      </div>
      <div className="grid gap-4 @[720px]:grid-cols-2">
        <ProtocolChart data={protocols.data?.protocols} error={protocols.isError} />
        <Ranking title="Top connections" subtitle="Last 24 hours" color="hsl(var(--primary))"
          entries={(connections.data?.connections ?? []).map(c => [`${c.src} → ${c.dst}`, c.count])}
          empty={connections.isError ? "Connections unavailable" : connections.isPending ? "Loading…" : "No connections recorded"} />
      </div>
      <h2 className="text-sm font-medium">Buffered packets · {view.packets.length}{paused && " · Paused"}</h2>
      <div className="grid gap-4 @[860px]:grid-cols-3">
        <Ranking title="Source IPs" entries={rank(view.packets.map(p => p.src_ip))} color="hsl(var(--info))" />
        <Ranking title="Destination IPs" entries={rank(view.packets.map(p => p.dst_ip))} color="hsl(var(--violet))" />
        <Ranking title="Source MACs" entries={rank(view.packets.map(p => p.src_mac))} color="hsl(var(--primary))" names={names} />
      </div>
    </div>
  );
}
