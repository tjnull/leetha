import { useQuery } from "@tanstack/react-query";
import { fetchCaptureHistory, fetchCaptureStatus, type CaptureStatus } from "@/lib/api";
import { StatCard } from "@/components/shared/StatCard";
import { IconCapture, IconConsole, IconInterfaces, IconNetworkThreats } from "@/components/layout/SidebarIcons";

const number = (n = 0) => n.toLocaleString();
const bytes = (n: number) => {
  const unit = Math.min(4, Math.floor(Math.log2(Math.max(1, n)) / 10));
  return (n / 1024 ** unit).toLocaleString(undefined, { maximumFractionDigits: 1 }) +
    " " + ["B", "KiB", "MiB", "GiB", "TiB"][unit];
};

function Values({ title, rows }: { title: string; rows: [string, string][] }) {
  return <section className="border bg-card p-5">
    <h2 className="font-semibold mb-3">{title}</h2>
    <dl className="divide-y">{rows.map(([label, value]) =>
      <div key={label} className="flex justify-between gap-3 py-2 text-sm">
        <dt className="text-muted-foreground">{label}</dt>
        <dd className="text-right font-data tabular-nums">{value}</dd>
      </div>)}</dl>
  </section>;
}

export function DnsBursts({ devices, total }: { devices: CaptureStatus["dns_top"]; total: number }) {
  const peak = Math.max(1, ...devices.map(d => d.peak));
  return <section className="border bg-card p-5">
    <div className="flex flex-wrap items-baseline justify-between gap-2">
      <h2 className="font-semibold">DNS bursts by device</h2>
      <span className="text-sm font-data tabular-nums">{number(total)} accepted queries · Last 60 seconds</span>
    </div>
    <p className="my-2 text-xs text-muted-foreground">Top ten senders after duplicate filtering. Each bar is one second on a shared scale. Newest on the right.</p>
    {devices.length === 0 ? <p className="py-4 text-sm text-muted-foreground">Waiting for DNS queries</p> :
      <div className="overflow-x-auto">
        <table className="w-full min-w-[580px] text-right text-xs tabular-nums">
          <thead className="text-muted-foreground"><tr><th className="text-left">Hardware address</th>
            <th className="w-2/5 px-4">Queries / s</th><th>Peak / s</th><th>Queries</th><th>Share</th></tr></thead>
          <tbody>{devices.map(({mac, series, queries, peak: maximum}) => {
            const share = queries / Math.max(1, total);
            return <tr className="border-t" key={mac}>
              <th scope="row" className="py-3 text-left font-data font-normal">{mac === "other" ? "Other senders" : mac}</th>
              <td className="px-4"><div role="img" aria-label={`Peak of ${maximum} queries per second for ${mac}`}
                className="flex h-7 items-end gap-px">{series.map((n, i) =>
                  <span key={i} title={`${59-i} seconds ago · ${number(n)} queries`}
                    className={`flex-1 ${!n ? "bg-muted" : share > .8 ? "bg-warning" : "bg-primary"}`}
                    style={{ height: n ? Math.max(8, 100 * n / peak) + "%" : 1 }} />)}</div></td>
              <td>{number(maximum)}</td><td>{number(queries)}</td>
              <td className={share > .8 ? "text-warning" : ""}>{(100 * share).toFixed(1)}%</td>
            </tr>;
          })}</tbody>
        </table>
      </div>}
  </section>;
}

export default function CaptureHealth() {
  const status = useQuery({ queryKey: ["capture-status-live"], queryFn: fetchCaptureStatus, refetchInterval: 3000 });
  const history = useQuery({ queryKey: ["capture-hourly"], queryFn: fetchCaptureHistory, refetchInterval: 30000 });
  const data = status.data;
  if (!data) return <div role="status" className="p-5">{status.isError ? "Capture statistics unavailable. Retrying…" : "Loading capture statistics…"}</div>;
  const utilization = Math.min(100, 100 * data.queue_depth / Math.max(1, data.queue_capacity));
  const hours = new Map(history.data?.map(item => [Date.parse(item.hour), item.count]));
  const current = Math.floor(Date.now() / 3600000) * 3600000;
  const samples = Array.from({ length: 24 }, (_, i) => {
    const hour = current - (23 - i) * 3600000;
    return { hour, count: hours.get(hour) ?? 0 };
  });
  const peak = Math.max(1, ...samples.map(item => item.count));
  const totals = data.totals;
  const stages = data.stage_ms ?? {};
  const latency: [string, Record<string, number> | undefined][] = [
    ["Remote frame age", stages.sensor_ms], ["Queue wait", stages.queue_ms],
    ["Analysis batch", stages.analysis_ms], ["Wait for persistence", stages.persistence_wait_ms],
    ["PostgreSQL state read", stages.database_ms], ["Sightings write", data.write_ms],
    ["Enqueue to processing", data.processing_ms],
  ];
  const warnings = [
    status.isError && "Connection lost. Showing the last available sample.",
    !data.worker_alive && "The processing worker is offline.",
    utilization >= 80 && "The processing queue is approaching capacity.",
    data.queue_bytes >= data.queue_limit_bytes * .8 && "Queued payloads are approaching the memory limit.",
    !!totals.sensor_clock_ahead && "Some remote timestamps are ahead of the collector clock. Check time synchronization.",
    data.low_disk && "Free disk space is below the configured threshold.",
    data.over_limit && "Database and WAL usage reached the configured limit.",
    !!totals.storage_drops && "Sightings were discarded after storage failures.",
    !!totals.export_errors && "PostgreSQL export has failed during this session. Check the collector logs.",
  ].filter(Boolean);
  return <div className="space-y-5 pb-6">
    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
      <span>Rates over the last 10 seconds · Updated {new Date(status.dataUpdatedAt).toLocaleTimeString()}</span>
      <span className={data.worker_alive ? "text-success" : "text-destructive"}>
        ● {data.worker_alive ? "Worker online" : "Worker offline"} · Last batch used {data.active_workers ?? 1} of {data.analysis_workers} analysis workers
      </span>
    </div>
    {warnings.length > 0 && <div role="alert" className="border border-warning/50 bg-warning/10 px-4 py-3 text-sm">{warnings.map(w => <p key={String(w)}>{w}</p>)}</div>}
    <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
      <StatCard label="Incoming / s" value={data.incoming_pps} sub="After duplicate filtering" icon={IconInterfaces} accent="text-info" />
      <StatCard label="Processed / s" value={data.processed_pps} sub={number(data.processed_packets) + " completed"} icon={IconConsole} accent="text-primary" />
      <StatCard label="Recorded / s" value={data.recorded_pps} sub={number(totals.recorded) + " committed"} icon={IconCapture} accent="text-success" />
      <StatCard label="Queue drops" value={data.dropped_packets} sub={number(data.drop_percent) + "% of input this session"} icon={IconNetworkThreats} accent={data.dropped_packets ? "text-warning" : "text-muted-foreground"} />
    </div>
    <div className="grid lg:grid-cols-2 gap-4">
      <section className="border bg-card p-5">
        <div className="flex justify-between items-center"><h2 className="font-semibold">Processing queue</h2>
          <span className="text-sm font-data">{number(data.queue_depth)} / {number(data.queue_capacity)}</span>
        </div>
        <div className="mt-4 h-2 bg-muted overflow-hidden" role="meter" aria-label="Queue utilization" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(utilization)}>
          <div style={{ width: utilization + "%" }} className={"h-full " + (utilization >= 80 ? "bg-warning" : "bg-primary")} />
        </div>
        <div className="mt-2 flex flex-wrap justify-between gap-1 text-xs text-muted-foreground">
          <span>Peak {number(data.peak_queue)}</span>
          <span>Payloads {bytes(data.queue_bytes ?? 0)} / {bytes(data.queue_limit_bytes ?? 0)}</span>
          <span>{number(data.persistence_depth)} batches awaiting persistence</span>
        </div>
        {!!data.dropped_packets && <div className="mt-3 flex flex-wrap gap-x-4 text-xs text-warning">
          {["capacity", "memory", "device", "source", "oversize", "closed"].map(reason =>
            (totals[`dropped_${reason}`] ?? 0) > 0 && <span key={reason}>{reason} drops {number(totals[`dropped_${reason}`])}</span>)}
        </div>}
        <table className="w-full mt-5 text-xs text-right tabular-nums">
          <thead className="text-muted-foreground"><tr><th className="text-left">Latency · ms</th><th>P50</th><th>P95</th><th>P99</th></tr></thead>
          <tbody>{latency.map(([label, values]) => values && (values.p99 ?? 0) > 0 &&
            <tr key={label} className="border-b"><td className="py-2 text-left">{label}</td>
              {["p50", "p95", "p99"].map(k => <td key={k}>{number(values[k])}</td>)}</tr>)}</tbody>
        </table>
      </section>
      <section className="border bg-card p-5">
        <h2 className="font-semibold">Hourly sightings</h2>
        {history.isError ? <p className="mt-4 text-sm">History unavailable</p> :
          <><div className="text-xs text-muted-foreground mt-1">{number(samples.reduce((n, s) => n + s.count, 0))} sightings across 24 hours</div>
          <div className="flex items-end gap-1 h-24 mt-2" role="img" aria-label="Hourly committed sightings">
            {samples.map(({ hour, count }) => <div key={hour} title={new Date(hour).toLocaleString() + " · " + number(count)}
              className={count ? "bg-primary/80 flex-1 hover:bg-primary" : "bg-muted flex-1"} style={{height: Math.max(2, count * 100 / peak) + "%"}} />)}
          </div>
          <div className="flex justify-between text-xs text-muted-foreground mt-1"><span>23 hours ago</span><span>This hour</span></div></>}
      </section>
    </div>
    <DnsBursts devices={data.dns_top ?? []} total={data.dns_total ?? 0} />
    <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
      <Values title="Processing" rows={[
        ["Worker restarts", number(totals.worker_restarts)], ["Analysis fallbacks", number(totals.pool_failures)],
        ["Processing errors", number(data.processing_errors)], ["Write failures", number(totals.write_errors)],
        ["Pending sightings", number(data.pending_sightings)], ["Storage drops", number(totals.storage_drops)],
      ]} />
      <Values title="Resources" rows={[
        ["Process memory", bytes(data.process_rss_bytes)], ["System swap in use", bytes(data.swap_used_bytes)],
        [data.backend === "postgresql" ? "PostgreSQL database" : "SQLite database", bytes(data.database_bytes)],
        ...(data.backend === "postgresql" ? [] : [
          ["Write-ahead log", bytes(data.wal_bytes)],
          ["Database limit", data.database_limit_bytes ? bytes(data.database_limit_bytes) : "Unlimited"],
        ] as [string, string][]),
        [data.backend === "postgresql" ? "Collector disk available" : "Disk available", bytes(data.free_bytes)],
      ]} />
      <section className="border bg-card p-5 md:col-span-2 xl:col-span-1">
        <h2 className="font-semibold">Inputs this session</h2>
        <table className="mt-4 w-full text-right text-xs tabular-nums">
          <thead className="text-muted-foreground"><tr><th className="text-left">Source</th><th>Accepted</th><th>Processed</th><th>Dropped</th></tr></thead>
          <tbody>{Object.entries(data.sources).map(([name, counts]) => <tr key={name} className="border-b">
            <td className="text-left py-2 break-all">{name}</td>
            <td>{number(counts.accepted)}</td><td>{number(counts.processed)}</td><td>{number(counts.dropped)}</td>
          </tr>)}</tbody>
        </table>
        {Object.entries(data.sensor_drops ?? {}).map(([name, drops]) =>
          <p key={name} className="mt-3 text-xs text-muted-foreground break-all">{name} · {number(drops)} sensor send drops at last heartbeat</p>)}
        {!Object.keys(data.sources).length && <p className="text-sm text-muted-foreground mt-4">Waiting for observations</p>}
      </section>
    </div>
  </div>;
}
