import { IconCapture } from "../layout/SidebarIcons";
import { IconProtocols } from "../dashboard/IconProtocols";
import { cn } from "@/lib/utils";
import { protocolColor, protocolName, timeLabel, type Snapshot } from "./packets";

interface ChartProps {
  view: Snapshot;
  protocols: [string, number][];
  selected: string;
  select: (protocol: string) => void;
  paused: boolean;
}

export function StreamCharts({ view, protocols, selected, select, paused }: ChartProps) {
  const peak = Math.max(...view.rates);
  const rate = view.rates[view.rates.length - 1] ?? 0;
  const end = timeLabel(new Date(view.now * 1000).toISOString());
  return (
    <div className="grid shrink-0 border-b bg-card @[720px]:grid-cols-[1.6fr_1fr]">
      <section className="min-w-0 px-4 py-3 @[720px]:border-r @[900px]:px-5">
        <div className="flex items-center gap-2">
          <IconCapture size={19} />
          <h2 className="text-sm font-semibold">Stream activity</h2>
          <span className="ml-auto text-xs text-muted-foreground">Last 60 seconds</span>
        </div>
        <div className="my-2 flex flex-wrap items-baseline gap-1.5 text-xs tabular-nums text-muted-foreground">
          <strong className="text-2xl font-semibold text-foreground">{rate.toLocaleString()}</strong> pkt/s
          <span className="ml-auto">Peak <b className="font-medium text-foreground">{peak.toLocaleString()}/s</b></span>
          <span className="ml-2 border-l pl-3">Session <b className="font-medium text-foreground">{view.total.toLocaleString()}</b></span>
        </div>
        <div role="img" aria-label={`Packets received per second over the minute ending at ${end}. Last second ${rate}, peak ${peak}.`}
          className="relative flex h-12 items-end gap-[2px] border-y border-border @[720px]:h-16">
          <div className="absolute inset-x-0 top-1/2 border-t border-dashed" />
          {view.rates.map((n, i) => (
            <div key={i} className="relative flex h-full flex-1 items-end hover:bg-muted"
              title={`${timeLabel(new Date((view.now - view.rates.length + i) * 1000).toISOString())} · ${n} packets received`}>
              <div className={cn("w-full bg-primary/80", n && "min-h-px", i === view.rates.length - 1 && "bg-primary")}
                style={{ height: `${100 * n / (peak || 1)}%` }} />
            </div>
          ))}
        </div>
        <div className="mt-1 flex justify-between font-mono text-[11px] text-muted-foreground">
          <span>−60s</span><span>−45s</span><span>−30s</span><span>−15s</span><span>{paused ? end : "Now"}</span>
        </div>
      </section>
      <section className="hidden min-w-0 px-4 py-3 @[720px]:block @[900px]:px-5">
        <div className="mb-2 flex items-center gap-2">
          <IconProtocols size={19} />
          <h2 className="text-sm font-semibold">Top protocols</h2>
          <span className="ml-auto text-xs text-muted-foreground">{view.packets.length} buffered</span>
        </div>
        {!protocols.length && <p className="pt-10 text-center text-xs text-muted-foreground">Waiting for protocol data</p>}
        {protocols.slice(0, 4).map(([protocol, count]) => {
          const share = count / view.packets.length;
          return (
            <button key={protocol} type="button" aria-pressed={selected === protocol}
              title={`Filter by ${protocolName(protocol)}`} onClick={() => select(protocol === selected ? "" : protocol)}
              className="grid h-8 w-full grid-cols-[minmax(5rem,1fr)_1.5fr_2rem_3.5rem] items-center gap-2 text-left text-[13px] tabular-nums hover:bg-secondary aria-pressed:bg-primary/10">
              <span className="truncate font-mono font-medium">{protocolName(protocol)}</span>
              <span className="h-2 bg-muted">
                <span className="block h-full" style={{ background: protocolColor(protocol), width: `${share * 100}%` }} />
              </span>
              <span className="text-right">{count}</span>
              <span className="text-right text-muted-foreground">{(share * 100).toFixed(1)}%</span>
            </button>
          );
        })}
      </section>
    </div>
  );
}
