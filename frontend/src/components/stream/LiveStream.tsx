import { memo, useMemo, useRef, useState } from "react";
import { ArrowRight, ChevronLeft, ChevronRight, Filter, Pause, Play, Search, Trash2, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import { IconConsole } from "../layout/SidebarIcons";
import { getDeviceIcon } from "../topology/icons";
import { CAPACITY, commonProtocols, filterPackets, noFilters, PAGE_SIZE, protocolColor, protocolName, rank, timeLabel, type Filters, type Packet } from "./packets";
import { PacketDetails, summary } from "./PacketDetails";
import { StreamCharts } from "./StreamCharts";
import type { useStream } from "./useStream";

const columns = "grid items-center gap-x-3 px-4 @[900px]:px-5 @[720px]:grid-cols-[4.5rem_6rem_1fr_1fr_1.4fr] @[960px]:grid-cols-[4.5rem_6rem_1.1fr_1.1fr_1fr_1.35fr]";

const PacketRow = memo(function PacketRow({ packet: p, inspect }: { packet: Packet; inspect: (p: Packet) => void }) {
  const source = p.src_ip || p.src_mac || "—";
  const destination = p.dst_ip || (p.dst_mac?.toLowerCase() === "ff:ff:ff:ff:ff:ff" ? "Broadcast" : p.dst_mac) || "—";
  const device = p.device;
  const DeviceIcon = getDeviceIcon(device?.device_type);
  const host = device?.hostname || device?.manufacturer || device?.device_type || "—";
  const alert = p.alerts?.find(a => /high|critical/i.test(a.severity)) ?? p.alerts?.[0];
  const details = alert ? `${alert.severity} · ${alert.message}` : summary(p);
  return (
    <button type="button" onClick={() => inspect(p)}
      className={cn(columns, "group w-full grid-cols-[4.5rem_minmax(0,1fr)] gap-y-1 border-b border-border/70 py-2.5 text-left text-[13px] leading-[18px] hover:bg-card focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary @[720px]:grid-rows-1 @[720px]:py-3")}>
      <span className="font-mono text-muted-foreground">{timeLabel(p.timestamp)}</span>
      <span className="flex min-w-0 items-center gap-2 font-mono font-semibold">
        <span className="size-2 shrink-0" style={{ background: protocolColor(p.protocol) }} />
        <span className="truncate">{protocolName(p.protocol)}</span>
      </span>
      <span className="col-span-2 flex min-w-0 items-center gap-2 font-mono @[720px]:contents">
        <span className="truncate" title={source}>{source}</span>
        <ArrowRight size={12} className="shrink-0 text-muted-foreground @[720px]:hidden" />
        <span className="truncate" title={destination}>{destination}</span>
      </span>
      <span className="hidden min-w-0 items-center gap-2 @[960px]:flex">
        {host !== "—" && <DeviceIcon size={18} className="shrink-0" />}
        <span className="truncate" title={host}>{host}</span>
      </span>
      <span className="col-span-2 flex min-w-0 items-center gap-1 @[720px]:col-auto">
        <span title={details} className={cn("truncate text-muted-foreground", alert && "font-medium text-warning",
          alert && /high|critical/i.test(alert.severity) && "text-destructive")}>{details}</span>
        <ChevronRight size={13} className="ml-auto shrink-0 text-muted-foreground group-hover:text-primary" />
      </span>
    </button>
  );
});

export function LiveStream({ stream, filters, change }: {
  stream: ReturnType<typeof useStream>; filters: Filters; change: (v: Filters) => void;
}) {
  const { view, paused, pending, status, pause, resume, clear } = stream;
  const [expanded, expand] = useState(!!(filters.mac || filters.ip || filters.alerts));
  const [charts, showCharts] = useState(true);
  const [page, setPage] = useState(0);
  const [inspecting, inspect] = useState<Packet | null>(null);
  const list = useRef<HTMLDivElement>(null);
  const protocols = useMemo(() => rank(view.packets.map(p => p.protocol)), [view.packets]);
  const matches = useMemo(() => filterPackets(view.packets, filters).reverse(), [view.packets, filters]);
  const filtered = Object.values(filters).some(Boolean);
  const offset = page * PAGE_SIZE;
  const rows = matches.slice(offset, offset + PAGE_SIZE);
  const connected = status === "Connected";
  function move(index: number) {
    setPage(index);
    if (list.current) list.current.scrollTop = 0;
  }
  function update(values: Partial<Filters>) {
    move(0);
    change({ ...filters, ...values });
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {charts && <StreamCharts view={view} protocols={protocols} selected={filters.protocol} paused={paused}
        select={protocol => update({ protocol })} />}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-4 py-3 @[900px]:px-5">
        <div className="relative min-w-0 basis-full @[610px]:flex-1">
          <Search size={15} className="absolute left-3 top-2.5 text-muted-foreground" />
          <Input type="search" className="h-9 bg-background pl-9 text-sm" aria-label="Search packets"
            value={filters.query} onChange={e => update({ query: e.target.value })} placeholder="Search hosts, IPs or fields" />
        </div>
        <select value={filters.protocol} onChange={e => update({ protocol: e.target.value })} aria-label="Protocol"
          className="h-9 min-w-0 flex-1 border border-input bg-background px-2 text-xs focus:border-primary @[610px]:w-34 @[610px]:flex-none">
          <option value="">All protocols</option>
          {Array.from(new Set([...commonProtocols, ...protocols.map(([name]) => name), filters.protocol])).filter(Boolean).sort().map(name =>
            <option key={name} value={name}>{protocolName(name)}</option>)}
        </select>
        <Button variant="outline" className="gap-1.5 px-2 text-xs aria-expanded:bg-secondary" aria-label="Filters" aria-expanded={expanded}
          onClick={() => expand(!expanded)}><Filter /><span className="hidden @[366px]:inline">Filters</span>
          {(filters.mac || filters.ip || filters.alerts) && <span className="size-1.5 bg-primary" />}</Button>
        <Button className="gap-1.5 px-2 text-xs" variant={paused ? "default" : "outline"}
          title={paused ? "Return to the newest packets" : "Freeze this view while capture continues"}
          onClick={() => { if (paused) { move(0); resume(); } else pause(); }}>
          {paused ? <Play /> : <Pause />}{paused ? "Resume" : "Pause"}
        </Button>
        <Button variant="outline" size="icon" title="Clear buffered packets, chart and session count" aria-label="Clear stream history"
          onClick={() => { clear(); move(0); }}><Trash2 /></Button>
        {expanded && (
          <div className="flex w-full flex-wrap items-center gap-2">
            <Input className="h-8 min-w-28 flex-1 font-mono text-xs" placeholder="IP address" aria-label="IP address"
              value={filters.ip} onChange={e => update({ ip: e.target.value })} />
            <Input className="h-8 min-w-28 flex-1 font-mono text-xs" placeholder="MAC address" aria-label="MAC address"
              value={filters.mac} onChange={e => update({ mac: e.target.value })} />
            <label className="flex items-center gap-2 text-xs">
              <input type="checkbox" className="accent-primary" checked={filters.alerts} onChange={e => update({ alerts: e.target.checked })} />
              Alerts only
            </label>
          </div>
        )}
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-3 px-4 py-2 text-xs text-muted-foreground @[900px]:px-5">
        <span role="status" className={cn("flex items-center gap-2", connected ? "text-success" : "text-warning")}>
          <span className="size-2 bg-current" />{status}
        </span>
        {paused && <span className="text-warning" title={`Resume shows the latest ${CAPACITY} packets`}>Paused · {pending.toLocaleString()} new</span>}
        {filtered && <button className="flex items-center gap-1 text-primary" onClick={() => update(noFilters)}><X size={13} />Reset filters</button>}
        <button className="ml-auto hover:text-foreground" aria-expanded={charts} onClick={() => showCharts(!charts)}>
          {charts ? "Hide charts" : "Show charts"}
        </button>
      </div>
      <div className={cn(columns, "hidden border-y bg-card py-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground @[720px]:grid")}>
        <span>Time ↓</span><span>Protocol</span><span>Source</span><span>Destination</span>
        <span className="hidden @[960px]:block">Device</span><span>Details</span>
      </div>
      <div ref={list} onScroll={e => { if (e.currentTarget.scrollTop > 12 && !paused) pause(); }}
        className="min-h-32 flex-1 overflow-y-auto [overflow-anchor:none]" aria-label="Packets, newest first" role="region">
        {rows.map(packet => <PacketRow key={packet.id} packet={packet} inspect={inspect} />)}
        {!rows.length && (
          <div className="flex h-full flex-col items-center justify-center gap-2 px-4 text-center text-sm">
            <IconConsole size={28} />
            <p>{filtered ? "No buffered packets match" : paused ? "Stream view paused" : connected ? "Waiting for packets" : "Connecting to the packet stream"}</p>
            {filtered && <button className="text-xs text-primary" onClick={() => update(noFilters)}>Clear all filters</button>}
          </div>
        )}
      </div>
      <div className="flex shrink-0 items-center justify-between gap-2 border-t bg-card px-4 py-1.5 text-xs text-muted-foreground @[900px]:px-5">
        <span className="tabular-nums">{rows.length ? `${offset + 1}–${offset + rows.length} of ${matches.length}` : "0"} {filtered ? "matching" : "buffered"}
          <span className="hidden @[620px]:inline"> · Newest first · Scroll to pause</span>
        </span>
        <div className="flex items-center">
          <Button size="sm" variant="ghost" className="text-xs" disabled={!page} onClick={() => move(page - 1)}><ChevronLeft />Newer</Button>
          <Button size="sm" variant="ghost" className="text-xs" disabled={offset + PAGE_SIZE >= matches.length}
            onClick={() => { pause(); move(page + 1); }}>Older<ChevronRight /></Button>
        </div>
      </div>
      {inspecting && <PacketDetails packet={inspecting} close={() => inspect(null)} />}
    </div>
  );
}
