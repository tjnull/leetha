import { useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { ArrowRight, ChevronLeft, ChevronRight, Network, Search, X } from "lucide-react";
import { DeviceDrawer } from "@/components/shared/DeviceDrawer";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { Input } from "@/components/ui/input";
import { fetchSubnets, type AddressState, type SubnetCell, type SubnetReport } from "@/lib/api";
import { cn } from "@/lib/utils";

const states = {
  identified: { label: "Identified", color: "text-success", tile: "bg-success/20 text-success border-success/40 font-semibold" },
  discovered: { label: "Discovered", color: "text-info", tile: "bg-info/20 text-info border-info/40 font-semibold" },
  local: { label: "This adapter", color: "text-violet", tile: "bg-violet/25 text-violet border-violet/60 font-bold" },
  unseen: { label: "Not observed", color: "text-muted-foreground", tile: "bg-secondary/50 border-transparent text-muted-foreground" },
  reserved: { label: "Reserved", color: "text-muted-foreground", tile: "border-border text-muted-foreground bg-[repeating-linear-gradient(135deg,transparent_0_3px,var(--color-muted)_3px_5px)]" },
};
const categories = ["identified", "discovered", "local", "unseen"] as const;
const hint = "text-[11px] font-semibold uppercase tracking-wider text-muted-foreground";
const select = "min-w-0 max-w-full truncate border bg-card px-3 h-9 text-sm focus-visible:outline-primary";
function number(n: string | number) {
  const exact = BigInt(n);
  return exact > 999999999999n ? Number(n).toExponential(2) : exact.toLocaleString();
}

export default function Subnets() {
  const [params, setParams] = useSearchParams();
  const { data, isError, refetch } = useQuery({
    queryKey: ["subnets", params.toString()], queryFn: () => fetchSubnets(params),
    refetchInterval: 60000, staleTime: 20000,
  });
  if (!data) return isError ? (
    <div role="alert">Could not load subnet coverage. <Button variant="outline" onClick={() => refetch()}>Retry</Button></div>
  ) : <p role="status" className="text-muted-foreground">Loading connected networks…</p>;
  if (!data.networks.length) return (
    <div className="border bg-card p-8 text-center space-y-3">
      <Network className="mx-auto text-muted-foreground" />
      <h2 className="font-semibold">No connected subnets</h2>
      <p className="text-sm text-muted-foreground">Connect an adapter with an IPv4 or IPv6 address and network mask.</p>
      <Button asChild variant="outline"><Link to="/adapters">View adapters</Link></Button>
    </div>
  );
  const active = data.networks[data.selected ?? -1];
  const change = (index: number, address?: string) => {
    const item = data.networks[index];
    if (item) setParams({ interface: item.interface, network: item.network, ...(address ? { address } : {}) });
  };

  return (
    <div className="@container min-w-0 space-y-4">
      <div className="flex flex-wrap items-end gap-3">
        <label className="grid gap-1.5 min-w-0 flex-1 basis-64">
          <span className={hint}>Connected network</span>
          <select className={select} aria-label="Connected network" value={data.selected ?? -1}
            onChange={e => change(Number(e.target.value))}>
            {!active && <option disabled value={-1}>Choose a network</option>}
            {data.networks.map((item, i) => <option key={i} value={i}>{item.interface} · {item.network}</option>)}
          </select>
        </label>
        {active && <div className="min-w-0 flex-1 basis-44 text-xs pb-1">
          <div className="flex items-center gap-2"><i className={cn("size-2", active.capturing ? "bg-success" : "bg-muted-foreground")} />
            {active.capturing ? "Capturing" : "Capture idle"}</div>
          <div className="mt-1 break-all font-mono text-muted-foreground">{active.local.join(", ")}</div>
        </div>}
        <form key={params.toString()} className="flex min-w-0 flex-1 basis-64 gap-2" onSubmit={event => {
          event.preventDefault();
          const address = String(new FormData(event.currentTarget).get("address")).trim();
          if (active) change(data.selected!, address);
          else setParams(address ? { address } : {});
        }}>
          <div className="relative flex-1 min-w-0">
            <Search size={15} className="absolute left-3 top-3 text-muted-foreground" />
            <Input aria-label="IP address" name="address" placeholder="Jump to IP address" className="pl-9 bg-card"
              defaultValue={params.get("address") ?? ""} />
          </div>
          <Button type="submit" variant="outline">Go <ArrowRight /></Button>
        </form>
      </div>
      {isError && <p role="alert" className="text-warning">Refresh failed. Showing the last available map.</p>}
      {data.error && <div role="alert" className="flex flex-wrap items-center gap-3 border p-4 text-sm">
        {data.error}<Button variant="outline" onClick={() => setParams({})}>Reset map</Button>
      </div>}
      {data.map && active && <AddressMap key={params.toString()} map={data.map} network={active.network}
        jump={address => change(data.selected!, address)} />}
    </div>
  );
}

function AddressMap({ map, network, jump }: {
  map: NonNullable<SubnetReport["map"]>; network: string; jump: (ip: string) => void;
}) {
  const [selected, setSelected] = useState<string | null>(map.focus);
  const [filter, setFilter] = useState<AddressState | null>(null);
  const [drawer, setDrawer] = useState<string | null>(null);
  const [sheet, setSheet] = useState(false);
  const panel = useRef<HTMLDivElement>(null);
  function inspect(ip: string) {
    setSelected(ip);
    if (panel.current && getComputedStyle(panel.current).display === "none") setSheet(true);
  }
  const { counts, cells } = map;
  const observed = cells.filter(c => c.hosts.length > 0);
  const chosen = cells.find(c => c.ip === selected) ?? observed[0] ?? cells.find(c => c.state === "local") ?? cells[0]!;
  const seen = counts.identified + counts.discovered + counts.local;
  const percent = 100 * seen / Number(map.capacity);
  const multi = map.previous || map.next;
  const first = cells[0]!;
  const last = cells[cells.length - 1]!;
  const v6 = first.ip.includes(":");
  const reserved = cells.filter(c => c.state === "reserved");
  return (
    <>
      <section className="border bg-card" aria-label="Subnet coverage">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 p-4 pb-3">
          <h2 className="text-sm font-semibold">Address coverage</h2>
          <span className="text-xs text-muted-foreground break-all">{network}</span>
          <span className="ml-auto min-w-0 break-all text-sm tabular-nums">{number(seen)} of {number(map.capacity)}
            <span className="ml-2 font-semibold text-primary">{percent === 0 ? 0 : percent < .1 ? "<0.1" : Number(percent.toFixed(1))}%</span>
          </span>
        </div>
        <div className="mx-4 h-1.5 flex bg-muted" aria-hidden="true">
          {categories.slice(0, 3).map(key => <div key={key} className={cn(states[key].color, "bg-current")}
            style={{ width: (Number(counts[key]) * 100 / Number(map.capacity)) + "%" }} />)}
        </div>
        <div className="grid grid-cols-2 @[640px]:grid-cols-4 gap-px bg-border mt-4 border-t">
          {categories.map(key => (
            <button key={key} aria-pressed={filter === key} onClick={() => setFilter(filter === key ? null : key)}
              className={cn("min-w-0 flex flex-wrap items-center gap-x-3 gap-y-1 bg-card py-3 px-4 text-left hover:bg-accent",
                filter === key && "bg-accent ring-1 ring-inset ring-primary")}>
              <span className="flex items-center gap-2 text-xs text-muted-foreground">
                <i className={cn("size-2.5 bg-current", states[key].color)} />{states[key].label}</span>
              <strong title={BigInt(counts[key]).toLocaleString()} className="ml-auto tabular-nums font-semibold text-lg break-all">{number(counts[key])}</strong>
            </button>
          ))}
        </div>
      </section>
      <div className="grid min-w-0 gap-4 @[910px]:grid-cols-[minmax(0,1fr)_minmax(17rem,28%)]">
        <section className="min-w-0 border bg-card p-3 @[580px]:p-4 self-start">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div className="min-w-0">
              <h2 className="font-mono text-sm font-semibold break-all">{first.ip} – {last.ip}</h2>
              <div className="text-xs text-muted-foreground mt-1">{v6 ? "Last byte in hexadecimal" : "Last octet"} · Select an address for details</div>
            </div>
            {multi && <div className="flex min-w-0 max-w-full items-center gap-1">
              <Button size="icon-sm" variant="outline" aria-label="Previous block" disabled={!map.previous} onClick={() => jump(map.previous!)}><ChevronLeft /></Button>
              <select aria-label="Blocks with observations or local addresses" className={cn(select, "h-8 w-40 text-xs")}
                value="" onChange={e => jump(e.target.value)}>
                <option value="" disabled>Observed blocks ({map.blocks.length})</option>
                {map.blocks.map(ip => <option key={ip} value={ip}>{ip}</option>)}
              </select>
              <Button size="icon-sm" variant="outline" aria-label="Next block" disabled={!map.next} onClick={() => jump(map.next!)}><ChevronRight /></Button>
            </div>}
          </div>
          {filter && <button onClick={() => setFilter(null)} className="mb-3 flex items-center gap-2 text-xs text-primary">
            Highlighting {states[filter].label.toLowerCase()} · {cells.filter(c => c.state === filter).length} in view <X size={14} />
          </button>}
          <div className={cn("grid gap-1", cells.length <= 4 ? "grid-cols-4" :
            cells.length <= 8 ? "grid-cols-8" : "grid-cols-8 @[540px]:grid-cols-16")}>
            {cells.map(cell => {
              const label = [cell.ip, cell.reserved ?? states[cell.state].label,
                ...cell.hosts.map(host => host.hostname || host.vendor || host.mac)].join(" · ");
              return <button key={cell.ip} type="button" aria-label={label} title={label}
                aria-pressed={chosen.ip === cell.ip} onClick={() => inspect(cell.ip)}
                className={cn("relative h-8 border font-mono text-[11px] @[680px]:text-xs hover:ring-1 hover:ring-foreground focus-visible:z-10 focus-visible:outline-primary",
                  states[cell.state].tile, filter && filter !== cell.state && "opacity-30 hover:opacity-100",
                  chosen.ip === cell.ip && "ring-2 ring-foreground opacity-100")}>
                {cell.suffix}
                {cell.hosts.length > 1 && <span className="absolute right-0.5 top-0.5 size-1.5 bg-warning" />}
              </button>;
            })}
          </div>
          <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
            {reserved.map(c => <span key={c.ip}>{c.reserved} · {c.ip}</span>)}
            {cells.some(c => c.hosts.length > 1) && <span><i className="mr-1 inline-block size-2 bg-warning" />Multiple MACs</span>}
          </div>
        </section>
        <aside className="min-w-0 space-y-4">
          <div ref={panel} className="hidden @[910px]:block">
            <AddressDetails cell={chosen} open={setDrawer} />
          </div>
          <div className="border bg-card">
            <h3 className="flex justify-between border-b px-4 py-3 text-sm font-semibold">Hosts in view
              <span className="text-muted-foreground">{observed.reduce((sum, cell) => sum + cell.hosts.length, 0)}</span></h3>
            <div className="max-h-72 overflow-y-auto divide-y">
              {!observed.length && <p className="p-4 text-sm text-muted-foreground">No retained sightings for this block.</p>}
              {observed.map(c => c.hosts.map(host => (
                <button key={c.ip + host.mac} onClick={() => inspect(c.ip)} className={cn("w-full text-left flex items-center px-4 py-2.5 gap-3 hover:bg-accent",
                  c.ip === chosen.ip && "bg-primary/10")}>
                  <i className={cn("size-2 shrink-0 bg-current", states[c.state].color)} />
                  <span className="min-w-0 flex-1"><span className="block truncate text-sm">{host.hostname || host.vendor || host.mac}</span>
                    <span className="block truncate font-mono text-xs text-muted-foreground">{c.ip}</span></span>
                  <ChevronRight size={14} className="text-muted-foreground" />
                </button>
              )))}
            </div>
          </div>
        </aside>
      </div>
      <p className="text-xs leading-relaxed text-muted-foreground">Passive observations only. Identification uses a hostname, vendor, category or platform.
        Missing observations do not establish that an address is unused. Older records can expire with retention.</p>
      <Sheet open={sheet} onOpenChange={setSheet}>
        <SheetContent side="bottom" aria-describedby={undefined} className="max-h-[80dvh] overflow-y-auto">
          <SheetTitle className="sr-only">Address details</SheetTitle>
          <AddressDetails cell={chosen} open={mac => { setSheet(false); setDrawer(mac); }} />
        </SheetContent>
      </Sheet>
      <DeviceDrawer mac={drawer} open={!!drawer} onClose={() => setDrawer(null)} />
    </>
  );
}

function AddressDetails({ cell, open }: { cell: SubnetCell; open: (mac: string) => void }) {
  return <section className="border bg-card p-4 space-y-3 break-words" aria-live="polite" aria-label="Address details">
    <div className={cn("flex items-center gap-2 text-xs font-medium", states[cell.state].color)}>
      <i className="size-2.5 bg-current" />{cell.reserved ?? states[cell.state].label}
    </div>
    <h3 className="break-all font-mono text-lg font-semibold">{cell.ip}</h3>
    {cell.state === "unseen" && <p className="text-sm text-muted-foreground">No retained source sightings for this address on this adapter. A quiet host may still be present.</p>}
    {cell.state === "local" && <p className="text-sm text-muted-foreground">Assigned to the selected adapter.</p>}
    {cell.reserved && <p className="text-sm text-muted-foreground">Excluded from host coverage.</p>}
    {cell.hosts.length > 1 && <p className="text-xs text-warning">Multiple MACs recorded. Addresses can be reassigned.</p>}
    {cell.hosts.map(host => <div key={host.mac} className="border-t pt-3 space-y-2">
      <div className="font-medium text-sm">{host.hostname || host.vendor || "Unidentified host"}</div>
      <p className="font-mono text-xs text-muted-foreground">{host.mac}</p>
      <p className="text-sm">{[host.hostname && host.vendor, host.category?.replace(/_/g, " "), host.platform].filter(Boolean).join(" · ")}</p>
      <p className="text-xs text-muted-foreground">{host.inferred ? "Inventory match · Host last seen" : "Last observed"} {new Date(host.last_seen).toLocaleString()}</p>
      <Button size="sm" variant="outline" className="w-full" onClick={() => open(host.mac)}>View host <ArrowRight /></Button>
    </div>)}
  </section>;
}
