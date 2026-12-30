import { useState } from "react";
import { Search, X } from "lucide-react";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { deviceName, matches, type Device, type MapItem } from "./graph";
import { deviceArtwork, MapIcon } from "./MapIcon";

interface SearchProps {
  devices: Device[];
  locate: (id: string) => void;
}

function Result({ device, locate }: { device: Device; locate: SearchProps["locate"] }) {
  return (
    <button onClick={() => locate(device.id)} className="flex w-full items-center gap-3 px-3 py-2 text-left hover:bg-secondary focus-visible:bg-secondary">
      <MapIcon artwork={deviceArtwork(device)} size={26} />
      <span className="min-w-0 flex-1">
        <span className="block truncate text-sm font-medium">{deviceName(device)}</span>
        <span className="block truncate font-mono text-xs text-muted-foreground">{device.ip ?? device.id}</span>
      </span>
      <span className="text-xs text-muted-foreground">{device.is_online == null ? "Unknown" : device.is_online ? "Online" : "Offline"}</span>
    </button>
  );
}

export function DeviceSearch({ devices, locate }: SearchProps) {
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const results = open && query.trim() ? devices.filter(d => matches(d, query)) : [];
  function choose(id: string) {
    locate(id);
    setQuery("");
    setOpen(false);
  }
  return (
    <div className="relative w-full min-w-0 @[680px]:max-w-80 @[680px]:flex-1"
      onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false); }}
      onKeyDown={e => { if (e.key === "Escape") { setQuery(""); setOpen(false); e.stopPropagation(); } }}>
      <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" size={15} />
      <Input value={query} onChange={e => { setQuery(e.target.value); setOpen(true); }}
        onFocus={() => setOpen(true)} onKeyDown={e => {
          if (e.key === "Enter" && results[0]) choose(results[0].id);
        }}
        className="h-9 bg-background pl-9 pr-7" placeholder="Find by name, IP or MAC" aria-label="Find device" />
      {query && <button className="absolute right-2 top-1/2 -translate-y-1/2" onClick={() => setQuery("")} aria-label="Clear search"><X size={15} /></button>}
      {open && query.trim() && (
        <div className="absolute top-full z-30 mt-1 max-h-[55dvh] w-full divide-y overflow-y-auto border bg-popover">
          <div role="status" className="px-3 py-2 text-xs text-muted-foreground">
            {results.length ? `${results.length > 10 ? "First 10 of " : ""}${results.length} matching devices` : "No matches in the current filters"}
          </div>
          {results.slice(0, 10).map(device => <Result key={device.id} device={device} locate={choose} />)}
        </div>
      )}
    </div>
  );
}

interface GroupProps {
  group: Extract<MapItem, { members: Device[] }>;
  close: () => void;
  locate: SearchProps["locate"];
}

export function GroupDialog({ group, close, locate }: GroupProps) {
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(40);
  const results = group.members.filter(d => matches(d, query));
  return (
    <Dialog open onOpenChange={value => { if (!value) close(); }}>
      <DialogContent className="max-h-[90dvh] gap-3 bg-card">
        <DialogTitle className="pr-6">{group.subnet || "Devices without a subnet"}</DialogTitle>
        <DialogDescription className="break-words">
          {group.members.length} devices under {deviceName(group.parent)} · {group.members.filter(d => d.is_online).length} online.
          Select a device to locate it on the map.
        </DialogDescription>
        <Input value={query} onChange={e => { setQuery(e.target.value); setLimit(40); }} aria-label="Search group" placeholder="Find in group" />
        <div className="max-h-[50dvh] divide-y overflow-y-auto border">
          {results.slice(0, limit).map(device => <Result key={device.id} device={device} locate={locate} />)}
          {results.length === 0 && <p className="p-4 text-sm text-muted-foreground">No matching devices</p>}
          {results.length > limit && <Button variant="ghost" className="w-full" onClick={() => setLimit(limit + 40)}>Show more</Button>}
        </div>
      </DialogContent>
    </Dialog>
  );
}
