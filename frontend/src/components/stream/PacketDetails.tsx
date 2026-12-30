import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "../ui/sheet";
import { cn } from "@/lib/utils";
import { formatProtoDetails, protocolName, type Packet } from "./packets";

function Fields({ title, fields }: { title: string; fields: Record<string, unknown> }) {
  const rows = Object.entries(fields).filter(([, value]) => value != null && value !== "");
  if (!rows.length) return null;
  return (
    <section className="border-t px-5 py-4">
      <h3 className="mb-3 text-sm font-semibold">{title}</h3>
      <dl className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-x-3 gap-y-2 text-[13px] [overflow-wrap:anywhere]">
        {rows.map(([name, value]) => (
          <div key={name} className="contents">
            <dt className="text-muted-foreground">{name.replace(/_/g, " ")}</dt>
            <dd className="select-text font-mono">{String(value)}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

export function summary(packet: Packet) {
  const fields = formatProtoDetails(packet.protocol, packet.data);
  return fields.map(([label, value]) => `${label} ${value}`).join(" · ")
    || Object.entries(packet.data ?? {}).filter(([, v]) => v != null).slice(0, 2).map(([k, v]) => `${k} ${v}`).join(" · ")
    || packet.interface || "—";
}

export function PacketDetails({ packet, close }: { packet: Packet; close: () => void }) {
  const device = packet.device ?? {};
  return (
    <Sheet open onOpenChange={open => { if (!open) close(); }}>
      <SheetContent className="block w-full overflow-y-auto bg-background sm:max-w-lg">
        <SheetHeader className="p-5">
          <SheetTitle className="break-all pr-6">{protocolName(packet.protocol)} packet</SheetTitle>
          <SheetDescription className="break-all">{packet.timestamp || "Timestamp unavailable"}</SheetDescription>
        </SheetHeader>
        {packet.alerts?.map((alert, i) => (
          <div key={i} className={cn("mx-5 mb-4 break-words border-l-2 border-current bg-current/10 p-3 text-sm",
            /critical|high/i.test(alert.severity) ? "text-destructive" : "text-warning")}>
            <b>{alert.severity} · {alert.alert_type}</b><p>{alert.message}</p>
          </div>
        ))}
        <Fields title="Endpoints" fields={{ "Source IP": packet.src_ip, "Source MAC": packet.src_mac,
          "Destination IP": packet.dst_ip, "Destination MAC": packet.dst_mac, Interface: packet.interface, Network: packet.network }} />
        <Fields title="Source device" fields={{ Hostname: device.hostname, Manufacturer: device.manufacturer,
          Type: device.device_type, OS: device.os_family, Version: device.os_version,
          Confidence: device.confidence != null ? `${device.confidence}%` : null,
          "Randomized MAC": device.is_randomized_mac, "Correlated MAC": device.correlated_mac }} />
        <Fields title="Packet fields" fields={packet.data ?? {}} />
        {packet.matches?.map((m, i) => <Fields key={i} title={`Evidence match ${i + 1}`} fields={m} />)}
      </SheetContent>
    </Sheet>
  );
}
