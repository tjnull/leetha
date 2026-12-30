interface DeviceInfo {
  hostname?: string; manufacturer?: string; device_type?: string;
  os_family?: string; os_version?: string; confidence?: number;
  is_randomized_mac?: boolean; correlated_mac?: string;
}

export interface ConsolePacket {
  protocol: string; timestamp: string | null; src_mac: string | null;
  src_ip: string | null; dst_mac: string | null; dst_ip: string | null;
  interface: string | null; network: string | null;
  data: Record<string, string | number | boolean | null>;
  device: DeviceInfo;
  matches?: Array<Record<string, unknown>>;
  alerts?: Array<{ alert_type: string; severity: string; message: string }>;
}

function esc(s: unknown): string { return s == null ? "" : String(s); }

export function formatProtoDetails(protocol: string, data: Record<string, string | number | boolean | null>): Array<[string, string]> {
  if (!data) return [];
  const r: Array<[string, string]> = [];
  const d = (l: string, v: unknown) => { if (v !== undefined && v !== null && v !== "") r.push([l, esc(v)]); };
  switch (protocol) {
    case "arp": d("Op", data.op == 1 ? "Request" : data.op == 2 ? "Reply" : esc(data.op)); d("Target", data.dst_ip ?? data.target_ip); break;
    case "tcp_syn": d("TTL", data.ttl); d("Window", data.window_size); d("MSS", data.mss); d("Port", data.dst_port); break;
    case "dhcpv4": d("Type", data.message_type); d("Hostname", data.hostname); d("Opt55", data.opt55); d("Vendor", data.opt60); break;
    case "dhcpv6": d("Type", data.message_type); d("ORO", data.oro); d("DUID", data.duid); break;
    case "dns": d("Query", data.query_name); d("Type", data.query_type_name ?? data.query_type); break;
    case "mdns": d("Service", data.service_type); d("Name", data.name); break;
    case "ssdp": d("Server", data.server); d("ST", data.st); break;
    case "netbios": d(esc(data.query_type).toUpperCase() || "Query", data.query_name); break;
    case "tls": d("JA3", data.ja3_hash); d("JA4", data.ja4); d("SNI", data.sni); break;
    case "icmpv6": d("Type", esc(data.icmpv6_type).replace(/_/g, " ")); d("Target", data.target); break;
    case "banner": if (data.banner) d("Banner", esc(data.banner).substring(0, 80)); break;
  }
  return r;
}

export const CAPACITY = 200;
export const PAGE_SIZE = 50;
export const WINDOW = 60;
export type Packet = ConsolePacket & { id: number };

export function timeLabel(timestamp: string | null) {
  if (!timestamp) return "—";
  const date = new Date(timestamp);
  return Number.isNaN(date.valueOf()) ? "—" : date.toTimeString().slice(0, 8);
}

export function protocolName(protocol: string) {
  return protocol.replace(/_/g, " ").toUpperCase();
}

const protocolColors = new Map([
  ["arp", "primary"], ["tcp_syn", "info"], ["dns", "violet"], ["dns_answer", "violet"],
  ["mdns", "warning"], ["ssdp", "success"], ["dhcpv4", "success"], ["dhcpv6", "success"],
  ["tls", "info"], ["icmpv6", "primary"], ["lldp", "warning"], ["http_useragent", "info"],
]);

export const commonProtocols = [...protocolColors.keys(), "netbios", "ip_observed", "banner", "cdp", "stp", "snmp"];

export function protocolColor(protocol: string) {
  return `hsl(var(--${protocolColors.get(protocol) ?? "muted-foreground"}))`;
}

export function rank(values: (string | null)[]) {
  const counts = new Map<string, number>();
  for (const value of values) if (value) counts.set(value, (counts.get(value) ?? 0) + 1);
  return Array.from(counts).sort(([a, x], [b, y]) => y - x || a.localeCompare(b));
}

export const noFilters = { query: "", protocol: "", mac: "", ip: "", alerts: false };
export type Filters = typeof noFilters;

export function filterPackets(packets: Packet[], filters: Filters) {
  const query = filters.query.trim().toLowerCase();
  const mac = filters.mac.trim().toLowerCase();
  const ip = filters.ip.trim().toLowerCase();
  return packets.filter(p => {
    if (filters.protocol && p.protocol !== filters.protocol) return false;
    if (filters.alerts && !p.alerts?.length) return false;
    if (mac && ![p.src_mac, p.dst_mac].some(v => v?.toLowerCase().includes(mac))) return false;
    if (ip && ![p.src_ip, p.dst_ip].some(v => v?.toLowerCase().includes(ip))) return false;
    return !query || [p.protocol, protocolName(p.protocol), p.src_mac, p.dst_mac, p.src_ip, p.dst_ip,
      p.interface, p.network, ...Object.values(p.device ?? {}), ...Object.keys(p.data ?? {}), ...Object.values(p.data ?? {}),
      ...(p.alerts ?? []).flatMap(a => Object.values(a)), ...(p.matches ?? []).flatMap(m => Object.values(m)),
    ].some(v => v != null && String(v).toLowerCase().includes(query));
  });
}

// Use receipt time, not capture timestamps. Imported files can contain historical packets.
// Keep counts independently so high traffic cannot truncate the minute-long chart.
export class PacketBuffer {
  private packets: Packet[] = [];
  private seconds = new Map<number, number>();
  private sequence = 0;
  total = 0;

  add(packet: ConsolePacket, second: number) {
    this.total++;
    if (this.packets.length === CAPACITY) this.packets.shift();
    this.packets.push({ ...packet, id: ++this.sequence });
    if (!this.seconds.has(second)) {
      for (const t of this.seconds.keys()) if (t < second - WINDOW || t > second) this.seconds.delete(t);
    }
    this.seconds.set(second, (this.seconds.get(second) ?? 0) + 1);
  }

  clear() {
    this.packets = [];
    this.seconds.clear();
    this.total = 0;
  }

  snapshot(now: number) {
    return {
      total: this.total, now, packets: this.packets.slice(),
      rates: Array.from({ length: WINDOW }, (_, i) => this.seconds.get(now - WINDOW + i) ?? 0),
    };
  }
}

export type Snapshot = ReturnType<PacketBuffer["snapshot"]>;
