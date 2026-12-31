import type { TopologyGraph } from "@/lib/api";

export type Device = TopologyGraph["nodes"][number];
export type Link = TopologyGraph["edges"][number];
export type MapItem = { id: string; device: Device } | DeviceGroup;
export interface DeviceGroup {
  id: string; members: Device[]; subnet: string | null; kind: string; parent: Device;
}

export function deviceName(d: Device) {
  if (d.id === "internet") return "Internet";
  return d.hostname || d.manufacturer || d.ip || d.id;
}

export function role(d: Device) {
  if (d.is_gateway) return "Gateway";
  if (d.is_core_switch) return "Core switch";
  return (d.type || "Unknown").replace(/_/g, " ");
}

export function matches(d: Device, query: string) {
  const term = query.trim().toLowerCase();
  return !term || [deviceName(d), d.ip, d.id, d.manufacturer, d.subnet, role(d), ...(d.all_ips ?? [])]
    .some(value => value?.toLowerCase().includes(term));
}

export const linkStyles: Record<string, { label: string; color: string; dash?: string }> = {
  wan_link: { label: "WAN", color: "hsl(var(--warning))" },
  trunk_link: { label: "Trunk", color: "hsl(var(--info))" },
  infra_link: { label: "Infrastructure", color: "hsl(var(--info))" },
  vlan_link: { label: "VLAN", color: "hsl(var(--info))", dash: "8 4" },
  lldp: { label: "LLDP", color: "hsl(var(--primary))" },
  wireless_link: { label: "Wireless", color: "hsl(var(--primary))", dash: "7 5" },
  vm_link: { label: "Virtual", color: "hsl(var(--violet))", dash: "4 4" },
  client_link: { label: "Client", color: "hsl(var(--muted-foreground))" },
  manual_link: { label: "Manual", color: "hsl(var(--foreground))", dash: "10 4 2 4" },
};

export function linkStyle(kind: string) {
  return linkStyles[kind] ?? { label: kind.replace(/_/g, " "), color: "hsl(var(--muted-foreground))" };
}

export function staleDevices(nodes: Device[], now: number) {
  const cutoff = now - 30 * 86400_000;
  return new Set(nodes.filter(d => d.id !== "internet" && d.last_seen &&
    Date.parse(d.last_seen) < cutoff).map(d => d.id));
}

// Summarize only ordinary, singly attached leaves. Check degree before filtering
// so hiding one end of a second connection cannot turn a bridge into a leaf.
export function buildMap(graph: TopologyGraph, hiddenTypes: Set<string>, hiddenSubnets: Set<string>,
  grouped: boolean, reveal: string | null, hiddenIds?: Set<string>) {
  const visible = graph.nodes.filter(n => !hiddenIds?.has(n.id) && !hiddenTypes.has(n.type || "unknown") &&
    !(n.subnet && hiddenSubnets.has(n.subnet)));
  const devices = visible.filter(n => n.id !== "internet");
  const byId = new Map(visible.map(n => [n.id, n]));
  const links = graph.edges.filter(e => byId.has(e.source) && byId.has(e.target));
  const degree = new Map<string, number>();
  for (const e of graph.edges) {
    for (const id of [e.source, e.target]) degree.set(id, (degree.get(id) ?? 0) + 1);
  }

  const buckets = new Map<string, DeviceGroup>();
  for (const edge of links) {
    const d = byId.get(edge.target)!;
    if (degree.get(d.id) !== 1 || d.is_self || d.is_infrastructure || d.is_gateway ||
        (d.tier && d.tier !== "client") || !["client_link", "wireless_link", "vm_link"].includes(edge.type)) continue;
    const id = "group:" + encodeURIComponent(JSON.stringify([edge.source, edge.type, d.subnet]));
    const bucket = buckets.get(id) ?? {
      id, members: [] as Device[], subnet: d.subnet, kind: edge.type, parent: byId.get(edge.source)!,
    };
    bucket.members.push(d);
    buckets.set(id, bucket);
  }

  const items: MapItem[] = [];
  const members = new Set<string>();
  const drawn: Link[] = [];
  let canGroup = false;
  for (const bucket of buckets.values()) {
    if (bucket.members.length < 4) continue;
    canGroup = true;
    if (!grouped) continue;
    bucket.members = bucket.members.filter(d => d.id !== reveal);
    for (const d of bucket.members) members.add(d.id);
    items.push(bucket);
    drawn.push({ source: bucket.parent.id, target: bucket.id, type: bucket.kind, inferred: true });
  }

  for (const edge of links) {
    if (!members.has(edge.target)) drawn.push(edge);
  }
  for (const device of visible) {
    if (!members.has(device.id)) items.push({ id: device.id, device });
  }

  // API order changes as devices are seen. Layout depends on connectivity only.
  items.sort((a, b) => a.id.localeCompare(b.id));
  drawn.sort((a, b) => a.source.localeCompare(b.source) || a.target.localeCompare(b.target) || a.type.localeCompare(b.type));
  return { devices, links, items, drawn, canGroup };
}

export function neighbourhood(links: Link[], id: string) {
  const ids = new Set([id]);
  for (const e of links) {
    if (e.source === id) ids.add(e.target);
    if (e.target === id) ids.add(e.source);
  }
  return ids;
}
