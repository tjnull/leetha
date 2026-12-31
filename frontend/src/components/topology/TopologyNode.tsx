import { memo } from "react";
import { Handle, Position, useStore, type Node, type NodeProps } from "@xyflow/react";
import { deviceArtwork, MapIcon } from "./MapIcon";
import { deviceName, linkStyle, role, type MapItem } from "./graph";
import { ICON_CENTER, PORT_INSET } from "./layout";
import { cn } from "@/lib/utils";

export type MapNode = Node<{
  item: MapItem;
  horizontal: boolean;
  active: boolean;
  muted: boolean;
  open: (item: MapItem) => void;
}, "topology">;

export function itemLabel(item: MapItem) {
  if ("members" in item) {
    return `${item.members.length} devices · ${item.members.filter(d => d.is_online).length} online · ${item.subnet ?? "No subnet"} · ${deviceName(item.parent)}`;
  }
  const d = item.device;
  if (d.id === "internet") return "Internet · External network";
  return [deviceName(d), role(d), d.manufacturer, d.id, d.ip, ...(d.all_ips ?? []),
    d.is_online == null ? "Presence unknown" : d.is_online ? "Online" : "Offline",
    d.gateway_source && `Gateway source · ${d.gateway_source.replace(/_/g, " ")}`,
    d.parent_unknown && "Parent unknown", d.is_self && "Leetha"].filter((s, i, arr) => s && arr.indexOf(s) === i).join(" · ");
}

export const TopologyNode = memo(function TopologyNode({ data, selected }: NodeProps<MapNode>) {
  const compact = useStore(state => state.transform[2] < 0.7);
  const { item, active, muted, horizontal, open } = data;
  const d = "device" in item ? item.device : undefined;
  const external = item.id === "internet";
  const name = "members" in item ? `${item.members.length} devices` : deviceName(item.device);
  const address = "members" in item ? item.subnet || "No subnet"
    : item.device.ip && name !== item.device.ip ? item.device.ip : name === item.id ? role(item.device) : item.id;
  const status = d?.is_online == null ? "Unknown" : d.is_online ? "Online" : "Offline";
  const detail = "members" in item
    ? `${linkStyle(item.kind).label} · ${item.members.filter(m => m.is_online).length} online`
    : external ? "External network" : d?.parent_unknown ? `Parent unknown · ${status}` : `${d?.is_self ? "Leetha" : role(item.device)} · ${status}`;
  const label = itemLabel(item);
  const otherIps = (d?.all_ips?.length ?? 0) - 1;

  return (
    <div className={cn("map-device group relative size-full transition-opacity", muted && "opacity-30")}
      title={label}>
      <Handle type="target" position={horizontal ? Position.Left : Position.Top} isConnectable={!!d}
        style={horizontal ? { top: ICON_CENTER, left: PORT_INSET } : undefined}
        className="!size-2.5 !border-0 !bg-muted-foreground opacity-0 group-hover:opacity-100 group-focus-within:opacity-100" />
      <button type="button" className="flex size-full flex-col items-center" disabled={external}
        onClick={() => open(item)} aria-label={label}>
        <span className={cn("map-glyph relative grid h-[72px] w-[72px] shrink-0 place-items-center",
          (active || selected) && "is-focused", !external && d?.is_online === false && "is-offline")}>
          <MapIcon artwork={d ? deviceArtwork(d) : "group"} size={compact ? 60 : 50} />
          {d && !external && <span aria-hidden className={cn("absolute bottom-1 right-0 size-[12px] rotate-45 border-2 border-background",
            d.is_online == null ? "bg-muted-foreground" : d.is_online ? "bg-success" : "bg-destructive")} />}
        </span>
        <span className={cn("w-full truncate font-semibold", compact ? "text-[22px] leading-[27px]" : "text-[16px] leading-5",
          (active || selected) && "text-primary")}>{name}</span>
        {!external && <span className={cn("w-full truncate font-mono text-muted-foreground",
          compact ? "text-[18px] leading-[23px]" : "text-[13px] leading-4")}>
          {address}{!compact && otherIps > 0 && ` +${otherIps}`}
        </span>}
        {!compact && <span className="w-full truncate text-[11px] capitalize leading-4 text-muted-foreground">{detail}</span>}
      </button>
      {d && <Handle type="source" position={horizontal ? Position.Right : Position.Bottom}
        style={horizontal ? { top: ICON_CENTER, right: PORT_INSET } : undefined}
        className="!size-2.5 !border-0 !bg-primary opacity-0 group-hover:opacity-100 group-focus-within:opacity-100" />}
    </div>
  );
});
