import { useEffect, useEffectEvent, useRef, useState } from "react";
import { observationTime, type WsMessage } from "@/hooks/use-websocket";
import type { MapItem } from "./graph";

// Cover the 30s server cache and one 15s polling interval.
const WINDOW_MS = 45_000;

export function recentItems(items: MapItem[], sightings: ReadonlyMap<string, number>, now: number) {
  const active = new Set<string>();
  const recent = (time: number) => time <= now && now - time < WINDOW_MS;
  for (const item of items) {
    if (item.id === "internet") continue;
    const devices = "members" in item ? item.members : [item.device];
    if (devices.some(d => recent(sightings.get(d.id.toLowerCase()) ?? NaN) ||
      (d.is_online !== false && recent(observationTime(d.last_seen))))) active.add(item.id);
  }
  return active;
}

export function useMapActivity(items: MapItem[], subscribe: (handler: (msg: WsMessage) => void) => () => void) {
  const live = useRef(new Map<string, number>());
  const [active, setActive] = useState<Set<string>>(() => new Set());
  const refresh = useEffectEvent((sightings?: ReadonlyMap<string, number>) => {
    const now = Date.now();
    if (sightings) {
      for (const [mac, time] of sightings) {
        live.current.set(mac, Math.max(time, live.current.get(mac) ?? 0));
      }
    }
    for (const [mac, time] of live.current) {
      if (now - time >= WINDOW_MS) live.current.delete(mac);
    }
    const next = recentItems(items, live.current, now);
    setActive(prev => prev.size === next.size && [...next].every(id => prev.has(id)) ? prev : next);
  });

  // Keep the socket open while filtering, regrouping or refreshing the graph.
  useEffect(() => subscribe(({ sightings }) => {
    if (sightings?.size) refresh(sightings);
  }), [subscribe]);

  useEffect(() => {
    refresh();
    const timer = setInterval(() => {
      if (active.size || live.current.size) refresh();
    }, 1000);
    return () => clearInterval(timer);
  }, [items, active.size]);
  return active;
}
