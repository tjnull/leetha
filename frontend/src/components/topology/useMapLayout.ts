import { useEffect, useState } from "react";
import { useNodesState, type Node } from "@xyflow/react";
import { toast } from "sonner";
import { gridLayout, HEIGHT, layoutMap, WIDTH, type Layout, type LayoutInput } from "./layout";
import type { Link, MapItem } from "./graph";

export function useMapLayout(items: MapItem[], links: Link[], horizontal: boolean) {
  const [boxes, setBoxes, onNodesChange] = useNodesState<Node>([]);
  const [routes, setRoutes] = useState<{ key: string; paths: Layout["paths"] }>();
  // Presence, hostnames and group counts can change every poll. None of these
  // affect geometry. Keep dragged positions and zoom on metadata-only updates.
  const key = JSON.stringify({
    ids: items.map(n => n.id), pairs: links.map(e => [e.source, e.target]), horizontal,
  });

  useEffect(() => {
    const input: LayoutInput = JSON.parse(key);
    let stale = false;
    async function arrange() {
      let layout: Layout;
      try {
        layout = input.ids.length ? await layoutMap(input) : { positions: [], paths: [] };
      } catch {
        if (stale) return;
        layout = gridLayout(input.ids.length);
        toast.warning("Automatic layout failed. Showing a grid.");
      }
      if (stale) return;
      setBoxes(input.ids.map((id, i) => ({
        id, position: layout.positions[i]!, width: WIDTH, height: HEIGHT, data: {},
      })));
      setRoutes({ key, paths: layout.paths });
    }
    arrange();
    return () => { stale = true; };
  }, [key, setBoxes]);

  return { boxes, onNodesChange, routes, pending: routes?.key !== key };
}
