import ELK, { type ElkNode } from "elkjs/lib/elk.bundled.js";
import type { XYPosition } from "@xyflow/react";

const elk = new ELK();
export const WIDTH = 176;
export const HEIGHT = 126;
export const ICON_CENTER = 36;
export const PORT_INSET = WIDTH / 2 - ICON_CENTER;
export type LayoutInput = { ids: string[]; pairs: [string, string][]; horizontal: boolean };
export type Layout = { positions: XYPosition[]; paths: XYPosition[][] };

export async function layoutMap({ ids, pairs, horizontal }: LayoutInput): Promise<Layout> {
  // Keep the ports in the same positions as the React Flow handles. ELK's
  // bend points route around intervening devices on links that skip a layer.
  const layout = await elk.layout<ElkNode>({
    id: "root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": horizontal ? "RIGHT" : "DOWN",
      "elk.edgeRouting": "ORTHOGONAL",
      "elk.layered.nodePlacement.strategy": "BRANDES_KOEPF",
      "elk.layered.nodePlacement.bk.fixedAlignment": "BALANCED",
      "elk.spacing.nodeNode": "30",
      "elk.layered.spacing.nodeNodeBetweenLayers": horizontal ? "68" : "70",
      "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
    },
    children: ids.map(id => ({
      id, width: WIDTH, height: HEIGHT,
      layoutOptions: { "elk.portConstraints": "FIXED_POS" },
      ports: [
        { id: id + ":in", x: horizontal ? 0 : WIDTH / 2, y: horizontal ? ICON_CENTER : 0,
          layoutOptions: { "elk.port.side": horizontal ? "WEST" : "NORTH" } },
        { id: id + ":out", x: horizontal ? WIDTH : WIDTH / 2, y: horizontal ? ICON_CENTER : HEIGHT,
          layoutOptions: { "elk.port.side": horizontal ? "EAST" : "SOUTH" } },
      ],
    })),
    edges: pairs.map(([source, target], i) => ({
      id: "edge-" + i, sources: [source + ":out"], targets: [target + ":in"],
    })),
  });
  const nodes = new Map(layout.children?.map(n => [n.id, n]));
  const routes = new Map(layout.edges?.map(e => [e.id, e.sections?.[0]]));
  return {
    positions: ids.map(id => ({ x: nodes.get(id)?.x ?? 0, y: nodes.get(id)?.y ?? 0 })),
    paths: pairs.map((_, i) => {
      const section = routes.get("edge-" + i);
      if (!section) return [];
      // ELK snaps ports to the outer label bounds. Extend the horizontal
      // segments inward to meet the narrower icon without changing bends.
      const { startPoint, endPoint, bendPoints = [] } = section;
      const inset = horizontal ? PORT_INSET : 0;
      return [
        { ...startPoint, x: startPoint.x - inset },
        ...bendPoints,
        { ...endPoint, x: endPoint.x + inset },
      ];
    }),
  };
}

export function gridLayout(count: number): Layout {
  const columns = Math.ceil(Math.sqrt(count));
  return {
    positions: Array.from({ length: count }, (_, i) => ({
      x: (i % columns) * (WIDTH + 35), y: Math.floor(i / columns) * (HEIGHT + 50),
    })),
    paths: [],
  };
}
