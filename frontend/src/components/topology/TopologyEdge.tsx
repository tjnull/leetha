import { BaseEdge, getSmoothStepPath, type Edge, type EdgeProps, type XYPosition } from "@xyflow/react";

export type MapEdge = Edge<{ activity: boolean; points: XYPosition[]; description: string }, "topology">;

// Ease ELK's right-angle bends without cutting across neighboring devices.
function roundedRoute(points: XYPosition[]) {
  const start = points[0]!;
  let path = `M${start.x},${start.y}`;
  for (let i = 1; i < points.length - 1; i++) {
    const a = points[i - 1]!, b = points[i]!, c = points[i + 1]!;
    const lengthIn = Math.hypot(a.x - b.x, a.y - b.y);
    const lengthOut = Math.hypot(c.x - b.x, c.y - b.y);
    const r = Math.min(16, lengthIn / 2, lengthOut / 2);
    if (!r) continue;
    path += ` L${b.x + (a.x - b.x) * r / lengthIn},${b.y + (a.y - b.y) * r / lengthIn}`;
    path += ` Q${b.x},${b.y} ${b.x + (c.x - b.x) * r / lengthOut},${b.y + (c.y - b.y) * r / lengthOut}`;
  }
  const end = points[points.length - 1]!;
  return path + ` L${end.x},${end.y}`;
}

export function TopologyEdge(props: EdgeProps<MapEdge>) {
  const { sourceX, sourceY, targetX, targetY, data, style } = props;
  const points = data?.points ?? [];
  const first = points[0];
  const last = points[points.length - 1];
  // Once a user drags a device, its original ELK route is no longer valid.
  const routed = first && last && Math.abs(first.x - sourceX) <= 5 && Math.abs(first.y - sourceY) <= 5 &&
    Math.abs(last.x - targetX) <= 5 && Math.abs(last.y - targetY) <= 5;
  const path = routed ? roundedRoute(points) : getSmoothStepPath({ ...props, borderRadius: 16 })[0];
  const distance = Math.abs(sourceX - targetX) + Math.abs(sourceY - targetY);
  return (
    <g>
      <title>{data?.description}</title>
      <BaseEdge path={path} style={style} interactionWidth={16} />
      {data?.activity && <g className="map-signal" aria-hidden="true" pointerEvents="none"
        fill="none" strokeLinecap="round" strokeDasharray=".01 99.99" opacity={style?.opacity}
        style={{ animationDuration: `${Math.min(5, 1 + distance / 300)}s` }}>
        <path d={path} pathLength={100} strokeWidth={21} stroke="hsl(var(--primary) / .22)" />
        <path d={path} pathLength={100} strokeWidth={10} stroke="hsl(var(--primary))" />
        <path d={path} pathLength={100} strokeWidth={4} stroke="hsl(var(--foreground))" />
      </g>}
    </g>
  );
}
