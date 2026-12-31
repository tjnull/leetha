import { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { WsMessage } from "@/hooks/use-websocket";
import {
  ReactFlow,
  Controls,
  MiniMap,
  Background,
  useReactFlow,
  useStore,
  getNodesBounds,
  ReactFlowProvider,
  type Edge,
  type Connection,
  BackgroundVariant,
  ConnectionLineType,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { MapKey } from "@/components/topology/MapKey";
import { TopologyEdge, type MapEdge } from "@/components/topology/TopologyEdge";
import { deviceArtwork, MapIcon, MapIconFilter } from "@/components/topology/MapIcon";
import { DeviceSearch, GroupDialog } from "@/components/topology/DeviceSearch";
import { buildMap, staleDevices, deviceName, linkStyle, neighbourhood, type MapItem } from "@/components/topology/graph";
import { useMapActivity } from "@/components/topology/useMapActivity";
import { useMapLayout } from "@/components/topology/useMapLayout";
import {
  fetchTopology, createTopologyOverride, deleteTopologyOverride,
  fetchTopologyShareStatus, createTopologyShareLink, revokeTopologyShareLink,
} from "@/lib/api";
import { useTheme } from "@/providers/theme-provider";
import { toast } from "sonner";
import { TopologyNode, itemLabel, type MapNode } from "@/components/topology/TopologyNode";
import { DeviceDrawer } from "@/components/shared/DeviceDrawer";
import { DEVICE_TYPE_COLORS } from "@/lib/constants";
import { Loader2, Filter, ChevronDown, Maximize, X, Download, Share2, Copy, ArrowRightFromLine, ArrowDownFromLine } from "lucide-react";
import { Button } from "@/components/ui/button";

const nodeTypes = { topology: TopologyNode };
const edgeTypes = { topology: TopologyEdge };
const emptyGraph = { nodes: [], edges: [], subnets: [] };
const fitOptions = { padding: 0.16, maxZoom: 1.35 };

function MapGrid() {
  // Prevent a dense grid from swallowing the edges at overview scales.
  const gap = useStore(state => 48 * Math.max(1, Math.ceil(.6 / state.transform[2])));
  return <Background variant={BackgroundVariant.Dots} gap={gap} size={1.5} color="hsl(var(--muted-foreground) / .22)" />;
}

function MapOverview({ nodes }: { nodes: MapNode[] }) {
  const bounds = useMemo(() => getNodesBounds(nodes), [nodes]);
  const clipped = useStore(({ transform: [x, y, zoom], width, height }) =>
    x + bounds.x * zoom < 0 || y + bounds.y * zoom < 0 ||
    x + (bounds.x + bounds.width) * zoom > width ||
    y + (bounds.y + bounds.height) * zoom > height);
  return clipped ? <MiniMap<MapNode>
    position="bottom-right"
    pannable zoomable
    className="hidden @[780px]:block"
    nodeColor={(n: MapNode) => "device" in n.data.item
      ? DEVICE_TYPE_COLORS[n.data.item.device.type] ?? "#8193ad" : "hsl(var(--violet))"}
    maskColor="hsl(var(--background) / .55)"
    nodeBorderRadius={0}
    nodeStrokeWidth={0}
    style={{
      background: "hsl(var(--card))",
      border: "1px solid hsl(var(--border))",
      width: 180,
      height: 120,
    }}
  /> : null;
}

interface TopologyInnerProps {
  subscribe: (handler: (msg: WsMessage) => void) => () => void;
}

function TopologyInner({ subscribe }: TopologyInnerProps) {
  const queryClient = useQueryClient();
  const { theme } = useTheme();

  const { data, dataUpdatedAt, isLoading, isError, refetch } = useQuery({
    queryKey: ["topology"],
    queryFn: fetchTopology,
    refetchInterval: 15000,
  });

  const [grouped, setGrouped] = useState(true);
  const [horizontal, setHorizontal] = useState(false);
  const [focusId, setFocusId] = useState<string | null>(null);
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [groupId, setGroupId] = useState<string | null>(null);
  const [drawerMac, setDrawerMac] = useState<string | null>(null);
  const [filterOpen, setFilterOpen] = useState(false);
  const [shareOpen, setShareOpen] = useState(false);
  const [shareEnabled, setShareEnabled] = useState(false);
  // Held only in memory: the server stores just a digest, so this is the
  // one and only time the raw key can be shown.
  const [shareUrl, setShareUrl] = useState<string | null>(null);

  useEffect(() => {
    fetchTopologyShareStatus()
      .then((r) => setShareEnabled(r.enabled))
      .catch(() => setShareEnabled(false));
  }, []);

  const handleCreateShare = useCallback(async () => {
    try {
      const res = await createTopologyShareLink();
      setShareUrl(`${window.location.origin}${res.url}`);
      setShareEnabled(true);
      toast.success("Share link created", { description: res.note });
    } catch {
      toast.error("Could not create share link");
    }
  }, []);

  const handleRevokeShare = useCallback(async () => {
    try {
      await revokeTopologyShareLink();
      setShareUrl(null);
      setShareEnabled(false);
      toast.success("Share link revoked");
    } catch {
      toast.error("Could not revoke share link");
    }
  }, []);
  const filterRef = useRef<HTMLDivElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const { fitView, getNode, setCenter } = useReactFlow();
  const shareRef = useRef<HTMLDivElement>(null);

  // Filters
  const [showStale, setShowStale] = useState(false);
  const stale = useMemo(() => staleDevices(data?.nodes ?? [], dataUpdatedAt || Date.now()), [data, dataUpdatedAt]);
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set());
  const [hiddenSubnets, setHiddenSubnets] = useState<Set<string>>(new Set());

  // Context menu for manual edge deletion
  const [contextMenu, setContextMenu] = useState<{
    x: number; y: number; childMac: string;
  } | null>(null);

  const activeFilterCount = hiddenTypes.size + hiddenSubnets.size + Number(!showStale && stale.size > 0);

  // Close filter dropdown when clicking outside
  useEffect(() => {
    function handleClick(e: MouseEvent) {
      if (shareRef.current && !shareRef.current.contains(e.target as HTMLElement)) {
        setShareOpen(false);
      }
      if (filterRef.current && !filterRef.current.contains(e.target as HTMLElement)) {
        setFilterOpen(false);
      }
    }
    if (filterOpen || shareOpen) document.addEventListener("mousedown", handleClick);
    return () => document.removeEventListener("mousedown", handleClick);
  }, [filterOpen, shareOpen]);

  const deviceTypes = useMemo(() => {
    if (!data) return [];
    const counts: Record<string, number> = {};
    for (const n of data.nodes) {
      if (n.id === "internet") continue;
      const t = n.type || "unknown";
      counts[t] = (counts[t] || 0) + 1;
    }
    return Object.entries(counts).sort((a, b) => b[1] - a[1]);
  }, [data]);

  const subnets = useMemo(() => data?.subnets ?? [], [data]);

  const map = useMemo(() => buildMap(data ?? emptyGraph, hiddenTypes, hiddenSubnets, grouped, focusId, showStale ? undefined : stale),
    [data, hiddenTypes, hiddenSubnets, grouped, focusId, showStale, stale]);
  const recent = useMapActivity(map.items, subscribe);
  const { boxes, routes, onNodesChange, pending } = useMapLayout(map.items, map.drawn, horizontal);
  const items = useMemo(() => new Map(map.items.map(item => [item.id, item])), [map.items]);
  const activeId = focusId ?? (hoverId && items.has(hoverId) ? hoverId : null);
  const neighbours = useMemo(() => activeId ? neighbourhood(map.drawn, activeId) : null, [map.drawn, activeId]);
  const group = groupId && items.get(groupId);
  const focused = focusId && items.get(focusId);
  const hasDevices = map.devices.length > 0;
  const online = map.devices.filter(d => d.is_online).length;
  const offline = map.devices.filter(d => d.is_online === false).length;

  function locate(id: string) {
    setGroupId(null);
    setHoverId(null);
    setFocusId(id);
    if (id === focusId) centreDevice(id);
  }

  const centreDevice = useCallback((id: string) => {
    const node = getNode(id);
    if (!node) return;
    setCenter(node.position.x + (node.width ?? 0) / 2, node.position.y + (node.height ?? 0) / 2, { zoom: 1.18 });
  }, [getNode, setCenter]);

  useEffect(() => {
    if (focusId && !items.has(focusId)) setFocusId(null);
    if (groupId && !items.has(groupId)) setGroupId(null);
  }, [focusId, groupId, items]);

  // Keep search centred when its detail bar changes the size of the canvas.
  // Nothing here depends on presence, labels or polling timestamps.
  useEffect(() => {
    const canvas = containerRef.current;
    if (pending || !canvas || !hasDevices) return;
    let frame = 0;
    const observer = new ResizeObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        if (focusId) centreDevice(focusId);
        else fitView(fitOptions);
      });
    });
    observer.observe(canvas);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, [routes, pending, focusId, fitView, centreDevice, hasDevices]);

  const openItem = useCallback((item: MapItem) => {
    setHoverId(null);
    if ("members" in item) setGroupId(item.id);
    else if (item.id !== "internet" && !item.id.startsWith("subnet:")) setDrawerMac(item.id);
  }, []);

  const nodes = useMemo<MapNode[]>(() => pending ? [] : boxes.map(box => {
    const item = items.get(box.id)!;
    return {
      ...box, type: "topology", ariaLabel: itemLabel(item), connectable: "device" in item,
      data: { item, horizontal, open: openItem, active: activeId === item.id,
        muted: !!neighbours && !neighbours.has(item.id) },
    };
  }), [boxes, pending, items, horizontal, activeId, neighbours, openItem]);

  const edges = useMemo<MapEdge[]>(() => pending ? [] : map.drawn.map((link, i) => {
    const style = linkStyle(link.type);
    const highlighted = activeId === link.source || activeId === link.target;
    const from = items.get(link.source)!;
    const to = items.get(link.target)!;
    const endpoints = [from, to].map(item => "device" in item ? deviceName(item.device) : itemLabel(item)).join(" → ");
    const activity = recent.has(link.target);
    const description = [endpoints, link.inferred && "Inferred", style.label, link.port_id, activity && "Recent device activity", link.type === "manual_link" && "Right-click to remove override"]
      .filter(Boolean).join(" · ");
    return {
      id: String(i), type: "topology", source: link.source, target: link.target,
      ariaLabel: description, zIndex: highlighted ? 1 : 0,
      data: { activity, points: routes?.paths[i] ?? [], description },
      style: {
        stroke: style.color, strokeWidth: highlighted ? 3.5 : 2.2, strokeDasharray: style.dash,
        opacity: activeId && !highlighted ? .15 : 1,
      },
    };
  }), [map.drawn, pending, routes, activeId, items, recent]);

  const onConnect = useCallback(
    async (connection: Connection) => {
      if (!connection.source || !connection.target) return;
      // Override API takes the dragged child first.
      if (connection.source === "internet" || connection.source === connection.target) return;
      const childMac = connection.source;
      const parentMac = connection.target;
      try {
        await createTopologyOverride(childMac, parentMac);
        queryClient.invalidateQueries({ queryKey: ["topology"] });
        toast.success("Connection override created");
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Failed to create connection");
      }
    },
    [queryClient],
  );

  const onEdgeContextMenu = useCallback(
    (event: React.MouseEvent, edge: Edge) => {
      event.preventDefault();
      // Only show the context menu for manual links.
      if (edge.data?.kind !== "manual_link") return;
      setContextMenu({ x: event.clientX, y: event.clientY, childMac: edge.target });
    },
    [],
  );

  const handleRemoveOverride = useCallback(async () => {
    if (!contextMenu) return;
    try {
      await deleteTopologyOverride(contextMenu.childMac);
      queryClient.invalidateQueries({ queryKey: ["topology"] });
      toast.success("Override removed");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to remove override");
    }
    setContextMenu(null);
  }, [contextMenu, queryClient]);

  // Close context menu on click anywhere
  useEffect(() => {
    if (!contextMenu) return;
    const handler = () => setContextMenu(null);
    window.addEventListener("click", handler);
    return () => window.removeEventListener("click", handler);
  }, [contextMenu]);

  const toggleType = (type: string) => {
    setFocusId(null);
    setHiddenTypes((prev) => {
      const next = new Set(prev);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return next;
    });
  };

  const toggleSubnet = (subnet: string) => {
    setFocusId(null);
    setHiddenSubnets((prev) => {
      const next = new Set(prev);
      if (next.has(subnet)) next.delete(subnet);
      else next.add(subnet);
      return next;
    });
  };

  const clearFilters = () => {
    setFocusId(null);
    setShowStale(true);
    setHiddenTypes(new Set());
    setHiddenSubnets(new Set());
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center flex-1 min-h-0 -m-4 sm:-m-6">
        <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
      </div>
    );
  }

  if (!data && isError) {
    return <div className="m-auto space-y-3 text-center">
      <p>Network map unavailable</p>
      <Button variant="outline" onClick={() => refetch()}>Retry</Button>
    </div>;
  }

  return (
    <div className="@container relative -m-4 flex min-h-0 flex-1 flex-col sm:-m-6"
      onKeyDown={e => {
        if (e.key === "Escape") {
          setFilterOpen(false);
          setShareOpen(false);
          setContextMenu(null);
          if (!drawerMac && !groupId) setFocusId(null);
        }
      }}>
      <MapIconFilter />
      {/* Right-click context menu for manual edges */}
      {contextMenu && (
        <div
          className="fixed z-50 rounded-lg border border-border bg-card shadow-xl py-1 min-w-[180px]"
          style={{ left: contextMenu.x, top: contextMenu.y }}
        >
          <button
            onClick={handleRemoveOverride}
            className="flex items-center gap-2 w-full px-3 py-2 text-sm text-left hover:bg-secondary/80 text-destructive"
          >
            <X size={14} />
            Remove override
          </button>
        </div>
      )}

      <div className="relative z-10 flex shrink-0 flex-wrap items-center gap-2 border-b bg-card p-3 @[680px]:px-5">
        <DeviceSearch devices={map.devices} locate={locate} />
        {map.canGroup && <div className="flex border bg-background" role="group" aria-label="Map detail">
          {([true, false] as const).map(value => {
            const label = value ? "Grouped" : "Devices";
            return (
              <button key={label} className="flex h-8 items-center gap-2 px-2.5 text-xs text-muted-foreground hover:text-foreground aria-pressed:bg-primary/15 aria-pressed:text-primary"
                title={value ? "Group similar endpoints" : "Show individual devices"} aria-label={label}
                aria-pressed={grouped === value} onClick={() => { setGrouped(value); setFocusId(null); }}>
                <MapIcon artwork={value ? "group" : "devices"} size={19} /><span className="hidden @[870px]:inline">{label}</span>
              </button>
            );
          })}
        </div>}
        <Button size="icon-sm" variant="outline" title={horizontal ? "Arrange top to bottom" : "Arrange left to right"}
          onClick={() => setHorizontal(v => !v)}>
          {horizontal ? <ArrowDownFromLine /> : <ArrowRightFromLine />}
        </Button>
        {/* Export and sharing use the complete server-side graph. */}
        <Button
          variant="outline"
          size="sm"
          asChild
          className="ml-auto gap-1.5"
        >
          <a title="Export full network as SVG" href="/api/topology/export.svg" download="leetha-topology.svg">
            <Download className="h-3.5 w-3.5" />
            <span className="sr-only @[920px]:not-sr-only">Export SVG</span>
          </a>
        </Button>

        {/* Read-only share link */}
        <div ref={shareRef} className="@[550px]:relative">
          <Button
            variant="outline"
            size="sm"
            title="Share topology" aria-expanded={shareOpen}
            onClick={() => setShareOpen(!shareOpen)}
            className="gap-1.5"
          >
            <Share2 className="h-3.5 w-3.5" />
            <span className="sr-only @[800px]:not-sr-only">Share</span>
            {shareEnabled && (
              <span className="ml-1 size-1.5 bg-success" />
            )}
          </Button>

          {shareOpen && (
            <div className="absolute top-full mt-2 right-2 @[550px]:right-0 w-80 max-w-[calc(100vw-2rem)] rounded-md border border-border/60 bg-card/95 backdrop-blur-sm shadow-xl p-3 space-y-2 z-20">
              <p className="text-xs text-muted-foreground">
                Anyone with the link can view the full network as a read-only SVG. Map filters and grouping do not apply.
              </p>
              {shareUrl ? (
                <div className="flex items-center gap-1.5">
                  <input
                    readOnly
                    value={shareUrl}
                    onFocus={(e) => e.currentTarget.select()}
                    className="flex-1 text-[11px] bg-muted/50 rounded px-2 py-1 font-mono"
                  />
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => {
                      navigator.clipboard?.writeText(shareUrl);
                      toast.success("Link copied");
                    }}
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </Button>
                </div>
              ) : (
                shareEnabled && (
                  <p className="text-[11px] text-muted-foreground">
                    A link is active. The key is only shown when created —
                    generate a new one to see it, which revokes the old link.
                  </p>
                )
              )}
              <div className="flex gap-2 pt-1">
                <Button size="sm" onClick={handleCreateShare} className="flex-1">
                  {shareEnabled ? "Rotate link" : "Create link"}
                </Button>
                {shareEnabled && (
                  <Button size="sm" variant="outline" onClick={handleRevokeShare}>
                    Revoke
                  </Button>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Filter dropdown */}
        <div ref={filterRef} className="@[550px]:relative">
          <Button
            variant="outline"
            size="sm"
            title="Filters" aria-expanded={filterOpen}
            onClick={() => setFilterOpen(!filterOpen)}
            className="gap-1.5"
          >
            <Filter className="h-3.5 w-3.5" />
            <span className="sr-only @[460px]:not-sr-only">Filters</span>
            {activeFilterCount > 0 && (
              <span className="ml-1 px-1.5 py-0.5 text-[10px] font-bold rounded-full bg-blue-500 text-white leading-none">
                {activeFilterCount}
              </span>
            )}
            <ChevronDown className={`h-3.5 w-3.5 transition-transform ${filterOpen ? "rotate-180" : ""}`} />
          </Button>

          {filterOpen && (
            <div className="absolute top-full right-2 @[550px]:right-0 mt-1 w-64 rounded-lg border border-border bg-card/95 backdrop-blur-md shadow-xl py-2 max-h-[70vh] overflow-y-auto">
              {/* Header */}
              <div className="flex items-center justify-between px-3 pb-2 border-b border-border mb-2">
                <span className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">Filters</span>
                {activeFilterCount > 0 && (
                  <button onClick={clearFilters} className="text-[10px] text-blue-400 hover:text-blue-300">
                    Clear all
                  </button>
                )}
              </div>

              <label className="flex items-center gap-2 px-3 py-2 text-xs cursor-pointer">
                <input type="checkbox" checked={showStale} onChange={() => {
                  setShowStale(!showStale); setFocusId(null); setGroupId(null);
                }} />
                Show devices unseen for 30+ days ({stale.size})
              </label>
              {/* Device Types */}
              <div className="px-1 mb-2">
                <div className="text-[10px] font-semibold text-muted-foreground uppercase tracking-wider px-2 mb-1">
                  Device Types
                </div>
                {deviceTypes.map(([type, count]) => (
                  <label key={type} className="flex items-center gap-2 px-2 py-1 text-xs cursor-pointer hover:bg-secondary/50 rounded mx-1">
                    <input
                      type="checkbox"
                      checked={!hiddenTypes.has(type)}
                      onChange={() => toggleType(type)}
                      className="rounded h-3.5 w-3.5"
                    />
                    <MapIcon artwork={deviceArtwork({ type })} size={18} />
                    <span className="truncate">{type.replace(/_/g, " ")}</span>
                    <span className="ml-auto text-[10px] text-muted-foreground">{count}</span>
                  </label>
                ))}
              </div>

              {/* Subnets */}
              {subnets.length > 0 && (
                <div className="px-1 mb-2 border-t border-border pt-2">
                  <div className="text-[10px] font-semibold text-muted-foreground uppercase tracking-wider px-2 mb-1">
                    Subnets
                  </div>
                  {subnets.map((subnet) => (
                    <label key={subnet} className="flex items-center gap-2 px-2 py-1 text-xs cursor-pointer hover:bg-secondary/50 rounded mx-1">
                      <input
                        type="checkbox"
                        checked={!hiddenSubnets.has(subnet)}
                        onChange={() => toggleSubnet(subnet)}
                        className="rounded h-3.5 w-3.5"
                      />
                      <span className="font-mono text-[11px]">{subnet}</span>
                    </label>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <Button variant="outline" size="icon-sm" title="Fit map to view"
          onClick={() => { setFocusId(null); fitView(fitOptions); }}>
          <Maximize />
        </Button>
      </div>
      {isError && <div role="alert" className="bg-warning/10 px-4 py-2 text-sm text-warning">Refresh failed. Showing the last available map.</div>}
      {focused && "device" in focused && (
        <div className="flex items-center gap-3 border-b bg-primary/10 px-4 py-2 text-sm">
          <span className="truncate font-medium">{deviceName(focused.device)} · {focused.device.ip || focused.id}</span>
          <Button size="sm" variant="outline" className="ml-auto" onClick={() => openItem(focused)}>Details</Button>
          <Button size="icon-sm" variant="ghost" title="Clear focus" onClick={() => setFocusId(null)}><X /></Button>
        </div>
      )}
      <div ref={containerRef} className="relative min-h-0 flex-1">
        {!hasDevices ? (
          <div className="flex h-full flex-col items-center justify-center gap-3 text-sm text-muted-foreground">
            <MapIcon artwork="network" size={32} />
            {activeFilterCount ? <>No devices match the filters<Button variant="outline" onClick={clearFilters}>Clear filters</Button></> : "No devices to display yet"}
          </div>
        ) : pending ? (
          <div role="status" className="grid h-full place-items-center text-sm text-muted-foreground">Arranging devices…</div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onNodeClick={(event, node) => {
              if (!(event.target as Element).closest("button")) openItem(node.data.item);
            }}
            onNodeMouseEnter={(_, node) => setHoverId(node.id)}
            onNodeMouseLeave={() => setHoverId(null)}
            onPaneClick={() => setFocusId(null)}
            deleteKeyCode={null}
            edgeTypes={edgeTypes}
            onConnect={onConnect}
            onEdgeContextMenu={onEdgeContextMenu}
            nodeTypes={nodeTypes}
            minZoom={0.005}
            maxZoom={3}
            colorMode={theme}
            proOptions={{ hideAttribution: true }}
            connectionLineType={ConnectionLineType.SmoothStep}
            connectionLineStyle={{ stroke: "hsl(var(--foreground))", strokeWidth: 2 }}
          >
            <Controls position="bottom-left" fitViewOptions={fitOptions} />
            {nodes.length > 12 && <MapOverview nodes={nodes} />}
            <MapGrid />
          </ReactFlow>

        )}
      </div>

      <footer className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-2 border-t bg-card px-3 py-3 text-xs text-muted-foreground @[680px]:gap-x-5 @[680px]:px-4">
        <span><strong className="text-foreground">{map.devices.length}</strong> devices</span>
        <span className="flex items-center gap-1.5"><span className="size-2 bg-success" />{online} online</span>
        <span className="flex items-center gap-1.5"><span className="size-2 bg-destructive" />{offline} offline</span>
        <span className="hidden @[420px]:inline">{map.links.length} links</span>
        {!showStale && stale.size > 0 && <button className="text-primary hover:underline" onClick={() => setShowStale(true)}>
          Show {stale.size} hidden for inactivity
        </button>}
        <MapKey links={map.links} />
      </footer>

      {group && "members" in group && <GroupDialog group={group} close={() => setGroupId(null)} locate={locate} />}
      {/* Device drawer */}
      <DeviceDrawer
        mac={drawerMac}
        open={!!drawerMac}
        onClose={() => setDrawerMac(null)}
      />
    </div>
  );
}

interface TopologyProps {
  subscribe: (handler: (msg: WsMessage) => void) => () => void;
}

export default function Topology({ subscribe }: TopologyProps) {
  return (
    <ReactFlowProvider>
      <TopologyInner subscribe={subscribe} />
    </ReactFlowProvider>
  );
}
