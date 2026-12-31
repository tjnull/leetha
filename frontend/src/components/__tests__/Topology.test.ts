import { describe, expect, it, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";
import { useMapActivity, recentItems } from "@/components/topology/useMapActivity";
import type { WsMessage } from "@/hooks/use-websocket";
import { buildMap, staleDevices, matches, neighbourhood, type Device, type Link } from "@/components/topology/graph";
import { HEIGHT, WIDTH, ICON_CENTER, PORT_INSET, layoutMap } from "@/components/topology/layout";

function device(id: string, props: Partial<Device> = {}): Device {
  return {
    id, tier: "client", type: "phone", hostname: null, ip: null, manufacturer: null,
    confidence: 80, subnet: "10.0.0.0/24", is_gateway: false, last_seen: null, os_family: null, ...props,
  };
}

const nodes = [
  device("internet", { tier: "internet", type: "internet" }),
  device("ap", { tier: "infrastructure", type: "access_point", is_infrastructure: true }),
  ...Array.from({ length: 6 }, (_, i) => device("host" + i)),
];
const edges: Link[] = [
  { source: "internet", target: "ap", type: "wan_link" },
  ...nodes.slice(2).map(n => ({ source: "ap", target: n.id, type: "wireless_link" })),
];
const graph = { nodes, edges, subnets: [] };
const none = new Set<string>();

describe("topology overview", () => {
  it("hides older observations and their links without losing host history", () => {
    const now = Date.UTC(2026, 11, 30);
    const observed = { ...graph, nodes: nodes.map(n => n.id === "host1" ?
      { ...n, last_seen: new Date(now - 31 * 86400_000).toISOString() } : n) };
    const hidden = staleDevices(observed.nodes, now);
    expect([...hidden]).toEqual(["host1"]);
    const view = buildMap(observed, none, none, true, null, hidden);
    expect(view.devices).toHaveLength(6);
    expect(view.links.some(e => e.target === "host1")).toBe(false);
    expect(buildMap(observed, none, none, true, null).devices).toHaveLength(7);
  });

  it("counts devices and connections independently of grouped devices", () => {
    const grouped = buildMap(graph, none, none, true, null);
    expect(grouped.devices).toHaveLength(7);
    expect(grouped.links).toHaveLength(7);
    expect(grouped.items).toHaveLength(3);
    expect(grouped.drawn).toHaveLength(2);
    expect(grouped.drawn.find(link => link.source === "ap")?.inferred).toBe(true);
    const full = buildMap(graph, none, none, false, null);
    expect(full.items).toHaveLength(8);
    expect(full.drawn).toHaveLength(7);
  });

  it("reveals a matched device exactly once and highlights only its direct connections", () => {
    const map = buildMap(graph, none, none, true, "host2");
    expect(map.items.some(item => item.id === "host2")).toBe(true);
    const members = map.items.flatMap(n => "members" in n ? n.members : []);
    expect(members).toHaveLength(5);
    expect(members.some(d => d.id === "host2")).toBe(false);
    expect(neighbourhood(map.drawn, "host2")).toEqual(new Set(["host2", "ap"]));
  });

  it("keeps manual, LLDP, infrastructure, self, different subnet and multi-link nodes separate", () => {
    const extra = [device("manual"), device("lldp"), device("switch", { is_infrastructure: true }),
      device("local", { is_self: true }), device("elsewhere", { subnet: "10.0.1.0/24" })];
    const map = buildMap({
      ...graph, nodes: [...nodes, ...extra], edges: [
        ...edges, { source: "host0", target: "internet", type: "lldp" },
        ...extra.map((d, i) => ({ source: "ap", target: d.id, type: ["manual_link", "lldp"][i] ?? "wireless_link" })),
      ],
    }, new Set(["internet"]), none, true, null);
    const visible = map.items.map(item => item.id);
    for (const id of ["host0", ...extra.map(d => d.id)]) expect(visible).toContain(id);
    expect(map.drawn.every(e => visible.includes(e.source) && visible.includes(e.target))).toBe(true);
    expect(map.items.flatMap(n => "members" in n ? n.members : [])).toHaveLength(5);
  });

  it("keeps layout input stable across API reordering and status changes", () => {
    const first = buildMap(graph, none, none, true, null);
    const next = buildMap({ ...graph, nodes: [...nodes].reverse().map(n => ({ ...n, is_online: false })),
      edges: [...edges].reverse() }, none, none, true, null);
    expect(first.items.map(n => n.id)).toEqual(next.items.map(n => n.id));
    expect(first.drawn).toEqual(next.drawn);
  });

  it("searches secondary IPs, hostname and MAC without case sensitivity", () => {
    const host = device("aa:bb:cc:dd:ee:ff", { all_ips: ["10.0.0.40", "10.0.0.61"], hostname: "Studio-PC" });
    for (const q of ["10.0.0.61", " studio-pc ", "AA:bb"]) expect(matches(host, q)).toBe(true);
    expect(matches(host, "printer")).toBe(false);
  });
});

it.each([true, false])("routes device icons orthogonally without overlaps, horizontal=%s", async horizontal => {
  const { positions, paths } = await layoutMap({
    ids: ["root", "a", "b", "c"], horizontal,
    pairs: [["root", "a"], ["root", "b"], ["a", "c"], ["root", "c"]],
  });
  const [root, child] = positions;
  expect(paths[0]![0]).toEqual({
    x: root!.x + (horizontal ? WIDTH - PORT_INSET : WIDTH / 2),
    y: root!.y + (horizontal ? ICON_CENTER : HEIGHT),
  });
  expect(paths[0]![paths[0]!.length - 1]).toEqual({
    x: child!.x + (horizontal ? PORT_INSET : WIDTH / 2),
    y: child!.y + (horizontal ? ICON_CENTER : 0),
  });
  for (const [i, a] of positions.entries()) {
    for (const b of positions.slice(i + 1)) {
      expect(Math.abs(a.x - b.x) >= WIDTH || Math.abs(a.y - b.y) >= HEIGHT).toBe(true);
    }
  }
  for (const points of paths) {
    expect(points.length).toBeGreaterThanOrEqual(2);
    for (const [i, start] of points.slice(0, -1).entries()) {
      const end = points[i + 1]!;
      expect(start.x === end.x || start.y === end.y).toBe(true);
    }
  }
});

describe("map activity", () => {
  const now = Date.parse("2026-12-29T18:00:00Z");

  it("honors the activity window and ignores missing, stale, offline and future observations", () => {
    const items = [
      device("new", { last_seen: "2026-12-29T17:59:16" }),
      device("old", { last_seen: "2026-12-29T17:59:15Z" }),
      device("ahead", { last_seen: "2026-12-29T18:00:01Z" }),
      device("offline", { last_seen: "2026-12-29T18:00:00Z", is_online: false }),
      device("invalid", { last_seen: "invalid" }),
      device("unknown"),
    ].map(device => ({ id: device.id, device }));
    expect(recentItems(items, new Map(), now)).toEqual(new Set(["new"]));
  });

  it("lights the group or revealed device without implying upstream traffic", () => {
    const seen = new Map([["host1", now], ["internet", now]]);
    const grouped = buildMap(graph, none, none, true, null);
    const id = grouped.items.find(item => "members" in item)!.id;
    expect(recentItems(grouped.items, seen, now)).toEqual(new Set([id]));
    const revealed = buildMap(graph, none, none, true, "host1");
    expect(recentItems(revealed.items, seen, now)).toEqual(new Set(["host1"]));
    expect(recentItems(revealed.items, seen, now + 45_000)).toEqual(new Set());
  });

  it("expires a live sighting without polling or reconnecting on regroup", () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(now);
      const unsubscribe = vi.fn();
      const subscribe = vi.fn((_handler: (msg: WsMessage) => void) => unsubscribe);
      const full = buildMap(graph, none, none, false, null);
      const grouped = buildMap(graph, none, none, true, null);
      const { result, rerender, unmount } = renderHook(items => useMapActivity(items, subscribe), {
        initialProps: full.items,
      });
      act(() => subscribe.mock.calls[0]![0]({ sightings: new Map([["host1", now]]) }));
      expect(result.current.has("host1")).toBe(true);
      rerender(grouped.items);
      expect(subscribe).toHaveBeenCalledTimes(1);
      expect(result.current.has("host1")).toBe(false);
      expect(result.current.size).toBe(1);
      act(() => vi.advanceTimersByTime(45_000));
      expect(result.current.size).toBe(0);
      unmount();
      expect(unsubscribe).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });
});
