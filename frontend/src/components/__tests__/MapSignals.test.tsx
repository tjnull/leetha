import { act, render, renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { useWebSocket, type WsMessage } from "@/hooks/use-websocket";
import { deviceArtwork, MapIcon } from "@/components/topology/MapIcon";
import { TopologyNode, type MapNode } from "../topology/TopologyNode";
import type { NodeProps } from "@xyflow/react";

vi.mock("@xyflow/react", () => ({
  Handle: () => null,
  Position: { Top: "top", Bottom: "bottom" },
  useStore: (select: (state: { transform: number[] }) => boolean) => select({ transform: [0, 0, 0.45] }),
}));

describe("network map at overview zoom", () => {
  it("retains the device pictogram, name and IP", () => {
    const device = {
      id: "ap", hostname: "Office AP", ip: "192.0.2.1", type: "access_point", is_online: true,
    };
    const props = { data: { item: { id: device.id, device }, open: vi.fn() } } as unknown as NodeProps<MapNode>;
    const { getByRole } = render(<TopologyNode {...props} />);
    const button = getByRole("button", { name: /Office AP/ });
    const icon = button.querySelector("svg");
    expect(icon).toBeVisible();
    expect(icon).toHaveAttribute("data-artwork", "accessPoint");
    expect(icon?.querySelector("image")?.getAttribute("href")).toContain("leetha-icon-direction.png");
    expect(button).toHaveTextContent("Office AP");
    expect(button).toHaveTextContent("192.0.2.1");
  });

  it("uses the original sheet for distinct roles and groups, including hardware with no type", () => {
    const roles = [
      deviceArtwork({ type: "unknown", id: "internet" }),
      deviceArtwork({ type: "unknown", is_gateway: true }),
      deviceArtwork({ type: "unknown", is_core_switch: true }),
      deviceArtwork({ type: "unknown" }),
      deviceArtwork({ type: "access_point" }),
      "group" as const,
    ];
    expect(roles).toEqual(["network", "router", "switch", "devices", "accessPoint", "group"]);
    const { container } = render(<>{roles.map(role => <MapIcon key={role} artwork={role} size={50} />)}</>);
    expect(container.querySelectorAll('image[href*="leetha-icon-direction.png"]')).toHaveLength(roles.length);
    const views = Array.from(container.querySelectorAll("svg"), svg => svg.getAttribute("viewBox"));
    expect(new Set(views).size).toBe(roles.length);
    expect(deviceArtwork({ type: "phone" })).toBe(deviceArtwork({ type: "smartphone" }));
    expect(deviceArtwork({ type: "smart_speaker" })).toBe("chip");
  });

  it("keeps the newest timestamp for each source in a single WebSocket dispatch", () => {
    vi.useFakeTimers();
    const now = Date.now();
    const socket = { onmessage: (_event: { data: string }) => {}, close: vi.fn() };
    vi.stubGlobal("WebSocket", class { constructor() { return socket; } });
    try {
      const { result, unmount } = renderHook(() => useWebSocket());
      const handler = vi.fn((_message: WsMessage) => {});
      act(() => { result.current.subscribe(handler); });
      const send = (msg: WsMessage) => socket.onmessage({ data: JSON.stringify(msg) });
      send({ device: { mac: "AA", last_seen: new Date(now).toISOString() } });
      send({ device: { mac: "aa", last_seen: new Date(now - 500).toISOString() } });
      send({ device: { mac: "BC" }, packet: { src_mac: "BB", timestamp: new Date(now - 200).toISOString() } });
      act(() => vi.advanceTimersByTime(1000));
      expect(handler).toHaveBeenCalledExactlyOnceWith({
        device: { mac: "BC" }, sightings: new Map([["aa", now], ["bb", now - 200]]),
      });
      unmount();
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });
});
