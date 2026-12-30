import { describe, expect, it } from "vitest";
import { CAPACITY, filterPackets, noFilters, PacketBuffer, rank, timeLabel, WINDOW, type Packet } from "../stream/packets";

const packet: Packet = {
  id: 0, protocol: "tcp_syn", timestamp: "2020-01-01T00:00:00Z", src_ip: null, src_mac: null,
  dst_mac: "DE:AD:BE:EF:00:02", dst_ip: "2001:DB8::2", network: null, interface: "en0",
  data: { dst_port: 443 }, device: { hostname: "Laptop" },
};

describe("Stream history", () => {
  it("counts completed seconds by receipt time independently of the limited row buffer", () => {
    const buffer = new PacketBuffer();
    for (let i = 0; i < 350; i++) buffer.add(packet, 10);
    buffer.add(packet, 11);
    const view = buffer.snapshot(11);
    expect(view.total).toBe(351);
    expect(view.packets).toHaveLength(CAPACITY);
    expect(view.rates).toHaveLength(WINDOW);
    expect(view.rates[WINDOW - 1]).toBe(350);
    expect(buffer.snapshot(12).rates.slice(-2)).toEqual([350, 1]);
    expect(buffer.snapshot(11 + WINDOW).rates[0]).toBe(1);
    expect(buffer.snapshot(12 + WINDOW).rates.every(n => n === 0)).toBe(true);
  });

  it("leaves a paused snapshot intact through rollover and clear", () => {
    const buffer = new PacketBuffer();
    buffer.add(packet, 1);
    const snapshot = buffer.snapshot(2);
    for (let i = 0; i < CAPACITY; i++) buffer.add(packet, 2);
    expect(buffer.snapshot(3).packets[0]?.id).toBe(2);
    buffer.clear();
    expect(buffer.snapshot(3)).toMatchObject({ total: 0, packets: [], rates: Array(WINDOW).fill(0) });
    expect(snapshot.packets.map(p => p.id)).toEqual([1]);
    expect(snapshot.total).toBe(1);
  });

  it("searches device and field values, either endpoint and alert text together", () => {
    const alert = { ...packet, alerts: [{ alert_type: "conflict", severity: "high", message: "Address changed" }] };
    for (const query of ["laptop", "tcp syn", "443", "CHANGED", "db8", "en0"]) {
      expect(filterPackets([packet, alert], { ...noFilters, query, ip: " DB8::2", mac: "de:ad", alerts: true })).toEqual([alert]);
    }
    expect(filterPackets([packet], { ...noFilters, protocol: "dns" })).toHaveLength(0);
    expect(timeLabel(null)).toBe("—");
    expect(rank(["dns", null, "arp", "arp"])).toEqual([["arp", 2], ["dns", 1]]);
  });
});
