import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { DnsBursts } from "@/pages/CaptureHealth";

describe("DNS bursts", () => {
  it("compares per-second peaks on a shared scale and calculates shares of all devices", () => {
    render(<DnsBursts total={100} devices={[
      { mac: "sender", peak: 10, queries: 95, series: [...Array(59).fill(0), 10] },
      { mac: "peer", peak: 2, queries: 2, series: [...Array(59).fill(0), 2] },
    ]} />);
    expect(screen.getByText("95.0%")).toBeTruthy();
    const peer = screen.getByRole("img", { name: /2 queries per second for peer/ });
    expect(peer.children).toHaveLength(60);
    expect(peer.lastElementChild?.getAttribute("style")).toContain("20%");
  });

  it("labels an idle capture without an empty chart", () => {
    render(<DnsBursts total={0} devices={[]} />);
    expect(screen.getByText("Waiting for DNS queries")).toBeTruthy();
  });
});
