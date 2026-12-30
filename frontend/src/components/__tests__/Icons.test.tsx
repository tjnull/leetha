import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { IconProtocols } from "../dashboard/IconProtocols";
import * as navigation from "../layout/SidebarIcons";
import * as controls from "../layout/TopbarIcons";
import { DEVICE_ICON_MAP, getDeviceIcon, IconGroup, IconUnknown } from "../topology/icons";

describe("Leetha pictograms", () => {
  it("keeps the same silhouette for aliases and handles missing or unfamiliar device types", () => {
    for (const [type, icon] of Object.entries(DEVICE_ICON_MAP)) {
      expect(getDeviceIcon(type)).toBe(icon);
    }
    expect(getDeviceIcon("gateway")).toBe(getDeviceIcon("router"));
    expect(getDeviceIcon("tv")).toBe(getDeviceIcon("smart_tv"));
    expect(getDeviceIcon("virtual_machine")).not.toBe(IconUnknown);
    expect(getDeviceIcon("iot_device")).toBe(getDeviceIcon("iot"));
    expect(getDeviceIcon("switch")).not.toBe(getDeviceIcon("router"));
    for (const value of [null, undefined, "", "unrecognized", "constructor"]) {
      expect(getDeviceIcon(value)).toBe(IconUnknown);
    }
  });

  it("renders theme-aware, straight-edged artwork at the requested sizes", () => {
    const devices = new Set([...Object.values(DEVICE_ICON_MAP), IconGroup]);
    const ui = [...Object.values(navigation), ...Object.values(controls), IconProtocols];
    const { container } = render(<>
      {ui.map((Icon, i) => <Icon key={i} size={20} />)}
      {Array.from(devices, (Icon, i) => <Icon key={i} size={32} />)}
    </>);
    const icons = container.querySelectorAll("svg");
    expect(icons).toHaveLength(ui.length + devices.size);
    icons.forEach((svg, i) => {
      const size = i < ui.length ? "20" : "32";
      expect(svg.getAttribute("width")).toBe(size);
      expect(svg.getAttribute("height")).toBe(size);
      expect(svg.getAttribute("aria-hidden")).toBe("true");
      expect(svg.getAttribute("stroke-linejoin")).toBe("miter");
      expect(svg.getAttribute("stroke-linecap")).toBe("butt");
      expect(svg.innerHTML).toContain("var(--icon-accent");
      expect(svg.querySelector("circle, ellipse, [rx], [ry]")).toBeNull();
      for (const path of svg.querySelectorAll("path")) {
        expect(path.getAttribute("d")).not.toMatch(/[acqst]/i);
      }
    });
  });
});
