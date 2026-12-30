import sheet from "../../../../docs/images/leetha-icon-direction.png";
import type { Device } from "./graph";

// Square viewports into the original 1402 × 1122 ImageGen sheet. The artwork
// isn't aligned on an exact grid, so frame each silhouette independently.
const frames = {
  router: "50 70 220 220",
  switch: "310 58 260 260",
  accessPoint: "600 67 218 218",
  firewall: "868 76 224 224",
  server: "1144 68 210 210",
  nas: "55 350 211 211",
  workstation: "310 330 252 252",
  laptop: "591 339 240 240",
  phone: "872 345 214 214",
  chip: "1140 348 218 218",
  group: "55 615 202 202",
  network: "316 591 248 248",
  devices: "1130 603 238 238",
  terminal: "50 865 218 218",
  adapter: "874 870 210 210",
};

type Artwork = keyof typeof frames;

export function deviceArtwork(device: Pick<Device, "type"> & Partial<Pick<Device, "id" | "is_gateway" | "is_core_switch">>): Artwork {
  if (device.id === "internet") return "network";
  if (device.is_gateway) return "router";
  if (device.is_core_switch) return "switch";
  switch (device.type?.toLowerCase().replace(/[- ]/g, "_")) {
    case "internet": return "network";
    case "router": case "gateway": case "cable_modem": case "mesh_router": return "router";
    case "switch": case "core_switch": case "industrial_switch": case "unifi_switch": return "switch";
    case "access_point": case "wireless_bridge": case "ap": return "accessPoint";
    case "firewall": case "crypto_device": return "firewall";
    case "server": case "hypervisor": case "container_host": case "kubernetes_node":
    case "kvm_host": case "hyper_v": case "media_server": case "load_balancer": return "server";
    case "virtual_machine": case "vm": case "container": return "terminal";
    case "nas": case "storage": return "nas";
    case "workstation": case "desktop": case "computer": case "smart_tv": case "tv": return "workstation";
    case "laptop": case "notebook": return "laptop";
    case "smartphone": case "mobile": case "phone": case "tablet": case "voip_phone": return "phone";
    case "network_device": case "adapter": return "adapter";
    case "unknown": case "": case undefined: return "devices";
    default: return "chip";
  }
}

// Remove the black backing at paint time, preserving the slate fills and
// original white and mint accents on both themes. Shared by all map icons.
export function MapIconFilter() {
  return (
    <svg aria-hidden="true" width="0" height="0" className="absolute">
      <defs>
        <filter id="map-cutout" colorInterpolationFilters="sRGB">
          <feColorMatrix values="1 0 0 0 0  0 1 0 0 0  0 0 1 0 0  3 3 3 0 -0.22" />
        </filter>
      </defs>
    </svg>
  );
}

export function MapIcon({ artwork, size }: { artwork: Artwork; size: number }) {
  return (
    <svg className="map-art shrink-0" aria-hidden="true" width={size} height={size}
      viewBox={frames[artwork]} overflow="hidden" data-artwork={artwork}>
      <image href={sheet} width="1402" height="1122" />
    </svg>
  );
}
