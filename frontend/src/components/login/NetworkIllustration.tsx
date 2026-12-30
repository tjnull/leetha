import { memo, useId } from "react";
import { BrandMark } from "../layout/Brand";
import {
  IconAccessPoint, IconIoT, IconLaptop, IconNAS, IconRouter, IconServer, IconSmartphone, IconWorkstation,
} from "../topology/icons";

const devices = [
  { x: 96, y: 112, Icon: IconServer },
  { x: 256, y: 64, Icon: IconRouter },
  { x: 416, y: 112, Icon: IconAccessPoint },
  { x: 64, y: 272, Icon: IconLaptop },
  { x: 448, y: 272, Icon: IconNAS },
  { x: 96, y: 432, Icon: IconWorkstation },
  { x: 256, y: 480, Icon: IconIoT },
  { x: 416, y: 432, Icon: IconSmartphone },
];

// A static schematic. The sign-in screen never needs a network inventory.
export const NetworkIllustration = memo(function NetworkIllustration() {
  const grid = useId();
  return (
    <div aria-hidden="true" className="relative overflow-hidden border-b bg-background min-[880px]:border-r min-[880px]:border-b-0 max-[879px]:h-36 max-[879px]:[@media(max-height:640px)]:hidden">
      <svg viewBox="0 0 512 544" className="absolute overflow-visible top-1/2 left-1/2 w-full -translate-x-1/2 -translate-y-1/2 text-primary" fill="none">
        <defs>
          <pattern id={grid} width="16" height="16" patternUnits="userSpaceOnUse">
            <rect x="7" y="7" width="2" height="2" className="fill-foreground/10" />
          </pattern>
        </defs>
        <rect y="-256" width="512" height="1056" fill={`url(#${grid})`} />

        {/* Outer traces and square terminals */}
        <g stroke="currentColor" strokeOpacity=".23">
          <path d="M32 0v-256M96 0v-256M144 0v-256M256 0v-256M336 0v-256M480 0v-256" />
          <path d="M32 544v256M176 544v256M256 544v256M368 544v256M416 544v256M480 544v256" />
          <path d="M0 64h48v48h48V0M0 176h64v48h64v32h72M0 272h64M32 0v32h32" />
          <path d="M144 0v64h48v80h32v72M256 0v64M336 0v80h-32v64h-16v72" />
          <path d="M416 112V48h64V0M512 96h-48v64h-48v48h-48v48h-56M512 272h-64" />
          <path d="M512 368h-64v-48h-48v-32h-88M512 464h-48v-32h-48v112M480 544v-32h-32" />
          <path d="M368 544v-64h-48v-80h-32v-72M256 544v-64M176 544v-80h32v-64h16v-72" />
          <path d="M96 432v64H32v48M0 448h48v-64h48v-48h48v-48h56M0 352h48v-32" />
        </g>
        <g fill="currentColor" opacity=".55">
          <path d="M61 29h6v6h-6zM189 61h6v6h-6zM301 77h6v6h-6zM445 509h6v6h-6zM317 477h6v6h-6zM205 461h6v6h-6zM45 317h6v6h-6z" />
        </g>

        {/* The central bus connects each of the eight device types. */}
        <g stroke="currentColor" strokeWidth="1.5" strokeOpacity=".62">
          <path d="M96 112v80h64v48h40M256 64v152M416 112h-64v64h-80v40" />
          <path d="M64 272h136M312 272h136" />
          <path d="M96 432h64v-64h80v-40M256 328v152M416 432v-80h-64v-48h-40" />
          <path strokeOpacity=".4" d="M96 112h64v48h80v56M416 112v64h-32v64h-72M96 432v-64h32v-64h72M416 432h-64v-48h-80v-56" />
        </g>
        {[[96,192],[256,144],[352,176],[144,272],[384,272],[160,368],[256,416],[416,352]].map(([x,y]) => (
          <g key={`${x}-${y}`} transform={`translate(${x} ${y})`} fill="currentColor">
            <rect x="-7" y="-7" width="14" height="14" opacity=".16" />
            <rect x="-3" y="-3" width="6" height="6" />
          </g>
        ))}
        {devices.map(({ x, y, Icon }) => (
          <g key={`${x}-${y}`} transform={`translate(${x} ${y})`}>
            <rect x="-27" y="-27" width="54" height="54" className="fill-card stroke-foreground/30" />
            <Icon x="-15" y="-15" size={30} className="text-foreground" />
          </g>
        ))}
        <g transform="translate(256 272)">
          <rect x="-56" y="-56" width="112" height="112" className="fill-background" stroke="currentColor" strokeOpacity=".5" />
          <rect x="-48" y="-48" width="96" height="96" fill="currentColor" fillOpacity=".09" stroke="currentColor" />
          <path d="M-57-42v-15h15M42-57h15v15M57 42v15H42M-42 57h-15V42" stroke="currentColor" strokeWidth="3" />
          <g transform="translate(-29 -29)"><BrandMark size={58} /></g>
        </g>
      </svg>
    </div>
  );
});
