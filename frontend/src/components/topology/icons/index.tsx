import { accent, face, pictogram, type IconProps } from "../../shared/Pictogram";

export const IconRouter = pictogram(<>
  <path fill={face} d="M2 15l3-4h14l3 4v6H2zM2 15h20M5 11V3m14 8V3" />
  <path stroke={accent} d="M8 4h7m-2-2 2 2-2 2m3 2H9m2-2L9 8l2 2M5 18h2m2 0h2m2 0h2m2 0h2" />
</>);

export const IconSwitch = pictogram(<>
  <path fill={face} d="M1.5 10l4-5h13l4 5v9h-21zM1.5 10h21" />
  <path d="M7 10v8m5-8v8m5-8v8" />
  <path stroke={accent} d="M3.5 14h2m3 0h2m3 0h2m3 0h2" />
</>);

export const IconAccessPoint = pictogram(<>
  <path fill={face} d="M3 17l3-4h12l3 4v5H3zM3 17h18" />
  <path stroke={accent} d="M3 6l5-4h8l5 4M6 8l3-2.5h6L18 8m-9 2.5L11 9h2l2 1.5M10.5 19.5h3" />
</>);

export const IconFirewall = pictogram(<>
  <path fill={face} d="M2 4h20v16H2zM2 8h20M2 12h20M2 16h20M8 4v4m8-4v4M5 8v4m8-4v4m6-4v4M8 12v4m8-4v4M5 16v4m8-4v4m6-4v4" />
  <path fill={accent} stroke="none" d="M8.8 12.8h6.4v2.4H8.8z" />
</>);

export const IconServer = pictogram(<>
  <path fill={face} d="M4 2h16v18H4zM4 8h16M4 14h16M5 22h3m8 0h3" />
  <path d="M6.5 5h2m1.5 0h2m-5.5 6h2m1.5 0h2m-5.5 6h2m1.5 0h2" />
  <path stroke={accent} strokeWidth="2" d="M15.5 5h2m-2 6h2m-2 6h2" />
</>);

export const IconNAS = pictogram(<>
  <path fill={face} d="M3 8l3-5h12l3 5v12H3zM3 8h18m-9 0v12M5 22h3m8 0h3" />
  <path d="M5 17h5m4 0h5" />
  <path stroke={accent} strokeWidth="2.5" d="M6 12h3m6 0h3" />
</>);

export const IconWorkstation = pictogram(<>
  <path stroke={accent} strokeWidth="2" d="M8 16v4" />
  <path fill={face} d="M1.5 5H14v11H1.5zM4 20h8M17 4h5.5v16H17zM18.5 8H21" />
  <path stroke={accent} strokeWidth="2" d="M18.5 16H21" />
</>);

export const IconVirtualMachine = pictogram(<>
  <path fill={face} d="M2 7l10-5 10 5v10l-10 5-10-5z" />
  <path stroke={accent} d="M2 7l10 5 10-5M12 12v10M7 4.5l10 5v5" />
</>);

export const IconLaptop = pictogram(<>
  <path fill={face} d="M4 4h16v12l2 3v1H2v-1l2-3zM4 16h16" />
  <path stroke={accent} d="M10 18h4" />
</>);

export const IconSmartphone = pictogram(<>
  <path fill={face} d="M6 3l1-1h10l1 1v18l-1 1H7l-1-1zM10 5h4" />
  <path stroke={accent} strokeWidth="2" d="M10.5 19h3" />
</>);

export const IconTablet = pictogram(<>
  <path fill={face} d="M4 2h16v20H4zM4 17h16" />
  <path stroke={accent} d="M10.5 19.5h3" />
</>);

export const IconSmartTV = pictogram(<>
  <path fill={face} d="M2 4h20v13H2zM7 17l-3 4m13-4 3 4" />
  <path stroke={accent} d="M10 14h4" />
</>);

export const IconSmartSpeaker = pictogram(<>
  <path fill={face} d="M5 6l2-4h10l2 4v15H5zM5 6h14" />
  <path stroke={accent} d="M8 10h8" />
  <path d="M8 14h2m1 0h2m1 0h2m-8 3h2m1 0h2m1 0h2" />
</>);

export const IconPrinter = pictogram(<>
  <path fill={face} d="M6 8V2h12v6M2 8h20v10H2zM6 14h12v8H6zM9 18h6" />
  <path stroke={accent} d="M16 11h3" />
</>);

export const IconCamera = pictogram(<>
  <path fill={face} d="M2 7h5l2-3h6l2 3h5v13H2zM8 11l2-2h4l2 2v4l-2 2h-4l-2-2z" />
  <path stroke={accent} strokeWidth="3" d="M10.5 13h3" />
</>);

export const IconIoT = pictogram(<>
  <path fill={face} d="M5 7l2-2h10l2 2v10l-2 2H7l-2-2z" />
  <path d="M8 1v4m4-4v4m4-4v4M8 19v4m4-4v4m4-4v4M1 8h4m-4 4h4m-4 4h4M19 8h4m-4 4h4m-4 4h4" />
  <path stroke={accent} strokeWidth="6" d="M9 12h6" />
</>);

export const IconSmartHome = pictogram(<>
  <path fill={face} d="M4 10l8-7 8 7v11H4zM1 12l11-10 11 10" />
  <path stroke={accent} d="M9 20v-7h6v7" />
</>);

export const IconGameConsole = pictogram(<>
  <path fill={face} d="M2 10l4-4h12l4 4v9h-4l-3-4H9l-3 4H2zM5 11h5M7.5 8.5v5" />
  <path stroke={accent} strokeWidth="2" d="M14 12h2m1-3h2" />
</>);

export const IconStreamingDevice = pictogram(<>
  <path fill={face} d="M2 10l4-5h12l4 5v8H2zM2 10h20" />
  <path fill={accent} stroke="none" d="M10 11.5l5 2.5-5 2.5z" />
</>);

export const IconThermostat = pictogram(<>
  <path fill={face} d="M3 3h18v18H3zM14 8h4m-4 4h3m-3 4h4" />
  <path stroke={accent} d="M9 6v9" />
  <path stroke={accent} strokeWidth="4" d="M7 16h4" />
</>);

export const IconDoorbell = pictogram(<>
  <path fill={face} d="M6 2h12v20H6zM6 11h12M10 6.5h4" />
  <path stroke={accent} d="M10 14.5h4v4h-4z" />
</>);

export const IconSmartLight = pictogram(<>
  <path fill={face} d="M6 6l4-4h4l4 4v6l-3 4v2H9v-2l-3-4zM9 21h6" />
  <path stroke={accent} d="M9 9l3 3 3-3m-3 3v4M1 9h3m16 0h3" />
</>);

export const IconSmartPlug = pictogram(<>
  <path fill={face} d="M8 2v6m8-6v6M5 8h14v7l-4 4H9l-4-4zM12 19v4" />
  <path stroke={accent} strokeWidth="2" d="M9 13h6" />
</>);

export const IconSmartLock = pictogram(<>
  <path fill={face} d="M4 10h16v11H4zM7 10V5l3-3h4l3 3v5" />
  <path stroke={accent} strokeWidth="2.5" d="M12 13v5" />
</>);

export const IconSmartDisplay = pictogram(<>
  <path fill={face} d="M4 4h16l2 13H2zM5 17v3h14v-3" />
  <path stroke={accent} d="M8 9h8m-8 4h5" />
</>);

export const IconWearable = pictogram(<>
  <path fill={face} d="M8 6V1h8v5M8 18v5h8v-5M5 6h14v12H5z" />
  <path stroke={accent} d="M11 8v5h5" />
</>);

export const IconVoipPhone = pictogram(<>
  <path fill={face} d="M8 5h13v15H8zM3 3h5v18H3z" />
  <path stroke={accent} strokeWidth="2" d="M11 9h7" />
  <path d="M11 13h2m1 0h2m1 0h2m-8 3h2m1 0h2m1 0h2" />
</>);

export const IconMeshRouter = pictogram(<>
  <path d="M5 16l6-9m8 9-6-9M8 19h8" />
  <path fill={face} d="M2 16h6v6H2zM16 16h6v6h-6zM9 2h6v6H9z" />
  <path stroke={accent} strokeWidth="2" d="M11 5h2m-9 14h2m12 0h2" />
</>);

export const IconInternet = pictogram(<>
  <path fill={face} d="M8 2h8l6 6v8l-6 6H8l-6-6V8zM2 8h20M2 16h20" />
  <path stroke={accent} d="M10 3L8 9v6l2 6m4-18 2 6v6l-2 6" />
</>);

export const IconUnknown = pictogram(<>
  <path fill={face} d="M3 3h18v18H3z" />
  <path stroke={accent} strokeWidth="2" d="M9 10V7h6v5h-3v2.5m0 1.5v2" />
</>);

export const IconGroup = pictogram(<>
  <path fill={face} d="M9 5.5V2h13v13h-3.5M5.5 9V5.5h13v13H15M2 9h13v13H2z" />
  <path stroke={accent} strokeWidth="4" d="M6.5 15.5h4" />
</>);

export const DEVICE_ICON_MAP: Record<string, React.ComponentType<IconProps>> = {
  // Infrastructure
  internet: IconInternet,
  router: IconRouter,
  gateway: IconRouter,
  switch: IconSwitch,
  access_point: IconAccessPoint,
  firewall: IconFirewall,
  load_balancer: IconServer,
  // Compute
  server: IconServer,
  hypervisor: IconServer,
  virtual_machine: IconVirtualMachine,
  container_host: IconServer,
  kubernetes_node: IconServer,
  container: IconServer,
  kvm_host: IconServer,
  hyper_v: IconServer,
  ai_gateway: IconServer,
  // Desktop
  workstation: IconWorkstation,
  desktop: IconWorkstation,
  laptop: IconLaptop,
  computer: IconLaptop,
  // Mobile
  smartphone: IconSmartphone,
  phone: IconSmartphone,
  mobile: IconSmartphone,
  tablet: IconTablet,
  // Entertainment
  smart_tv: IconSmartTV,
  tv: IconSmartTV,
  smart_speaker: IconSmartSpeaker,
  smart_display: IconSmartDisplay,
  media_player: IconStreamingDevice,
  streaming_device: IconStreamingDevice,
  game_console: IconGameConsole,
  // Office
  printer: IconPrinter,
  scanner: IconPrinter,
  // Security / Cameras
  camera: IconCamera,
  ip_camera: IconCamera,
  // Storage
  nas: IconNAS,
  // IoT / Smart Home
  iot: IconIoT,
  iot_device: IconIoT,
  smart_home: IconSmartHome,
  thermostat: IconThermostat,
  doorbell: IconDoorbell,
  smart_lighting: IconSmartLight,
  smart_plug: IconSmartPlug,
  smart_lock: IconSmartLock,
  embedded: IconIoT,
  wearable: IconWearable,
  mesh_router: IconMeshRouter,
  voip_phone: IconVoipPhone,
  // Appliances / Home
  appliance: IconSmartHome,
  smoke_detector: IconSmartHome,
  garage_door: IconSmartHome,
  irrigation: IconIoT,
  air_purifier: IconIoT,
  baby_monitor: IconCamera,
  pet_device: IconCamera,
  // Entertainment / AV
  projector: IconSmartTV,
  media_server: IconServer,
  digital_signage: IconSmartTV,
  video_conferencing: IconSmartDisplay,
  // Industrial / Enterprise
  "3d_printer": IconPrinter,
  ups: IconServer,
  pdu: IconServer,
  pos_terminal: IconWorkstation,
  wireless_bridge: IconAccessPoint,
  // Energy
  ev_charger: IconIoT,
  solar_inverter: IconIoT,
  // Other
  drone: IconIoT,
  // Transportation
  vehicle: IconIoT,
  vehicle_diagnostic: IconIoT,
  dashcam: IconCamera,
  marine_device: IconIoT,
  gps_tracker: IconIoT,
  // Satellite / Tactical
  satellite_terminal: IconMeshRouter,
  tactical_radio: IconIoT,
  body_camera: IconCamera,
  crypto_device: IconFirewall,
  // Scientific / Education
  lab_instrument: IconWorkstation,
  weather_station: IconIoT,
  sbc: IconIoT,
  interactive_display: IconSmartDisplay,
  // Enterprise / Retail
  atm: IconWorkstation,
  vending_machine: IconIoT,
  time_clock: IconIoT,
  handheld_scanner: IconIoT,
  wireless_presentation: IconStreamingDevice,
  kiosk: IconWorkstation,
  // Security / Access
  access_control: IconSmartLock,
  // Industrial
  plc: IconIoT,
  rtu: IconIoT,
  hmi: IconSmartDisplay,
  industrial_switch: IconSwitch,
  industrial_robot: IconIoT,
  cnc_machine: IconIoT,
  power_meter: IconIoT,
  building_automation: IconSmartHome,
  fire_alarm: IconSmartHome,
  elevator_controller: IconIoT,
  // Medical
  medical_device: IconIoT,
  // Missing infrastructure types
  cable_modem: IconRouter,
  network_device: IconSwitch,
  av_switcher: IconSwitch,
  // Missing IoT types
  robot_vacuum: IconSmartHome,
  smart_scale: IconIoT,
  garage_controller: IconSmartHome,
  garage_door_opener: IconSmartHome,
  smart_blinds: IconSmartHome,
  smart_fan: IconSmartHome,
  smart_valve: IconIoT,
  water_leak_sensor: IconIoT,
  motion_sensor: IconIoT,
  contact_sensor: IconIoT,
  humidity_sensor: IconIoT,
  air_quality_monitor: IconIoT,
  smart_sprinkler: IconIoT,
  smart_switch: IconSmartPlug,
  media_device: IconStreamingDevice,
  wireless_earbuds: IconWearable,
  // Catch-all
  unknown: IconUnknown,
};

export function getDeviceIcon(deviceType: string | null | undefined): React.ComponentType<IconProps> {
  if (!deviceType || !Object.prototype.hasOwnProperty.call(DEVICE_ICON_MAP, deviceType)) return IconUnknown;
  return DEVICE_ICON_MAP[deviceType] ?? IconUnknown;
}
