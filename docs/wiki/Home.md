# Leetha documentation

Leetha builds a host inventory from traffic it observes and records you import. Start with the question you want to answer. The examples in these guides use sample networks.

## First session

1. [Install Leetha](Getting-Started.md) and open the dashboard. If prompted, [sign in with an access token](Authentication.md#sign-in).
2. Choose an interface in **Adapters**. Check [Capture Health](Web-Dashboard.md#capture-health) for incoming packets, processing delays and drops.
3. Open [Inventory](Web-Dashboard.md#inventory) and select a host. Compare **Summary** with **Evidence** before confirming the device.

## Find your way around

| Question | Where to look |
| --- | --- |
| How are hosts connected? | [Topology](Web-Dashboard.md#topology) explains grouped devices, inferred links and exports. |
| Which addresses have we seen? | [Subnets](Web-Dashboard.md#subnets) shows observations for one adapter and prefix. |
| What changed today? | [Detections](Web-Dashboard.md#detections) separates active incidents from daily finding counts. |
| Which hosts share a finding? | [Exposure](Web-Dashboard.md#exposure) lets you filter by category, severity and host. |
| What traffic arrived just now? | [Stream](Web-Dashboard.md#stream) lets you pause the list and inspect individual packets. |
| Where did a fingerprint come from? | [Sources](Web-Dashboard.md#sources) shows publishers, cache dates and sync status. |

## All guides

- **Setup** — [Getting Started](Getting-Started.md), [Authentication](Authentication.md), [Web Dashboard](Web-Dashboard.md), [CLI Reference](CLI-Reference.md)
- **Host identity** — [How It Works](How-It-Works.md), [Passive Discovery](Passive-Network-Discovery.md), [Fingerprint Sources](Fingerprint-Sources.md), [Active Probing](Active-Probing.md)
- **Inventory** — [Inventory Sources](Inventory-Sources.md), [Device Authorization](Device-Authorization.md), [Custom Properties](Custom-Properties.md), [Presence Monitoring](Presence-Monitoring.md)
- **Capture** — [Interface Types and VPN](Interface-Types-VPN-Capture.md), [PCAP Import](PCAP-Import.md), [Remote Sensors](Remote-Sensors.md)
- **Findings** — [Attack Surface Analysis](Attack-Surface-Analysis.md), [Spoofing Detection](Spoofing-Detection.md), [Notifications](Notifications.md)
- **Operations** — [Memory Usage and Swap](Memory-Usage.md), [Enterprise Storage](Enterprise-Storage.md)
