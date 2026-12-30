<div align="center">

# Leetha

### Passive Network Fingerprinting and Analysis Engine

[![CI](https://github.com/tjnull/leetha/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tjnull/leetha/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-1.5.3-blue.svg)](https://github.com/tjnull/leetha/releases)
[![Python 3.13+](https://img.shields.io/badge/python-3.13+-blue.svg)](https://www.python.org/downloads/)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Tests](https://img.shields.io/badge/tests-850%20passing-brightgreen.svg)](#testing)

</div>

**Leetha identifies devices on your network by analyzing broadcast traffic and protocol exchanges** -- combining passive observation with active service probing to build a comprehensive device inventory, detect anomalies, and map your attack surface. No agents, no credentials, no device cooperation required.

> *Named after **K7-Leetha**, the sentient necroplasmic symbiote from Todd McFarlane's Spawn. The suit bonds with its host, silently observing and adapting to every threat in its environment -- much like this tool bonds with your network, passively learning every device and anomaly without ever revealing its presence.*

---

## Why Leetha

- **Passive-first design** -- identifies devices without sending a single packet; active probing is optional
- **Multi-evidence fusion** -- weighted certainty scoring across 15+ protocol sources with agreement boosting when independent sources corroborate
- **mDNS SRV target extraction** -- captures device hostnames, service ports, model names, and HomeKit categories from SRV/TXT records
- **Infrastructure-aware mDNS filtering** -- automatically detects routers/gateways/APs and suppresses forwarded multicast that would pollute device identity
- **30 protocol banner matchers** -- passively reads service banners (SSH, MySQL, SMB, RDP, MQTT, RTSP, and more) from observed traffic
- **315 active probe plugins** -- protocol-specific request/response parsing, not just banner grabs
- **Fingerprint databases** -- synced from 17 upstream feeds including OUI Master Database, Huginn-Muninn, AppleDB, Satori, p0f, Rapid7 Recog, and JA3/JA4
- **Real-time web dashboard** -- host inventory with numeric IP sorting, live packet stream, network topology, and attack surface analysis via WebSocket
- **PCAP import** -- import captured traffic from Wireshark or tcpdump for offline analysis through the full fingerprinting pipeline
- **Behavioral detection** -- DNS vendor affinity drift, identity shift alerts, MAC spoofing detection, DHCP anomaly analysis
- **OT / ICS / SCADA support** -- passive identification of Modbus, BACnet, EtherNet/IP, CoAP, MQTT, and industrial device fingerprinting
- **Automatic baseline** -- leetha stays quiet while it is still learning a network and escalates only devices that arrive afterwards, so a fresh deployment does not alert on hosts that were already there. The learning window closes on discovery saturation rather than a timer, which suits both a one-hour assessment and a multi-week sensor.
- **Tri-state device authorization** -- approved / unapproved / rejected records whether a human has confirmed a device *and* confirmed leetha's fingerprint of it. It is never set automatically; `rejected` escalates that device's findings to CRITICAL.
- **Custom device properties** -- annotate devices with owner, location, criticality (low/medium/high/critical), free-form tags, and notes. All fields are filterable and searchable.
- **Presence heartbeat** -- per-device offline-threshold sweeper emits `device_went_offline` / `device_came_online` findings when a host stops or resumes traffic.
- **Inventory importers** -- extensible subsystem that ingests DHCP lease files (ISC dhcpd and dnsmasq formats) to pre-populate the device inventory; `passively_observed` flag suppresses noise until a live packet arrives. AES-GCM credential store for future importers needing secrets.
- **Inventory integrations** -- Proxmox VE (nodes, VMs, LXC -- correlates captured MACs to named guests and their hypervisor), Zigbee2MQTT and Z-Wave JS (imports smart-home devices that never touch IP and are therefore invisible to passive capture)
- **[Subnet map](docs/wiki/Web-Dashboard.md)** shows identified hosts, unclassified discoveries and addresses with no retained observations on each connected IPv4 or IPv6 network. Select an address to inspect the host without probing it. See the [desktop](docs/images/subnet-map.png) and [mobile](docs/images/subnet-map-mobile.png) previews with simulated devices.
- **Topology export & sharing** -- server-rendered SVG of the network map, plus optional key-protected read-only share links for handing a map to someone without an account
- **Auth & notifications** -- token-based API authentication with role-based access control; alert notifications via Apprise (Slack, email, webhooks, and 80+ services)

## How It Works

```
Network Traffic
      |
      v
Capture Engine -----> Parser Chain (20 protocol parsers)
(per-interface          |
 scapy threads)    CapturedPacket
                        |
                Registry-Based Processors
                (Network, Services, Names,
                 Infrastructure, IoT/SCADA,
                 Banners, Behavioral)
                        |
                     Evidence
                        |
                  Verdict Engine
            (weighted certainty fusion
             + agreement boosting)
                        |
           +------------+------------+
           v            v            v
      Host Store   Finding Rules  Active Probes
      (Store)      (8 rule types) (315 plugins)
           |
      Web Dashboard / Console / API
```

1. **Capture** -- per-interface threads with BPF filters parse traffic through an ordered protocol chain
2. **Process** -- registered processors extract evidence from captured packets
3. **Fuse** -- verdict engine combines all evidence per host using weighted certainty and agreement boosting
4. **Store** -- host identity, evidence chain, and findings persisted to SQLite or PostgreSQL with configurable retention
5. **Detect** -- finding rules evaluate each host for anomalies, spoofing, and identity drift
6. **Probe** -- optional active probing sends protocol-specific requests for service confirmation

## Quick Start

Requires **Python 3.11+** and packet capture privileges (root, sudo, or `CAP_NET_RAW`).

```bash
# Install (dashboard included — no build step)
pipx install git+https://github.com/tjnull/leetha.git

# Sync the 17 fingerprint feeds (recommended, about 84 MB)
leetha sync

# Launch the web dashboard
sudo $(which leetha) --web

# Interactive console on a specific interface
sudo $(which leetha) -i eth0

# Multi-interface capture
sudo $(which leetha) -i eth0 -i wlan0
```

Open `https://localhost`. If prompted, [sign in with an access token](docs/wiki/Authentication.md#sign-in). Select an interface in **Adapters**, then check **Capture Health** for incoming packets. **Docs** opens the built-in guides at `/docs`.

## Installation

### From source (pipx — recommended)

Leetha is not on PyPI — install from the repository. The compiled dashboard
ships in the repo, so the frontend build is only needed if you are changing
the UI.

```bash
git clone https://github.com/tjnull/leetha.git
cd leetha

# Only needed when developing the frontend (requires bun — https://bun.sh)
cd frontend && bun install && bun run build && cd ..

# Install with pipx (isolated environment, editable)
pipx install -e .

# Or install with pip
pip install -e .
```

### One-line install (no build step)

The compiled dashboard is committed to the repository, so installing straight
from the URL gives you the full web UI — no bun, no build step:

```bash
pipx install git+https://github.com/tjnull/leetha.git
```

You only need the `bun run build` step above if you are **developing** the
frontend.

### Docker Compose

Compose runs Leetha with a dedicated PostgreSQL 18 service. The database
uses a private Unix socket and a persistent volume. It has no published port.
On upgrade, stop old writers and back up `app-storage` first. Compose imports
an existing `leetha.db` once and keeps the SQLite file for recovery.

```bash
docker compose up -d --build --wait
docker compose exec leetha leetha db status
```

For an existing external PostgreSQL database, use the standalone image
with `-e LEETHA_DATABASE_URL`. Initialize or migrate the database first.
See [storage and recovery](docs/wiki/Enterprise-Storage.md) for details.

### systemd service

`pipx install -e .` installs into `~/.local/bin`, which is fine for
interactive use but not for a system service. For an always-on deployment,
install system-wide and run under the bundled unit:

```bash
# 1. System-wide install -> /usr/local/bin/leetha
sudo pipx install --global .

# 2. Unprivileged service account
sudo useradd --system --no-create-home --shell /usr/sbin/nologin leetha

# 3. Install the unit
sudo cp leetha.service /etc/systemd/system/
sudo systemctl daemon-reload

# 4. Choose the capture interface (state lives in /var/lib/leetha)
sudo -u leetha LEETHA_DATA_DIR=/var/lib/leetha LEETHA_CACHE_DIR=/var/lib/leetha/cache \
  leetha interfaces add eth0

# 5. Start
sudo systemctl enable --now leetha
```

The unit runs as the unprivileged `leetha` user with only
`CAP_NET_RAW`, `CAP_NET_ADMIN`, and `CAP_NET_BIND_SERVICE` — the last is
required for the default port 443, so drop it only if you move the web UI
above port 1024. State (database, fingerprint cache, TLS CA, and the admin
token) lives in `/var/lib/leetha` via `StateDirectory=`, so it survives
restarts and reinstalls.

Retrieve the admin token with:

```bash
sudo cat /var/lib/leetha/admin-token
```

### PostgreSQL storage

The PostgreSQL driver ships with Leetha. For native installations, set
`LEETHA_DATABASE_URL` for a dedicated database. Run `leetha db migrate --check`,
stop all writers and run `leetha db migrate`. Save the connection string
in `~/.leetha/postgres.dsn` (mode 0600) for future sessions. The environment
variable takes precedence. Check the backend with `leetha db status`.
Without either setting, standalone installations use SQLite.
See [migration and recovery](docs/wiki/Enterprise-Storage.md) for cutover,
backups and the separate multi-site archive mode.

### Inventory integrations

Beyond passive capture, leetha can import devices from systems that already
know about them. Configure these from **Sources → Inventory Sources** in the web
UI, or via the inventory API.

| Importer | What it adds | Credentials |
|---|---|---|
| `dhcp_leases` | Hosts from ISC dhcpd / dnsmasq lease files | none (local file) |
| `proxmox` | Nodes, VMs, and LXC containers — correlates captured MACs to named guests and their hypervisor | read-only `PVEAuditor` API token |
| `zigbee2mqtt` | Paired Zigbee devices | MQTT broker (optional auth) |
| `zwave_js` | Z-Wave nodes from Z-Wave JS UI | MQTT broker (optional auth) |

The Zigbee and Z-Wave importers matter because those devices **never touch
IP** — no amount of passive listening will ever see them. Zigbee EUI-64
addresses embed a real IEEE OUI, so imported devices still resolve a vendor
through the normal lookup.

Creating the Proxmox token:

```bash
pveum user add leetha@pve
pveum aclmod / --users leetha@pve --roles PVEAuditor
pveum user token add leetha@pve inventory --privsep 0
```

Secrets are held in the AES-GCM credential store under the data directory,
never in plaintext config. See the
[Inventory Sources](docs/wiki/Inventory-Sources.md) wiki page for the full
config schema of each importer.

### Docker customization

Leetha reads `LEETHA_*` environment variables as defaults for its CLI flags, so you can customize the web listener without rebuilding the image. CLI flags (passed after the image name, or via compose's `command:`) always take precedence.

| Variable          | Equivalent flag | Default          |
| ----------------- | --------------- | ---------------- |
| `LEETHA_HOST`     | `--host`        | `0.0.0.0`        |
| `LEETHA_PORT`     | `--port`        | `443`            |
| `LEETHA_NO_TLS`   | `--no-tls`      | `false` (TLS on) |
| `LEETHA_TLS_CERT` | `--tls-cert`    | auto-generated   |
| `LEETHA_TLS_KEY`  | `--tls-key`     | auto-generated   |
| `LEETHA_AUTH`     | `--auth` / `--no-auth` | auto (on for non-loopback binds) |
| `LEETHA_LOG_LEVEL`| `--log-level`   | `INFO`           |

Logs are written to `<data_dir>/leetha.log` (rotating, 5 MB × 3 files) — by
default `~/.leetha/leetha.log`. Nothing is printed to the terminal so the
interactive console stays clean; pass `--log-console` to also mirror
WARNING+ records to stderr.

Examples:

```bash
# Export LEETHA_DATABASE_URL for an initialized database before using docker run.
docker run --net=host \
  --cap-add=NET_RAW --cap-add=NET_ADMIN --cap-add=NET_BIND_SERVICE \
  -e LEETHA_PORT=8443 -e LEETHA_AUTH=on \
  -e LEETHA_DATABASE_URL leetha --web

# docker run: mount your own TLS cert/key
docker run --net=host \
  --cap-add=NET_RAW --cap-add=NET_ADMIN --cap-add=NET_BIND_SERVICE \
  -v /etc/letsencrypt/live/example.com:/tls:ro \
  -e LEETHA_TLS_CERT=/tls/fullchain.pem \
  -e LEETHA_TLS_KEY=/tls/privkey.pem \
  -e LEETHA_DATABASE_URL leetha --web

# docker compose: override flags via `command:` (see commented examples
# in docker-compose.yml)
```

Because the container uses `--net=host` (required for packet capture), Docker's `-p host:container` port mapping does **not** apply — change `LEETHA_PORT` to bind a different port on the host.

## Capture Privileges

Leetha needs raw socket access to capture network traffic. There are three ways to grant this:

### Option 1: Linux capabilities (recommended)

Grant `CAP_NET_RAW` to the Python binary. Leetha runs as your normal user -- no root, no sudo, no file ownership issues.

```bash
# Find your Python binary
which python3

# Grant capture capability
sudo setcap cap_net_raw+ep $(which python3)

# Run leetha without sudo
leetha --web -i eth0
```

To remove the capability later:

```bash
sudo setcap -r $(which python3)
```

### Option 2: sudo

Use `$(which leetha)` because sudo resets your PATH and won't find user-installed commands.

```bash
sudo $(which leetha) --web -i eth0
```

When running under sudo, leetha automatically chowns its data directory back to the original user (via `SUDO_UID`/`SUDO_GID`) so files remain accessible without sudo on subsequent runs.

### Option 3: Docker

Docker with `--cap-add=NET_RAW`, `--cap-add=NET_ADMIN`, `--cap-add=NET_BIND_SERVICE`, and `--net=host` gives the container capture access without granting root to the host.

```bash
docker run -d \
  --name leetha \
  --net=host \
  --cap-add=NET_RAW \
  --cap-add=NET_ADMIN \
  --cap-add=NET_BIND_SERVICE \
  -v leetha-data:/home/appuser/.leetha \
  -e LEETHA_DATABASE_URL ghcr.io/tjnull/leetha:latest --web
```

### macOS

On macOS, packet capture requires access to BPF devices. Run with sudo or adjust BPF permissions:

```bash
# With sudo
sudo leetha --web -i en0

# Or grant BPF access to your user (persistent across reboots)
sudo chgrp staff /dev/bpf*
sudo chmod g+r /dev/bpf*
```

### Windows

Windows requires [Npcap](https://npcap.com) installed for packet capture. Download and install Npcap, then run leetha from an Administrator command prompt. The live terminal viewer is not available on Windows -- use `--web` for the dashboard. For a downloaded `.exe`, run `leetha.exe check-bundle` first to verify that its pattern data, dashboard, and wiki are present.

## Network Stack Analysis

| Layer | Protocol | Leetha Analysis |
|-------|----------|-----------------|
| 2 | Ethernet | ARP bindings, MAC vendor resolution, randomization detection |
| 2 | LLDP, CDP, STP | Switch/AP/router identification, network topology |
| 3 | ICMPv6 | Router advertisements, neighbor discovery, IPv6 host detection |
| 4 | TCP SYN | p0f-style OS fingerprinting (TTL, window, MSS, options) |
| 4 | TCP Banners | Passive service identification from 30 protocols (SSH, MySQL, SMB, RDP, ...) |
| 7 | DHCPv4 / DHCPv6 | Device fingerprinting via Option 55/60, vendor class, ORO, DUID |
| 7 | DNS / mDNS | Hostname resolution, vendor affinity profiling, exclusive service detection |
| 7 | SSDP / WS-Discovery | UPnP device type, manufacturer, model identification |
| 7 | TLS ClientHello | JA3 and JA4 fingerprinting, SNI extraction |
| 7 | HTTP | User-Agent parsing, platform and browser detection |
| 7 | SNMP | System description, OID-based device classification |
| 7 | MQTT, CoAP, Modbus, BACnet, EtherNet/IP | IoT and OT device identification |
| 7 | SIP, RTSP | VoIP phone and IP camera detection |
| 7 | LLMNR / NetBIOS | Windows hostname and workgroup resolution |

## Detection Capabilities

### Device Categories

| Category | Examples |
|----------|----------|
| **Network Infrastructure** | Routers, switches, access points, firewalls, load balancers, mesh routers |
| **Compute** | Servers, workstations, laptops, desktops, hypervisors, virtual machines, containers, cloud instances |
| **Mobile** | Phones, tablets (Apple, Android, Windows with MAC randomization handling) |
| **OT / ICS / SCADA** | PLCs (Siemens S7, Allen-Bradley, Beckhoff), RTUs, HMIs, building automation controllers, EV charging stations |
| **IoT / Smart Home** | Cameras, doorbells, thermostats, smart locks, smart plugs, smart lighting, robot vacuums, sensors |
| **Entertainment** | Smart TVs (Samsung, LG, Roku), game consoles, streaming devices, media players, smart speakers |
| **Storage** | NAS devices (Synology, QNAP, TrueNAS, Unraid, OpenMediaVault) |
| **Printers** | Network printers, scanners (IPP, JetDirect, LPD) |
| **VoIP** | IP phones, PBX systems, SIP endpoints |
| **Security** | Docker APIs (unencrypted), Kubernetes APIs, SOCKS proxies, VPN concentrators |

### Passive Banner Identification

Leetha passively captures service banners from observed TCP traffic without sending any packets:

| Protocol | Ports | What Is Identified |
|----------|-------|--------------------|
| SSH | 22 | Software, version, OS hints (OpenSSH, Dropbear) |
| MySQL / MariaDB | 3306 | Server version, auth plugin, MariaDB detection |
| PostgreSQL | 5432 | Server version from ParameterStatus |
| MSSQL | 1433 | TDS prelogin response |
| MongoDB | 27017 | Wire protocol version, server version |
| Redis | 6379 | RESP protocol, version from INFO |
| SMB | 445, 139 | SMB1/SMB2 dialect, server GUID |
| RDP | 3389 | X.224 negotiation, NLA/TLS capability |
| SMTP | 25, 465, 587 | MTA software (Postfix, Exim, Exchange) |
| IMAP / POP3 | 143, 110 | Server software (Dovecot, Cyrus) |
| FTP | 21 | Server software and version |
| MQTT | 1883 | CONNACK response, broker identification |
| RTSP | 554 | IP camera detection (Hikvision, Dahua, Axis) |
| SIP | 5060 | VoIP phone vendor identification |
| LDAP | 389, 636 | Directory server detection |
| Elasticsearch | 9200 | Cluster name, version |
| Docker API | 2375 | API version, OS (security finding if unencrypted) |
| SOCKS | 1080 | Proxy detection (SOCKS4/5), open proxy finding |
| BGP | 179 | Router identification, AS number extraction |
| VNC, Telnet, IRC | Various | Protocol version, login banners |

### Finding Rules

| Rule | Severity | Description |
|------|----------|-------------|
| `new_host` | INFO / WARNING / CRITICAL | New device discovered. Severity grades by authorization: approved → INFO, unapproved → WARNING, rejected → CRITICAL. Auto-resolves when the device is approved. |
| `identity_shift` | CRITICAL / HIGH | Device fingerprint class changed (category, vendor, or platform) |
| `addr_conflict` | WARNING | Multiple MACs claiming the same IP address |
| `low_certainty` | INFO | Device identification below confidence threshold |
| `stale_source` | INFO | Evidence source has not been seen recently |
| `randomized_addr` | INFO | MAC address randomization detected |
| `dhcp_anomaly` | HIGH | Rogue DHCP server, starvation attack, or relay-agent injection |
| `behavioral_drift` | WARNING | DNS vendor affinity shifted from one ecosystem to another |
| `device_went_offline` | INFO / WARNING | Device stopped sending traffic past its per-device threshold (WARNING when criticality is high/critical) |
| `device_came_online` | INFO | Device resumed traffic after being offline; auto-resolves the matching `device_went_offline` finding |

### Fingerprint Sources

| Source | Records | Data Provided |
|--------|---------|---------------|
| Huginn DHCP Vendors | 460K | DHCP vendor class identifiers with usable attribution |
| Huginn DHCP Combinations | 317 option lists | Option 55 links to annotated device profiles |
| Huginn-Muninn Devices | 122K | Device hierarchy used to enrich combination matches |
| AppleDB | 661 model identifiers | Product names for private-MAC Apple devices |
| Satori (7 feeds) | 1,812 | DHCP, User-Agent, TCP, SMB, SSH, HTTP, and SIP device signatures |
| OUI Master Database | 59K | MAC prefix lookup with IEEE assignments, device-type hints, and registrant history |
| IANA Enterprise Numbers | 67K | DHCPv6 enterprise ID to organization |
| JA3 TLS Fingerprints | Database | TLS client identification with matching |
| JA4+ TLS Fingerprints | Database | Modern TLS client identification with matching |
| p0f TCP Signatures | Database | TCP/IP stack OS fingerprinting |
| Rapid7 Recog | Database | SSH/HTTP/FTP/SMTP/SNMP/SMB banner & header fingerprints (service/OS/device) |
| Custom Vendor Patterns | 4,645 | Banner and protocol-specific identification |

## Architecture

```
src/leetha/
  capture/
    engine.py            Packet capture (per-interface scapy threads, BPF filters)
    protocols/           20 protocol parsers (ARP, DHCP, DNS, TLS, L2, banners, ...)
    banner/              Passive TCP banner capture (30 service matchers, connection tracking)
    dedup.py             TTL-based LRU deduplication cache
  processors/            Registry-based packet processors
    network.py           ARP, DHCP, DHCPv6, ICMPv6 discovery
    services.py          TCP SYN, TLS, HTTP User-Agent fingerprinting
    names.py             DNS, mDNS, SSDP, NetBIOS hostname/service resolution
    infrastructure.py    LLDP, CDP, STP, SNMP network device identification
    iot_scada.py         Modbus, BACnet, CoAP, MQTT, EtherNet/IP
    banner.py            Passive service banner evidence emission
    behavioral.py        DNS vendor affinity tracking
  evidence/              Evidence models and verdict computation engine
  fingerprint/           Device identification, OS intelligence, MAC analysis
  patterns/              JSON pattern loader, compiled regex matching, category index
  rules/                 Finding rules (new_host auth-graded, identity shift, presence, ...)
  probe/                 315 active service identification plugins
  store/                 SQLite and PostgreSQL storage repositories
  inventory/             External inventory importers (scheduler, credentials, DHCP leases)
    base.py              BaseImporter + ImportedDevice dataclass
    registry.py          @register_importer decorator
    scheduler.py         Per-importer jittered schedule + exponential backoff
    credentials.py       AES-GCM credential store with LEETHA_*_SECRET env override
    config_schema.py     Typed ConfigField validation
    log_filter.py        Redacts tokens/passwords/cookies from logs
    importers/           Built-in importers (DHCP leases)
  presence/              Online/offline sweeper + transition rules
  analysis/              Attack surface analysis, spoofing detection, DHCP anomaly detection
  sync/                  Fingerprint database sync with streaming JSON parsers
  topology.py            Network topology graph (gateway, core switch, AP, VM detection)
  pipeline.py            MAC-sharded packet dispatch with bounded queues
  ui/
    web/                 FastAPI dashboard with WebSocket real-time updates
    live.py              Live packet stream viewer
  console.py             Interactive REPL console
  cli.py                 Entry point and argument parsing
  cli_device.py          device set / tags / approve / reject / revoke / baseline commands
  cli_dhcp.py            dhcp-leases import / set-path commands
```

## Performance and Resource Management

| Component | Mechanism | Bound |
|-----------|-----------|-------|
| Worker queues | Bounded asyncio queues, drop-and-count on overflow | 10K packets per shard |
| Packet dedup | TTL-based LRU cache (300s TTL, 50K entries) | Stable memory, no state loss |
| Pattern matching | Pre-compiled regexes with category-indexed lookup | O(k) per match, not O(n) |
| Evidence chains | Capped at 20 per source, 200 total per device | Bounded per host |
| Database | SQLite WAL or PostgreSQL, time/host indexes | Optional retention |
| Sync downloads | Streaming JSON parsers (ijson support) | O(item) memory, not O(file) |
| Batch writes | SQLite transactions or PostgreSQL COPY (50 ops, 100ms window) | Amortized I/O |

## Testing

```bash
# Run full test suite
PYTHONPATH=src python -m pytest spec/ -v

# Run specific test group
PYTHONPATH=src python -m pytest spec/capture/ -v
PYTHONPATH=src python -m pytest spec/processors/ -v
PYTHONPATH=src python -m pytest spec/evidence/ -v
```

## Documentation

The [guide index](docs/wiki/Home.md) and the dashboard’s **Docs** page use the same Markdown files. Guides and screenshots ship with Leetha and can be read offline while the local dashboard is running.

| Task | Guide | Sample screen |
| --- | --- | --- |
| Install or refresh a local build | [Getting Started](docs/wiki/Getting-Started.md#install-from-a-checkout) · [CLI Reference](docs/wiki/CLI-Reference.md) | [Sign in](docs/images/login.png) |
| Access the dashboard | [Authentication](docs/wiki/Authentication.md) · [Web Dashboard](docs/wiki/Web-Dashboard.md) | [Inventory](docs/images/host-inventory.png) |
| Compare relationships and address coverage | [Topology](docs/wiki/Web-Dashboard.md#topology) · [Subnets](docs/wiki/Web-Dashboard.md#subnets) | [Grouped map](docs/images/topology-grouped.png) · [Subnet map](docs/images/subnet-map.png) |
| Review incidents and affected hosts | [Detections](docs/wiki/Web-Dashboard.md#detections) · [Exposure](docs/wiki/Web-Dashboard.md#exposure) | [Detections](docs/images/detections.png) · [Exposure](docs/images/exposure.png) |
| Inspect packets or load a recording | [Stream](docs/wiki/Web-Dashboard.md#stream) · [PCAP Import](docs/wiki/PCAP-Import.md) | [Stream](docs/images/stream.png) |
| Check feed provenance and freshness | [Fingerprint Sources](docs/wiki/Fingerprint-Sources.md) · [Inventory Sources](docs/wiki/Inventory-Sources.md) | [Sources](docs/images/feeds.png) |

[Preview Docs on desktop](docs/images/docs.png) · [Preview Docs on mobile](docs/images/docs-mobile.png)

### Additional guides

- [How It Works](docs/wiki/How-It-Works.md) · [Passive Network Discovery](docs/wiki/Passive-Network-Discovery.md) · [Active Probing](docs/wiki/Active-Probing.md)
- [Device Authorization](docs/wiki/Device-Authorization.md) · [Custom Properties](docs/wiki/Custom-Properties.md) · [Presence Monitoring](docs/wiki/Presence-Monitoring.md)
- [Interface Types and VPN Capture](docs/wiki/Interface-Types-VPN-Capture.md) · [Remote Sensors](docs/wiki/Remote-Sensors.md) · [Notifications](docs/wiki/Notifications.md)
- [Memory Usage and Swap](docs/wiki/Memory-Usage.md) · [Enterprise Storage](docs/wiki/Enterprise-Storage.md)
- [Attack Surface Analysis](docs/wiki/Attack-Surface-Analysis.md) · [Spoofing Detection](docs/wiki/Spoofing-Detection.md)

## Disclaimer

Leetha is a passive network analysis tool intended for **authorized use only** on networks you own or have explicit written permission to monitor.


- **No warranty.** This tool is provided as-is for educational, research, and defensive security purposes. The authors assume no liability for misuse, false positives, missed detections, or any actions taken based on its output.
- **Legal compliance required.** Unauthorized network monitoring may violate local, state, or federal law. Passive packet capture in promiscuous mode may be subject to wiretapping statutes in some jurisdictions. Always ensure compliance with applicable regulations, organizational policies, and rules of engagement before deploying.
- **Not a substitute for professional assessment.** Leetha is a supplementary tool for network visibility. It does not replace vulnerability scanners, penetration tests, or qualified security assessments.

## Credits

### Upstream Data Sources

Leetha's fingerprinting accuracy depends on data generously maintained by these projects:

- **[Huginn-Muninn](https://github.com/Ringmast4r/Huginn-Muninn)** by **[Ringmast4r](https://github.com/Ringmast4r)** -- DHCP vendor classes, annotated DHCP combinations, Satori fingerprints, AppleDB models, and device hierarchy.
- **[OUI Master Database](https://github.com/Ringmast4r/OUI-Master-Database)** -- MAC assignments from the [IEEE OUI Registry](https://standards-oui.ieee.org/) with community and historical data.
- **[p0f](https://lcamtuf.coredump.cx/p0f3/)** -- TCP/IP stack fingerprinting signatures by Michal Zalewski. The foundation for passive OS detection.
- **[JA3](https://github.com/salesforce/ja3)** -- TLS client fingerprinting method by Salesforce.
- **[JA4+](https://github.com/FoxIO-LLC/ja4)** -- Next-generation TLS fingerprinting by FoxIO, LLC. JA4 methodology and specification are Copyright (c) 2023, FoxIO, LLC.
- **[IANA](https://www.iana.org/assignments/enterprise-numbers/)** -- Enterprise number assignments for SNMP and protocol OIDs.

### Inspiration

- **[p0f](https://lcamtuf.coredump.cx/p0f3/)** by Michal Zalewski -- pioneered passive TCP/IP fingerprinting. Leetha's TCP SYN analysis draws from p0f's methodology.


## License

[GNU General Public License v3.0](LICENSE)
</div>
