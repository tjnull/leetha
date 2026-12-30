# Getting Started

This guide walks through installation, initial database sync, launching your first capture, and key configuration options.

---

## 1. Requirements

Leetha needs **Python 3.11+** for Python installations. On Windows, install Npcap before capturing packets; Linux and macOS need packet-capture privileges.

---

## 2. Install the Package

Install the dashboard and CLI together with pipx.

```bash
pipx install git+https://github.com/tjnull/leetha.git
leetha --version
leetha check-bundle
```

### Install from a checkout

From the directory containing `pyproject.toml`, use `pipx install .` for a first install. To refresh an existing local installation after pulling changes, run `pipx install . --force`. Restart the dashboard process to load the new version.

If pipx reports **this record has no preinstall history**, check how that environment was originally installed. If you never used `--preinstall` and `pipx reinstall --help` lists the option, run `pipx reinstall --assume-no-preinstalls leetha` and retry the local install. If you used preinstall packages, preserve the original requirements in the pipx snapshot. Avoid guessing when the history is unknown.

On Windows, the released `.exe` includes Python. Verify its packaged resources before starting the dashboard:

```powershell
.\leetha.exe check-bundle
.\leetha.exe --web
```

### Key Dependencies

| Library | Role |
|---------|------|
| scapy (>= 2.5) | Raw packet interception and protocol decoding |
| fastapi (>= 0.104) | Backend REST API |
| uvicorn[standard] (>= 0.24) | ASGI server powering the web interface |
| websockets (>= 12.0) | Push-based device update delivery |
| rich (>= 13.0) | CLI formatting and progress display |
| aiohttp (>= 3.9) | Non-blocking HTTP for database synchronization |
| psycopg (>= 3.2) | PostgreSQL storage |
| aiosqlite (>= 0.19) | Standalone SQLite support |
| psutil (>= 5.9) | Adapter enumeration via scan_adapters |

The React + shadcn/ui + Tailwind CSS frontend is pre-compiled and bundled in the package -- no Node.js toolchain is required.

---

## 3. Fetch Reference Databases (Optional)

Leetha ships with built-in patterns. Syncing adds reference data for more devices and protocols.

```bash
leetha sync
```

This pulls 17 sources (about 84 MB) into leetha's cache directory. List the configured feeds:

```bash
leetha sync --list
```

Grab a single source if bandwidth is limited:

```bash
leetha sync --source p0f
```

Open [Sources](Web-Dashboard.md#sources) to check which feeds have a local cache and when each was last refreshed. Leetha can start with its built-in data if you skip this step.

Full details on each source: [Fingerprint Sources](Fingerprint-Sources.md).

### MAC Randomization Note

Modern Apple (iOS 14+) and Android (10+) devices randomize their Wi-Fi MAC addresses by default. This means the OUI prefix no longer reliably identifies the vendor. Leetha handles randomized MACs through multiple strategies:

- **mDNS exclusive services**: Apple-exclusive services like `_apple-mobdev2._tcp` and `_companion-link._tcp` produce 97% certainty evidence that identifies the real vendor despite MAC randomization.
- **DHCP Option 61 (Client-ID)**: Some devices include a stable client identifier in DHCP exchanges that persists across MAC rotations, enabling Leetha to correlate multiple randomized addresses to the same physical device.
- **Behavioral correlation**: Hostname, DHCP options, TCP stack signatures, and mDNS instance names are combined to group randomized MACs belonging to the same device.

No configuration is needed -- randomized MAC handling is automatic.

---

## 4. Launch Leetha

Leetha provides three primary entry points. Pick whichever fits your workflow.

### Web Dashboard (recommended)

```bash
leetha --web
```

Open `https://localhost` for the default port. To listen only on the local machine at a higher port, run `leetha --web --host 127.0.0.1 --port 9090` and open `https://127.0.0.1:9090`.

If the sign-in page appears, follow [Authentication](Authentication.md#sign-in). Open **Adapters** and enable capture on an authorized interface. Check **Capture Health** for incoming packets, then open **Inventory**. See the [Web Dashboard](Web-Dashboard.md) for a tour.

#### First launch

While Leetha builds its fingerprint indexes, the dashboard may display **Leetha is starting** and some API requests may return HTTP 503. The page opens automatically when the backend is ready. Sign-in remains accessible during startup.

#### Stopping the dashboard

From the interactive console, **Ctrl+C** stops the web server and returns you
to the `leetha>` prompt; a second **Ctrl+C** exits leetha. Started directly
(`leetha --web`), one Ctrl+C shuts it down.

### CLI Live Stream

```bash
leetha --live -i eth0                # observe packets on eth0
leetha --live --decode -i wlan0      # verbose protocol breakdown
leetha --live --filter mdns          # show only mDNS frames
leetha --live --filter mac=DE:AD     # match a MAC prefix
```

### Interactive Console

```bash
leetha -i eth0
```

The console gives you a REPL with tab completion:

```
leetha> help          available commands
leetha> devices       discovered host table
leetha> alerts        active alert list
leetha> start web     spin up the dashboard
leetha> start cli     switch to live stream
leetha> sync          refresh databases
leetha> status        uptime, adapter state, DB stats
leetha> exit          shut down
```

---

## 5. Specify Network Adapters

Use the `-i` flag once per adapter.

```bash
leetha --web -i enp3s0                    # one adapter
leetha --web -i enp3s0 -i wlan0           # two adapters
```

Each adapter specification supports an optional classification and display label:

```
<name>[:<classification>[:<label>]]
```

**Supported classifications:**

| Classification | Behavior |
|----------------|----------|
| `local` (default) | Full rule evaluation including Layer 2 |
| `vpn` | Layer 2 rules suppressed -- ARP/NDP over tunnels is not reliable |
| `proxy` | Same suppression as vpn |
| `pivot` | Same suppression as vpn |

```bash
leetha -i tun0:vpn                  # mark tun0 as VPN
leetha -i tun0:vpn:htb-lab          # VPN with a friendly label
leetha -i tap0:pivot:internal-dmz   # pivoted tap adapter
```

### Saving Adapter Preferences

Store adapter selections so they persist between sessions:

```bash
leetha interfaces list                # enumerate system adapters via scan_adapters
leetha interfaces add enp3s0          # remember this adapter
leetha interfaces add tun0:vpn        # remember with classification
leetha interfaces remove enp3s0       # forget it
leetha interfaces show enp3s0         # display adapter details
```

Preferences are written to `~/.leetha/interfaces.json`.

---

## 6. Activate Service Probing (Optional)

Leetha is passive by default. For deeper service enumeration, enable the `ServiceProbe` engine:

```bash
leetha --web --probe -i eth0           # probe while capturing
leetha probe 10.10.14.5:443                # probe a single endpoint
```

The probe system loads 300+ `ServiceProbe` plugins. Each plugin opens a `ServiceConnection` to the target, calls `identify(conn)`, and returns a `ServiceIdentity` containing the service name, version, and protocol metadata. Probes run with rate limiting and a configurable cooldown between repeat visits.

---

## 7. Configuration Reference

Standalone installations use SQLite by default. Run `leetha db status` to check the active backend. See [Enterprise Storage](Enterprise-Storage.md) for PostgreSQL, Docker Compose and migration options.

| Location | Default Path | Environment Variable | Purpose |
|----------|-------------|----------------------|---------|
| Data directory | `~/.leetha/` | `LEETHA_DATA_DIR` | SQLite store, tokens, settings, custom patterns, overrides |
| Cache directory | `~/.leetha/cache/` | `LEETHA_CACHE_DIR` | Downloaded fingerprint databases |

### Adjustable Settings

| Setting | Default | Purpose |
|---------|---------|---------|
| `web_host` | `0.0.0.0` | Bind address for the React dashboard |
| `web_port` | `443` | Port for the dashboard |
| `web_tls` | `true` | Enable TLS (HTTPS). Use `--no-tls` to disable |
| `worker_count` | `1` | Packet processing workers. See [Memory Usage and Swap](Memory-Usage.md) before increasing this value. |
| `db_batch_size` | `50` | Rows buffered before flushing to Store |
| `db_flush_interval` | `0.1` | Flush cadence in seconds |
| `sync_interval_days` | `7` | Days between automatic database refreshes |
| `probe_enabled` | `false` | Whether ServiceProbe plugins run |
| `probe_max_concurrent` | `10` | Simultaneous probe connections |
| `probe_cooldown_seconds` | `3600` | Seconds before re-probing a target |
| `baseline_learning_mode` | `automatic` | `automatic`, `always_learning`, or `manual` |
| `baseline_quiet_period_minutes` | `30` | Minimum silence before the network counts as learned |
| `baseline_max_window_days` | `7` | Hard cap on the learning period |

---

## 8. What to Expect on a New Network

During automatic learning, Leetha records newly observed unapproved hosts at INFO severity. This keeps an initial inventory of 200 hosts from producing 200 warnings.

After the learning window closes, an unapproved device observed for the first time can trigger a WARNING. Check earlier coverage before concluding the device recently joined the network.

```bash
leetha baseline status      # learning state, when it started, last new device
```

If you know the inventory is complete and would rather not wait, close the
window yourself with `leetha baseline finish`, or use
**Settings -> Discovery & Alerting** in the dashboard.

Seeing only INFO findings for the first stretch is therefore expected, not a
misconfiguration. See [Device Authorization](Device-Authorization.md) for the
full model.

---

## 9. Running Leetha with sudo

Live capture requires packet capture privileges. On Linux this can be provided by root or `CAP_NET_RAW`. Leetha
hands ownership of anything it writes back to the invoking user, so later
unprivileged commands keep working.

If you are upgrading from a version before 1.4.0 you may still have
root-owned leftovers from an earlier run -- typically seen as a
`PermissionError` from `leetha auth reset-token`. Fix them once:

```bash
sudo chown -R "$(id -un):$(id -gn)" ~/.leetha
```

---

## 10. Running the Test Suite

Leetha's tests live under `spec/`:

```bash
pytest spec/
```

---

## Where to Go Next

- [CLI Reference](CLI-Reference.md) -- complete flag and subcommand documentation
- [How It Works](How-It-Works.md) -- architecture walkthrough: PacketCapture through VerdictEngine to Store
- [Web Dashboard](Web-Dashboard.md) -- page-by-page guide to the React frontend
- [Attack Surface Analysis](Attack-Surface-Analysis.md) -- FindingRules and attack chain playbooks
