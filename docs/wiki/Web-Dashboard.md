# Web dashboard

Open `https://localhost` for a default local installation, or use the address your administrator provides. See [Getting Started](Getting-Started.md) for launch options and [Authentication](Authentication.md#sign-in) if you see a token prompt. The examples below use sample data.

## Overview

Start at `/` to check **Hosts identified**, **Observations**, **Active findings** and **Protocols**. One host can produce many observations. If counts look unexpectedly low, check **Adapters** and [Capture Health](#capture-health) before drawing conclusions about coverage.

## Inventory

Open **Inventory** (`/inventory`) and search by MAC address, IP, hostname or vendor. Narrow the list by category, platform, vendor, certainty, criticality, authorization, discovery period or presence. Sort by **Last Active** to find recently observed hosts.

![Inventory showing host filters and sortable columns](../images/host-inventory.png)

Select a row to open the host drawer.

- **Summary** shows identity, classification, certainty and timestamps.
- **Labels** lets you review authorization, adjust the [presence threshold](Presence-Monitoring.md), edit [custom properties](Custom-Properties.md) or correct a classification.
- **Activity** shows services, observations and the host timeline.
- **Evidence** shows the sources and fingerprints behind the classification. A high certainty score still needs human review.

The **Discovery** filter distinguishes hosts first seen during learning from later arrivals. Adjust the learning window in **Settings → Discovery & Alerting**. Administrators can select rows to approve, reject or revoke authorization in bulk. See [Device Authorization](Device-Authorization.md#discovery_context) for the distinction between discovery and approval.

## Topology

The interactive map hides hosts last seen more than 30 days ago. Use **Show devices unseen for 30+ days** in the filters to include them again. This display setting preserves inventory, history and full topology exports.

Use **Topology** (`/topology`) to follow relationships between hosts. Open **Map key** for the line styles. LLDP links come from neighbor reports, manual links are overrides and some links are inferred. A line alone cannot confirm a cable or current traffic.

The collector matches addresses to the most specific connected prefix on a capture interface. It prefers the local default route when choosing a gateway. Offline devices, conflicting active owners of the same IP and stale bindings that no longer match a host's address are ineligible. Hover over a gateway to see the source.

Hover over a link to see whether it is inferred. SVG exports draw inferred links with dashes. **Parent unknown** means Leetha could not establish a parent from the available evidence. This can happen when a sensor supplies no local network mask or several access points are plausible. A manual parent takes precedence.

![Grouped network map with infrastructure and endpoint icons](../images/topology-grouped.png)

- **Recent activity** marks a device or group seen in the past 45 seconds. The light moves along its link when animations are enabled and stays centered with reduced motion. Its movement does not establish packet direction, route or bandwidth.
- **Grouped** combines four or more eligible endpoints with the same parent, subnet and link type. Zoom in to see how many members were seen in the last 30 minutes. A quiet device can appear offline.
- Open a group to find a member or choose **Devices** for individual devices. Search works within the current filters. Press Enter to locate the first match.
- Hover over an icon to highlight direct links. Select a device to inspect its record. Switch orientation or use **Fit map to view** to recover the wider context.
- Device totals include grouped members and exclude the Internet marker. [SVG exports and shared images](#topology-export-and-share-links) include the full network even when the browser view is filtered.

## Subnets

Open **Subnets** (`/subnets`) from the sidebar or **Subnet map** from Inventory. Select an
adapter and its connected IPv4 or IPv6 network. Leetha uses the adapter's
actual mask. It never sends probes. The grid shows up to 256 addresses at
a time, while counts cover the entire selected prefix. Use the block
arrows, the observed block list, or **Jump to IP address** for large networks.

- **Identified** means an observed address has a host with a hostname,
  vendor, category, or platform. Identification does not imply authorization.
- **Discovered** means a host was observed without those details.
- **This adapter** marks the collector's own addresses.
- **Not observed** means no retained match on this interface. The address
  could still be in use. IPv4 network and broadcast addresses are excluded
  from coverage except on /31 and /32 networks.

Select a count to highlight addresses. Select a cell to see last observation
times and open a host's detailed record. Multiple MACs can reflect address
reuse. An **Inventory match** uses the host address when an older sighting
lacks a source IP. Destination-only traffic, offline captures and other
adapters are excluded. Changing the retention policy can change coverage.

![Subnet address grid with coverage counts and selected address details](../images/subnet-map.png)

## Detections

In **Detections** (`/detections`), active incidents group findings for one device and detection type. Select a severity, device, type or recent incident to open the matching records in **Findings**. Use **Reset filters** to return to the full active list.

**Daily findings** counts individual findings across seven UTC dates, including resolved findings. Select a bar to see its severity counts. The chart and the incident cards use different units. The current API groups up to 10,000 active findings and builds the timeline from up to 50,000 recent findings.

![Detections dashboard and daily findings by severity](../images/detections.png)

In **Findings**, check the device, time range and evidence for each incident. Review **Exclusions** when a known rule or device appears to be missing.

## Exposure

The **Exposure** matrix (`/exposure`) groups findings by category and severity. Select a cell to review that combination, or a category name to include every severity. **Affected hosts** counts each host once per finding, even if the same host appears on several ports. Select a host to see the underlying findings.

The dashboard separates informational findings from low and medium severity. Use the **Chains** card to open the chains view. A failed refresh is marked as unavailable or shows the previous report with a warning.

![Exposure matrix by category and severity with affected hosts](../images/exposure.png)

## Stream

In **Stream** (`/stream`), **Live stream** shows the newest packets first. Each bar counts packet messages received by this browser in one completed second over the last minute. Packet rows show capture times, so imported captures can show earlier dates. Use Capture Health to check the capture engine's throughput.

- Select a protocol bar or use the protocol menu to filter the list. Search by hostname, address or packet field. **Filters** adds IP, MAC and alert criteria. These controls only change the list.
- Select a row to inspect its full addresses, device identity, packet fields and any attached evidence or alerts.
- Scrolling down, choosing **Older** or pressing **Pause** freezes the view while new packets keep arriving. **Resume** returns to the newest packets. The browser retains 200 packets and displays 50 per page. During a long pause older packets can leave the live buffer.
- **Clear stream history** resets the browser's buffer, chart and session count. Stored observations remain available.

**Overview** separates 24-hour protocol and connection statistics from addresses ranked in the current buffer. **Filter builder** manages capture filters. **Capture config** shows interface settings and the PCAP export action. To import a capture, use **Import PCAP** or drop a capture file on the page.

![Live packet stream with protocol filters and recent packets](../images/stream.png)

## Sources

Open **Sources** (`/feeds`). Select a status tile to filter the feed list. Each entry identifies its publisher, origin, upstream link, and local cache information. **Sync date unknown** includes older snapshots with only a file modification time. A successful download alone cannot confirm that a device classification is correct. See [Fingerprint Sources](Fingerprint-Sources.md).

**Inventory Sources** appears below the feed list. It lets you upload a DHCP lease file (ISC dhcpd or dnsmasq format,
auto-detected). Imported devices appear in the device inventory with
`passively_observed=false` until a real packet arrives for them, suppressing
the `new_host` rule for inventory-only hosts. See
[Inventory Sources](Inventory-Sources.md) for the underlying importer
framework.

![Reference feeds with sync status and source details](../images/feeds.png)

## Rules

Open **Rules** (`/rules`) to review custom fingerprint patterns. Select a pattern type and use **Live Test** to check a proposed match. Use JSON import and export to move patterns between installations.

## Capture Health

**DNS bursts by device** ranks the ten busiest senders by accepted queries in the last 60 seconds. Each bar spans one second. All rows share a scale so you can compare a burst with activity on quieter hosts. Shares use the total after duplicate filtering and queue admission. The chart keeps counts without retaining query names. The **Other senders** row groups excess devices when a second exceeds 1,024 distinct MACs.

Compare **Remote frame age**, **Queue wait**, analysis and persistence timings to locate a growing delay. A sensor heartbeat reports send drops independently of collector queue drops. The Settings page accepts queue count, memory budget and adaptive worker settings. Restart the collector to apply them.

Check **Capture Health** (`/capture-health`) for the processing queue, hourly sightings, resource use and inputs this session. A growing queue means processing is falling behind input. Compare drops and memory use with [Memory Usage and Swap](Memory-Usage.md). Stream counts only describe packets delivered to your browser.

## Adapters

Open **Adapters** (`/adapters`) to check interface addresses and capture state. Enable capture on the intended interface. If the list is empty or traffic never appears, check interface availability and capture permissions on the server. See [Interface Types and VPN Capture](Interface-Types-VPN-Capture.md).

## Settings

In **Settings** (`/settings`), use **General** for server preferences, **Capture & Probing** for collection options and **Discovery & Alerting** for the learning window. **Database** covers storage, **Notifications** configures delivery, and **Appearance** adjusts display preferences. Use **Import / Export** to transfer configuration.

## Docs

Open **Docs** (`/docs`) to browse the bundled guides. Filter by title or use **On this page** to jump to a section. Select a screenshot to open it at full size in a new tab. On narrow screens, open **Guides** to browse the list. Copy the address after selecting a section to share its location with another user of the same instance.

## REST API

See [Authentication](Authentication.md#api-authentication) for request headers and roles.

### Documentation and capture

| Verb | Path | Returns |
| --- | --- | --- |
| GET | `/api/wiki` | Ordered guide titles and slugs |
| GET | `/api/wiki/{slug}` | Rendered guide HTML and title |
| GET | `/api/capture/health` | Processing and resource statistics |

### Host Endpoints

| Verb | Path | Returns |
|------|------|---------|
| GET | `/api/devices` | Paginated, filterable, sortable host list. Filters: `q`, `manufacturer`, `device_type`, `os_family`, `alert_status`, `interface`, `confidence_min`, `criticality`, `owner`, `location`, `tag`, `authorization`, `is_online` |
| GET | `/api/devices/export` | Bulk CSV or JSON export (includes custom-property + authorization + presence columns) |
| GET | `/api/devices/{mac}` | Single host detail with authorization, labels and presence |
| GET | `/api/devices/{mac}/detail` | Single host detail plus evidence chain |
| GET | `/api/devices/{mac}/observations` | Evidence timeline for one host |
| GET | `/api/devices/{mac}/coverage` | Source coverage diagnostics |
| GET | `/api/subnets` | Connected prefixes and observed addresses |
| PUT | `/api/devices/{mac}/override` | Apply a manual Verdict override |
| PATCH | `/api/devices/{mac}` | Update custom properties (owner, location, criticality, tags, notes, presence_threshold_seconds). Validates: criticality ∈ {low, medium, high, critical}, tags ≤ 20 non-empty strings, threshold 30--86400s, owner/location ≤ 200 chars, notes ≤ 2000 chars |

### Authorization Endpoints

| Verb | Path | Role | Returns |
|------|------|------|---------|
| POST | `/api/devices/{mac}/approve` | admin | Approve device, record audit row |
| POST | `/api/devices/{mac}/reject` | admin | Reject device, record audit row |
| POST | `/api/devices/{mac}/revoke` | admin | Return device to unapproved state |
| POST | `/api/devices/bulk/authorization` | admin | Apply `approve`/`reject`/`revoke` to up to 500 MACs at once |
| POST | `/api/baseline/finish` | admin | Close the learning window; start alerting on new arrivals |
| POST | `/api/baseline/restart-learning` | admin | Re-enter learning |
| POST | `/api/baseline/clear-attestations` | admin | Undo approvals made by the removed bulk command |
| POST | `/api/baseline/reset` | admin | Return every non-unapproved device back to unapproved |
| GET | `/api/baseline/status` | analyst | Learning-window state plus authorization counts |
| GET | `/api/devices/{mac}/authorization/history` | analyst | Per-device audit trail (newest first) with `limit` query param |

Body schema for approve/reject/revoke (all optional): `{"reason": "..."}` — recorded in the audit row.

Bulk body: `{"action": "approve"|"reject"|"revoke", "macs": [...], "reason": "..."}`. Returns `{updated: N, missing: [...], action}`.

### Inventory Endpoints

| Verb | Path | Role | Returns |
|------|------|------|---------|
| POST | `/api/inventory/dhcp-leases/upload` | admin | Multipart file upload; parses ISC dhcpd or dnsmasq lease file in memory and persists devices with `passively_observed=false` |

### Alert Endpoints

| Verb | Path | Returns |
|------|------|---------|
| GET | `/api/incidents/grouped` | Grouped findings |
| GET | `/api/incidents/timeline` | Finding totals over time |
| GET | `/api/alerts` | Filterable alert list |
| POST | `/api/alerts/{alert_id}/acknowledge` | Acknowledge a single alert |

### Attack Surface Endpoints

| Verb | Path | Returns |
|------|------|---------|
| GET | `/api/attack-surface` | Complete analysis (findings + chains + summary) |
| GET | `/api/attack-surface/summary` | Aggregate statistics |
| GET | `/api/attack-surface/chains` | Chain list only |
| GET | `/api/attack-surface/exclusions` | Active exclusion list |
| POST | `/api/attack-surface/exclude` | Create exclusion (ip, mac, or rule) |
| DELETE | `/api/attack-surface/exclude/{exc_type}/{exc_value}` | Remove an exclusion |

### Adapter Endpoints

| Verb | Path | Returns |
|------|------|---------|
| GET | `/api/interfaces` | All detected adapters with capture state |
| POST | `/api/interfaces/{name}/enable` | Begin capture on adapter |
| POST | `/api/interfaces/{name}/disable` | Halt capture on adapter |

### Sync Endpoints

| Verb | Path | Returns |
|------|------|---------|
| GET | `/api/sync/sources` | Source list with status |
| POST | `/api/sync/{source_name}` | Initiate sync for a named source |

### Pattern Endpoints

| Verb | Path | Returns |
|------|------|---------|
| GET | `/api/patterns` | All custom patterns |
| POST | `/api/patterns/{pattern_type}` | Register a new pattern |
| DELETE | `/api/patterns/{pattern_type}/{index}` | Delete a pattern |

---

### Topology Export and Share Links

**Export** downloads the full server-rendered SVG. A **Share** link gives anyone who has the URL read-only access to the network picture. Treat the URL as sensitive. Rotating or revoking it stops future access through the old URL. Previously downloaded images remain available to their recipients.

| Method | Route | Role | Purpose |
|---|---|---|---|
| `GET` | `/api/topology/export.svg` | any | Download the current map |
| `GET` | `/api/topology/share` | any | Report whether a link is active |
| `POST` | `/api/topology/share` | admin | Mint or rotate the key |
| `DELETE` | `/api/topology/share` | admin | Revoke the link |
| `GET` | `/share/{key}/topology.svg` | none | The read-only snapshot |

## Live updates

The dashboard uses `/ws` for events including `device_discovered`, `device_update`, `finding_created`, `import_progress` and `import_complete`. Some views also fetch periodic summaries. See [WebSocket authentication](Authentication.md#browser-and-websocket-sessions).
