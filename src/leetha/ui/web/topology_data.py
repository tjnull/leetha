"""Bounded topology reads and passive enrichment for the map and SVG exports."""
from __future__ import annotations

import asyncio
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from leetha.platform import get_routes
from leetha.topology import build_topology_graph
from leetha.ui.web.routers import subnets

logger = logging.getLogger(__name__)

# A source-first index can stop after the matching range even if there are
# fewer than 5000 rows. The timestamp-only plan reads unrelated history.
RECENT_SERVICES = (
    "SELECT hw_addr, payload FROM sightings "
    "WHERE source = ? ORDER BY timestamp DESC LIMIT 5000"
)
RECENT_ARP = (
    "SELECT hw_addr FROM sightings WHERE source = 'arp' ORDER BY timestamp DESC LIMIT 5000"
)
RECENT_NEIGHBORS = (
    "SELECT hw_addr, payload FROM sightings "
    "WHERE source = ? AND timestamp >= ? ORDER BY timestamp DESC LIMIT 5000"
)

# Avoid decoding every verdict evidence chain and the legacy raw_evidence blob.
_INVENTORY = """
    SELECT h.hw_addr AS mac, h.ip_addr AS ip_v4, h.ip_v6, h.last_active AS last_seen,
           h.mac_randomized AS is_randomized_mac, h.disposition AS alert_status,
           v.category AS device_type, v.vendor AS manufacturer, v.platform AS os_family,
           v.model, COALESCE(v.hostname, d.hostname) AS hostname,
           COALESCE(v.certainty, 0) AS confidence,
           d.owner, d.location, d.criticality, d.tags, d.authorization,
           COALESCE(d.is_online, 1) AS is_online
    FROM hosts h
    LEFT JOIN verdicts v ON v.hw_addr = h.hw_addr
    LEFT JOIN devices d ON d.mac = h.hw_addr
    WHERE h.ip_addr IS NOT NULL OR h.ip_v6 IS NOT NULL
"""


def _decoded(value, expected):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return expected()
    return value if isinstance(value, expected) else expected()


def _local_networks(capturing):
    try:
        bindings = subnets.connected(capturing)
        networks = [net for (interface, net), _ in bindings if not capturing or interface in capturing]
    except OSError:
        logger.warning("Cannot read local network information", exc_info=True)
        return [], set()
    try:
        routes = get_routes()
    except OSError:
        logger.warning("Cannot read default routes", exc_info=True)
        return networks, set()
    addresses = {str(ip) for (name, _), ips in bindings if name in capturing for ip in ips}
    defaults = {
        r["gateway"] for r in routes if r.get("gateway") and r.get("dst") in ("default", "0.0.0.0/0", "0.0.0.0", "::/0")
        and (not capturing or r.get("dev") in capturing or r.get("dev") in addresses)
    }
    return networks, defaults


def _assemble(rows, overrides, bindings, history, mdns, arp, reports, parents, capturing):
    networks, defaults = _local_networks(capturing)
    devices = {}
    for row in rows:
        d = dict(row)
        d["tags"] = _decoded(d["tags"], list)
        d["authorization"] = d["authorization"] or "unapproved"
        devices[d["mac"]] = d

    addresses = defaultdict(dict)
    for mac, ip in history:
        if mac in devices and ip:
            addresses[mac][ip] = None
    for mac, ips in addresses.items():
        primary = devices[mac]["ip_v4"]
        all_ips = list(dict.fromkeys(([primary] if primary else []) + list(ips)))
        if len(all_ips) > 1:
            devices[mac]["all_ips"] = all_ips

    services = defaultdict(set)
    for mac, payload in mdns:
        data = _decoded(payload, dict)
        service = data.get("service") or data.get("name") or data.get("service_type")
        if isinstance(service, str) and service:
            services[mac].add(service)

    neighbors = []
    enriched = set()
    for mac, payload in reports:
        if mac in devices:
            devices[mac]["has_lldp"] = True
        data = _decoded(payload, dict)
        # The advertising port and chassis can have different MACs on the
        # same device. Only an explicit peer identifies a second device.
        peer = data.get("neighbor_mac")
        if isinstance(peer, str):
            neighbors.append({"device_mac": mac, "neighbor_mac": peer.lower(), "port_id": data.get("port_id")})
        chassis = data.get("chassis_id") or data.get("device_id")
        chassis = chassis.lower() if isinstance(chassis, str) else None
        if chassis not in devices:
            chassis = mac
        desc = data.get("system_description") or data.get("platform")
        if chassis in devices and chassis not in enriched and isinstance(desc, str) and desc:
            enriched.add(chassis)
            device = devices[chassis]
            device["model"] = desc.split(",")[0].strip()
            if not device["hostname"] and isinstance(data.get("system_name"), str):
                device["hostname"] = data["system_name"]

    for override in overrides:
        device = devices.get(override["hw_addr"])
        if device:
            device["manual_override"] = override
            for key in ("device_type", "manufacturer", "model", "hostname", "os_family", "connection_type"):
                if override.get(key):
                    device[key] = override[key]
            if override.get("disposition"):
                device["alert_status"] = override["disposition"]

    gateways = [b for b in bindings if b.get("source") in ("auto_gateway", "dhcp_server")
                and (not capturing or not b.get("interface") or b["interface"] in capturing)]
    for mac, d in devices.items():
        ip = d["ip_v4"] or d["ip_v6"]
        if ip in defaults:
            gateways.append({"mac": mac, "ip": ip, "source": "default_route"})
    counts = Counter(row[0] for row in arp)
    return build_topology_graph(
        devices=list(devices.values()), gateways=gateways, networks=networks,
        arp_entries=[{"mac": mac, "packet_count": n} for mac, n in counts.items()],
        lldp_neighbors=neighbors, device_mdns_services=services, overrides=parents,
    )


async def read_topology(app):
    conn = app.store.connection

    async def fetch(sql, params=()):
        async with conn.execute(sql, params) as cursor:
            return await cursor.fetchall()

    rows = await fetch(_INVENTORY)
    overrides = await app.store.overrides.find_all()
    parents = await app.store.topology_overrides.find_all()
    bindings = await app.db.list_trusted_bindings()
    async with app.db._conn.execute("SELECT mac, ip FROM arp_history ORDER BY last_seen DESC") as cur:
        history = await cur.fetchall()
    mdns = await fetch(RECENT_SERVICES, ("mdns",))
    arp = await fetch(RECENT_ARP)
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
    reports = await fetch(RECENT_NEIGHBORS, ("lldp", cutoff))
    reports.extend(await fetch(RECENT_NEIGHBORS, ("cdp", cutoff)))
    return await asyncio.to_thread(
        _assemble, rows, overrides, bindings, history, mdns, arp, reports, parents,
        set(app.capture_engine.interfaces),
    )
