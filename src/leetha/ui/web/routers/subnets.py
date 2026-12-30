"""Passive address coverage for networks assigned to this collector."""
from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections import defaultdict

import psutil
from fastapi import APIRouter

router = APIRouter()


def _network(address, mask):
    # psutil may supply a full IPv6 netmask instead of a prefix length.
    if ":" in str(mask):
        bits = f"{int(ipaddress.IPv6Address(mask)):0128b}"
        if "01" in bits:
            raise ValueError("Non-contiguous netmask")
        mask = bits.count("1")
    return ipaddress.ip_network(f"{address}/{mask}", strict=False)


def connected(capturing):
    """Use real, up interfaces only. Never guess a /24 when the mask is missing."""
    stats = psutil.net_if_stats()
    groups = {}
    for name, bindings in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup:
            continue
        for binding in bindings:
            if binding.family not in (socket.AF_INET, socket.AF_INET6) or not binding.netmask:
                continue
            try:
                ip = ipaddress.ip_address(binding.address.split("%")[0])
                net = _network(ip, binding.netmask)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
                continue
            groups.setdefault((name, net), set()).add(ip)
    return sorted(groups.items(), key=lambda item: (
        item[0][0] not in capturing, item[0][1].version, item[0][1].is_link_local,
        item[0][0], item[0][1],
    ))


async def observations(conn, interface):
    # Group before joining identity metadata. Never treat a destination or
    # an observation from another adapter/import as evidence of a local host.
    tag = interface + ":vlan:"
    rows = await conn.execute("""
        WITH seen AS (
            SELECT hw_addr, src_ip, MAX(timestamp) AS last_seen
            FROM sightings
            WHERE interface = ? OR (interface >= ? AND interface < ?)
            GROUP BY hw_addr, src_ip
        )
        SELECT s.hw_addr, s.src_ip, s.last_seen, h.ip_addr, h.ip_v6,
               v.hostname, v.vendor, v.category, v.platform, v.certainty
        FROM seen s JOIN hosts h ON s.hw_addr=h.hw_addr
        LEFT JOIN verdicts v ON v.hw_addr=s.hw_addr
        WHERE s.src_ip IS NOT NULL OR NOT EXISTS (
            SELECT 1 FROM sightings other WHERE other.hw_addr = s.hw_addr
            AND other.interface <> ? AND (other.interface < ? OR other.interface >= ?)
        )
        ORDER BY s.last_seen DESC, s.hw_addr
    """, (interface, tag, interface + ":vlan;") * 2)
    return await rows.fetchall()


def coverage(network, local, rows, focus):
    """Return one bounded address window, with counts over the entire prefix."""
    reserved = {}
    if network.version == 4 and network.prefixlen < 31:
        reserved = {network.network_address: "Network", network.broadcast_address: "Broadcast"}
    by_ip = defaultdict(dict)
    missing = {"", "unknown", "unclassified", "other", "n/a", "-"}
    for mac, source, stamp, ipv4, ipv6, name, vendor, category, platform, certainty in rows:
        # Older parsers didn't always store the sender IP. Only associate
        # inventory addresses for MACs actually observed on this interface.
        for value in ([source] if source else [ipv4, ipv6]):
            if not value:
                continue
            try:
                ip = ipaddress.ip_address(value.split("%")[0])
            except ValueError:
                continue
            if ip not in network or ip in reserved or ip.is_multicast or ip.is_unspecified:
                continue
            old = by_ip[ip].get(mac)
            if old and (not source or not old["inferred"]):
                continue
            identified = any((field or "").strip().lower() not in missing
                             for field in (name, vendor, category, platform))
            by_ip[ip][mac] = {
                "mac": mac, "hostname": name, "vendor": vendor, "category": category,
                "platform": platform, "certainty": certainty, "last_seen": stamp,
                "identified": identified, "inferred": not source,
            }

    states = {ip: "identified" if any(h["identified"] for h in hosts.values()) else "discovered"
              for ip, hosts in by_ip.items()}
    states.update({ip: "local" for ip in local})
    states.update({ip: "reserved" for ip in reserved})
    capacity = network.num_addresses - len(reserved)
    counts = {kind: list(states.values()).count(kind) for kind in ("identified", "discovered", "local")}
    # Strings preserve exact counts even for huge IPv6 prefixes.
    counts["unseen"] = str(capacity - sum(counts.values()))
    start = int(network.network_address)
    end = int(network.broadcast_address)
    number = int(focus) if focus is not None else int(min(local))
    base = max(start, number - number % 256)
    stop = min(end, base + 255)
    address = type(network.network_address)
    cells = []
    for n in range(base, stop + 1):
        ip = address(n)
        cells.append({
            "ip": str(ip), "suffix": str(n % 256) if network.version == 4 else f"{n % 256:02x}",
            "state": states.get(ip, "unseen"), "reserved": reserved.get(ip),
            "hosts": list(by_ip.get(ip, {}).values()),
        })
    occupied = sorted({int(ip) & ~255 for ip in by_ip.keys() | local})
    return {
        "counts": counts, "capacity": str(capacity), "cells": cells,
        "focus": str(focus) if focus is not None else None,
        "previous": str(address(base - 1)) if base > start else None,
        "next": str(address(stop + 1)) if stop < end else None,
        "blocks": [str(address(max(start, block))) for block in occupied],
    }


@router.get("/api/subnets")
async def subnet_map(interface: str = "", network: str = "", address: str = ""):
    from leetha.ui.web.app import app_instance

    capturing = set(app_instance.capture_engine.interfaces)
    groups = await asyncio.to_thread(connected, capturing)
    options = [{"interface": name, "network": str(net), "capturing": name in capturing,
                "local": [str(ip) for ip in sorted(local)]} for (name, net), local in groups]
    response = {"networks": options}
    if not groups:
        return response
    try:
        focus = ipaddress.ip_address(address) if address else None
    except ValueError:
        return {**response, "error": "Enter a valid IPv4 or IPv6 address."}
    for index, ((name, net), local) in enumerate(groups):
        if (interface and name != interface) or (network and str(net) != network):
            continue
        if focus is not None and focus not in net:
            continue
        rows = await observations(app_instance.store.connection, name)
        result = await asyncio.to_thread(coverage, net, local, rows, focus)
        return {**response, "selected": index, "map": result}
    return {**response, "error": "This address or network is outside the connected adapter range."}
