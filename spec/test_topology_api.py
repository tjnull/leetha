"""Tests for topology graph builder logic."""
from datetime import datetime, timedelta, timezone

import pytest
from leetha.topology import build_topology_graph


def test_empty_network():
    result = build_topology_graph(devices=[], gateways=[], arp_entries=[], lldp_neighbors=[])
    # Empty network still has the internet node
    internet_nodes = [n for n in result["nodes"] if n["id"] == "internet"]
    assert len(internet_nodes) == 1
    assert result["subnets"] == []


def test_single_gateway():
    devices = [{"mac": "aa:bb:cc:dd:ee:ff", "hostname": "router", "ip_v4": "192.168.1.1",
                "device_type": "router", "manufacturer": "Ubiquiti", "confidence": 90,
                "os_family": "Linux", "last_seen": datetime.now(timezone.utc).isoformat()}]
    gateways = [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.1", "source": "dhcp_server"}]
    result = build_topology_graph(devices=devices, gateways=gateways, arp_entries=[], lldp_neighbors=[])
    gw_nodes = [n for n in result["nodes"] if n.get("tier") == "gateway"]
    assert len(gw_nodes) == 1
    # Should have internet → gateway edge
    wan_edges = [e for e in result["edges"] if e["type"] == "wan_link"]
    assert len(wan_edges) == 1


def test_no_subnet_group_nodes():
    """Subnet group nodes were removed — topology has no vlan-tier nodes."""
    devices = [
        {"mac": "aa:bb:cc:dd:ee:ff", "hostname": "router", "ip_v4": "192.168.1.1",
         "device_type": "router", "manufacturer": "Ubiquiti", "confidence": 90,
         "os_family": "Linux", "last_seen": datetime.now(timezone.utc).isoformat()},
        {"mac": "11:22:33:44:55:66", "hostname": "laptop", "ip_v4": "192.168.1.50",
         "device_type": "laptop", "manufacturer": "Dell", "confidence": 75,
         "os_family": "Windows", "last_seen": datetime.now(timezone.utc).isoformat()},
    ]
    gateways = [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.1", "source": "dhcp_server"}]
    result = build_topology_graph(devices=devices, gateways=gateways, arp_entries=[], lldp_neighbors=[])
    vlan_nodes = [n for n in result["nodes"] if n.get("tier") == "vlan"]
    assert len(vlan_nodes) == 0


def test_core_switch_detected():
    """The switch with the most ARP traffic becomes the core switch."""
    devices = [
        {"mac": "aa:bb:cc:dd:ee:ff", "hostname": "router", "ip_v4": "192.168.1.1",
         "device_type": "router", "manufacturer": "Ubiquiti", "confidence": 90,
         "os_family": "Linux", "last_seen": datetime.now(timezone.utc).isoformat()},
        {"mac": "11:22:33:44:55:66", "hostname": "core-switch", "ip_v4": "192.168.1.2",
         "device_type": "switch", "manufacturer": "Cisco", "confidence": 95,
         "os_family": None, "last_seen": datetime.now(timezone.utc).isoformat()},
        {"mac": "22:33:44:55:66:77", "hostname": "edge-switch", "ip_v4": "192.168.1.3",
         "device_type": "switch", "manufacturer": "Cisco", "confidence": 95,
         "os_family": None, "last_seen": datetime.now(timezone.utc).isoformat()},
    ]
    gateways = [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.1", "source": "dhcp_server"}]
    arp_entries = [
        {"mac": "11:22:33:44:55:66", "ip": "192.168.1.2", "packet_count": 5000},
        {"mac": "22:33:44:55:66:77", "ip": "192.168.1.3", "packet_count": 200},
    ]
    result = build_topology_graph(devices=devices, gateways=gateways, arp_entries=arp_entries, lldp_neighbors=[])

    # Core switch should have is_core_switch flag
    core = [n for n in result["nodes"] if n.get("is_core_switch")]
    assert len(core) == 1
    assert core[0]["id"] == "11:22:33:44:55:66"

    # Gateway → core switch trunk link should exist
    trunk_edges = [e for e in result["edges"] if e["type"] == "trunk_link"]
    assert any(e["source"] == "aa:bb:cc:dd:ee:ff" and e["target"] == "11:22:33:44:55:66" for e in trunk_edges)

    # Core switch → edge switch trunk link
    assert any(e["source"] == "11:22:33:44:55:66" and e["target"] == "22:33:44:55:66:77" for e in trunk_edges)


def test_wireless_client_through_ap():
    """Wireless clients should route through APs."""
    devices = [
        {"mac": "aa:bb:cc:dd:ee:ff", "hostname": "router", "ip_v4": "192.168.1.1",
         "device_type": "router", "manufacturer": "Ubiquiti", "confidence": 90,
         "os_family": "Linux", "last_seen": datetime.now(timezone.utc).isoformat()},
        {"mac": "11:22:33:44:55:66", "hostname": "ap", "ip_v4": "192.168.1.4",
         "device_type": "access_point", "manufacturer": "Ubiquiti", "confidence": 90,
         "os_family": None, "last_seen": datetime.now(timezone.utc).isoformat()},
        {"mac": "33:44:55:66:77:88", "hostname": "phone", "ip_v4": "192.168.1.50",
         "device_type": "smartphone", "manufacturer": "Apple", "confidence": 80,
         "os_family": "iOS", "last_seen": datetime.now(timezone.utc).isoformat(),
         "connection_type": "wireless"},
    ]
    gateways = [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.1", "source": "dhcp_server"}]
    result = build_topology_graph(devices=devices, gateways=gateways, arp_entries=[], lldp_neighbors=[])

    wireless_edges = [e for e in result["edges"] if e["type"] == "wireless_link"]
    assert len(wireless_edges) >= 1
    phone_edge = [e for e in wireless_edges if e["target"] == "33:44:55:66:77:88"]
    assert len(phone_edge) == 1
    assert phone_edge[0]["source"] == "11:22:33:44:55:66"  # connected through AP


def test_lldp_neighbor_edge():
    devices = [
        {"mac": "aa:bb:cc:dd:ee:ff", "hostname": "switch1", "ip_v4": "192.168.1.2",
         "device_type": "switch", "manufacturer": "Cisco", "confidence": 95,
         "os_family": None, "last_seen": datetime.now(timezone.utc).isoformat()},
        {"mac": "11:22:33:44:55:66", "hostname": "switch2", "ip_v4": "192.168.1.3",
         "device_type": "switch", "manufacturer": "Cisco", "confidence": 95,
         "os_family": None, "last_seen": datetime.now(timezone.utc).isoformat()},
    ]
    lldp_neighbors = [{"device_mac": "aa:bb:cc:dd:ee:ff", "neighbor_mac": "11:22:33:44:55:66",
                        "port_id": "Gi0/1"}]
    result = build_topology_graph(devices=devices, gateways=[], arp_entries=[], lldp_neighbors=lldp_neighbors)
    infra_edges = [e for e in result["edges"] if e["type"] == "lldp"]
    assert len(infra_edges) >= 1


def test_device_tiers():
    devices = [
        {"mac": "aa:bb:cc:dd:ee:ff", "hostname": "router", "ip_v4": "192.168.1.1",
         "device_type": "router", "manufacturer": "Ubiquiti", "confidence": 90,
         "os_family": "Linux", "last_seen": datetime.now(timezone.utc).isoformat()},
        {"mac": "11:22:33:44:55:66", "hostname": "core-switch", "ip_v4": "192.168.1.2",
         "device_type": "switch", "manufacturer": "Cisco", "confidence": 95,
         "os_family": None, "last_seen": datetime.now(timezone.utc).isoformat()},
        {"mac": "33:44:55:66:77:88", "hostname": "laptop", "ip_v4": "192.168.1.50",
         "device_type": "laptop", "manufacturer": "Dell", "confidence": 75,
         "os_family": "Windows", "last_seen": datetime.now(timezone.utc).isoformat()},
    ]
    gateways = [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.1", "source": "dhcp_server"}]
    result = build_topology_graph(devices=devices, gateways=gateways, arp_entries=[], lldp_neighbors=[])

    tiers = {n["id"]: n["tier"] for n in result["nodes"] if "tier" in n and n["id"] not in ("internet",) and not n["id"].startswith("subnet:")}
    assert tiers["aa:bb:cc:dd:ee:ff"] == "gateway"
    assert tiers["11:22:33:44:55:66"] == "infrastructure"
    assert tiers["33:44:55:66:77:88"] == "client"


def test_wireless_clients_fallback_to_gateway():
    """Wireless clients must connect to gateway when no APs or switches exist."""
    devices = [
        {"mac": "aa:bb:cc:dd:ee:ff", "hostname": "router", "ip_v4": "192.168.1.1",
         "device_type": "router", "manufacturer": "Google", "confidence": 90,
         "os_family": "Linux", "last_seen": datetime.now(timezone.utc).isoformat()},
        {"mac": "11:22:33:44:55:66", "hostname": "phone", "ip_v4": "192.168.1.50",
         "device_type": "phone", "manufacturer": "Apple", "confidence": 75,
         "os_family": "iOS", "last_seen": datetime.now(timezone.utc).isoformat(),
         "connection_type": "wireless"},
        {"mac": "22:33:44:55:66:77", "hostname": "iot-sensor", "ip_v4": "192.168.1.60",
         "device_type": "iot", "manufacturer": "Expressif", "confidence": 60,
         "os_family": None, "last_seen": datetime.now(timezone.utc).isoformat(),
         "connection_type": "wireless"},
    ]
    gateways = [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.1", "source": "dhcp_server"}]
    result = build_topology_graph(devices=devices, gateways=gateways, arp_entries=[], lldp_neighbors=[])

    # Both wireless clients must have edges to the gateway
    client_edges = [e for e in result["edges"] if e["target"] in ("11:22:33:44:55:66", "22:33:44:55:66:77")]
    assert len(client_edges) == 2
    for edge in client_edges:
        assert edge["source"] == "aa:bb:cc:dd:ee:ff"


def test_internet_node_always_present():
    result = build_topology_graph(devices=[], gateways=[], arp_entries=[], lldp_neighbors=[])
    internet = [n for n in result["nodes"] if n["id"] == "internet"]
    assert len(internet) == 1
    assert internet[0]["type"] == "internet"
    assert internet[0]["tier"] == "internet"


def _host(mac, ip, kind, age=0, **props):
    stamp = datetime.now(timezone.utc) - timedelta(days=age)
    return dict(mac=mac, ip_v4=ip, device_type=kind, last_seen=stamp.isoformat(), **props)


def _map(devices, gateways=(), **kwargs):
    return build_topology_graph(devices=devices, gateways=gateways, arp_entries=[],
                                lldp_neighbors=kwargs.pop("lldp_neighbors", []), **kwargs)


def test_reused_address_does_not_resurrect_november_gateway():
    live = _host("live", "192.0.2.1", "router")
    old = _host("old", "192.0.2.69", "router", age=55)
    ct = _host("ct", "192.0.2.69", "container")
    pc = _host("pc", "192.0.2.80", "workstation")
    graphs = []
    for devices in ([live, pc, ct, old], [old, pc, ct, live]):
        gateways = [dict(mac=d["mac"], ip=d["ip_v4"], source="inferred")
                    for d in devices if d["device_type"] == "router"]
        graph = _map(devices, gateways)
        assert [n["id"] for n in graph["nodes"] if n["is_gateway"]] == ["live"]
        assert {(e["source"], e["target"]) for e in graph["edges"] if e["target"] in ("ct", "pc")} == {
            ("live", "ct"), ("live", "pc")}
        assert all(e["inferred"] for e in graph["edges"])
        graphs.append(graph)
    assert graphs[0] == graphs[1]


def test_gateway_ranking_and_network_boundaries():
    hosts = [_host("r", "10.5.0.1", "router"), _host("fw", "10.5.0.254", "firewall"),
             _host("ct", "10.5.55.4", "container"), _host("other", "10.5.66.4", "server"),
             _host("v6", None, "phone", ip_v6="2001:db8::2")]
    nets = ["10.5.0.0/16", "10.5.66.0/25", "2001:db8::/64"]
    graph = _map(hosts, networks=nets)
    assert graph == _map(hosts[::-1], networks=nets[::-1])
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert nodes["fw"]["is_gateway"] and not nodes["r"]["is_gateway"]
    assert nodes["ct"]["subnet"] == "10.5.0.0/16"
    assert nodes["other"]["subnet"] == "10.5.66.0/25" and nodes["other"]["parent_unknown"]
    assert nodes["v6"]["subnet"] == "2001:db8::/64" and nodes["v6"]["parent_unknown"]
    assert any(e["source"] == "fw" and e["target"] == "ct" for e in graph["edges"])
    route = dict(mac="r", ip="10.5.0.1", source="default_route")
    assert [n["id"] for n in _map(hosts, [route], networks=nets)["nodes"] if n["is_gateway"]] == ["r"]


def test_no_gateway_from_ip_suffix_switch_or_conflicting_address():
    hosts = [_host("sw", "192.0.2.1", "router", model="Managed switch"),
             _host("pc", "192.0.2.2", "workstation", manufacturer="Google"),
             _host("r", "192.0.2.69", "router"), _host("new", "192.0.2.69", "container")]
    graph = _map(hosts, [dict(mac="pc", ip="192.0.2.2", source="dhcp_server")])
    assert not any(n["is_gateway"] or n["tier"] == "gateway" for n in graph["nodes"])
    assert not any(n["subnet"] for n in graph["nodes"])
    assert not any(e["source"] == "internet" for e in graph["edges"])


def test_no_random_attachments_or_vendor_overrides():
    devices = [_host("ap1", "192.0.2.3", "access_point"), _host("ap2", "192.0.2.4", "access_point"),
               _host("s", "192.0.2.5", "server", manufacturer="Dell Inc."),
               _host("d", "192.0.2.6", "workstation", manufacturer="Amazon"),
               _host("vm", "192.0.2.7", "virtual_machine", is_randomized_mac=True),
               _host("p", "192.0.2.8", "phone")]
    services = {mac: ["_googlecast._tcp"] * 10 for mac in ("s", "d")}
    graph = _map(devices, device_mdns_services=services)
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert nodes["s"]["type"] == "server" and nodes["s"]["connection_type"] == "wired"
    assert nodes["d"]["type"] == "workstation" and nodes["d"]["connection_type"] == "unknown"
    assert nodes["vm"]["connection_type"] != "wireless"
    assert not graph["edges"]
    assert _map(devices, overrides={"p": "ap2"})["edges"] == [
        dict(source="ap2", target="p", type="manual_link", inferred=False)]


def test_svg_omits_invalid_xml_and_escapes_markup():
    from xml.etree import ElementTree
    from leetha.ui.web.topology_export import render_topology_svg

    graph = {"nodes": [{"id": "1", "hostname": "A\x00&B\x0b<server>🔥", "ip": "10.0.0.1\uffff"},
                       {"id": "2", "manufacturer": "C\ud800D"}]}
    xml = render_topology_svg(graph, title="LAN\x02\ufffe")
    root = ElementTree.fromstring(xml.encode())
    text = "".join(root.itertext())
    assert "LAN" in text and "A&B<server>🔥" in text and "CD" in text and "10.0.0.1" in text


def test_large_lan_uses_one_live_firewall_without_a_binding():
    clients = [_host(f"ct{i}", f"10.5.{i // 200}.{i % 200 + 1}", "container") for i in range(344)]
    live = _host("fw", "10.5.0.254", "firewall")
    old = _host("old", clients[0]["ip_v4"], "router", age=55)
    graph = _map([live, *clients, old], networks=["10.5.0.0/16"])
    assert [n["id"] for n in graph["nodes"] if n["is_gateway"]] == ["fw"]
    assert not any(e["source"] == "old" for e in graph["edges"])
    assert {e["target"] for e in graph["edges"] if e["source"] == "fw" and e["inferred"]} >= {
        client["mac"] for client in clients
    }
    assert not _map([old, *clients], networks=["10.5.0.0/16"])["edges"]


def test_unmatched_and_missing_collector_prefixes_leave_parents_unknown():
    devices = [_host("fw", "192.0.2.254", "firewall"), _host("pc", "192.0.2.12", "workstation"),
               _host("v6", None, "phone", ip_v6="2001:db8::3")]
    for networks in ([], ["198.51.100.0/24"]):
        graph = _map(devices, networks=networks)
        assert not graph["edges"]
        assert all(n["parent_unknown"] for n in graph["nodes"] if n["id"] != "internet")
    assert not any(e["target"] == "v6" for e in _map(devices)["edges"])
    devices[0]["is_online"] = False
    assert not _map(devices, networks=["192.0.2.0/24"])["edges"]


def test_manual_parent_overrides_observation_and_unknown_media_has_no_switch():
    hosts = [_host("sw", "192.0.2.2", "switch"), _host("pc", "192.0.2.3", "workstation"),
             _host("s", "192.0.2.4", "server")]
    assert not any(e["target"] == "pc" for e in _map(hosts)["edges"])
    neighbor = {"device_mac": "sw", "neighbor_mac": "pc"}
    graph = _map(hosts, lldp_neighbors=[neighbor], overrides={"pc": "s"})
    assert [e for e in graph["edges"] if e["target"] == "pc"] == [
        dict(source="s", target="pc", type="manual_link", inferred=False)]


def test_svg_wraps_large_infrastructure_tier_above_endpoints():
    from xml.etree import ElementTree
    from leetha.ui.web.topology_export import render_topology_svg

    hosts = [_host(f"sw{i}", f"10.1.2.{i}", "switch") for i in range(1, 29)]
    hosts += [_host("fw", "10.1.2.254", "firewall"), _host("pc", "10.1.2.100", "workstation")]
    svg = ElementTree.fromstring(render_topology_svg(_map(hosts)))
    coords = [(n.get("cx"), n.get("cy")) for n in svg.findall("{*}circle")]
    assert len(set(coords)) == len(hosts) + 1
    assert "30 devices" in "".join(svg.itertext())
    assert all(line.get("stroke-dasharray") for line in svg.findall("{*}line"))
