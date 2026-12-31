"""Check infrastructure classification using offline discovery advertisements."""
from scapy.contrib.lldp import LLDPDU, LLDPDUSystemCapabilities

from leetha.capture.packets import CapturedPacket
from leetha.capture.parsers.lldp import parse_lldp
from leetha.processors.infrastructure import InfrastructureProcessor


def classify(protocol, fields):
    packet = CapturedPacket(protocol=protocol, hw_addr="02:00:00:00:00:03", ip_addr="", fields=fields)
    return InfrastructureProcessor().analyze(packet)[0].category


def test_lldp_enabled_roles_and_ambiguous_multilayer_devices():
    frame = LLDPDU() / LLDPDUSystemCapabilities(
        router_available=1, mac_bridge_available=1, mac_bridge_enabled=1,
    )
    fields = parse_lldp(frame)
    assert fields["capabilities"] == ["bridge"]
    assert classify("lldp", fields) == "switch"
    assert classify("lldp", {"capabilities": ["router", "bridge"]}) == "network_device"
    assert classify("lldp", {"capabilities": ["bridge", "wlan_ap"]}) == "access_point"
    assert classify("lldp", {"capabilities": ["router"]}) == "router"


def test_cdp_switch_does_not_become_gateway_by_advertisement_order():
    assert classify("cdp", {"capabilities": ["router", "switch", "igmp"]}) == "switch"
    assert classify("cdp", {"capabilities": ["switch", "router"]}) == "switch"
    assert classify("cdp", {"capabilities": ["igmp"]}) is None
