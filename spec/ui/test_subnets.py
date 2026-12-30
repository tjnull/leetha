from ipaddress import ip_address, ip_network
from types import SimpleNamespace
import socket

import httpx
import pytest

from leetha.app import LeethaApp
from leetha.capture.packets import CapturedPacket
from leetha.config import LeethaConfig
from leetha.core.pipeline import Pipeline
from leetha.evidence.models import Verdict
from leetha.store.models import Host, Sighting
from leetha.ui.web import app as web
from leetha.ui.web.routers import subnets


def test_connected_uses_real_masks_and_active_interface(monkeypatch):
    def binding(ip, mask):
        return SimpleNamespace(family=socket.AF_INET6 if ":" in ip else socket.AF_INET,
                               address=ip, netmask=mask)
    addresses = {
        "wlan0": [binding("192.168.20.66", "255.255.255.192"),
                  binding("192.168.20.71", "255.255.255.192")],
        "eth0": [binding("fd12::7", "ffff:ffff:ffff:ffff::"), binding("10.0.0.1", None)],
        "lo": [binding("127.0.0.1", "255.0.0.0")],
        "down": [binding("10.2.3.4", "255.255.0.0")],
    }
    monkeypatch.setattr(subnets.psutil, "net_if_addrs", lambda: addresses)
    monkeypatch.setattr(subnets.psutil, "net_if_stats",
                        lambda: {n: SimpleNamespace(isup=n != "down") for n in addresses})
    groups = subnets.connected({"eth0"})
    assert groups == [
        (("eth0", ip_network("fd12::/64")), {ip_address("fd12::7")}),
        (("wlan0", ip_network("192.168.20.64/26")),
         {ip_address("192.168.20.66"), ip_address("192.168.20.71")}),
    ]


@pytest.mark.parametrize("cidr,local,capacity,size", [
    ("192.0.2.64/26", "192.0.2.69", 62, 64),
    ("192.0.2.64/31", "192.0.2.64", 2, 2),
    ("192.0.2.64/32", "192.0.2.64", 1, 1),
    ("fd12::/64", "fd12::1", 2**64, 256),
    ("10.0.0.0/8", "10.9.6.1", 2**24-2, 256),
])
def test_window_boundaries(cidr, local, capacity, size):
    result = subnets.coverage(ip_network(cidr), {ip_address(local)}, [], None)
    assert int(result["capacity"]) == capacity
    assert result["counts"] == {"local": 1, "unseen": str(capacity-1), "identified": 0, "discovered": 0}
    assert len(result["cells"]) == size
    if capacity > 256:
        assert result["next"]
        assert all(c["state"] != "reserved" for c in result["cells"])


async def test_passive_subnet_api_and_source_history(tmp_path, monkeypatch):
    cfg = LeethaConfig(data_dir=tmp_path, cache_dir=tmp_path / "cache")
    monkeypatch.setattr("leetha.config._config", cfg)
    app = LeethaApp()
    monkeypatch.setattr(web, "app_instance", app)
    monkeypatch.setattr(web, "_auth_enabled", False)
    groups = [((name, ip_network("192.0.2.0/24")), {ip_address("192.0.2.10")})
              for name in ("eth0", "eth1")]
    monkeypatch.setattr(subnets, "connected", lambda _: groups)
    await app.store.initialize()
    try:
        pipeline = Pipeline(app.store)
        mac = "02:00:00:00:00:01"
        for suffix in (4, 5):
            await pipeline.process(CapturedPacket("dns", mac, f"192.0.2.{suffix}", interface="eth0"))
        assert {s.src_ip for s in await app.store.sightings.for_host(mac)} == {"192.0.2.4", "192.0.2.5"}
        await app.store.verdicts.upsert(Verdict(hw_addr=mac, hostname="Printer"))
        for idx, (interface, source) in enumerate([
            ("eth0:vlan:8", "192.0.2.5"), ("eth1", "192.0.2.7"),
            ("eth0", "192.0.2.6"), ("pcap:file", "192.0.2.8"), ("eth0", None),
            ("eth0", "10.1.1.1"), ("eth0", "malformed"),
        ], start=2):
            other = f"02:00:00:00:00:{idx:02d}"
            await app.store.hosts.upsert(Host(hw_addr=other, ip_addr=source or "192.0.2.9"))
            await app.store.sightings.record(Sighting(hw_addr=other, source="dns", interface=interface,
                                                      src_ip=source, payload={"dst_ip": "192.0.2.33"}))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=web._wrapped_app),
                                     base_url="http://localhost") as client:
            assert (await client.get("/subnets")).status_code == 200
            report = (await client.get("/api/subnets")).json()["map"]
            cells = report["cells"]
            assert report["counts"] == {"identified": 2, "discovered": 2, "local": 1, "unseen": "249"}
            assert len(cells[5]["hosts"]) == 2
            assert cells[9]["hosts"][0]["inferred"]
            assert cells[10]["state"] == "local"
            assert cells[33]["state"] == cells[7]["state"] == cells[8]["state"] == "unseen"
            other = (await client.get("/api/subnets?interface=eth1")).json()["map"]
            assert other["cells"][7]["state"] == "discovered"
            assert other["cells"][5]["state"] == "unseen"
            for arg in ("address=203.0.113.5", "network=0.0.0.0/0", "address=oops", "interface=missing"):
                assert "error" in (await client.get("/api/subnets?" + arg)).json()
            groups.clear()
            assert (await client.get("/api/subnets")).json() == {"networks": []}
    finally:
        await app.store.close()
