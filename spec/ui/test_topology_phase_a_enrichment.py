"""Regression — topology endpoint's devices include Phase A fields.

The UI needs to style topology nodes by criticality and authorization;
that requires the device dicts in /api/topology to carry those fields.
"""

import pytest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from leetha.store.database import Database
from leetha.store.store import Store
from leetha.store.models import Device, Host


@pytest.fixture
async def client(tmp_path, monkeypatch):
    from leetha.ui.web.app import fastapi_app
    import leetha.ui.web.app as web_app

    db_path = tmp_path / "topo.db"
    db = Database(db_path)
    await db.initialize()
    store = Store(str(db_path))
    await store.initialize()

    ts = datetime.now(timezone.utc)
    await store.hosts.upsert(Host(
        hw_addr="aa:bb:cc:dd:ee:01", ip_addr="10.0.0.1",
        discovered_at=ts, last_active=ts, disposition="new",
    ))
    await db.upsert_device(Device(
        mac="aa:bb:cc:dd:ee:01",
        first_seen=ts, last_seen=ts,
        owner="alice", location="lab",
        criticality="high", tags=["prod"],
    ))
    await db.approve_device("aa:bb:cc:dd:ee:01", actor="admin")

    mock_app = MagicMock()
    mock_app.db = db
    mock_app.store = store
    mock_app._running = True
    mock_app.capture_engine.interfaces = {"test0": None}
    mock_app.capture_engine.dropped_packets = 0
    mock_app.packet_queue.qsize.return_value = 0
    mock_app.packet_queue.maxsize = 4096
    monkeypatch.setattr(web_app, "_topology_cache", {"data": None, "ts": 0})
    monkeypatch.setattr(web_app, "app_instance", mock_app)
    monkeypatch.setattr(web_app, "_auth_enabled", False)
    yield TestClient(fastapi_app)
    await store.close()
    await db.close()


@pytest.mark.asyncio
async def test_topology_devices_include_phase_a_fields(client):
    r = client.get("/api/topology")
    assert r.status_code == 200, r.text
    body = r.json()
    nodes = body.get("nodes", [])
    assert nodes, f"topology returned no nodes: {body}"
    ours = next(
        (n for n in nodes if n.get("mac") == "aa:bb:cc:dd:ee:01" or n.get("id") == "aa:bb:cc:dd:ee:01"),
        None,
    )
    assert ours is not None, f"test device not in nodes: {[n.get('mac') or n.get('id') for n in nodes]}"
    for key in ("criticality", "authorization", "owner", "location", "tags"):
        assert key in ours, f"topology node missing Phase A field {key!r}"
    assert ours["criticality"] == "high"
    assert ours["authorization"] == "approved"
    assert ours["owner"] == "alice"
    assert ours["tags"] == ["prod"]


async def test_topology_export_shares_build_and_honors_observations(client, monkeypatch):
    import asyncio
    from datetime import timedelta
    from ipaddress import ip_address, ip_network
    from unittest.mock import AsyncMock
    from xml.etree import ElementTree

    from leetha.evidence.models import Verdict
    from leetha.store.models import Sighting
    from leetha.ui.web import app as web, topology_data
    from leetha.ui.web.routers import subnets

    monkeypatch.setattr(subnets, "connected", lambda _: [
        (("test0", ip_network("10.0.0.0/16")), {ip_address("10.0.0.5")}),
        (("other", ip_network("10.0.1.0/24")), {ip_address("10.0.1.6")}),
    ])
    monkeypatch.setattr(topology_data, "get_routes", lambda: [
        {"dev": "test0", "dst": "default", "gateway": "10.0.0.254"},
    ])
    store = web.app_instance.store
    now = datetime.now(timezone.utc)
    for mac, ip, category, age in [
        ("fw", "10.0.0.254", "firewall", 0), ("stale", "10.0.1.9", "router", 55),
        ("ct", "10.0.1.9", "container", 0), ("pc", "10.0.1.20", "workstation", 0),
        ("server", "10.0.1.22", "laptop", 0),
    ]:
        await store.hosts.upsert(Host(hw_addr=mac, ip_addr=ip, last_active=now-timedelta(days=age)))
        await store.verdicts.upsert(Verdict(mac, category=category, hostname=mac + "\x01"))
    await store.overrides.upsert("server", {"device_type": "server", "connection_type": "wired"})
    await store.sightings.record(Sighting(hw_addr="pc", source="mdns", payload={"service": "_googlecast._tcp"}))
    read = AsyncMock(wraps=topology_data.read_topology)
    monkeypatch.setattr(topology_data, "read_topology", read)
    graph, first, second = await asyncio.gather(
        web.api_topology(), web.api_topology_export_svg(), web.api_topology_export_svg())
    assert read.await_count == 1
    assert first.body == second.body
    ElementTree.fromstring(first.body)
    assert graph["subnets"] == ["10.0.0.0/16"]
    nodes = {node["id"]: node for node in graph["nodes"]}
    assert [n["id"] for n in graph["nodes"] if n["is_gateway"]] == ["fw"]
    assert nodes["fw"]["gateway_source"] == "default_route"
    assert nodes["server"]["type"] == "server" and nodes["server"]["connection_type"] == "wired"
    assert nodes["pc"]["type"] == "workstation" and nodes["pc"]["connection_type"] == "unknown"
    assert any(e["target"] == "ct" and e["source"] == "fw" for e in graph["edges"])


async def test_topology_reports_concurrent_queue_drops(client, monkeypatch, caplog):
    from leetha.ui.web import app as web, topology_data

    async def build(app):
        app.capture_engine.dropped_packets += 7
        app.packet_queue.qsize.return_value = 4096
        return {"nodes": [], "edges": [], "subnets": []}

    monkeypatch.setattr(topology_data, "read_topology", build)
    await web.api_topology_export_svg()
    assert "Topology build elapsed_ms=" in caplog.text
    assert "queue_start=0 queue_end=4096 capacity=4096 concurrent_drops=7" in caplog.text
    assert "Topology svg" not in caplog.text
