"""Offline capture through the real worker, HTTP handlers and database."""
import asyncio
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from queue import Queue
from unittest.mock import AsyncMock

import httpx
import pytest
from scapy.all import DNS, DNSQR, Ether, IP, UDP, wrpcap

from leetha.app import LeethaApp
from leetha.capture.engine import PacketCapture
from leetha.capture.packets import CapturedPacket
from leetha.capture.remote.protocol import serialize_frame
from leetha.capture.remote.server import SensorSession
from leetha.capture.remote.ssh import PcapStream
from leetha.config import LeethaConfig, load_config, save_config
from leetha.core.pipeline import Pipeline
from leetha.evidence.engine import VerdictEngine
from leetha.evidence.models import Evidence, Verdict
from leetha.import_pcap import process_pcap
from leetha.rules.drift import AddrConflictRule, IdentityShiftRule
from leetha.store.models import Host

MAC = "00:11:22:33:44:55"
IP_ADDR = "10.0.0.21"


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("LEETHA_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("LEETHA_POSTGRES_DSN", raising=False)
    config = LeethaConfig(data_dir=tmp_path, cache_dir=tmp_path / "cache",
                          db_batch_size=4, db_flush_interval=0.04)
    monkeypatch.setattr("leetha.config._config", config)
    return config


@pytest.fixture
def sample(cfg):
    path = cfg.data_dir / "sample.pcap"
    frames = []
    for i in range(9):
        pkt = (Ether(src=MAC, dst="00:11:22:33:44:56") /
               IP(src=IP_ADDR, dst="10.0.0.2") / UDP(sport=17000, dport=53) /
               DNS(qd=DNSQR(qname=f"host{i}.ring.com")))
        pkt.time = int(datetime.now(timezone.utc).timestamp()) - 7200 + i
        frames.append(pkt)
    wrpcap(str(path), frames)
    return path, frames


async def wait_until(condition):
    async with asyncio.timeout(15):
        while not condition():
            await asyncio.sleep(0.02)


@pytest.mark.parametrize("workers", [1, 2])
async def test_upload_sensor_drain_and_dashboard(cfg, sample, monkeypatch, workers):
    from leetha.ui.web import app as web
    from leetha.capture.remote import listener
    monkeypatch.setattr(listener, "start_sensor_listener", AsyncMock())
    monkeypatch.setattr(listener, "stop_sensor_listener", AsyncMock())
    cfg.worker_count = workers
    app = LeethaApp()
    monkeypatch.setattr(web, "app_instance", app)
    monkeypatch.setattr(web, "_auth_enabled", False)
    path, frames = sample
    await app.start()
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=web.fastapi_app),
                                     base_url="http://localhost") as client:
            upload = await client.post("/api/import", files={"file": (path.name, path.read_bytes())})
            assert upload.status_code == 200
            await wait_until(lambda: app.capture_stats.totals["recorded"] == 9)
            session = SensorSession("branch", "127.0.0.1")
            session.set_state("capturing", ["eth0", "eth1"])
            frame = serialize_frame(bytes(frames[0]), int(frames[0].time) * 10**9, 2)
            assert session.feed(frame[:4]) == []
            session.ingest(app.capture_engine, session.feed(frame[4:])[0])
            await wait_until(lambda: app.capture_stats.totals["recorded"] == 10)
            status = (await client.get("/api/capture/status")).json()
            assert status["worker_alive"] and status["analysis_workers"] == workers
            assert status["sources"]["remote:branch:eth1"]["processed"] == 1
            assert status["processing_errors"] == status["dropped_packets"] == 0
            assert status["stage_ms"]["sensor_ms"]["p95"] >= 7_200_000
            assert status["processing_ms"]["p95"] > 0
            assert status["write_ms"]["p50"] > 0
            assert not status["totals"].get("pool_failures")
            detail = (await client.get(f"/api/devices/{MAC}/detail")).json()
            assert detail["explanation"]["vendor"]["chosen"]
            assert len(detail["interfaces"]) == 2
            assert len(detail["changes"]) == 1
            metrics = (await client.get("/metrics")).text
            assert "leetha_capture_recorded_total 10.0" in metrics
            assert "remote:branch" not in metrics
            assert (await client.put("/api/settings", json={"worker_count": 0})).status_code == 422
            settings = {"adaptive_workers": True, "capture_queue_size": 16384, "capture_queue_mb": 128}
            saved = await client.put("/api/settings", json=settings)
            assert saved.status_code == 200
            assert settings.items() <= saved.json().items()
            assert app.packet_queue.maxsize == 8192  # takes effect after restart
            for i in range(31):
                app.capture_engine._enqueue(CapturedPacket("ip_observed", MAC, IP_ADDR,
                                                           fields={"sequence": i}))
    finally:
        await app.stop()
    assert not app._drain_thread.is_alive()
    assert app.packet_queue.unfinished_tasks == 0
    with closing(sqlite3.connect(cfg.db_path)) as db:
        rows = db.execute("SELECT timestamp, payload FROM sightings ORDER BY id").fetchall()
        assert len(rows) == 41
        assert datetime.fromisoformat(rows[0][0]).timestamp() == frames[0].time
        assert [json.loads(r[1])["sequence"] for r in rows[10:]] == list(range(31))


async def test_fragmented_ssh_and_import_queues(sample):
    path, frames = sample
    capture = PacketCapture()
    capture._output = Queue(maxsize=3)
    stream = PcapStream(capture)
    data = path.read_bytes()
    for i in range(0, len(data), 37):
        stream.feed(data[i:i + 37], "ssh:sample")
    stream.finish()
    assert capture.dropped_packets == 6
    assert capture._output.get_nowait().interface == "ssh:sample"
    for queue in (Queue(), asyncio.Queue()):
        progress = await process_pcap(path, queue)
        assert progress.errors == 0
        assert progress.processed == queue.qsize() == len(frames)


async def test_identity_age_expiry_and_timestamp_filter(cfg):
    app = LeethaApp()
    store = app.store
    await store.initialize(capture_worker=True)
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=2)
    try:
        await store.hosts.upsert(Host(hw_addr=MAC, ip_addr=IP_ADDR, discovered_at=old, last_active=old))
        ev = [Evidence(f"source{i}", "exact", .99, vendor="Old", observed_at=old) for i in range(3)]
        await store.verdicts.upsert(Verdict(MAC, vendor="Old", hostname="stale", certainty=95, evidence_chain=ev))
        pipeline = Pipeline(store, evidence_ttl_hours=1)
        pipeline._rule_instances = [IdentityShiftRule()]
        pipeline._oui_checked.add(MAC)
        pipeline._oui_revision = pipeline._lookup.refresh_oui()
        await pipeline.process(CapturedPacket("ssdp", MAC, IP_ADDR),
                               analyzed=[Evidence("ssdp", "exact", .99, vendor="New")])
        verdict = await store.verdicts.find_by_addr(MAC)
        assert verdict.certainty >= 50 and verdict.vendor == "New"
        assert verdict.hostname is None
        assert all(item.vendor != "Old" for item in verdict.evidence_chain)
        assert any(row.rule.value == "identity_shift" for row in await store.findings.list_active())
        await store.connection.execute(
            "UPDATE hosts SET last_active=strftime('%Y-%m-%dT%H:%M:%f+00:00','now','-11 hours')")
        host = Host(hw_addr="aa:11:22:33:44:55", ip_addr=IP_ADDR)
        assert await AddrConflictRule().evaluate(host, verdict, store) is None
    finally:
        await store.close()


def test_explanations_and_config(cfg):
    engine = VerdictEngine()
    result = engine.compute(MAC, [Evidence("ssdp", "exact", .9, vendor="Vendor A"),
                                  Evidence("arp", "observed", .3, vendor="Vendor B")])
    decision = engine.explain(result)["vendor"]
    assert decision["chosen"] == decision["candidates"][0]["value"]
    assert len(decision["candidates"]) == 2
    save_config(cfg)
    assert load_config(cfg.data_dir, cfg.cache_dir).db_batch_size == 4


async def test_snapshot_transitions_and_gateway_isolation(cfg):
    store = LeethaApp().store
    await store.initialize(capture_worker=True)
    try:
        for vendor in ("A", "A", "B", "A"):
            await store.snapshots.add(MAC, manufacturer=vendor)
        rows = await store.snapshots.get_latest(MAC, 10)
        assert [r["manufacturer"] for r in rows] == ["A", "B", "A"]
        pipeline = Pipeline(store)
        pipeline._gateway_macs.add(MAC)
        pipeline._gateway_ips[MAC].add(IP_ADDR)
        await pipeline.process(CapturedPacket("tls", MAC, "10.1.1.1", fields={"sni": "api.ring.com"}))
        assert all(ev.source != "tls_sni" for ev in pipeline._evidence_buffer[MAC])
    finally:
        await store.close()


async def test_vlan_sources_and_cancel_full_import(sample):
    from scapy.layers.l2 import Dot1Q
    from leetha.capture.health import CaptureStats, CaptureQueue
    path, frames = sample
    capture = PacketCapture()
    capture._output = Queue()
    tagged = []
    for vlan in (12, 34):
        frame = Ether(src=MAC, dst=frames[0].dst) / Dot1Q(vlan=vlan) / frames[0][IP]
        tagged.append(frame)
        capture._ingest(frame, "eth0")
        capture._ingest(frame, "eth0")
    assert [item.interface for item in capture._output.queue] == ["eth0:vlan:12", "eth0:vlan:34"]
    wrpcap(str(path), tagged)
    queue = CaptureQueue(CaptureStats(), maxsize=1)
    task = asyncio.create_task(process_pcap(path, queue))
    await wait_until(queue.full)
    queue.close()
    result = await asyncio.wait_for(task, timeout=1)
    assert result.errors == 1 and result.done
    assert queue.get_nowait().interface == "pcap:sample.pcap:vlan:12"


async def test_import_preserves_live_identity(cfg):
    store = LeethaApp().store
    await store.initialize(capture_worker=True)
    try:
        pipeline = Pipeline(store)
        now = datetime.now(timezone.utc)
        await store.hosts.upsert(Host(hw_addr=MAC, ip_addr=IP_ADDR, last_active=now))
        await store.verdicts.upsert(Verdict(MAC, vendor="Current", certainty=95))
        old = now - timedelta(days=1)
        packet = CapturedPacket("dhcpv4", MAC, "10.0.0.3", captured_at=old,
                                interface="pcap:archive.pcap", fields={"raw_options": {"message-type": 5}})
        await pipeline.process(packet)
        assert MAC not in pipeline._gateway_macs
        host = await store.hosts.find_by_addr(MAC)
        assert host.last_active == now and host.discovered_at == old and host.ip_addr == IP_ADDR
        assert (await store.verdicts.find_by_addr(MAC)).vendor == "Current"
        assert (await store.sightings.for_host(MAC))[0].timestamp == old
    finally:
        await store.close()


async def test_sensor_over_loopback_mtls(cfg, sample, monkeypatch):
    import ssl
    from websockets.asyncio.client import connect
    from leetha.capture.remote import ca, listener

    ca_dir = cfg.data_dir / "ca"
    ca.init_ca(ca_dir)
    cert, key = ca.issue_cert(ca_dir, "branch", cfg.data_dir / "client")
    context = ssl.create_default_context(cafile=str(ca_dir / "ca.crt"))
    context.load_cert_chain(cert, key)
    start = listener.start_sensor_listener

    async def loopback(app, port):
        await start(app, host="127.0.0.1", port=0)

    monkeypatch.setattr(listener, "start_sensor_listener", loopback)
    app = LeethaApp()
    await app.start()
    try:
        await wait_until(lambda: listener._ws_server is not None)
        port = listener._ws_server.sockets[0].getsockname()[1]
        async with connect(f"wss://127.0.0.1:{port}/?name=branch", ssl=context) as ws:
            await ws.send(json.dumps({"type": "capture_status", "state": "capturing",
                                      "interfaces": ["eth0", "eth1"]}))
            data = b"".join(serialize_frame(bytes(frame), int(frame.time) * 10**9, i % 2 + 1)
                            for i, frame in enumerate(sample[1]))
            await ws.send(data[:11])
            await ws.send(data[11:])
            await wait_until(lambda: app.capture_stats.totals["recorded"] == 9)
            rows = await app.store.sightings.for_host(MAC)
            assert [row.interface for row in rows] == ["remote:branch:eth0", "remote:branch:eth1"] * 4 + [
                "remote:branch:eth0"]
            assert not app.processing_errors and not app.capture_engine.dropped_packets
    finally:
        await app.stop()


async def test_loopback_ssh_pcap_to_database(cfg, sample, monkeypatch):
    import asyncssh
    from leetha.capture.remote import listener
    from leetha.capture.remote.ssh import SSHCaptureConfig, ssh_capture

    # This test server only serves a fixed fixture. It never opens a shell.
    class FixtureServer(asyncssh.SSHServer):
        def begin_auth(self, username):
            return False

    data = sample[0].read_bytes()

    async def send_fixture(process):
        process.stdout.write(data[:17])
        await asyncio.sleep(0.01)
        process.stdout.write(data[17:])
        process.exit(0)

    monkeypatch.setenv("HOME", str(cfg.data_dir))
    monkeypatch.setenv("USERPROFILE", str(cfg.data_dir))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setattr(listener, "start_sensor_listener", AsyncMock())
    monkeypatch.setattr(listener, "stop_sensor_listener", AsyncMock())
    key = asyncssh.generate_private_key("ssh-ed25519")
    async with asyncssh.listen("127.0.0.1", 0, server_factory=FixtureServer,
                               server_host_keys=[key], process_factory=send_fixture,
                               encoding=None) as server:
        port = server.get_port()
        hosts = cfg.data_dir / ".ssh" / "known_hosts"
        hosts.parent.mkdir(exist_ok=True)
        hosts.write_bytes(f"[127.0.0.1]:{port} ".encode() + key.export_public_key())
        app = LeethaApp()
        stream = PcapStream(app.capture_engine)

        async def receive(chunk, label):
            await asyncio.to_thread(stream.feed, chunk, label)

        await app.start()
        try:
            config = SSHCaptureConfig("fixture", "127.0.0.1", port=port, interface="test0")
            await asyncio.wait_for(ssh_capture(config, receive), timeout=10)
            stream.finish()
            await wait_until(lambda: app.capture_stats.totals["recorded"] == 9)
            assert app.capture_stats.interfaces["ssh:fixture@127.0.0.1:test0"]["processed"] == 9
            assert len(await app.store.sightings.for_host(MAC)) == 9
        finally:
            await app.stop()
