"""Exercise the live worker without opening a capture interface."""

import json
import sqlite3
import threading
from contextlib import closing
from queue import Empty
from unittest.mock import AsyncMock

import pytest

from leetha.app import LeethaApp
from leetha.capture.packets import CapturedPacket
from leetha.config import LeethaConfig
from leetha.core.pipeline import Pipeline
from leetha.evidence.models import Evidence, Verdict
from leetha.store.store import Store


def test_worker_drains_burst_and_flushes_tail(tmp_path, monkeypatch):
    monkeypatch.setenv("LEETHA_DATA_DIR", str(tmp_path))
    config = LeethaConfig(data_dir=tmp_path, cache_dir=tmp_path / "cache")
    monkeypatch.setattr("leetha.config._config", config)
    app = LeethaApp()
    app.capture_engine._output = app.packet_queue
    mac = "00:11:22:33:44:55"
    for i in range(67):
        app.capture_engine._enqueue(CapturedPacket(
            "dns", mac, "10.0.0.1", fields={"query_name": f"host{i}.ring.com"},
        ))

    # Stop on the first idle flush, without racing the last packet.
    get = app.packet_queue.get

    def drain(timeout):
        if app.packet_queue.empty():
            app._running = False
            raise Empty
        return get(timeout=timeout)

    monkeypatch.setattr(app.packet_queue, "get", drain)
    app._running = True
    worker = threading.Thread(target=app._process_thread, daemon=True)
    worker.start()
    worker.join(timeout=10)
    assert not worker.is_alive()
    assert app.processed_packets == 67
    assert app.processing_errors == app.capture_engine.dropped_packets == 0
    with closing(sqlite3.connect(config.db_path)) as db:
        rows = db.execute("SELECT payload FROM sightings ORDER BY id")
        assert [json.loads(r[0])["query_name"] for r in rows] == [
            f"host{i}.ring.com" for i in range(67)
        ]
        assert db.execute("SELECT count(*) FROM fingerprint_snapshots").fetchone()[0] == 1
        assert db.execute("SELECT identity_id FROM hosts").fetchone()[0] == 1
        assert db.execute("SELECT seq FROM sqlite_sequence WHERE name='identities'").fetchone()[0] == 1


@pytest.mark.asyncio
async def test_worker_transaction_and_verdict_roundtrip(tmp_path):
    store = Store(tmp_path / "capture.db")
    await store.initialize(capture_worker=True)
    try:
        evidence = Evidence("mdns", "observed", 0.9, raw={"records": [{"port": 123}]})
        verdict = Verdict("02:11:22:33:44:55", evidence_chain=[evidence])
        await store.verdicts.upsert(verdict)
        expected = verdict.to_dict()
        evidence.raw.clear()
        saved = await store.verdicts.find_by_addr(verdict.hw_addr)
        assert saved.to_dict() == expected

        await store.connection.execute("BEGIN IMMEDIATE")
        await store.connection.execute("DELETE FROM verdicts")
        await store.connection.rollback()
        async with store.connection.execute("SELECT hw_addr FROM verdicts") as rows:
            assert [row["hw_addr"] async for row in rows] == [verdict.hw_addr]
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_skip_identity_scan_only_when_match_impossible(tmp_path):
    store = Store(tmp_path / "capture.db")
    await store.initialize(capture_worker=True)
    try:
        pipeline = Pipeline(store)
        prior = await store.identities.find_or_create("02:11:22:33:44:55")
        signals = {"dhcp_opt55": "1,3,6", "dhcp_opt60": "client"}
        prior.fingerprint = signals
        await store.identities.update(prior)
        store.identities.find_all = AsyncMock(wraps=store.identities.find_all)
        mac = "02:11:22:33:44:66"
        weak = await pipeline._correlate_or_create(mac, {"hostname": "device"})
        assert weak.primary_mac == mac
        store.identities.find_all.assert_not_awaited()
        match = await pipeline._correlate_or_create(mac, signals)
        assert match.id == prior.id
        store.identities.find_all.assert_awaited_once()
    finally:
        await store.close()
