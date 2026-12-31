"""PostgreSQL primary integration. LEETHA_TEST_PG must point at a disposable server."""
import asyncio
from contextlib import closing
from datetime import datetime, timedelta, timezone
import os
import sqlite3
from unittest.mock import AsyncMock
import uuid

import httpx
import pytest

from leetha.app import LeethaApp
from leetha.capture.packets import CapturedPacket
from leetha.config import LeethaConfig
from leetha.store.database import Database
from leetha.store.maintenance import maintain_postgres
from leetha.store.migrate import MigrationError, bootstrap, prepare
from leetha.store.models import Host, Device, Sighting
from leetha.store.store import Store

MAC = "00:11:22:33:44:55"


@pytest.fixture
def destination():
    if not os.getenv("LEETHA_TEST_PG"):
        pytest.skip("requires disposable PostgreSQL")
    import psycopg
    from psycopg import sql

    base = os.environ["LEETHA_TEST_PG"]
    name = "leetha_test_" + uuid.uuid4().hex
    with psycopg.connect(base, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        try:
            yield psycopg.conninfo.make_conninfo(base, dbname=name)
        finally:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


async def test_managed_postgres_fresh_restart_and_pairing(destination, tmp_path):
    path = tmp_path / "leetha.db"
    assert await prepare(destination, path) == {}
    assert not path.exists()
    marker = tmp_path / "postgres.id"
    pending = tmp_path / "postgres.id.pending"
    # COMMIT succeeded but the app stopped before publishing its marker.
    marker.rename(pending)
    assert await prepare(destination, path) is None
    assert marker.is_file() and not pending.exists()
    with pytest.raises(MigrationError, match="Unpaired"):
        await prepare(destination, tmp_path / "another" / "leetha.db")
    marker.write_text(str(uuid.uuid4()))
    with pytest.raises(MigrationError, match="Mismatched"):
        await prepare(destination, path)


async def test_managed_postgres_migrate_once(destination, tmp_path):
    path = tmp_path / "leetha.db"
    db = Database(path)
    await db.initialize()
    try:
        await db.upsert_device(Device(mac=MAC))
    finally:
        await db.close()
    before = path.read_bytes()
    assert (await prepare(destination, path))["devices"] == 1
    assert await prepare(destination, path) is None
    assert path.read_bytes() == before


async def test_managed_postgres_refuses_missing_data(destination, tmp_path):
    path = tmp_path / "leetha.db"
    (tmp_path / "admin-token").touch()
    with pytest.raises(MigrationError, match="Missing leetha.db"):
        await prepare(destination, path)
    (tmp_path / "postgres.id").write_text(str(uuid.uuid4()))
    with pytest.raises(MigrationError, match="PostgreSQL data is missing"):
        await prepare(destination, path)
    (tmp_path / "postgres.dsn").write_text("service=external")
    with pytest.raises(MigrationError, match="Existing postgres.dsn"):
        await prepare(destination, path)


def test_no_silent_backend_switch(monkeypatch):
    from leetha.store.pg_connection import primary_dsn
    monkeypatch.setenv("LEETHA_REQUIRE_POSTGRES", "1")
    with pytest.raises(RuntimeError, match="PostgreSQL is required"):
        primary_dsn()
    monkeypatch.setenv("LEETHA_DATABASE_URL", "")
    with pytest.raises(ValueError):
        primary_dsn()
    monkeypatch.setenv("LEETHA_DATABASE_URL", "postgresql://db/test")
    from leetha.platform import sudo_storage_args
    assert sudo_storage_args() == ["--preserve-env=LEETHA_DATABASE_URL"]
    monkeypatch.setenv("LEETHA_POSTGRES_DSN", "dbname=archive")
    with pytest.raises(ValueError):
        primary_dsn()


def test_profile_prevents_legacy_sqlite_restore(tmp_path, monkeypatch):
    monkeypatch.delenv("LEETHA_DATA_DIR", raising=False)
    monkeypatch.delenv("LEETHA_CACHE_DIR", raising=False)
    monkeypatch.setattr("leetha.config._real_home", lambda: tmp_path)
    legacy = tmp_path / ".local" / "share" / "leetha"
    legacy.mkdir(parents=True)
    (legacy / "leetha.db").touch()
    data = tmp_path / ".leetha"
    data.mkdir()
    (data / "postgres.dsn").write_text("service=leetha")
    assert not LeethaConfig().db_path.exists()
    assert (legacy / "leetha.db").is_file()


def test_installation_profile(tmp_path, monkeypatch):
    from leetha.store.pg_connection import primary_dsn

    profile = tmp_path / "postgres.dsn"
    path = tmp_path / "leetha.db"
    assert primary_dsn(path) is None
    profile.write_text("service=leetha\n")
    assert primary_dsn(path) == "service=leetha"
    assert primary_dsn(tmp_path / "other.db") is None
    profile.write_text("")
    with pytest.raises(ValueError):
        primary_dsn(path)
    monkeypatch.setenv("LEETHA_DATABASE_URL", "service=override")
    assert primary_dsn(path) == "service=override"


async def test_atomic_cutover_and_capture(destination, tmp_path, monkeypatch, capsys):
    from argparse import Namespace
    from leetha.inventory.credentials import store_secret, get_secret, delete_secret
    from leetha.store.migrate import run
    from leetha.ui.web import app as web
    from leetha.capture.remote import listener

    monkeypatch.setenv("LEETHA_DATA_DIR", str(tmp_path))
    cfg = LeethaConfig(data_dir=tmp_path, cache_dir=tmp_path / "cache")
    monkeypatch.setattr("leetha.config._config", cfg)
    db = Database(cfg.db_path)
    await db.initialize()
    store = Store(cfg.db_path)
    await store.initialize()
    try:
        await db.upsert_device(Device(mac=MAC, tags=["test"], hostname="Example"))
        await db.create_auth_token("test-hash", "admin")
        await store.hosts.upsert(Host(hw_addr=MAC, ip_addr="192.168.1.11"))
        await store.sightings.record(Sighting(hw_addr=MAC, source="dns"))
        await store.sightings.record(Sighting(hw_addr=MAC, source="expired",
            timestamp=datetime.now(timezone.utc) - timedelta(days=10)))
    finally:
        await db.close()
        await store.close()
    with closing(sqlite3.connect(cfg.db_path)) as source, source:
        source.execute("UPDATE sqlite_sequence SET seq=90 WHERE name='sightings'")
        source.execute("CREATE TABLE unexpected(name TEXT)")
    with pytest.raises(MigrationError, match="unsupported"):
        await bootstrap(destination, cfg.db_path)
    with closing(sqlite3.connect(cfg.db_path)) as source, source:
        source.execute("DROP TABLE unexpected")
    store_secret("fixture", "example", data_dir=tmp_path)
    before = cfg.db_path.read_bytes()
    dry_run = await bootstrap(destination, cfg.db_path, check=True)
    assert dry_run["sightings"] == 2
    assert await bootstrap(destination, cfg.db_path) == dry_run
    with pytest.raises(MigrationError, match="already contains"):
        await bootstrap(destination, cfg.db_path)
    (tmp_path / "postgres.dsn").write_text(destination + "\n")
    (tmp_path / "secrets.db").rename(tmp_path / "legacy.db")
    assert dry_run["secrets"] == 1
    assert get_secret("fixture") == "example"
    store_secret("fixture", "updated")
    assert get_secret("fixture") == "updated"
    delete_secret("fixture")
    assert get_secret("fixture") is None
    assert not (tmp_path / "secrets.db").exists()
    await run(Namespace(db_action="status"))
    report = capsys.readouterr().out
    assert "PostgreSQL" in report and "2 sightings" in report and destination not in report
    monkeypatch.setattr(listener, "start_sensor_listener", AsyncMock())
    monkeypatch.setattr(listener, "stop_sensor_listener", AsyncMock())
    from leetha.store.pg_connection import Cursor
    errors = []
    execute = Cursor._execute

    def checked(cursor):
        try:
            return execute(cursor)
        except Exception as exc:
            errors.append(type(exc).__name__)
            raise

    monkeypatch.setattr(Cursor, "_execute", checked)
    app = LeethaApp()
    monkeypatch.setattr(web, "app_instance", app)
    monkeypatch.setattr(web, "_auth_enabled", False)
    await app.start()
    try:
        assert (await app.db.validate_token("test-hash"))["role"] == "admin"
        assert await app.db.create_auth_token("other-hash") == 2
        await app.db.upsert_device(Device(mac=MAC, tags=["test"], hostname="Example"))
        assert len(await app.db.list_devices(tag="test")) == 1
        assert (await app.db.approve_device(MAC, actor="tester")).authorization == "approved"
        assert len(await app.db.get_authorization_history(MAC)) == 1
        assert (await app.store.verdicts.list_devices(tag="test", sort="ip_v4", q="example"))[1] == 1
        with pytest.raises(ValueError):
            async with app.db.transaction():
                await app.db.db.execute("UPDATE devices SET hostname='no'")
                raise ValueError()
        assert (await app.db.get_device(MAC)).hostname == "Example"

        for i in range(80):
            app.capture_engine._enqueue(CapturedPacket("dns", MAC, "192.168.1.11",
                fields={"query_name": f"host{i}.ring.com"}, interface="test0"))
        async with asyncio.timeout(15):
            while app.capture_stats.totals["recorded"] != 80:
                await asyncio.sleep(.02)
        assert not app.capture_stats.totals["write_errors"]
        assert not app.processing_errors
        from ipaddress import ip_address, ip_network
        from leetha.ui.web.routers import subnets
        monkeypatch.setattr(subnets, "connected", lambda _: [
            (("test0", ip_network("192.168.1.0/24")), {ip_address("192.168.1.10")}),
        ])
        monkeypatch.setattr(web, "_topology_cache", {"data": None, "ts": 0})
        graph = await web.api_topology()
        device = next(node for node in graph["nodes"] if node["id"] == MAC)
        assert device["tags"] == ["test"]
        assert device["subnet"] == "192.168.1.0/24"
        report = await subnets.subnet_map()
        assert report["map"]["cells"][11]["hosts"][0]["mac"] == MAC
        assert report["map"]["cells"][12]["state"] == "unseen"
        await asyncio.to_thread(maintain_postgres, cfg, destination)
        con = app.store.connection
        assert (await (await con.execute("SELECT COUNT(*) FROM sightings")).fetchone())[0] == 82
        cfg.retention_enabled = True
        await asyncio.to_thread(maintain_postgres, cfg, destination)
        counts = await (await con.execute("SELECT COUNT(*), MAX(id) FROM sightings")).fetchone()
        assert tuple(counts) == (81, 170)
        assert (await (await con.execute("SELECT SUM(total) FROM sighting_history")).fetchone())[0] == 82
        con.raw.close()
        assert await app.store.hosts.count() == 1
        await app.presence_sweeper.sweep_once()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=web.fastapi_app),
                                     base_url="http://localhost") as client:
            for endpoint in ("capture/health", "capture/visibility", "capture/status", "devices",
                             "stats", "stats/top-connections", "stats/alert-trend", "stats/new-devices",
                             f"devices/{MAC}/detail", "metrics", "capture/history"):
                result = await client.get("/metrics" if endpoint == "metrics" else "/api/" + endpoint)
                assert result.status_code == 200, endpoint
            info = (await client.get("/api/settings/db-info")).json()
            assert info["backend"] == "postgresql" and info["table_counts"]["sightings"] == 81
            assert destination not in str(info)
            assert (await client.get("/api/settings/db-export")).status_code == 409
            assert (await client.post("/api/settings/query", json={"sql": "SELECT 1"})).status_code == 409
            assert sum((await client.get("/api/stats/activity")).json()["hourly_counts"]) == 81
            assert (await client.get("/api/stats/protocols")).json()["protocols"][0]["count"] == 81
    finally:
        await app.stop()
    assert cfg.db_path.read_bytes() == before
    assert not errors


async def test_capture_batch_preserves_hostname_and_detects_reassigned_ip(destination, tmp_path, monkeypatch):
    from leetha.capture.remote import listener
    from leetha.evidence.models import Verdict
    from leetha.rules import drift

    await bootstrap(destination)
    cfg = LeethaConfig(data_dir=tmp_path, cache_dir=tmp_path / "cache")
    monkeypatch.setattr("leetha.config._config", cfg)
    monkeypatch.setenv("LEETHA_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("LEETHA_DATABASE_URL", destination)
    monkeypatch.setattr(listener, "start_sensor_listener", AsyncMock())
    monkeypatch.setattr(listener, "stop_sensor_listener", AsyncMock())
    monkeypatch.setattr(drift, "_addr_conflict_last_fired", {})
    peer, ip = "00:11:22:33:44:66", "192.0.2.22"
    store = Store(cfg.db_path)
    await store.initialize()
    try:
        await store.hosts.upsert(Host(hw_addr=MAC, ip_addr=ip))
        await store.hosts.upsert(Host(hw_addr=peer, ip_addr="192.0.2.33"))
        await store.verdicts.upsert(Verdict(MAC, hostname="keep"))
        await store.verdicts.upsert_batch([Verdict(MAC, certainty=50), Verdict(peer, hostname="peer")])
        records = await store.capture_contexts([MAC, peer, MAC])
        assert records[MAC].sole_ip == ip and records[MAC].hostname == "keep"
        assert records[peer].hostname == "peer"
        assert (await store.verdicts.find_by_addr(MAC)).certainty == 50
    finally:
        await store.close()

    app = LeethaApp()
    # The first frame makes the second host's prefetched unique IP stale.
    for mac in (peer, MAC):
        assert app.capture_engine._enqueue(CapturedPacket("dns", mac, ip, fields={"query_name": "a.ring.com"}))
    await app.start()
    try:
        async with asyncio.timeout(15):
            while app.packet_queue.unfinished_tasks:
                await asyncio.sleep(.01)
        assert not app.processing_errors
        assert (await app.store.capture_context(MAC)).sole_ip is None
        conflicts = {f.hw_addr for f in await app.store.findings.list_active() if f.rule == "addr_conflict"}
        assert conflicts == {peer, MAC}
    finally:
        await app.stop()
