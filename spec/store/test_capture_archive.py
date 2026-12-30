"""Exercise retention and optional multi-site PostgreSQL storage."""
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone, timedelta

import pytest

from leetha.config import LeethaConfig
from leetha.store.maintenance import maintain
from leetha.store.store import Store
from leetha.store.models import Host, Sighting


@pytest.fixture
async def populated(tmp_path, monkeypatch):
    monkeypatch.setenv("LEETHA_DATA_DIR", str(tmp_path))
    cfg = LeethaConfig(data_dir=tmp_path, cache_dir=tmp_path / "cache", retention_days=2)
    store = Store(cfg.db_path)
    await store.initialize(capture_worker=True)
    mac = "10:11:12:13:14:15"
    await store.hosts.upsert(Host(hw_addr=mac))
    for days in (0, 8, 1, 4):
        await store.sightings.record(Sighting(
            hw_addr=mac, source="test", payload={"note": "testing"},
            timestamp=datetime.now(timezone.utc) - timedelta(days=days),
        ))
    await store.close()
    return cfg


async def test_incremental_rollup_protects_pending_export(populated):
    cfg = populated
    for _ in range(4):
        maintain(cfg, archive=True, batch_size=2)
    with closing(sqlite3.connect(cfg.db_path)) as db:
        assert db.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 4
        assert db.execute("SELECT SUM(total) FROM sighting_history").fetchone()[0] == 4
        maintain(cfg, batch_size=1)
        assert db.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 4
        cfg.retention_enabled = True
        maintain(cfg, batch_size=1)
        assert db.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 3
        maintain(cfg, batch_size=1)
        assert db.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 2
        assert db.execute("SELECT SUM(total) FROM sighting_history").fetchone()[0] == 4


@pytest.mark.skipif(not os.getenv("LEETHA_TEST_PG"), reason="requires disposable PostgreSQL")
async def test_postgres_replay(populated):
    import psycopg
    from leetha.store.postgres import replicate

    site = str(uuid.uuid4())
    dsn = os.environ["LEETHA_TEST_PG"]
    path = populated.db_path
    assert replicate(path, dsn, site, batch_size=2, batches=1) == 2
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM capture_offsets WHERE stream='postgres'")
    assert replicate(path, dsn, site) == 4
    assert replicate(path, dsn, site) == 0
    with pytest.raises(ValueError, match="do not match"):
        replicate(path, dsn, str(uuid.uuid4()))
    with pytest.raises(ValueError, match="do not match"):
        replicate(path.parent / "other.db", dsn, site)
    with psycopg.connect(dsn) as pg:
        for statement, count in (
            ("SELECT count(*) FROM leetha_inventory WHERE site=%s", 1),
            ("SELECT count(*) FROM leetha_sightings WHERE site=%s", 4),
            ("SELECT sum(total) FROM leetha_hourly WHERE site=%s", 4),
        ):
            assert pg.execute(statement, (site,)).fetchone()[0] == count


async def test_full_database_retry_and_bounded_buffer(populated):
    from leetha.capture.health import CaptureStats
    stats = CaptureStats()
    store = Store(populated.db_path, batch_sightings=True)
    await store.initialize(capture_worker=True, stats=stats)
    repo = store.sightings
    db = store.connection
    try:
        pages = (await (await db.execute("PRAGMA page_count")).fetchone())[0]
        await db.execute(f"PRAGMA max_page_count={pages}")
        await repo.record(Sighting(hw_addr="test", source="big", payload={"text": "x" * 1000000}))
        with pytest.raises(sqlite3.OperationalError, match="full"):
            await repo.flush()
        assert stats.pending == 1 and stats.totals["recorded"] == 0
        assert stats.totals["write_errors"] == 1
        await db.execute("PRAGMA max_page_count=100000")
        await repo.flush()
        assert stats.pending == 0 and stats.totals["recorded"] == 1

        await db.execute("""CREATE TRIGGER stalled BEFORE INSERT ON sightings
                            BEGIN SELECT RAISE(ABORT, 'paused'); END""")
        for i in range(257):
            try:
                await repo.record(Sighting(hw_addr="test", source="small", payload={"i": i}))
            except sqlite3.IntegrityError as exc:
                assert str(exc) == "paused"
        assert stats.pending == 256 and stats.totals["storage_drops"] == 1
        with pytest.raises(TypeError):
            await repo.record(Sighting(hw_addr="test", source="bad", payload={"bad": object()}))
        assert stats.pending == 256 and stats.totals["storage_drops"] == 2
        await db.execute("DROP TRIGGER stalled")
        await repo.flush()
        assert stats.pending == 0 and stats.totals["recorded"] == 257
        rows = await (await db.execute(
            "SELECT json_extract(payload,'$.i') FROM sightings WHERE source='small' ORDER BY id"
        )).fetchall()
        assert [r[0] for r in rows] == list(range(1, 257))
    finally:
        await store.close()


async def test_dashboard_matches_raw_during_rollup_and_replay(populated):
    from leetha.store.maintenance import DAY_ACTIVITY, DAY_PROTOCOLS, RAW_ACTIVITY

    now = datetime.now(timezone.utc)
    with closing(sqlite3.connect(populated.db_path)) as db:
        with db:
            db.executemany(
                "INSERT INTO sightings(hw_addr,source,timestamp) VALUES('test',?,?)",
                [(f"test-{n % 3}", (now - timedelta(minutes=n)).isoformat())
                 for n in (1, 1441, 90, 1439, 1385, 1690, 20, 1000)],
            )
        for _ in range(8):
            assert dict(db.execute(DAY_ACTIVITY)) == dict(db.execute(RAW_ACTIVITY))
            raw = db.execute("""
                SELECT source, COUNT(*) FROM sightings WHERE timestamp >
                    strftime('%Y-%m-%dT%H:%M:%f+00:00','now','-24 hours') GROUP BY source
            """)
            assert dict(db.execute(DAY_PROTOCOLS)) == dict(raw)
            maintain(populated, batch_size=2)
