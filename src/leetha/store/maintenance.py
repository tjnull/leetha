"""Bounded retention and rollups on dedicated storage connections."""
from __future__ import annotations

import asyncio
import logging
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from leetha.capture.health import storage_status

log = logging.getLogger(__name__)


# One read snapshot covers the summary, the leading partial hour, and
# newly committed rows beyond the summary checkpoint, without double counting.
_DAY = """
WITH recent(stamp, source, total) AS (
    SELECT hour || ':00:00+00:00', source, total FROM sighting_history
    WHERE hour > strftime('%Y-%m-%dT%H','now','-24 hours')
    UNION ALL
    SELECT timestamp, source, 1 FROM sightings
    WHERE timestamp > strftime('%Y-%m-%dT%H:%M:%f+00:00','now','-24 hours')
      AND timestamp < strftime('%Y-%m-%dT%H','now','-23 hours')
    UNION ALL
    SELECT timestamp, source, 1 FROM sightings NOT INDEXED
    WHERE id > COALESCE((SELECT last_id FROM capture_offsets WHERE stream='hourly'), 0)
      AND timestamp >= strftime('%Y-%m-%dT%H','now','-23 hours')
)
"""
DAY_PROTOCOLS = _DAY + """
SELECT source, SUM(total) AS cnt FROM recent GROUP BY source ORDER BY cnt DESC LIMIT 15
"""
DAY_ACTIVITY = _DAY + """
SELECT strftime('%H',stamp,'localtime') AS hour, SUM(total) FROM recent GROUP BY 1 ORDER BY 1
"""
# Hourly UTC counts cannot accurately represent half-hour time zone boundaries.
RAW_ACTIVITY = """
SELECT strftime('%H', timestamp, 'localtime'), COUNT(*) FROM sightings
WHERE timestamp > strftime('%Y-%m-%dT%H:%M:%f+00:00','now','-24 hours') GROUP BY 1
"""


def offset(db, stream):
    row = db.execute("SELECT last_id FROM capture_offsets WHERE stream=?", (stream,)).fetchone()
    return row[0] if row else 0


def advance(db, stream, last_id):
    db.execute("""
        INSERT INTO capture_offsets VALUES (?, ?)
        ON CONFLICT(stream) DO UPDATE SET last_id=MAX(last_id, excluded.last_id)
    """, (stream, last_id))


def maintain(config, *, archive=False, batch_size=2000):
    """Roll up by ingestion ID, including late packets. Never prune unarchived data."""
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=config.retention_days)).isoformat()
    history_cutoff = (now - timedelta(days=config.summary_days)).isoformat()[:13]
    with closing(sqlite3.connect(config.db_path, timeout=1)) as db, db:
        if config.database_limit_mb:
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            db.execute(f"PRAGMA max_page_count={int(config.database_limit_mb) * 1048576 // page_size}")
        db.execute("BEGIN IMMEDIATE")
        start = offset(db, "hourly")
        end = db.execute(
            "SELECT MAX(id) FROM (SELECT id FROM sightings WHERE id>? ORDER BY id LIMIT ?)",
            (start, batch_size),
        ).fetchone()[0]
        if end:
            db.execute("""
                INSERT INTO sighting_history(hour, source, total)
                SELECT substr(timestamp,1,13), source, COUNT(*) FROM sightings
                WHERE id>? AND id<=? GROUP BY 1,2
                ON CONFLICT(hour,source) DO UPDATE SET total=total+excluded.total
            """, (start, end))
            advance(db, "hourly", end)
        if not config.retention_enabled:
            return bool(end)
        available = end or start
        if archive:
            available = min(available, offset(db, "postgres"))
        removed = db.execute("""
            DELETE FROM sightings WHERE id IN (
                SELECT id FROM sightings WHERE timestamp < ? AND id <= ?
                ORDER BY timestamp LIMIT ?
            )
        """, (cutoff, available, batch_size)).rowcount
        db.execute("DELETE FROM sighting_history WHERE hour < ?", (history_cutoff,))
        return bool(end or removed)


def maintain_postgres(config, dsn, *, batches=20, batch_size=2000):
    """Publish complete id ranges. Never advance past an in-flight INSERT."""
    from leetha.store.pg_connection import open_pg
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=config.retention_days)).isoformat()
    history_cutoff = (now - timedelta(days=config.summary_days)).isoformat()[:13]
    with open_pg(dsn) as pg:
        for _ in range(batches):
            with pg.transaction():
                # PostgreSQL sequence allocation and commit order can differ.
                # A bounded lock waits out writers before choosing a watermark.
                pg.execute("LOCK TABLE sightings IN SHARE ROW EXCLUSIVE MODE")
                row = pg.execute("SELECT last_id FROM capture_offsets WHERE stream='hourly'").fetchone()
                start = row[0] if row else 0
                end = pg.execute("""
                    SELECT MAX(id) FROM (SELECT id FROM sightings
                        WHERE id>%s ORDER BY id LIMIT %s) AS batch
                """, (start, batch_size)).fetchone()[0]
                if end:
                    pg.execute("""
                        INSERT INTO sighting_history(hour,source,total)
                        SELECT substr(timestamp,1,13),source,count(*) FROM sightings
                        WHERE id>%s AND id<=%s GROUP BY 1,2
                        ON CONFLICT(hour,source) DO UPDATE
                        SET total=sighting_history.total+excluded.total
                    """, (start, end))
                    pg.execute("""
                        INSERT INTO capture_offsets VALUES('hourly',%s)
                        ON CONFLICT(stream) DO UPDATE SET last_id=excluded.last_id
                    """, (end,))
                if not config.retention_enabled:
                    if not end:
                        break
                    continue
                removed = pg.execute("""
                    DELETE FROM sightings WHERE id IN (
                        SELECT id FROM sightings WHERE timestamp<%s AND id<=%s
                        ORDER BY timestamp LIMIT %s)
                """, (cutoff, end or start, batch_size)).rowcount
                if not end and not removed:
                    break
        if config.retention_enabled:
            pg.execute("DELETE FROM sighting_history WHERE hour<%s", (history_cutoff,))
        return pg.execute("SELECT pg_database_size(current_database())").fetchone()[0]


async def maintain_capture(app):
    from leetha.store.postgres import replicate
    from leetha.store.pg_connection import primary_dsn
    config = app.config
    primary = primary_dsn(config.db_path)
    dsn = os.getenv("LEETHA_POSTGRES_DSN")
    site = os.getenv("LEETHA_SITE_ID")
    stats = app.capture_stats
    while app._running:
        try:
            if primary:
                config.postgres_bytes = await asyncio.to_thread(maintain_postgres, config, primary)
            # Release the SQLite writer lock between batches.
            for _ in range(0 if primary else 20):
                if not await asyncio.to_thread(maintain, config, archive=bool(dsn)):
                    break
                await asyncio.sleep(0.01)
            status = storage_status(config)
            if status["low_disk"] or status["over_limit"]:
                log.warning("Capture storage pressure: %s", status)
        except Exception:
            stats.count("maintenance_errors")
            log.exception("Capture maintenance failed")
        if dsn:
            try:
                count = await asyncio.to_thread(replicate, config.db_path, dsn, site)
                stats.count("exported", count)
            except Exception as exc:
                stats.count("export_errors")
                # Do not log connection strings or PostgreSQL exception details.
                log.warning("PostgreSQL export failed (%s), retrying from local offset", type(exc).__name__)
        await asyncio.sleep(5)
