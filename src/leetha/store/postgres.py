"""Optional central PostgreSQL storage for multiple independent collectors.

Acknowledge only committed IDs. Replaying a batch after a collector restart
is safe. No network or PostgreSQL I/O runs on the capture thread.
"""
from __future__ import annotations

import sqlite3
import uuid
from contextlib import closing

from leetha.store.maintenance import advance, offset

_SCHEMA = """
CREATE TABLE IF NOT EXISTS leetha_collectors (
    site text PRIMARY KEY, origin text UNIQUE NOT NULL
);
CREATE TABLE IF NOT EXISTS leetha_sightings (
    site text NOT NULL, event_id bigint NOT NULL, observed_at timestamptz NOT NULL,
    mac text NOT NULL, protocol text NOT NULL, interface text,
    src_ip text, dst_ip text, payload jsonb, analysis jsonb, certainty real,
    PRIMARY KEY(site, event_id)
);
CREATE INDEX IF NOT EXISTS leetha_sightings_host_time
    ON leetha_sightings(site,mac,observed_at DESC);
CREATE INDEX IF NOT EXISTS leetha_sightings_time
    ON leetha_sightings USING brin(observed_at);
CREATE TABLE IF NOT EXISTS leetha_inventory (
    site text NOT NULL, mac text NOT NULL, last_seen timestamptz NOT NULL,
    ip text, vendor text, category text, platform text, hostname text,
    PRIMARY KEY(site, mac)
);
CREATE TABLE IF NOT EXISTS leetha_hourly (
    site text NOT NULL, hour timestamptz NOT NULL, protocol text NOT NULL,
    total bigint NOT NULL, PRIMARY KEY(site,hour,protocol)
);
"""


def replicate(path, dsn, site, *, batch_size=2000, batches=16):
    """Send bounded batches via COPY. Site IDs must be unique per SQLite database."""
    if not site or not site.strip():
        raise ValueError("Set LEETHA_SITE_ID to a stable unique collector ID")
    import psycopg

    sent = 0
    with closing(sqlite3.connect(path, timeout=2)) as db, psycopg.connect(
        dsn, connect_timeout=5, autocommit=True, options="-c statement_timeout=15000"
    ) as pg:
        # A fresh SQLite database starts its sequence at 1. Fail closed on
        # accidental site reuse instead of acknowledging conflicting rows.
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS capture_origin (id INTEGER PRIMARY KEY, origin TEXT)")
            db.execute("INSERT OR IGNORE INTO capture_origin VALUES(1, ?)", (str(uuid.uuid4()),))
            origin = db.execute("SELECT origin FROM capture_origin WHERE id=1").fetchone()[0]
        pg.execute(_SCHEMA)
        pg.execute("INSERT INTO leetha_collectors VALUES (%s, %s) ON CONFLICT DO NOTHING",
                   (site, origin))
        if pg.execute("SELECT origin FROM leetha_collectors WHERE site=%s", (site,)).fetchone() != (origin,):
            raise ValueError("Collector site and SQLite database do not match")
        pg.execute("CREATE TEMP TABLE incoming (LIKE leetha_sightings)")
        for _ in range(batches):
            start = offset(db, "postgres")
            rows = db.execute("""
                SELECT ?,id,timestamp,hw_addr,source,interface,src_ip,dst_ip,payload,analysis,certainty
                FROM sightings WHERE id>? ORDER BY id LIMIT ?
            """, (site, start, batch_size)).fetchall()
            if not rows:
                break
            with pg.transaction(), pg.cursor() as cur:
                cur.execute("TRUNCATE incoming")
                with cur.copy("COPY incoming FROM STDIN") as copy:
                    for row in rows:
                        copy.write_row(row)
                cur.execute("""
                    WITH added AS (
                        INSERT INTO leetha_sightings SELECT * FROM incoming
                        ON CONFLICT DO NOTHING RETURNING site,observed_at,protocol
                    )
                    INSERT INTO leetha_hourly
                    SELECT site,date_trunc('hour',observed_at,'UTC'),protocol,count(*)
                    FROM added GROUP BY 1,2,3
                    ON CONFLICT(site,hour,protocol) DO UPDATE
                    SET total=leetha_hourly.total+excluded.total
                """)
                # Read the current inventory for only the MACs in this batch.
                hosts = db.execute("""
                    SELECT DISTINCT ?, h.hw_addr,h.last_active,h.ip_addr,
                           v.vendor,v.category,v.platform,v.hostname
                    FROM sightings s JOIN hosts h ON h.hw_addr=s.hw_addr
                    LEFT JOIN verdicts v ON v.hw_addr=h.hw_addr
                    WHERE s.id>? AND s.id<=?
                """, (site, start, rows[-1][1])).fetchall()
                if hosts:
                    cur.executemany("""
                        INSERT INTO leetha_inventory VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                        ON CONFLICT(site,mac) DO UPDATE SET last_seen=excluded.last_seen,
                            ip=excluded.ip,vendor=excluded.vendor,category=excluded.category,
                            platform=excluded.platform,hostname=excluded.hostname
                        WHERE leetha_inventory.last_seen <= excluded.last_seen
                    """, hosts)
            with db:
                advance(db, "postgres", rows[-1][1])
            sent += len(rows)
    return sent
