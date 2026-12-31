"""Fingerprint snapshot repository -- point-in-time device fingerprints."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone


class SnapshotRepository:
    def __init__(self, conn, write_lock=None):
        self._conn = conn
        self._mu = write_lock or asyncio.Lock()

    async def create_tables(self):
        await self._conn.execute("""
            CREATE TABLE IF NOT EXISTS fingerprint_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hw_addr TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                os_family TEXT,
                manufacturer TEXT,
                device_type TEXT,
                hostname TEXT,
                oui_vendor TEXT
            )
        """)
        columns = {row[1] for row in await (
            await self._conn.execute("PRAGMA table_info(fingerprint_snapshots)")
        ).fetchall()}
        for column in ("model", "os_version", "sources", "interface"):
            if column not in columns:
                await self._conn.execute(f"ALTER TABLE fingerprint_snapshots ADD COLUMN {column} TEXT")
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_snapshots_hw ON fingerprint_snapshots(hw_addr)")
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_snapshots_hw_ts "
            "ON fingerprint_snapshots(hw_addr, timestamp DESC)")
        await self._conn.commit()

    async def add(self, hw_addr: str, *, os_family: str | None = None,
                  manufacturer: str | None = None, device_type: str | None = None,
                  hostname: str | None = None, oui_vendor: str | None = None,
                  model=None, os_version=None, sources=(), interface=None, observed_at=None, prior=None) -> bool:
        values = (os_family, manufacturer, device_type, hostname, oui_vendor, model, os_version)
        async with self._mu:
            # Evaluate every packet but persist only transitions, including A -> B -> A.
            if prior is None:
                prior = await self.get_latest(hw_addr)
            if prior:
                fields = ("os_family", "manufacturer", "device_type", "hostname",
                          "oui_vendor", "model", "os_version")
                if values == tuple(prior[0][field] for field in fields):
                    return False
            stamp = (observed_at or datetime.now(timezone.utc)).isoformat()
            await self._conn.execute("""
                INSERT INTO fingerprint_snapshots
                    (hw_addr, timestamp, os_family, manufacturer, device_type, hostname,
                     oui_vendor, model, os_version, sources, interface)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (hw_addr, stamp, *values, json.dumps(sorted(set(sources))), interface))
            if prior:
                await self._conn.execute("""
                    DELETE FROM fingerprint_snapshots WHERE id IN (
                        SELECT id FROM fingerprint_snapshots WHERE hw_addr=?
                        ORDER BY timestamp DESC, id DESC LIMIT -1 OFFSET 50
                    )
                """, (hw_addr,))
            await self._conn.commit()
            return True

    async def get_latest(self, hw_addr: str, limit: int = 1) -> list[dict]:
        cursor = await self._conn.execute("""
            SELECT * FROM fingerprint_snapshots
            WHERE hw_addr = ?
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
        """, (hw_addr, limit))
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    async def prune(self, max_per_mac: int = 50) -> int:
        async with self._mu:
            return await self._prune_locked(max_per_mac)

    async def _prune_locked(self, max_per_mac: int) -> int:
        cursor = await self._conn.execute("""
            DELETE FROM fingerprint_snapshots
            WHERE id IN (
                SELECT id FROM (
                    SELECT id, ROW_NUMBER() OVER (
                        PARTITION BY hw_addr ORDER BY timestamp DESC
                    ) AS rn
                    FROM fingerprint_snapshots
                ) ranked
                WHERE rn > ?
            )
        """, (max_per_mac,))
        await self._conn.commit()
        return cursor.rowcount
