"""Finding repository -- CRUD for security findings."""
from __future__ import annotations

import asyncio
import sqlite3
from datetime import datetime, timezone
from leetha.store.models import Finding, FindingRule, AlertSeverity


class FindingRepository:
    def __init__(self, conn, write_lock=None):
        self._conn = conn
        self._mu = write_lock or asyncio.Lock()

    async def create_tables(self):
        await self._conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hw_addr TEXT NOT NULL,
                rule TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                resolved INTEGER DEFAULT 0,
                status TEXT DEFAULT 'new',
                disposition TEXT,
                snoozed_until TEXT,
                notes TEXT
            )
        """)
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_findings_dedup ON findings(hw_addr, rule, resolved)")
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_findings_active_ts "
            "ON findings(resolved, timestamp DESC)")
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_findings_hw_ts "
            "ON findings(hw_addr, timestamp DESC)")
        await self._conn.commit()
        # Migrate: add columns if they don't exist
        for col, default in [("status", "'new'"), ("disposition", "NULL"),
                             ("snoozed_until", "NULL"), ("notes", "NULL")]:
            try:
                await self._conn.execute(
                    f"ALTER TABLE findings ADD COLUMN {col} TEXT DEFAULT {default}")
                await self._conn.commit()
            except Exception:
                pass  # Column already exists

    async def add(self, finding: Finding) -> int:
        async with self._mu:
            for attempt in range(4):
                try:
                    cursor = await self._conn.execute("""
                        INSERT INTO findings (hw_addr, rule, severity, message, timestamp, resolved, status, disposition, snoozed_until, notes)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (finding.hw_addr, finding.rule.value, finding.severity.value,
                          finding.message, finding.timestamp.isoformat(), int(finding.resolved),
                          finding.status, finding.disposition,
                          finding.snoozed_until.isoformat() if finding.snoozed_until else None,
                          finding.notes))
                    await self._conn.commit()
                    return cursor.lastrowid
                except sqlite3.OperationalError as exc:
                    code = getattr(exc, "sqlite_errorcode", None)
                    locked = code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                    locked = locked or "locked" in str(exc).lower() or "busy" in str(exc).lower()
                    if not locked or attempt == 3:
                        raise
                    await asyncio.sleep(0.2 * (2 ** attempt))

    async def list_active(self, limit: int = 100, offset: int = 0) -> list[Finding]:
        cursor = await self._conn.execute(
            "SELECT * FROM findings WHERE resolved = 0 "
            "AND (status != 'snoozed' OR snoozed_until <= ?) "
            "ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            (datetime.now(timezone.utc).isoformat(), limit, offset))
        rows = await cursor.fetchall()
        return [self._row_to_finding(r) for r in rows]

    async def list_all(self, limit: int = 10000, include_resolved: bool = True) -> list[Finding]:
        if include_resolved:
            cursor = await self._conn.execute(
                "SELECT * FROM findings ORDER BY timestamp DESC LIMIT ?", (limit,))
        else:
            cursor = await self._conn.execute(
                "SELECT * FROM findings WHERE resolved = 0 ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = await cursor.fetchall()
        return [self._row_to_finding(r) for r in rows]

    async def resolve(self, finding_id: int) -> None:
        async with self._mu:
            await self._conn.execute(
                "UPDATE findings SET resolved = 1 WHERE id = ?", (finding_id,))
            await self._conn.commit()

    async def resolve_many(self, finding_ids: list[int]) -> int:
        """Resolve multiple findings in a single transaction."""
        if not finding_ids:
            return 0
        async with self._mu:
            placeholders = ",".join("?" for _ in finding_ids)
            cursor = await self._conn.execute(
                f"UPDATE findings SET resolved = 1 WHERE id IN ({placeholders})",
                finding_ids,
            )
            await self._conn.commit()
            return cursor.rowcount

    async def count_active(self) -> int:
        cursor = await self._conn.execute(
            "SELECT COUNT(*) FROM findings WHERE resolved = 0 "
            "AND (status != 'snoozed' OR snoozed_until <= ?)",
            (datetime.now(timezone.utc).isoformat(),))
        row = await cursor.fetchone()
        return row[0]

    async def update_status(self, finding_id: int, status: str, disposition: str | None = None) -> None:
        async with self._mu:
            resolved = 1 if status in ("resolved", "false_positive") else 0
            await self._conn.execute(
                "UPDATE findings SET status = ?, disposition = ?, resolved = ? WHERE id = ?",
                (status, disposition, resolved, finding_id))
            await self._conn.commit()

    async def snooze(self, finding_id: int, until: datetime) -> None:
        async with self._mu:
            await self._conn.execute(
                "UPDATE findings SET status = 'snoozed', snoozed_until = ? WHERE id = ?",
                (until.isoformat(), finding_id))
            await self._conn.commit()

    async def unsnooze_expired(self) -> int:
        """Unsnooze findings whose snooze has expired."""
        async with self._mu:
            now = datetime.now(timezone.utc).isoformat()
            cursor = await self._conn.execute(
                "UPDATE findings SET status = 'new', snoozed_until = NULL "
                "WHERE status = 'snoozed' AND snoozed_until <= ?", (now,))
            await self._conn.commit()
            return cursor.rowcount

    async def update_notes(self, finding_id: int, notes: str) -> None:
        async with self._mu:
            await self._conn.execute(
                "UPDATE findings SET notes = ? WHERE id = ?", (notes, finding_id))
            await self._conn.commit()

    async def list_by_status(self, status: str, limit: int = 1000) -> list[Finding]:
        cursor = await self._conn.execute(
            "SELECT * FROM findings WHERE status = ? ORDER BY timestamp DESC LIMIT ?",
            (status, limit))
        rows = await cursor.fetchall()
        return [self._row_to_finding(r) for r in rows]

    async def prune_resolved(self, max_age_days: int = 30) -> int:
        """Delete resolved findings older than *max_age_days*."""
        async with self._mu:
            sql = """
            DELETE FROM findings WHERE resolved = 1
            AND timestamp < strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now', ?)
            """
            cursor = await self._conn.execute(sql, (f'-{max_age_days} days',))
            await self._conn.commit()
            return cursor.rowcount

    def _row_to_finding(self, row) -> Finding:
        # sqlite3.Row doesn't support .get(), use try/except for new columns
        snoozed = None
        try:
            val = row["snoozed_until"]
            if val:
                snoozed = datetime.fromisoformat(val)
        except (KeyError, IndexError, ValueError):
            pass

        try:
            status = row["status"] or "new"
        except (KeyError, IndexError):
            status = "new"

        try:
            disposition = row["disposition"]
        except (KeyError, IndexError):
            disposition = None

        try:
            notes = row["notes"]
        except (KeyError, IndexError):
            notes = None

        return Finding(
            id=row["id"],
            hw_addr=row["hw_addr"],
            rule=FindingRule(row["rule"]),
            severity=AlertSeverity(row["severity"]),
            message=row["message"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            resolved=bool(row["resolved"]),
            status=status,
            disposition=disposition,
            snoozed_until=snoozed,
            notes=notes,
        )
