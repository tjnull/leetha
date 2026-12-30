"""Storage connections for shared event loops and the dedicated capture worker."""

from __future__ import annotations

import sqlite3

import asyncio
import aiosqlite

from leetha.store.pg_connection import PostgresConnection, open_pg, primary_dsn


class _WorkerCursor:
    """Support both 'await execute(...)' and 'async with execute(...)'."""

    def __init__(self, cursor: sqlite3.Cursor):
        self._cursor = cursor

    def __await__(self):
        return self.__aenter__().__await__()

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        self._cursor.close()

    async def __aiter__(self):
        for row in self._cursor:
            yield row

    async def fetchone(self):
        return self._cursor.fetchone()

    async def fetchall(self):
        return self._cursor.fetchall()

    @property
    def rowcount(self):
        return self._cursor.rowcount

    @property
    def lastrowid(self):
        return self._cursor.lastrowid

    @property
    def description(self):
        return self._cursor.description


class _WorkerConnection:
    """Run repository operations inline on the single-consumer packet thread.

    The worker already waits for each query before continuing. Keep sqlite3's
    same-thread check and avoid another thread dispatch per execute/fetch/commit.
    Never use this blocking adapter on the web or application event loop.
    """

    def __init__(self, path: str):
        self._db = sqlite3.connect(path, isolation_level=None)
        self._db.row_factory = sqlite3.Row

    def execute(self, sql, parameters=()):
        return _WorkerCursor(self._db.execute(sql, parameters))

    async def executemany(self, sql, parameters):
        return _WorkerCursor(self._db.executemany(sql, parameters))

    async def executescript(self, sql):
        return _WorkerCursor(self._db.executescript(sql))

    async def commit(self):
        self._db.commit()

    async def rollback(self):
        self._db.rollback()

    async def close(self):
        self._db.close()


Connection = aiosqlite.Connection | _WorkerConnection | PostgresConnection


async def connect(path: str, *, capture_worker: bool = False) -> Connection:
    if dsn := primary_dsn(path):
        raw = open_pg(dsn) if capture_worker else await asyncio.to_thread(open_pg, dsn)
        return PostgresConnection(raw, inline=capture_worker, dsn=dsn)
    if capture_worker:
        return _WorkerConnection(path)
    db = await aiosqlite.connect(path, isolation_level=None)
    db.row_factory = aiosqlite.Row
    return db


async def apply_page_limit(db: Connection, limit_mb: int) -> None:
    """Apply SQLite's file growth ceiling per connection, preserving existing pages."""
    if limit_mb and not isinstance(db, PostgresConnection):
        size = (await (await db.execute("PRAGMA page_size")).fetchone())[0]
        pages = max(1, int(limit_mb) * 1048576 // size)
        await db.execute(f"PRAGMA max_page_count={pages}")
