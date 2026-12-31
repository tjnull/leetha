"""Unified store wrapping per-entity repositories.

Replaces the monolithic Database class with focused repositories,
each managing its own SQL operations.
"""
from __future__ import annotations

from pathlib import Path
from dataclasses import dataclass
from leetha.store.models import Host, Identity

from leetha.store.connection import Connection, connect, apply_page_limit
from leetha.store.hosts import HostRepository
from leetha.store.findings import FindingRepository
from leetha.store.sightings import SightingRepository
from leetha.store.verdicts import VerdictRepository
from leetha.store.identities import IdentityRepository
from leetha.store.snapshots import SnapshotRepository
from leetha.store.overrides import OverrideRepository
from leetha.store.topology_overrides import TopologyOverrideRepository
from leetha.store.write_lock import write_lock_for


@dataclass
class CaptureContext:
    host: Host | None
    identity: Identity | None
    snapshots: list[dict]
    device_type: str | None
    prior_labels: tuple
    hostname: str | None
    reusable: bool = True
    sole_ip: str | None = None
    randomized_finding: bool = False
    low_certainty_finding: bool = False


class Store:
    """Central data store with repository-per-entity pattern."""

    def __init__(self, db_path: str | Path, *, batch_sightings: bool = False):
        self.db_path = str(db_path)
        self._conn: Connection | None = None
        self._write_lock = write_lock_for(db_path)
        self._batch_sightings = batch_sightings
        self.hosts: HostRepository | None = None
        self.findings: FindingRepository | None = None
        self.sightings: SightingRepository | None = None
        self.verdicts: VerdictRepository | None = None
        self.identities: IdentityRepository | None = None
        self.snapshots: SnapshotRepository | None = None
        self.overrides: OverrideRepository | None = None
        self.topology_overrides: TopologyOverrideRepository | None = None

    async def initialize(self, *, schema_connection=None, capture_worker: bool = False, config=None, stats=None):
        """Open connection and create all tables."""
        self._conn = schema_connection or await connect(self.db_path, capture_worker=capture_worker)
        # Match the legacy Database's performance pragmas
        if not getattr(self._conn, "postgres", False):
            await self._conn.execute("PRAGMA journal_mode=WAL")
            await self._conn.execute("PRAGMA synchronous=NORMAL")
            await self._conn.execute("PRAGMA busy_timeout=30000")
        await apply_page_limit(self._conn, getattr(config, "database_limit_mb", 0))
        self.hosts = HostRepository(self._conn, self._write_lock)
        self.findings = FindingRepository(self._conn, self._write_lock)
        self.sightings = SightingRepository(
            self._conn, self._write_lock,
            batch_size=getattr(config, "db_batch_size", 64) if self._batch_sightings else 1,
            flush_interval=getattr(config, "db_flush_interval", 1.0), stats=stats,
        )
        self.verdicts = VerdictRepository(self._conn, self._write_lock)
        self.identities = IdentityRepository(self._conn, self._write_lock)
        self.snapshots = SnapshotRepository(self._conn, self._write_lock)
        await self.hosts.create_tables()
        await self._conn.execute(
            "CREATE TABLE IF NOT EXISTS leetha_migrations (name TEXT PRIMARY KEY)"
        )
        async with self._conn.execute(
            "SELECT 1 FROM leetha_migrations WHERE name = 'randomized_hosts_v1'"
        ) as cur:
            done = await cur.fetchone()
        if not done and schema_connection is None:
            from leetha.fingerprint.mac_intel import is_randomized_mac
            async with self._conn.execute(
                "SELECT hw_addr FROM hosts WHERE mac_randomized = 0"
            ) as cur:
                old_macs = await cur.fetchall()
            randomized = [(row[0],) for row in old_macs if is_randomized_mac(row[0])]
            if randomized:
                await self._conn.executemany(
                    "UPDATE hosts SET mac_randomized = 1 WHERE hw_addr = ?",
                    randomized,
                )
            await self._conn.execute(
                "INSERT INTO leetha_migrations(name) VALUES ('randomized_hosts_v1')"
            )
        await self.findings.create_tables()
        await self.sightings.create_tables()
        await self.verdicts.create_tables()
        await self.identities.create_tables()
        if schema_connection is None:
            await self.verdicts.repair_oui_placeholders()
        await self.snapshots.create_tables()
        # Phase A.1: ensure devices table exists so verdicts.list_devices's
        # LEFT JOIN to custom-property columns works even when Store is used
        # without a parallel Database().initialize().
        from leetha.store.database import _TABLE_DEVICES
        await self._conn.executescript(_TABLE_DEVICES)
        self.overrides = OverrideRepository(self._conn, self._write_lock)
        await self.overrides.create_tables()
        self.topology_overrides = TopologyOverrideRepository(self._conn, self._write_lock)
        await self.topology_overrides.create_tables()

        if schema_connection is not None:
            return

        # One-time migration from file-based overrides
        data_dir = Path(self.db_path).parent
        json_overrides = data_dir / "device_overrides.json"
        await self.overrides.migrate_from_json(json_overrides)

        if getattr(self._conn, "postgres", False):
            return

        # Fix DB file ownership when running under sudo
        from leetha.platform import fix_ownership
        db_file = Path(self.db_path)
        fix_ownership(db_file)
        for suffix in ("-wal", "-shm"):
            journal = db_file.parent / (db_file.name + suffix)
            if journal.exists():
                fix_ownership(journal)

    async def capture_context(self, mac: str) -> CaptureContext:
        return (await self.capture_contexts([mac]))[mac]

    async def capture_contexts(self, macs) -> dict[str, CaptureContext]:
        """Read the next bounded FIFO batch in one PostgreSQL round trip."""
        cursor = await self.connection.execute("""
            SELECT row_to_json(h) AS host, row_to_json(i) AS identity,
                   row_to_json(s) AS snapshot, d.device_type,
                   v.category, v.vendor, v.platform, v.platform_version, v.hostname, input.mac,
                   CASE WHEN NOT EXISTS (
                       SELECT 1 FROM hosts other WHERE other.ip_addr = h.ip_addr
                         AND other.hw_addr <> h.hw_addr
                   ) THEN h.ip_addr END,
                   EXISTS (SELECT 1 FROM findings WHERE hw_addr = input.mac
                           AND rule = 'randomized_addr' AND resolved = 0),
                   EXISTS (SELECT 1 FROM findings WHERE hw_addr = input.mac
                           AND rule = 'low_certainty' AND resolved = 0)
            FROM unnest(?::text[]) AS input(mac)
            LEFT JOIN hosts h ON h.hw_addr = input.mac
            LEFT JOIN identities i ON i.id = h.identity_id
            LEFT JOIN devices d ON d.mac = input.mac
            LEFT JOIN verdicts v ON v.hw_addr = input.mac
            LEFT JOIN LATERAL (
                SELECT * FROM fingerprint_snapshots WHERE hw_addr = input.mac
                ORDER BY timestamp DESC, id DESC LIMIT 1
            ) s ON true
        """, (list(dict.fromkeys(macs)),))
        return {
            row[9]: CaptureContext(
                self.hosts._row_to_host(row[0]) if row[0] else None,
                self.identities._row_to_identity(row[1]) if row[1] else None,
                [row[2]] if row[2] else [],
                row[3], row[4:8], row[8], sole_ip=row[10],
                randomized_finding=row[11], low_certainty_finding=row[12],
            ) for row in await cursor.fetchall()
        }

    async def close(self):
        if self._conn:
            try:
                if self.sightings:
                    await self.sightings.flush()
            finally:
                await self._conn.close()
                self._conn = None

    @property
    def connection(self) -> Connection:
        assert self._conn is not None, "Store not initialized"
        return self._conn
