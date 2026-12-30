"""Offline, transactional import into a new PostgreSQL schema."""
from __future__ import annotations

import sqlite3
import uuid
from contextlib import closing
from pathlib import Path

from leetha.store.pg_connection import PostgresConnection, open_pg, primary_dsn


class MigrationError(Exception):
    """Operator-facing message without credentials or row data."""


def _copy_table(db, pg, table):
    from psycopg import sql

    columns = pg.execute("""
        SELECT column_name, is_identity FROM information_schema.columns
        WHERE table_schema='leetha' AND table_name=%s ORDER BY ordinal_position
    """, (table,)).fetchall()
    allowed = {name for name, _ in columns}
    source = db.execute("SELECT name, pk, type FROM pragma_table_info(?) ORDER BY cid", (table,)).fetchall()
    names = [r[0] for r in source]
    if not set(names) <= allowed:
        raise MigrationError(f"Unsupported source columns in {table}")
    keys = [(name, typ) for name, pk, typ in sorted(source, key=lambda row: row[1]) if pk]
    if not keys:
        raise MigrationError(f"Missing primary key on {table}")
    # Identifiers are validated against the application-created schema above.
    stmt = 'SELECT * FROM "' + table + '" ORDER BY ' + ','.join(f'"{k}"' for k, _ in keys)
    cols = sql.SQL(",").join(map(sql.Identifier, names))
    target = sql.Identifier(table)
    order = sql.SQL(",").join(
        sql.Identifier(key) + (sql.SQL(' COLLATE "C"') if typ.upper() == "TEXT" else sql.SQL(""))
        for key, typ in keys
    )
    count = 0
    with pg.cursor() as cur, cur.copy(sql.SQL("COPY {} ({}) FROM STDIN").format(target, cols)) as dst:
        for row in db.execute(stmt):
            dst.write_row(row)
            count += 1
    # Compare in primary-key order, including binary fields. Neither table is
    # materialized in Python, even for a collector with millions of sightings.
    with pg.cursor(name="verify_rows") as cur:
        cur.execute(sql.SQL("SELECT {} FROM {} ORDER BY {}").format(cols, target, order))
        src = db.execute(stmt)
        while True:
            batch = src.fetchmany(1000)
            if batch != cur.fetchmany(1000):
                raise MigrationError(f"Verification failed for {table}")
            if not batch:
                break
    if ("id", "YES") in columns:
        maximum = db.execute(f'SELECT MAX(id) FROM "{table}"').fetchone()[0] or 0
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='sqlite_sequence'").fetchone():
            prior = db.execute("SELECT seq FROM sqlite_sequence WHERE name=?", (table,)).fetchone()
            maximum = max(maximum, prior[0] if prior else 0)
        if maximum:
            pg.execute("SELECT setval(pg_get_serial_sequence(%s,'id'),%s,true)", (table, maximum))
    return count


async def bootstrap(dsn, source=None, *, check=False, installation=None):
    """Create the schema, copy one SQLite read snapshot and verify before commit."""
    from leetha.store.database import Database
    from leetha.store.store import Store
    from leetha.store.importer_config import ImporterConfigRepository

    if source is not None and not Path(source).is_file():
        raise MigrationError("SQLite source file does not exist")
    with open_pg(dsn, bootstrap=True) as pg, pg.transaction(force_rollback=check):
        if pg.execute("SELECT to_regnamespace('leetha')").fetchone()[0]:
            raise MigrationError("Destination already contains the leetha schema. Use an empty database.")
        pg.execute("CREATE SCHEMA leetha")
        conn = PostgresConnection(pg, inline=True, managed=True)
        # Use Leetha's schema definitions. Never execute DDL from the SQLite file.
        placeholder = Path("leetha.db")
        await Database(placeholder).initialize(schema_connection=conn)
        await Store(placeholder).initialize(schema_connection=conn)
        await ImporterConfigRepository(conn).create_tables()
        pg.execute("CREATE TABLE capture_origin (id BIGINT PRIMARY KEY, origin TEXT)")
        pg.execute("CREATE TABLE secrets (name TEXT PRIMARY KEY, blob BYTEA NOT NULL)")
        if installation is not None:
            pg.execute("CREATE TABLE docker_installation (id UUID PRIMARY KEY)")
            pg.execute("INSERT INTO docker_installation VALUES (%s)", (installation,))
        if source is None:
            return {}
        with closing(sqlite3.connect(Path(source).resolve().as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("BEGIN")
            if db.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise MigrationError("SQLite integrity check failed")
            tables = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            supported = {row[0] for row in pg.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname='leetha'")}
            if not tables.intersection({"hosts", "devices"}) or tables - (supported - {"docker_installation"}):
                raise MigrationError("Unrecognized or unsupported SQLite schema. No tables were skipped.")
            counts = {name: _copy_table(db, pg, name) for name in sorted(tables, key=lambda n: (n != "devices", n))}
        # Older versions kept encrypted importer values in a companion DB.
        # Transfer only ciphertext. Its key stays in the installation directory.
        companion = Path(source).resolve().with_name("secrets.db")
        if Path(source).name == "leetha.db" and companion.is_file():
            with closing(sqlite3.connect(companion.as_uri() + "?mode=ro", uri=True)) as db:
                db.execute("BEGIN")
                counts["secrets"] = _copy_table(db, pg, "secrets")
        return counts


async def prepare(dsn, path):
    """Pair the Compose volumes and import a legacy collector exactly once."""
    marker = path.with_name("postgres.id")
    pending = path.with_name("postgres.id.pending")
    if path.with_name("postgres.dsn").exists():
        raise MigrationError("Existing postgres.dsn found. Keep using the configured PostgreSQL server.")
    with open_pg(dsn, bootstrap=True) as pg:
        exists = pg.execute("SELECT to_regnamespace('leetha') IS NOT NULL").fetchone()[0]
        if exists:
            # A crash after COMMIT but before rename leaves a matching pending file.
            identity = marker if marker.exists() else pending
            if not identity.is_file() or not pg.execute(
                "SELECT to_regclass('leetha.docker_installation')"
            ).fetchone()[0]:
                raise MigrationError("Unpaired PostgreSQL database. Restore the matching app-storage volume.")
            if not pg.execute("SELECT 1 FROM leetha.docker_installation WHERE id=%s",
                              (uuid.UUID(identity.read_text().strip()),)).fetchone():
                raise MigrationError("Mismatched PostgreSQL and app-storage volumes. Restore a matching pair.")
            if identity == pending:
                pending.replace(marker)
            return None

    if marker.exists():
        raise MigrationError("PostgreSQL data is missing. Restore postgres-data before restarting Leetha.")
    if not path.is_file() and any(path.with_name(name).exists() for name in
                                  ("leetha.db-wal", "secrets.db", "admin-token", "secrets.key")):
        raise MigrationError("Missing leetha.db in an existing data directory. Restore it before migrating.")
    if not pending.exists():
        with pending.open("x") as f:
            f.write(str(uuid.uuid4()))
    counts = await bootstrap(dsn, path if path.exists() else None,
                             installation=uuid.UUID(pending.read_text().strip()))
    pending.replace(marker)
    return counts


async def run(args):
    from leetha.config import get_config

    try:
        path = get_config().db_path
        dsn = primary_dsn(path)
        if args.db_action == "status":
            if not dsn:
                print(f"SQLite at {path}")
                return
            with open_pg(dsn) as pg:
                version, database, hosts, sightings = pg.execute("""
                    SELECT current_setting('server_version_num')::integer / 10000,
                           current_database(), (SELECT count(*) FROM hosts),
                           (SELECT count(*) FROM sightings)
                """).fetchone()
                print(f"PostgreSQL {version} · {database} · {hosts:,} hosts · {sightings:,} sightings")
            return
        if not dsn:
            raise MigrationError("Set LEETHA_DATABASE_URL to a dedicated PostgreSQL database")
        if args.db_action == "prepare":
            counts = await prepare(dsn, path)
            if counts is None:
                return
        else:
            source = (args.source or path) if args.db_action == "migrate" else None
            counts = await bootstrap(dsn, source, check=args.check)
    except (MigrationError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from None
    except Exception as exc:
        raise SystemExit(f"Database operation failed ({type(exc).__name__}). Check the destination and source schema.") from None
    if counts:
        print(f"Verified {sum(counts.values()):,} rows across {len(counts)} tables.")
    print("Check complete. Transaction rolled back." if getattr(args, "check", False) else "PostgreSQL schema ready.")
