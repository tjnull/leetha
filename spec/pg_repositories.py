"""Opt-in pytest plugin for the cross-backend repository contract tests."""
import asyncio
import os
import uuid

import pytest


@pytest.fixture(scope="session")
def pg_database():
    import psycopg
    from psycopg import sql
    from leetha.store.migrate import bootstrap

    base = os.environ["LEETHA_TEST_PG"]
    name = "leetha_tests_" + uuid.uuid4().hex
    with psycopg.connect(base, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        try:
            dsn = psycopg.conninfo.make_conninfo(base, dbname=name)
            asyncio.run(bootstrap(dsn))
            with psycopg.connect(dsn, autocommit=True) as pg:
                tables = pg.execute("SELECT tablename FROM pg_tables WHERE schemaname='leetha'")
                targets = sql.SQL(", ").join(sql.Identifier("leetha", row[0]) for row in tables)
                yield dsn, pg, sql.SQL("TRUNCATE {} RESTART IDENTITY").format(targets)
        finally:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture(autouse=True)
def pg_repository(pg_database, monkeypatch):
    dsn, pg, truncate = pg_database
    pg.execute(truncate)
    monkeypatch.setenv("LEETHA_DATABASE_URL", dsn)
