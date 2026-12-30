"""Isolate application data and validate async test dependencies."""

import os
import tempfile

import pytest


def pytest_configure(config):
    # Never discover the operator's postgres.dsn, keys or SQLite files.
    # PostgreSQL tests use LEETHA_TEST_PG and disposable databases.
    sandbox = tempfile.TemporaryDirectory(prefix="leetha-tests-")
    config.add_cleanup(sandbox.cleanup)
    env = pytest.MonkeyPatch()
    config.add_cleanup(env.undo)
    env.delenv("LEETHA_REQUIRE_POSTGRES", raising=False)
    env.delenv("LEETHA_DATABASE_URL", raising=False)
    env.delenv("LEETHA_POSTGRES_DSN", raising=False)
    env.setenv("LEETHA_DATA_DIR", sandbox.name)
    env.setenv("LEETHA_CACHE_DIR", os.path.join(sandbox.name, "cache"))
    try:
        import pytest_asyncio  # noqa: F401
    except ImportError:
        raise pytest.UsageError(
            "pytest-asyncio is required to run the test suite.\n"
            "Install dev dependencies:  uv sync --group dev"
        )
