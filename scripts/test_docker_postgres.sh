#!/bin/sh
# Exercise an upgrade on throwaway volumes, including normal container replacement.
set -eu
cd "$(dirname "$0")/.."
export LEETHA_HOST=127.0.0.1 LEETHA_PORT="${LEETHA_TEST_PORT:-18944}"
project="leetha-test-$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')"
compose() { docker compose -p "$project" "$@"; }
trap 'compose down --volumes --rmi local' EXIT

compose build
# Create a synthetic pre-upgrade app volume without starting the web server.
compose run --rm -T --no-deps --entrypoint python leetha - <<'PY'
import asyncio
import os
os.environ.pop("LEETHA_DATABASE_URL")
os.environ.pop("LEETHA_REQUIRE_POSTGRES")
from leetha.config import get_config
from leetha.store.database import Database
from leetha.store.store import Store
from leetha.store.models import Host, Sighting
from leetha.inventory.credentials import store_secret

async def seed():
    path = get_config().db_path
    assert not path.exists()
    db, store = Database(path), Store(path)
    await db.initialize()
    await store.initialize()
    mac = "02:00:00:00:00:01"
    await store.hosts.upsert(Host(hw_addr=mac, ip_addr="192.0.2.1"))
    await store.sightings.record(Sighting(hw_addr=mac, source="dns"))
    await store.close()
    await db.close()
    store_secret("fixture", "example")

asyncio.run(seed())
PY

for expected in 1 2; do
    compose up -d --no-build --wait --wait-timeout 90
    compose exec -T leetha leetha db status
    compose exec -T leetha python - "$expected" <<'PY'
import sys
from leetha.config import get_config
from leetha.inventory.credentials import get_secret
from leetha.store.pg_connection import open_pg, primary_dsn

path = get_config().db_path
assert path.is_file() and path.with_name("postgres.id").is_file()
assert get_secret("fixture") == "example"
with open_pg(primary_dsn(path)) as pg:
    assert pg.execute("SELECT current_user, current_setting('listen_addresses')").fetchone() == ("leetha", "")
    assert pg.execute("SELECT rolsuper OR rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname=current_user").fetchone() == (False,)
    assert pg.execute("SELECT count(*) FROM sightings").fetchone()[0] == int(sys.argv[1])
    if sys.argv[1] == "1":
        pg.execute("INSERT INTO sightings (hw_addr, source, timestamp) SELECT hw_addr, source, timestamp FROM sightings")
PY
    if [ "$expected" = 1 ]; then compose down; fi
done
