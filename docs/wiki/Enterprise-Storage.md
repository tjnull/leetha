# Enterprise Storage

PostgreSQL is the primary store for Docker deployments and the recommended
backend for servers. Unconfigured standalone installations retain SQLite. Each primary database serves one Leetha installation
and its sensors. Both the dashboard and capture worker access the same
`leetha` schema. A separate archive mode can collect data from many SQLite
installations. Configure only one mode.

## Docker Compose

Compose manages PostgreSQL 18 separately from any native installation.
The app connects as a non-superuser over a shared Unix socket. Only the
app container uses host networking. PostgreSQL uses peer authentication
and has no TCP listener.

Before upgrading, stop Leetha writers and back up the existing app volume.
Keep the same Compose project name so the previous `app-storage` is mounted.
If you previously used `docker run`, explicitly map its data volume to
`app-storage` before starting. Confirm the mounted volume name with
`docker compose config`.

```sh
docker compose up -d --build --wait
docker compose exec leetha leetha db status
```

On first start, Leetha creates the schema or imports and verifies the
existing `leetha.db` and companion credentials. The SQLite files stay in
place as a pre-migration snapshot. Later starts check that `postgres.id`
matches the PostgreSQL database. An interrupted import can be retried.
An absent or mismatched volume after migration stops startup. Restore
the original pair before trying again.

Back up **both** the app volume (keys, certificates, settings and
`postgres.id`) and the PostgreSQL database. Stop writers while taking
the pair. Store the backups privately outside the checkout.

```sh
umask 077
backup=$(mktemp -d "$HOME/leetha-backup.XXXXXXXX")
docker compose stop leetha
docker compose exec -T -u postgres postgres pg_dump -Fc -d leetha > "$backup/leetha.dump"
docker compose cp leetha:/home/appuser/.leetha "$backup/app-storage"
docker compose start leetha
```

To recover, restore app-storage with its original ownership and restore the
dump to an empty, initialized Compose PostgreSQL service with the Leetha
app stopped. Run `docker compose exec -T -u postgres postgres pg_restore
--exit-on-error --single-transaction -d leetha < "$backup/leetha.dump"`
before starting Leetha. Keep the volumes when stopping the stack.
`docker compose down -v` deletes them.

Standalone `docker run` deployments require an initialized PostgreSQL
server via `LEETHA_DATABASE_URL` or a mounted `postgres.dsn`. Use the native
migration commands below for that server. Do not start Compose against
an app volume already configured for a different PostgreSQL server.

## Migrate an existing installation

1. Install the current Leetha package. It includes the PostgreSQL driver.
2. Use a dedicated PostgreSQL database with a role that can create and own
   the `leetha` schema and its tables. Keep credentials in protected libpq
   service and password files. Configure certificate verification for a
   remote server. The example below uses a libpq service named `leetha`.
3. Take a backup of the data directory. Keep it for configuration, keys,
   feeds and sensor certificates. When migrating `leetha.db`, the importer
   also copies encrypted credentials from an adjacent `secrets.db`. Keep
   `secrets.key` in the data directory for decryption.
   Leave any existing SQLite archive running until its backlog has drained.
4. Check the import against the destination. This takes a consistent SQLite
   read snapshot including committed WAL data, copies each recognized table
   with COPY, compares every row by primary key, restores sequence high-water
   marks and rolls back. It never runs SQL definitions from the source file.

```sh
export LEETHA_DATABASE_URL='service=leetha'
unset LEETHA_POSTGRES_DSN
leetha db migrate --check --source /path/to/leetha.db
```

5. Stop all Leetha writers, including CLI imports. The snapshot excludes
   subsequent changes. Run the import once without `--check`. The command
   commits only after verification and refuses to overwrite an existing
   `leetha` schema. Without `--source`, it uses the configured data directory.

```sh
leetha db migrate --source /path/to/leetha.db
```

6. Save the same connection string in `postgres.dsn` in the Leetha data
   directory (default `~/.leetha`, mode 0600 for the file), or set
   `LEETHA_DATABASE_URL` in the service, dashboard and CLI environments.
   The environment variable takes precedence. Remove the archive DSN.
   Run `leetha db status` to confirm the backend and counts. Restart and verify
   **Settings → Database** shows PostgreSQL, the device count matches, and
   **Capture Health** shows new commits. Watch the queue and write errors.
   The hourly summaries catch up in bounded background batches.

Use `leetha db init` instead of migration for a new empty installation.
PostgreSQL startup requires the initialized schema. A failed connection
does not switch writes to SQLite. Keep a reliable connection to the primary.
During a prolonged outage the in-memory queue can fill and drop observations.

## Operations and recovery

- Automatic expiry is off by default. Turning it on in General Settings
  permanently deletes expired raw sightings and summaries, including
  imported records, according to their capture dates. The suggested windows
  are seven and 90 days. Monitor growth while expiry is off.
- Back up the primary using `pg_dump --dbname=service=leetha --schema=leetha
  --format=custom --file=leetha.dump`. Use a separate read-only PostgreSQL
  account for reports. The SQLite file download and SQL console are disabled
  in PostgreSQL mode. Disk free space refers to the collector host.
- To revert before any new writes, stop Leetha, unset `LEETHA_DATABASE_URL`
  everywhere, move `postgres.dsn` aside and restore the original SQLite files. After new
  writes, preserve PostgreSQL first and reconcile them before reverting.
  There is no automatic reverse replication.
- To run migration, primary and archive tests, set `LEETHA_TEST_PG` to a
  disposable PostgreSQL database whose role can create test databases.
  Run `pytest spec/store/test_postgres_primary.py spec/store/test_capture_archive.py`.
  For a synthetic sensor load test, use an empty disposable database and run
  `PYTHONPATH=src python scripts/benchmark_capture.py --sensor --postgres
  --seconds 100 --pps 330 --devices 512`. The benchmark leaves its schema
  in the test database for inspection.

## Optional PostgreSQL archive

The collector writes locally to SQLite. A background task can also send
sightings, current inventory for observed MACs and hourly protocol totals
to a shared PostgreSQL database. The dashboard and local settings continue
to use SQLite. PostgreSQL retention and backups are managed separately.

1. Install Psycopg in the same environment as Leetha. For pipx use
   `pipx inject leetha 'psycopg[binary]>=3.2,<4'`.
2. Provision a dedicated PostgreSQL database and role with permission to
   create tables, indexes and temporary tables. Configure credentials in
   protected service settings. Use a verified TLS connection for a remote server.
3. Set `LEETHA_POSTGRES_DSN` to a libpq connection string and
   `LEETHA_SITE_ID` to a stable identifier unique to this SQLite database.
   Restart Leetha. A fresh database needs a fresh site ID. Avoid cloning
   a running collector or changing its destination without a migration.
4. Check `totals.exported` and `totals.export_errors` in capture status.
   Compare with the `leetha_sightings`, `leetha_inventory` and
   `leetha_hourly` tables. The first export includes retained local sightings.

Each cycle exports up to 16 batches of 2,000 rows. SQLite acknowledges a
batch only after PostgreSQL commits. A retry uses the same site and event
IDs to prevent duplicate sightings and double counting. Reusing a site ID
for a different database fails the export. With a DSN configured, local
pruning protects unacknowledged sightings even when the server is down or
the configuration is invalid. Monitor free space during outages. Removing
the DSN resumes local pruning if expiry is enabled.

Set `LEETHA_TEST_PG` to a **disposable** database connection string to run
`pytest spec/store/test_capture_archive.py` with the PostgreSQL integration
test enabled. It creates tables and writes sample data.

## Capacity model

Device count alone is not a useful sizing number. A site with 100,000 quiet
devices can be easier to operate than 10,000 devices producing hundreds of
stored observations per minute. Capacity planning must record:

- unique devices and active devices;
- accepted sightings per second after packet deduplication;
- raw-event retention in days;
- number of simultaneous sensors and dashboard users;
- required history resolution after the hot retention window.

As an example, 100,000 devices averaging one persisted sighting per minute
produce 144 million rows per day. Storing every such row for seven days is a
billion-row problem. Leetha therefore needs aggregation and sampling in
addition to a stronger database.

## Scaling beyond one collector

The primary schema preserves the existing inventory and device tables,
UTC timestamps in ISO text format and serialized evidence. Capture uses
bounded PostgreSQL COPY batches. Multiple sites can share the optional
archive. Time partitioning, cross-site dashboard queries and automatic
offline spooling for PostgreSQL primaries remain future work.

## SQLite benchmark

The current query paths can be measured with a disposable fixture:

```bash
PYTHONPATH=src python scripts/benchmark_storage.py \
  --devices 100000 --sightings 1000000
```

The benchmark reports the inventory page, dashboard aggregation, device
drill-down, and JSON connection-query timings. Results depend on storage and
CPU, so release decisions should compare them on the same host and publish the
hardware alongside the numbers.

Measure the OUI placeholder repair on a disposable 100,000-device inventory:

```bash
PYTHONPATH=src python scripts/benchmark_storage.py --oui-upgrade --devices 100000
```

This fixture seeds one placeholder verdict per 100 devices and reports the
first store startup and the subsequent reopen. The difference estimates
one-time database startup delay before capture can start.
