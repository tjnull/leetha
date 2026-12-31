# Memory usage and Linux swap

Leetha should shed packet work during a sustained burst instead of retaining
an ever-growing backlog. The capture status endpoint (`/api/capture/status`)
reports process RSS, processing queue depth and capacity, dropped packets, and
the size of the PCAP export buffer. A queue that remains near capacity while
drops increase means the capture rate exceeds the analysis rate. Inspect that
before raising the queue limit. A larger limit delays drops by using more RAM.

## Capture Health

Open **Capture Health** or request `/api/capture/status`. Incoming, processed
and committed rates cover up to ten complete seconds. Queue loss is the
session total of rejected observations divided by accepted plus rejected
observations. A single frame can produce multiple observations. Percentiles
cover up to 4,096 samples per stage and 512 successful sighting writes.
Compare remote frame age with queue wait, analysis batch duration, wait for
persistence, PostgreSQL state reads and sighting writes. Frame age includes
sensor buffering, transport and clock skew. Check time synchronization on
both hosts before diagnosing a delay. The last heartbeat reports remote
send drops separately. Do not add these counters to collector drops without
checking the interval and source.
Memory shows the main process RSS and system-wide swap usage. Separate
analysis processes consume additional memory. Prometheus at `/metrics`
exports `leetha_capture_*` metrics with hashed source labels.

Select **Settings** to adjust these defaults. Automatic deletion is opt-in on both SQLite and PostgreSQL. Restart after changing queue limits, workers,
batching, evidence lifetime or the database size limit.

| Setting | Default | What it controls |
|---|---:|---|
| `worker_count` | 1 | Set 2–16 to distribute processor analysis across processes during bursts. Stateful decisions and writes stay ordered. Measure the extra memory and process overhead first. |
| `adaptive_workers` | false | Adjust the number of workers used for each analysis batch up to the configured maximum. Small batches run locally. |
| `capture_queue_size` | 8192 | Admit 256–65,536 parsed observations before accounting for the source reserves below. |
| `capture_queue_mb` | 64 | Limit estimated queued payloads to 4–512 MiB. This excludes analysis, persistence and process overhead. |
| `db_batch_size` | 50 | Maximum sightings in a normal commit. |
| `db_flush_interval` | 0.1 s | Flush partially filled batches during quiet periods. |
| `evidence_ttl_hours` | 168 | Age out behavioral signals on the next observation. OUI assignments follow the registry. |
| `retention_enabled` | false | Enable automatic deletion of expired sightings and hourly summaries. |
| `retention_days` | 7 | Raw sighting retention based on capture time, including imported files. |
| `summary_days` | 90 | Retention for hourly counts by protocol. |
| `database_limit_mb` | 0 | Zero disables the SQLite page limit. The WAL and temporary files need separate space. |
| `min_disk_free_mb` | 512 | Warn below this much free storage. |

A single MAC can occupy up to seven eighths of the queue. A single input
can occupy up to fifteen sixteenths. All adapters on a remote sensor share
its allowance. These limits apply to count and estimated bytes. One large
observation can use the byte reserve if it fits the total budget and its
sender has no queued observations. Capture Health breaks down rejections by
reason. A source can reach its allowance before the queue is full. Accepted
observations stay in arrival order. Up to eight batches of 64 can wait for
persistence separately from the input queue.

Write failures leave sightings pending for retry. At 256 pending sightings
Leetha discards the oldest to accept the next one. Check `totals.write_errors`
and `totals.storage_drops` separately from queue drops. On shutdown the
application closes admission and waits up to 1.5 seconds for the worker.
A drain timeout is logged with the outstanding packet count. A forced
exit can lose outstanding observations.

The device Evidence tab shows competing identity values, recent changes,
and contributing sources. Capture sources distinguish sensor adapters and
visible VLAN tags. Inventory still groups observations by MAC across inputs.
Historical PCAP records older than the current host activity retain their
original times and cannot replace the current identity.

## Measuring capture throughput

Sample `/api/capture/status` twice during the same capture session, for example
100 seconds apart. Divide the change in `processed_packets` by elapsed seconds
to measure how many packets per second completed the pipeline. Compare the
change in `dropped_packets` with `queue_depth` and `queue_capacity`. Check
`processing_errors` for exceptions that reached the worker.

The worker counts pipeline completions even when an invalid MAC prevents a
sighting. SQLite also buffers sightings in batches. Count persisted sightings
separately after the worker drains. The drop counter covers queue overflow.
It excludes kernel capture loss, duplicate DNS records filtered before
enqueueing, and frames evicted from the separate PCAP export ring.

From a source checkout with dependencies installed, run the worker benchmark
with a temporary database and empty feed cache.

```sh
PYTHONPATH=src python scripts/benchmark_capture.py --seconds 100 --pps 330
PYTHONPATH=src python scripts/benchmark_capture.py --seconds 10 --pps 1000
PYTHONPATH=src python scripts/benchmark_capture.py --inventory 100000 --devices 100000 --seconds 100 --pps 1000
PYTHONPATH=src python scripts/benchmark_capture.py --sensor --inventory 100000 --devices 512 --seconds 100 --pps 330
PYTHONPATH=src python scripts/benchmark_capture.py --sensor --topology --inventory 354 --devices 354 --seconds 60 --pps 330 --history 250000
```

The benchmark feeds synthetic TCP SYN, DNS, IP and TLS observations directly
to the queue through the capture engine. It checks that every accepted packet
produced a sighting after draining. It excludes frame parsing, live capture,
other database writers and dashboard clients by default. Add `--sensor`
to replay serialized synthetic DNS frames through a sensor session, Scapy
parsing, normal maintenance and in-process HTTP requests to the status and
history endpoints. The test uses a temporary database and opens no sensor
listener. Both modes exclude NIC, kernel and physical network losses.

The last command adds uncached SVG exports to the sensor replay. It seeds
250,000 historical sightings, including 2,040 older mDNS records, and uses a
synthetic `/16` with one firewall. Each export must parse as XML and contain
the inventory and links. Compare export time, peak queue depth, drops and
recorded frames across runs. The benchmark subtracts seeded history from the
recorded count. A clean replay cannot rule out drops under other traffic
mixes, disk workloads or production database sizes.

### Repeatable PostgreSQL burst and endurance checks

Run **Capture replay** manually from GitHub Actions to test a fresh PostgreSQL service. The optional endurance step adds three hours. To repeat locally, follow the instructions below.

Set `LEETHA_TEST_PG` to a **fresh disposable database for each invocation**.
The benchmark creates a schema and seeds synthetic hosts. Never use a live
DSN. Run the first command with one, two and four workers on equivalent
hardware. Repeat without `--hot` to spread the traffic across the inventory.
The second command runs for three hours with adaptive analysis enabled.

```sh
PYTHONPATH=src python scripts/benchmark_capture.py --sensor --postgres --inventory 354 --devices 354 --workers 1 --seconds 60 --pps 1200 --hot --require-zero
PYTHONPATH=src python scripts/benchmark_capture.py --sensor --postgres --inventory 354 --devices 354 --workers 4 --adaptive --seconds 10800 --pps 330 --hot --require-zero
```

With `--hot`, one sender accounts for 95% of DNS queries. The sensor replay
checks persisted sightings and DNS profile counts after draining. The
`--require-zero` option also fails on any collector drops or if sending
takes more than 105% of the requested duration. Compare queue depth, delay
and drain time alongside loss. Keep the lowest worker count that meets the
target for your traffic mix.

When the application drop counter rises during a map build or SVG render,
Leetha logs a warning with the stage, elapsed time, initial and final queue
depth, capacity and `concurrent_drops`. The count covers the same time window
and may include other work. Overlapping requests can report the same drops.
Use Capture Health for totals.

## Checking swap activity

Linux, not Leetha, decides which memory pages to swap. Swap is a safety margin,
not a remedy for a producer that continuously outruns a consumer. Sustained
swap activity can make packet processing slower and grow the backlog faster.
Use `vmstat 1`, `free -h`, and `docker stats` to distinguish process RSS,
container memory use, and swap traffic. On cgroup v2 hosts, inspect
`memory.current`, `memory.swap.current`, `memory.events`, and
`memory.pressure` for the service's cgroup. The `si` and `so` columns in
`vmstat` show swap in and out rates.

For Docker, set a host-appropriate memory limit and an explicit swap allowance
in a Compose override. `memswap_limit` is **memory plus swap**, not just swap:

```yaml
services:
  leetha:
    mem_limit: 2g
    memswap_limit: 3g
```

For the systemd service, use a drop-in (`systemctl edit leetha.service`) with
limits chosen for the host:

```ini
[Service]
MemoryHigh=1G
MemoryMax=2G
MemorySwapMax=1G
```

`MemoryHigh` applies reclaim pressure before the hard `MemoryMax` limit.
Limits protect the host but can still cause Leetha to be killed if its working
set exceeds them. Test with your fingerprint feeds and normal sensor traffic
before selecting production values. If the queue is full, reduce sensor traffic
or capture interfaces; increasing swap or the queue size will not increase
the packet processing rate.

References: [Linux cgroup v2 memory controller](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html),
[Docker memory constraints](https://docs.docker.com/engine/containers/resource_constraints/),
[systemd resource control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html).
