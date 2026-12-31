"""Exercise the live processing worker with parsed packets and a temporary DB.

Run with PYTHONPATH=src python scripts/benchmark_capture.py --seconds 100 --pps 330
"""
import argparse
import os
import sqlite3
import tempfile
import threading
import time
from contextlib import closing


def address(n):
    first = "02" if n % 4 == 0 else "00"
    return f"{first}:11:22:{n >> 16:02x}:{n >> 8 & 255:02x}:{n & 255:02x}"


def ipv4(n):
    return f"10.{n // 64516}.{(n // 254) % 254}.{n % 254 + 1}"


def seed(app, count, history=0):
    import asyncio
    from datetime import datetime, timezone

    async def initialize():
        await app.store.initialize(capture_worker=True)
        await app.store.close()

    asyncio.run(initialize())
    stamp = datetime.now(timezone.utc).isoformat()
    with closing(sqlite3.connect(app.config.db_path)) as db, db:
        db.executemany(
            "INSERT INTO hosts (hw_addr, ip_addr, discovered_at, last_active, disposition)"
            " VALUES (?, ?, ?, ?, 'known')",
            ((address(i), ipv4(i), stamp, stamp) for i in range(count)),
        )
        db.execute("INSERT INTO identities(primary_mac, first_seen, last_seen) "
                   "SELECT hw_addr, discovered_at, last_active FROM hosts")

        if history:
            # Keep mDNS sparse and older than the bulk of the history.
            for source, size, ts in (("mdns", min(history, 2040), "2025-01-01T00:00:00+00:00"),
                                     ("dns", max(0, history - 2040), stamp)):
                db.executemany(
                    "INSERT INTO sightings(hw_addr, source, timestamp) VALUES (?, ?, ?)",
                    ((address(i % count), source, ts) for i in range(size)),
                )


def packets(count, devices):
    from leetha.capture.packets import CapturedPacket

    for i in range(count):
        n = i % devices
        mac = address(n)
        ip = ipv4(n)
        protocol, fields = (
            ("tcp_syn", {"ttl": 64, "window_size": 64240, "mss": 1460}),
            ("dns", {"query_name": f"host{i}.ring.com", "query_type": 1}),
            ("ip_observed", {"ttl": 64}),
            ("tls", {"sni": "api.ring.com"}),
        )[(i // devices + n) % 4]
        yield CapturedPacket(protocol, mac, ip, fields=fields, interface="bench")


async def run_sensor(args):
    """Replay binary DNS frames through the sensor, parser, app, and dashboard API."""
    import asyncio
    from ipaddress import ip_address, ip_network
    from unittest.mock import AsyncMock, patch

    import httpx
    from scapy.all import DNS, DNSQR, Ether, IP, UDP
    from scapy.utils import checksum

    from leetha.app import LeethaApp
    from leetha.capture.remote import listener
    from leetha.capture.remote.protocol import serialize_frame
    from leetha.capture.remote.server import SensorSession
    from leetha.ui.web import app as web
    from leetha.ui.web.routers import subnets

    app = LeethaApp()
    web.app_instance = app
    app.analysis_workers = args.workers
    app.config.adaptive_workers = args.adaptive
    if args.inventory:
        await asyncio.to_thread(seed, app, args.inventory, args.history)
    if args.postgres:
        from leetha.store.migrate import bootstrap
        from leetha.store.pg_connection import open_pg
        dsn = os.environ["LEETHA_TEST_PG"]
        await bootstrap(dsn, app.config.db_path if args.inventory else None)
        os.environ["LEETHA_DATABASE_URL"] = dsn
    session = SensorSession("bench", "127.0.0.1")
    session.set_state("capturing", ["test0"])
    count = args.seconds * args.pps
    # Fixed-width substitution on an isolated test frame avoids timing Scapy's
    # packet builder. IPv4 permits an omitted UDP checksum.
    template = bytes(Ether(src=address(0), dst=address(1)) /
                     IP(src=ipv4(0), dst="10.0.0.53") / UDP(sport=17300, dport=53, chksum=0) /
                     DNS(qd=DNSQR(qname="host0000000000.ring.com")))

    def replay():
        high = 0
        start = time.monotonic()
        for i in range(count):
            # Every twentieth packet comes from the remaining devices.
            idx = (1 if i % 20 else 2 + (i // 20) % (args.devices - 2)) if args.hot else i % args.devices
            frame = template[:6] + bytes.fromhex(address(idx).replace(":", "")) + template[12:]
            ip = ip_address(ipv4(idx)).packed
            header = frame[14:24] + b"\0\0" + ip + frame[30:34]
            frame = frame[:24] + checksum(header).to_bytes(2, "big") + ip + frame[30:]
            frame = frame.replace(b"host0000000000", f"host{i:010d}".encode())
            delay = start + i / args.pps - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            for item in session.feed(serialize_frame(frame, time.time_ns(), 1)):
                session.ingest(app.capture_engine, item)
            high = max(high, app.packet_queue.qsize())
        return high, time.monotonic() - start

    with (patch.object(subnets, "connected", return_value=[(("test0", ip_network("10.0.0.0/16")), set())]),
          patch("leetha.platform.get_routes", return_value=[]),
          patch.object(listener, "start_sensor_listener", AsyncMock()),
          patch.object(listener, "stop_sensor_listener", AsyncMock())):
        await app.start()
        try:
            if args.topology:
                await app.store.overrides.upsert(address(0), {"device_type": "firewall"})
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=web.fastapi_app),
                                         base_url="http://localhost") as client:
                task = asyncio.create_task(asyncio.to_thread(replay))
                exports = []
                start_time = time.monotonic()
                next_log = 60
                while not task.done():
                    if args.topology:
                        from xml.etree import ElementTree
                        web._topology_cache["data"] = None  # stress uncached reads
                        started = time.monotonic()
                        svg = await web.api_topology_export_svg()
                        exports.append(time.monotonic() - started)
                        root = ElementTree.fromstring(svg.body)
                        if len(root.findall("{*}circle")) <= args.inventory:
                            raise RuntimeError("Empty topology export")
                        if args.inventory > 1 and not root.findall("{*}line"):
                            raise RuntimeError("Missing topology links")
                    response = await client.get("/api/capture/status")
                    response.raise_for_status()
                    if time.monotonic() - start_time >= next_log:
                        status = response.json()
                        print(f"seconds={next_log} peak={status['peak_queue']} depth={status['queue_depth']} "
                              f"p95_ms={status['processing_ms']['p95']} rss={status['process_rss_bytes']} "
                              f"totals={status['totals']}", flush=True)
                        next_log += 60
                    (await client.get("/api/capture/history")).raise_for_status()
                    await asyncio.wait({task}, timeout=1)
                peak, elapsed = await task
                # Include in-flight analysis and persistence. Never use qsize
                # alone as proof that the pipeline has drained.
                async with asyncio.timeout(90):
                    while app.packet_queue.unfinished_tasks:
                        await asyncio.sleep(0.01)
                drain = time.monotonic() - start_time - elapsed
        finally:
            await app.stop()
    with closing(open_pg(dsn) if args.postgres else sqlite3.connect(app.config.db_path)) as db:
        recorded = db.execute("SELECT COUNT(*) FROM sightings").fetchone()[0]
    recorded -= args.history
    from leetha.rules.behavioral import _shared_tracker
    profiled = sum(p.total_queries for p in _shared_tracker._profiles.values())
    if exports:
        print(f"exports={len(exports)} history={args.history} "
              f"mean_ms={1000 * sum(exports)/len(exports):.1f} max_ms={1000 * max(exports):.1f}")
    health = app.capture_stats.snapshot()
    drops = app.capture_engine.dropped_packets
    print(f"sensor frames={count} devices={args.devices} workers={args.workers} "
          f"elapsed={elapsed:.2f}s drain={drain:.2f}s tracked={profiled} peak_queue={max(peak, app.packet_queue.peak)} drops={drops} recorded={recorded} "
          f"p95_ms={health['processing_ms']['p95']} totals={health['totals']}")
    if args.require_zero and (drops or elapsed > args.seconds * 1.05):
        raise RuntimeError("Replay dropped frames or failed to sustain the offered rate")
    if (recorded != profiled or recorded + drops != count or app.processing_errors or app.packet_queue.unfinished_tasks
            or health["totals"].get("write_errors") or health["totals"].get("pool_failures")):
        raise RuntimeError("Sensor observations lost or errors reported")


def run(args):
    from leetha.app import LeethaApp

    app = LeethaApp()
    if args.inventory:
        seed(app, args.inventory)
    app.analysis_workers = args.workers
    app.config.adaptive_workers = args.adaptive
    app._running = True
    worker = threading.Thread(target=app._process_thread, daemon=True)
    worker.start()
    start = time.monotonic()
    high_water = 0
    count = args.seconds * args.pps
    try:
        for i, packet in enumerate(packets(count, args.devices)):
            delay = start + i / args.pps - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            app.capture_engine._enqueue(packet)
            high_water = max(high_water, app.packet_queue.qsize())
        backlog = app.packet_queue.qsize()
        while app.packet_queue.unfinished_tasks:
            if not worker.is_alive():
                raise RuntimeError("Processing worker exited early")
            time.sleep(0.005)
        elapsed = time.monotonic() - start
    finally:
        app._running = False
        worker.join()
    with closing(sqlite3.connect(app.config.db_path)) as db:
        recorded = db.execute("SELECT count(*) FROM sightings").fetchone()[0]
        snapshots = db.execute("SELECT count(*) FROM fingerprint_snapshots").fetchone()[0]
    drops = app.capture_engine.dropped_packets
    health = app.capture_stats.snapshot()
    print(f"workers={args.workers} inventory={args.inventory} p95_ms={health['processing_ms']['p95']} "
          f"offered={count} peak_queue={high_water} end_queue={backlog} drops={drops} "
          f"sightings={recorded} snapshots={snapshots} drained_in={elapsed:.2f}s "
          f"rate={recorded / elapsed:.1f}/s")
    if recorded + drops != count:
        raise RuntimeError("Missing sightings for accepted packets")
    if app.processing_errors or health["totals"].get("pool_failures"):
        raise RuntimeError("Processing worker reported errors")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres", action="store_true",
                        help="Use a fresh leetha schema in the disposable LEETHA_TEST_PG database")
    parser.add_argument("--sensor", action="store_true", help="Run the offline sensor and HTTP path")
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--pps", type=int, default=1000)
    parser.add_argument("--devices", type=int, default=64)
    parser.add_argument("--inventory", type=int, default=0, help="Preload hosts and identities")
    parser.add_argument("--hot", action="store_true", help="Send 95% of DNS frames from one device")
    parser.add_argument("--adaptive", action="store_true", help="Scale parallel dispatch up to --workers")
    parser.add_argument("--require-zero", action="store_true", help="Fail on drops or slow sensor replay")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--topology", action="store_true", help="Exercise uncached SVG exports during sensor replay")
    parser.add_argument("--history", type=int, default=0, help="Seed historical sightings for sensor replay")
    args = parser.parse_args()
    if (args.hot and args.devices < 3) or ((args.hot or args.require_zero) and not args.sensor):
        parser.error("--hot requires at least three devices. --hot and --require-zero require --sensor")
    if (args.topology or args.history) and (not args.sensor or not args.inventory or args.history < 0):
        parser.error("Topology/history require --sensor, a nonzero --inventory and nonnegative history")
    if args.postgres and (not args.sensor or not os.getenv("LEETHA_TEST_PG")):
        parser.error("--postgres requires --sensor and a disposable LEETHA_TEST_PG database")
    if not 1 <= args.workers <= 16 or not 0 <= args.inventory <= 1000000:
        parser.error("Use 1–16 workers and 0–1000000 inventory rows")
    if args.seconds <= 0 or args.pps <= 0 or not 1 <= args.devices <= 1000000:
        parser.error("Use positive seconds and pps and between 1 and 1000000 devices")
    with tempfile.TemporaryDirectory() as root:
        os.environ["LEETHA_DATA_DIR"] = root
        os.environ["LEETHA_CACHE_DIR"] = os.path.join(root, "cache")
        os.environ.pop("LEETHA_REQUIRE_POSTGRES", None)
        os.environ.pop("LEETHA_POSTGRES_DSN", None)
        os.environ.pop("LEETHA_DATABASE_URL", None)
        if args.sensor:
            import asyncio
            asyncio.run(run_sensor(args))
        else:
            run(args)
