"""Bounded, in-process capture telemetry shared by capture and serving threads."""
from __future__ import annotations

import math
import queue
import shutil
import sys
import threading
import time
from collections import Counter, deque
from pathlib import Path

import psutil


def _percentiles(samples):
    ordered = sorted(samples)
    return {f"p{p}": round(ordered[math.ceil(p * len(ordered) / 100) - 1], 3)
            if ordered else 0.0 for p in (50, 95, 99)}


def storage_status(config):
    path = Path(config.db_path)
    def size(file):
        try:
            return file.stat().st_size
        except OSError:
            return 0
    from leetha.store.pg_connection import primary_dsn
    pg = bool(primary_dsn(path))
    db = getattr(config, "postgres_bytes", 0) if pg else size(path)
    wal = 0 if pg else size(Path(str(path) + "-wal"))
    free = shutil.disk_usage(path.parent).free
    limit = 0 if pg else config.database_limit_mb * 1048576
    return {
        "backend": "postgresql" if pg else "sqlite",
        "database_bytes": db, "wal_bytes": wal, "free_bytes": free,
        "database_limit_bytes": limit,
        "low_disk": free < config.min_disk_free_mb * 1048576,
        "over_limit": bool(limit and db + wal >= limit),
    }


class CaptureStats:
    def __init__(self):
        self.lock = threading.Lock()
        self.started = time.monotonic()
        self.totals = Counter()
        self.interfaces = {}
        self.rates = deque(maxlen=11)
        self.latency = deque(maxlen=4096)
        self.writes = deque(maxlen=512)
        self.pending = 0
        self.active_workers = 1
        self.persistence_depth = 0
        self.stages = {name: deque(maxlen=4096) for name in (
            "sensor_ms", "queue_ms", "analysis_ms", "persistence_wait_ms", "database_ms")}
        # Fixed-size, one-second bins. Never retain DNS names or unbounded MACs.
        self.dns = deque(maxlen=60)

    def observe(self, stage, ms):
        with self.lock:
            self.stages[stage].append(ms)

    def dns_query(self, mac):
        with self.lock:
            second = int(time.monotonic())
            if not self.dns or self.dns[-1][0] != second:
                self.dns.append((second, Counter()))
            bucket = self.dns[-1][1]
            bucket[mac if mac in bucket or len(bucket) < 1024 else "other"] += 1

    def count(self, key, n=1, *, interface=None, latency=None):
        with self.lock:
            self.totals[key] += n
            second = int(time.monotonic())
            if not self.rates or self.rates[-1][0] != second:
                self.rates.append((second, Counter()))
            self.rates[-1][1][key] += n
            if interface is not None:
                label = str(interface or "unknown")[:128]
                if label not in self.interfaces and len(self.interfaces) >= 128:
                    label = "other"
                self.interfaces.setdefault(label, Counter())[key] += n
            if latency is not None:
                (self.writes if key == "recorded" else self.latency).append(latency)

    def snapshot(self):
        with self.lock:
            now = time.monotonic()
            window = max(1, min(10, int(now) - int(self.started)))
            recent = Counter()
            for second, bucket in self.rates:
                if int(now) - window <= second < int(now):
                    recent.update(bucket)
            totals = dict(self.totals)
            sources = {k: dict(v) for k, v in self.interfaces.items()}
            stages = {key: tuple(samples) for key, samples in self.stages.items()}
            dns = [(second, bucket.copy()) for second, bucket in self.dns if second > int(now) - 60]
            latency, writes = tuple(self.latency), tuple(self.writes)
        volume = Counter()
        for _, bucket in dns:
            volume.update(bucket)
        ranking = []
        for mac, n in volume.most_common(10):
            series = [0] * 60
            for second, bucket in dns:
                series[second - int(now) + 59] = bucket[mac]
            ranking.append(dict(mac=mac, queries=n, peak=max(series), series=series))
        incoming = totals.get("accepted", 0) + totals.get("dropped", 0)
        return {
            "totals": totals, "sources": sources,
            "incoming_pps": round((recent["accepted"] + recent["dropped"]) / window, 2),
            "processed_pps": round(recent["processed"] / window, 2),
            "recorded_pps": round(recent["recorded"] / window, 2),
            "drop_percent": round(100 * totals.get("dropped", 0) / max(1, incoming), 4),
            "processing_ms": _percentiles(latency), "write_ms": _percentiles(writes),
            "stage_ms": {key: _percentiles(samples) for key, samples in stages.items()},
            "active_workers": self.active_workers, "persistence_depth": self.persistence_depth,
            "dns_top": ranking, "dns_total": sum(volume.values()),
            "pending_sightings": self.pending,
        }


def _size(value):
    # Approximate the retained parsed payload, including nested fields.
    size = sys.getsizeof(value)
    if isinstance(value, dict):
        size += sum(sys.getsizeof(key) + _size(v) for key, v in value.items())
    elif isinstance(value, (list, tuple)):
        size += sum(_size(v) for v in value)
    return size


class CaptureQueue(queue.Queue):
    """Close admission atomically before draining the last accepted packet."""

    def __init__(self, stats, maxsize=8192, memory_mb=64):
        super().__init__(maxsize)
        self.stats = stats
        self.closed = False
        self.limit = memory_mb * 1024 * 1024
        self.bytes = 0
        self.peak = 0
        self.by_mac = Counter()
        self.by_sensor = Counter()
        self.mac_bytes = Counter()
        self.sensor_bytes = Counter()

    def _get(self):
        item = super()._get()
        self.bytes -= item.queue_bytes
        for counter, key, amount in (
            (self.by_mac, item.hw_addr, 1), (self.by_sensor, item.queue_source, 1),
            (self.mac_bytes, item.hw_addr, item.queue_bytes),
            (self.sensor_bytes, item.queue_source, item.queue_bytes),
        ):
            counter[key] -= amount
            if not counter[key]:
                del counter[key]
        return item

    def close(self):
        with self.mutex:
            self.closed = True

    def _put(self, item):
        if self.closed:
            raise RuntimeError("Capture queue closed")
        source = item.interface or "unknown"
        sensor = ":".join(source.split(":", 2)[:2]) if source.startswith("remote:") else source
        # Preserve FIFO order while reserving headroom for quieter senders.
        # File imports retry Full without counting it as a live drop.
        size = 512 + _size(item.fields) + sys.getsizeof(item.raw) + sys.getsizeof(source)
        if size > self.limit:
            # Permanent rejection. A PCAP importer must not retry this forever.
            raise ValueError("Observation exceeds queue memory limit")
        if self.bytes + size > self.limit:
            raise queue.Full("memory")
        if (self.by_mac[item.hw_addr] >= self.maxsize - self.maxsize // 8 or
                self.mac_bytes[item.hw_addr] + size > max(size, self.limit * 7 // 8)):
            raise queue.Full("device")
        if (self.by_sensor[sensor] >= self.maxsize - self.maxsize // 16 or
                self.sensor_bytes[sensor] + size > max(size, self.limit * 15 // 16)):
            raise queue.Full("source")
        self.mac_bytes[item.hw_addr] += size
        self.sensor_bytes[sensor] += size
        self.bytes += size
        self.by_mac[item.hw_addr] += 1
        self.by_sensor[sensor] += 1
        item.queue_source = sensor
        item.queue_bytes = size
        item.queued_at = time.monotonic()
        self.peak = max(self.peak, self._qsize() + 1)
        if item.protocol == "dns":
            self.stats.dns_query(item.hw_addr)
        super()._put(item)
        self.stats.count("accepted", interface=item.interface or "unknown")


def runtime_status(app):
    status = app.capture_stats.snapshot()
    thread = getattr(app, "_drain_thread", None)
    sensor_drops = {}
    manager = getattr(app, "_remote_sensor_manager", None)
    if manager:
        for session in list(manager.sensors.values()):
            stats = session.interface_stats
            if isinstance(stats, dict):
                for interface, metrics in stats.items():
                    drops = metrics.get("dropped") if isinstance(metrics, dict) else None
                    if type(drops) is int and 0 <= drops < 2**64:
                        sensor_drops[f"remote:{session.name}:{interface}"] = drops
    status.update(
        sensor_drops=sensor_drops,
        queue_bytes=app.packet_queue.bytes, queue_limit_bytes=app.packet_queue.limit,
        peak_queue=app.packet_queue.peak,
        worker_alive=bool(thread and thread.is_alive()),
        analysis_workers=app.analysis_workers,
        process_rss_bytes=psutil.Process().memory_info().rss,
        swap_used_bytes=psutil.swap_memory().used,
        **storage_status(app.config),
    )
    return status
