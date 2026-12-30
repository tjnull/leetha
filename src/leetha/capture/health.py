"""Bounded, in-process capture telemetry shared by capture and serving threads."""
from __future__ import annotations

import math
import queue
import shutil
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
            latency, writes = tuple(self.latency), tuple(self.writes)
        incoming = totals.get("accepted", 0) + totals.get("dropped", 0)
        return {
            "totals": totals, "sources": sources,
            "incoming_pps": round((recent["accepted"] + recent["dropped"]) / window, 2),
            "processed_pps": round(recent["processed"] / window, 2),
            "recorded_pps": round(recent["recorded"] / window, 2),
            "drop_percent": round(100 * totals.get("dropped", 0) / max(1, incoming), 4),
            "processing_ms": _percentiles(latency), "write_ms": _percentiles(writes),
            "pending_sightings": self.pending,
        }


class CaptureQueue(queue.Queue):
    """Close admission atomically before draining the last accepted packet."""

    def __init__(self, stats, maxsize=4096):
        super().__init__(maxsize)
        self.stats = stats
        self.closed = False

    def close(self):
        with self.mutex:
            self.closed = True

    def _put(self, item):
        if self.closed:
            raise RuntimeError("Capture queue closed")
        item.queued_at = time.monotonic()
        super()._put(item)
        self.stats.count("accepted", interface=item.interface or "unknown")


def runtime_status(app):
    status = app.capture_stats.snapshot()
    thread = getattr(app, "_drain_thread", None)
    status.update(
        worker_alive=bool(thread and thread.is_alive()),
        analysis_workers=app.analysis_workers,
        process_rss_bytes=psutil.Process().memory_info().rss,
        swap_used_bytes=psutil.swap_memory().used,
        **storage_status(app.config),
    )
    return status
