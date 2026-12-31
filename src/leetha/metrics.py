"""Prometheus metrics for Leetha."""
from __future__ import annotations

from prometheus_client import Counter, Gauge, CollectorRegistry, generate_latest

# Custom registry avoids default Python process metrics.
REGISTRY = CollectorRegistry()

DEVICES_TOTAL = Gauge(
    "leetha_devices_total",
    "Total discovered devices",
    registry=REGISTRY,
)
DEVICES_ONLINE = Gauge(
    "leetha_devices_online",
    "Devices seen in last 5 minutes",
    registry=REGISTRY,
)
ALERTS_ACTIVE = Gauge(
    "leetha_alerts_active",
    "Unresolved findings count",
    registry=REGISTRY,
)
ALERTS_TOTAL = Counter(
    "leetha_alerts_total",
    "Findings by rule and severity",
    ["rule", "severity"],
    registry=REGISTRY,
)
PACKETS_TOTAL = Gauge(
    "leetha_packets_total",
    "Packets processed",
    registry=REGISTRY,
)
CAPTURE_INTERFACES = Gauge(
    "leetha_capture_interfaces",
    "Active capture interfaces",
    registry=REGISTRY,
)


async def update_metrics(
    device_count: int,
    online_count: int,
    alert_count: int,
    capture_count: int,
    packet_count: int,
) -> None:
    """Update all gauge values from current app state."""
    DEVICES_TOTAL.set(device_count)
    DEVICES_ONLINE.set(online_count)
    ALERTS_ACTIVE.set(alert_count)
    CAPTURE_INTERFACES.set(capture_count)
    PACKETS_TOTAL.set(packet_count)


def render_metrics() -> bytes:
    """Return Prometheus text exposition format."""
    return generate_latest(REGISTRY)


def record_finding(rule: str, severity: str) -> None:
    """Increment the finding counter for a specific rule and severity."""
    ALERTS_TOTAL.labels(rule=rule, severity=severity).inc()


def capture_metrics(app) -> bytes:
    """Render a fresh sample. Avoid retaining labels from disconnected sensors."""
    from leetha.capture.health import runtime_status
    data = runtime_status(app)
    gauges = CollectorRegistry()
    PACKETS_TOTAL.set(app.processed_packets)
    for key in ("incoming_pps", "processed_pps", "recorded_pps", "drop_percent",
                "process_rss_bytes", "swap_used_bytes", "database_bytes", "wal_bytes",
                "free_bytes", "low_disk", "over_limit", "pending_sightings",
                "worker_alive", "analysis_workers", "active_workers", "peak_queue",
                "queue_bytes", "queue_limit_bytes", "persistence_depth", "dns_total"):
        Gauge(f"leetha_capture_{key}", key, registry=gauges).set(data[key])
    for key, value in (("queue_depth", app.packet_queue.qsize()),
                       ("queue_capacity", app.packet_queue.maxsize),
                       ("processing_errors", app.processing_errors)):
        Gauge(f"leetha_capture_{key}", key, registry=gauges).set(value)
    for key in ("accepted", "dropped", "processed", "recorded", "write_errors",
                "dropped_capacity", "dropped_memory", "dropped_device", "dropped_source",
                "dropped_oversize", "dropped_closed", "sensor_clock_ahead",
                "storage_drops", "worker_restarts", "pool_failures", "shutdown_pending",
                "exported", "export_errors", "maintenance_errors"):
        Gauge(f"leetha_capture_{key}_total", key, registry=gauges).set(data["totals"].get(key, 0))
    for key, percentiles in {"processing_ms": data["processing_ms"],
                             "write_ms": data["write_ms"], **data["stage_ms"]}.items():
        latency = Gauge(f"leetha_capture_{key}", key, ["percentile"], registry=gauges)
        for percentile, value in percentiles.items():
            latency.labels(percentile).set(value)
    # /metrics is public. Do not expose SSH usernames, device names or upload paths.
    import hashlib
    sources = Gauge("leetha_capture_source_packets", "Per input totals",
                    ["source_id", "stage"], registry=gauges)
    for name, counts in data["sources"].items():
        label = hashlib.sha256(name.encode()).hexdigest()[:12]
        for stage, value in counts.items():
            sources.labels(label, stage).set(value)
    sensor_drops = Gauge("leetha_capture_sensor_send_drops", "Last heartbeat send drops",
                         ["source_id"], registry=gauges)
    for name, count in data["sensor_drops"].items():
        sensor_drops.labels(hashlib.sha256(name.encode()).hexdigest()[:12]).set(count)
    return render_metrics() + generate_latest(gauges)
