"""Queue admission, DNS attribution, and analysis concurrency regressions."""
import asyncio
from queue import Full
from unittest.mock import AsyncMock

import pytest

from leetha.app import LeethaApp
from leetha.capture.analysis_pool import AnalysisPool
from leetha.capture.health import CaptureQueue, CaptureStats, runtime_status
from leetha.capture.packets import CapturedPacket
from leetha.config import LeethaConfig, load_config, save_config, validate_capture_settings
from leetha.processors.behavioral import DnsBehaviorTracker

MAC = "00:11:22:33:44:55"


def query(i, mac=MAC, interface="remote:a:eth0"):
    return CapturedPacket("dns", mac, "192.0.2.1", interface=interface,
                          fields={"query_name": f"host{i}.ring.com", "query_type": 1})


def test_quiet_senders_have_room_and_existing_packets_keep_fifo_order():
    queue = CaptureQueue(CaptureStats(), 32)
    for i in range(28):
        queue.put_nowait(query(i))
    with pytest.raises(Full):
        queue.put_nowait(query(28))
    for i in (28, 29):
        queue.put_nowait(query(i, mac="02:10:20:30:40:50", interface="remote:a:eth1"))
    with pytest.raises(Full):
        queue.put_nowait(query(30, mac="02:10:20:30:40:51", interface="remote:a:eth2"))
    queue.put_nowait(query(30, mac="02:10:20:30:40:51", interface="remote:b:eth0"))
    assert queue.peak == 31
    for i in range(31):
        assert queue.get_nowait().fields["query_name"] == f"host{i}.ring.com"
        queue.task_done()
    assert not queue.by_mac and not queue.by_sensor and queue.bytes == 0


def test_memory_guard_and_dns_window(monkeypatch):
    now = 100
    monkeypatch.setattr("leetha.capture.health.time.monotonic", lambda: now)
    stats = CaptureStats()
    queue = CaptureQueue(stats, 256, memory_mb=1)
    large = query(0)
    large.fields["nested"] = {"blob": b"a" * 600_000}
    queue.put_nowait(large)
    with pytest.raises(Full):
        queue.put_nowait(large)
    quiet = query(2)
    quiet.fields["payload"] = b"a" * 350_000
    with pytest.raises(Full, match="device"):
        queue.put_nowait(quiet)
    oversized = query(3)
    oversized.fields["blob"] = b"a" * 1_100_000
    with pytest.raises(ValueError, match="exceeds"):
        queue.put_nowait(oversized)
    queue.get_nowait()
    queue.task_done()
    assert not queue.mac_bytes and not queue.sensor_bytes
    now += 1
    queue.put_nowait(query(1))
    queue.put_nowait(query(2))
    snapshot = stats.snapshot()
    assert snapshot["dns_total"] == 3
    assert snapshot["dns_top"][0]["series"][-2:] == [1, 2]
    assert snapshot["dns_top"][0]["peak"] == 2
    now += 60
    assert stats.snapshot()["dns_top"] == []


def test_adaptive_workers_and_local_retry(monkeypatch):
    stats = CaptureStats()
    queue = CaptureQueue(stats)
    pool = AnalysisPool(4, stats, adaptive=True)
    queue.put_nowait(query(0))
    assert len(pool.take(queue, .01)[1]) == 1
    assert stats.active_workers == 1
    for i in range(64):
        queue.put_nowait(query(i))

    def fail(batch, width):
        assert width == 4
        raise RuntimeError("failed child")

    monkeypatch.setattr(pool, "_dispatch", fail)
    _, batch = pool.take(queue, .01)
    assert stats.totals["pool_failures"] == 1 and stats.active_workers == 1
    assert len(batch) == 64 and all(analysis for _, analysis in batch)
    assert [p.get("query_name") for p, _ in batch] == [f"host{i}.ring.com" for i in range(64)]


def test_capture_settings_bounds(tmp_path):
    cfg = LeethaConfig(data_dir=tmp_path, cache_dir=tmp_path / "cache",
                       adaptive_workers=True, capture_queue_size=32768, capture_queue_mb=128)
    save_config(cfg)
    saved = load_config(tmp_path, cfg.cache_dir)
    assert (saved.adaptive_workers, saved.capture_queue_size, saved.capture_queue_mb) == (True, 32768, 128)
    for name, value in (("capture_queue_size", 0), ("capture_queue_size", 65537),
                        ("capture_queue_mb", 513), ("adaptive_workers", 1)):
        with pytest.raises(ValueError):
            validate_capture_settings({name: value})


@pytest.mark.parametrize("workers", [1, 2, 4])
async def test_dns_profile_retains_every_query_across_workers(tmp_path, monkeypatch, workers):
    from leetha.capture.remote import listener
    from leetha.rules import behavioral
    from leetha.metrics import capture_metrics

    cfg = LeethaConfig(data_dir=tmp_path, cache_dir=tmp_path / "cache", worker_count=workers)
    monkeypatch.setenv("LEETHA_DATA_DIR", str(tmp_path))
    monkeypatch.setattr("leetha.config._config", cfg)
    monkeypatch.setattr(listener, "start_sensor_listener", AsyncMock())
    monkeypatch.setattr(listener, "stop_sensor_listener", AsyncMock())
    tracker = DnsBehaviorTracker()
    monkeypatch.setattr(behavioral, "_shared_tracker", tracker)
    with monkeypatch.context() as seed:
        seed.setattr(tracker, "_classify_domain", lambda _: "Baseline")
        for _ in range(20):
            tracker.record(MAC, "seed.test", 1)
        tracker._profiles[MAC].first_seen -= 700

    app = LeethaApp()
    # Preload full batches so the multiprocess test cannot silently exercise
    # only the single-packet fallback.
    for i in range(192):
        assert app.capture_engine._enqueue(query(i))
    await app.start()
    try:
        async with asyncio.timeout(30):
            while app.packet_queue.unfinished_tasks or app.capture_stats.totals["recorded"] != 192:
                await asyncio.sleep(.02)
        session = app._remote_sensor_manager.register("lab", "127.0.0.1")
        session.update_heartbeat({"eth0": {"dropped": 5}})
        status = runtime_status(app)
        assert status["sensor_drops"] == {"remote:lab:eth0": 5}
        assert status["active_workers"] == workers
        assert status["dns_total"] == 192
        assert status["stage_ms"]["queue_ms"]["p95"] > 0
        assert not status["totals"].get("pool_failures")
        assert not app.processing_errors
        profile = tracker.get_profile(MAC)
        assert profile["query_count"] == 212
        assert profile["vendors"] == {"Baseline": 20, "Amazon Ring": 192}
        assert profile["baseline_vendor"] == "Baseline"
        drift = [f for f in await app.store.findings.list_active() if f.rule == "behavioral_drift"]
        assert len(drift) == 1
        assert "Baseline" in drift[0].message and "Amazon Ring" in drift[0].message
        exported = capture_metrics(app)
        assert b"leetha_capture_analysis_ms" in exported and b"leetha_capture_sensor_send_drops" in exported
        assert b"remote:lab" not in exported and MAC.encode() not in exported
        rows = await app.store.sightings.for_host(MAC, 200)
        assert len(rows) == 192
        assert (await app.store.verdicts.find_by_addr(MAC)).vendor == "Amazon Ring"
    finally:
        await app.stop()
