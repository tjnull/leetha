"""Parallelize stateless protocol analysis. Keep state and writes in arrival order."""
from __future__ import annotations

import logging
import multiprocessing
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from queue import Empty, Full, Queue

logger = logging.getLogger(__name__)


@lru_cache(maxsize=64)
def _processor(protocol):
    from leetha.processors.registry import get_processor
    cls = get_processor(protocol)
    return cls() if cls else None


def _analyze(batch):
    output = []
    for packet in batch:
        try:
            processor = _processor(packet.protocol)
            output.append(processor.analyze(packet) or [] if processor else [])
        except Exception:
            output.append(None)  # retry with the local processor
    return output


class AnalysisPool:
    def __init__(self, workers, stats, adaptive=False):
        self.adaptive = adaptive
        self.stats = stats
        self.workers = workers
        self.pool = None
        if workers > 1:
            self.pool = ProcessPoolExecutor(
                max_workers=workers, mp_context=multiprocessing.get_context("spawn")
            )

    def take(self, source, timeout):
        batch = [source.get(timeout=timeout)]
        # Allow a short coalescing window on a quiet queue. Do not delay a
        # backlog, which can immediately fill the batch.
        deadline = time.monotonic() + 0.008
        while len(batch) < 64:
            try:
                batch.append(source.get(timeout=max(0, deadline - time.monotonic())))
            except Empty:
                break
        started = time.monotonic()
        for packet in batch:
            self.stats.observe("queue_ms", (started - packet.queued_at) * 1000)
        width = min(self.workers, len(batch)) if self.pool else 1
        if self.adaptive:
            # Limit parallel dispatch to useful chunks. Keep the process pool
            # warm between bursts instead of spawning processes per packet.
            width = min(width, max(1, len(batch) // 16))
        self.stats.active_workers = width
        try:
            results = self._dispatch(batch, width) if width > 1 else _analyze(batch)
        except Exception:
            logger.warning("Analysis pool failed, replaying locally", exc_info=True)
            self.stats.count("pool_failures")
            self.close()
            self.stats.active_workers = 1
            results = _analyze(batch)
        finished = time.monotonic()
        self.stats.observe("analysis_ms", (finished - started) * 1000)
        return finished, list(zip(batch, results, strict=True))

    def _dispatch(self, batch, width):
        size = (len(batch) + width - 1) // width
        chunks = (batch[i:i + size] for i in range(0, len(batch), size))
        return [result for chunk in self.pool.map(_analyze, chunks, timeout=10)
                for result in chunk]

    def close(self):
        if self.pool:
            self.pool.shutdown(wait=False, cancel_futures=True)
            self.pool = None


class AnalysisStage:
    """One FIFO producer overlaps analysis with the ordered database consumer."""

    def __init__(self, app):
        self.app = app
        self.output = Queue(maxsize=8)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._produce, daemon=True, name="capture-analysis")

    def _produce(self):
        app = self.app
        pool = AnalysisPool(app.analysis_workers, app.capture_stats, app.config.adaptive_workers)
        try:
            while not self.stop.is_set() and (app._running or not app.packet_queue.empty()):
                try:
                    batch = pool.take(app.packet_queue, 0.05)
                except Empty:
                    continue
                if not pool.pool:
                    app.analysis_workers = 1
                while not self.stop.is_set():
                    try:
                        self.output.put(batch, timeout=0.05)
                        app.capture_stats.persistence_depth = self.output.qsize()
                        break
                    except Full:
                        continue
        finally:
            pool.close()

    def batches(self, flush_idle):
        self.thread.start()
        try:
            while self.thread.is_alive() or not self.output.empty():
                try:
                    finished, batch = self.output.get(timeout=0.05)
                except Empty:
                    flush_idle()
                    continue
                self.app.capture_stats.persistence_depth = self.output.qsize()
                self.app.capture_stats.observe("persistence_wait_ms", (time.monotonic() - finished) * 1000)
                yield batch
        finally:
            self.stop.set()
            self.thread.join(timeout=0.25)
