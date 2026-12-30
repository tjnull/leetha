"""Parallelize stateless protocol analysis. Keep state and writes in arrival order."""
from __future__ import annotations

import logging
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from queue import Empty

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
    def __init__(self, workers, stats):
        self.stats = stats
        self.workers = workers
        self.pool = None
        if workers > 1:
            self.pool = ProcessPoolExecutor(
                max_workers=workers, mp_context=multiprocessing.get_context("spawn")
            )

    def take(self, source, timeout):
        batch = [source.get(timeout=timeout)]
        if self.pool:
            for _ in range(min(128, 16 * self.workers) - 1):
                try:
                    batch.append(source.get_nowait())
                except Empty:
                    break
        if not self.pool or len(batch) < 2:
            return [(batch[0], None)]
        try:
            # Pool.map reassembles results in FIFO order, including same-MAC bursts.
            size = (len(batch) + self.workers - 1) // self.workers
            chunks = (batch[i:i + size] for i in range(0, len(batch), size))
            results = [result for chunk in self.pool.map(_analyze, chunks, timeout=10)
                       for result in chunk]
            return list(zip(batch, results, strict=True))
        except Exception:
            logger.warning("Analysis pool failed, replaying locally", exc_info=True)
            self.stats.count("pool_failures")
            self.close()
            return [(pkt, None) for pkt in batch]

    def close(self):
        if self.pool:
            self.pool.shutdown(wait=False, cancel_futures=True)
            self.pool = None
