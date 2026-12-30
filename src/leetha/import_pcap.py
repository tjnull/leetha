"""PCAP file import — process capture files through leetha's fingerprinting pipeline."""
from __future__ import annotations

import asyncio
import logging
import queue
from leetha.capture.packets import frame_interface, frame_time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from scapy.all import PcapReader

from leetha.capture.protocols import PARSER_CHAIN

logger = logging.getLogger(__name__)

SUPPORTED_EXTENSIONS = frozenset({".pcap", ".pcapng", ".cap"})
DEFAULT_MAX_SIZE_MB = 500


@dataclass
class ImportProgress:
    """Progress state for a PCAP import."""
    filename: str
    total_packets: int = 0
    processed: int = 0
    errors: int = 0
    done: bool = False


def validate_pcap_file(path: Path, max_size_mb: int = DEFAULT_MAX_SIZE_MB) -> str | None:
    """Validate a PCAP file before import. Returns error message or None if OK."""
    if not path.exists():
        return f"File not found: {path}"
    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return f"Unsupported format: {path.suffix} (expected {', '.join(SUPPORTED_EXTENSIONS)})"
    size_mb = path.stat().st_size / (1024 * 1024)
    if size_mb > max_size_mb:
        return f"File too large: {size_mb:.1f} MB (max {max_size_mb} MB)"
    return None


def _classify_frame(frame, interface_tag: str):
    """Run a raw scapy frame through the parser chain. Returns CapturedPacket(s) or None."""
    interface_tag = frame_interface(frame, interface_tag)
    for parser in PARSER_CHAIN:
        try:
            result = parser(frame)
            if result is None:
                continue
            if isinstance(result, list):
                # List-returning parsers (e.g. parse_dns_answer) yield an
                # empty list for traffic they don't recognise. That is a
                # "no match" -- not a result -- so the chain must keep
                # walking, otherwise every parser after it is unreachable.
                if not result:
                    continue
                for pkt in result:
                    pkt.interface = interface_tag
                return result
            result.interface = interface_tag
            return result
        except Exception:
            continue
    return None


def _batches(path, tag):
    with PcapReader(str(path)) as reader:
        batch = []
        for frame in reader:
            result = _classify_frame(frame, tag)
            packets = result if isinstance(result, list) else ([result] if result else [])
            for packet in packets:
                packet.captured_at = frame_time(frame)
                packet.raw = None
            batch.append(packets)
            if len(batch) == 64:
                yield batch
                batch = []
        if batch:
            yield batch


def _count(path):
    with PcapReader(str(path)) as reader:
        return sum(1 for _ in reader)


async def process_pcap(
    path: Path,
    packet_queue,
    on_progress: Callable[[ImportProgress], None] | None = None,
) -> ImportProgress:
    """Stream a bounded batch at a time without blocking the serving loop."""
    progress = ImportProgress(filename=path.name)
    batches = _batches(path, f"pcap:{path.name}")
    try:
        progress.total_packets = await asyncio.to_thread(_count, path)
        if on_progress:
            on_progress(progress)
        while batch := await asyncio.to_thread(next, batches, None):
            for packets in batch:
                for pkt in packets:
                    try:
                        if callable(packet_queue):
                            await packet_queue(pkt)
                        elif isinstance(packet_queue, asyncio.Queue):
                            await packet_queue.put(pkt)
                        else:
                            # A full live queue must yield to HTTP and shutdown.
                            while True:
                                if getattr(packet_queue, "closed", False):
                                    progress.errors += 1
                                    return progress
                                try:
                                    packet_queue.put_nowait(pkt)
                                    break
                                except queue.Full:
                                    await asyncio.sleep(0.01)
                    except Exception:
                        progress.errors += 1
                        logger.warning("Cannot import observation", exc_info=True)
                progress.processed += 1
            if on_progress:
                on_progress(progress)
    except Exception:
        progress.errors += 1
        logger.exception("Failed to read PCAP %s", path)
    finally:
        batches.close()
        progress.done = True
        if on_progress:
            on_progress(progress)
    return progress
