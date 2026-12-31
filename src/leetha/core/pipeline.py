"""Packet processing pipeline.

Receives CapturedPackets from the capture engine, routes them through
registered processors, computes verdicts, stores results, and evaluates
finding rules. Designed for concurrent execution.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
from collections import defaultdict, OrderedDict
from datetime import datetime, timezone

from leetha.capture.packets import CapturedPacket
from leetha.evidence.models import Evidence, Verdict
from leetha.evidence.engine import VerdictEngine
from leetha.fingerprint.lookup import FingerprintLookup
from leetha.fingerprint.oui import is_current_assignment
from leetha.processors.registry import get_processor, get_all_processors
from leetha.rules.registry import get_all_rules
from leetha.rules.drift import AddrConflictRule, IdentityShiftRule
from leetha.rules.discovery import LowCertaintyRule
from leetha.rules.randomization import RandomizedAddrRule
from leetha.store.models import Host, Sighting

import ipaddress as _ipaddress


def _is_private_ip(ip: str) -> bool:
    """Check if an IPv4 address is RFC1918 private or link-local."""
    try:
        return _ipaddress.ip_address(ip).is_private
    except (ValueError, TypeError):
        return False


import re as _re
_VALID_MAC_RE = _re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')


def _is_valid_mac(mac: str) -> bool:
    """Return True if *mac* is a valid unicast Ethernet MAC address.

    Rejects IPs misidentified as MACs (from TUN interfaces), broadcast
    addresses, and empty/malformed strings.
    """
    if not mac or not _VALID_MAC_RE.match(mac):
        return False
    # Reject broadcast (ff:ff:ff:ff:ff:ff) and all-zeros
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return False
    return True

logger = logging.getLogger(__name__)


class Pipeline:
    """Main packet processing pipeline.

    Flow: CapturedPacket -> Processors -> Evidence -> VerdictEngine ->
          Store (batch) -> FindingRules -> Findings
    """

    def __init__(self, store, verdict_engine: VerdictEngine | None = None,
                 on_verdict=None, on_arp=None, on_dhcp=None, on_gateway_hint=None,
                 is_local_mac=None, on_new_host=None, lookup=None, evidence_ttl_hours=168, stats=None):
        self.store = store
        self._stats = stats
        self._ttl_seconds = evidence_ttl_hours * 3600
        self.verdict_engine = verdict_engine or VerdictEngine()
        self._on_verdict = on_verdict          # async(hw_addr, verdict, packet)
        self._on_arp = on_arp                  # async(packet)
        self._on_dhcp = on_dhcp                # callable(packet) -- sync fire-and-forget
        self._on_gateway_hint = on_gateway_hint  # async(mac, ip, source, interface)
        self._is_local_mac = is_local_mac      # callable(mac) -> bool
        self._on_new_host = on_new_host        # async(hw_addr, host, packet)
        self._lookup = lookup if lookup is not None else FingerprintLookup()
        self._evidence_buffer: dict[str, list[Evidence]] = defaultdict(list)
        self._oui_vendors: dict[str, str] = {}  # MAC -> OUI vendor name
        self._oui_device_types: dict[str, str] = {}  # MAC -> OUI device type
        self._gateway_macs: set[str] = set()  # MACs known to be gateways/routers
        self._observed_gateways: set[str] = set()  # DHCP server or Router Advertisement
        self._gateway_ips: dict[str, set[str]] = defaultdict(set)
        self._oui_checked: set[str] = set()
        self._oui_revision = None
        self._lookup_done: dict[str, OrderedDict] = defaultdict(OrderedDict)
        self._batch_queue: list = []
        self._last_seen: dict[str, float] = {}  # MAC -> monotonic timestamp (for LRU)
        self._max_tracked_macs = 5_000  # persistent inventory remains in SQLite
        self._processor_instances: dict[str, object] = {}
        self._rule_instances: list = []
        self._running = False

        # Instantiate all registered processors
        for proto, cls in get_all_processors().items():
            if cls not in [type(p) for p in self._processor_instances.values()]:
                instance = cls()
                self._processor_instances[proto] = instance
            else:
                # Reuse existing instance for same class (multi-protocol processors)
                for existing in self._processor_instances.values():
                    if isinstance(existing, cls):
                        self._processor_instances[proto] = existing
                        break

        # Instantiate all registered rules
        for name, cls in get_all_rules().items():
            self._rule_instances.append(cls())

    # Evidence sources that can carry forwarded/reflected traffic from other
    # devices. Routers relay mDNS multicast AND respond to mDNS-related DNS
    # queries (PTR records), so dns_answer is included here.
    _FORWARDED_EVIDENCE_SOURCES = frozenset((
        "mdns_service", "mdns_exclusive", "mdns",
        "mdns_txt", "mdns_name", "mdns_srv", "mdns_apple_model",
        "dns_answer",
    ))
    _HOST_IDENTITY_PROTOCOLS = frozenset((
        "tcp_syn", "tls", "http_useragent", "service_banner", "ip_observed",
    ))
    _HOST_IDENTITY_SOURCES = frozenset((
        "tcp_syn_ttl", "tcp_syn_sig", "ip_observed_ttl", "ip_observed_port",
        "tls_ja3", "tls_ja4", "tls_sni", "http_useragent", "http_host",
        "passive_banner", "quic_sni",
    ))
    _LOOKUP_FIELDS = {
        "dhcpv4": ("opt55", "opt60", "hostname"),
        "dhcpv6": ("oro", "vendor_class", "enterprise_id", "duid_mac"),
        "mdns": ("service_type", "name", "model", "apple_model"),
        "ssdp": ("server", "st"),
        "http_useragent": ("user_agent",),
        "tcp_syn": ("tcp_flags", "ttl", "window_size", "mss", "tcp_options",
                    "p0f_options", "window_scale", "df", "satori_sig"),
        "service_banner": ("service", "raw_banner", "server", "software", "native_os", "native_lanman"),
        "tls": ("ja3_hash", "ja4", "sni"),
    }

    def _scrub_infra_mdns(self, hw_addr: str) -> None:
        """Retroactively strip mDNS hostnames/vendors from evidence buffer
        for a device that was just identified as infrastructure.

        Routers/APs forward multicast, so mDNS evidence attributed to their
        MAC likely belongs to a different device (e.g., Lutron bridge hostname
        on a Ubiquiti router).
        """
        buf = self._evidence_buffer.get(hw_addr)
        if not buf:
            return
        ref_vendor = self._oui_vendors.get(hw_addr)
        for ev in buf:
            if ev.source not in (self._FORWARDED_EVIDENCE_SOURCES | self._HOST_IDENTITY_SOURCES):
                continue
            # Keep mDNS evidence that matches the device's own vendor
            if ev.source in self._FORWARDED_EVIDENCE_SOURCES and ref_vendor and ev.vendor:
                if (ev.vendor == ref_vendor
                        or ref_vendor.lower() in ev.vendor.lower()
                        or ev.vendor.lower() in ref_vendor.lower()):
                    continue
            # Strip everything else
            ev.certainty = 0.0
            ev.vendor = None
            ev.category = None
            ev.platform = None
            ev.platform_version = None
            ev.model = None
            ev.hostname = None

    def _evict_stale_macs(self) -> None:
        """Remove the oldest half of tracked MACs when the cache exceeds the
        threshold.  Keeps memory bounded on long-running deployments with
        large networks."""
        import time as _time
        if len(self._last_seen) <= self._max_tracked_macs:
            return
        # Sort by last-seen time, evict oldest half
        sorted_macs = sorted(self._last_seen, key=self._last_seen.get)
        evict = sorted_macs[:len(sorted_macs) // 2]
        for mac in evict:
            self._evidence_buffer.pop(mac, None)
            self._oui_vendors.pop(mac, None)
            self._oui_device_types.pop(mac, None)
            self._last_seen.pop(mac, None)
            # Remove all (mac, proto) tuples from _lookup_done
            self._lookup_done.pop(mac, None)
            self._oui_checked.discard(mac)
            self._gateway_ips.pop(mac, None)
            self._gateway_macs.discard(mac)
            self._observed_gateways.discard(mac)
        logger.info("Evicted %d stale MACs from pipeline cache (%d remaining)",
                     len(evict), len(self._evidence_buffer))

    @staticmethod
    def _lookup_signature(protocol: str, fields: dict) -> tuple:
        """Deduplicate identical observations while accepting new signatures."""
        keys = Pipeline._LOOKUP_FIELDS.get(protocol)
        if not keys:
            return ()
        def compact(value) -> str:
            text = str(value or "")
            if len(text) > 256:
                return "hash:" + hashlib.blake2b(
                    text.encode("utf-8", errors="replace"), digest_size=16
                ).hexdigest()
            return text

        values = tuple(compact(fields.get(key)) for key in keys)
        if protocol == "mdns":
            txt = fields.get("txt_records")
            if isinstance(txt, dict):
                digest = hashlib.blake2b(digest_size=16)
                for key, value in sorted((str(k), str(v)) for k, v in txt.items()):
                    digest.update(key.encode("utf-8", errors="replace"))
                    digest.update(b"\0")
                    digest.update(value.encode("utf-8", errors="replace"))
                    digest.update(b"\0")
                values += ("txt:" + digest.hexdigest(),)
        return values

    def _is_forwarded_identity(self, packet: CapturedPacket) -> bool:
        """Recognize an L3 sender reached through the observed L2 MAC."""
        if packet.protocol not in self._HOST_IDENTITY_PROTOCOLS:
            return False
        ip = packet.ip_addr
        if not ip:
            return False
        try:
            source = _ipaddress.ip_address(ip)
            if packet.network and source not in _ipaddress.ip_network(packet.network, strict=False):
                return True
            if packet.hw_addr in self._gateway_macs:
                own_ips = self._gateway_ips.get(packet.hw_addr)
                if own_ips and ip not in own_ips:
                    return True
                if not own_ips and source.is_global:
                    return True
        except ValueError:
            pass
        ttl = packet.fields.get("ttl")
        if isinstance(ttl, int) and 0 < ttl <= 255:
            initial = next((n for n in (32, 64, 128, 255) if n >= ttl), 255)
            if initial - ttl > 1:
                return True
        return False

    async def flush_verdicts(self, pending):
        """Collapse repeated refreshes only within one ordered capture batch."""
        if not pending:
            return
        try:
            await self.store.verdicts.upsert_batch(pending.values())
        except Exception:
            if self._stats:
                self._stats.count("write_errors")
            # These are idempotent upserts. Isolate failures to a single MAC.
            for verdict in pending.values():
                try:
                    await self.store.verdicts.upsert(verdict)
                except Exception:
                    logger.exception("Unable to refresh verdict for %s", verdict.hw_addr)
        pending.clear()

    async def process(self, packet: CapturedPacket, *, analyzed=None, context=None, pending=None) -> tuple[Host, Verdict | None] | None:
        """Process a single captured packet through the full pipeline."""
        # Reject packets with invalid MAC addresses (e.g. TUN interfaces
        # where scapy returns the IP as packet.src instead of a MAC)
        if not _is_valid_mac(packet.hw_addr):
            return

        protocol = packet.protocol
        observed = getattr(packet, "captured_at", None) or datetime.now(timezone.utc)
        observed = observed.replace(tzinfo=timezone.utc) if observed.tzinfo is None else observed.astimezone(timezone.utc)
        # A remote clock cannot pin an identity or presence in the future.
        observed = min(observed, datetime.now(timezone.utc))
        packet.captured_at = observed
        try:
            existing_host = context.host if context else await self.store.hosts.find_by_addr(packet.hw_addr)
        except Exception:
            existing_host = None
            logger.debug("Host lookup failed", exc_info=True)

        # Normalize bytes before either the historical or live write path.
        def sanitize(obj):
            if isinstance(obj, bytes):
                return obj.decode("utf-8", errors="replace")
            if isinstance(obj, dict):
                return {k: sanitize(v) for k, v in obj.items()}
            if isinstance(obj, (list, tuple)):
                return [sanitize(v) for v in obj]
            return obj
        packet.fields = sanitize(packet.fields)

        # Historical imports must not retrain live gateway or identity state.
        if (existing_host and (packet.interface or "").startswith("pcap:")
                and existing_host.last_active.timestamp() > observed.timestamp()):
            packet.historical = True
            if context:
                context.reusable = False
            await self.store.sightings.record(Sighting(
                hw_addr=packet.hw_addr, source=protocol, payload=packet.fields,
                analysis={"historical": True}, interface=packet.interface,
                network=packet.network, timestamp=observed,
            ))
            if existing_host.discovered_at.timestamp() > observed.timestamp():
                existing_host.discovered_at = observed
                await self.store.hosts.upsert(existing_host)
            return

        # Recover bounded evidence after a restart or LRU eviction before
        # applying the same expiry policy as for warm devices.
        if isinstance(existing_host, Host) and packet.hw_addr not in self._last_seen and (
                packet.hw_addr not in self._evidence_buffer):
            try:
                saved = await self.store.verdicts.find_by_addr(packet.hw_addr)
                if saved and saved.evidence_chain:
                    self._evidence_buffer[packet.hw_addr] = list(saved.evidence_chain)
            except Exception:
                logger.debug("Cannot reload verdict for %s", packet.hw_addr, exc_info=True)
        prior = self._evidence_buffer.get(packet.hw_addr, [])
        expired = False
        if prior:
            fresh = [ev for ev in prior if ev.source == "oui" or
                     observed.timestamp() - ev.observed_at.timestamp() <= self._ttl_seconds]
            if len(fresh) < len(prior):
                self._evidence_buffer[packet.hw_addr] = fresh
                self._lookup_done.pop(packet.hw_addr, None)
                expired = True
            if packet.hw_addr not in self._last_seen or expired:
                router_ips = {ev.raw["ip"] for ev in fresh if ev.raw and ev.raw.get("ip")
                              and (ev.source == "dhcp_server" or
                                   ev.raw.get("icmpv6_type") == "router_advertisement")}
                if router_ips:
                    self._gateway_macs.add(packet.hw_addr)
                    self._observed_gateways.add(packet.hw_addr)
                    self._gateway_ips[packet.hw_addr].update(router_ips)
                elif packet.hw_addr in self._observed_gateways:
                    self._observed_gateways.discard(packet.hw_addr)
                    self._gateway_ips.pop(packet.hw_addr, None)
                    self._gateway_macs.discard(packet.hw_addr)
                    self._oui_checked.discard(packet.hw_addr)

        # Side effects: fire before main processing
        if packet.protocol == "arp" and self._on_arp:
            try:
                await self._on_arp(packet)
            except Exception:
                logger.debug("ARP side effect failed", exc_info=True)

        if packet.protocol == "dhcpv4" and self._on_dhcp:
            try:
                self._on_dhcp(packet)
            except Exception:
                logger.debug("DHCP side effect failed", exc_info=True)

        # Gateway learning from DHCP OFFER/ACK or ICMPv6 RA.
        # A MAC that serves DHCP or sends Router Advertisements IS a
        # router — emit that as positive Evidence so the verdict engine
        # has a strong router signal even when reflection or noisy
        # HTTP/DHCP-fingerprint evidence wants to call the device
        # something else (iot_device, smart_speaker, etc.).
        if packet.protocol == "dhcpv4":
            raw_opts = packet.fields.get("raw_options", {})
            msg_type = raw_opts.get("message-type")
            if msg_type in (2, 5) and packet.ip_addr:
                newly_gateway = packet.hw_addr not in self._gateway_macs
                self._gateway_macs.add(packet.hw_addr)
                self._observed_gateways.add(packet.hw_addr)
                self._gateway_ips[packet.hw_addr].add(packet.ip_addr)
                if newly_gateway:
                    self._scrub_infra_mdns(packet.hw_addr)
                self._evidence_buffer[packet.hw_addr].append(Evidence(
                    source="dhcp_server", method="observed", observed_at=observed,
                    certainty=0.95, category="router",
                    raw={"dhcp_message_type": msg_type, "ip": packet.ip_addr},
                ))
                if self._on_gateway_hint:
                    try:
                        await self._on_gateway_hint(
                            packet.hw_addr, packet.ip_addr, "dhcp_server",
                            packet.interface or "")
                    except Exception:
                        logger.debug("Gateway hint callback failed for %s", packet.hw_addr, exc_info=True)
        elif packet.protocol == "icmpv6":
            if packet.fields.get("icmpv6_type") == "router_advertisement" and packet.ip_addr:
                newly_gateway = packet.hw_addr not in self._gateway_macs
                self._gateway_macs.add(packet.hw_addr)
                self._observed_gateways.add(packet.hw_addr)
                self._gateway_ips[packet.hw_addr].add(packet.ip_addr)
                if newly_gateway:
                    self._scrub_infra_mdns(packet.hw_addr)
                self._evidence_buffer[packet.hw_addr].append(Evidence(
                    source="icmpv6", method="observed", observed_at=observed,
                    certainty=0.95, category="router",
                    raw={"icmpv6_type": "router_advertisement", "ip": packet.ip_addr},
                ))
                if self._on_gateway_hint:
                    try:
                        await self._on_gateway_hint(
                            packet.hw_addr, packet.ip_addr, "auto_gateway",
                            packet.interface or "")
                    except Exception:
                        logger.debug("Gateway RA hint callback failed for %s", packet.hw_addr, exc_info=True)

        # The worker pool has separate address spaces. Update the tracker once
        # here, after the historical-import guard and before evaluating rules.
        if protocol == "dns" and packet.get("query_name"):
            from leetha.rules.behavioral import _shared_tracker
            _shared_tracker.record(packet.hw_addr, packet.get("query_name"), packet.get("query_type", 1))

        # 1. Find and run the registered processor.
        # NEVER return early here — the host upsert and sighting record
        # below must run for every packet so every MAC we see appears in
        # the devices list, even when the processor is missing or crashes.
        evidence_list = []
        processor = self._processor_instances.get(protocol)
        if analyzed is not None:
            evidence_list = analyzed
        elif processor is None:
            logger.debug("No processor for protocol: %s", protocol)
        else:
            try:
                evidence_list = processor.analyze(packet) or []
            except Exception:
                logger.debug("Processor failed for %s", protocol, exc_info=True)

        hw_addr = packet.hw_addr

        # Track last-seen for LRU eviction and periodically clean up
        import time as _time
        self._last_seen[hw_addr] = _time.monotonic()
        self._evict_stale_macs()

        if isinstance(self._lookup, FingerprintLookup):
            revision = self._lookup.refresh_oui()
            if revision != self._oui_revision:
                self._oui_revision = revision
                self._oui_checked.clear()

        # Refresh buffered OUI evidence the next time this MAC is observed.
        mac_evidence = []
        removed_oui = False
        if hw_addr not in self._oui_checked:
            previous = self._evidence_buffer.get(hw_addr)
            if previous:
                retained = [ev for ev in previous if ev.source != "oui"]
                removed_oui = len(retained) != len(previous)
                self._evidence_buffer[hw_addr] = retained
            mac_lookups = self._lookup_done.get(hw_addr)
            if mac_lookups:
                for key in list(mac_lookups):
                    if key[0] == "dhcpv6":
                        del mac_lookups[key]
            self._oui_vendors.pop(hw_addr, None)
            previous_type = self._oui_device_types.pop(hw_addr, None)
            mac_matches = self._lookup.match_mac(hw_addr)
            self._oui_checked.add(hw_addr)
            mac_evidence = [self._match_to_evidence(match) for match in mac_matches]
            # Cache OUI vendor and device type for cross-validation
            oui_hit = next((m for m in mac_matches
                            if m.source == "oui" and not m.raw_data.get("registry_only")
                            and is_current_assignment(m.raw_data)), None)
            if oui_hit and oui_hit.manufacturer:
                self._oui_vendors[hw_addr] = oui_hit.manufacturer
            oui_dtype = ""
            if oui_hit:
                oui_dtype = (oui_hit.device_type or oui_hit.category or "").lower()
                self._oui_device_types[hw_addr] = oui_dtype
            if oui_dtype in ("router", "switch", "gateway", "firewall",
                             "access_point", "ap", "bridge", "mesh_router"):
                newly_gateway = hw_addr not in self._gateway_macs
                self._gateway_macs.add(hw_addr)
                if newly_gateway:
                    self._scrub_infra_mdns(hw_addr)
            elif hw_addr not in self._observed_gateways and previous_type:
                self._gateway_macs.discard(hw_addr)
                self._gateway_ips.pop(hw_addr, None)

        if protocol == "arp" and hw_addr in self._gateway_macs and packet.ip_addr:
            self._gateway_ips[hw_addr].add(packet.ip_addr)

        # Protocol-specific fingerprint lookups (once per protocol per MAC)
        forwarded_identity = self._is_forwarded_identity(packet)
        lookup_key = (protocol, self._lookup_signature(protocol, packet.fields))
        mac_lookups = self._lookup_done[hw_addr]
        if not forwarded_identity and lookup_key not in mac_lookups:
            mac_lookups[lookup_key] = None
            if len(mac_lookups) > 64:
                mac_lookups.popitem(last=False)
            try:
                fp_matches = self._fingerprint_lookup(protocol, packet)
                for match in fp_matches:
                    evidence_list.append(self._match_to_evidence(match))
            except Exception:
                logger.debug("Fingerprint lookup failed for %s", protocol, exc_info=True)

        if forwarded_identity:
            evidence_list = []
        evidence_list = mac_evidence + evidence_list
        for item in evidence_list:
            item.observed_at = observed

        # Cross-validate: mDNS traffic is unreliable for source attribution
        # because routers/gateways/APs forward multicast, rewriting the
        # Ethernet source MAC. When OUI says "Ubiquiti router" but mDNS says
        # "Apple smart speaker" or "Lutron bridge", the mDNS evidence is
        # from a forwarded packet — not this device.
        #
        # For randomized MACs (no OUI), we use the dominant vendor from
        # accumulated evidence (e.g. Apple from _apple-mobdev2._tcp) as the
        # reference vendor to catch conflicting mDNS from other devices.
        oui_vendor = self._oui_vendors.get(hw_addr)
        is_infra = hw_addr in self._gateway_macs

        # Determine the reference vendor: OUI if available, otherwise the
        # dominant vendor from all accumulated + current evidence.
        ref_vendor = oui_vendor
        if not ref_vendor:
            vendor_votes: dict[str, float] = {}
            for ev in list(self._evidence_buffer.get(hw_addr, [])) + evidence_list:
                if ev.vendor:
                    vendor_votes[ev.vendor] = vendor_votes.get(ev.vendor, 0) + ev.certainty
            if vendor_votes:
                ref_vendor = max(vendor_votes, key=vendor_votes.get)

        if ref_vendor:
            for ev in evidence_list:
                if ev.source not in self._FORWARDED_EVIDENCE_SOURCES:
                    continue

                def _vendors_match(a: str | None, b: str) -> bool:
                    if not a:
                        return False
                    return (a == b
                            or b.lower() in a.lower()
                            or a.lower() in b.lower())

                if is_infra:
                    # Gateway/router/AP: ALL mDNS is suspect because these
                    # devices forward/reflect multicast traffic. Only keep
                    # mDNS evidence whose vendor matches the reference vendor
                    # (e.g., Ubiquiti mDNS on a Ubiquiti router is real).
                    if not _vendors_match(ev.vendor, ref_vendor):
                        ev.certainty = 0.0
                        ev.vendor = None
                        ev.category = None
                        ev.platform = None
                        ev.platform_version = None
                        ev.model = None
                        ev.hostname = None
                else:
                    # Non-infrastructure device: suppress mDNS evidence when
                    # vendor conflicts OR when vendor is unset (forwarded
                    # multicast from a different device type).
                    if ev.vendor and not _vendors_match(ev.vendor, ref_vendor):
                        # Explicit vendor conflict — lower certainty,
                        # strip category and hostname.
                        ev.certainty = min(ev.certainty, 0.15)
                        ev.category = None
                        ev.hostname = None
                    elif not ev.vendor and ev.hostname:
                        # mDNS hostname with no vendor attribution is suspect
                        # on a device whose identity is already established.
                        # Only keep it if no better hostname exists.
                        has_better_hostname = any(
                            e.hostname and e.vendor and _vendors_match(e.vendor, ref_vendor)
                            for e in list(self._evidence_buffer.get(hw_addr, [])) + evidence_list
                            if e is not ev
                        )
                        if has_better_hostname:
                            ev.hostname = None

        # 2. Record sighting (non-fatal if it fails) — always record
        # regardless of evidence so protocol coverage stats are accurate
        try:
            sighting = Sighting(
                hw_addr=hw_addr,
                source=protocol,
                payload=packet.fields,
                analysis={"evidence_count": len(evidence_list)},
                src_ip=packet.ip_addr if not forwarded_identity else None,
                certainty=max((e.certainty for e in evidence_list), default=0.0),
                interface=packet.interface,
                network=packet.network,
                timestamp=observed,
            )
            await self.store.sightings.record(sighting)
        except Exception:
            logger.debug("Sighting record failed", exc_info=True)

        # 3. ALWAYS upsert host so every MAC we see appears in the devices
        # list, even if no processor generated evidence for this packet.
        #
        # IP assignment rules:
        # - Only trust MAC-IP bindings from ARP or DHCP (layer 2/3 binding)
        # - For forwarded protocols (mDNS, DNS), the source IP belongs to the
        #   original sender, not the forwarding router. Skip IP update for
        #   infrastructure devices receiving these protocols.
        # - Never overwrite a private IP with a public one (NAT traffic)
        raw_ip = packet.ip_addr
        ip_v4 = None
        ip_v6 = None
        if raw_ip and raw_ip != "0.0.0.0":
            if ":" in raw_ip:
                ip_v6 = raw_ip
            else:
                ip_v4 = raw_ip

        # Infrastructure devices (routers/APs) forward multicast — the IP in
        # those packets belongs to the original device, not the router.
        # Only trust ARP/DHCP for IP assignment on infrastructure MACs.
        # Also: once a gateway has an IP, don't overwrite with a different
        # subnet (routers have IPs on multiple VLANs — keep the first one).
        _TRUSTED_IP_PROTOCOLS = ("arp", "dhcpv4", "dhcpv6", "icmpv6")
        if ip_v6 and hw_addr in self._gateway_macs and protocol not in _TRUSTED_IP_PROTOCOLS:
            ip_v6 = None
        if ip_v4 and hw_addr in self._gateway_macs:
            if protocol not in _TRUSTED_IP_PROTOCOLS:
                ip_v4 = None  # don't overwrite gateway IP with forwarded traffic
            else:
                # Even for trusted protocols, don't overwrite an existing
                # gateway IP with a different subnet's IP
                try:
                    existing = existing_host
                    if existing and existing.ip_addr and existing.ip_addr != ip_v4:
                        ip_v4 = None  # keep existing gateway IP
                except Exception:
                    pass

        # Don't overwrite a private IP with a public one — the public IP
        # is likely from NAT'd traffic (e.g., router forwarding DNS responses
        # from Cloudflare 162.x.x.x). Keep the device's real LAN address.
        if ip_v4 and not _is_private_ip(ip_v4):
            try:
                existing = existing_host
                if existing and existing.ip_addr and _is_private_ip(existing.ip_addr):
                    ip_v4 = None  # keep existing private IP
            except Exception:
                logger.debug("IP overwrite check failed for %s", hw_addr, exc_info=True)

        # Guard IPv6 against public overwrite too
        if ip_v6 and not _is_private_ip(ip_v6):
            try:
                existing = existing_host
                if existing and existing.ip_v6 and _is_private_ip(existing.ip_v6):
                    ip_v6 = existing.ip_v6
            except Exception:
                logger.debug("IPv6 overwrite check failed for %s", hw_addr, exc_info=True)

        # MAC randomization detection
        from leetha.fingerprint.mac_intel import is_randomized_mac
        mac_random = is_randomized_mac(hw_addr)
        real_mac = None
        if mac_random and protocol == "dhcpv4":
            # Option 61 may contain the real (non-randomized) MAC.
            # Modern iOS sends the randomized MAC in Option 61 too,
            # so only accept it if it's actually different AND not
            # itself a randomized MAC.
            client_id = packet.fields.get("client_id", "")
            if (len(client_id) == 17 and client_id.count(":") == 5
                    and client_id.lower() != hw_addr.lower()
                    and not is_randomized_mac(client_id)):
                real_mac = client_id

        disposition = existing_host.disposition if existing_host else "new"
        is_new_host = existing_host is None
        if disposition != "self" and self._is_local_mac and self._is_local_mac(hw_addr):
            disposition = "self"

        host = Host(
            hw_addr=hw_addr,
            ip_addr=ip_v4,
            ip_v6=ip_v6,
            discovered_at=existing_host.discovered_at if existing_host else observed,
            last_active=observed,
            mac_randomized=mac_random,
            real_hw_addr=real_mac or (existing_host.real_hw_addr if existing_host else None),
            disposition=disposition,
            identity_id=existing_host.identity_id if existing_host else None,
        )
        # Avoid issuing a no-op upsert for every packet. Keep the repository's
        # 30 second presence resolution while persisting changed bindings at once.
        unchanged = (
            isinstance(existing_host, Host)
            and 0 <= observed.timestamp() - existing_host.last_active.timestamp() < 30
            and (not ip_v4 or ip_v4 == existing_host.ip_addr)
            and (not ip_v6 or ip_v6 == existing_host.ip_v6)
            and existing_host.disposition == host.disposition
            and existing_host.mac_randomized == host.mac_randomized
            and existing_host.real_hw_addr == host.real_hw_addr
        )
        try:
            if not unchanged:
                if context:
                    context.reusable = False
                await self.store.hosts.upsert(host)
        except Exception:
            if self._stats:
                self._stats.count("write_errors")
            logger.debug("Host upsert failed for %s", hw_addr, exc_info=True)

        # Notify subscribers immediately when a new device is first discovered
        # so the UI updates without waiting for verdict computation.
        if is_new_host and self._on_new_host:
            try:
                await self._on_new_host(hw_addr, host, packet)
            except Exception:
                logger.debug("New host callback failed for %s", hw_addr, exc_info=True)

        if not evidence_list and not removed_oui and not expired:
            return host, None

        # 5. Accumulate evidence and compute verdict
        self._evidence_buffer[hw_addr].extend(evidence_list)
        verdict = self.verdict_engine.compute(hw_addr, self._evidence_buffer[hw_addr])
        # Write capped evidence back to prevent unbounded growth
        self._evidence_buffer[hw_addr] = list(verdict.evidence_chain)

        labels = (verdict.category, verdict.vendor, verdict.platform, verdict.platform_version)
        refresh = (pending is not None and context and not expired and unchanged
                   and context.prior_labels == labels and host.disposition != "new"
                   and (not verdict.hostname or verdict.hostname == context.hostname))
        if not refresh and context:
            context.reusable = False
            if pending and hw_addr in pending:
                # Rules comparing against the prior identity need the last
                # refresh, including certainty and evidence, before a transition.
                await self.flush_verdicts(pending)

        # 6. Evaluate finding rules BEFORE storing verdict
        #    so identity_shift can compare old vs new verdict
        for rule in self._rule_instances:
            # Negative address checks and unresolved findings were read
            # together for this batch. Changed or shared bindings always run
            # the regular conflict rule against the latest committed state.
            if context:
                if isinstance(rule, AddrConflictRule) and context.sole_ip == host.ip_addr:
                    continue
                if isinstance(rule, RandomizedAddrRule) and context.randomized_finding:
                    continue
                if isinstance(rule, LowCertaintyRule) and context.low_certainty_finding:
                    continue
            if context and isinstance(rule, IdentityShiftRule) and context.prior_labels == (
                    verdict.category, verdict.vendor, verdict.platform, verdict.platform_version):
                # None of the four fields monitored by this rule changed.
                continue
            try:
                finding = await rule.evaluate(host, verdict, self.store)
                if finding:
                    await self.store.findings.add(finding)
            except Exception:
                logger.debug("Rule %s failed", type(rule).__name__, exc_info=True)

        # 7. Transition disposition from "new" to "known" after rules
        if host.disposition == "new":
            host.disposition = "known"
            try:
                await self.store.hosts.upsert(host)
            except Exception:
                if self._stats:
                    self._stats.count("write_errors")
                logger.debug("Disposition update failed for %s", hw_addr, exc_info=True)

        persisted = None
        # 8. Store verdict AFTER rules (so identity_shift sees the old verdict)
        try:
            if refresh:
                pending[hw_addr] = verdict
            elif expired:
                await self.store.verdicts.upsert(verdict, clear_stale_hostname=True)
            else:
                await self.store.verdicts.upsert(verdict)
            if context and not expired and verdict.hostname is None:
                verdict.hostname = context.hostname
            persisted = verdict
        except Exception:
            if self._stats:
                self._stats.count("write_errors")
            logger.debug("Verdict upsert failed for %s", hw_addr, exc_info=True)

        # 9. Resolve device identity
        try:
            await self._resolve_identity(hw_addr, verdict, host, context)
        except Exception:
            if self._stats:
                self._stats.count("write_errors")
            logger.debug("Identity resolution failed for %s", hw_addr, exc_info=True)

        if self._on_verdict:
            try:
                await self._on_verdict(hw_addr, verdict, packet)
            except Exception:
                logger.debug("Verdict callback failed", exc_info=True)

        return host, persisted

    def _fingerprint_lookup(self, protocol: str, packet: CapturedPacket) -> list:
        """Run protocol-specific fingerprint database lookups.

        These supplement the processor's raw evidence with identifications
        from the 11.5M signature databases (IEEE OUI, Huginn, p0f, etc.).
        """
        data = packet.fields
        hits: list = []

        if protocol == "dhcpv4":
            hits.extend(self._lookup.match_dhcp(
                opt55=data.get("opt55"),
                opt60=data.get("opt60"),
            ))
            opt60 = data.get("opt60")
            if opt60:
                m = self._lookup.match_recog("dhcp_vendor_class", opt60)
                if m:
                    hits.append(m)
            # Satori annotated DHCP fingerprints (device attribution)
            opt55 = data.get("opt55")
            if opt55:
                m = self._lookup.match_satori_dhcp(opt55)
                if m:
                    hits.append(m)
            hostname = data.get("hostname")
            if hostname:
                m = self._lookup.match_hostname(hostname)
                if m:
                    hits.append(m)

        elif protocol == "dhcpv6":
            hits.extend(self._lookup.match_dhcpv6(
                oro=data.get("oro"),
                vendor_class=data.get("vendor_class"),
                enterprise_id=data.get("enterprise_id"),
            ))
            # A DUID-LLT/LL embeds the client's link-layer address. When it
            # differs from the frame's source MAC the host is speaking
            # through a different interface (or behind a relay), so the
            # embedded MAC is an extra, independent vendor signal.
            duid_mac = data.get("duid_mac")
            if duid_mac and duid_mac.lower() != (packet.hw_addr or "").lower():
                for m in self._lookup.match_mac(duid_mac):
                    if m.source == "oui":
                        m.raw_data = {**(m.raw_data or {}), "from": "dhcpv6_duid"}
                        hits.append(m)

        elif protocol == "icmpv6":
            # A Router Advertisement's hop limit and M/O flags fingerprint
            # the router's stack. Without this the pipeline only learns
            # that a device *is* a gateway, never which vendor it is.
            if data.get("icmpv6_type") == "router_advertisement":
                m = self._lookup.match_icmpv6(
                    icmpv6_type="router_advertisement",
                    hop_limit=data.get("hop_limit"),
                    managed=data.get("managed"),
                    other=data.get("other"),
                    options={},
                )
                if m:
                    hits.append(m)

        elif protocol == "mdns":
            hits.extend(self._lookup.match_mdns_service(
                service_type=data.get("service_type", ""),
                name=data.get("name"),
                packet_data=data,
            ))
            # Recog's mdns.device-info.txt patterns match the raw "key=value"
            # TXT strings (osxvers=22, model=MacBookPro18,1); leetha keeps
            # them parsed into a dict, so rebuild each pair to match.
            txt_records = data.get("txt_records") or {}
            if isinstance(txt_records, dict):
                for key, value in txt_records.items():
                    m = self._lookup.match_recog(
                        "mdns_device_info", f"{key}={value}"
                    )
                    if m:
                        hits.append(m)
                        break

        elif protocol == "ssdp":
            m = self._lookup.match_ssdp_server(
                server=data.get("server"),
                st=data.get("st"),
            )
            if m:
                hits.append(m)

        elif protocol == "http_useragent":
            ua = data.get("user_agent", "")
            if ua:
                m = self._lookup.match_user_agent(ua)
                if m:
                    hits.append(m)
                m = self._lookup.match_satori_useragent(ua)
                if m:
                    hits.append(m)

        elif protocol == "tcp_syn":
            tcp_flags = data.get("tcp_flags", "S")
            ttl = data.get("ttl", 0)
            if ttl:
                m = self._lookup.match_ttl(ttl)
                if m:
                    hits.append(m)
            # p0f has distinct request and response signatures; match its
            # native fields against the corresponding SYN or SYN-ACK table.
            m = self._lookup.match_p0f_packet(data)
            if m:
                hits.append(m)
            # Satori indexes both directions, and its ICS/PLC coverage is
            # entirely SYN-ACK.
            satori_sig = data.get("satori_sig")
            if satori_sig:
                m = self._lookup.match_satori_tcp(satori_sig, tcp_flags)
                if m:
                    hits.append(m)

        elif protocol == "dns":
            qname = data.get("query_name", "")
            if qname:
                m = self._lookup.match_dns_query(qname, data.get("query_type", 1))
                if m:
                    hits.append(m)

        elif protocol == "netbios":
            m = self._lookup.match_netbios(
                query_name=data.get("query_name", ""),
                query_type=data.get("query_type", "llmnr"),
                netbios_suffix=data.get("netbios_suffix"),
            )
            if m:
                hits.append(m)

        elif protocol == "service_banner":
            service = data.get("service", "")
            banner = data.get("raw_banner", "")
            if service and banner:
                m = self._lookup.match_banner(protocol=service, banner_text=banner)
                if m:
                    hits.append(m)
                # Satori protocol-specific banner matching
                if service == "ssh":
                    m = self._lookup.match_satori_ssh(banner)
                    if m:
                        hits.append(m)
                elif service in ("http", "https"):
                    server = data.get("server", banner)
                    m = self._lookup.match_satori_web(server)
                    if m:
                        hits.append(m)
                elif service == "sip":
                    # The SIP matcher pulls the Server header into
                    # "software" -- that is exactly Satori's sipserver key.
                    sip_server = data.get("software") or banner
                    m = self._lookup.match_satori_sip(sip_server)
                    if m:
                        hits.append(m)
                    # Recog splits SIP across Server and User-Agent headers.
                    for kind in ("sip", "sip_user_agent"):
                        m = self._lookup.match_recog(kind, sip_server)
                        if m:
                            hits.append(m)
                            break
                elif service in ("telnet", "rtsp", "ldap"):
                    # Recog covers these directly; leetha previously had
                    # only its built-in regex matchers for them. LDAP
                    # matches the decoded response bytes, not the hex
                    # summary shown as the banner.
                    text = data.get("ldap_response") if service == "ldap" else banner
                    m = self._lookup.match_recog(service, text or banner)
                    if m:
                        hits.append(m)
                elif service == "smb":
                    # Native OS / LAN Manager strings from an SMB1 Session
                    # Setup. Satori and Recog both key off these.
                    for native in (data.get("native_os"), data.get("native_lanman")):
                        if not native:
                            continue
                        m = self._lookup.match_satori_smb(native)
                        if m:
                            hits.append(m)
                            break
                    native_os = data.get("native_os")
                    if native_os:
                        m = self._lookup.match_recog("smb", native_os)
                        if m:
                            hits.append(m)

        elif protocol == "tls":
            ja3 = data.get("ja3_hash")
            if ja3:
                m = self._lookup.match_ja3(ja3)
                if m:
                    hits.append(m)
            ja4 = data.get("ja4")
            if ja4:
                m = self._lookup.match_ja4(ja4)
                if m:
                    hits.append(m)
            sni = data.get("sni")
            if sni:
                m = self._lookup.lookup_tls_sni(sni)
                if m:
                    hits.append(m)

        return hits

    @staticmethod
    def _match_to_evidence(match) -> Evidence:
        """Convert a FingerprintMatch to an Evidence object."""
        return Evidence(
            source=match.source,
            method=match.match_type,
            certainty=match.confidence,
            category=match.device_type or match.category,
            vendor=match.manufacturer or match.vendor,
            platform=match.os_family,
            platform_version=match.os_version,
            model=match.model,
            raw=match.raw_data,
        )

    async def _resolve_identity(self, hw_addr: str, verdict, host, context=None) -> None:
        """Resolve or correlate a device identity for the given MAC."""
        from leetha.fingerprint.mac_intel import (
            is_randomized_mac, compute_correlation_score, CORRELATION_THRESHOLD,
        )

        linked = context.identity if context else None
        if not is_randomized_mac(hw_addr) or host.real_hw_addr:
            primary = host.real_hw_addr if is_randomized_mac(hw_addr) else hw_addr
            identity = (linked if linked and linked.primary_mac == primary else
                        await self.store.identities.find_or_create(primary))
        else:
            signals = self._build_correlation_signals(hw_addr, verdict=verdict)
            identity = None
            if host.identity_id and compute_correlation_score(signals, signals) < CORRELATION_THRESHOLD:
                identity = linked or await self.store.identities.find_by_id(host.identity_id)
            if identity is None:
                identity = await self._correlate_or_create(hw_addr, signals)

        prior = (identity.manufacturer, identity.device_type, identity.os_family,
                 identity.os_version, identity.hostname, identity.confidence, identity.fingerprint)
        # Update identity metadata from verdict
        if verdict.vendor:
            identity.manufacturer = verdict.vendor
        if verdict.category:
            identity.device_type = verdict.category
        if verdict.platform:
            identity.os_family = verdict.platform
        if verdict.platform_version:
            identity.os_version = verdict.platform_version
        if verdict.hostname:
            identity.hostname = verdict.hostname
        if verdict.certainty:
            identity.confidence = max(identity.confidence, verdict.certainty)

        # Keep correlation fingerprint up-to-date so future randomized
        # MACs can match against this identity's signals.
        if is_randomized_mac(hw_addr):
            signals = self._build_correlation_signals(hw_addr, verdict=verdict)
            if signals:
                merged = dict(identity.fingerprint or {})
                merged.update(signals)
                identity.fingerprint = merged

        now = datetime.now(timezone.utc)
        current = (identity.manufacturer, identity.device_type, identity.os_family,
                   identity.os_version, identity.hostname, identity.confidence, identity.fingerprint)
        if prior != current or host.identity_id != identity.id or now.timestamp() - identity.last_seen.timestamp() >= 30:
            identity.last_seen = now
            await self.store.identities.update(identity)

        if context:
            context.identity = identity

        # Link host to identity if changed
        if identity.id is not None and identity.id != host.identity_id:
            if context:
                context.reusable = False
            try:
                await self.store._conn.execute(
                    "UPDATE hosts SET identity_id = ? WHERE hw_addr = ?",
                    (identity.id, hw_addr),
                )
                await self.store._conn.commit()
            except Exception:
                if self._stats:
                    self._stats.count("write_errors")
                logger.debug("Failed to link host %s to identity %s",
                             hw_addr, identity.id, exc_info=True)

    def _build_correlation_signals(self, hw_addr: str, verdict=None) -> dict:
        """Extract correlation signals from accumulated evidence and verdict.

        Signals are used to correlate randomized MACs to a persistent
        device identity across MAC rotations.
        """
        signals: dict[str, str] = {}

        # 1. Pull from the verdict's resolved hostname (most reliable)
        if verdict and verdict.hostname:
            signals["hostname"] = verdict.hostname.lower()

        # 2. Scan evidence for DHCP and mDNS signals
        for ev in self._evidence_buffer.get(hw_addr, []):
            if not signals.get("hostname") and getattr(ev, "hostname", None):
                signals["hostname"] = ev.hostname.lower()
            raw = getattr(ev, "raw", None) or {}
            if not signals.get("dhcp_opt60") and raw.get("opt60"):
                signals["dhcp_opt60"] = str(raw["opt60"]).lower()
            if not signals.get("dhcp_opt55") and raw.get("opt55"):
                signals["dhcp_opt55"] = str(raw["opt55"]).lower()
            # mDNS names: check both "name" and "friendly_name"
            if not signals.get("mdns_name"):
                name = raw.get("friendly_name") or raw.get("name")
                if name and "@" not in str(name):  # skip AirPlay hex@name format
                    signals["mdns_name"] = str(name).lower()
            # DHCP hostname from raw fields
            if not signals.get("hostname") and raw.get("hostname"):
                signals["hostname"] = str(raw["hostname"]).lower()
        return signals

    async def _correlate_or_create(self, hw_addr: str, signals: dict):
        """Find an existing identity matching signals, or create a new one."""
        from leetha.fingerprint.mac_intel import (
            compute_correlation_score, CORRELATION_THRESHOLD,
        )

        if not signals:
            return await self.store.identities.find_or_create(hw_addr)

        # Self-comparison gives the maximum score these signals could earn.
        # Avoid loading 1,000 identities for e.g. a hostname alone.
        if compute_correlation_score(signals, signals) < CORRELATION_THRESHOLD:
            return await self.store.identities.find_or_create(hw_addr)

        all_identities = await self.store.identities.find_all(limit=1000)
        best_score = 0.0
        best_identity = None
        ambiguous = False
        for ident in all_identities:
            score = compute_correlation_score(signals, ident.fingerprint)
            if score > best_score:
                best_score = score
                best_identity = ident
                ambiguous = False
            elif score == best_score:
                ambiguous = True

        if not ambiguous and best_score >= CORRELATION_THRESHOLD and best_identity is not None:
            return best_identity

        return await self.store.identities.find_or_create(hw_addr)

    async def process_batch(self, packets: list[CapturedPacket]) -> None:
        """Process multiple packets. Can be parallelized in future."""
        for packet in packets:
            await self.process(packet)
