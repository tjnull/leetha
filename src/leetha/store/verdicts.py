"""Verdict repository -- computed host assessments."""
from __future__ import annotations

import asyncio
import json
from dataclasses import fields, replace
from datetime import datetime, timezone
from leetha.evidence.models import Evidence, Verdict


# Serialize directly while the evidence belongs to the current packet. No
# need to recursively copy every raw payload and datetime before json.dumps.
_EVIDENCE_FIELDS = tuple(f.name for f in fields(Evidence) if f.name != "observed_at")


def _encode_chain(chain: list[Evidence]) -> str:
    return json.dumps([
        {**{key: getattr(item, key) for key in _EVIDENCE_FIELDS},
         "observed_at": item.observed_at.isoformat()}
        for item in chain
    ])


class VerdictRepository:
    def __init__(self, conn, write_lock=None):
        self._conn = conn
        self._mu = write_lock or asyncio.Lock()

    async def create_tables(self):
        await self._conn.execute("""
            CREATE TABLE IF NOT EXISTS verdicts (
                hw_addr TEXT PRIMARY KEY,
                category TEXT,
                vendor TEXT,
                platform TEXT,
                platform_version TEXT,
                model TEXT,
                hostname TEXT,
                certainty INTEGER DEFAULT 0,
                evidence_chain TEXT DEFAULT '[]',
                computed_at TEXT NOT NULL
            )
        """)
        await self._conn.commit()

    _INSERT = """
        INSERT INTO verdicts (hw_addr, category, vendor, platform, platform_version,
                              model, hostname, certainty, evidence_chain, computed_at)
    """
    _UPDATE = """
        ON CONFLICT(hw_addr) DO UPDATE SET
            category = excluded.category,
            vendor = excluded.vendor,
            platform = excluded.platform,
            platform_version = excluded.platform_version,
            model = excluded.model,
            hostname = CASE WHEN ? THEN excluded.hostname
                ELSE COALESCE(excluded.hostname, verdicts.hostname) END,
            certainty = excluded.certainty,
            evidence_chain = excluded.evidence_chain,
            computed_at = excluded.computed_at
    """
    _UPSERT = _INSERT + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)" + _UPDATE
    _PG_BATCH = _INSERT + """
        SELECT * FROM unnest(?::text[], ?::text[], ?::text[], ?::text[], ?::text[],
                             ?::text[], ?::text[], ?::bigint[], ?::text[], ?::text[])
    """ + _UPDATE

    @staticmethod
    def _params(verdict, clear_stale_hostname=False):
        return (verdict.hw_addr, verdict.category, verdict.vendor,
                verdict.platform, verdict.platform_version, verdict.model,
                verdict.hostname, verdict.certainty, _encode_chain(verdict.evidence_chain),
                verdict.computed_at.isoformat(), clear_stale_hostname)

    async def upsert(self, verdict: Verdict, *, clear_stale_hostname=False) -> None:
        params = self._params(verdict, clear_stale_hostname)
        async with self._mu:
            await self._conn.execute(self._UPSERT, params)
            await self._conn.commit()

    async def upsert_batch(self, verdicts):
        rows = [self._params(v) for v in verdicts]
        if not rows:
            return
        async with self._mu:
            if getattr(self._conn, "postgres", False):
                # One row per MAC. Expiry and label transitions use upsert()
                # immediately, so none of these refreshes clears a hostname.
                columns = [list(column) for column in zip(*rows)]
                await self._conn.execute(self._PG_BATCH, (*columns[:-1], False))
            else:
                await self._conn.executemany(self._UPSERT, rows)
            await self._conn.commit()

    async def repair_oui_placeholders(self) -> None:
        """Recompute saved verdicts that previously used a registry name as a vendor."""
        from leetha.evidence.engine import VerdictEngine
        from leetha.fingerprint.oui import REGISTRY_PLACEHOLDER, is_registry_placeholder

        migration = "oui_registry_placeholders_v1"
        async with self._conn.execute(
            "SELECT 1 FROM leetha_migrations WHERE name = ?", (migration,),
        ) as cursor:
            if await cursor.fetchone():
                return

        label = REGISTRY_PLACEHOLDER.casefold()
        engine = VerdictEngine()
        async with self._mu:
            await self._conn.execute("BEGIN IMMEDIATE")
            try:
                async with self._conn.execute(
                    "INSERT OR IGNORE INTO leetha_migrations(name) VALUES (?)", (migration,),
                ) as cursor:
                    if not cursor.rowcount:
                        await self._conn.commit()
                        return
                async with self._conn.execute(
                    """SELECT * FROM verdicts
                       WHERE lower(trim(vendor)) = ? OR evidence_chain LIKE ?""",
                    (label, f'%"{REGISTRY_PLACEHOLDER}"%'),
                ) as cursor:
                    async for row in cursor:
                        old = self._row_to_verdict(row)
                        evidence = []
                        revised = False
                        for item in old.evidence_chain:
                            if item.source == "oui" and is_registry_placeholder(item.vendor):
                                raw = dict(item.raw, registry_only=True)
                                raw.setdefault("registrant_raw", item.vendor)
                                item = replace(item, vendor=None, category=None, model=None,
                                               platform=None, platform_version=None, hostname=None, raw=raw)
                                revised = True
                            evidence.append(item)
                        if revised or (evidence and is_registry_placeholder(old.vendor)):
                            verdict = engine.compute(old.hw_addr, evidence)
                        elif is_registry_placeholder(old.vendor):
                            verdict = replace(old, vendor=None, certainty=0)
                        else:
                            continue
                        await self._conn.execute(
                            """UPDATE verdicts SET vendor = ?, category = ?, model = ?, platform = ?,
                               platform_version = ?, hostname = COALESCE(?, hostname),
                               certainty = ?, evidence_chain = ? WHERE hw_addr = ?""",
                            (verdict.vendor, verdict.category, verdict.model, verdict.platform,
                             verdict.platform_version, verdict.hostname, verdict.certainty,
                             _encode_chain(verdict.evidence_chain), old.hw_addr),
                        )
                await self._conn.execute(
                    """UPDATE identities SET manufacturer =
                       (SELECT vendor FROM verdicts WHERE hw_addr = identities.primary_mac)
                       WHERE lower(trim(manufacturer)) = ?""",
                    (label,),
                )
                await self._conn.commit()
            except BaseException:
                await self._conn.rollback()
                raise

    async def find_by_addr(self, hw_addr: str) -> Verdict | None:
        cursor = await self._conn.execute(
            "SELECT * FROM verdicts WHERE hw_addr = ?", (hw_addr,))
        row = await cursor.fetchone()
        if not row:
            return None
        return self._row_to_verdict(row)

    async def find_all(self, limit: int = 500) -> list[Verdict]:
        cursor = await self._conn.execute(
            "SELECT * FROM verdicts ORDER BY certainty DESC LIMIT ?", (limit,))
        rows = await cursor.fetchall()
        return [self._row_to_verdict(r) for r in rows]

    async def list_devices(
        self,
        *,
        page: int = 1,
        per_page: int = 50,
        sort: str = "last_seen",
        order: str = "desc",
        q: str | None = None,
        manufacturer: str | None = None,
        device_type: str | None = None,
        os_family: str | None = None,
        alert_status: str | None = None,
        interface: str | None = None,
        confidence_min: int | None = None,
        criticality: str | None = None,
        owner: str | None = None,
        location: str | None = None,
        tag: str | None = None,
        authorization: str | None = None,
        discovery_context: str | None = None,
        is_online: bool | None = None,
    ) -> tuple[list[dict], int]:
        """Return paginated, filtered device list with total count.

        Performs a single JOIN between verdicts and hosts instead of N+1 queries.
        Returns (rows, total_count).
        """
        # Query from hosts LEFT JOIN verdicts so every discovered device
        # appears even if no verdict has been computed yet.
        # ip_sort_key: convert dotted-quad IPv4 to a 32-bit integer for
        # correct numeric sorting (e.g. .2 before .100).
        _IP_SORT_EXPR = (
            "CASE WHEN h.ip_addr IS NOT NULL AND INSTR(h.ip_addr, '.') > 0 THEN"
            "  CAST(SUBSTR(h.ip_addr, 1, INSTR(h.ip_addr, '.') - 1) AS INTEGER) * 16777216"
            " + CAST(SUBSTR(h.ip_addr, INSTR(h.ip_addr, '.') + 1,"
            "    INSTR(SUBSTR(h.ip_addr, INSTR(h.ip_addr, '.') + 1), '.') - 1) AS INTEGER) * 65536"
            " + CAST(SUBSTR(h.ip_addr,"
            "    INSTR(h.ip_addr, '.') + INSTR(SUBSTR(h.ip_addr, INSTR(h.ip_addr, '.') + 1), '.') + 1,"
            "    INSTR(SUBSTR(h.ip_addr,"
            "      INSTR(h.ip_addr, '.') + INSTR(SUBSTR(h.ip_addr, INSTR(h.ip_addr, '.') + 1), '.') + 1"
            "    ), '.') - 1) AS INTEGER) * 256"
            " + CAST(SUBSTR(h.ip_addr,"
            "    INSTR(h.ip_addr, '.') + INSTR(SUBSTR(h.ip_addr, INSTR(h.ip_addr, '.') + 1), '.')"
            "    + INSTR(SUBSTR(h.ip_addr,"
            "        INSTR(h.ip_addr, '.') + INSTR(SUBSTR(h.ip_addr, INSTR(h.ip_addr, '.') + 1), '.') + 1"
            "      ), '.') + 1"
            "  ) AS INTEGER)"
            " ELSE 4294967295 END"
        )
        if getattr(self._conn, "postgres", False):
            # Avoid casting invalid input and signed 32-bit overflow on high octets.
            _IP_SORT_EXPR = (
                "CASE WHEN h.ip_addr ~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$' THEN "
                "split_part(h.ip_addr,'.',1)::bigint * 16777216 + "
                "split_part(h.ip_addr,'.',2)::bigint * 65536 + "
                "split_part(h.ip_addr,'.',3)::bigint * 256 + "
                "split_part(h.ip_addr,'.',4)::bigint ELSE 4294967295 END"
            )
        select = f"""
            SELECT h.hw_addr, v.category, v.vendor, v.platform,
                   v.platform_version, v.model,
                   COALESCE(v.hostname, d.hostname) AS hostname,
                   v.certainty,
                   v.evidence_chain,
                   h.ip_addr, h.ip_v6, h.discovered_at, h.last_active,
                   h.mac_randomized, h.real_hw_addr, h.disposition,
                   h.identity_id,
                   d.owner AS d_owner, d.location AS d_location,
                   d.criticality AS d_criticality, d.tags AS d_tags,
                   d.notes AS d_notes,
                   d.authorization AS d_authorization,
                   d.discovery_context AS d_discovery_context,
                   d.authorized_at AS d_authorized_at,
                   d.authorized_by AS d_authorized_by,
                   d.is_online AS d_is_online,
                   d.offline_since AS d_offline_since,
                   d.presence_threshold_seconds AS d_threshold,
                   {_IP_SORT_EXPR} AS ip_sort_key
            FROM hosts h
            LEFT JOIN verdicts v ON h.hw_addr = v.hw_addr
            LEFT JOIN devices d ON d.mac = h.hw_addr
        """
        count_select = """
            SELECT COUNT(*)
            FROM hosts h
            LEFT JOIN verdicts v ON h.hw_addr = v.hw_addr
            LEFT JOIN devices d ON d.mac = h.hw_addr
        """

        conditions: list[str] = []
        params: list = []

        if q:
            conditions.append(
                "(h.hw_addr LIKE ? OR v.hostname LIKE ? OR d.hostname LIKE ?"
                " OR v.vendor LIKE ? OR h.ip_addr LIKE ?)"
            )
            like = f"%{q}%"
            params.extend([like, like, like, like, like])
        if manufacturer:
            conditions.append("v.vendor = ?")
            params.append(manufacturer)
        if device_type:
            conditions.append("v.category = ?")
            params.append(device_type)
        if os_family:
            conditions.append("v.platform = ?")
            params.append(os_family)
        if alert_status:
            conditions.append("h.disposition = ?")
            params.append(alert_status)
        if confidence_min is not None:
            conditions.append("COALESCE(v.certainty, 0) >= ?")
            params.append(confidence_min)
        if interface:
            conditions.append(
                "h.hw_addr IN (SELECT DISTINCT hw_addr FROM sightings WHERE interface = ?)"
            )
            params.append(interface)
        if criticality:
            conditions.append("d.criticality = ?")
            params.append(criticality)
        if owner:
            conditions.append("d.owner = ?")
            params.append(owner)
        if location:
            conditions.append("d.location = ?")
            params.append(location)
        if tag:
            conditions.append(
                "d.tags IS NOT NULL AND EXISTS ("
                "SELECT 1 FROM json_each(d.tags) WHERE value = ?)"
            )
            params.append(tag)
        if authorization:
            # Match on devices.authorization; devices row absent ⇒ unapproved.
            if authorization == "unapproved":
                conditions.append(
                    "(d.authorization IS NULL OR d.authorization = 'unapproved')"
                )
            else:
                conditions.append("d.authorization = ?")
                params.append(authorization)
        if discovery_context:
            # Rows predating the migration have no value; treat them as
            # 'learning' so pre-existing inventory is never mistaken for a
            # post-baseline arrival.
            if discovery_context == "learning":
                conditions.append(
                    "(d.discovery_context IS NULL OR d.discovery_context = 'learning')"
                )
            else:
                conditions.append("d.discovery_context = ?")
                params.append(discovery_context)
        if is_online is not None:
            # NULL is_online means no devices row ⇒ treated as online=True by
            # the API's _merge_custom_props default.
            if is_online:
                conditions.append("(d.is_online IS NULL OR d.is_online = 1)")
            else:
                conditions.append("d.is_online = 0")

        where = ""
        if conditions:
            where = " WHERE " + " AND ".join(conditions)

        sort_col_map = {
            "last_seen": "h.last_active",
            "first_seen": "h.discovered_at",
            "confidence": "COALESCE(v.certainty, 0)",
            "mac": "h.hw_addr",
            "manufacturer": "v.vendor",
            "device_type": "v.category",
            "hostname": "v.hostname",
            "os_family": "v.platform",
            "alert_status": "h.disposition",
            # Sort IPv4 numerically. SQLite CAST('192.168.1.2' AS INTEGER)
            # only parses the first octet, so we compute a full 32-bit
            # integer from the four octets for correct ordering.
            "ip_v4": "ip_sort_key",
            # Phase A — custom property / authorization / presence columns.
            # Criticality uses a CASE expression so 'critical' sorts above
            # 'high' sorts above 'medium' etc., instead of alphabetic order
            # which would put 'critical' > 'low' > 'medium' > 'high'.
            "criticality": (
                "CASE d.criticality "
                "WHEN 'critical' THEN 4 "
                "WHEN 'high' THEN 3 "
                "WHEN 'medium' THEN 2 "
                "WHEN 'low' THEN 1 "
                "ELSE 0 END"
            ),
            "owner": "d.owner",
            "location": "d.location",
            "authorization": "d.authorization",
            "discovery_context": "d.discovery_context",
            "is_online": "COALESCE(d.is_online, 1)",
            "offline_since": "d.offline_since",
            "presence_threshold_seconds": "COALESCE(d.presence_threshold_seconds, 300)",
        }
        sort_col = sort_col_map.get(sort, "h.discovered_at")
        sort_dir = "DESC" if order == "desc" else "ASC"

        cursor = await self._conn.execute(count_select + where, params)
        total = (await cursor.fetchone())[0]

        offset = (page - 1) * per_page
        full_query = f"{select}{where} ORDER BY {sort_col} {sort_dir} NULLS LAST LIMIT ? OFFSET ?"
        cursor = await self._conn.execute(full_query, params + [per_page, offset])
        rows = await cursor.fetchall()

        devices = []
        for row in rows:
            tags_raw = row["d_tags"] if "d_tags" in row.keys() else None
            if isinstance(tags_raw, str):
                try:
                    tags_val = json.loads(tags_raw)
                    if not isinstance(tags_val, list):
                        tags_val = []
                except (ValueError, TypeError):
                    tags_val = []
            else:
                tags_val = []
            devices.append({
                "mac": row["hw_addr"],
                "manufacturer": row["vendor"],
                "device_type": row["category"],
                "os_family": row["platform"],
                "os_version": row["platform_version"],
                "hostname": row["hostname"],
                "confidence": row["certainty"] or 0,
                "model": row["model"],
                "ip_v4": row["ip_addr"],
                "ip_v6": row["ip_v6"],
                "first_seen": row["discovered_at"],
                "last_seen": row["last_active"],
                "alert_status": row["disposition"] or "new",
                "is_randomized_mac": bool(row["mac_randomized"]) if row["mac_randomized"] is not None else False,
                "correlated_mac": row["real_hw_addr"],
                "identity_id": row["identity_id"] if "identity_id" in row.keys() else None,
                "owner": row["d_owner"] if "d_owner" in row.keys() else None,
                "location": row["d_location"] if "d_location" in row.keys() else None,
                "criticality": row["d_criticality"] if "d_criticality" in row.keys() else None,
                "tags": tags_val,
                "notes": row["d_notes"] if "d_notes" in row.keys() else None,
                # Phase A.2 authorization
                "authorization": (row["d_authorization"] if "d_authorization" in row.keys() else None) or "unapproved",
                "authorized_at": row["d_authorized_at"] if "d_authorized_at" in row.keys() else None,
                "authorized_by": row["d_authorized_by"] if "d_authorized_by" in row.keys() else None,
                # Automatic baseline — was leetha still learning when this
                # device first appeared?
                "discovery_context": (row["d_discovery_context"] if "d_discovery_context" in row.keys() else None) or "learning",
                # Phase A.4 presence
                "is_online": bool(row["d_is_online"]) if ("d_is_online" in row.keys() and row["d_is_online"] is not None) else True,
                "offline_since": row["d_offline_since"] if "d_offline_since" in row.keys() else None,
                "presence_threshold_seconds": int(row["d_threshold"]) if ("d_threshold" in row.keys() and row["d_threshold"] is not None) else 300,
            })
            chain_raw = row["evidence_chain"]
            if chain_raw:
                chain = json.loads(chain_raw) if isinstance(chain_raw, str) else chain_raw
                devices[-1]["raw_evidence"] = {
                    "source_count": len(set(e.get("source", "") for e in chain)),
                }
            else:
                devices[-1]["raw_evidence"] = {}

        return devices, total

    def _row_to_verdict(self, row) -> Verdict:
        chain_data = json.loads(row["evidence_chain"]) if row["evidence_chain"] else []
        evidence_chain = []
        for e in chain_data:
            observed_at_raw = e.get("observed_at")
            if observed_at_raw:
                observed_at = datetime.fromisoformat(observed_at_raw)
            else:
                observed_at = datetime.now(timezone.utc)
            evidence_chain.append(Evidence(
                source=e.get("source", ""),
                method=e.get("method", ""),
                certainty=e.get("certainty", 0.0),
                category=e.get("category"),
                vendor=e.get("vendor"),
                platform=e.get("platform"),
                platform_version=e.get("platform_version"),
                model=e.get("model"),
                hostname=e.get("hostname"),
                raw=e.get("raw", {}),
                observed_at=observed_at,
            ))
        return Verdict(
            hw_addr=row["hw_addr"],
            category=row["category"],
            vendor=row["vendor"],
            platform=row["platform"],
            platform_version=row["platform_version"],
            model=row["model"],
            hostname=row["hostname"],
            certainty=row["certainty"],
            evidence_chain=evidence_chain,
            computed_at=datetime.fromisoformat(row["computed_at"]),
        )
